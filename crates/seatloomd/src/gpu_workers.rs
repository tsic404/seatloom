//! System-side GPU admission, probe and ordinary Worker supervision (C-PD3).
//!
//! `seatloomd` maps the device authority's authorized list to render nodes by
//! physical device identity, runs one ordinary `seatloom-renderer` per
//! admitted GPU, keeps the device, topology and Worker generations separate,
//! publishes the capability snapshot and charges the per-Domain rebuild
//! quota. The module is a deterministic control-plane model: callers supply
//! the monotonic clock and probe results, and nothing here opens a device node
//! or spawns a process.

use std::collections::{BTreeMap, BTreeSet};

use seatloom_protocol::Reason;
use serde::{Deserialize, Serialize};

pub type DomainId = u64;
pub type GpuId = u64;
pub type SeatId = u64;
pub type OutputId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderApi {
    Vulkan,
    Gl,
    Gles,
    Software,
}

impl RenderApi {
    pub fn label(self) -> &'static str {
        match self {
            RenderApi::Vulkan => "vulkan",
            RenderApi::Gl => "gl",
            RenderApi::Gles => "gles",
            RenderApi::Software => "software",
        }
    }
}

const AUTO_ORDER: [RenderApi; 3] = [RenderApi::Vulkan, RenderApi::Gl, RenderApi::Gles];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FormatSupport {
    pub fourcc: u32,
    pub modifier: u64,
}

/// One API's proven capability set for a single GPU or a software Worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiProof {
    pub api: RenderApi,
    /// The initialization handshake proved a working fence for this API.
    pub fence_proven: bool,
    /// A producer-to-renderer handoff was observed after its acquire fence.
    pub acquire_proven: bool,
    /// A renderer-to-consumer handoff was observed after its release fence.
    pub release_proven: bool,
    pub formats: Vec<FormatSupport>,
    pub sync_types: Vec<u16>,
    pub max_width: u32,
    pub max_height: u32,
    pub effects: Vec<String>,
}

impl ApiProof {
    fn check(&self, requirement: &TargetRequirement) -> Result<(), RequirementFailure> {
        if !self.fence_proven {
            return Err(RequirementFailure::MissingFence);
        }
        if requirement.width > self.max_width || requirement.height > self.max_height {
            return Err(RequirementFailure::TooLarge);
        }
        if !self.sync_types.contains(&requirement.sync_type) {
            return Err(RequirementFailure::MissingSync);
        }
        let same_fourcc = self
            .formats
            .iter()
            .any(|format| format.fourcc == requirement.format.fourcc);
        if !same_fourcc {
            return Err(RequirementFailure::MissingFormat);
        }
        let same_combo = self.formats.iter().any(|format| {
            format.fourcc == requirement.format.fourcc
                && format.modifier == requirement.format.modifier
        });
        if !same_combo {
            return Err(RequirementFailure::MissingModifier);
        }
        if let Some(effect) = &requirement.effect {
            if !self.effects.iter().any(|known| known == effect) {
                return Err(RequirementFailure::MissingEffect);
            }
        }
        Ok(())
    }
}

/// Names the first capability stage a Worker probe left unproven, or `None`
/// when the proof covers every stage a ready Worker must have exercised.
pub fn proof_defect(proof: &ApiProof) -> Option<&'static str> {
    if !proof.fence_proven {
        return Some("fence");
    }
    if !proof.acquire_proven {
        return Some("acquire");
    }
    if !proof.release_proven {
        return Some("release");
    }
    if proof.formats.is_empty() {
        return Some("formats");
    }
    if proof.sync_types.is_empty() {
        return Some("sync");
    }
    if proof.max_width == 0 || proof.max_height == 0 {
        return Some("size");
    }
    None
}

/// FNV-1a over an input byte stream, used to compare a Worker's declared read
/// checksum with the bytes the Engine actually exported for the task.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetRequirement {
    pub target: String,
    pub format: FormatSupport,
    pub sync_type: u16,
    pub width: u32,
    pub height: u32,
    pub effect: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequirementFailure {
    MissingFence,
    MissingFormat,
    MissingModifier,
    MissingSync,
    TooLarge,
    MissingEffect,
    NoReadyGpu,
    ProbeFailed,
    ProbeTimeout,
}

impl RequirementFailure {
    pub fn reason(self) -> Reason {
        match self {
            RequirementFailure::NoReadyGpu | RequirementFailure::ProbeFailed => Reason::Unavailable,
            RequirementFailure::ProbeTimeout => Reason::FenceTimeout,
            _ => Reason::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiPreference {
    Auto,
    Explicit(RenderApi),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetSelection {
    Hardware { gpu: GpuId, api: RenderApi },
    Software { api: RenderApi },
    Disabled,
    Unavailable(RequirementFailure),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub proofs: Vec<ApiProof>,
    pub software: Option<ApiProof>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderNode {
    pub node_name: String,
    pub dev_id: u64,
}

/// One entry of the device authority's authorized list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceGrant {
    pub gpu: GpuId,
    pub physical_identity: String,
    pub drm_dev: u64,
    pub render_nodes: Vec<RenderNode>,
    pub render_capable: bool,
    pub has_output: bool,
    pub outputs: BTreeSet<OutputId>,
    pub authorization_deadline_ns: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantError {
    DisplayOnlyGpu,
    DuplicateNodeAlias,
    UnauthorizedRenderNode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerKind {
    Hardware,
    Software,
    Trusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerState {
    Ready,
    Failed,
    Isolated,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerRecord {
    pub worker_generation: u64,
    pub kind: WorkerKind,
    pub gpu: Option<GpuId>,
    pub seat: Option<SeatId>,
    pub gpu_generation: Option<u64>,
    pub topology_generation: u64,
    pub result: ProbeResult,
    pub state: WorkerState,
}

/// Opaque probe handle. A probe exists for a specific Worker generation and
/// GPU generation; a late completion from an older handle is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProbeToken {
    worker_generation: u64,
    gpu: GpuId,
    gpu_generation: u64,
}

impl ProbeToken {
    pub fn worker_generation(&self) -> u64 {
        self.worker_generation
    }

    pub fn gpu_generation(&self) -> u64 {
        self.gpu_generation
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    UnknownGpu,
    DisplayOnlyGpu,
    OldWorkerActive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    Accepted { worker_generation: u64 },
    Failed { worker_generation: u64 },
    Rejected(ProbeRejection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeRejection {
    StaleGeneration,
    DeadlineExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainBinding {
    pub domain: DomainId,
    pub seat: SeatId,
    pub generation: u64,
    pub gpus: BTreeSet<GpuId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    UnknownGpu,
    GpuNotReady,
    DisplayOnlyGpu,
    NoGpu,
}

/// Per-target published capability state. `generation` advances only when the
/// affected combination changes, so independent combinations keep their old
/// generation and old tickets for them remain meaningful until they expire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityEntry {
    pub key: CapabilityKey,
    pub generation: u64,
    pub state: Result<RenderApi, RequirementFailure>,
    pub source: Option<GpuId>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityKey {
    pub target: String,
    pub api: RenderApi,
    pub format: FormatSupport,
    pub sync_type: u16,
    pub width: u32,
    pub height: u32,
    pub effect: Option<String>,
}

/// What a Domain Host may see: stable negotiated capabilities only, never a
/// backend/driver name, device id, Worker generation or another Domain's
/// binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainCapabilityView {
    pub revision: u64,
    pub targets: BTreeMap<String, TargetCell>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetCell {
    pub capability_generation: u64,
    pub ready: bool,
    pub api: Option<String>,
    pub failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildCharge {
    pub domain: DomainId,
    pub charged: bool,
    pub remaining: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RebuildOutcome {
    Allowed { remaining: u32 },
    QuotaExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildError {
    UnknownDomain,
    NoFailedBinding,
    QuotaExhausted,
    OldWorkerActive,
    LaunchFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TrustedQuotaKey {
    pub boot_id: u64,
    pub greeter_service_installation_id: u64,
    pub seat: SeatId,
    pub trusted_renderer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedQuotaEntry {
    Initialized {
        remaining: u32,
        exhausted: bool,
    },
    /// The key exists from an earlier boot/seat grant but its ledger could
    /// not be proven. It is never re-initialized as a fresh key.
    MissingLedger,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedQuotaError {
    MissingLedger,
    Exhausted,
}

struct PendingProbe {
    deadline_ns: u64,
    active: bool,
    timed_out: bool,
}

struct GpuRecord {
    grant: DeviceGrant,
    gpu_generation: u64,
    current_worker: Option<u64>,
    sealed: bool,
}

struct SoftwareRecord {
    worker_generation: u64,
    state: WorkerState,
}

struct FailedBinding {
    gpu: GpuId,
}

pub struct GpuPool {
    now_ns: u64,
    gpus: BTreeMap<GpuId, GpuRecord>,
    by_identity: BTreeMap<String, GpuId>,
    topology_generation: u64,
    next_worker_generation: u64,
    next_capability_generation: u64,
    workers: BTreeMap<u64, WorkerRecord>,
    pending: BTreeMap<u64, PendingProbe>,
    probes: BTreeMap<u64, (GpuId, u64)>,
    bindings: BTreeMap<DomainId, DomainBinding>,
    failed_bindings: BTreeMap<DomainId, FailedBinding>,
    software: BTreeMap<DomainId, SoftwareRecord>,
    software_evidence: BTreeMap<DomainId, ApiProof>,
    capability_revision: u64,
    capabilities: BTreeMap<CapabilityKey, CapabilityEntry>,
    capability_history: CapabilityHistory,
    quotas: BTreeMap<(DomainId, u64), u32>,
    quota_limit: u32,
    trusted_quotas: BTreeMap<TrustedQuotaKey, TrustedQuotaEntry>,
    trusted_limit: u32,
    resource_owners: BTreeMap<u64, DomainId>,
    input_open: BTreeMap<DomainId, bool>,
    probe_diagnostics: BTreeMap<GpuId, String>,
}

type CapabilityHistory =
    BTreeMap<CapabilityKey, (Result<RenderApi, RequirementFailure>, Option<GpuId>, u64)>;

impl GpuPool {
    pub fn new(quota_limit: u32, trusted_limit: u32) -> Self {
        GpuPool {
            now_ns: 0,
            gpus: BTreeMap::new(),
            by_identity: BTreeMap::new(),
            topology_generation: 1,
            next_worker_generation: 1,
            next_capability_generation: 1,
            workers: BTreeMap::new(),
            pending: BTreeMap::new(),
            probes: BTreeMap::new(),
            bindings: BTreeMap::new(),
            failed_bindings: BTreeMap::new(),
            software: BTreeMap::new(),
            software_evidence: BTreeMap::new(),
            capability_revision: 1,
            capabilities: BTreeMap::new(),
            capability_history: BTreeMap::new(),
            quotas: BTreeMap::new(),
            quota_limit,
            trusted_quotas: BTreeMap::new(),
            trusted_limit,
            resource_owners: BTreeMap::new(),
            input_open: BTreeMap::new(),
            probe_diagnostics: BTreeMap::new(),
        }
    }

    pub fn set_now(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
    }

    pub fn now_ns(&self) -> u64 {
        self.now_ns
    }

    /// Install one authorized device. Nodes are matched by physical identity,
    /// not node name: a second grant for the same identity adds aliases to
    /// the existing record instead of creating another Worker.
    pub fn grant_device(&mut self, grant: DeviceGrant) -> Result<(), GrantError> {
        if let Some(existing) = self.by_identity.get(&grant.physical_identity).copied() {
            let record = self
                .gpus
                .get_mut(&existing)
                .expect("identity index is current");
            for node in &grant.render_nodes {
                if node.dev_id != grant.drm_dev {
                    return Err(GrantError::UnauthorizedRenderNode);
                }
                if !record
                    .grant
                    .render_nodes
                    .iter()
                    .any(|known| known.node_name == node.node_name)
                {
                    record.grant.render_nodes.push(node.clone());
                }
            }
            record.grant.outputs.extend(grant.outputs);
            self.refresh_capabilities();
            return Ok(());
        }
        if !grant.render_capable
            && grant
                .render_nodes
                .iter()
                .any(|node| node.dev_id != grant.drm_dev)
        {
            return Err(GrantError::UnauthorizedRenderNode);
        }
        let mut seen = BTreeSet::new();
        for node in &grant.render_nodes {
            if node.dev_id != grant.drm_dev {
                return Err(GrantError::UnauthorizedRenderNode);
            }
            if !seen.insert(node.node_name.clone()) {
                return Err(GrantError::DuplicateNodeAlias);
            }
        }
        let gpu = grant.gpu;
        let identity = grant.physical_identity.clone();
        self.gpus.insert(
            gpu,
            GpuRecord {
                grant,
                gpu_generation: 1,
                current_worker: None,
                sealed: true,
            },
        );
        self.by_identity.insert(identity, gpu);
        self.refresh_capabilities();
        Ok(())
    }

    pub fn gpu_generation(&self, gpu: GpuId) -> Option<u64> {
        self.gpus.get(&gpu).map(|record| record.gpu_generation)
    }

    pub fn topology_generation(&self) -> u64 {
        self.topology_generation
    }

    pub fn hardware_worker_generations(&self) -> BTreeMap<GpuId, u64> {
        self.gpus
            .iter()
            .filter_map(|(gpu, record)| {
                let generation = record.current_worker?;
                let worker = self.workers.get(&generation)?;
                (worker.state == WorkerState::Ready).then_some((*gpu, generation))
            })
            .collect()
    }

    /// Replace the probe evidence for a live Worker without allocating a new
    /// Worker or GPU generation. API-instance-only recovery keeps the same
    /// process and `worker_generation`; only the API instance changes.
    pub fn reprobe_worker_in_place(
        &mut self,
        gpu: GpuId,
        worker_generation: u64,
        result: ProbeResult,
    ) -> bool {
        let Some(record) = self.gpus.get(&gpu) else {
            return false;
        };
        if record.current_worker != Some(worker_generation) {
            return false;
        }
        let Some(worker) = self.workers.get_mut(&worker_generation) else {
            return false;
        };
        if worker.gpu != Some(gpu) || worker.state != WorkerState::Ready {
            return false;
        }
        worker.result = result;
        self.probe_diagnostics.remove(&gpu);
        self.refresh_capabilities();
        true
    }

    pub fn hardware_worker_count(&self) -> usize {
        self.hardware_worker_generations().len()
    }

    pub fn schedulable_gpus(&self) -> BTreeSet<GpuId> {
        self.hardware_worker_generations().keys().copied().collect()
    }

    pub fn worker(&self, generation: u64) -> Option<&WorkerRecord> {
        self.workers.get(&generation)
    }

    pub fn worker_count(&self, kind: WorkerKind) -> usize {
        self.workers
            .values()
            .filter(|worker| worker.kind == kind && worker.state == WorkerState::Ready)
            .count()
            + if kind == WorkerKind::Software {
                self.software
                    .values()
                    .filter(|record| record.state == WorkerState::Ready)
                    .count()
            } else {
                0
            }
    }

    /// Launch a probe candidate for an admitted render-capable GPU. The old
    /// Worker must already be sealed (stopped or isolated) before replacement.
    pub fn begin_probe(&mut self, gpu: GpuId, timeout_ns: u64) -> Result<ProbeToken, ProbeError> {
        let now_ns = self.now_ns;
        let record = self.gpus.get_mut(&gpu).ok_or(ProbeError::UnknownGpu)?;
        if !record.grant.render_capable {
            return Err(ProbeError::DisplayOnlyGpu);
        }
        let old_active = record
            .current_worker
            .and_then(|generation| self.workers.get(&generation))
            .is_some_and(|worker| matches!(worker.state, WorkerState::Ready | WorkerState::Failed));
        if old_active {
            return Err(ProbeError::OldWorkerActive);
        }
        let deadline_ns = record
            .grant
            .authorization_deadline_ns
            .map_or(now_ns.saturating_add(timeout_ns), |limit| {
                limit.min(now_ns.saturating_add(timeout_ns))
            });
        let worker_generation = self.next_worker_generation;
        self.next_worker_generation += 1;
        let token = ProbeToken {
            worker_generation,
            gpu,
            gpu_generation: record.gpu_generation,
        };
        self.probes
            .insert(worker_generation, (gpu, record.gpu_generation));
        self.pending.insert(
            worker_generation,
            PendingProbe {
                deadline_ns,
                active: true,
                timed_out: false,
            },
        );
        self.workers.insert(
            worker_generation,
            WorkerRecord {
                worker_generation,
                kind: WorkerKind::Hardware,
                gpu: Some(gpu),
                seat: None,
                gpu_generation: Some(record.gpu_generation),
                topology_generation: self.topology_generation,
                result: ProbeResult {
                    proofs: Vec::new(),
                    software: None,
                },
                state: WorkerState::Stopped,
            },
        );
        Ok(token)
    }

    /// Allocate an execution generation for a software Worker probe. Software
    /// Workers use their own execution generation and never a GPU generation.
    pub fn allocate_software_generation(&mut self) -> u64 {
        let generation = self.next_worker_generation;
        self.next_worker_generation += 1;
        generation
    }

    /// Bind a freshly probed software Worker to a Domain at the execution
    /// generation used for its probe handshake.
    pub fn set_software_evidence_at(
        &mut self,
        domain: DomainId,
        proof: ApiProof,
        worker_generation: u64,
    ) {
        self.software_evidence.insert(domain, proof);
        self.software.insert(
            domain,
            SoftwareRecord {
                worker_generation,
                state: WorkerState::Ready,
            },
        );
        self.refresh_capabilities();
    }

    /// Mark probe candidates whose deadline passed as isolated. Late
    /// completions for them are refused by `finish_probe`.
    pub fn expire_probes(&mut self) -> Vec<u64> {
        let now_ns = self.now_ns;
        let mut expired = Vec::new();
        for (generation, pending) in self.pending.iter_mut() {
            if pending.active && now_ns > pending.deadline_ns {
                pending.active = false;
                pending.timed_out = true;
                expired.push(*generation);
            }
        }
        for generation in &expired {
            if let Some(worker) = self.workers.get_mut(generation) {
                worker.state = WorkerState::Isolated;
            }
        }
        expired
    }

    pub fn finish_probe(&mut self, token: ProbeToken, result: ProbeResult) -> ProbeOutcome {
        let current = self.probes.get(&token.worker_generation).copied();
        let pending = self.pending.get_mut(&token.worker_generation);
        let (Some((gpu, gpu_generation)), Some(pending)) = (current, pending) else {
            return ProbeOutcome::Rejected(ProbeRejection::StaleGeneration);
        };
        let record_generation = self.gpus.get(&gpu).map(|record| record.gpu_generation);
        if !pending.active {
            return ProbeOutcome::Rejected(if pending.timed_out {
                ProbeRejection::DeadlineExceeded
            } else {
                ProbeRejection::StaleGeneration
            });
        }
        if gpu != token.gpu
            || gpu_generation != token.gpu_generation
            || record_generation != Some(token.gpu_generation)
        {
            return ProbeOutcome::Rejected(ProbeRejection::StaleGeneration);
        }
        if self.now_ns > pending.deadline_ns {
            pending.active = false;
            pending.timed_out = true;
            if let Some(worker) = self.workers.get_mut(&token.worker_generation) {
                worker.state = WorkerState::Isolated;
            }
            return ProbeOutcome::Rejected(ProbeRejection::DeadlineExceeded);
        }
        pending.active = false;
        // A Worker is ready only when one proof exercised every capability it
        // reports: fence, a non-empty format/sync set and a real size bound.
        let any_complete = result
            .proofs
            .iter()
            .any(|proof| proof_defect(proof).is_none());
        let defect = if any_complete {
            None
        } else if let Some(proof) = result.proofs.first() {
            Some(proof_defect(proof).unwrap_or("proof"))
        } else {
            Some("proof")
        };
        let outcome = match defect {
            None => {
                let worker = self
                    .workers
                    .get_mut(&token.worker_generation)
                    .expect("probe owns a worker record");
                worker.result = result;
                worker.state = WorkerState::Ready;
                if let Some(record) = self.gpus.get_mut(&gpu) {
                    record.current_worker = Some(token.worker_generation);
                    record.sealed = false;
                }
                self.probe_diagnostics.remove(&gpu);
                ProbeOutcome::Accepted {
                    worker_generation: token.worker_generation,
                }
            }
            Some(defect) => {
                let reason = if result.proofs.is_empty() {
                    "worker probe closed: no capability proof".to_string()
                } else {
                    format!("worker probe closed: incomplete {defect} evidence")
                };
                self.probe_diagnostics.insert(gpu, reason);
                if let Some(worker) = self.workers.get_mut(&token.worker_generation) {
                    worker.result = result;
                    worker.state = WorkerState::Failed;
                }
                ProbeOutcome::Failed {
                    worker_generation: token.worker_generation,
                }
            }
        };
        self.refresh_capabilities();
        outcome
    }

    /// Why the latest Worker probe stayed closed, if it did. The reason names
    /// the missing evidence stage so a deployment can diagnose it.
    pub fn probe_diagnostic(&self, gpu: GpuId) -> Option<&str> {
        self.probe_diagnostics.get(&gpu).map(String::as_str)
    }

    pub fn clear_software_evidence(&mut self, domain: DomainId) {
        self.software_evidence.remove(&domain);
        self.software.remove(&domain);
        self.refresh_capabilities();
    }

    /// Seal the software Worker generation that actually exited: its evidence,
    /// read ticket generation and ordinary input route are closed before the
    /// next probe is attempted.
    pub fn software_worker_exited(&mut self, worker_generation: u64) -> Vec<DomainId> {
        let mut affected = Vec::new();
        for (domain, record) in self.software.iter_mut() {
            if record.worker_generation == worker_generation {
                record.state = WorkerState::Stopped;
                self.software_evidence.remove(domain);
                self.input_open.insert(*domain, false);
                affected.push(*domain);
            }
        }
        self.refresh_capabilities();
        affected
    }

    pub fn software_worker_generation(&self, domain: DomainId) -> Option<u64> {
        self.software
            .get(&domain)
            .filter(|record| record.state == WorkerState::Ready)
            .map(|record| record.worker_generation)
    }

    /// Seal a Worker generation. A terminated group counts as sealed; an
    /// unproven exit is tracked as isolated so no new work is handed to it.
    pub fn seal_worker(&mut self, worker_generation: u64, terminated: bool) {
        let Some(worker) = self.workers.get_mut(&worker_generation) else {
            return;
        };
        if worker.state == WorkerState::Ready {
            worker.state = if terminated {
                WorkerState::Stopped
            } else {
                WorkerState::Isolated
            };
        }
        let mut detached_gpu = None;
        if let Some(gpu) = worker.gpu {
            if let Some(record) = self.gpus.get_mut(&gpu) {
                if record.current_worker == Some(worker_generation) {
                    record.current_worker = None;
                    record.sealed = true;
                    detached_gpu = Some(gpu);
                }
            }
        }
        if let Some(gpu) = detached_gpu {
            self.invalidate_gpu_capabilities(gpu);
        }
    }

    /// A Worker exit seals the affected GPU and closes ordinary input for the
    /// Domains bound to it. Other GPUs keep their Worker generation.
    pub fn worker_exited(&mut self, worker_generation: u64) -> Vec<DomainId> {
        let gpu = self
            .workers
            .get(&worker_generation)
            .and_then(|worker| worker.gpu);
        self.seal_worker(worker_generation, true);
        let Some(gpu) = gpu else {
            return Vec::new();
        };
        let affected: Vec<DomainId> = self
            .bindings
            .values()
            .filter(|binding| binding.gpus.contains(&gpu))
            .map(|binding| binding.domain)
            .collect();
        for domain in &affected {
            self.input_open.insert(*domain, false);
            self.failed_bindings.insert(*domain, FailedBinding { gpu });
        }
        affected
    }

    /// GPU reset: the device generation changes, the old Worker is sealed,
    /// and the affected Domains keep their binding quota accounting.
    pub fn reset_gpu(&mut self, gpu: GpuId) -> Result<Vec<DomainId>, ProbeError> {
        let detached = {
            let record = self.gpus.get_mut(&gpu).ok_or(ProbeError::UnknownGpu)?;
            record.gpu_generation += 1;
            let detached = record.current_worker.take();
            if let Some(generation) = detached {
                if let Some(worker) = self.workers.get_mut(&generation) {
                    worker.state = WorkerState::Isolated;
                }
            }
            record.sealed = true;
            detached.is_some()
        };
        if detached {
            self.invalidate_gpu_capabilities(gpu);
        }
        let affected: Vec<DomainId> = self
            .bindings
            .values()
            .filter(|binding| binding.gpus.contains(&gpu))
            .map(|binding| binding.domain)
            .collect();
        for domain in &affected {
            self.input_open.insert(*domain, false);
            self.failed_bindings.insert(*domain, FailedBinding { gpu });
        }
        self.refresh_capabilities();
        Ok(affected)
    }

    pub fn detach_output(&mut self, gpu: GpuId, output: OutputId) -> bool {
        self.gpus
            .get_mut(&gpu)
            .is_some_and(|record| record.grant.outputs.remove(&output))
    }

    pub fn attach_output(&mut self, gpu: GpuId, output: OutputId) {
        if let Some(record) = self.gpus.get_mut(&gpu) {
            record.grant.outputs.insert(output);
        }
    }

    /// Whole-card removal or revocation. The schedulable set drops at once,
    /// the device generation advances and the Worker is sealed; other GPUs
    /// keep their generations.
    pub fn remove_device(&mut self, gpu: GpuId) -> Result<Vec<DomainId>, ProbeError> {
        {
            let record = self.gpus.get_mut(&gpu).ok_or(ProbeError::UnknownGpu)?;
            record.gpu_generation += 1;
            record.grant.render_capable = false;
            if let Some(generation) = record.current_worker.take() {
                if let Some(worker) = self.workers.get_mut(&generation) {
                    worker.state = WorkerState::Isolated;
                }
            }
            record.sealed = true;
            record.grant.outputs.clear();
        }
        self.invalidate_gpu_capabilities(gpu);
        self.capability_history
            .retain(|_, (_, source, _)| *source != Some(gpu));
        let affected: Vec<DomainId> = self
            .bindings
            .values()
            .filter(|binding| binding.gpus.contains(&gpu))
            .map(|binding| binding.domain)
            .collect();
        for domain in &affected {
            self.input_open.insert(*domain, false);
            self.failed_bindings.insert(*domain, FailedBinding { gpu });
        }
        self.refresh_capabilities();
        Ok(affected)
    }

    /// Re-grant a removed card. It stays out of the schedulable set until a
    /// fresh probe succeeds.
    pub fn regrant_device(&mut self, grant: DeviceGrant) -> Result<(), GrantError> {
        if let Some(record) = self.gpus.get_mut(&grant.gpu) {
            record.grant = grant;
            record.sealed = true;
            self.by_identity
                .insert(record.grant.physical_identity.clone(), record.grant.gpu);
            self.refresh_capabilities();
        }
        Ok(())
    }

    pub fn seal_current_worker(&mut self, gpu: GpuId) -> bool {
        let Some(generation) = self.gpus.get(&gpu).and_then(|record| record.current_worker) else {
            return false;
        };
        self.seal_worker(generation, false);
        true
    }

    /// Topology change reselects the execution topology and always needs a
    /// new probe process (hence a new Worker generation).
    pub fn reselect_topology(&mut self, gpu: GpuId) -> Result<u64, ProbeError> {
        let detached = {
            let record = self.gpus.get_mut(&gpu).ok_or(ProbeError::UnknownGpu)?;
            let detached = record.current_worker.take();
            if let Some(generation) = detached {
                if let Some(worker) = self.workers.get_mut(&generation) {
                    worker.state = WorkerState::Stopped;
                }
            }
            record.sealed = true;
            detached.is_some()
        };
        self.topology_generation += 1;
        if detached {
            self.invalidate_gpu_capabilities(gpu);
        }
        self.refresh_capabilities();
        Ok(self.topology_generation)
    }

    pub fn bind_domain(
        &mut self,
        domain: DomainId,
        seat: SeatId,
        gpus: &[GpuId],
    ) -> Result<&DomainBinding, BindError> {
        if gpus.is_empty() && !self.software_evidence.contains_key(&domain) {
            return Err(BindError::NoGpu);
        }
        for gpu in gpus {
            let record = self.gpus.get(gpu).ok_or(BindError::UnknownGpu)?;
            if !record.grant.render_capable {
                return Err(BindError::DisplayOnlyGpu);
            }
            if record.current_worker.is_none() {
                return Err(BindError::GpuNotReady);
            }
        }
        let generation = self
            .bindings
            .get(&domain)
            .map_or(1, |binding| binding.generation + 1);
        self.bindings.insert(
            domain,
            DomainBinding {
                domain,
                seat,
                generation,
                gpus: gpus.iter().copied().collect(),
            },
        );
        self.quotas
            .entry((domain, generation))
            .or_insert(self.quota_limit);
        self.input_open.insert(domain, true);
        Ok(self
            .bindings
            .get(&domain)
            .expect("binding was just inserted"))
    }

    pub fn binding(&self, domain: DomainId) -> Option<&DomainBinding> {
        self.bindings.get(&domain)
    }

    pub fn domains_on_gpu(&self, gpu: GpuId) -> BTreeSet<DomainId> {
        self.bindings
            .values()
            .filter(|binding| binding.gpus.contains(&gpu))
            .map(|binding| binding.domain)
            .collect()
    }

    pub fn input_open(&self, domain: DomainId) -> bool {
        self.input_open.get(&domain).copied().unwrap_or(false)
    }

    /// Atomically charge one rebuild for a failed Domain binding before a
    /// replacement process is created. A Domain with several outputs or APIs
    /// is charged once; a launch that fails never refunds.
    pub fn charge_rebuild(&mut self, domain: DomainId) -> Result<RebuildOutcome, RebuildError> {
        let binding = self
            .bindings
            .get(&domain)
            .ok_or(RebuildError::UnknownDomain)?;
        if !self.failed_bindings.contains_key(&domain) {
            return Err(RebuildError::NoFailedBinding);
        }
        let key = (domain, binding.generation);
        let remaining = self
            .quotas
            .get_mut(&key)
            .ok_or(RebuildError::UnknownDomain)?;
        if *remaining == 0 {
            return Ok(RebuildOutcome::QuotaExhausted);
        }
        *remaining -= 1;
        Ok(RebuildOutcome::Allowed {
            remaining: *remaining,
        })
    }

    pub fn remaining_quota(&self, domain: DomainId) -> Option<u32> {
        let binding = self.bindings.get(&domain)?;
        self.quotas.get(&(domain, binding.generation)).copied()
    }

    /// Start a replacement probe for a failed Domain binding. The caller must
    /// have sealed the old Worker; the quota charge is atomic and is not
    /// refunded when the probe fails.
    pub fn begin_rebuild_probe(
        &mut self,
        domain: DomainId,
        timeout_ns: u64,
    ) -> Result<ProbeToken, RebuildError> {
        let failed_gpu = self
            .failed_bindings
            .get(&domain)
            .map(|failed| failed.gpu)
            .ok_or(RebuildError::NoFailedBinding)?;
        match self.charge_rebuild(domain)? {
            RebuildOutcome::Allowed { .. } => {}
            RebuildOutcome::QuotaExhausted => return Err(RebuildError::QuotaExhausted),
        }
        match self.begin_probe(failed_gpu, timeout_ns) {
            Ok(token) => Ok(token),
            Err(ProbeError::OldWorkerActive) => Err(RebuildError::OldWorkerActive),
            Err(_) => Err(RebuildError::LaunchFailed),
        }
    }

    pub fn clear_failed_binding(&mut self, domain: DomainId) {
        self.failed_bindings.remove(&domain);
    }

    pub fn register_resource(&mut self, resource: u64, owner: DomainId) {
        self.resource_owners.insert(resource, owner);
    }

    /// A task may only reference a resource granted to its own Domain. A
    /// shared Worker process never widens that grant.
    pub fn resource_grant_valid(&self, domain: DomainId, resource: u64) -> bool {
        self.resource_owners.get(&resource) == Some(&domain)
    }

    /// A hardware task ticket is usable only while its Worker, device and
    /// topology generations are current and the Domain still binds that GPU.
    pub fn ticket_current(
        &self,
        domain: DomainId,
        worker_generation: u64,
        gpu_generation: u64,
        topology_generation: u64,
    ) -> bool {
        let Some(binding) = self.bindings.get(&domain) else {
            return false;
        };
        if topology_generation != self.topology_generation {
            return false;
        }
        let Some(worker) = self.workers.get(&worker_generation) else {
            return false;
        };
        let Some(gpu) = worker.gpu else {
            return false;
        };
        binding.gpus.contains(&gpu)
            && worker.state == WorkerState::Ready
            && worker.gpu_generation == Some(gpu_generation)
            && self
                .gpus
                .get(&gpu)
                .is_some_and(|record| record.gpu_generation == gpu_generation)
    }

    pub fn software_ticket_current(&self, domain: DomainId, worker_generation: u64) -> bool {
        self.bindings.contains_key(&domain)
            && self.software.get(&domain).is_some_and(|record| {
                record.state == WorkerState::Ready && record.worker_generation == worker_generation
            })
    }

    pub fn revoke_domain(&mut self, domain: DomainId) {
        self.input_open.insert(domain, false);
        self.resource_owners.retain(|_, owner| *owner != domain);
        self.bindings.remove(&domain);
        self.software.remove(&domain);
        self.software_evidence.remove(&domain);
        self.refresh_capabilities();
    }

    pub fn ensure_trusted_key(&mut self, key: TrustedQuotaKey) -> &mut TrustedQuotaEntry {
        self.trusted_quotas
            .entry(key)
            .or_insert(TrustedQuotaEntry::Initialized {
                remaining: self.trusted_limit,
                exhausted: false,
            })
    }

    pub fn record_missing_trusted_ledger(&mut self, key: TrustedQuotaKey) {
        self.trusted_quotas
            .insert(key, TrustedQuotaEntry::MissingLedger);
    }

    /// Consume one trusted rebuild attempt. View refresh, lock/unlock, Seat
    /// reopen or daemon restart never re-initialize an existing key.
    pub fn consume_trusted(&mut self, key: &TrustedQuotaKey) -> Result<u32, TrustedQuotaError> {
        match self.trusted_quotas.get_mut(key) {
            Some(TrustedQuotaEntry::Initialized {
                remaining,
                exhausted,
            }) => {
                if *exhausted || *remaining == 0 {
                    *exhausted = true;
                    return Err(TrustedQuotaError::Exhausted);
                }
                *remaining -= 1;
                if *remaining == 0 {
                    *exhausted = true;
                }
                Ok(*remaining)
            }
            Some(TrustedQuotaEntry::MissingLedger) | None => Err(TrustedQuotaError::MissingLedger),
        }
    }

    pub fn trusted_entry(&self, key: &TrustedQuotaKey) -> Option<&TrustedQuotaEntry> {
        self.trusted_quotas.get(key)
    }

    /// Operator-obstruction record: only an explicit recorded obstruction
    /// after proven isolation reopens the same persistent key.
    pub fn clear_trusted_obstruction(&mut self, key: &TrustedQuotaKey, remaining: u32) {
        self.trusted_quotas.insert(
            key.clone(),
            TrustedQuotaEntry::Initialized {
                remaining,
                exhausted: remaining == 0,
            },
        );
    }

    /// System-side selection for one target and preference. A Domain only
    /// considers GPUs it is bound to; explicit API requests never switch API.
    pub fn select_target(
        &self,
        domain: DomainId,
        requirement: &TargetRequirement,
        preference: ApiPreference,
    ) -> TargetSelection {
        let Some(binding) = self.bindings.get(&domain) else {
            return TargetSelection::Disabled;
        };
        let mut last_failure: Option<RequirementFailure> = None;
        let mut saw_candidate = false;
        let api_order: Vec<RenderApi> = match preference {
            ApiPreference::Explicit(RenderApi::Software) => Vec::new(),
            ApiPreference::Explicit(api) => vec![api],
            ApiPreference::Auto => AUTO_ORDER.to_vec(),
        };
        // C-94 orders equally qualified hardware candidates by API priority
        // across the whole bound GPU set, not by GPU enumeration order.
        for api in api_order {
            for gpu in &binding.gpus {
                let Some(record) = self.gpus.get(gpu) else {
                    continue;
                };
                let Some(worker) = record
                    .current_worker
                    .and_then(|generation| self.workers.get(&generation))
                    .filter(|worker| worker.state == WorkerState::Ready)
                else {
                    continue;
                };
                let Some(proof) = worker.result.proofs.iter().find(|proof| proof.api == api) else {
                    continue;
                };
                saw_candidate = true;
                match proof.check(requirement) {
                    Ok(()) => {
                        return TargetSelection::Hardware {
                            gpu: *gpu,
                            api: proof.api,
                        }
                    }
                    Err(failure) => last_failure = Some(failure),
                }
            }
        }
        let software_proven = self.software_worker_generation(domain).is_some()
            && self
                .software_evidence
                .get(&domain)
                .is_some_and(|proof| proof.check(requirement).is_ok());
        match preference {
            ApiPreference::Explicit(RenderApi::Software) => {
                if software_proven {
                    TargetSelection::Software {
                        api: RenderApi::Software,
                    }
                } else {
                    TargetSelection::Unavailable(
                        last_failure.unwrap_or(RequirementFailure::NoReadyGpu),
                    )
                }
            }
            ApiPreference::Explicit(_) => {
                TargetSelection::Unavailable(last_failure.unwrap_or(RequirementFailure::NoReadyGpu))
            }
            ApiPreference::Auto => {
                // C-94: software only when no qualified hardware candidate
                // exists for this Domain/output target.
                if software_proven {
                    return TargetSelection::Software {
                        api: RenderApi::Software,
                    };
                }
                if !saw_candidate {
                    return TargetSelection::Disabled;
                }
                match last_failure {
                    Some(RequirementFailure::MissingFence) | None => TargetSelection::Disabled,
                    Some(failure) => TargetSelection::Unavailable(failure),
                }
            }
        }
    }

    pub fn capability_revision(&self) -> u64 {
        self.capability_revision
    }

    pub fn capability_entry(&self, key: &CapabilityKey) -> Option<&CapabilityEntry> {
        self.capabilities.get(key)
    }

    /// Stable per-Domain capability view with no backend, driver, device id,
    /// Worker generation or other Domain binding.
    pub fn domain_capability_view(&self, domain: DomainId) -> DomainCapabilityView {
        let mut targets: BTreeMap<String, TargetCell> = BTreeMap::new();
        let Some(binding) = self.bindings.get(&domain) else {
            return DomainCapabilityView {
                revision: self.capability_revision,
                targets,
            };
        };
        for entry in self.capabilities.values() {
            if entry.source.is_some_and(|gpu| !binding.gpus.contains(&gpu)) {
                continue;
            }
            if entry.key.api == RenderApi::Software
                && self.software_worker_generation(domain).is_none()
            {
                continue;
            }
            let cell = TargetCell {
                capability_generation: entry.generation,
                ready: entry.state.is_ok(),
                api: entry.state.as_ref().ok().map(|api| api.label().to_string()),
                failure: entry.state.as_ref().err().map(|failure| {
                    match failure {
                        RequirementFailure::MissingFence => "missing_fence",
                        RequirementFailure::MissingFormat => "missing_format",
                        RequirementFailure::MissingModifier => "missing_modifier",
                        RequirementFailure::MissingSync => "missing_sync",
                        RequirementFailure::TooLarge => "too_large",
                        RequirementFailure::MissingEffect => "missing_effect",
                        RequirementFailure::NoReadyGpu => "no_ready_gpu",
                        RequirementFailure::ProbeFailed => "probe_failed",
                        RequirementFailure::ProbeTimeout => "probe_timeout",
                    }
                    .to_string()
                }),
            };
            match targets.get(&entry.key.target) {
                Some(existing) if existing.ready || !cell.ready => continue,
                _ => {}
            }
            targets.insert(entry.key.target.clone(), cell);
        }
        DomainCapabilityView {
            revision: self.capability_revision,
            targets,
        }
    }

    fn refresh_capabilities(&mut self) {
        let mut next: BTreeMap<
            CapabilityKey,
            (Result<RenderApi, RequirementFailure>, Option<GpuId>),
        > = BTreeMap::new();
        let mut ready_gpus: BTreeSet<GpuId> = BTreeSet::new();
        for (gpu, record) in &self.gpus {
            if !record.grant.render_capable {
                continue;
            }
            let Some(worker) = record
                .current_worker
                .and_then(|generation| self.workers.get(&generation))
                .filter(|worker| worker.state == WorkerState::Ready)
            else {
                continue;
            };
            ready_gpus.insert(*gpu);
            for proof in &worker.result.proofs {
                for format in &proof.formats {
                    for &sync_type in &proof.sync_types {
                        let effects: Vec<Option<String>> = if proof.effects.is_empty() {
                            vec![None]
                        } else {
                            proof
                                .effects
                                .iter()
                                .map(|effect| Some(effect.clone()))
                                .chain(std::iter::once(None))
                                .collect()
                        };
                        for effect in effects {
                            let key = CapabilityKey {
                                target: format!("{}x{}", proof.max_width, proof.max_height),
                                api: proof.api,
                                format: *format,
                                sync_type,
                                width: proof.max_width,
                                height: proof.max_height,
                                effect,
                            };
                            next.entry(key).or_insert((Ok(proof.api), Some(*gpu)));
                        }
                    }
                }
            }
        }
        let software_domains: Vec<DomainId> = self
            .software
            .iter()
            .filter(|(domain, record)| {
                record.state == WorkerState::Ready && self.software_evidence.contains_key(domain)
            })
            .map(|(domain, _)| *domain)
            .collect();
        for domain in software_domains {
            let Some(proof) = self.software_evidence.get(&domain) else {
                continue;
            };
            for format in &proof.formats {
                for &sync_type in &proof.sync_types {
                    let effects: Vec<Option<String>> = if proof.effects.is_empty() {
                        vec![None]
                    } else {
                        proof
                            .effects
                            .iter()
                            .map(|effect| Some(effect.clone()))
                            .chain(std::iter::once(None))
                            .collect()
                    };
                    for effect in effects {
                        let key = CapabilityKey {
                            target: format!("{}x{}", proof.max_width, proof.max_height),
                            api: proof.api,
                            format: *format,
                            sync_type,
                            width: proof.max_width,
                            height: proof.max_height,
                            effect,
                        };
                        next.entry(key).or_insert((Ok(proof.api), None));
                    }
                }
            }
        }
        let mut current = BTreeMap::new();
        for (key, (state, source)) in &next {
            let generation = match self.capability_history.get(key) {
                Some((known_state, known_source, generation))
                    if known_state == state && known_source == source =>
                {
                    *generation
                }
                _ => {
                    let generation = self.next_capability_generation;
                    self.next_capability_generation += 1;
                    self.capability_history
                        .insert(key.clone(), (*state, *source, generation));
                    generation
                }
            };
            current.insert(
                key.clone(),
                CapabilityEntry {
                    key: key.clone(),
                    generation,
                    state: *state,
                    source: *source,
                },
            );
        }
        let dropped: Vec<CapabilityKey> = next
            .keys()
            .filter(|key| !self.capabilities.contains_key(*key))
            .cloned()
            .collect();
        let changed = current != self.capabilities || !dropped.is_empty();
        self.capabilities = current;
        let stale_history: Vec<CapabilityKey> = self
            .capability_history
            .iter()
            .filter(|(key, (_, source, _))| {
                !next.contains_key(*key) && source.is_some_and(|gpu| ready_gpus.contains(&gpu))
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in stale_history {
            self.capability_history.remove(&key);
        }
        if changed {
            self.capability_revision += 1;
        }
    }

    /// Withdraw the live cells of one GPU while keeping its last published
    /// generations, so an unchanged combination keeps its generation after
    /// the replacement Worker is probed.
    fn invalidate_gpu_capabilities(&mut self, gpu: GpuId) {
        let before = self.capabilities.len();
        self.capabilities
            .retain(|_, entry| entry.source != Some(gpu));
        if self.capabilities.len() != before {
            self.capability_revision += 1;
        }
    }
}

impl std::fmt::Debug for GpuPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpuPool")
            .field("gpus", &self.gpus.keys().collect::<Vec<_>>())
            .field("workers", &self.workers.len())
            .field("bindings", &self.bindings.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOURCC: u32 = 0x3432_5258;

    fn format() -> FormatSupport {
        FormatSupport {
            fourcc: FOURCC,
            modifier: 0,
        }
    }

    fn other_format() -> FormatSupport {
        FormatSupport {
            fourcc: FOURCC + 1,
            modifier: 0,
        }
    }

    fn api_proof(api: RenderApi) -> ApiProof {
        ApiProof {
            api,
            fence_proven: true,
            acquire_proven: true,
            release_proven: true,
            formats: vec![format()],
            sync_types: vec![1],
            max_width: 8192,
            max_height: 8192,
            effects: vec!["blur".to_string()],
        }
    }

    fn proof_with(
        api: RenderApi,
        fence_proven: bool,
        max_width: u32,
        formats: Vec<FormatSupport>,
    ) -> ApiProof {
        ApiProof {
            api,
            fence_proven,
            acquire_proven: true,
            release_proven: true,
            formats,
            sync_types: vec![1],
            max_width,
            max_height: max_width,
            effects: vec!["blur".to_string()],
        }
    }

    fn probe_result(proofs: Vec<ApiProof>) -> ProbeResult {
        ProbeResult {
            proofs,
            software: None,
        }
    }

    fn grant(
        gpu: GpuId,
        identity: &str,
        drm_dev: u64,
        render_capable: bool,
        has_output: bool,
        nodes: &[&str],
        outputs: &[OutputId],
    ) -> DeviceGrant {
        DeviceGrant {
            gpu,
            physical_identity: identity.to_string(),
            drm_dev,
            render_nodes: nodes
                .iter()
                .map(|name| RenderNode {
                    node_name: (*name).to_string(),
                    dev_id: drm_dev,
                })
                .collect(),
            render_capable,
            has_output,
            outputs: outputs.iter().copied().collect(),
            authorization_deadline_ns: None,
        }
    }

    fn requirement(format: FormatSupport, sync_type: u16) -> TargetRequirement {
        TargetRequirement {
            target: "primary".to_string(),
            format,
            sync_type,
            width: 1920,
            height: 1080,
            effect: None,
        }
    }

    fn probe_ready(pool: &mut GpuPool, gpu: GpuId, proofs: Vec<ApiProof>) -> u64 {
        let token = pool.begin_probe(gpu, 1_000).expect("probe starts");
        match pool.finish_probe(token, probe_result(proofs)) {
            ProbeOutcome::Accepted { worker_generation } => worker_generation,
            other => panic!("probe was not accepted: {other:?}"),
        }
    }

    fn replace_worker(pool: &mut GpuPool, gpu: GpuId, proofs: Vec<ApiProof>) -> u64 {
        if let Some(generation) = pool.hardware_worker_generations().get(&gpu).copied() {
            pool.seal_worker(generation, true);
        }
        probe_ready(pool, gpu, proofs)
    }

    fn ready_gpu(pool: &mut GpuPool, gpu: GpuId, identity: &str, outputs: &[OutputId]) {
        pool.grant_device(grant(
            gpu,
            identity,
            100 + gpu,
            true,
            !outputs.is_empty(),
            &[&format!("renderD{}", 128 + gpu)],
            outputs,
        ))
        .expect("grant is accepted");
        probe_ready(pool, gpu, vec![api_proof(RenderApi::Gl)]);
    }

    #[test]
    fn auto_selection_prefers_proven_api_and_never_switches_explicit_api() {
        let mut pool = GpuPool::new(2, 1);
        let mut bad = grant(1, "A", 101, true, false, &["renderD128"], &[]);
        assert!(pool.grant_device(bad.clone()).is_ok());
        bad.render_nodes[0].dev_id = 999;
        assert_eq!(
            pool.grant_device(bad),
            Err(GrantError::UnauthorizedRenderNode)
        );
        assert!(pool
            .grant_device(grant(1, "A", 101, true, false, &["renderD129"], &[]))
            .is_ok());
        let mut broken = api_proof(RenderApi::Vulkan);
        broken.fence_proven = false;
        probe_ready(
            &mut pool,
            1,
            vec![broken, api_proof(RenderApi::Gl), api_proof(RenderApi::Gles)],
        );
        assert_eq!(pool.hardware_worker_count(), 1);
        pool.bind_domain(1, 1, &[1]).expect("domain binds");
        let req = requirement(format(), 1);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Hardware {
                gpu: 1,
                api: RenderApi::Gl
            }
        );
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Explicit(RenderApi::Vulkan)),
            TargetSelection::Unavailable(RequirementFailure::MissingFence)
        );
        replace_worker(&mut pool, 1, vec![api_proof(RenderApi::Gles)]);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Hardware {
                gpu: 1,
                api: RenderApi::Gles
            }
        );
        replace_worker(
            &mut pool,
            1,
            vec![proof_with(RenderApi::Gl, true, 8192, vec![other_format()])],
        );
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Unavailable(RequirementFailure::MissingFormat)
        );
        pool.set_software_evidence_at(1, api_proof(RenderApi::Software), 200);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Software {
                api: RenderApi::Software
            }
        );
        assert_eq!(pool.hardware_worker_count(), 1);
        assert_eq!(pool.worker_count(WorkerKind::Software), 1);
        pool.clear_software_evidence(1);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Explicit(RenderApi::Gl)),
            TargetSelection::Unavailable(RequirementFailure::MissingFormat)
        );
        let worker = pool.hardware_worker_generations()[&1];
        pool.worker_exited(worker);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Disabled
        );
    }

    #[test]
    fn auto_selection_orders_api_priority_before_gpu_enumeration() {
        let mut pool = GpuPool::new(2, 1);
        ready_gpu(&mut pool, 1, "A", &[10]);
        pool.grant_device(grant(2, "B", 102, true, true, &["renderD130"], &[10]))
            .expect("second grant");
        probe_ready(
            &mut pool,
            2,
            vec![api_proof(RenderApi::Vulkan), api_proof(RenderApi::Gl)],
        );
        pool.bind_domain(1, 1, &[1, 2]).expect("domain binds");
        let req = requirement(format(), 1);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Hardware {
                gpu: 2,
                api: RenderApi::Vulkan
            }
        );
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Explicit(RenderApi::Gl)),
            TargetSelection::Hardware {
                gpu: 1,
                api: RenderApi::Gl
            }
        );
        pool.set_software_evidence_at(1, api_proof(RenderApi::Software), 200);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Hardware {
                gpu: 2,
                api: RenderApi::Vulkan
            }
        );
    }

    #[test]
    fn incomplete_probe_evidence_keeps_worker_closed_with_stage_diagnostic() {
        let mut pool = GpuPool::new(1, 1);
        pool.grant_device(grant(1, "A", 101, true, true, &["renderD128"], &[10]))
            .unwrap();
        let token = pool.begin_probe(1, 100).expect("probe starts");
        assert_eq!(
            pool.finish_probe(
                token,
                probe_result(vec![proof_with(RenderApi::Gl, true, 8192, Vec::new())])
            ),
            ProbeOutcome::Failed {
                worker_generation: token.worker_generation
            }
        );
        assert_eq!(pool.schedulable_gpus(), BTreeSet::new());
        assert_eq!(
            pool.probe_diagnostic(1),
            Some("worker probe closed: incomplete formats evidence")
        );
        let token = pool.begin_probe(1, 100).expect("probe restarts");
        let mut no_sync = api_proof(RenderApi::Gl);
        no_sync.sync_types.clear();
        assert_eq!(
            pool.finish_probe(token, probe_result(vec![no_sync])),
            ProbeOutcome::Failed {
                worker_generation: token.worker_generation
            }
        );
        assert_eq!(
            pool.probe_diagnostic(1),
            Some("worker probe closed: incomplete sync evidence")
        );
        let token = pool.begin_probe(1, 100).expect("probe restarts");
        let mut no_acquire = api_proof(RenderApi::Gl);
        no_acquire.acquire_proven = false;
        assert_eq!(
            pool.finish_probe(token, probe_result(vec![no_acquire])),
            ProbeOutcome::Failed {
                worker_generation: token.worker_generation
            }
        );
        assert_eq!(
            pool.probe_diagnostic(1),
            Some("worker probe closed: incomplete acquire evidence")
        );
        let token = pool.begin_probe(1, 100).expect("probe restarts");
        let mut no_release = api_proof(RenderApi::Gl);
        no_release.release_proven = false;
        assert_eq!(
            pool.finish_probe(token, probe_result(vec![no_release])),
            ProbeOutcome::Failed {
                worker_generation: token.worker_generation
            }
        );
        assert_eq!(
            pool.probe_diagnostic(1),
            Some("worker probe closed: incomplete release evidence")
        );
        let token = pool.begin_probe(1, 100).expect("probe restarts");
        assert_eq!(
            pool.finish_probe(token, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Accepted {
                worker_generation: token.worker_generation
            }
        );
        assert_eq!(pool.probe_diagnostic(1), None);
    }

    #[test]
    fn timed_out_and_late_probes_are_isolated_without_blocking_healthy_cards() {
        let mut pool = GpuPool::new(2, 1);
        for gpu in 1..=3 {
            pool.grant_device(grant(
                gpu,
                match gpu {
                    1 => "A",
                    2 => "B",
                    _ => "C",
                },
                100 + gpu,
                true,
                true,
                &[&format!("renderD{}", 128 + gpu)],
                &[gpu],
            ))
            .expect("grant is accepted");
        }
        let a = probe_ready(&mut pool, 1, vec![api_proof(RenderApi::Gl)]);
        let token_b = pool.begin_probe(2, 100).expect("probe starts");
        let token_c = pool.begin_probe(3, 100).expect("probe starts");
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([1]));
        assert_eq!(
            pool.finish_probe(
                token_b,
                probe_result(vec![proof_with(RenderApi::Gl, false, 8192, vec![format()])])
            ),
            ProbeOutcome::Failed {
                worker_generation: token_b.worker_generation
            }
        );
        pool.set_now(150);
        let expired = pool.expire_probes();
        assert_eq!(expired, vec![token_c.worker_generation]);
        assert_eq!(
            pool.finish_probe(token_c, probe_result(vec![api_proof(RenderApi::Vulkan)])),
            ProbeOutcome::Rejected(ProbeRejection::DeadlineExceeded)
        );
        assert_eq!(
            pool.worker(token_c.worker_generation).unwrap().state,
            WorkerState::Isolated
        );
        assert_eq!(pool.hardware_worker_count(), 1);
        assert_eq!(pool.hardware_worker_generations(), BTreeMap::from([(1, a)]));
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([1]));
        assert_eq!(
            pool.finish_probe(token_c, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Rejected(ProbeRejection::DeadlineExceeded)
        );
    }

    #[test]
    fn software_fallback_requires_proof_and_display_only_cards_get_no_worker() {
        let mut pool = GpuPool::new(2, 1);
        let modifier_only = FormatSupport {
            fourcc: FOURCC,
            modifier: 7,
        };
        pool.grant_device(grant(1, "A", 101, true, true, &["renderD128"], &[10]))
            .unwrap();
        probe_ready(
            &mut pool,
            1,
            vec![proof_with(
                RenderApi::Vulkan,
                true,
                8192,
                vec![modifier_only],
            )],
        );
        pool.bind_domain(1, 1, &[1]).unwrap();
        let req = requirement(format(), 1);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Unavailable(RequirementFailure::MissingModifier)
        );
        pool.set_software_evidence_at(1, api_proof(RenderApi::Software), 200);
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Auto),
            TargetSelection::Software {
                api: RenderApi::Software
            }
        );
        assert_eq!(
            pool.select_target(1, &req, ApiPreference::Explicit(RenderApi::Vulkan)),
            TargetSelection::Unavailable(RequirementFailure::MissingModifier)
        );
        assert_eq!(pool.hardware_worker_count(), 1);
        pool.grant_device(grant(2, "B", 102, false, true, &[], &[20]))
            .unwrap();
        assert_eq!(pool.begin_probe(2, 100), Err(ProbeError::DisplayOnlyGpu));
        assert_eq!(pool.hardware_worker_count(), 1);
    }

    #[test]
    fn software_tier_publishes_its_own_capability_and_generation() {
        let mut pool = GpuPool::new(2, 1);
        pool.set_software_evidence_at(1, api_proof(RenderApi::Software), 100);
        pool.bind_domain(1, 1, &[]).unwrap();
        let view = pool.domain_capability_view(1);
        assert!(view
            .targets
            .values()
            .any(|cell| cell.ready && cell.api.as_deref() == Some("software")));
        let generation = pool.software_worker_generation(1).unwrap();
        pool.revoke_domain(1);
        assert_eq!(pool.software_worker_generation(1), None);
        assert!(
            pool.domain_capability_view(1).targets.is_empty(),
            "revoked domain sees no software capability"
        );
        pool.set_software_evidence_at(1, api_proof(RenderApi::Software), 101);
        assert!(pool.software_worker_generation(1).unwrap() > generation);
        assert!(pool.bind_domain(1, 1, &[]).is_ok());
    }

    #[test]
    fn one_worker_per_physical_gpu_shared_by_domains() {
        let mut pool = GpuPool::new(2, 1);
        pool.grant_device(grant(1, "A", 101, true, false, &["renderD128"], &[]))
            .unwrap();
        pool.grant_device(grant(1, "A", 101, true, false, &["renderD129"], &[]))
            .unwrap();
        let a = probe_ready(&mut pool, 1, vec![api_proof(RenderApi::Gl)]);
        assert_eq!(pool.hardware_worker_count(), 1);
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([1]));
        pool.grant_device(grant(2, "B", 102, true, false, &["renderD130"], &[]))
            .unwrap();
        let b = probe_ready(
            &mut pool,
            2,
            vec![api_proof(RenderApi::Vulkan), api_proof(RenderApi::Gles)],
        );
        assert_eq!(pool.hardware_worker_count(), 2);
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([1, 2]));
        pool.bind_domain(1, 1, &[1]).unwrap();
        pool.bind_domain(2, 1, &[1]).unwrap();
        pool.bind_domain(3, 2, &[1, 2]).unwrap();
        assert_eq!(pool.hardware_worker_count(), 2);
        assert_eq!(pool.domains_on_gpu(1), BTreeSet::from([1, 2, 3]));
        assert_eq!(pool.binding(3).unwrap().gpus, BTreeSet::from([1, 2]));
        assert!(pool.ticket_current(
            3,
            b,
            pool.gpu_generation(2).unwrap(),
            pool.topology_generation()
        ));
        assert!(pool.ticket_current(
            1,
            a,
            pool.gpu_generation(1).unwrap(),
            pool.topology_generation()
        ));
    }

    #[test]
    fn worker_exit_reset_topology_and_output_events_change_distinct_generations() {
        let mut pool = GpuPool::new(3, 1);
        ready_gpu(&mut pool, 1, "A", &[10]);
        ready_gpu(&mut pool, 2, "B", &[20]);
        let a = pool.hardware_worker_generations()[&1];
        let b = pool.hardware_worker_generations()[&2];
        let gpu_a = pool.gpu_generation(1).unwrap();
        let gpu_b = pool.gpu_generation(2).unwrap();
        let topology = pool.topology_generation();
        pool.bind_domain(1, 1, &[1]).unwrap();
        pool.bind_domain(2, 1, &[1]).unwrap();
        pool.bind_domain(3, 2, &[2]).unwrap();
        assert!(pool.ticket_current(1, a, gpu_a, topology));

        let affected = pool.worker_exited(a);
        assert_eq!(affected, vec![1, 2]);
        assert!(!pool.input_open(1));
        assert!(!pool.input_open(2));
        assert!(pool.input_open(3));
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([2]));
        assert_eq!(pool.hardware_worker_generations(), BTreeMap::from([(2, b)]));
        assert!(!pool.ticket_current(1, a, gpu_a, topology));
        assert_eq!(pool.gpu_generation(1), Some(gpu_a));
        assert_eq!(pool.gpu_generation(2), Some(gpu_b));
        assert_eq!(pool.topology_generation(), topology);

        let a2 = probe_ready(&mut pool, 1, vec![api_proof(RenderApi::Gl)]);
        assert!(a2 > a);
        assert!(pool.ticket_current(1, a2, gpu_a, topology));
        assert!(!pool.ticket_current(1, a, gpu_a, topology));

        assert!(pool.detach_output(2, 20));
        assert_eq!(pool.topology_generation(), topology);
        assert_eq!(pool.gpu_generation(2), Some(gpu_b));
        assert_eq!(pool.hardware_worker_generations()[&2], b);
        assert_eq!(pool.worker(b).unwrap().state, WorkerState::Ready);

        let affected = pool.reset_gpu(1).unwrap();
        assert_eq!(affected, vec![1, 2]);
        assert_eq!(pool.gpu_generation(1), Some(gpu_a + 1));
        assert_eq!(pool.gpu_generation(2), Some(gpu_b));
        assert_eq!(pool.topology_generation(), topology);
        assert!(!pool.ticket_current(1, a2, gpu_a, topology));
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([2]));

        let topology2 = pool.reselect_topology(1).unwrap();
        assert_eq!(topology2, topology + 1);
        assert_eq!(pool.gpu_generation(1), Some(gpu_a + 1));
        assert!(!pool.ticket_current(1, a2, gpu_a + 1, topology));
        let a3 = probe_ready(&mut pool, 1, vec![api_proof(RenderApi::Gl)]);
        let worker = pool.worker(a3).unwrap();
        assert_eq!(worker.topology_generation, topology2);
        assert_eq!(worker.gpu_generation, Some(gpu_a + 1));
        assert!(a3 > a2);
        assert!(pool.ticket_current(1, a3, gpu_a + 1, topology2));
        assert_eq!(pool.hardware_worker_generations()[&2], b);
    }

    #[test]
    fn device_removal_keeps_other_gpu_and_reinsert_needs_fresh_probe() {
        let mut pool = GpuPool::new(3, 1);
        ready_gpu(&mut pool, 1, "A", &[10]);
        ready_gpu(&mut pool, 2, "B", &[20]);
        let a = pool.hardware_worker_generations()[&1];
        let b = pool.hardware_worker_generations()[&2];
        let gpu_a = pool.gpu_generation(1).unwrap();
        let gpu_b = pool.gpu_generation(2).unwrap();
        let topology = pool.topology_generation();
        pool.bind_domain(1, 1, &[1]).unwrap();
        pool.bind_domain(2, 2, &[2]).unwrap();
        let affected = pool.remove_device(1).unwrap();
        assert_eq!(affected, vec![1]);
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([2]));
        assert_eq!(pool.hardware_worker_count(), 1);
        assert!(!pool.ticket_current(1, a, gpu_a, topology));
        assert_eq!(pool.hardware_worker_generations()[&2], b);
        assert_eq!(pool.gpu_generation(2), Some(gpu_b));
        assert_eq!(pool.gpu_generation(1), Some(gpu_a + 1));
        assert!(pool.domain_capability_view(1).targets.is_empty());
        assert!(!pool.domain_capability_view(2).targets.is_empty());
        pool.regrant_device(grant(1, "A", 101, true, true, &["renderD128"], &[10]))
            .unwrap();
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([2]));
        let a2 = probe_ready(&mut pool, 1, vec![api_proof(RenderApi::Gl)]);
        assert!(a2 > a);
        assert_eq!(pool.schedulable_gpus(), BTreeSet::from([1, 2]));
        assert!(pool.ticket_current(1, a2, gpu_a + 1, topology));
        assert!(!pool.ticket_current(1, a, gpu_a, topology));
    }

    #[test]
    fn rebuild_quota_is_charged_once_and_failed_launch_is_not_refunded() {
        let mut pool = GpuPool::new(1, 1);
        ready_gpu(&mut pool, 1, "A", &[10]);
        ready_gpu(&mut pool, 2, "B", &[20]);
        let a = pool.hardware_worker_generations()[&1];
        pool.bind_domain(1, 1, &[1]).unwrap();
        pool.bind_domain(2, 1, &[1]).unwrap();
        pool.bind_domain(3, 2, &[2]).unwrap();
        let affected = pool.worker_exited(a);
        assert_eq!(affected, vec![1, 2]);
        assert_eq!(pool.remaining_quota(1), Some(1));
        assert_eq!(pool.remaining_quota(2), Some(1));
        assert_eq!(pool.remaining_quota(3), Some(1));
        let token = pool
            .begin_rebuild_probe(1, 100)
            .expect("first rebuild is charged");
        assert_eq!(pool.remaining_quota(1), Some(0));
        assert_eq!(pool.remaining_quota(2), Some(1));
        let failed = pool.finish_probe(
            token,
            probe_result(vec![proof_with(RenderApi::Gl, false, 8192, vec![format()])]),
        );
        assert_eq!(
            failed,
            ProbeOutcome::Failed {
                worker_generation: token.worker_generation
            }
        );
        assert_eq!(pool.remaining_quota(1), Some(0));
        assert_eq!(
            pool.begin_rebuild_probe(1, 100),
            Err(RebuildError::QuotaExhausted)
        );
        let token2 = pool
            .begin_rebuild_probe(2, 100)
            .expect("other domain has its own quota");
        assert_eq!(pool.remaining_quota(2), Some(0));
        assert!(matches!(
            pool.finish_probe(token2, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Accepted { .. }
        ));
        assert_eq!(
            pool.begin_rebuild_probe(1, 100),
            Err(RebuildError::QuotaExhausted)
        );
        assert_eq!(pool.remaining_quota(3), Some(1));
        assert!(pool.input_open(3));
        pool.clear_failed_binding(2);
        assert_eq!(pool.charge_rebuild(2), Err(RebuildError::NoFailedBinding));
    }

    #[test]
    fn trusted_quota_is_persistent_and_missing_ledger_never_reinitializes() {
        let mut pool = GpuPool::new(1, 1);
        let key = TrustedQuotaKey {
            boot_id: 1,
            greeter_service_installation_id: 11,
            seat: 1,
            trusted_renderer: "trusted".to_string(),
        };
        pool.ensure_trusted_key(key.clone());
        assert_eq!(pool.consume_trusted(&key), Ok(0));
        assert_eq!(
            pool.consume_trusted(&key),
            Err(TrustedQuotaError::Exhausted)
        );
        pool.ensure_trusted_key(key.clone());
        assert_eq!(
            pool.consume_trusted(&key),
            Err(TrustedQuotaError::Exhausted)
        );
        let other_seat = TrustedQuotaKey {
            seat: 2,
            ..key.clone()
        };
        pool.ensure_trusted_key(other_seat.clone());
        assert_eq!(pool.consume_trusted(&other_seat), Ok(0));
        let missing = TrustedQuotaKey {
            seat: 3,
            ..key.clone()
        };
        pool.record_missing_trusted_ledger(missing.clone());
        assert_eq!(
            pool.consume_trusted(&missing),
            Err(TrustedQuotaError::MissingLedger)
        );
        pool.ensure_trusted_key(missing.clone());
        assert!(matches!(
            pool.trusted_entry(&missing),
            Some(TrustedQuotaEntry::MissingLedger)
        ));
        assert_eq!(
            pool.consume_trusted(&missing),
            Err(TrustedQuotaError::MissingLedger)
        );
        pool.clear_trusted_obstruction(&missing, 2);
        assert_eq!(pool.consume_trusted(&missing), Ok(1));
        assert_eq!(pool.consume_trusted(&missing), Ok(0));
        assert_eq!(
            pool.consume_trusted(&missing),
            Err(TrustedQuotaError::Exhausted)
        );
        let next_boot = TrustedQuotaKey {
            boot_id: 2,
            ..key.clone()
        };
        pool.ensure_trusted_key(next_boot.clone());
        assert_eq!(pool.consume_trusted(&next_boot), Ok(0));
    }

    #[test]
    fn capability_generations_change_only_for_affected_combinations() {
        let mut pool = GpuPool::new(2, 1);
        let format_a = FormatSupport {
            fourcc: FOURCC,
            modifier: 0,
        };
        let format_b = FormatSupport {
            fourcc: FOURCC,
            modifier: 4,
        };
        pool.grant_device(grant(777_001, "A", 101, true, false, &["renderD128"], &[]))
            .unwrap();
        probe_ready(
            &mut pool,
            777_001,
            vec![proof_with(
                RenderApi::Vulkan,
                true,
                8192,
                vec![format_a, format_b],
            )],
        );
        pool.grant_device(grant(777_002, "B", 102, true, false, &["renderD129"], &[]))
            .unwrap();
        probe_ready(
            &mut pool,
            777_002,
            vec![proof_with(RenderApi::Gl, true, 4096, vec![format_a])],
        );
        pool.bind_domain(1, 1, &[777_001]).unwrap();
        pool.bind_domain(2, 2, &[777_002]).unwrap();

        let key_a = CapabilityKey {
            target: "8192x8192".to_string(),
            api: RenderApi::Vulkan,
            format: format_a,
            sync_type: 1,
            width: 8192,
            height: 8192,
            effect: None,
        };
        let key_b = CapabilityKey {
            format: format_b,
            ..key_a.clone()
        };
        let gen_a = pool.capability_entry(&key_a).unwrap().generation;
        let gen_b = pool.capability_entry(&key_b).unwrap().generation;
        assert_ne!(gen_a, gen_b);
        let revision = pool.capability_revision();
        let view_domain_1 = pool.domain_capability_view(1);
        assert_eq!(view_domain_1.targets.len(), 1);
        assert!(view_domain_1.targets.contains_key("8192x8192"));
        assert!(!view_domain_1.targets.contains_key("4096x4096"));
        let json = serde_json::to_string(&view_domain_1).unwrap();
        assert!(!json.contains("777001"));
        assert!(!json.contains("worker"));
        assert!(json.contains("vulkan"));
        assert!(!json.contains("\"gl\""));
        assert!(!json.contains("other"));
        let view_domain_2 = pool.domain_capability_view(2);
        assert_eq!(view_domain_2.targets.len(), 1);
        assert!(view_domain_2.targets.contains_key("4096x4096"));

        replace_worker(
            &mut pool,
            777_001,
            vec![proof_with(RenderApi::Vulkan, true, 8192, vec![format_a])],
        );
        assert_eq!(pool.capability_entry(&key_a).unwrap().generation, gen_a);
        assert!(pool.capability_entry(&key_b).is_none());
        assert!(pool.capability_revision() > revision);
        assert_eq!(pool.capability_entry(&key_a).unwrap().source, Some(777_001));
    }

    #[test]
    fn revocation_and_shared_worker_scope_keep_other_domain_resources_and_input() {
        let mut pool = GpuPool::new(3, 1);
        ready_gpu(&mut pool, 1, "A", &[10]);
        ready_gpu(&mut pool, 2, "B", &[20]);
        let a = pool.hardware_worker_generations()[&1];
        let gpu_a = pool.gpu_generation(1).unwrap();
        let topology = pool.topology_generation();
        pool.bind_domain(1, 1, &[1]).unwrap();
        pool.bind_domain(2, 2, &[1, 2]).unwrap();
        pool.register_resource(1, 1);
        pool.register_resource(2, 2);
        assert!(!pool.resource_grant_valid(2, 1));
        assert!(pool.resource_grant_valid(1, 1));
        assert!(pool.resource_grant_valid(2, 2));
        pool.revoke_domain(1);
        assert!(!pool.input_open(1));
        assert!(!pool.resource_grant_valid(1, 1));
        assert!(!pool.ticket_current(1, a, gpu_a, topology));
        assert!(pool.resource_grant_valid(2, 2));
        assert!(pool.input_open(2));
        assert!(pool.ticket_current(2, a, gpu_a, topology));
        assert_eq!(pool.domains_on_gpu(1), BTreeSet::from([2]));
        let affected = pool.worker_exited(a);
        assert_eq!(affected, vec![2]);
        assert!(!pool.input_open(2));
        assert!(!pool.ticket_current(2, a, gpu_a, topology));
        assert!(!pool.software_ticket_current(2, 1));
    }

    #[test]
    fn probe_token_cannot_be_replayed_after_accept_or_gpu_reset() {
        let mut pool = GpuPool::new(2, 1);
        pool.grant_device(grant(1, "A", 101, true, false, &["renderD128"], &[]))
            .unwrap();
        let token = pool.begin_probe(1, 100).unwrap();
        assert!(matches!(
            pool.finish_probe(token, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Accepted { .. }
        ));
        assert_eq!(
            pool.finish_probe(token, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Rejected(ProbeRejection::StaleGeneration)
        );
        pool.reset_gpu(1).unwrap();
        let fresh = pool.begin_probe(1, 100).unwrap();
        assert_ne!(fresh.worker_generation, token.worker_generation);
        assert_eq!(
            pool.finish_probe(token, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Rejected(ProbeRejection::StaleGeneration)
        );
        assert!(matches!(
            pool.finish_probe(fresh, probe_result(vec![api_proof(RenderApi::Gl)])),
            ProbeOutcome::Accepted { .. }
        ));
    }
}
