//! Production bridge between real Seat frame events and the deterministic
//! render scheduling models (C-PD3-C-PD6, C-US1-C-US6).
//!
//! The coordinator owns the control-plane state only. Device grants and
//! probe results arrive from the managed device authority; ordinary frame
//! admission, presentation and read-ticket settlement are driven by the
//! actual producer socket path rather than by model-only tests.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use seatloom_core::{Clock, M4OutputEvidence, OutputConfig, SystemClock, WireMessage};
use seatloom_protocol::worker::{
    probe_targets, validate_probe_targets, ApiInstanceRebuildNotice, GenerationBinding,
    ImageResourceRef, OwnedObjectDescriptor, PlanNode, PlaneRecord, ProbeCombination,
    ProbeItemRecord, ProbeItemResult, ProbeItemsReport, ProbeTarget, ResourcePurpose, SyncBinding,
    TaskBudget, TaskInput, TaskReceiptRecord, TaskTicketRecord, WorkerRebuildRequest,
    M4_OUTPUT_EVIDENCE_SOURCE, PROBE_DIRECTION_IMPORT, PROBE_PLANE_FULL_COMPOSITION,
    SYNC_TYPE_SYNC_FILE, WORKER_SCHEMA_VERSION,
};
use seatloom_protocol::{BufferDescriptor, Message, Reason, SubmitBuffer};

use crate::backend_manager::{
    BackendManager, BackendReport, BackendRole, BackendState, CapabilityState, DeviceProbeReport,
    DirectScanoutConditions, FormatReport, ProbeFailure, ResourceBudget, SelectedBackend,
    SelectionRequest, SyncReport,
};
use crate::frame_scheduling::{
    choose_path, AdmissionError, BufferLedger, DeviceProfile, DeviceProfileTable, DeviceQueue,
    EffectNode, EffectTarget, KmsResult, PathConditions, PresentationGate, PresentationPath,
    PresentedRoute, ProfileKey, ReaderKind, ReaderRequest, Rect, TicketEvent,
};
use crate::gpu_workers::{
    ApiPreference, ApiProof, DeviceGrant, DomainId, FormatSupport, GpuId, GpuPool, OutputId,
    ProbeOutcome, ProbeResult, ProbeToken, RenderApi, RenderNode, SeatId, TargetRequirement,
};
use crate::managed_session::DeviceNode;
use crate::worker_control::{
    ControlPlaneLedger, MAX_TASK_EXECUTION_NS, MAX_TASK_QUEUE_COUNT, MAX_TASK_SYNC_WAIT_NS,
};

const PROBE_TIMEOUT_NS: u64 = 5_000_000_000;
const QUEUE_QUOTA_LIMIT: u32 = 4;
const TRUSTED_QUOTA_LIMIT: u32 = 8;

static NEXT_TASK_DIR: StdMutex<u64> = StdMutex::new(0);

/// Identity of the managed system handshake that produces Worker probe and
/// device-profile evidence. Production uses the real sysfs render-node set
/// and fails closed when no real probe/profile provider is installed; tests
/// may supply controlled evidence through the same managed lifecycle.
pub trait RenderDeviceProvider: Send + Sync {
    fn render_nodes(&self, device: &DeviceNode) -> Vec<RenderNode>;

    /// Run or collect the current worker handshake. `None` means the probe
    /// has not produced admissible evidence yet, so the Worker stays pending.
    fn probe(&self, request: &ProbeRequest) -> Option<ProbeEvidence> {
        let _ = request;
        None
    }

    /// Run a software-only Worker probe when the device has no render node
    /// (the CPU tier is supervised separately from per-card hardware Workers).
    fn probe_software(&self, request: &SoftwareProbeRequest) -> Option<ProbeEvidence> {
        let _ = request;
        None
    }

    /// Stop the supervised Worker for a GPU before its generation changes.
    fn retire_worker(&self, gpu: GpuId) {
        let _ = gpu;
    }

    /// Report the Worker generation if the supervised process already exited.
    fn exited_worker(&self, gpu: GpuId) -> Option<u64> {
        let _ = gpu;
        None
    }

    /// Run one bounded, generation-checked software frame task on the
    /// supervised software Worker and return its read/product evidence.
    fn execute_software_task(
        &self,
        request: &SoftwareTaskRequest,
        timeout: Duration,
    ) -> Option<SoftwareTaskResult> {
        let _ = (request, timeout);
        None
    }

    /// Execute one generation-bound hardware task ticket over the authenticated
    /// Worker channel, passing the DMA-BUF/sync descriptors carried by the
    /// ticket. Returns the Worker receipt; the caller records it in the
    /// control-plane ledger.
    fn execute_hardware_task(
        &self,
        gpu: GpuId,
        ticket: &TaskTicketRecord,
        fds: Vec<OwnedFd>,
        timeout: Duration,
    ) -> Option<HardwareTaskResult> {
        let _ = (gpu, ticket, fds, timeout);
        None
    }

    /// Take a rebuild notice the Worker emitted while executing a task. The
    /// control plane must seal the old API instance before it issues more work.
    fn take_rebuild_request(&self, gpu: GpuId) -> Option<WorkerRebuildRequest> {
        let _ = gpu;
        None
    }

    /// PID of the supervised Worker process, for lifecycle evidence in tests.
    fn worker_pid(&self, gpu: GpuId) -> Option<u32> {
        let _ = gpu;
        None
    }

    /// Generation of the live supervised Worker process, if any.
    fn worker_generation(&self, gpu: GpuId) -> Option<u64> {
        let _ = gpu;
        None
    }
}

#[derive(Debug, Clone)]
pub struct ProbeRequest {
    pub gpu: GpuId,
    pub gpu_generation: u64,
    pub worker_generation: u64,
    pub topology_generation: u64,
    pub authority_generation: u64,
    pub api_instance_generation: u64,
    pub capability_revision: u64,
    pub device: DeviceNode,
    pub outputs: Vec<OutputId>,
}

#[derive(Debug, Clone)]
pub struct SoftwareProbeRequest {
    pub worker_generation: u64,
    pub topology_generation: u64,
    pub authority_generation: u64,
    pub api_instance_generation: u64,
    pub capability_revision: u64,
    pub device_identity: String,
    pub outputs: Vec<OutputId>,
}

/// One software-tier frame task: read the Domain's designated input bytes,
/// produce a frame, and report both read and product evidence.
#[derive(Debug, Clone)]
pub struct SoftwareTaskRequest {
    pub task_id: u64,
    pub worker_generation: u64,
    pub width: u32,
    pub height: u32,
    pub sync_type: u16,
    pub input: PathBuf,
    pub output: PathBuf,
    pub ticket: TaskTicketRecord,
}

/// Verified evidence returned by a software Worker for one task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareTaskResult {
    pub task_id: u64,
    pub worker_generation: u64,
    pub sync_type: u16,
    pub input_bytes: u64,
    pub input_checksum: u64,
    pub output_bytes: u64,
    pub output_checksum: u64,
    /// Worker receipt bound to the issued ticket; `None` means the Worker did
    /// not return a verifiable receipt and the task must be rejected.
    pub receipt: Option<TaskReceiptRecord>,
}

/// Verified evidence returned by a hardware Worker for one task: the bound
/// receipt plus the product descriptors the receipt's plane indices address.
#[derive(Debug)]
pub struct HardwareTaskResult {
    pub receipt: TaskReceiptRecord,
    pub product_fds: Vec<OwnedFd>,
}

/// A hardware ticket already recorded as issued/started by the control plane.
/// The caller drops the plane and engine locks before calling [`Self::execute`]
/// so Worker IPC never blocks unrelated requests (C-99).
pub struct HardwareTaskDispatch {
    gpu: GpuId,
    ticket: TaskTicketRecord,
    fds: Vec<OwnedFd>,
    provider: Arc<dyn RenderDeviceProvider>,
    timeout: Duration,
}

/// Prepared API-instance recovery probe. The control-plane state transitions
/// run under the RenderPlane lock, while the blocking Worker IPC (`run`) and
/// the publication (`finish_api_recovery`) run outside it so unrelated
/// requests keep making progress (C-99).
pub struct ApiRecoveryDispatch {
    gpu: GpuId,
    old_binding: GenerationBinding,
    binding: GenerationBinding,
    request: ProbeRequest,
    reason_key: String,
    retired_worker: bool,
    provider: Arc<dyn RenderDeviceProvider>,
}

pub struct ApiRecoveryRun {
    dispatch: ApiRecoveryDispatch,
    evidence: Option<ProbeEvidence>,
}

pub struct ApiRecoveryFinish {
    pub recovered: bool,
    pub retry: Option<ApiRecoveryDispatch>,
}

pub(crate) struct SoftwareProbeDispatch {
    provider: Arc<dyn RenderDeviceProvider>,
    request: SoftwareProbeRequest,
    binding: GenerationBinding,
    device: DeviceNode,
    outputs: Vec<OutputId>,
    worker_generation: u64,
}

impl SoftwareProbeDispatch {
    pub(crate) fn run(&self) -> Option<ProbeEvidence> {
        self.provider.retire_worker(0);
        self.provider.probe_software(&self.request)
    }
}

impl ApiRecoveryDispatch {
    pub fn gpu(&self) -> GpuId {
        self.gpu
    }

    pub fn run(self) -> ApiRecoveryRun {
        if self.retired_worker {
            // Retiring a process can block on the Worker slot; it runs here,
            // outside every shared daemon lock.
            self.provider.retire_worker(self.gpu);
        }
        let evidence = self.provider.probe(&self.request);
        ApiRecoveryRun {
            dispatch: self,
            evidence,
        }
    }
}

pub struct HardwareTaskOutcome {
    gpu: GpuId,
    ticket: TaskTicketRecord,
    result: Option<HardwareTaskResult>,
    notice: Option<WorkerRebuildRequest>,
}

impl HardwareTaskDispatch {
    pub fn gpu(&self) -> GpuId {
        self.gpu
    }

    pub fn execute(self) -> HardwareTaskOutcome {
        let result =
            self.provider
                .execute_hardware_task(self.gpu, &self.ticket, self.fds, self.timeout);
        let notice = self.provider.take_rebuild_request(self.gpu);
        HardwareTaskOutcome {
            gpu: self.gpu,
            ticket: self.ticket,
            result,
            notice,
        }
    }
}

/// One admitted hardware submission bound for Worker execution.
pub struct HardwareTaskSubmission<'a> {
    pub connection: u64,
    pub frame_id: u64,
    pub domain: DomainId,
    pub output_generation: u64,
    pub descriptor: &'a BufferDescriptor,
    pub buffer_fds: Vec<OwnedFd>,
    pub acquire_fence: Option<OwnedFd>,
}

#[derive(Debug, Clone)]
pub struct ProbeEvidence {
    pub result: ProbeResult,
    pub profiles: Vec<ManagedDeviceProfile>,
    /// Per-item probe records exactly as the Worker submitted them.
    pub items: Vec<ProbeItemRecord>,
    /// Opaque descriptors of backend objects the Worker owns.
    pub retained_objects: Vec<OwnedObjectDescriptor>,
    /// Present when the Worker detected an API instance rebuild.
    pub rebuild_notice: Option<ApiInstanceRebuildNotice>,
    /// Generation the Worker bound this probe response to.
    pub binding: GenerationBinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedDeviceProfile {
    pub gpu_generation: u64,
    pub worker_generation: u64,
    pub device_identity: String,
    pub profile: DeviceProfile,
}

/// Default production provider: enumerate the authorized GPU's render nodes
/// from sysfs and report no probe evidence until a real renderer backend is
/// installed. This keeps the managed path fail-closed rather than fabricating
/// capability rows.
#[derive(Debug, Default)]
pub struct SystemRenderDeviceProvider;

impl RenderDeviceProvider for SystemRenderDeviceProvider {
    fn render_nodes(&self, device: &DeviceNode) -> Vec<RenderNode> {
        let Some(parent) = device.gpu_parent.as_ref() else {
            return Vec::new();
        };
        let Ok(parent) = std::fs::canonicalize(parent) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
            return Vec::new();
        };
        let mut nodes = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(suffix) = name.strip_prefix("renderD") else {
                continue;
            };
            if suffix.is_empty() || !suffix.chars().all(|digit| digit.is_ascii_digit()) {
                continue;
            }
            let Ok(real) = std::fs::canonicalize(entry.path().join("device")) else {
                continue;
            };
            if real != parent {
                continue;
            }
            nodes.push(RenderNode {
                node_name: name,
                dev_id: device.rdev,
            });
        }
        nodes.sort_by(|left, right| left.node_name.cmp(&right.node_name));
        nodes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneRejection {
    pub reason: Reason,
    pub detail: String,
}

/// One structured fault record kept in the authorized control plane. It is
/// written before any API-instance rotation so diagnostics can still link a
/// failure to the task and the exact GPU/Worker/API generations it ran under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultRecord {
    pub task_id: Option<u64>,
    pub frame_id: Option<u64>,
    pub output: Option<OutputId>,
    pub stage: String,
    pub reason_key: String,
    pub detail: String,
    pub gpu: Option<GpuId>,
    pub binding: Option<GenerationBinding>,
    pub recorded_at_ns: u64,
}

impl FaultRecord {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "task_id": self.task_id,
            "frame_id": self.frame_id,
            "output": self.output,
            "stage": self.stage,
            "reason_key": self.reason_key,
            "detail": self.detail,
            "gpu": self.gpu,
            "binding": self.binding.map(|binding| serde_json::json!({
                "authority_generation": binding.authority_generation,
                "gpu_generation": binding.gpu_generation,
                "topology_generation": binding.topology_generation,
                "worker_generation": binding.worker_generation,
                "api_instance_generation": binding.api_instance_generation,
            })),
            "recorded_at_ns": self.recorded_at_ns,
        })
    }
}

impl PlaneRejection {
    fn new(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

struct OutputRenderSpec {
    config: OutputConfig,
    output_generation: u64,
}

/// Build the M-13 per-item probe report from what the Worker actually
/// attested. Fields the Worker did not probe stay Unknown instead of being
/// inferred from neighbouring capabilities.
fn host_monotonic_ns() -> u64 {
    let mut ts = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for clock_gettime.
    unsafe {
        nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}

fn backend_probe_report(
    result: &ProbeResult,
    outputs: &[OutputId],
    output_configs: &BTreeMap<OutputId, OutputRenderSpec>,
    m4_outputs: &BTreeMap<OutputId, M4OutputEvidence>,
    binding: &GenerationBinding,
    items: &[ProbeItemRecord],
) -> DeviceProbeReport {
    let mut backends = Vec::new();
    for proof in &result.proofs {
        backends.push(backend_report_from_proof(
            proof,
            outputs,
            output_configs,
            m4_outputs,
            binding,
            items,
        ));
    }
    if let Some(proof) = &result.software {
        backends.push(backend_report_from_proof(
            proof,
            outputs,
            output_configs,
            m4_outputs,
            binding,
            items,
        ));
    }
    DeviceProbeReport {
        backends,
        subtiers: Vec::new(),
        resource_budget: ResourceBudget::default(),
    }
}

fn probe_api_reports(report: &DeviceProbeReport) -> BTreeMap<String, ProbeItemsReport> {
    report
        .backends
        .iter()
        .filter_map(|backend| {
            backend
                .probe_coverage
                .as_ref()
                .map(|coverage| (backend.api.label().to_string(), coverage.clone()))
        })
        .collect()
}

fn backend_report_from_proof(
    proof: &ApiProof,
    outputs: &[OutputId],
    output_configs: &BTreeMap<OutputId, OutputRenderSpec>,
    m4_outputs: &BTreeMap<OutputId, M4OutputEvidence>,
    binding: &GenerationBinding,
    items: &[ProbeItemRecord],
) -> BackendReport {
    let api = proof.api.label();
    // Offscreen Worker evidence never proves terminal reachability. Only an
    // output with current-generation M-4 evidence for the composition path,
    // terminal and formats/sync modes can enter the published capability set.
    let m4_usable: Vec<OutputId> = outputs
        .iter()
        .copied()
        .filter(|output| {
            let Some(spec) = output_configs.get(output) else {
                return false;
            };
            let Some(evidence) = m4_outputs.get(output) else {
                return false;
            };
            evidence.output_id == *output
                && evidence.output_generation == spec.output_generation
                && spec.config.full_system_composition
                && evidence.full_system_composition
                && evidence.terminal_ready
                && !evidence.trusted_layer_active
        })
        .collect();
    let mut effective_items = items.to_vec();
    for output in &m4_usable {
        let evidence = &m4_outputs[output];
        let worker_claims_output = items.iter().any(|item| {
            item.api == api
                && item.key == "output_reachability"
                && item.combination.output == Some(*output)
        });
        for format in &proof.formats {
            if !evidence.formats.contains(&(format.fourcc, format.modifier)) {
                continue;
            }
            for sync_type in &proof.sync_types {
                if !evidence.sync_types.contains(sync_type) {
                    continue;
                }
                let combination = ProbeCombination {
                    api: api.to_string(),
                    gpu_generation: binding.gpu_generation,
                    api_instance_generation: binding.api_instance_generation,
                    fourcc: Some(format.fourcc),
                    modifier: Some(format.modifier),
                    direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
                    sync_type: Some(*sync_type),
                    output: Some(*output),
                    plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
                };
                effective_items.push(ProbeItemRecord {
                    key: "output_reachability".to_string(),
                    api: api.to_string(),
                    api_version: None,
                    driver_version: None,
                    combination: combination.clone(),
                    result: ProbeItemResult::Verified,
                    failure_stage: None,
                    reason_key: None,
                    observed: Some(format!(
                        "m4-output:{}:gen:{}:full_composition",
                        output, evidence.output_generation
                    )),
                    evidence_source: M4_OUTPUT_EVIDENCE_SOURCE.to_string(),
                });
                if worker_claims_output {
                    effective_items.push(ProbeItemRecord {
                        key: "output_reachability".to_string(),
                        api: api.to_string(),
                        api_version: None,
                        driver_version: None,
                        combination,
                        result: ProbeItemResult::Unsupported,
                        failure_stage: Some("output".to_string()),
                        reason_key: Some("worker_claimed_output_reachability".to_string()),
                        observed: Some("conflict:worker_claimed_output_reachability".to_string()),
                        evidence_source: M4_OUTPUT_EVIDENCE_SOURCE.to_string(),
                    });
                }
            }
        }
    }
    let output_ids: Vec<u64> = m4_usable
        .into_iter()
        .filter(|output| {
            let single_output = [*output];
            proof.formats.iter().any(|format| {
                let single = vec![(format.fourcc, format.modifier)];
                let targets = probe_targets(&single, &proof.sync_types, &single_output);
                validate_probe_targets(api, binding, &single, &targets, &effective_items)
                    .schedulable
            })
        })
        .collect();
    let mut covered_formats = Vec::new();
    for format in &proof.formats {
        let single = vec![(format.fourcc, format.modifier)];
        let targets = probe_targets(&single, &proof.sync_types, &output_ids);
        if !targets.is_empty()
            && validate_probe_targets(api, binding, &single, &targets, &effective_items).schedulable
        {
            covered_formats.push((format.fourcc, format.modifier));
        }
    }
    let targets = probe_targets(&covered_formats, &proof.sync_types, &output_ids);
    let coverage =
        validate_probe_targets(api, binding, &covered_formats, &targets, &effective_items);
    let probe_items = effective_items
        .iter()
        .filter(|item| item.api == api)
        .cloned()
        .collect();
    let defect = crate::gpu_workers::proof_defect(proof);
    let sync_ok = proof.fence_proven && proof.acquire_proven && proof.release_proven;
    let probe_state = if defect.is_none()
        && proof.fence_proven
        && !covered_formats.is_empty()
        && !output_ids.is_empty()
        && coverage.schedulable
    {
        CapabilityState::Verified
    } else {
        CapabilityState::Unknown
    };
    let failure = defect
        .map(|stage| ProbeFailure {
            stage: stage.to_string(),
            reason: "worker probe evidence is incomplete".to_string(),
        })
        .or_else(|| {
            (!coverage.schedulable || covered_formats.is_empty()).then(|| ProbeFailure {
                stage: "probe_items".to_string(),
                reason: "required probe combinations are not covered".to_string(),
            })
        });
    let format_state = if proof.fence_proven {
        CapabilityState::Verified
    } else {
        CapabilityState::Unknown
    };
    BackendReport {
        api: proof.api,
        api_version: None,
        driver_version: None,
        probe_state,
        failure,
        formats: covered_formats
            .iter()
            .map(|format| FormatReport {
                fourcc: format.0,
                modifier: format.1,
                import: format_state,
                export: format_state,
            })
            .collect(),
        sync: Some(SyncReport {
            acquire: proof.acquire_proven.then(|| "native_fence".to_string()),
            release: proof.release_proven.then(|| "native_fence".to_string()),
            sync_types: proof.sync_types.clone(),
            state: if sync_ok {
                CapabilityState::Verified
            } else {
                CapabilityState::Unknown
            },
        }),
        max_width: proof.max_width,
        max_height: proof.max_height,
        size_state: if proof.max_width > 0 && proof.max_height > 0 {
            CapabilityState::Verified
        } else {
            CapabilityState::Unknown
        },
        color_conversion: if coverage.schedulable {
            CapabilityState::Verified
        } else {
            CapabilityState::Unknown
        },
        effects: proof.effects.clone(),
        outputs: output_ids,
        planes: Vec::new(),
        probe_items,
        probe_coverage: Some(coverage),
    }
}

struct PendingFrame {
    request_id: u64,
    seq: u64,
    domain: DomainId,
    output: OutputId,
    revision: u64,
    gpu: GpuId,
    gpu_generation: u64,
    worker_generation: u64,
    api: RenderApi,
    binding_generation: u64,
    ledger_buffer: u64,
    scanout_ticket: Option<u64>,
    copy_ticket: Option<u64>,
    cpu_ticket: Option<u64>,
    software: bool,
    software_task: Option<SoftwareTaskResult>,
    hardware_task: Option<TaskReceiptRecord>,
    full_frame: bool,
    path: PresentationPath,
}

/// Snapshot of the daemon-issued GPU authority used to validate cross-GPU
/// switch and copy generations at the control entry. Each granted GPU carries
/// its live `gpu_generation`; each live copy worker is a ready hardware
/// Worker's `worker_generation` and carries the `gpu_generation` of the GPU
/// it executes on. A snapshot is only authoritative while the render plane
/// lock that produced it is still held; callers must not release the lock
/// between validating a generation and admitting the task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GpuAuthority {
    gpu_generations: BTreeMap<GpuId, u64>,
    executors: BTreeMap<u64, u64>,
}

impl GpuAuthority {
    pub(crate) fn gpu_generation(&self, gpu: GpuId) -> Option<u64> {
        self.gpu_generations.get(&gpu).copied()
    }

    pub(crate) fn executor_generation(&self, executor: u64) -> Option<u64> {
        self.executors.get(&executor).copied()
    }
}

pub struct RenderPlane {
    provider: Arc<dyn RenderDeviceProvider>,
    backends: BackendManager,
    control: ControlPlaneLedger,
    pool: GpuPool,
    profiles: DeviceProfileTable,
    queue: DeviceQueue,
    ledger: BufferLedger,
    gate: PresentationGate,
    outputs: BTreeMap<OutputId, OutputRenderSpec>,
    m4_outputs: BTreeMap<OutputId, M4OutputEvidence>,
    devices: BTreeSet<GpuId>,
    device_nodes: BTreeMap<GpuId, DeviceNode>,
    device_outputs: BTreeMap<GpuId, Vec<OutputId>>,
    probe_tokens: BTreeMap<GpuId, ProbeToken>,
    pending_recoveries: BTreeMap<GpuId, ApiRecoveryDispatch>,
    pending_retires: BTreeSet<GpuId>,
    profile_rejections: BTreeMap<GpuId, String>,
    logged_domains: BTreeMap<DomainId, SeatId>,
    software: Option<ApiProof>,
    software_worker_generation: Option<u64>,
    pending: BTreeMap<(u64, u64), PendingFrame>,
    quarantined_outputs: BTreeSet<OutputId>,
    issued_tickets: Vec<u64>,
    next_ledger_buffer: u64,
    now_override_ns: Option<u64>,
    admitted_count: u64,
    presented_count: u64,
    rejected_count: u64,
    last_rejection: Option<PlaneRejection>,
    faults: Vec<FaultRecord>,
    task_dir: PathBuf,
}

impl RenderPlane {
    pub fn new(outputs: &[OutputConfig]) -> Self {
        Self::with_provider(outputs, Arc::new(SystemRenderDeviceProvider))
    }

    pub fn with_provider(
        outputs: &[OutputConfig],
        provider: Arc<dyn RenderDeviceProvider>,
    ) -> Self {
        let mut specs = BTreeMap::new();
        for (index, config) in outputs.iter().enumerate() {
            specs.insert(
                index as OutputId + 1,
                OutputRenderSpec {
                    config: config.clone(),
                    output_generation: 0,
                },
            );
        }
        Self {
            provider,
            backends: BackendManager::new(),
            control: ControlPlaneLedger::new(),
            pool: GpuPool::new(QUEUE_QUOTA_LIMIT, TRUSTED_QUOTA_LIMIT),
            profiles: DeviceProfileTable::new(),
            queue: DeviceQueue::new(),
            ledger: BufferLedger::new(),
            gate: PresentationGate::new(),
            outputs: specs,
            m4_outputs: BTreeMap::new(),
            devices: BTreeSet::new(),
            device_nodes: BTreeMap::new(),
            device_outputs: BTreeMap::new(),
            probe_tokens: BTreeMap::new(),
            pending_recoveries: BTreeMap::new(),
            pending_retires: BTreeSet::new(),
            profile_rejections: BTreeMap::new(),
            logged_domains: BTreeMap::new(),
            software: None,
            software_worker_generation: None,
            pending: BTreeMap::new(),
            quarantined_outputs: BTreeSet::new(),
            issued_tickets: Vec::new(),
            next_ledger_buffer: 1,
            now_override_ns: None,
            admitted_count: 0,
            presented_count: 0,
            rejected_count: 0,
            last_rejection: None,
            faults: Vec::new(),
            task_dir: {
                let mut next = NEXT_TASK_DIR.lock().expect("task dir counter");
                let index = *next;
                *next += 1;
                std::env::temp_dir().join(format!(
                    "seatloom-render-tasks-{}-{}",
                    std::process::id(),
                    index
                ))
            },
        }
    }

    pub fn set_now_ns(&mut self, now_ns: u64) {
        self.now_override_ns = Some(now_ns);
        self.pool.set_now(now_ns);
    }

    fn now_ns(&self) -> u64 {
        self.now_override_ns
            .unwrap_or_else(|| SystemClock.mono_ns())
    }

    /// M-13 backend manager state: lifecycle, published per-GPU capability
    /// snapshots, selection rules and per-frame accounting.
    pub fn backends(&self) -> &BackendManager {
        &self.backends
    }

    pub fn backends_mut(&mut self) -> &mut BackendManager {
        &mut self.backends
    }

    /// Track the Engine's current output generation. A generation change
    /// withdraws the old published output combinations until fresh M-4
    /// evidence is recorded for the new generation.
    pub fn sync_output_generation(&mut self, output: OutputId, generation: u64) {
        let Some(spec) = self.outputs.get_mut(&output) else {
            return;
        };
        if spec.output_generation != generation {
            spec.output_generation = generation;
            self.backends
                .withdraw_output(output, "output generation changed");
        }
    }

    /// Record M-4's evidence for one output generation. A Worker probe alone
    /// never proves output reachability: publication and ticket admission
    /// intersect Worker combinations with this record.
    pub fn sync_m4_output_evidence(&mut self, evidence: M4OutputEvidence) {
        let output = evidence.output_id;
        let previous = self.m4_outputs.insert(output, evidence.clone());
        let current_generation = self
            .outputs
            .get(&output)
            .map(|spec| spec.output_generation)
            .unwrap_or(0);
        let usable = evidence.output_generation == current_generation && evidence.terminal_ready;
        let was_usable = previous
            .as_ref()
            .is_some_and(|old| old.output_generation == current_generation && old.terminal_ready);
        let evidence_changed = previous.as_ref() != Some(&evidence);
        if !usable || !was_usable || evidence_changed {
            self.backends
                .withdraw_output(output, "M-4 output evidence changed");
        }
    }

    fn m4_output_supports(
        &self,
        output: OutputId,
        output_generation: u64,
        descriptor: &BufferDescriptor,
    ) -> bool {
        let Some(spec) = self.outputs.get(&output) else {
            return false;
        };
        if spec.output_generation != output_generation {
            return false;
        }
        if !spec.config.full_system_composition {
            return false;
        }
        let Some(evidence) = self.m4_outputs.get(&output) else {
            return false;
        };
        evidence.output_id == output
            && evidence.output_generation == output_generation
            && evidence.full_system_composition
            && evidence.terminal_ready
            && !evidence.trusted_layer_active
            && evidence
                .formats
                .contains(&(descriptor.fourcc, descriptor.modifier))
            && evidence.sync_types.contains(&descriptor.sync_type)
    }

    /// Control-plane ticket ledger for this seat's render plane.
    pub fn control(&self) -> &ControlPlaneLedger {
        &self.control
    }

    /// Issue and start a generation-bound hardware task ticket, then accept
    /// the Worker receipt into the control-plane ledger. Admission happens
    /// before any descriptor is handed to the Worker.
    pub fn finish_hardware_task(
        &mut self,
        connection: u64,
        frame_id: u64,
        outcome: HardwareTaskOutcome,
    ) -> Result<HardwareTaskResult, PlaneRejection> {
        let HardwareTaskOutcome {
            gpu,
            ticket,
            result,
            notice,
        } = outcome;
        let task_id = ticket.task_id;
        let fault_frame_id = ticket.parent_frame_id;
        let task_output = ticket.output_id;
        let task_binding = ticket.binding;
        let settled = match result {
            None => {
                self.control.quarantine_worker(gpu, "missing_task_receipt");
                let reason = notice
                    .as_ref()
                    .map(|notice| notice.reason_key.clone())
                    .unwrap_or_else(|| "missing_task_receipt".to_string());
                self.record_fault(
                    Some(task_id),
                    Some(fault_frame_id),
                    Some(task_output),
                    "receipt",
                    &reason,
                    "worker produced no task receipt",
                    Some(gpu),
                    Some(task_binding),
                );
                self.queue_api_recovery(gpu, &reason, true);
                Err("worker produced no task receipt".to_string())
            }
            Some(result) => {
                let receipt = result.receipt.clone();
                if receipt.product.is_some() && result.product_fds.is_empty() {
                    self.control
                        .quarantine_worker(gpu, "task_product_fds_missing");
                    Err("worker receipt carries no product descriptors".to_string())
                } else {
                    let rejection = receipt.rejection.clone();
                    // The fault record must be written before the API
                    // instance is rotated so it keeps the original Worker
                    // stage, native reason, task and generations.
                    if let Some(rejection) = &rejection {
                        self.record_fault(
                            Some(task_id),
                            Some(fault_frame_id),
                            Some(task_output),
                            &rejection.stage,
                            &rejection.reason_key,
                            &format!(
                                "worker rejected task at {}: {}",
                                rejection.stage, rejection.reason_key
                            ),
                            Some(gpu),
                            Some(task_binding),
                        );
                    } else if let Some(notice) = &notice {
                        self.record_fault(
                            Some(task_id),
                            Some(fault_frame_id),
                            Some(task_output),
                            "notice",
                            &notice.reason_key,
                            &format!("worker rebuild notice: {}", notice.reason_key),
                            Some(gpu),
                            Some(task_binding),
                        );
                    }
                    if let Some(notice) = notice {
                        let retire = notice.reason_key == "completion_unknown"
                            || notice.reason_key == "worker_retired";
                        self.queue_api_recovery(gpu, &notice.reason_key, retire);
                    } else if rejection
                        .as_ref()
                        .is_some_and(|rejection| rejection.stage == "completion_unknown")
                    {
                        self.queue_api_recovery(gpu, "completion_unknown", true);
                    }
                    match self.control.complete_task(gpu, receipt.clone()) {
                        Err(rejection) => {
                            Err(format!("receipt rejected: {}", rejection.reason_key))
                        }
                        Ok(validation) => {
                            if let Some(rejection) = &rejection {
                                Err(format!(
                                    "worker rejected task at {}: {}",
                                    rejection.stage, rejection.reason_key
                                ))
                            } else if !validation.unsettled_readers.is_empty() {
                                Err(format!(
                                    "worker receipt left reader tickets unsettled: {:?}",
                                    validation.unsettled_readers
                                ))
                            } else {
                                let _ = ticket;
                                Ok(result)
                            }
                        }
                    }
                }
            }
        };
        match settled {
            Ok(result) => {
                if let Some(pending) = self.pending.get_mut(&(connection, frame_id)) {
                    pending.hardware_task = Some(result.receipt.clone());
                }
                Ok(result)
            }
            Err(detail) => {
                let rejection = PlaneRejection::new(Reason::NotReady, detail.clone());
                self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
                Err(rejection)
            }
        }
    }

    pub fn profile_key(gpu: GpuId, api: RenderApi, descriptor: &BufferDescriptor) -> ProfileKey {
        ProfileKey {
            gpu,
            api: api.label().to_string(),
            format: format!("{:08x}:{}", descriptor.fourcc, descriptor.modifier),
            sync: descriptor.sync_type.to_string(),
        }
    }

    /// Register the real managed device grant and start a worker probe. The
    /// model has no proof yet, so the GPU stays unschedulable until a real
    /// probe result completes; no capability is fabricated here.
    pub fn configure_managed_device(
        &mut self,
        node: &DeviceNode,
        outputs: &[OutputId],
    ) -> Result<(), String> {
        let gpu = node.rdev;
        let render_nodes = self.provider.render_nodes(node);
        let render_capable = !render_nodes.is_empty();
        let grant = DeviceGrant {
            gpu,
            physical_identity: node.control_domain(),
            drm_dev: node.rdev,
            render_nodes,
            render_capable,
            has_output: !outputs.is_empty(),
            outputs: outputs.iter().copied().collect(),
            authorization_deadline_ns: None,
        };
        let now = self.now_ns();
        self.pool.set_now(now);
        let devices = &mut self.devices;
        let pool = &mut self.pool;
        pool.grant_device(grant)
            .map_err(|err| format!("device grant rejected: {err:?}"))?;
        let role = if render_capable {
            if outputs.is_empty() {
                BackendRole::NoOutputRenderCapable
            } else {
                BackendRole::RenderCapable
            }
        } else {
            BackendRole::DisplayOnly
        };
        let _ = self
            .backends
            .register_device(gpu, format!("gpu:{:x}", gpu), role);
        devices.insert(gpu);
        self.device_nodes.insert(gpu, node.clone());
        self.device_outputs.insert(gpu, outputs.to_vec());
        self.profiles.remove_gpu(gpu);
        self.profile_rejections.remove(&gpu);
        self.probe_tokens.remove(&gpu);
        self.clear_software();
        self.pool.seal_current_worker(gpu);
        self.provider.retire_worker(gpu);
        if matches!(
            self.backends.state(gpu),
            Some(BackendState::Ready | BackendState::Degraded)
        ) {
            let _ = self.backends.mark_lost(gpu, "device reconfigured");
        }
        // A previous probe that never produced evidence leaves the entry in a
        // probing state; close it before the re-probe allocates its own
        // generations, otherwise the entry keeps the abandoned binding.
        if matches!(
            self.backends.state(gpu),
            Some(BackendState::Probing | BackendState::Recovering)
        ) {
            let _ =
                self.backends
                    .mark_probe_failed(gpu, "probe", "probe restarted before evidence");
        }
        if let Err(err) = self.begin_probe(gpu) {
            if !render_capable {
                self.probe_software();
            }
            self.last_rejection = Some(PlaneRejection::new(Reason::NotReady, err.clone()));
            return Err(err);
        }
        self.run_pending_probe(gpu);
        Ok(())
    }

    pub(crate) fn begin_software_probe(&mut self) -> Option<SoftwareProbeDispatch> {
        let device = self
            .device_nodes
            .values()
            .find(|node| self.provider.render_nodes(node).is_empty())
            .or_else(|| self.device_nodes.values().next())
            .cloned()?;
        let mut outputs = self
            .device_outputs
            .values()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        outputs.sort_unstable();
        outputs.dedup();
        let worker_generation = self.pool.allocate_software_generation();
        let topology_generation = self.pool.topology_generation();
        let _ = self
            .backends
            .register_device(0, "software", BackendRole::Software);
        let authorized = !matches!(self.backends.state(0), Some(BackendState::Quarantined));
        if matches!(
            self.backends.state(0),
            Some(BackendState::Ready | BackendState::Degraded)
        ) {
            let _ = self.backends.mark_lost(0, "software worker reconfigured");
        }
        let _ = self
            .backends
            .begin_probe(0, 0, topology_generation, worker_generation, authorized);
        self.backends
            .set_authority_generation(0, self.queue.authority_generation());
        if let Some(binding) = self.backends.binding(0) {
            self.control
                .start_api_instance(0, binding, self.backends.capability_revision());
        }
        let binding = self.backends.binding(0).unwrap_or_default();
        let request = SoftwareProbeRequest {
            worker_generation,
            topology_generation,
            authority_generation: binding.authority_generation,
            api_instance_generation: binding.api_instance_generation,
            // `finish_probe` publishes exactly the next revision, so the Worker
            // binds tickets to the same revision the control plane stores.
            capability_revision: self.backends.capability_revision().saturating_add(1),
            device_identity: device.control_domain(),
            outputs: outputs.clone(),
        };
        Some(SoftwareProbeDispatch {
            provider: self.provider.clone(),
            request,
            binding,
            device,
            outputs,
            worker_generation,
        })
    }

    pub(crate) fn finish_software_probe(
        &mut self,
        dispatch: &SoftwareProbeDispatch,
        mut evidence: Option<ProbeEvidence>,
    ) {
        if self.backends.binding(0) != Some(dispatch.binding) {
            return;
        }
        let Some(evidence) = evidence.as_mut() else {
            return;
        };
        let binding = dispatch.binding;
        let outputs = dispatch.outputs.clone();
        let device = dispatch.device.clone();
        let worker_generation = dispatch.worker_generation;
        evidence.profiles.retain(|row| {
            row.profile.key.gpu == 0 && row.profile.key.api == RenderApi::Software.label()
        });
        let report = backend_probe_report(
            &evidence.result,
            &outputs,
            &self.outputs,
            &self.m4_outputs,
            &binding,
            &evidence.items,
        );
        let api_reports = probe_api_reports(&report);
        let software_schedulable = report.backends.iter().any(|backend| {
            backend.api == RenderApi::Software
                && backend.probe_state == CapabilityState::Verified
                && backend
                    .probe_coverage
                    .as_ref()
                    .is_some_and(|coverage| coverage.schedulable)
        });
        let Some(proof) = evidence
            .result
            .software
            .as_ref()
            .filter(|proof| {
                proof.api == RenderApi::Software
                    && proof.fence_proven
                    && crate::gpu_workers::proof_defect(proof).is_none()
            })
            .cloned()
        else {
            return;
        };
        let _ = self.backends.finish_probe(0, report.clone());
        let revision = self.backends.capability_revision();
        if self
            .control
            .publish_probe(0, binding, revision, api_reports)
            .is_err()
        {
            let _ = self.backends.mark_probe_failed(
                0,
                "probe",
                "worker probe items were not published",
            );
            self.control
                .quarantine_worker(0, "software_probe_not_published");
            return;
        }
        if !software_schedulable {
            let _ = self.backends.mark_probe_failed(
                0,
                "probe_items",
                "software probe items are not schedulable",
            );
            self.control
                .quarantine_worker(0, "software_probe_not_schedulable");
            self.profiles.remove_gpu(0);
            return;
        }
        self.software = Some(proof.clone());
        self.software_worker_generation = Some(worker_generation);
        if let Some(notice) = evidence.rebuild_notice.clone() {
            let _ = self.control.record_rebuild_notice(0, notice);
        }
        for domain in self.logged_domains.keys().copied().collect::<Vec<_>>() {
            self.pool
                .set_software_evidence_at(domain, proof.clone(), worker_generation);
        }
        let probe_request = ProbeRequest {
            gpu: 0,
            gpu_generation: 0,
            worker_generation,
            topology_generation: dispatch.request.topology_generation,
            authority_generation: binding.authority_generation,
            api_instance_generation: binding.api_instance_generation,
            capability_revision: revision,
            device,
            outputs,
        };
        self.install_profiles(&probe_request, &binding, evidence, &report);
        self.rebind_logged_domains();
    }

    pub(crate) fn probe_software(&mut self) {
        let Some(dispatch) = self.begin_software_probe() else {
            return;
        };
        let evidence = dispatch.run();
        self.finish_software_probe(&dispatch, evidence);
    }

    fn begin_probe(&mut self, gpu: GpuId) -> Result<(), String> {
        self.pool.set_now(self.now_ns());
        match self.pool.begin_probe(gpu, PROBE_TIMEOUT_NS) {
            Ok(token) => {
                let authorized =
                    !matches!(self.backends.state(gpu), Some(BackendState::Quarantined));
                let _ = self.backends.begin_probe(
                    gpu,
                    token.gpu_generation(),
                    self.pool.topology_generation(),
                    token.worker_generation(),
                    authorized,
                );
                self.backends
                    .set_authority_generation(gpu, self.queue.authority_generation());
                if matches!(
                    self.backends.state(gpu),
                    Some(BackendState::Probing | BackendState::Recovering)
                ) {
                    if let Some(binding) = self.backends.binding(gpu) {
                        self.control.start_api_instance(
                            gpu,
                            binding,
                            self.backends.capability_revision(),
                        );
                    }
                }
                self.probe_tokens.insert(gpu, token);
                Ok(())
            }
            Err(err) => Err(format!("worker probe could not start: {err:?}")),
        }
    }

    /// Prepare an API-instance or full Worker recovery probe. The returned
    /// dispatch executes the blocking Worker IPC outside every shared lock.
    fn begin_api_recovery(
        &mut self,
        gpu: GpuId,
        reason_key: &str,
        retire_worker: bool,
    ) -> Option<ApiRecoveryDispatch> {
        let old_binding = self.backends.binding(gpu)?;
        if matches!(
            self.backends.state(gpu),
            Some(BackendState::Ready | BackendState::Degraded)
        ) {
            let _ = self.backends.mark_lost(gpu, "worker API instance rebuild");
        }
        if retire_worker {
            // A failed or lost Worker can never be reopened under its old
            // worker_generation: seal it and allocate a fresh generation.
            self.pending_retires.remove(&gpu);
            self.pool.seal_current_worker(gpu);
            self.probe_tokens.remove(&gpu);
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
            if self.pool.gpu_generation(gpu).is_some() {
                self.begin_probe(gpu).ok()?;
            }
        } else {
            let authorized = !matches!(self.backends.state(gpu), Some(BackendState::Quarantined));
            self.backends
                .begin_probe(
                    gpu,
                    old_binding.gpu_generation,
                    self.pool.topology_generation(),
                    old_binding.worker_generation,
                    authorized,
                )
                .ok()?;
            self.backends
                .set_authority_generation(gpu, self.queue.authority_generation());
        }
        self.build_recovery_dispatch(gpu, old_binding, reason_key, retire_worker)
    }

    fn build_recovery_dispatch(
        &mut self,
        gpu: GpuId,
        old_binding: GenerationBinding,
        reason_key: &str,
        retired_worker: bool,
    ) -> Option<ApiRecoveryDispatch> {
        let device = self.device_nodes.get(&gpu)?.clone();
        let binding = self.backends.binding(gpu)?;
        self.control
            .start_api_instance(gpu, binding, self.backends.capability_revision());
        let outputs = self.device_outputs.get(&gpu).cloned().unwrap_or_default();
        let request = ProbeRequest {
            gpu,
            gpu_generation: binding.gpu_generation,
            worker_generation: binding.worker_generation,
            topology_generation: binding.topology_generation,
            authority_generation: binding.authority_generation,
            api_instance_generation: binding.api_instance_generation,
            capability_revision: self.backends.capability_revision().saturating_add(1),
            device,
            outputs: outputs.clone(),
        };
        Some(ApiRecoveryDispatch {
            gpu,
            old_binding,
            binding,
            request,
            reason_key: reason_key.to_string(),
            retired_worker,
            provider: self.provider.clone(),
        })
    }

    fn queue_api_recovery(&mut self, gpu: GpuId, reason_key: &str, retire_worker: bool) {
        if self.pending_recoveries.contains_key(&gpu) {
            return;
        }
        if let Some(dispatch) = self.begin_api_recovery(gpu, reason_key, retire_worker) {
            self.pending_recoveries.insert(gpu, dispatch);
        }
    }

    /// Take one prepared recovery probe so the caller can run its blocking
    /// Worker IPC without the RenderPlane lock (C-99).
    pub fn take_pending_recovery(&mut self, gpu: GpuId) -> Option<ApiRecoveryDispatch> {
        self.pending_recoveries.remove(&gpu)
    }

    pub fn bound_gpus_for_domain(&self, domain: DomainId) -> Vec<GpuId> {
        let mut gpus: BTreeSet<GpuId> = self
            .pool
            .binding(domain)
            .map(|binding| binding.gpus.iter().copied().collect())
            .unwrap_or_default();
        if self.pool.software_worker_generation(domain).is_some() {
            gpus.insert(0);
        }
        gpus.into_iter().collect()
    }

    /// GPUs bound to `domain` that actually own `output`. Recovery for a
    /// GPU/output pair is only claimed by requests targeting that output.
    pub fn bound_gpus_for_domain_output(&self, domain: DomainId, output: OutputId) -> Vec<GpuId> {
        let mut gpus: BTreeSet<GpuId> = self
            .pool
            .binding(domain)
            .map(|binding| {
                binding
                    .gpus
                    .iter()
                    .copied()
                    .filter(|gpu| {
                        self.device_outputs
                            .get(gpu)
                            .is_some_and(|outputs| outputs.contains(&output))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if gpus.is_empty() && self.pool.software_worker_generation(domain).is_some() {
            gpus.insert(0);
        }
        gpus.into_iter().collect()
    }

    pub fn take_pending_retire(&mut self, gpu: GpuId) -> bool {
        self.pending_retires.remove(&gpu)
    }

    pub fn has_pending_recovery(&self, gpus: &[GpuId]) -> bool {
        gpus.iter().any(|gpu| {
            self.pending_recoveries.contains_key(gpu) || self.pending_retires.contains(gpu)
        })
    }

    pub fn render_provider(&self) -> Arc<dyn RenderDeviceProvider> {
        self.provider.clone()
    }

    pub fn finish_api_recovery(&mut self, run: ApiRecoveryRun) -> ApiRecoveryFinish {
        let ApiRecoveryRun { dispatch, evidence } = run;
        let ApiRecoveryDispatch {
            gpu,
            old_binding,
            binding,
            request,
            reason_key,
            retired_worker,
            provider: _,
        } = dispatch;
        if self.backends.binding(gpu) != Some(binding) {
            // A newer reset or recovery owns this GPU now; a late probe for
            // an older binding must never publish or fail the current one.
            return ApiRecoveryFinish {
                recovered: false,
                retry: None,
            };
        }
        if self.publish_api_recovery(
            gpu,
            old_binding,
            binding,
            &request,
            &reason_key,
            retired_worker,
            evidence,
        ) {
            self.pending_retires.remove(&gpu);
            return ApiRecoveryFinish {
                recovered: true,
                retry: None,
            };
        }
        self.fail_api_instance_recovery(gpu);
        if retired_worker {
            self.probe_tokens.remove(&gpu);
            return ApiRecoveryFinish {
                recovered: false,
                retry: None,
            };
        }
        // In-place recovery failed: retire the old process and allocate a new
        // worker_generation before any reopening probe can run.
        let retry = self.begin_api_recovery(gpu, "worker_retired_after_failed_recovery", true);
        ApiRecoveryFinish {
            recovered: false,
            retry,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_api_recovery(
        &mut self,
        gpu: GpuId,
        old_binding: GenerationBinding,
        binding: GenerationBinding,
        request: &ProbeRequest,
        reason_key: &str,
        retired_worker: bool,
        evidence: Option<ProbeEvidence>,
    ) -> bool {
        let Some(mut evidence) = evidence else {
            return false;
        };
        if self.backends.binding(gpu) != Some(binding) {
            return false;
        }
        let report = backend_probe_report(
            &evidence.result,
            &request.outputs,
            &self.outputs,
            &self.m4_outputs,
            &binding,
            &evidence.items,
        );
        let api_reports = probe_api_reports(&report);
        let schedulable = report.backends.iter().any(|backend| {
            backend.probe_state == CapabilityState::Verified
                && backend
                    .probe_coverage
                    .as_ref()
                    .is_some_and(|coverage| coverage.schedulable)
        });
        if !schedulable {
            return false;
        }
        let mut pool_result = evidence.result.clone();
        pool_result.proofs.retain(|proof| {
            report.backends.iter().any(|backend| {
                backend.api == proof.api
                    && backend.probe_state == CapabilityState::Verified
                    && backend
                        .probe_coverage
                        .as_ref()
                        .is_some_and(|coverage| coverage.schedulable)
            })
        });
        if retired_worker {
            let Some(token) = self.probe_tokens.remove(&gpu) else {
                return false;
            };
            self.pool.set_now(self.now_ns());
            if !matches!(
                self.pool.finish_probe(token, pool_result),
                ProbeOutcome::Accepted { .. }
            ) {
                return false;
            }
        } else if !self
            .pool
            .reprobe_worker_in_place(gpu, binding.worker_generation, pool_result)
        {
            return false;
        }
        let _ = self.backends.finish_probe(gpu, report.clone());
        let revision = self.backends.capability_revision();
        if self
            .control
            .publish_probe(gpu, binding, revision, api_reports)
            .is_err()
        {
            return false;
        }
        let notice = evidence
            .rebuild_notice
            .clone()
            .unwrap_or(ApiInstanceRebuildNotice {
                previous: old_binding,
                new_api_instance_generation: binding.api_instance_generation,
                reason_key: reason_key.to_string(),
            });
        let _ = self.control.record_rebuild_notice(gpu, notice);
        evidence.profiles.retain(|row| {
            !(row.profile.key.gpu == 0 && row.profile.key.api == RenderApi::Software.label())
        });
        self.install_profiles(request, &binding, &evidence, &report);
        self.rebind_logged_domains();
        true
    }

    /// Synchronous recovery helper for control-plane callers; the blocking
    /// probe runs here only when no shared lock can be avoided.
    pub fn recover_api_instance(&mut self, gpu: GpuId, reason_key: &str) -> bool {
        let Some(dispatch) = self.begin_api_recovery(gpu, reason_key, false) else {
            return false;
        };
        let run = dispatch.run();
        let finish = self.finish_api_recovery(run);
        if finish.recovered {
            return true;
        }
        if let Some(retry) = finish.retry {
            let run = retry.run();
            return self.finish_api_recovery(run).recovered;
        }
        false
    }

    fn fail_api_instance_recovery(&mut self, gpu: GpuId) {
        let _ = self.backends.mark_probe_failed(
            gpu,
            "probe",
            "api instance recovery probe was not schedulable",
        );
        self.control
            .quarantine_worker(gpu, "api_instance_recovery_failed");
        self.pool.seal_current_worker(gpu);
        self.pending_retires.insert(gpu);
        self.probe_tokens.remove(&gpu);
        self.profiles.remove_gpu(gpu);
        self.profile_rejections.remove(&gpu);
    }

    fn run_pending_probe(&mut self, gpu: GpuId) {
        let Some(token) = self.probe_tokens.get(&gpu).copied() else {
            return;
        };
        let Some(device) = self.device_nodes.get(&gpu).cloned() else {
            return;
        };
        let binding = self.backends.binding(gpu).unwrap_or_default();
        let capability_revision = self.backends.capability_revision().saturating_add(1);
        let request = ProbeRequest {
            gpu,
            gpu_generation: token.gpu_generation(),
            worker_generation: token.worker_generation(),
            topology_generation: self.pool.topology_generation(),
            authority_generation: binding.authority_generation,
            api_instance_generation: binding.api_instance_generation,
            capability_revision,
            device,
            outputs: self.device_outputs.get(&gpu).cloned().unwrap_or_default(),
        };
        let probe_result = self.provider.probe(&request);
        if self.backends.binding(gpu) != Some(binding) {
            // The binding moved on while the Worker probe was in flight.
            return;
        }
        let Some(mut evidence) = probe_result else {
            self.pool.seal_current_worker(gpu);
            self.provider.retire_worker(gpu);
            self.probe_tokens.remove(&gpu);
            let _ = self.backends.mark_probe_failed(
                gpu,
                "probe",
                "worker probe did not return evidence",
            );
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
            return;
        };
        self.probe_tokens.remove(&gpu);
        self.pool.set_now(self.now_ns());
        let report = backend_probe_report(
            &evidence.result,
            &request.outputs,
            &self.outputs,
            &self.m4_outputs,
            &binding,
            &evidence.items,
        );
        let api_reports = probe_api_reports(&report);
        // Only fully covered APIs reach the coarse pool, so its selection can
        // never admit a backend whose per-item probe is incomplete.
        let mut pool_result = evidence.result.clone();
        pool_result.proofs.retain(|proof| {
            report.backends.iter().any(|backend| {
                backend.api == proof.api
                    && backend.probe_state == CapabilityState::Verified
                    && backend
                        .probe_coverage
                        .as_ref()
                        .is_some_and(|coverage| coverage.schedulable)
            })
        });
        let outcome = self.pool.finish_probe(token, pool_result);
        if matches!(outcome, ProbeOutcome::Accepted { .. }) {
            let _ = self.backends.finish_probe(gpu, report.clone());
            let revision = self.backends.capability_revision();
            if self
                .control
                .publish_probe(gpu, binding, revision, api_reports)
                .is_err()
            {
                let _ = self.backends.mark_probe_failed(
                    gpu,
                    "probe",
                    "worker probe items were not published",
                );
                self.control
                    .quarantine_worker(gpu, "probe_items_not_published");
                self.profiles.remove_gpu(gpu);
                self.profile_rejections.remove(&gpu);
                return;
            }
            if let Some(notice) = evidence.rebuild_notice.clone() {
                let _ = self.control.record_rebuild_notice(gpu, notice);
            }
            // The software tier is bound to the dedicated software Worker at
            // key 0; hardware-probe capability fields are never adopted here.
            evidence.profiles.retain(|row| {
                !(row.profile.key.gpu == 0 && row.profile.key.api == RenderApi::Software.label())
            });
            self.install_profiles(&request, &binding, &evidence, &report);
            self.rebind_logged_domains();
        } else {
            let _ = self
                .backends
                .mark_probe_failed(gpu, "probe", "worker probe was rejected");
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
        }
    }

    fn clear_software(&mut self) {
        self.software = None;
        self.software_worker_generation = None;
        for domain in self.logged_domains.keys().copied().collect::<Vec<_>>() {
            self.pool.clear_software_evidence(domain);
        }
        self.profiles.remove_gpu(0);
        self.profile_rejections.remove(&0);
    }

    /// Seal the current software generation before it is retired: its queue
    /// barrier, input route and read tickets are closed under the real
    /// generation, and only a new probe can replace it.
    fn seal_software_tier(&mut self) -> Option<(u64, Vec<DomainId>)> {
        let worker_generation = self.software_worker_generation?;
        let affected = self.pool.software_worker_exited(worker_generation);
        self.control.quarantine_worker(0, "software_worker_retired");
        for domain in &affected {
            self.queue.revoke(*domain, worker_generation, 0);
        }
        self.software = None;
        self.software_worker_generation = None;
        self.profiles.remove_gpu(0);
        self.profile_rejections.remove(&0);
        Some((worker_generation, affected))
    }

    fn poll_software_exit(&mut self) -> bool {
        if self.software_worker_generation.is_none() {
            return false;
        }
        let Some(exited) = self.provider.exited_worker(0) else {
            return false;
        };
        let Some((worker_generation, _)) = self.seal_software_tier() else {
            return false;
        };
        if worker_generation != exited {
            return true;
        }
        self.probe_software();
        true
    }

    fn install_profiles(
        &mut self,
        request: &ProbeRequest,
        binding: &GenerationBinding,
        evidence: &ProbeEvidence,
        report: &DeviceProbeReport,
    ) {
        let identity = request.device.control_domain();
        let mut hardware_rejection = None;
        let mut software_rejection = None;
        let mut hardware_installed = 0usize;
        let mut software_installed = 0usize;
        for row in &evidence.profiles {
            let is_software =
                row.profile.key.gpu == 0 && row.profile.key.api == RenderApi::Software.label();
            let reason = if row.gpu_generation != request.gpu_generation
                || row.worker_generation != request.worker_generation
            {
                Some("profile evidence is from a stale GPU or Worker generation")
            } else if row.device_identity != identity {
                Some("profile evidence belongs to another device")
            } else if !profile_matches_probe(
                &row.profile,
                if is_software { 0 } else { request.gpu },
                binding,
                report,
                &request.outputs,
            ) {
                Some("profile does not match the current probe capabilities")
            } else {
                None
            };
            if let Some(reason) = reason {
                if is_software {
                    software_rejection = Some(reason.to_string());
                } else {
                    hardware_rejection = Some(reason.to_string());
                }
                continue;
            }
            self.profiles.insert(row.profile.clone());
            if is_software {
                software_installed += 1;
            } else {
                hardware_installed += 1;
            }
        }
        if hardware_installed > 0 {
            self.profile_rejections.remove(&request.gpu);
        } else if let Some(reason) = hardware_rejection {
            self.profile_rejections.insert(request.gpu, reason);
        } else {
            self.profile_rejections.remove(&request.gpu);
        }
        if software_installed > 0 {
            self.profile_rejections.remove(&0);
        } else if let Some(reason) = software_rejection {
            self.profile_rejections.insert(0, reason);
        } else {
            self.profile_rejections.remove(&0);
        }
    }

    pub fn login_domain(&mut self, domain: DomainId, seat: SeatId) {
        self.logged_domains.insert(domain, seat);
        if self.pool.software_worker_generation(domain).is_none() {
            if let (Some(proof), Some(worker_generation)) =
                (self.software.clone(), self.software_worker_generation)
            {
                self.pool
                    .set_software_evidence_at(domain, proof, worker_generation);
            }
        }
        self.rebind_one_domain(domain, seat);
    }

    fn rebind_logged_domains(&mut self) {
        let domains = self
            .logged_domains
            .iter()
            .map(|(domain, seat)| (*domain, *seat))
            .collect::<Vec<_>>();
        for (domain, seat) in domains {
            self.rebind_one_domain(domain, seat);
        }
    }

    fn rebind_one_domain(&mut self, domain: DomainId, seat: SeatId) {
        let ready = self.pool.schedulable_gpus();
        if ready.is_empty() && self.software.is_none() {
            return;
        }
        let gpus = ready.into_iter().collect::<Vec<_>>();
        if self.pool.binding(domain).is_some_and(|binding| {
            binding.gpus.len() == gpus.len()
                && binding.gpus.iter().all(|gpu| gpus.contains(gpu))
                && self.pool.input_open(domain)
        }) {
            return;
        }
        self.pool.clear_failed_binding(domain);
        if let Err(err) = self.pool.bind_domain(domain, seat, &gpus) {
            self.last_rejection = Some(PlaneRejection::new(
                Reason::NotReady,
                format!("domain bind failed: {err:?}"),
            ));
        }
    }

    pub fn revoke_domain(&mut self, domain: DomainId) {
        let mut worker_generation = self.pool.software_worker_generation(domain).unwrap_or(0);
        let mut gpu_generation = 0;
        if let Some(binding) = self.pool.binding(domain) {
            for gpu in &binding.gpus {
                if let Some(worker) = self.pool.hardware_worker_generations().get(gpu) {
                    worker_generation = worker_generation.max(*worker);
                }
                if let Some(generation) = self.pool.gpu_generation(*gpu) {
                    gpu_generation = gpu_generation.max(generation);
                }
            }
        }
        self.queue.revoke(domain, worker_generation, gpu_generation);
        self.pool.revoke_domain(domain);
        self.logged_domains.remove(&domain);
    }

    fn run_recovery_dispatches(&mut self, mut dispatches: Vec<ApiRecoveryDispatch>) {
        while let Some(dispatch) = dispatches.pop() {
            let run = dispatch.run();
            let finish = self.finish_api_recovery(run);
            if let Some(retry) = finish.retry {
                dispatches.push(retry);
            }
        }
    }

    /// Claim all GPU reset state transitions under the lock and return the
    /// blocking Worker retirement/probe dispatches for execution outside it.
    pub fn begin_reset_gpus(&mut self) -> Vec<ApiRecoveryDispatch> {
        let _ = self.seal_software_tier();
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        let mut dispatches = Vec::new();
        for gpu in devices {
            let old_binding = self.backends.binding(gpu);
            let _ = self.backends.mark_lost(gpu, "device reset");
            self.control.quarantine_worker(gpu, "gpu_reset");
            let worker_generation = self
                .pool
                .hardware_worker_generations()
                .get(&gpu)
                .copied()
                .unwrap_or(0);
            let gpu_generation = self.pool.gpu_generation(gpu).unwrap_or(0);
            self.probe_tokens.remove(&gpu);
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
            if let Ok(affected) = self.pool.reset_gpu(gpu) {
                for domain in affected {
                    self.queue.revoke(domain, worker_generation, gpu_generation);
                }
            }
            if self.pool.gpu_generation(gpu).is_some() && self.begin_probe(gpu).is_ok() {
                if let Some(old_binding) = old_binding {
                    if let Some(dispatch) =
                        self.build_recovery_dispatch(gpu, old_binding, "gpu_reset", true)
                    {
                        dispatches.push(dispatch);
                    }
                }
            }
        }
        dispatches
    }

    pub fn reset_gpus(&mut self) {
        let dispatches = self.begin_reset_gpus();
        self.run_recovery_dispatches(dispatches);
        self.reprobe_software_if_display_only();
    }

    /// Claim all topology-reselect state transitions under the lock and
    /// return the blocking Worker retirement/probe dispatches for execution
    /// outside it.
    pub fn begin_reselect_topology(&mut self) -> Vec<ApiRecoveryDispatch> {
        let _ = self.seal_software_tier();
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        let mut dispatches = Vec::new();
        for gpu in devices {
            let old_binding = self.backends.binding(gpu);
            let _ = self.backends.mark_lost(gpu, "output topology changed");
            self.control.quarantine_worker(gpu, "topology_changed");
            let worker_generation = self
                .pool
                .hardware_worker_generations()
                .get(&gpu)
                .copied()
                .unwrap_or(0);
            let gpu_generation = self.pool.gpu_generation(gpu).unwrap_or(0);
            let affected = self.pool.domains_on_gpu(gpu);
            self.probe_tokens.remove(&gpu);
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
            if self.pool.reselect_topology(gpu).is_ok() {
                for domain in affected {
                    self.queue.revoke(domain, worker_generation, gpu_generation);
                }
                if self.begin_probe(gpu).is_ok() {
                    if let Some(old_binding) = old_binding {
                        if let Some(dispatch) =
                            self.build_recovery_dispatch(gpu, old_binding, "topology_changed", true)
                        {
                            dispatches.push(dispatch);
                        }
                    }
                }
            }
        }
        dispatches
    }

    pub fn reselect_topology(&mut self) {
        let dispatches = self.begin_reselect_topology();
        self.run_recovery_dispatches(dispatches);
        self.reprobe_software_if_display_only();
    }

    fn reprobe_software_if_display_only(&mut self) {
        if self
            .device_nodes
            .values()
            .any(|node| self.provider.render_nodes(node).is_empty())
        {
            self.probe_software();
        }
    }

    pub(crate) fn begin_software_reprobe_if_display_only(
        &mut self,
    ) -> Option<SoftwareProbeDispatch> {
        if self
            .device_nodes
            .values()
            .any(|node| self.provider.render_nodes(node).is_empty())
        {
            self.begin_software_probe()
        } else {
            None
        }
    }

    pub fn quarantine_output(&mut self, output: OutputId) {
        self.quarantined_outputs.insert(output);
        self.backends
            .quarantine_output(output, "output commit result is unknown");
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        for gpu in devices {
            self.pool.detach_output(gpu, output);
        }
    }

    pub fn reprobe_output(&mut self, output: OutputId) {
        self.quarantined_outputs.remove(&output);
        let _ = self.backends.reprobe_output(output, true);
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        for gpu in devices {
            self.pool.attach_output(gpu, output);
        }
    }

    /// Observe supervised Worker exits. An exit seals the old generation,
    /// closes ordinary input for bound Domains and starts a fresh probe so the
    /// GPU only returns after a new complete frame is presented.
    pub fn poll_worker_exit(&mut self, gpu: GpuId) -> Vec<DomainId> {
        let Some(worker_generation) = self.provider.exited_worker(gpu) else {
            return Vec::new();
        };
        let _ = self.backends.mark_lost(gpu, "worker exited");
        self.control.quarantine_worker(gpu, "worker_exited");
        let gpu_generation = self.pool.gpu_generation(gpu).unwrap_or(0);
        let affected = self.pool.worker_exited(worker_generation);
        for domain in &affected {
            self.queue
                .revoke(*domain, worker_generation, gpu_generation);
        }
        self.profiles.remove_gpu(gpu);
        self.profile_rejections.remove(&gpu);
        self.probe_tokens.remove(&gpu);
        if self.pool.gpu_generation(gpu).is_some() && self.begin_probe(gpu).is_ok() {
            self.run_pending_probe(gpu);
        }
        affected
    }

    /// Pre-dispatch admission for an actual producer `SubmitBuffer`. Runs
    /// before the Engine accepts the frame, so a rejection leaves no Engine
    /// ledger ticket, queue entry or backend dispatch.
    pub fn prepare_submission(
        &mut self,
        connection: u64,
        request_id: u64,
        domain: DomainId,
        descriptor: &BufferDescriptor,
        submit: &SubmitBuffer,
    ) -> Result<(), PlaneRejection> {
        if let Some(binding) = self.pool.binding(domain) {
            for gpu in binding.gpus.clone() {
                if self.poll_worker_exit(gpu).contains(&domain) {
                    let rejection = PlaneRejection::new(Reason::NotReady, "worker exited");
                    self.rejected_count += 1;
                    self.last_rejection = Some(rejection.clone());
                    return Err(rejection);
                }
            }
        }
        if self.poll_software_exit() {
            let rejection = PlaneRejection::new(Reason::NotReady, "worker exited");
            self.rejected_count += 1;
            self.last_rejection = Some(rejection.clone());
            return Err(rejection);
        }
        let result =
            self.try_prepare_submission(connection, request_id, domain, descriptor, submit);
        if let Err(rejection) = &result {
            self.rejected_count += 1;
            self.last_rejection = Some(rejection.clone());
        }
        result
    }

    fn try_prepare_submission(
        &mut self,
        connection: u64,
        request_id: u64,
        domain: DomainId,
        descriptor: &BufferDescriptor,
        submit: &SubmitBuffer,
    ) -> Result<(), PlaneRejection> {
        let output_config = self
            .outputs
            .get(&submit.output_id)
            .ok_or_else(|| PlaneRejection::new(Reason::Invalid, "unknown output"))?
            .config
            .clone();
        if !self.m4_output_supports(
            submit.output_id,
            u64::from(submit.output_generation),
            descriptor,
        ) {
            return Err(PlaneRejection::new(
                Reason::NotReady,
                "M-4 output evidence does not match this output generation",
            ));
        }
        if self.quarantined_outputs.contains(&submit.output_id) || self.gate.quarantined() {
            return Err(PlaneRejection::new(
                Reason::Unavailable,
                "output quarantined",
            ));
        }
        if self.pool.binding(domain).is_none() {
            return Err(PlaneRejection::new(
                Reason::NotReady,
                "domain has no GPU binding",
            ));
        }
        let now = self.now_ns();
        self.pool.set_now(now);

        let mut requirement = TargetRequirement {
            target: "ordinary".to_string(),
            format: FormatSupport {
                fourcc: descriptor.fourcc,
                modifier: descriptor.modifier,
            },
            sync_type: descriptor.sync_type,
            width: descriptor.width,
            height: descriptor.height,
            effect: None,
        };
        // Production selection reads the published capability snapshot that
        // already passed per-item probe validation; it never trusts the coarse
        // proof held by the pool.
        let seat = self.logged_domains.get(&domain).copied().unwrap_or(0);
        let allowed_gpus = self
            .pool
            .binding(domain)
            .map(|binding| binding.gpus.clone());
        let selection = self.backends.select_backend(SelectionRequest {
            seat,
            domain,
            output: submit.output_id,
            requirement: requirement.clone(),
            preference: ApiPreference::Auto,
            narrow_tier: None,
            allowed_gpus: allowed_gpus
                .as_ref()
                .map(|gpus| gpus.iter().copied().collect()),
            // C-96 direct scanout needs M-4 commit evidence this path cannot assert.
            direct_scanout: DirectScanoutConditions {
                single_fullscreen_domain: false,
                no_system_ui_overlay: false,
                no_transition: false,
                buffer_expressible_on_primary: false,
                commit_passed: false,
            },
            output_full_composition: output_config.full_system_composition,
        });
        let (gpu, api, worker_generation, gpu_generation, software) = match selection.chosen {
            SelectedBackend::Hardware { gpu, api, .. } => {
                let bound = self
                    .pool
                    .binding(domain)
                    .is_some_and(|binding| binding.gpus.contains(&gpu));
                if !bound {
                    return Err(PlaneRejection::new(
                        Reason::NotReady,
                        "selected GPU is not bound to this domain",
                    ));
                }
                let binding = self.backends.binding(gpu).ok_or_else(|| {
                    PlaneRejection::new(Reason::NotReady, "backend generation missing")
                })?;
                (
                    gpu,
                    api,
                    binding.worker_generation,
                    binding.gpu_generation,
                    false,
                )
            }
            SelectedBackend::Software { api, .. } => {
                let worker_generation =
                    self.pool
                        .software_worker_generation(domain)
                        .ok_or_else(|| {
                            PlaneRejection::new(
                                Reason::NotReady,
                                "software worker generation missing",
                            )
                        })?;
                (0, api, worker_generation, 0, true)
            }
            SelectedBackend::DirectScanout => {
                return Err(PlaneRejection::new(
                    Reason::Unsupported,
                    "direct scanout requires verified M-4 plane conditions",
                ))
            }
            SelectedBackend::Unavailable {
                failure_stage,
                reason,
            } => {
                let rejection_reason = match failure_stage {
                    Some("format" | "sync" | "color" | "effect" | "output" | "size" | "tier") => {
                        Reason::Unsupported
                    }
                    _ => Reason::NotReady,
                };
                return Err(PlaneRejection::new(rejection_reason, reason));
            }
        };

        if software {
            if !self.pool.software_ticket_current(domain, worker_generation) {
                return Err(PlaneRejection::new(
                    Reason::NotReady,
                    "software worker generation is stale",
                ));
            }
        } else {
            let topology_generation = self.pool.topology_generation();
            if !self.pool.ticket_current(
                domain,
                worker_generation,
                gpu_generation,
                topology_generation,
            ) {
                return Err(PlaneRejection::new(
                    Reason::NotReady,
                    "worker or device generation is stale",
                ));
            }
        }
        let binding_generation = self
            .pool
            .binding(domain)
            .map(|binding| binding.generation)
            .ok_or_else(|| PlaneRejection::new(Reason::NotReady, "binding disappeared"))?;

        self.validate_effects(domain, gpu, api, &mut requirement, submit, &output_config)?;

        let key = Self::profile_key(gpu, api, descriptor);
        let queue_depth = self.queue.unsettled_count(domain);
        self.profiles
            .admit_at(&key, now, queue_depth, submit.desired_present_time_ns, None)
            .map_err(|err| {
                let detail = if err == AdmissionError::MissingProfile {
                    self.profile_rejections
                        .get(&gpu)
                        .cloned()
                        .unwrap_or_else(|| format!("profile: {err:?}"))
                } else {
                    format!("profile: {err:?}")
                };
                PlaneRejection::new(err.reason(), detail)
            })?;

        let path = if software {
            if !output_config.full_system_composition {
                return Err(PlaneRejection::new(
                    Reason::Unsupported,
                    "software worker output path is not verified for output",
                ));
            }
            PresentationPath::FullComposition
        } else {
            let chosen = self.choose_dispatch_path(domain, descriptor, submit, &output_config)?;
            if chosen != PresentationPath::FullComposition {
                return Err(PlaneRejection::new(
                    Reason::Unsupported,
                    "hardware worker backend only serves the full composition path",
                ));
            }
            chosen
        };

        let seq = match self
            .queue
            .admit(domain, gpu, gpu_generation, worker_generation)
        {
            Ok(ticket) => ticket.seq,
            Err(err) => return Err(PlaneRejection::new(err.reason(), format!("queue: {err:?}"))),
        };
        let ledger_buffer = self.next_ledger_buffer;
        self.next_ledger_buffer += 1;
        if let Err(err) = self.ledger.register_buffer(
            ledger_buffer,
            domain,
            gpu,
            worker_generation,
            submit.content_revision,
        ) {
            self.queue.cancel(seq);
            return Err(PlaneRejection::new(
                err.reason(),
                format!("ledger: {err:?}"),
            ));
        }
        let full_frame = self.is_full_frame(descriptor, submit, &output_config);
        self.pending.insert(
            (connection, submit.frame_id),
            PendingFrame {
                request_id,
                seq,
                domain,
                output: submit.output_id,
                revision: submit.content_revision,
                gpu,
                gpu_generation,
                worker_generation,
                api,
                binding_generation,
                ledger_buffer,
                scanout_ticket: None,
                copy_ticket: None,
                cpu_ticket: None,
                software,
                software_task: None,
                hardware_task: None,
                full_frame,
                path,
            },
        );
        self.admitted_count += 1;
        Ok(())
    }

    fn validate_effects(
        &mut self,
        domain: DomainId,
        gpu: GpuId,
        api: RenderApi,
        requirement: &mut TargetRequirement,
        submit: &SubmitBuffer,
        output: &OutputConfig,
    ) -> Result<(), PlaneRejection> {
        if output.effects.is_empty() {
            return Ok(());
        }
        let allowed = Rect {
            x: 0,
            y: 0,
            width: output.width,
            height: output.height,
        };
        let nodes = output
            .effects
            .iter()
            .enumerate()
            .map(|(index, _effect)| EffectNode {
                id: index as u64 + 1,
                domain,
                output: submit.output_id,
                frame: submit.frame_id,
                allowed_region: allowed,
                writes_temp: None,
                samples: Vec::new(),
                degraded: false,
                declared_degradation: None,
            })
            .collect::<Vec<_>>();
        crate::frame_scheduling::validate_effect_graph(
            EffectTarget {
                domain,
                output: submit.output_id,
                frame: submit.frame_id,
                trusted: false,
            },
            allowed,
            &nodes,
        )
        .map_err(|err| PlaneRejection::new(Reason::Invalid, format!("effect graph: {err:?}")))?;
        for effect in &output.effects {
            requirement.effect = Some(effect.id.clone());
            let seat = self.logged_domains.get(&domain).copied().unwrap_or(0);
            let selection = self.backends.select_backend(SelectionRequest {
                seat,
                domain,
                output: submit.output_id,
                requirement: requirement.clone(),
                preference: ApiPreference::Explicit(api),
                narrow_tier: None,
                allowed_gpus: self
                    .pool
                    .binding(domain)
                    .map(|binding| binding.gpus.iter().copied().collect()),
                direct_scanout: DirectScanoutConditions {
                    single_fullscreen_domain: false,
                    no_system_ui_overlay: false,
                    no_transition: false,
                    buffer_expressible_on_primary: false,
                    commit_passed: false,
                },
                output_full_composition: output.full_system_composition,
            });
            match selection.chosen {
                SelectedBackend::Hardware { gpu: selected, .. } if selected == gpu => {}
                SelectedBackend::Hardware { .. } | SelectedBackend::Software { .. } => {
                    return Err(PlaneRejection::new(
                        Reason::Conflict,
                        "effect target resolved to another GPU",
                    ))
                }
                SelectedBackend::Unavailable {
                    failure_stage,
                    reason,
                } => {
                    let rejection_reason = match failure_stage {
                        Some(
                            "effect" | "format" | "sync" | "color" | "output" | "size" | "tier",
                        ) => Reason::Unsupported,
                        _ => Reason::NotReady,
                    };
                    return Err(PlaneRejection::new(
                        rejection_reason,
                        format!("effect unsupported by worker: {reason}"),
                    ));
                }
                SelectedBackend::DirectScanout => {
                    return Err(PlaneRejection::new(
                        Reason::Unsupported,
                        "effect unsupported by worker",
                    ))
                }
            }
        }
        requirement.effect = None;
        Ok(())
    }

    /// Execute a pending software-tier task on the supervised software Worker.
    ///
    /// The request names the input and output files the server already exported
    /// from the Domain's registered buffer; the returned checksums prove the
    /// Worker read this exact input and wrote a distinct product under the
    /// current Worker generation. The caller installs the product before the
    /// Engine consumes it for presentation.
    pub fn execute_software_task_for_submission(
        &mut self,
        connection: u64,
        frame_id: u64,
        domain: DomainId,
        descriptor: &BufferDescriptor,
    ) -> Result<SoftwareTaskResult, PlaneRejection> {
        let Some(pending) = self.pending.get(&(connection, frame_id)) else {
            return Err(PlaneRejection::new(
                Reason::NotReady,
                "software task has no pending submission",
            ));
        };
        let task_id = pending.seq;
        let worker_generation = pending.worker_generation;
        let output_id = pending.output;
        let content_revision = pending.revision;
        let (input, output) = self.software_task_paths(connection, frame_id);
        let _ =
            std::fs::create_dir_all(input.parent().unwrap_or_else(|| std::path::Path::new("/")));
        let actual_input_checksum =
            crate::gpu_workers::fnv1a(&std::fs::read(&input).unwrap_or_default());
        let expected_output_bytes = expected_task_bytes(descriptor);
        let Some(binding) = self.backends.binding(0) else {
            let rejection = PlaneRejection::new(Reason::NotReady, "software instance is not bound");
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
        let Some(capability_revision) = self
            .control
            .instance(0)
            .map(|instance| instance.capability_revision)
        else {
            let rejection =
                PlaneRejection::new(Reason::NotReady, "software instance has no published probe");
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
        let now_ns = host_monotonic_ns();
        let execution_ns = MAX_TASK_EXECUTION_NS;
        let ticket = TaskTicketRecord {
            schema_version: WORKER_SCHEMA_VERSION,
            task_id,
            parent_frame_id: frame_id,
            parent_task_id: None,
            binding,
            capability_revision,
            domain_id: domain,
            authorization_revision: binding.authority_generation,
            output_id,
            output_generation: 0,
            content_revision,
            selected_api: RenderApi::Software.label().to_string(),
            capability_combo: format!(
                "software:{:08x}:w{}:h{}:sync{}",
                descriptor.fourcc, descriptor.width, descriptor.height, descriptor.sync_type
            ),
            plan_nodes: vec![PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![TaskInput::File {
                path: input.to_string_lossy().into_owned(),
                width: descriptor.width,
                height: descriptor.height,
                content_revision,
                reader_ticket: task_id,
            }],
            budget: TaskBudget {
                reserved_execution_ns: execution_ns,
                memory_bytes: expected_output_bytes.saturating_mul(2).max(1024 * 1024),
                queue_count: MAX_TASK_QUEUE_COUNT,
                object_count: 2,
                sync_wait_limit_ns: MAX_TASK_SYNC_WAIT_NS,
            },
            deadline_ns: now_ns.saturating_add(execution_ns),
            latest_start_ns: now_ns.saturating_add(execution_ns / 2),
            declared_fd_count: 0,
        };
        if let Err(rejection) = self.control.issue_ticket(0, ticket.clone(), now_ns, 0) {
            let rejection = PlaneRejection::new(
                Reason::NotReady,
                format!("software task ticket rejected: {}", rejection.reason_key),
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        }
        if let Err(rejection) = self
            .control
            .mark_task_started(0, task_id, host_monotonic_ns())
        {
            let rejection = PlaneRejection::new(
                Reason::NotReady,
                format!("software task start rejected: {}", rejection.reason_key),
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        }
        let result = self.provider.execute_software_task(
            &SoftwareTaskRequest {
                task_id,
                worker_generation,
                width: descriptor.width,
                height: descriptor.height,
                sync_type: descriptor.sync_type,
                input: input.clone(),
                output: output.clone(),
                ticket: ticket.clone(),
            },
            Duration::from_nanos(PROBE_TIMEOUT_NS),
        );
        let Some(result) = result.filter(|result| {
            result.task_id == task_id
                && result.worker_generation == worker_generation
                && result.sync_type == descriptor.sync_type
                && result.input_checksum == actual_input_checksum
                && result.output_bytes == expected_output_bytes
                && result.output_checksum != 0
                && result.receipt.is_some()
        }) else {
            self.control
                .quarantine_worker(0, "software_task_missing_receipt");
            let rejection = PlaneRejection::new(
                Reason::NotReady,
                format!(
                    "software worker {worker_generation} task for domain {domain} did not produce verified evidence"
                ),
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
        let receipt = result.receipt.clone().expect("receipt presence checked");
        match self.control.complete_task(0, receipt) {
            Ok(validation) if validation.unsettled_readers.is_empty() => {}
            Ok(_) => {
                let rejection = PlaneRejection::new(
                    Reason::NotReady,
                    "software task receipt left a reader ticket unsettled",
                );
                self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
                return Err(rejection);
            }
            Err(rejection) => {
                let rejection = PlaneRejection::new(
                    Reason::NotReady,
                    format!("software receipt rejected: {}", rejection.reason_key),
                );
                self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
                return Err(rejection);
            }
        }
        let pending = self
            .pending
            .get_mut(&(connection, frame_id))
            .expect("pending task");
        pending.software_task = Some(result.clone());
        Ok(result)
    }

    /// Whether an admitted software submission still needs its Worker task run
    /// before the Engine consumes it.
    pub fn software_task_pending(&self, connection: u64, frame_id: u64) -> bool {
        self.pending
            .get(&(connection, frame_id))
            .is_some_and(|pending| pending.software && pending.software_task.is_none())
    }

    pub fn software_task_paths(
        &self,
        connection: u64,
        frame_id: u64,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let directory = &self.task_dir;
        (
            directory.join(format!("input-{connection}-{frame_id}.rgba")),
            directory.join(format!("output-{connection}-{frame_id}.rgba")),
        )
    }

    pub fn cancel_software_submission(&mut self, connection: u64, frame_id: u64, detail: &str) {
        self.cancel_pending_frame(connection, frame_id, detail.to_string());
    }

    pub fn cancel_hardware_submission(&mut self, connection: u64, frame_id: u64, detail: &str) {
        self.cancel_pending_frame(connection, frame_id, detail.to_string());
    }

    /// Whether an admitted hardware submission still needs its generation-bound
    /// Worker task executed before the Engine consumes it.
    pub fn hardware_task_pending(&self, connection: u64, frame_id: u64) -> bool {
        self.pending
            .get(&(connection, frame_id))
            .is_some_and(|pending| !pending.software && pending.hardware_task.is_none())
    }

    /// Execute a pending hardware-tier task on the per-GPU Worker. The ticket
    /// binds the selected API, generation and the registered buffer's plane and
    /// sync descriptors; only a validated Worker receipt lets the frame proceed.
    pub fn begin_hardware_task_for_submission(
        &mut self,
        submission: HardwareTaskSubmission<'_>,
    ) -> Result<HardwareTaskDispatch, PlaneRejection> {
        let HardwareTaskSubmission {
            connection,
            frame_id,
            domain,
            output_generation,
            descriptor,
            buffer_fds,
            acquire_fence,
        } = submission;
        let Some(pending) = self.pending.get(&(connection, frame_id)) else {
            return Err(PlaneRejection::new(
                Reason::NotReady,
                "hardware task has no pending submission",
            ));
        };
        if pending.software {
            return Err(PlaneRejection::new(
                Reason::Invalid,
                "hardware task targets a software submission",
            ));
        }
        let task_id = pending.seq;
        let gpu = pending.gpu;
        let api = pending.api;
        let output_id = pending.output;
        let content_revision = pending.revision;
        let resource_id = pending.ledger_buffer;
        if descriptor.sync_type != SYNC_TYPE_SYNC_FILE {
            let rejection = PlaneRejection::new(
                Reason::Unsupported,
                "hardware task requires a sync-file acquire fence",
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        }
        let Some(acquire_fence) = acquire_fence else {
            let rejection = PlaneRejection::new(
                Reason::NotReady,
                "hardware task has no acquire fence descriptor",
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
        let Some(binding) = self.backends.binding(gpu) else {
            let rejection = PlaneRejection::new(Reason::NotReady, "hardware instance is not bound");
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
        let Some(capability_revision) = self
            .control
            .instance(gpu)
            .map(|instance| instance.capability_revision)
        else {
            let rejection =
                PlaneRejection::new(Reason::NotReady, "hardware instance has no published probe");
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
        let sync_index = u16::try_from(buffer_fds.len()).unwrap_or(u16::MAX);
        let mut fds = buffer_fds;
        fds.push(acquire_fence);
        if fds.len() > 16 {
            let rejection = PlaneRejection::new(
                Reason::Unavailable,
                "hardware task exceeds the descriptor limit",
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        }
        let now_ns = host_monotonic_ns();
        let execution_ns = MAX_TASK_EXECUTION_NS;
        let expected_bytes = expected_task_bytes(descriptor);
        let ticket = TaskTicketRecord {
            schema_version: WORKER_SCHEMA_VERSION,
            task_id,
            parent_frame_id: frame_id,
            parent_task_id: None,
            binding,
            capability_revision,
            domain_id: domain,
            authorization_revision: binding.authority_generation,
            output_id,
            output_generation,
            content_revision,
            selected_api: api.label().to_string(),
            capability_combo: format!(
                "{}:{:08x}:w{}:h{}:sync{}",
                api.label(),
                descriptor.fourcc,
                descriptor.width,
                descriptor.height,
                descriptor.sync_type
            ),
            plan_nodes: vec![PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![TaskInput::Image(ImageResourceRef {
                resource_id,
                content_revision,
                purpose: ResourcePurpose::Read,
                auth_generation: binding.authority_generation,
                device_generation: binding.gpu_generation,
                api_instance_generation: binding.api_instance_generation,
                reader_ticket: task_id,
                width: descriptor.width,
                height: descriptor.height,
                fourcc: descriptor.fourcc,
                plane_count: descriptor.planes.len() as u32,
                planes: descriptor
                    .planes
                    .iter()
                    .enumerate()
                    .map(|(index, plane)| PlaneRecord {
                        order: Some(index as u32),
                        fd_index: Some(plane.fd_slot),
                        offset: Some(plane.offset),
                        stride: Some(plane.stride),
                        modifier: Some(descriptor.modifier),
                    })
                    .collect(),
                acquire_sync: SyncBinding::SyncFile {
                    fd_index: Some(sync_index),
                },
                release_sync: SyncBinding::SyncFile {
                    fd_index: Some(sync_index),
                },
            })],
            budget: TaskBudget {
                reserved_execution_ns: execution_ns,
                memory_bytes: expected_bytes.saturating_mul(2).max(1024 * 1024),
                queue_count: MAX_TASK_QUEUE_COUNT,
                object_count: (descriptor.planes.len() as u32)
                    .saturating_mul(4)
                    .saturating_add(1),
                sync_wait_limit_ns: MAX_TASK_SYNC_WAIT_NS,
            },
            deadline_ns: now_ns.saturating_add(execution_ns),
            latest_start_ns: now_ns.saturating_add(execution_ns / 2),
            declared_fd_count: fds.len() as u16,
        };
        let now_ns = host_monotonic_ns();
        let fd_count = fds.len();
        if let Err(rejection) = self
            .control
            .issue_ticket(gpu, ticket.clone(), now_ns, fd_count)
        {
            let detail = format!("ticket rejected: {}", rejection.reason_key);
            let rejection = PlaneRejection::new(Reason::NotReady, detail.clone());
            self.cancel_pending_frame(connection, frame_id, detail);
            return Err(rejection);
        }
        if let Err(rejection) =
            self.control
                .mark_task_started(gpu, ticket.task_id, host_monotonic_ns())
        {
            let detail = format!("ticket start rejected: {}", rejection.reason_key);
            let rejection = PlaneRejection::new(Reason::NotReady, detail.clone());
            self.cancel_pending_frame(connection, frame_id, detail);
            return Err(rejection);
        }
        Ok(HardwareTaskDispatch {
            gpu,
            ticket,
            fds,
            provider: self.provider.clone(),
            timeout: Duration::from_nanos(PROBE_TIMEOUT_NS),
        })
    }

    fn cancel_pending_frame(&mut self, connection: u64, frame_id: u64, reason: String) {
        if let Some(pending) = self.pending.remove(&(connection, frame_id)) {
            self.queue.cancel(pending.seq);
            self.rejected_count += 1;
            self.last_rejection = Some(PlaneRejection::new(Reason::NotReady, reason));
        }
    }

    fn choose_dispatch_path(
        &self,
        domain: DomainId,
        descriptor: &BufferDescriptor,
        submit: &SubmitBuffer,
        output: &OutputConfig,
    ) -> Result<PresentationPath, PlaneRejection> {
        let transform_ok = submit
            .transform
            .is_none_or(|transform| transform == output.transform);
        let color_ok = submit
            .color_space
            .as_deref()
            .is_none_or(|color| output.color_spaces.iter().any(|known| known == color))
            && submit
                .transfer_function
                .as_deref()
                .is_none_or(|tf| output.transfer_functions.iter().any(|known| known == tf));
        let conditions = PathConditions {
            fullscreen: self.is_full_frame(descriptor, submit, output),
            format_modifier_ok: output.formats.iter().any(|format| {
                format.fourcc == descriptor.fourcc && format.modifier == descriptor.modifier
            }),
            transform_ok,
            color_ok,
            occluded: false,
            trusted_overlay: false,
            pixel_effects: !output.effects.is_empty(),
            import_sync_ok: false,
            cross_gpu: false,
            copy_tickets_valid: false,
            protected_producer: false,
            protected_plane_safe: false,
            locked_screen: false,
            old_ordinary_visible: false,
        };
        let chosen = choose_path(conditions)
            .map_err(|reason| PlaneRejection::new(reason, "path choice rejected"))?;
        let _ = domain;
        let supported = match chosen {
            PresentationPath::DirectScanout => output.direct_scanout,
            PresentationPath::PlaneOverlay => output.plane_composition,
            PresentationPath::FullComposition => output.full_system_composition,
        };
        if supported {
            return Ok(chosen);
        }
        if output.full_system_composition {
            return Ok(PresentationPath::FullComposition);
        }
        Err(PlaneRejection::new(
            Reason::Unsupported,
            "selected presentation path is not verified for output",
        ))
    }

    fn is_full_frame(
        &self,
        descriptor: &BufferDescriptor,
        submit: &SubmitBuffer,
        output: &OutputConfig,
    ) -> bool {
        descriptor.width == output.width
            && descriptor.height == output.height
            && submit.damage.iter().any(|damage| {
                damage.x <= 0
                    && damage.y <= 0
                    && damage.width > 0
                    && damage.height > 0
                    && (damage.x as i64 + damage.width as i64) >= output.width as i64
                    && (damage.y as i64 + damage.height as i64) >= output.height as i64
            })
    }

    /// Observe Engine outcomes for an admitted submission and settle the
    /// production queue and read-ticket ledger after the actual flip.
    pub fn observe_outcome(
        &mut self,
        connection: u64,
        messages: &[WireMessage],
        scanout_complete: bool,
        copy_complete: bool,
    ) {
        for wire in messages {
            match &wire.message {
                Message::Accepted(accepted) => {
                    self.on_accepted(connection, accepted.frame_id);
                }
                Message::Presented(presented) => {
                    self.on_presented(
                        connection,
                        presented.frame_id,
                        scanout_complete,
                        copy_complete,
                    );
                }
                Message::Discarded(discarded) => {
                    self.on_cancelled(connection, discarded.frame_id);
                }
                Message::Error(_) => {
                    self.on_error(connection, wire.request_id);
                }
                _ => {}
            }
        }
    }

    fn on_accepted(&mut self, connection: u64, frame_id: u64) {
        let Some(pending) = self.pending.get_mut(&(connection, frame_id)) else {
            return;
        };
        if pending.scanout_ticket.is_some() {
            return;
        }
        if pending.software && pending.cpu_ticket.is_none() && pending.software_task.is_some() {
            let request = ReaderRequest {
                buffer: pending.ledger_buffer,
                kind: ReaderKind::RenderCpu,
                output: None,
                domain: pending.domain,
                gpu: pending.gpu,
                worker_generation: pending.worker_generation,
                authorized: true,
            };
            match self.ledger.add_reader(request) {
                Ok(ticket) => {
                    self.issued_tickets.push(ticket);
                    pending.cpu_ticket = Some(ticket);
                }
                Err(err) => {
                    self.last_rejection = Some(PlaneRejection::new(
                        Reason::Unavailable,
                        format!("software render reader: {err:?}"),
                    ));
                }
            }
        }
        let request = ReaderRequest {
            buffer: pending.ledger_buffer,
            kind: ReaderKind::Scanout,
            output: Some(pending.output),
            domain: pending.domain,
            gpu: pending.gpu,
            worker_generation: pending.worker_generation,
            authorized: true,
        };
        match self.ledger.add_reader(request) {
            Ok(ticket) => {
                self.issued_tickets.push(ticket);
                pending.scanout_ticket = Some(ticket);
            }
            Err(err) => {
                self.last_rejection = Some(PlaneRejection::new(
                    Reason::Unavailable,
                    format!("scanout reader: {err:?}"),
                ));
            }
        }
        if pending.path == PresentationPath::FullComposition {
            let request = ReaderRequest {
                buffer: pending.ledger_buffer,
                kind: ReaderKind::Copy,
                output: None,
                domain: pending.domain,
                gpu: pending.gpu,
                worker_generation: pending.worker_generation,
                authorized: true,
            };
            match self.ledger.add_reader(request) {
                Ok(ticket) => {
                    self.issued_tickets.push(ticket);
                    pending.copy_ticket = Some(ticket);
                }
                Err(err) => {
                    self.last_rejection = Some(PlaneRejection::new(
                        Reason::Unavailable,
                        format!("copy reader: {err:?}"),
                    ));
                }
            }
        }
    }

    fn on_presented(
        &mut self,
        connection: u64,
        frame_id: u64,
        scanout_complete: bool,
        copy_complete: bool,
    ) {
        // A software frame may only be presented after the current-generation
        // Worker produced verified read/product evidence for this task.
        if let Some(pending) = self.pending.get(&(connection, frame_id)) {
            if pending.software && pending.software_task.is_none() {
                return;
            }
            if !pending.software && pending.hardware_task.is_none() {
                return;
            }
        }
        let Some(pending) = self.pending.remove(&(connection, frame_id)) else {
            return;
        };
        if let Some(cpu_ticket) = pending
            .cpu_ticket
            .filter(|_| pending.software_task.is_some())
        {
            let _ = self.ledger.settle_ticket(
                cpu_ticket,
                TicketEvent::CpuDone,
                pending.worker_generation,
                false,
            );
        }
        if copy_complete {
            if let Some(copy_ticket) = pending
                .copy_ticket
                .filter(|_| pending.software_task.is_some() || pending.hardware_task.is_some())
            {
                let _ = self.ledger.settle_ticket(
                    copy_ticket,
                    TicketEvent::CopyDone,
                    pending.worker_generation,
                    false,
                );
            }
        }
        if scanout_complete {
            let _ = self
                .ledger
                .flip_output(pending.output, pending.worker_generation);
        }
        let presented = self.queue.present(PresentedRoute {
            domain: pending.domain,
            output: pending.output,
            revision: pending.revision,
            authority_generation: self.queue.authority_generation(),
            gpu_generation: pending.gpu_generation,
            expected_gpu_generation: pending.gpu_generation,
            worker_generation: pending.worker_generation,
            expected_worker_generation: pending.worker_generation,
            host_binding_generation: pending.binding_generation,
            expected_binding_generation: pending.binding_generation,
            full_frame: pending.full_frame,
            actually_presented: true,
            route_matches: true,
        });
        let _ = presented;
        let _ = self.queue.complete(pending.seq);
        let _ = self.gate.attempt(pending.path, KmsResult::CommitSuccess);
        self.presented_count += 1;
    }

    fn on_cancelled(&mut self, connection: u64, frame_id: u64) {
        if let Some(pending) = self.pending.remove(&(connection, frame_id)) {
            self.queue.cancel(pending.seq);
        }
    }

    fn on_error(&mut self, connection: u64, request_id: u64) {
        let keys = self
            .pending
            .iter()
            .filter(|((conn, _), pending)| *conn == connection && pending.request_id == request_id)
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        for key in keys {
            if let Some(pending) = self.pending.remove(&key) {
                self.queue.cancel(pending.seq);
            }
        }
    }

    pub fn read_tickets(&self) -> Vec<crate::frame_scheduling::ReadTicket> {
        self.issued_tickets
            .iter()
            .filter_map(|ticket| self.ledger.ticket(*ticket).cloned())
            .collect()
    }

    pub fn read_ticket(&self, id: u64) -> Option<&crate::frame_scheduling::ReadTicket> {
        self.ledger.ticket(id)
    }

    pub fn queue_input_open(&self, domain: DomainId) -> bool {
        self.queue.input_open(domain)
    }

    pub fn pool_input_open(&self, domain: DomainId) -> bool {
        self.pool.input_open(domain)
    }

    pub fn queued_count(&self, domain: DomainId) -> u32 {
        self.queue.unsettled_count(domain)
    }

    pub fn admitted_count(&self) -> u64 {
        self.admitted_count
    }

    pub fn presented_count(&self) -> u64 {
        self.presented_count
    }

    pub fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    pub fn last_rejection(&self) -> Option<&PlaneRejection> {
        self.last_rejection.as_ref()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_fault(
        &mut self,
        task_id: Option<u64>,
        frame_id: Option<u64>,
        output: Option<OutputId>,
        stage: &str,
        reason_key: &str,
        detail: &str,
        gpu: Option<GpuId>,
        binding: Option<GenerationBinding>,
    ) {
        self.faults.push(FaultRecord {
            task_id,
            frame_id,
            output,
            stage: stage.to_string(),
            reason_key: reason_key.to_string(),
            detail: detail.to_string(),
            gpu,
            binding,
            recorded_at_ns: self.now_ns(),
        });
        if self.faults.len() > 32 {
            self.faults.remove(0);
        }
    }

    pub fn faults(&self) -> &[FaultRecord] {
        &self.faults
    }

    /// Restricted diagnostics for the configured authority control plane.
    /// Carries the internal Worker stage/reason and instance generations that
    /// must never be placed in producer-facing protocol messages.
    pub fn diagnostics_json(&self) -> String {
        let last_fault = self.faults.last().map(FaultRecord::to_json);
        let last_rejection = self.last_rejection.as_ref().map(|rejection| {
            serde_json::json!({
                "reason": format!("{:?}", rejection.reason),
                "detail": rejection.detail,
                "fault": last_fault,
            })
        });
        let faults: Vec<serde_json::Value> = self.faults.iter().map(FaultRecord::to_json).collect();
        let backends: Vec<serde_json::Value> = self
            .backends
            .entries()
            .map(|entry| {
                serde_json::json!({
                    "gpu": entry.gpu,
                    "state": format!("{:?}", entry.state),
                    "instance_generation": entry.instance_generation,
                    "worker_generation": entry.worker_generation,
                    "api_instance_generation": entry.api_instance_generation,
                    "failure_stage": entry.failure_stage,
                })
            })
            .collect();
        serde_json::json!({
            "last_rejection": last_rejection,
            "faults": faults,
            "backends": backends,
        })
        .to_string()
    }

    pub fn outputs(&self) -> Vec<OutputId> {
        self.outputs.keys().copied().collect()
    }

    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    pub fn ready_worker_generations(&self) -> BTreeMap<GpuId, u64> {
        self.pool.hardware_worker_generations()
    }

    /// Snapshot of the live GPU authority: granted devices with their current
    /// `gpu_generation` and the ready hardware Workers that may serve as a
    /// dedicated copy worker. Callers must observe Worker exits first through
    /// [`RenderPlane::live_gpu_authority`] before admitting a task, and keep
    /// the render plane lock held until admission finishes.
    pub(crate) fn gpu_authority(&self) -> GpuAuthority {
        let gpu_generations = self
            .devices
            .iter()
            .filter_map(|gpu| {
                self.pool
                    .gpu_generation(*gpu)
                    .map(|generation| (*gpu, generation))
            })
            .collect();
        let executors = self
            .pool
            .hardware_worker_generations()
            .into_iter()
            .filter_map(|(gpu, worker_generation)| {
                self.pool
                    .gpu_generation(gpu)
                    .map(|generation| (worker_generation, generation))
            })
            .collect();
        GpuAuthority {
            gpu_generations,
            executors,
        }
    }

    /// Observe pending supervised Worker exits and return the current GPU
    /// authority. The caller keeps the render plane lock across this call and
    /// the admission that validates against it, so a Worker or GPU failure
    /// reported before admission is refused instead of receiving a copy ticket.
    pub(crate) fn live_gpu_authority(&mut self) -> GpuAuthority {
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        for gpu in devices {
            self.poll_worker_exit(gpu);
        }
        self.gpu_authority()
    }

    pub fn software_worker_generation(&self, domain: DomainId) -> Option<u64> {
        self.pool.software_worker_generation(domain)
    }

    pub fn software_proof(&self) -> Option<&ApiProof> {
        self.software.as_ref()
    }

    #[cfg(test)]
    pub fn proof_for_test() -> crate::gpu_workers::ApiProof {
        crate::gpu_workers::ApiProof {
            api: RenderApi::Vulkan,
            fence_proven: true,
            acquire_proven: true,
            release_proven: true,
            formats: vec![FormatSupport {
                fourcc: 0x34325258,
                modifier: 0,
            }],
            sync_types: vec![1],
            max_width: 4096,
            max_height: 4096,
            effects: Vec::new(),
        }
    }
}

fn expected_task_bytes(descriptor: &BufferDescriptor) -> u64 {
    u64::from(descriptor.width)
        .saturating_mul(u64::from(descriptor.height))
        .saturating_mul(4)
}

fn parse_profile_format(format: &str) -> Option<(u32, u64)> {
    let mut parts = format.split(':');
    let fourcc = u32::from_str_radix(parts.next()?, 16).ok()?;
    let modifier = parts.next()?.parse::<u64>().ok()?;
    Some((fourcc, modifier))
}

fn profile_matches_probe(
    profile: &DeviceProfile,
    gpu: GpuId,
    binding: &GenerationBinding,
    report: &DeviceProbeReport,
    _outputs: &[OutputId],
) -> bool {
    if profile.key.gpu != gpu {
        return false;
    }
    let Some(backend) = report
        .backends
        .iter()
        .find(|backend| backend.api.label() == profile.key.api)
    else {
        return false;
    };
    let Some((fourcc, modifier)) = parse_profile_format(&profile.key.format) else {
        return false;
    };
    let Some(sync_type) = profile.key.sync.parse::<u16>().ok() else {
        return false;
    };
    // A profile is per device/API/format, not per output: matching it against
    // the published (M-4 intersected) outputs keeps one unproven output from
    // closing a profile that another output still verifies.
    let targets: Vec<ProbeTarget> = backend
        .outputs
        .iter()
        .map(|output| ProbeTarget {
            fourcc: Some(fourcc),
            modifier: Some(modifier),
            direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
            sync_type: Some(sync_type),
            output: Some(*output),
            plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
        })
        .collect();
    if targets.is_empty() {
        return false;
    }
    validate_probe_targets(
        &profile.key.api,
        binding,
        &[(fourcc, modifier)],
        &targets,
        &backend.probe_items,
    )
    .schedulable
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoProvider;

    impl RenderDeviceProvider for NoProvider {
        fn render_nodes(&self, _device: &DeviceNode) -> Vec<RenderNode> {
            Vec::new()
        }
    }

    fn pending_frame(
        plane: &mut RenderPlane,
        software: bool,
        software_task: Option<SoftwareTaskResult>,
    ) -> (u64, u64, u64) {
        plane
            .ledger
            .register_buffer(1, 1, 0, 7, 1)
            .expect("buffer registration");
        let mut reader = |kind: ReaderKind, output: Option<OutputId>| {
            plane
                .ledger
                .add_reader(ReaderRequest {
                    buffer: 1,
                    kind,
                    output,
                    domain: 1,
                    gpu: 0,
                    worker_generation: 7,
                    authorized: true,
                })
                .expect("reader ticket")
        };
        let cpu = reader(ReaderKind::RenderCpu, None);
        let scanout = reader(ReaderKind::Scanout, Some(1));
        let copy = reader(ReaderKind::Copy, None);
        plane.pending.insert(
            (9, 1),
            PendingFrame {
                request_id: 1,
                seq: 1,
                domain: 1,
                output: 1,
                revision: 1,
                gpu: 0,
                gpu_generation: 0,
                worker_generation: 7,
                api: RenderApi::Software,
                binding_generation: 1,
                ledger_buffer: 1,
                scanout_ticket: Some(scanout),
                copy_ticket: Some(copy),
                cpu_ticket: Some(cpu),
                software,
                software_task,
                hardware_task: None,
                full_frame: true,
                path: PresentationPath::FullComposition,
            },
        );
        (cpu, scanout, copy)
    }

    fn task_evidence() -> SoftwareTaskResult {
        SoftwareTaskResult {
            task_id: 1,
            worker_generation: 7,
            sync_type: 1,
            input_bytes: 307200,
            input_checksum: 11,
            output_bytes: 307200,
            output_checksum: 13,
            receipt: None,
        }
    }

    #[test]
    fn software_flip_without_task_evidence_does_not_settle_tickets() {
        let outputs = [OutputConfig::standard("primary", 320, 240)];
        let mut plane = RenderPlane::with_provider(&outputs, Arc::new(NoProvider));
        let (cpu, scanout, copy) = pending_frame(&mut plane, true, None);
        plane.on_presented(9, 1, true, true);
        let ticket = |id| plane.ledger.ticket(id).expect("ticket");
        assert_eq!(ticket(cpu).settle_event, None);
        assert_eq!(ticket(scanout).settle_event, None);
        assert_eq!(ticket(copy).settle_event, None);
        assert_eq!(plane.presented_count(), 0);
        assert!(plane.pending.contains_key(&(9, 1)));
        assert!(!plane.queue.input_open(1));
    }

    #[test]
    fn software_tickets_settle_only_by_their_own_read_evidence() {
        let outputs = [OutputConfig::standard("primary", 320, 240)];
        let mut plane = RenderPlane::with_provider(&outputs, Arc::new(NoProvider));
        let (cpu, scanout, copy) = pending_frame(&mut plane, true, Some(task_evidence()));
        plane.on_presented(9, 1, true, false);
        let ticket = |id| plane.ledger.ticket(id).expect("ticket");
        assert_eq!(ticket(cpu).settle_event, Some(TicketEvent::CpuDone));
        assert_eq!(ticket(scanout).settle_event, Some(TicketEvent::KmsFlip));
        assert_eq!(
            ticket(copy).settle_event,
            None,
            "copy must stay open when copy evidence is absent"
        );

        let mut plane = RenderPlane::with_provider(&outputs, Arc::new(NoProvider));
        let (cpu, scanout, copy) = pending_frame(&mut plane, true, Some(task_evidence()));
        plane.on_presented(9, 1, false, true);
        let ticket = |id| plane.ledger.ticket(id).expect("ticket");
        assert_eq!(ticket(cpu).settle_event, Some(TicketEvent::CpuDone));
        assert_eq!(ticket(copy).settle_event, Some(TicketEvent::CopyDone));
        assert_eq!(
            ticket(scanout).settle_event,
            None,
            "scanout must stay open when flip evidence is absent"
        );
    }
}
