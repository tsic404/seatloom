//! Production bridge between real Seat frame events and the deterministic
//! render scheduling models (C-PD3-C-PD6, C-US1-C-US6).
//!
//! The coordinator owns the control-plane state only. Device grants and
//! probe results arrive from the managed device authority; ordinary frame
//! admission, presentation and read-ticket settlement are driven by the
//! actual producer socket path rather than by model-only tests.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use seatloom_core::{Clock, OutputConfig, SystemClock, WireMessage, FOURCC_AR24, SYNC_TYPE_FILE};
use seatloom_protocol::{BufferDescriptor, Message, Reason, SubmitBuffer};

use crate::frame_scheduling::{
    choose_path, AdmissionError, BufferLedger, DeviceProfile, DeviceProfileTable, DeviceQueue,
    EffectNode, EffectTarget, KmsResult, PathConditions, PresentationGate, PresentationPath,
    PresentedRoute, ProfileKey, ReaderKind, ReaderRequest, Rect, TicketEvent,
};
use crate::gpu_workers::{
    ApiPreference, ApiProof, DeviceGrant, DomainId, FormatSupport, GpuId, GpuPool, OutputId,
    ProbeOutcome, ProbeResult, ProbeToken, RenderApi, RenderNode, SeatId, TargetRequirement,
    TargetSelection, WorkerState,
};
use crate::host_render::{
    BackendFamilyWire, CandidateCapabilitiesWire, CapabilityStateWire, CapabilityValueWire,
    FormatSupportWire, SyncSupportWire, SystemCandidateWire,
};
use crate::managed_session::DeviceNode;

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
}

#[derive(Debug, Clone)]
pub struct ProbeRequest {
    pub gpu: GpuId,
    pub gpu_generation: u64,
    pub worker_generation: u64,
    pub topology_generation: u64,
    pub device: DeviceNode,
    pub outputs: Vec<OutputId>,
}

#[derive(Debug, Clone)]
pub struct SoftwareProbeRequest {
    pub worker_generation: u64,
    pub topology_generation: u64,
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
}

#[derive(Debug, Clone)]
pub struct ProbeEvidence {
    pub result: ProbeResult,
    pub profiles: Vec<ManagedDeviceProfile>,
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
    binding_generation: u64,
    ledger_buffer: u64,
    scanout_ticket: Option<u64>,
    copy_ticket: Option<u64>,
    cpu_ticket: Option<u64>,
    software: bool,
    software_task: Option<SoftwareTaskResult>,
    full_frame: bool,
    path: PresentationPath,
}

struct SoftwareAttempt {
    worker_generation: u64,
    proof: Option<ApiProof>,
}

/// One current render candidate for the operations capability snapshot.
/// Unlike the Host projection this includes unknown and unsupported
/// candidates so their failure stage can be inspected.
pub struct RenderSnapshotCandidate {
    pub kind: &'static str,
    pub domain_ownership: &'static str,
    pub domain_count: u64,
    pub generation: u64,
    pub gpu_generation: Option<u64>,
    pub topology_generation: Option<u64>,
    pub worker_generation: Option<u64>,
    pub api: RenderApi,
    pub proof: Option<ApiProof>,
    pub worker_state: Option<WorkerState>,
    pub profile_count: u64,
    pub profile_selected: Option<String>,
    pub profile_source: Option<&'static str>,
    pub outputs: Vec<OutputId>,
}

pub struct RenderPlane {
    provider: Arc<dyn RenderDeviceProvider>,
    pool: GpuPool,
    profiles: DeviceProfileTable,
    queue: DeviceQueue,
    ledger: BufferLedger,
    gate: PresentationGate,
    outputs: BTreeMap<OutputId, OutputRenderSpec>,
    devices: BTreeSet<GpuId>,
    device_nodes: BTreeMap<GpuId, DeviceNode>,
    device_outputs: BTreeMap<GpuId, Vec<OutputId>>,
    probe_tokens: BTreeMap<GpuId, ProbeToken>,
    profile_rejections: BTreeMap<GpuId, String>,
    logged_domains: BTreeMap<DomainId, SeatId>,
    software: Option<ApiProof>,
    software_attempt: Option<SoftwareAttempt>,
    software_worker_generation: Option<u64>,
    software_selected_profiles: BTreeMap<DomainId, ProfileKey>,
    pending: BTreeMap<(u64, u64), PendingFrame>,
    quarantined_outputs: BTreeSet<OutputId>,
    issued_tickets: Vec<u64>,
    next_ledger_buffer: u64,
    now_override_ns: Option<u64>,
    admitted_count: u64,
    presented_count: u64,
    rejected_count: u64,
    last_rejection: Option<PlaneRejection>,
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
                },
            );
        }
        Self {
            provider,
            pool: GpuPool::new(QUEUE_QUOTA_LIMIT, TRUSTED_QUOTA_LIMIT),
            profiles: DeviceProfileTable::new(),
            queue: DeviceQueue::new(),
            ledger: BufferLedger::new(),
            gate: PresentationGate::new(),
            outputs: specs,
            devices: BTreeSet::new(),
            device_nodes: BTreeMap::new(),
            device_outputs: BTreeMap::new(),
            probe_tokens: BTreeMap::new(),
            profile_rejections: BTreeMap::new(),
            logged_domains: BTreeMap::new(),
            software: None,
            software_attempt: None,
            software_worker_generation: None,
            software_selected_profiles: BTreeMap::new(),
            pending: BTreeMap::new(),
            quarantined_outputs: BTreeSet::new(),
            issued_tickets: Vec::new(),
            next_ledger_buffer: 1,
            now_override_ns: None,
            admitted_count: 0,
            presented_count: 0,
            rejected_count: 0,
            last_rejection: None,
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

    pub fn profile_key(gpu: GpuId, api: RenderApi, descriptor: &BufferDescriptor) -> ProfileKey {
        ProfileKey {
            gpu,
            api: api.label().to_string(),
            format: format!("{:08x}:{}", descriptor.fourcc, descriptor.modifier),
            sync: descriptor.sync_type.to_string(),
        }
    }

    fn software_profile_id(key: &ProfileKey) -> String {
        format!(
            "software-profile-{}-{}",
            key.format.replace(':', "-"),
            key.sync
        )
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
        devices.insert(gpu);
        self.device_nodes.insert(gpu, node.clone());
        self.device_outputs.insert(gpu, outputs.to_vec());
        self.profiles.remove_gpu(gpu);
        self.profile_rejections.remove(&gpu);
        self.probe_tokens.remove(&gpu);
        self.clear_software();
        self.pool.seal_current_worker(gpu);
        self.provider.retire_worker(gpu);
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

    fn probe_software(&mut self) {
        self.software_selected_profiles.clear();
        let Some(device) = self
            .device_nodes
            .values()
            .find(|node| self.provider.render_nodes(node).is_empty())
            .or_else(|| self.device_nodes.values().next())
            .cloned()
        else {
            return;
        };
        let mut outputs = self
            .device_outputs
            .values()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        outputs.sort_unstable();
        outputs.dedup();
        let worker_generation = self.pool.allocate_software_generation();
        self.software_attempt = Some(SoftwareAttempt {
            worker_generation,
            proof: None,
        });
        let topology_generation = self.pool.topology_generation();
        let request = SoftwareProbeRequest {
            worker_generation,
            topology_generation,
            device_identity: device.control_domain(),
            outputs: outputs.clone(),
        };
        self.provider.retire_worker(0);
        let Some(mut evidence) = self.provider.probe_software(&request) else {
            return;
        };
        self.software_attempt = Some(SoftwareAttempt {
            worker_generation,
            proof: evidence.result.software.clone(),
        });
        evidence.profiles.retain(|row| {
            row.profile.key.gpu == 0 && row.profile.key.api == RenderApi::Software.label()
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
        self.software = Some(proof.clone());
        self.software_worker_generation = Some(worker_generation);
        for domain in self.logged_domains.keys().copied().collect::<Vec<_>>() {
            self.pool
                .set_software_evidence_at(domain, proof.clone(), worker_generation);
        }
        let probe_request = ProbeRequest {
            gpu: 0,
            gpu_generation: 0,
            worker_generation,
            topology_generation,
            device,
            outputs,
        };
        self.install_profiles(&probe_request, &evidence);
        self.rebind_logged_domains();
    }

    fn begin_probe(&mut self, gpu: GpuId) -> Result<(), String> {
        self.pool.set_now(self.now_ns());
        match self.pool.begin_probe(gpu, PROBE_TIMEOUT_NS) {
            Ok(token) => {
                self.probe_tokens.insert(gpu, token);
                Ok(())
            }
            Err(err) => Err(format!("worker probe could not start: {err:?}")),
        }
    }

    fn run_pending_probe(&mut self, gpu: GpuId) {
        let Some(token) = self.probe_tokens.get(&gpu).copied() else {
            return;
        };
        let Some(device) = self.device_nodes.get(&gpu).cloned() else {
            return;
        };
        let request = ProbeRequest {
            gpu,
            gpu_generation: token.gpu_generation(),
            worker_generation: token.worker_generation(),
            topology_generation: self.pool.topology_generation(),
            device,
            outputs: self.device_outputs.get(&gpu).cloned().unwrap_or_default(),
        };
        let Some(mut evidence) = self.provider.probe(&request) else {
            return;
        };
        self.probe_tokens.remove(&gpu);
        self.pool.set_now(self.now_ns());
        let outcome = self.pool.finish_probe(token, evidence.result.clone());
        if matches!(outcome, ProbeOutcome::Accepted { .. }) {
            // The software tier is bound to the dedicated software Worker at
            // key 0; hardware-probe capability fields are never adopted here.
            evidence.profiles.retain(|row| {
                !(row.profile.key.gpu == 0 && row.profile.key.api == RenderApi::Software.label())
            });
            self.install_profiles(&request, &evidence);
            self.rebind_logged_domains();
        } else {
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
        }
    }

    fn clear_software(&mut self) {
        self.software = None;
        self.software_attempt = None;
        self.software_worker_generation = None;
        self.software_selected_profiles.clear();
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
        for domain in &affected {
            self.queue.revoke(*domain, worker_generation, 0);
        }
        self.software = None;
        self.software_attempt = None;
        self.software_worker_generation = None;
        self.software_selected_profiles.clear();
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

    fn install_profiles(&mut self, request: &ProbeRequest, evidence: &ProbeEvidence) {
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
                &evidence.result,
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
        self.software_selected_profiles.remove(&domain);
    }

    pub fn reset_gpus(&mut self) {
        let _ = self.seal_software_tier();
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        for gpu in devices {
            self.provider.retire_worker(gpu);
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
                self.run_pending_probe(gpu);
            }
        }
        self.reprobe_software_if_display_only();
    }

    pub fn reselect_topology(&mut self) {
        let _ = self.seal_software_tier();
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        for gpu in devices {
            self.provider.retire_worker(gpu);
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
                    self.run_pending_probe(gpu);
                }
            }
        }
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

    pub fn quarantine_output(&mut self, output: OutputId) {
        self.quarantined_outputs.insert(output);
        let devices = self.devices.iter().copied().collect::<Vec<_>>();
        for gpu in devices {
            self.pool.detach_output(gpu, output);
        }
    }

    pub fn reprobe_output(&mut self, output: OutputId) {
        self.quarantined_outputs.remove(&output);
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
        let output = self
            .outputs
            .get(&submit.output_id)
            .ok_or_else(|| PlaneRejection::new(Reason::Invalid, "unknown output"))?;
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
        let (gpu, api, worker_generation, gpu_generation, software) =
            match self
                .pool
                .select_target(domain, &requirement, ApiPreference::Auto)
            {
                TargetSelection::Hardware { gpu, api } => {
                    let worker_generation = self
                        .pool
                        .hardware_worker_generations()
                        .get(&gpu)
                        .copied()
                        .ok_or_else(|| {
                            PlaneRejection::new(Reason::NotReady, "worker generation missing")
                        })?;
                    let gpu_generation = self.pool.gpu_generation(gpu).ok_or_else(|| {
                        PlaneRejection::new(Reason::NotReady, "GPU generation missing")
                    })?;
                    (gpu, api, worker_generation, gpu_generation, false)
                }
                TargetSelection::Software { api } => {
                    let worker_generation = self
                        .pool
                        .software_worker_generation(domain)
                        .ok_or_else(|| {
                            PlaneRejection::new(
                                Reason::NotReady,
                                "software worker generation missing",
                            )
                        })?;
                    (0, api, worker_generation, 0, true)
                }
                TargetSelection::Disabled => {
                    return Err(PlaneRejection::new(Reason::NotReady, "no ready GPU worker"))
                }
                TargetSelection::Unavailable(failure) => {
                    return Err(PlaneRejection::new(failure.reason(), "target unsupported"))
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

        self.validate_effects(domain, gpu, api, &mut requirement, submit, &output.config)?;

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
            if !output.config.full_system_composition {
                return Err(PlaneRejection::new(
                    Reason::Unsupported,
                    "software worker output path is not verified for output",
                ));
            }
            PresentationPath::FullComposition
        } else {
            self.choose_dispatch_path(domain, descriptor, submit, &output.config)?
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
        let full_frame = self.is_full_frame(descriptor, submit, &output.config);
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
                binding_generation,
                ledger_buffer,
                scanout_ticket: None,
                copy_ticket: None,
                cpu_ticket: None,
                software,
                software_task: None,
                full_frame,
                path,
            },
        );
        if software {
            self.software_selected_profiles.insert(domain, key);
        }
        self.admitted_count += 1;
        Ok(())
    }

    fn validate_effects(
        &self,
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
            match self
                .pool
                .select_target(domain, requirement, ApiPreference::Explicit(api))
            {
                TargetSelection::Hardware { gpu: selected, .. } if selected == gpu => {}
                TargetSelection::Hardware { .. } => {
                    return Err(PlaneRejection::new(
                        Reason::Conflict,
                        "effect target resolved to another GPU",
                    ))
                }
                TargetSelection::Unavailable(failure) => {
                    return Err(PlaneRejection::new(
                        failure.reason(),
                        "effect unsupported by worker",
                    ))
                }
                _ => {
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
        let (input, output) = self.software_task_paths(connection, frame_id);
        let _ =
            std::fs::create_dir_all(input.parent().unwrap_or_else(|| std::path::Path::new("/")));
        let actual_input_checksum =
            crate::gpu_workers::fnv1a(&std::fs::read(&input).unwrap_or_default());
        let expected_output_bytes = expected_task_bytes(descriptor);
        let result = self.provider.execute_software_task(
            &SoftwareTaskRequest {
                task_id,
                worker_generation,
                width: descriptor.width,
                height: descriptor.height,
                sync_type: descriptor.sync_type,
                input: input.clone(),
                output: output.clone(),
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
        }) else {
            let rejection = PlaneRejection::new(
                Reason::NotReady,
                format!(
                    "software worker {worker_generation} task for domain {domain} did not produce verified evidence"
                ),
            );
            self.cancel_pending_frame(connection, frame_id, rejection.detail.clone());
            return Err(rejection);
        };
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
                .filter(|_| pending.software_task.is_some())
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

    pub fn outputs(&self) -> Vec<OutputId> {
        self.outputs.keys().copied().collect()
    }

    pub fn output_reachable(&self, output_id: OutputId) -> bool {
        !self.quarantined_outputs.contains(&output_id)
    }

    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    pub fn ready_worker_generations(&self) -> BTreeMap<GpuId, u64> {
        self.pool.hardware_worker_generations()
    }

    pub fn software_worker_generation(&self, domain: DomainId) -> Option<u64> {
        self.pool.software_worker_generation(domain)
    }

    pub fn software_proof(&self) -> Option<&ApiProof> {
        self.software.as_ref()
    }

    pub fn logged_domains(&self) -> Vec<DomainId> {
        self.logged_domains.keys().copied().collect()
    }

    pub fn capability_revision(&self) -> u64 {
        self.pool.capability_revision()
    }

    pub fn topology_generation(&self) -> u64 {
        self.pool.topology_generation()
    }

    /// Stable capability projection for one Domain and output. Only proven
    /// Workers with a matching validated profile row become candidates; a
    /// missing path is represented by the candidate being absent so Host
    /// selection disables rendering instead of trusting stale capability.
    pub fn render_host_candidates(
        &self,
        domain: DomainId,
        output_id: OutputId,
    ) -> Vec<SystemCandidateWire> {
        let output_state = if self.quarantined_outputs.contains(&output_id) {
            CapabilityStateWire::Unsupported
        } else {
            CapabilityStateWire::Verified
        };
        let mut candidates = Vec::new();
        if let (Some(proof), Some(worker_generation)) = (
            self.software.as_ref(),
            self.software_worker_generation(domain),
        ) {
            if let Some(profile) = host_profile(&self.profiles, 0, "software") {
                candidates.push(host_candidate(
                    domain,
                    output_state,
                    1,
                    BackendFamilyWire::CpuSoftware,
                    proof,
                    profile,
                    worker_generation,
                    "software",
                ));
            }
        }
        for (gpu, worker_generation) in self.ready_worker_generations() {
            let Some(worker) = self.pool.worker(worker_generation) else {
                continue;
            };
            if worker.state != WorkerState::Ready {
                continue;
            }
            for (index, proof) in worker.result.proofs.iter().enumerate() {
                if proof.api == RenderApi::Software {
                    continue;
                }
                let Some(profile) = host_profile(&self.profiles, gpu, proof.api.label()) else {
                    continue;
                };
                candidates.push(host_candidate(
                    domain,
                    output_state,
                    1000 + gpu * 10 + index as u64,
                    backend_family(proof.api),
                    proof,
                    profile,
                    worker_generation,
                    &format!("gpu:{gpu}"),
                ));
            }
        }
        candidates
    }

    /// A render path is effective only when a proven Worker is bound to a
    /// validated device profile row, so capability announcement matches the
    /// path that can actually admit and settle a frame.
    pub fn render_path_available(&self) -> bool {
        let software_ready = self.software.is_some()
            && self.software_worker_generation.is_some()
            && self
                .profiles
                .iter()
                .any(|profile| profile.key.gpu == 0 && profile.key.api == "software");
        let hardware_ready = !self.ready_worker_generations().is_empty()
            && self
                .profiles
                .iter()
                .any(|profile| profile.key.gpu != 0 && profile.key.api != "software");
        software_ready || hardware_ready
    }

    pub fn snapshot_candidates(&self) -> Vec<RenderSnapshotCandidate> {
        let mut candidates = Vec::new();
        if let Some(attempt) = &self.software_attempt {
            let profile_count = self
                .profiles
                .iter()
                .filter(|profile| profile.key.gpu == 0 && profile.key.api == "software")
                .count() as u64;
            let profile_count = if self.software.is_some() {
                profile_count
            } else {
                0
            };
            let source = if profile_count > 0 {
                Some("package-profile")
            } else if attempt.proof.is_some() {
                Some("runtime-probe")
            } else {
                None
            };
            for domain in self.logged_domains.keys().copied() {
                let worker_generation = self
                    .pool
                    .software_worker_generation(domain)
                    .or(Some(attempt.worker_generation));
                let selected = if profile_count > 0 {
                    self.software_selected_profiles
                        .get(&domain)
                        .filter(|key| self.profiles.iter().any(|profile| &profile.key == *key))
                        .map(Self::software_profile_id)
                } else {
                    None
                };
                candidates.push(RenderSnapshotCandidate {
                    kind: "software",
                    domain_ownership: "per_domain",
                    domain_count: 1,
                    generation: attempt.worker_generation,
                    gpu_generation: None,
                    topology_generation: None,
                    worker_generation,
                    api: RenderApi::Software,
                    proof: attempt.proof.clone(),
                    worker_state: None,
                    profile_count,
                    profile_selected: selected,
                    profile_source: source,
                    outputs: self.outputs.keys().copied().collect(),
                });
            }
        }
        for hardware in self.pool.hardware_candidates() {
            let generation = hardware
                .worker_generation
                .or(hardware.gpu_generation)
                .unwrap_or(1);
            if hardware.proofs.is_empty() {
                let profile_count = self
                    .profiles
                    .iter()
                    .filter(|profile| {
                        profile.key.gpu == hardware.gpu && profile.key.api != "software"
                    })
                    .count() as u64;
                candidates.push(RenderSnapshotCandidate {
                    kind: "gpu",
                    domain_ownership: "system",
                    domain_count: self.logged_domains.len() as u64,
                    generation,
                    gpu_generation: hardware.gpu_generation,
                    topology_generation: Some(self.pool.topology_generation()),
                    worker_generation: hardware.worker_generation,
                    api: RenderApi::Vulkan,
                    proof: None,
                    worker_state: hardware.worker_state,
                    profile_count,
                    profile_selected: None,
                    profile_source: (profile_count > 0).then_some("package-profile"),
                    outputs: hardware.outputs.clone(),
                });
                continue;
            }
            for proof in &hardware.proofs {
                if proof.api == RenderApi::Software {
                    continue;
                }
                let profile_count = self
                    .profiles
                    .iter()
                    .filter(|profile| {
                        profile.key.gpu == hardware.gpu && profile.key.api == proof.api.label()
                    })
                    .count() as u64;
                candidates.push(RenderSnapshotCandidate {
                    kind: "gpu",
                    domain_ownership: "system",
                    domain_count: self.logged_domains.len() as u64,
                    generation,
                    gpu_generation: hardware.gpu_generation,
                    topology_generation: Some(self.pool.topology_generation()),
                    worker_generation: hardware.worker_generation,
                    api: proof.api,
                    proof: Some(proof.clone()),
                    worker_state: hardware.worker_state,
                    profile_count,
                    profile_selected: None,
                    profile_source: (profile_count > 0).then_some("package-profile"),
                    outputs: hardware.outputs.clone(),
                });
            }
        }
        candidates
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

fn backend_family(api: RenderApi) -> BackendFamilyWire {
    match api {
        RenderApi::Vulkan => BackendFamilyWire::Vulkan,
        RenderApi::Gl => BackendFamilyWire::OpenGl,
        RenderApi::Gles => BackendFamilyWire::OpenGlEs,
        RenderApi::Software => BackendFamilyWire::CpuSoftware,
    }
}

/// Pick the validated profile row for the format Host negotiates. Host
/// requires rgba8/linear with an explicit fence, which corresponds to the
/// AR24 linear proof format and file sync type; a row for another format
/// cannot admit the advertised capability.
fn host_profile<'a>(
    profiles: &'a DeviceProfileTable,
    gpu: GpuId,
    api: &str,
) -> Option<&'a DeviceProfile> {
    let format = format!("{:08x}:0", FOURCC_AR24);
    profiles.iter().find(|profile| {
        profile.key.gpu == gpu
            && profile.key.api == api
            && profile.key.format == format
            && profile.key.sync == SYNC_TYPE_FILE.to_string()
    })
}

#[allow(clippy::too_many_arguments)]
fn host_candidate(
    domain: DomainId,
    output_state: CapabilityStateWire,
    capability_id: u64,
    api: BackendFamilyWire,
    proof: &ApiProof,
    profile: &DeviceProfile,
    worker_generation: u64,
    device: &str,
) -> SystemCandidateWire {
    let handoff_proven = proof.fence_proven && proof.acquire_proven && proof.release_proven;
    let io_state = if handoff_proven {
        CapabilityStateWire::Verified
    } else {
        CapabilityStateWire::Unknown
    };
    let rgba_proven = proof
        .formats
        .iter()
        .any(|format| format.fourcc == FOURCC_AR24 && format.modifier == 0)
        && handoff_proven;
    let formats = if rgba_proven {
        vec![FormatSupportWire {
            format: "rgba8".to_string(),
            modifier: "linear".to_string(),
            import: io_state,
            export: io_state,
        }]
    } else {
        Vec::new()
    };
    let sync = if proof.sync_types.contains(&SYNC_TYPE_FILE) && handoff_proven {
        vec![SyncSupportWire {
            acquire: "explicit".to_string(),
            release: "explicit".to_string(),
            state: CapabilityStateWire::Verified,
        }]
    } else {
        Vec::new()
    };
    let max_texture_size = if proof.max_width > 0 && proof.max_height > 0 {
        CapabilityValueWire::Verified {
            value: [proof.max_width, proof.max_height],
        }
    } else {
        CapabilityValueWire::Unknown
    };
    let storage_bytes = u64::from(proof.max_width)
        .saturating_mul(u64::from(proof.max_height))
        .saturating_mul(4);
    SystemCandidateWire {
        capability_id,
        api,
        reachable: true,
        capabilities: CandidateCapabilitiesWire {
            queue: CapabilityStateWire::Verified,
            output_reachable: output_state,
            formats,
            sync,
            color: if rgba_proven {
                CapabilityStateWire::Verified
            } else {
                CapabilityStateWire::Unknown
            },
            alpha: if rgba_proven {
                CapabilityStateWire::Verified
            } else {
                CapabilityStateWire::Unknown
            },
            max_texture_size,
            max_inflight: if profile.max_queue_depth > 0 {
                CapabilityValueWire::Verified {
                    value: profile.max_queue_depth,
                }
            } else {
                CapabilityValueWire::Unknown
            },
            time_budget_ns: if profile.target_ns > 0 {
                CapabilityValueWire::Verified {
                    value: profile.target_ns,
                }
            } else {
                CapabilityValueWire::Unknown
            },
            storage_budget_bytes: if storage_bytes > 0 {
                CapabilityValueWire::Verified {
                    value: storage_bytes,
                }
            } else {
                CapabilityValueWire::Unknown
            },
            // The validated profile's verified cost bound is the only
            // execution ceiling recorded at this layer; Host compares it
            // against its required execution units.
            execution_budget: if profile.verified_cost_bound_ns > 0 {
                CapabilityValueWire::Verified {
                    value: profile.verified_cost_bound_ns,
                }
            } else {
                CapabilityValueWire::Unknown
            },
            effect_nodes: BTreeSet::new(),
        },
        failure: None,
        driver_version: String::new(),
        device_id: device.to_string(),
        device_name: device.to_string(),
        worker_generation,
        domain_bindings: BTreeSet::from([domain]),
        probe_stage: None,
    }
}

fn expected_task_bytes(descriptor: &BufferDescriptor) -> u64 {
    u64::from(descriptor.width)
        .saturating_mul(u64::from(descriptor.height))
        .saturating_mul(4)
}

fn profile_matches_probe(profile: &DeviceProfile, gpu: GpuId, result: &ProbeResult) -> bool {
    if profile.key.gpu != gpu {
        return false;
    }
    let proof = if profile.key.api == RenderApi::Software.label() {
        result
            .software
            .as_ref()
            .filter(|proof| proof.fence_proven && proof.api == RenderApi::Software)
    } else {
        result
            .proofs
            .iter()
            .find(|proof| proof.fence_proven && proof.api.label() == profile.key.api)
    };
    let Some(proof) = proof else {
        return false;
    };
    let format_ok = proof
        .formats
        .iter()
        .any(|format| format!("{:08x}:{}", format.fourcc, format.modifier) == profile.key.format);
    let sync_ok = profile
        .key
        .sync
        .parse::<u16>()
        .ok()
        .is_some_and(|sync| proof.sync_types.contains(&sync));
    format_ok && sync_ok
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
                binding_generation: 1,
                ledger_buffer: 1,
                scanout_ticket: Some(scanout),
                copy_ticket: Some(copy),
                cpu_ticket: Some(cpu),
                software,
                software_task,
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
