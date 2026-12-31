//! Production bridge between real Seat frame events and the deterministic
//! render scheduling models (C-PD3-C-PD6, C-US1-C-US6).
//!
//! The coordinator owns the control-plane state only. Device grants and
//! probe results arrive from the managed device authority; ordinary frame
//! admission, presentation and read-ticket settlement are driven by the
//! actual producer socket path rather than by model-only tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use seatloom_core::{Clock, OutputConfig, SystemClock, WireMessage};
use seatloom_protocol::{BufferDescriptor, Message, Reason, SubmitBuffer};

use crate::frame_scheduling::{
    choose_path, AdmissionError, BufferLedger, DeviceProfile, DeviceProfileTable, DeviceQueue,
    EffectNode, EffectTarget, KmsResult, PathConditions, PresentationGate, PresentationPath,
    PresentedRoute, ProfileKey, ReaderKind, ReaderRequest, Rect, TicketEvent,
};
use crate::gpu_workers::{
    ApiPreference, DeviceGrant, DomainId, FormatSupport, GpuId, GpuPool, OutputId, ProbeOutcome,
    ProbeResult, ProbeToken, RenderApi, RenderNode, SeatId, TargetRequirement, TargetSelection,
};
use crate::managed_session::DeviceNode;

const PROBE_TIMEOUT_NS: u64 = 5_000_000_000;
const QUEUE_QUOTA_LIMIT: u32 = 4;
const TRUSTED_QUOTA_LIMIT: u32 = 8;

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

    /// Stop the supervised Worker for a GPU before its generation changes.
    fn retire_worker(&self, gpu: GpuId) {
        let _ = gpu;
    }

    /// Report the Worker generation if the supervised process already exited.
    fn exited_worker(&self, gpu: GpuId) -> Option<u64> {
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
    pub device: DeviceNode,
    pub outputs: Vec<OutputId>,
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
    full_frame: bool,
    path: PresentationPath,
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
    pending: BTreeMap<(u64, u64), PendingFrame>,
    quarantined_outputs: BTreeSet<OutputId>,
    issued_tickets: Vec<u64>,
    next_ledger_buffer: u64,
    now_override_ns: Option<u64>,
    admitted_count: u64,
    presented_count: u64,
    rejected_count: u64,
    last_rejection: Option<PlaneRejection>,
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
            pending: BTreeMap::new(),
            quarantined_outputs: BTreeSet::new(),
            issued_tickets: Vec::new(),
            next_ledger_buffer: 1,
            now_override_ns: None,
            admitted_count: 0,
            presented_count: 0,
            rejected_count: 0,
            last_rejection: None,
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
        self.pool.seal_current_worker(gpu);
        self.provider.retire_worker(gpu);
        if let Err(err) = self.begin_probe(gpu) {
            self.last_rejection = Some(PlaneRejection::new(Reason::NotReady, err.clone()));
            return Err(err);
        }
        self.run_pending_probe(gpu);
        Ok(())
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
        let Some(evidence) = self.provider.probe(&request) else {
            return;
        };
        self.probe_tokens.remove(&gpu);
        self.pool.set_now(self.now_ns());
        let outcome = self.pool.finish_probe(token, evidence.result.clone());
        if matches!(outcome, ProbeOutcome::Accepted { .. }) {
            self.install_profiles(&request, &evidence);
            self.rebind_logged_domains();
        } else {
            self.profiles.remove_gpu(gpu);
            self.profile_rejections.remove(&gpu);
        }
    }

    fn install_profiles(&mut self, request: &ProbeRequest, evidence: &ProbeEvidence) {
        let identity = request.device.control_domain();
        let mut rejection = None;
        let mut installed = 0usize;
        for row in &evidence.profiles {
            let reason = if row.gpu_generation != request.gpu_generation
                || row.worker_generation != request.worker_generation
            {
                Some("profile evidence is from a stale GPU or Worker generation")
            } else if row.device_identity != identity {
                Some("profile evidence belongs to another device")
            } else if !profile_matches_probe(&row.profile, request.gpu, &evidence.result) {
                Some("profile does not match the current probe capabilities")
            } else {
                None
            };
            if let Some(reason) = reason {
                rejection = Some(reason.to_string());
                continue;
            }
            self.profiles.insert(row.profile.clone());
            installed += 1;
        }
        if installed > 0 {
            self.profile_rejections.remove(&request.gpu);
        } else if let Some(reason) = rejection {
            self.profile_rejections.insert(request.gpu, reason);
        } else {
            self.profile_rejections.remove(&request.gpu);
        }
    }

    pub fn login_domain(&mut self, domain: DomainId, seat: SeatId) {
        self.logged_domains.insert(domain, seat);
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
        if ready.is_empty() {
            return;
        }
        let gpus = ready.into_iter().collect::<Vec<_>>();
        if self.pool.binding(domain).is_some_and(|binding| {
            binding.gpus.len() == gpus.len() && binding.gpus.iter().all(|gpu| gpus.contains(gpu))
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
        let mut worker_generation = 0;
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

    pub fn reset_gpus(&mut self) {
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
    }

    pub fn reselect_topology(&mut self) {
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
        let (gpu, api) = match self
            .pool
            .select_target(domain, &requirement, ApiPreference::Auto)
        {
            TargetSelection::Hardware { gpu, api } => (gpu, api),
            TargetSelection::Disabled => {
                return Err(PlaneRejection::new(Reason::NotReady, "no ready GPU worker"))
            }
            TargetSelection::Software { .. } => {
                return Err(PlaneRejection::new(
                    Reason::Unsupported,
                    "software worker is not enabled for ordinary frames",
                ))
            }
            TargetSelection::Unavailable(failure) => {
                return Err(PlaneRejection::new(failure.reason(), "target unsupported"))
            }
        };

        let worker_generation = self
            .pool
            .hardware_worker_generations()
            .get(&gpu)
            .copied()
            .ok_or_else(|| PlaneRejection::new(Reason::NotReady, "worker generation missing"))?;
        let gpu_generation = self
            .pool
            .gpu_generation(gpu)
            .ok_or_else(|| PlaneRejection::new(Reason::NotReady, "GPU generation missing"))?;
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

        let path = self.choose_dispatch_path(domain, descriptor, submit, &output.config)?;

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
                full_frame,
                path,
            },
        );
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
    pub fn observe_outcome(&mut self, connection: u64, messages: &[WireMessage]) {
        for wire in messages {
            match &wire.message {
                Message::Accepted(accepted) => {
                    self.on_accepted(connection, accepted.frame_id);
                }
                Message::Presented(presented) => {
                    self.on_presented(connection, presented.frame_id);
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

    fn on_presented(&mut self, connection: u64, frame_id: u64) {
        let Some(pending) = self.pending.remove(&(connection, frame_id)) else {
            return;
        };
        if let Some(copy_ticket) = pending.copy_ticket {
            let _ = self.ledger.settle_ticket(
                copy_ticket,
                TicketEvent::CopyDone,
                pending.worker_generation,
                false,
            );
        }
        let _ = self
            .ledger
            .flip_output(pending.output, pending.worker_generation);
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

    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    pub fn ready_worker_generations(&self) -> BTreeMap<GpuId, u64> {
        self.pool.hardware_worker_generations()
    }

    #[cfg(test)]
    pub fn proof_for_test() -> crate::gpu_workers::ApiProof {
        crate::gpu_workers::ApiProof {
            api: RenderApi::Vulkan,
            fence_proven: true,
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

fn profile_matches_probe(profile: &DeviceProfile, gpu: GpuId, result: &ProbeResult) -> bool {
    if profile.key.gpu != gpu {
        return false;
    }
    let Some(proof) = result
        .proofs
        .iter()
        .find(|proof| proof.fence_proven && proof.api.label() == profile.key.api)
    else {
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
