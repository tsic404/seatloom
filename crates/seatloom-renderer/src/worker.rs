//! Production Worker loop (M-13, C-95, AC-211/214/217).
//!
//! Admission, session binding and generation checks all happen here before
//! any executor touches descriptors. A ticket that fails admission returns a
//! rejection receipt with zero consumption; an API-instance loss stops the
//! Worker from accepting tickets until the control plane re-probes it in
//! place with a new `api_instance_generation`.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsRawFd, OwnedFd};

use seatloom_protocol::worker::{
    decode_worker_payload, probe_targets, recv_worker_frame, required_probe_keys,
    send_worker_frame, validate_ticket_admission, ApiInstanceRebuildNotice, GenerationBinding,
    OwnedObjectDescriptor, ProbeCombination, ProbeItemRecord, ProbeItemResult, ProbeRequestRecord,
    ProbeResponseRecord, ProbeTarget, TaskReceiptRecord, TaskTicketRecord, TicketRejection,
    WorkerApiProof, WorkerRebuildRequest, WorkerRecordKind,
};

use crate::executor::{
    monotonic_ns, rejection_receipt, ExecutionError, SoftwareExecutor, TaskExecution, TaskExecutor,
};
use crate::hardware::{evidence_defect, unverified_proof, EglExecutor};
use crate::session::WorkerSession;
use crate::software::{self, ProofItem};
use crate::vulkan::{measured_unavailable_proof, VulkanExecutor};

const PROBE_SOURCE: &str = "worker_probe";

pub fn usage() -> ! {
    eprintln!(
        "usage: seatloom-renderer [worker [--no-hardware-probe] | software [--output FILE] [--width N] [--height N]]"
    );
    std::process::exit(2)
}

fn to_wire_proof(proof: &software::ApiProof) -> WorkerApiProof {
    WorkerApiProof {
        api: proof.api.clone(),
        fence_proven: proof.fence_proven,
        acquire_proven: proof.acquire_proven,
        release_proven: proof.release_proven,
        formats: proof
            .formats
            .iter()
            .map(|format| seatloom_protocol::worker::WorkerFormatSupport {
                fourcc: format.fourcc,
                modifier: format.modifier,
            })
            .collect(),
        sync_types: proof.sync_types.clone(),
        max_width: proof.max_width,
        max_height: proof.max_height,
        effects: proof.effects.clone(),
    }
}

fn combination(api: &str, binding: &GenerationBinding, target: &ProbeTarget) -> ProbeCombination {
    ProbeCombination {
        api: api.to_string(),
        gpu_generation: binding.gpu_generation,
        api_instance_generation: binding.api_instance_generation,
        fourcc: target.fourcc,
        modifier: target.modifier,
        direction: target.direction.clone(),
        sync_type: target.sync_type,
        output: target.output,
        plane_constraint: target.plane_constraint.clone(),
    }
}

fn probe_item(
    key: &str,
    api: &str,
    binding: &GenerationBinding,
    target: &ProbeTarget,
    result: ProbeItemResult,
    reason_key: Option<&str>,
    observed: Option<String>,
) -> ProbeItemRecord {
    ProbeItemRecord {
        key: key.to_string(),
        api: api.to_string(),
        api_version: None,
        driver_version: None,
        combination: combination(api, binding, target),
        result,
        failure_stage: None,
        reason_key: reason_key.map(str::to_string),
        observed,
        evidence_source: PROBE_SOURCE.to_string(),
    }
}

fn proof_item_record(
    item: Option<&ProofItem>,
) -> (ProbeItemResult, Option<String>, Option<String>) {
    match item {
        Some(ProofItem::Verified(observed)) => {
            (ProbeItemResult::Verified, None, Some(observed.clone()))
        }
        Some(ProofItem::Unsupported(reason)) => {
            (ProbeItemResult::Unsupported, Some(reason.clone()), None)
        }
        Some(ProofItem::Unknown(reason)) => (ProbeItemResult::Unknown, Some(reason.clone()), None),
        Some(ProofItem::NotApplicable(reason)) => {
            (ProbeItemResult::NotApplicable, Some(reason.clone()), None)
        }
        None => (
            ProbeItemResult::Unknown,
            Some("not_probed".to_string()),
            None,
        ),
    }
}

fn probe_proof_items(
    binding: &GenerationBinding,
    proof: &software::ApiProof,
    outputs: &[u64],
) -> Vec<ProbeItemRecord> {
    let api = proof.api.as_str();
    let formats: Vec<(u32, u64)> = proof
        .formats
        .iter()
        .map(|format| (format.fourcc, format.modifier))
        .collect();
    let mut targets = probe_targets(&formats, &proof.sync_types, outputs);
    let diagnostic_only = targets.is_empty();
    if diagnostic_only {
        // APIs without a verified format still publish their per-item probe
        // record so the control plane can see which key failed and why.
        targets.push(ProbeTarget {
            fourcc: None,
            modifier: None,
            direction: Some(seatloom_protocol::worker::PROBE_DIRECTION_IMPORT.to_string()),
            sync_type: None,
            output: outputs.first().copied(),
            plane_constraint: Some(
                seatloom_protocol::worker::PROBE_PLANE_FULL_COMPOSITION.to_string(),
            ),
        });
    }
    let mut items = Vec::new();
    for target in &targets {
        let measured = if diagnostic_only {
            None
        } else {
            proof.combinations.iter().find(|combo| {
                target.fourcc == Some(combo.fourcc)
                    && target.modifier == Some(combo.modifier)
                    && target.sync_type == Some(combo.sync_type)
                    && target.output == Some(combo.output)
                    && target.direction.as_deref() == Some(combo.direction.as_str())
                    && target.plane_constraint.as_deref() == Some(combo.plane_constraint.as_str())
            })
        };
        let required = match (target.fourcc, target.modifier) {
            (Some(fourcc), Some(modifier)) => vec![(fourcc, modifier)],
            _ => formats.clone(),
        };
        for key in required_probe_keys(&required) {
            // Output reachability is M-4 evidence; an offscreen Worker probe
            // must not fill it. The control plane adds that record only after
            // intersecting with the current output generation and terminal.
            if key == "output_reachability" {
                continue;
            }
            if diagnostic_only && key.starts_with("format:") {
                continue;
            }
            let (result, reason, observed) = if diagnostic_only {
                proof_item_record(proof.items.get(&key))
            } else if let Some(combo) = measured {
                proof_item_record(combo.items.get(&key))
            } else {
                (
                    ProbeItemResult::Unknown,
                    Some("combination_not_probed".to_string()),
                    None,
                )
            };
            let mut record = probe_item(
                &key,
                api,
                binding,
                target,
                result,
                reason.as_deref(),
                observed.clone(),
            );
            match key.as_str() {
                "api_version" => record.api_version = observed,
                "driver_version" => record.driver_version = observed,
                _ => {}
            }
            items.push(record);
        }
    }
    items
}

fn owned_objects(
    binding: &GenerationBinding,
    proofs: &[software::ApiProof],
) -> Vec<OwnedObjectDescriptor> {
    let mut objects = Vec::new();
    for proof in proofs {
        let kinds: &[&str] = match proof.api.as_str() {
            "gl" | "gles" => &["egl_display", "egl_config", "egl_context", "egl_image"],
            "software" => &["software_compositor"],
            _ => &[],
        };
        for kind in kinds {
            objects.push(OwnedObjectDescriptor {
                kind: (*kind).to_string(),
                binding: *binding,
            });
        }
    }
    objects
}

/// Build the probe response for one request. Every advertised target
/// combination gets a complete record set so the control plane never has to
/// infer coverage from a coarse proof.
pub fn handle_probe(
    session: &mut WorkerSession,
    request: &ProbeRequestRecord,
    executor: &mut DefaultExecutor,
) -> ProbeResponseRecord {
    let rebuild_notice: Option<ApiInstanceRebuildNotice> =
        session.begin_probe(request.binding, request.capability_revision);
    executor.begin_binding(&request.binding);
    let software_proof = software::probe(&request.outputs);
    let (hardware_proofs, reasons) =
        executor.probe_hardware(request.render_node.as_deref(), &request.outputs);
    for reason in &reasons {
        eprintln!("seatloom-renderer: {reason}");
    }

    let mut items = probe_proof_items(&request.binding, &software_proof, &request.outputs);
    for proof in &hardware_proofs {
        items.extend(probe_proof_items(&request.binding, proof, &request.outputs));
    }

    let mut proven_apis = Vec::new();
    if evidence_defect(&software_proof).is_none() {
        proven_apis.push(software_proof.api.clone());
    }
    for proof in &hardware_proofs {
        // Only APIs whose retained executor actually executed a frame are
        // advertised; unproven tiers stay closed.
        if evidence_defect(proof).is_none() && executor.retains(&proof.api) {
            proven_apis.push(proof.api.clone());
        }
    }
    let mut all_for_objects = hardware_proofs.clone();
    all_for_objects.push(software_proof.clone());
    let objects = owned_objects(&request.binding, &all_for_objects);
    session.retain(objects.clone());
    session.set_proven_apis(proven_apis);

    let wire_proofs: Vec<WorkerApiProof> = hardware_proofs.iter().map(to_wire_proof).collect();
    ProbeResponseRecord {
        request_id: request.request_id,
        gpu: request.gpu,
        binding: request.binding,
        proofs: wire_proofs,
        software: Some(to_wire_proof(&software_proof)),
        items,
        retained_objects: objects,
        rebuild_notice,
        declared_fd_count: 0,
    }
}

enum HardwareExecutor {
    Egl(Box<EglExecutor>),
    Vulkan(Box<VulkanExecutor>),
}

impl TaskExecutor for HardwareExecutor {
    fn execute_ticket(
        &mut self,
        ticket: &TaskTicketRecord,
        fds: &[OwnedFd],
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError> {
        match self {
            HardwareExecutor::Egl(executor) => executor.execute_ticket(ticket, fds, started_ns),
            HardwareExecutor::Vulkan(executor) => executor.execute_ticket(ticket, fds, started_ns),
        }
    }

    fn reset_api_instance(&mut self) {
        match self {
            HardwareExecutor::Egl(executor) => executor.reset_api_instance(),
            HardwareExecutor::Vulkan(executor) => executor.reset_api_instance(),
        }
    }
}

/// Execution backends selectable by the Worker for one probe generation. The
/// executor retained by the probe is the instance tickets execute on;
/// unproven APIs stay closed.
pub struct DefaultExecutor {
    software: SoftwareExecutor,
    hardware_probe: bool,
    render_node: Option<String>,
    binding: Option<GenerationBinding>,
    executors: BTreeMap<String, HardwareExecutor>,
}

impl DefaultExecutor {
    pub fn new(hardware_probe: bool) -> Self {
        Self {
            software: SoftwareExecutor,
            hardware_probe,
            render_node: None,
            binding: None,
            executors: BTreeMap::new(),
        }
    }

    pub fn with_render_node(mut self, render_node: Option<String>) -> Self {
        self.render_node = render_node;
        self
    }

    pub fn begin_binding(&mut self, binding: &GenerationBinding) {
        let reset = match self.binding {
            Some(previous) => {
                previous.api_instance_generation != binding.api_instance_generation
                    || previous.gpu_generation != binding.gpu_generation
                    || previous.worker_generation != binding.worker_generation
            }
            None => false,
        };
        if reset {
            self.reset_api_instance();
        }
        self.binding = Some(*binding);
    }

    fn retains(&self, api: &str) -> bool {
        self.executors.contains_key(api)
    }

    fn probe_hardware(
        &mut self,
        render_node: Option<&str>,
        outputs: &[u64],
    ) -> (Vec<software::ApiProof>, Vec<String>) {
        if !self.hardware_probe {
            return (Vec::new(), vec!["hardware probe disabled".to_string()]);
        }
        if let Some(node) = render_node {
            self.render_node = Some(node.to_string());
        }
        let mut proofs = Vec::new();
        let mut reasons = Vec::new();
        let node = self.render_node.clone();
        for api in ["gl", "gles"] {
            let Some(node) = node.as_deref() else {
                reasons.push(format!("hardware: {api}: render_node_unavailable"));
                proofs.push(unverified_proof(api, "render_node_unavailable"));
                continue;
            };
            let mut executor = match match self.executors.remove(api) {
                Some(HardwareExecutor::Egl(retained)) => Ok(*retained),
                _ => EglExecutor::open(node, api),
            } {
                Ok(opened) => opened,
                Err(reason) => {
                    reasons.push(format!("hardware: {api}: {reason}"));
                    proofs.push(unverified_proof(api, "worker_instance_unavailable"));
                    continue;
                }
            };
            let (proof, mut probe_reasons) = executor.probe_proof(outputs);
            reasons.append(&mut probe_reasons);
            if evidence_defect(&proof).is_none() {
                self.executors
                    .insert(api.to_string(), HardwareExecutor::Egl(Box::new(executor)));
            }
            proofs.push(proof);
        }
        let Some(node) = node.as_deref() else {
            reasons.push("hardware: vulkan: render_node_unavailable".to_string());
            proofs.push(unverified_proof("vulkan", "render_node_unavailable"));
            return (proofs, reasons);
        };
        let retained = match self.executors.remove("vulkan") {
            Some(HardwareExecutor::Vulkan(executor)) => Some(*executor),
            _ => None,
        };
        let mut executor = match retained {
            Some(retained) => retained,
            None => match VulkanExecutor::open(node) {
                Ok(opened) => opened,
                Err(reason) => {
                    reasons.push(format!("hardware: vulkan: {reason}"));
                    let (proof, mut unavailable) = measured_unavailable_proof(&reason);
                    reasons.append(&mut unavailable);
                    proofs.push(proof);
                    return (proofs, reasons);
                }
            },
        };
        let (vulkan_proof, mut vulkan_reasons) = executor.probe_proof(outputs);
        reasons.append(&mut vulkan_reasons);
        if evidence_defect(&vulkan_proof).is_none() {
            self.executors.insert(
                "vulkan".to_string(),
                HardwareExecutor::Vulkan(Box::new(executor)),
            );
        }
        proofs.push(vulkan_proof);
        (proofs, reasons)
    }
}

impl TaskExecutor for DefaultExecutor {
    fn execute_ticket(
        &mut self,
        ticket: &TaskTicketRecord,
        fds: &[OwnedFd],
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError> {
        match ticket.selected_api.as_str() {
            "software" => self.software.execute_ticket(ticket, fds, started_ns),
            "gl" | "gles" | "vulkan" => {
                let Some(executor) = self.executors.get_mut(&ticket.selected_api) else {
                    return Err(ExecutionError::Rejected(TicketRejection::new(
                        "execution",
                        "hardware_execution_closed",
                    )));
                };
                executor.execute_ticket(ticket, fds, started_ns)
            }
            _ => Err(ExecutionError::Rejected(TicketRejection::new(
                "execution",
                "api_not_proven",
            ))),
        }
    }

    fn reset_api_instance(&mut self) {
        self.executors.clear();
    }
}

pub struct TicketOutcome {
    pub receipt: TaskReceiptRecord,
    pub api_instance_lost: bool,
    pub retire_worker: bool,
    pub product_fds: Vec<OwnedFd>,
}

/// Admit and execute one ticket. Invalid, revoked or generation-mismatched
/// tickets never reach the executor.
pub fn handle_ticket(
    session: &WorkerSession,
    ticket: &TaskTicketRecord,
    seen_task_ids: &mut BTreeSet<u64>,
    revoked_task_ids: &BTreeSet<u64>,
    fds: &[OwnedFd],
    executor: &mut dyn TaskExecutor,
    now_ns: u64,
) -> TicketOutcome {
    let reject = |now_ns: u64, rejection: TicketRejection| TicketOutcome {
        receipt: rejection_receipt(ticket, now_ns, rejection),
        api_instance_lost: false,
        retire_worker: false,
        product_fds: Vec::new(),
    };
    let Some(binding) = session.binding() else {
        return reject(
            now_ns,
            TicketRejection::new("binding", "worker_session_not_bound"),
        );
    };
    if session.rebuild_pending() {
        return reject(
            now_ns,
            TicketRejection::new("binding", "api_instance_rebuild_pending"),
        );
    }
    if let Err(rejection) = validate_ticket_admission(
        ticket,
        &binding,
        session.capability_revision(),
        now_ns,
        seen_task_ids,
        revoked_task_ids,
        fds.len(),
    ) {
        return reject(now_ns, rejection);
    }
    if !session.owns_api(&ticket.selected_api, &binding) {
        return reject(
            now_ns,
            TicketRejection::new("binding", "api_instance_not_retained"),
        );
    }
    let started_ns = monotonic_ns();
    match executor.execute_ticket(ticket, fds, started_ns) {
        Ok(execution) => {
            seen_task_ids.insert(ticket.task_id);
            let ended_ns = monotonic_ns();
            TicketOutcome {
                receipt: TaskReceiptRecord {
                    task_id: ticket.task_id,
                    binding: ticket.binding,
                    selected_api: ticket.selected_api.clone(),
                    capability_combo: ticket.capability_combo.clone(),
                    actual_api: execution.actual_api,
                    actual_device: execution.actual_device,
                    actual_queue: execution.actual_queue,
                    started_ns,
                    ended_ns,
                    node_results: execution.node_results,
                    budget_consumed: execution.budget_consumed,
                    sync_proof: execution.sync_proof,
                    settlements: execution.settlements,
                    rejection: None,
                    software: execution.software,
                    product: execution.product,
                },
                api_instance_lost: false,
                retire_worker: false,
                product_fds: execution.product_fds,
            }
        }
        Err(error) => {
            let lost = error.is_api_instance_lost();
            let retire_worker = error.requires_worker_retirement();
            TicketOutcome {
                receipt: rejection_receipt(ticket, monotonic_ns(), error.rejection()),
                api_instance_lost: lost,
                retire_worker,
                product_fds: Vec::new(),
            }
        }
    }
}

fn send_record<T: serde::Serialize>(kind: WorkerRecordKind, record: &T) -> bool {
    let Ok(payload) = serde_json::to_vec(record) else {
        return false;
    };
    send_worker_frame(1, kind, &payload, &[]).is_ok()
}

fn send_record_with_fds<T: serde::Serialize>(
    kind: WorkerRecordKind,
    record: &T,
    fds: &[OwnedFd],
) -> bool {
    let Ok(payload) = serde_json::to_vec(record) else {
        return false;
    };
    let raw: Vec<std::os::fd::RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
    send_worker_frame(1, kind, &payload, &raw).is_ok()
}

fn send_rebuild_request(previous: GenerationBinding, reason_key: &str) -> bool {
    send_record(
        WorkerRecordKind::InstanceRebuildNotice,
        &WorkerRebuildRequest {
            previous,
            reason_key: reason_key.to_string(),
        },
    )
}

pub(crate) fn failure_notice_reason(outcome: &TicketOutcome) -> Option<&'static str> {
    if !outcome.api_instance_lost {
        None
    } else if outcome.retire_worker {
        Some("completion_unknown")
    } else {
        Some("api_instance_lost")
    }
}

pub fn run_worker(args: &[String]) {
    let hardware_probe = !args.iter().any(|arg| arg == "--no-hardware-probe");
    let mut session = WorkerSession::new();
    let mut executor = DefaultExecutor::new(hardware_probe);
    let mut seen_task_ids = BTreeSet::new();
    let revoked_task_ids = BTreeSet::new();
    let mut worker_generation: Option<u64> = None;

    while let Some(frame) = recv_worker_frame(0, None) {
        match frame.kind {
            WorkerRecordKind::ProbeRequest => {
                let Ok(request) = decode_worker_payload::<ProbeRequestRecord>(&frame.payload)
                else {
                    eprintln!("seatloom-renderer: invalid probe request");
                    std::process::exit(2);
                };
                match worker_generation {
                    Some(generation) if generation != request.binding.worker_generation => {
                        eprintln!(
                            "seatloom-renderer: worker_generation changed without a new Worker"
                        );
                        std::process::exit(2);
                    }
                    None => worker_generation = Some(request.binding.worker_generation),
                    _ => {}
                }
                // A new API instance drops native objects in place; the
                // Worker process and its worker_generation stay alive.
                let response = handle_probe(&mut session, &request, &mut executor);
                if !send_record(WorkerRecordKind::ProbeResponse, &response) {
                    eprintln!("seatloom-renderer: could not write probe response");
                    std::process::exit(2);
                }
            }
            WorkerRecordKind::TaskTicket => {
                let Ok(ticket) = decode_worker_payload::<TaskTicketRecord>(&frame.payload) else {
                    eprintln!("seatloom-renderer: invalid task ticket");
                    std::process::exit(2);
                };
                let now_ns = monotonic_ns();
                let outcome = handle_ticket(
                    &session,
                    &ticket,
                    &mut seen_task_ids,
                    &revoked_task_ids,
                    &frame.fds,
                    &mut executor,
                    now_ns,
                );
                let notice_reason = failure_notice_reason(&outcome);
                let product_fds = outcome.product_fds;
                let retire_worker = outcome.retire_worker;
                if let Some(reason) = notice_reason {
                    session.mark_rebuild_pending();
                    executor.reset_api_instance();
                    if !send_rebuild_request(ticket.binding, reason) {
                        std::process::exit(2);
                    }
                }
                if !send_record_with_fds(
                    WorkerRecordKind::TaskReceipt,
                    &outcome.receipt,
                    &product_fds,
                ) {
                    std::process::exit(2);
                }
                if retire_worker {
                    // The GPU work may still reference this process's
                    // objects; retire the whole Worker generation instead of
                    // reusing the instance or destroying in-use objects.
                    std::process::exit(3);
                }
            }
            _ => continue,
        }
    }
}

pub fn software_command(args: &[String]) {
    let mut output = None;
    let mut width = 320u32;
    let mut height = 240u32;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--output" if index + 1 < args.len() => {
                output = Some(args[index + 1].clone());
                index += 2;
            }
            "--width" if index + 1 < args.len() => {
                width = args[index + 1].parse().unwrap_or_else(|_| usage());
                index += 2;
            }
            "--height" if index + 1 < args.len() => {
                height = args[index + 1].parse().unwrap_or_else(|_| usage());
                index += 2;
            }
            other => {
                eprintln!("seatloom-renderer: unknown software option {other}");
                usage();
            }
        }
    }
    let frame = match software::compose(width, height) {
        Ok(frame) => frame,
        Err(err) => {
            eprintln!("seatloom-renderer: {err}");
            std::process::exit(1);
        }
    };
    if let Some(path) = &output {
        if let Err(err) = std::fs::write(path, &frame.pixels) {
            eprintln!("seatloom-renderer: cannot write {path}: {err}");
            std::process::exit(1);
        }
    }
    let summary = serde_json::json!({
        "api": "software",
        "width": frame.width,
        "height": frame.height,
        "bytes": frame.pixels.len(),
        "checksum": frame.checksum,
        "fence_proven": true,
        "formats": software::formats(),
        "sync_types": software::SYNC_TYPES,
        "output": output,
        "sample_rgba": frame.sample_rgba,
    });
    println!("{summary}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    use seatloom_protocol::worker::{
        validate_probe_targets, validate_task_receipt, ImageResourceRef, PlanNode, PlaneRecord,
        ResourcePurpose, SyncBinding, SyncProof, TaskBudget, TaskInput, WORKER_SCHEMA_VERSION,
    };

    use crate::executor::{node_results, reader_settlements, wait_readable};

    fn binding() -> GenerationBinding {
        GenerationBinding {
            authority_generation: 4,
            gpu_generation: 2,
            topology_generation: 3,
            worker_generation: 5,
            api_instance_generation: 6,
        }
    }

    fn bound_session(binding: GenerationBinding) -> WorkerSession {
        let mut session = WorkerSession::new();
        session.begin_probe(binding, 9);
        session.set_proven_apis(["gl".to_string()]);
        session
    }

    fn ticket(binding: GenerationBinding, task_id: u64, reader: u64, now: u64) -> TaskTicketRecord {
        TaskTicketRecord {
            schema_version: WORKER_SCHEMA_VERSION,
            task_id,
            parent_frame_id: 11,
            parent_task_id: None,
            binding,
            capability_revision: 9,
            domain_id: 1,
            authorization_revision: binding.authority_generation,
            output_id: 1,
            output_generation: 1,
            content_revision: 1,
            selected_api: "gl".to_string(),
            capability_combo: "gl:xr24:0:sync1".to_string(),
            plan_nodes: vec![PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![TaskInput::Image(ImageResourceRef {
                resource_id: 70,
                content_revision: 1,
                purpose: ResourcePurpose::Read,
                auth_generation: binding.authority_generation,
                device_generation: binding.gpu_generation,
                api_instance_generation: binding.api_instance_generation,
                reader_ticket: reader,
                width: 16,
                height: 4,
                fourcc: 0x3432_5258,
                plane_count: 2,
                planes: vec![
                    PlaneRecord {
                        order: Some(0),
                        fd_index: Some(0),
                        offset: Some(0),
                        stride: Some(64),
                        modifier: Some(0),
                    },
                    PlaneRecord {
                        order: Some(1),
                        fd_index: Some(0),
                        offset: Some(32),
                        stride: Some(64),
                        modifier: Some(0),
                    },
                ],
                acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
                release_sync: SyncBinding::SyncFile { fd_index: Some(1) },
            })],
            budget: TaskBudget {
                reserved_execution_ns: 1_000_000_000,
                memory_bytes: 1 << 20,
                queue_count: 2,
                object_count: 4,
                sync_wait_limit_ns: 500_000_000,
            },
            deadline_ns: now + 5_000_000_000,
            latest_start_ns: now + 2_000_000_000,
            declared_fd_count: 2,
        }
    }

    struct CountingExecutor {
        calls: usize,
        events: Vec<String>,
        bytes_read: usize,
        omit_settlement: bool,
        unknown_result: bool,
        api_instance_lost: bool,
        completion_unknown: bool,
    }

    impl CountingExecutor {
        fn new() -> Self {
            Self {
                calls: 0,
                events: Vec::new(),
                bytes_read: 0,
                omit_settlement: false,
                unknown_result: false,
                api_instance_lost: false,
                completion_unknown: false,
            }
        }
    }

    impl TaskExecutor for CountingExecutor {
        fn execute_ticket(
            &mut self,
            ticket: &TaskTicketRecord,
            fds: &[OwnedFd],
            _started_ns: u64,
        ) -> Result<TaskExecution, ExecutionError> {
            self.calls += 1;
            if self.completion_unknown {
                return Err(crate::hardware::device_error(
                    crate::hardware::classify_native_fence_export(0x3003, true),
                ));
            }
            if self.api_instance_lost {
                return Err(crate::hardware::device_error(
                    crate::vulkan::map_semaphore_fd_export(Err(ash::vk::Result::ERROR_DEVICE_LOST))
                        .expect_err("device loss must reject"),
                ));
            }
            if self.unknown_result {
                return Err(ExecutionError::Rejected(TicketRejection::new(
                    "execution",
                    "unknown_result",
                )));
            }
            let TaskInput::Image(resource) = &ticket.inputs[0] else {
                return Err(ExecutionError::Rejected(TicketRejection::new(
                    "plan",
                    "fixture_expects_image",
                )));
            };
            let Some(acquire) = (match &resource.acquire_sync {
                SyncBinding::SyncFile { fd_index } => *fd_index,
                _ => None,
            }) else {
                return Err(ExecutionError::Rejected(TicketRejection::new(
                    "sync",
                    "acquire_fd_missing",
                )));
            };
            let acquire_fd = &fds[acquire as usize];
            if !wait_readable(acquire_fd.as_raw_fd(), ticket.budget.sync_wait_limit_ns) {
                return Err(ExecutionError::Rejected(TicketRejection::new(
                    "sync",
                    "acquire_timeout",
                )));
            }
            self.events.push("acquire".to_string());
            let plane_fd = &fds[resource.planes[0].fd_index.unwrap() as usize];
            let mut buffer = [0u8; 64];
            // SAFETY: `plane_fd` is borrowed for this read and the buffer is
            // valid for the given length.
            let read = unsafe {
                nix::libc::read(
                    plane_fd.as_raw_fd(),
                    buffer.as_mut_ptr() as *mut nix::libc::c_void,
                    buffer.len(),
                )
            };
            if read <= 0 {
                return Err(ExecutionError::Rejected(TicketRejection::new(
                    "execution",
                    "plane_read_failed",
                )));
            }
            self.bytes_read += read as usize;
            self.events.push("read".to_string());
            let mut settlements = reader_settlements(ticket, "read the image after acquire");
            if self.omit_settlement {
                settlements.retain(|settlement| settlement.reader_ticket != 42);
            }
            Ok(TaskExecution {
                actual_api: ticket.selected_api.clone(),
                actual_device: "card0".to_string(),
                actual_queue: "egl_worker_0".to_string(),
                node_results: node_results(ticket, "read"),
                budget_consumed: TaskBudget {
                    reserved_execution_ns: 1,
                    memory_bytes: 1,
                    queue_count: 1,
                    object_count: 1,
                    sync_wait_limit_ns: 1,
                },
                sync_proof: SyncProof {
                    acquired: true,
                    released: true,
                    kind: "sync_file".to_string(),
                    evidence: "waited for acquire before reading".to_string(),
                },
                settlements,
                software: None,
                product: Some(seatloom_protocol::HardwareTaskProduct {
                    width: 16,
                    height: 4,
                    fourcc: 0x3432_5258,
                    modifier: 0,
                    plane_count: 1,
                    planes: vec![seatloom_protocol::PlaneRecord {
                        order: Some(0),
                        fd_index: Some(0),
                        offset: Some(0),
                        stride: Some(64),
                        modifier: Some(0),
                    }],
                    checksum: 1,
                    sample_positions: vec![(0, 0)],
                    sample_rgba: vec![[1, 2, 3, 4]],
                }),
                product_fds: Vec::new(),
            })
        }
    }

    fn data_pipe() -> (OwnedFd, OwnedFd) {
        nix::unistd::pipe().expect("data pipe")
    }

    fn fill(fd: &OwnedFd, payload: &[u8]) {
        nix::unistd::write(fd, payload).expect("write pipe");
    }

    #[test]
    fn invalid_tickets_never_reach_the_executor_or_consume_descriptors() {
        let binding = binding();
        let session = bound_session(binding);
        let now = monotonic_ns();
        let (plane_read, plane_write) = data_pipe();
        let (acquire_read, acquire_write) = data_pipe();
        const PAYLOAD: &[u8] = b"plane-pixels";
        fill(&plane_write, PAYLOAD);
        drop(plane_write);
        drop(acquire_write);
        let fds = vec![plane_read, acquire_read];
        let mut executor = CountingExecutor::new();

        let mut seen = BTreeSet::from([82u64]);
        let revoked = BTreeSet::from([81u64]);
        let mut cases: Vec<(TaskTicketRecord, &str)> = Vec::new();
        cases.push((ticket(binding, 81, 40, now), "revoked_task_id"));
        cases.push((ticket(binding, 82, 40, now), "duplicate_task_id"));

        let mut expired = ticket(binding, 83, 40, now);
        expired.deadline_ns = now.saturating_sub(1);
        expired.latest_start_ns = now.saturating_sub(1);
        cases.push((expired, "expired_deadline"));

        let mut wrong_binding = binding;
        wrong_binding.api_instance_generation += 1;
        cases.push((ticket(wrong_binding, 84, 40, now), "generation_mismatch"));

        let mut wrong_count = ticket(binding, 85, 40, now);
        wrong_count.declared_fd_count = 3;
        cases.push((wrong_count, "fd_count_mismatch"));

        for (candidate, expected) in &cases {
            let outcome = handle_ticket(
                &session,
                candidate,
                &mut seen,
                &revoked,
                &fds,
                &mut executor,
                now,
            );
            let rejection = outcome.receipt.rejection.expect("ticket is rejected");
            assert_eq!(rejection.reason_key, *expected);
            assert!(!outcome.api_instance_lost);
        }
        assert_eq!(
            executor.calls, 0,
            "rejected tickets must not run the executor"
        );
        assert_eq!(executor.bytes_read, 0);
        let mut remaining = [0u8; 64];
        // SAFETY: `fds[0]` is still a readable pipe end.
        let available = unsafe {
            nix::libc::read(
                fds[0].as_raw_fd(),
                remaining.as_mut_ptr() as *mut nix::libc::c_void,
                remaining.len(),
            )
        };
        assert_eq!(available as usize, PAYLOAD.len());
        assert_eq!(&remaining[..available as usize], PAYLOAD);
    }

    #[test]
    fn valid_ticket_waits_for_acquire_before_reading_and_settles_its_reader() {
        let binding = binding();
        let session = bound_session(binding);
        let now = monotonic_ns();
        let (plane_read, plane_write) = data_pipe();
        const PAYLOAD: &[u8] = b"plane-pixels";
        fill(&plane_write, PAYLOAD);
        drop(plane_write);
        let (acquire_read, acquire_write) = data_pipe();
        let release_after = Duration::from_millis(60);
        let signalling = std::thread::spawn(move || {
            std::thread::sleep(release_after);
            fill(&acquire_write, b"x");
        });
        let fds = vec![plane_read, acquire_read];
        let mut executor = CountingExecutor::new();
        let ticket = ticket(binding, 83, 42, now);
        let mut seen = BTreeSet::new();
        let started = Instant::now();
        let outcome = handle_ticket(
            &session,
            &ticket,
            &mut seen,
            &BTreeSet::new(),
            &fds,
            &mut executor,
            now,
        );
        let elapsed = started.elapsed();
        signalling.join().expect("fence thread");
        assert!(outcome.receipt.rejection.is_none());
        assert_eq!(executor.calls, 1);
        assert_eq!(executor.events, vec!["acquire", "read"]);
        assert_eq!(executor.bytes_read, PAYLOAD.len());
        assert!(
            elapsed >= Duration::from_millis(40),
            "executor read before the acquire fence signalled: {elapsed:?}"
        );
        assert!(outcome.receipt.ended_ns >= outcome.receipt.started_ns);
        let validation = validate_task_receipt(&outcome.receipt, &ticket).expect("receipt");
        assert_eq!(validation.settled_readers, vec![42]);
        assert!(validation.unsettled_readers.is_empty());

        let duplicate = handle_ticket(
            &session,
            &ticket,
            &mut seen,
            &BTreeSet::new(),
            &fds,
            &mut executor,
            now,
        );
        assert_eq!(
            duplicate.receipt.rejection.expect("duplicate").reason_key,
            "duplicate_task_id"
        );
        assert_eq!(executor.calls, 1);
    }

    #[test]
    fn missing_reader_settlement_and_unknown_result_do_not_release_readers() {
        let binding = binding();
        let session = bound_session(binding);
        let now = monotonic_ns();
        let (plane_read, plane_write) = data_pipe();
        fill(&plane_write, b"plane-pixels");
        drop(plane_write);
        let (acquire_read, acquire_write) = data_pipe();
        fill(&acquire_write, b"x");
        drop(acquire_write);
        let fds = vec![plane_read, acquire_read];

        let mut partial = CountingExecutor::new();
        partial.omit_settlement = true;
        let partial_ticket = ticket(binding, 90, 42, now);
        let outcome = handle_ticket(
            &session,
            &partial_ticket,
            &mut BTreeSet::new(),
            &BTreeSet::new(),
            &fds,
            &mut partial,
            now,
        );
        assert!(outcome.receipt.rejection.is_none());
        let validation = validate_task_receipt(&outcome.receipt, &partial_ticket).expect("receipt");
        assert!(validation.settled_readers.is_empty());
        assert_eq!(validation.unsettled_readers, vec![42]);

        let mut unknown = CountingExecutor::new();
        unknown.unknown_result = true;
        let (plane_read, plane_write) = data_pipe();
        fill(&plane_write, b"plane-pixels");
        drop(plane_write);
        let (acquire_read, acquire_write) = data_pipe();
        fill(&acquire_write, b"x");
        drop(acquire_write);
        let fds = vec![plane_read, acquire_read];
        let unknown_ticket = ticket(binding, 91, 42, now);
        let outcome = handle_ticket(
            &session,
            &unknown_ticket,
            &mut BTreeSet::new(),
            &BTreeSet::new(),
            &fds,
            &mut unknown,
            now,
        );
        let rejection = outcome
            .receipt
            .rejection
            .as_ref()
            .expect("unknown result rejects");
        assert_eq!(rejection.reason_key, "unknown_result");
        let validation = validate_task_receipt(&outcome.receipt, &unknown_ticket).expect("receipt");
        assert!(validation.settled_readers.is_empty());
        assert_eq!(validation.unsettled_readers, vec![42]);
    }

    #[test]
    fn api_instance_loss_rejects_without_settling_readers() {
        let binding = binding();
        let session = bound_session(binding);
        let now = monotonic_ns();
        let (plane_read, plane_write) = data_pipe();
        fill(&plane_write, b"plane-pixels");
        drop(plane_write);
        let (acquire_read, acquire_write) = data_pipe();
        fill(&acquire_write, b"x");
        drop(acquire_write);
        let fds = vec![plane_read, acquire_read];
        let mut executor = CountingExecutor::new();
        executor.api_instance_lost = true;
        let ticket = ticket(binding, 91, 42, now);
        let outcome = handle_ticket(
            &session,
            &ticket,
            &mut BTreeSet::new(),
            &BTreeSet::new(),
            &fds,
            &mut executor,
            now,
        );
        assert!(outcome.api_instance_lost);
        let rejection = outcome
            .receipt
            .rejection
            .as_ref()
            .expect("device loss rejects");
        assert_eq!(rejection.stage, "api_instance");
        assert_eq!(rejection.reason_key, "vulkan_device_lost");
        assert_eq!(failure_notice_reason(&outcome), Some("api_instance_lost"));
        assert!(outcome.product_fds.is_empty());
        let validation = validate_task_receipt(&outcome.receipt, &ticket).expect("receipt");
        assert!(validation.settled_readers.is_empty());
        assert_eq!(validation.unsettled_readers, vec![42]);
    }

    #[test]
    fn completion_unknown_retires_worker_and_does_not_settle_readers() {
        let binding = binding();
        let session = bound_session(binding);
        let now = monotonic_ns();
        let (plane_read, plane_write) = data_pipe();
        fill(&plane_write, b"plane-pixels");
        drop(plane_write);
        let (acquire_read, acquire_write) = data_pipe();
        fill(&acquire_write, b"x");
        drop(acquire_write);
        let fds = vec![plane_read, acquire_read];
        let mut executor = CountingExecutor::new();
        executor.completion_unknown = true;
        let ticket = ticket(binding, 92, 42, now);
        let outcome = handle_ticket(
            &session,
            &ticket,
            &mut BTreeSet::new(),
            &BTreeSet::new(),
            &fds,
            &mut executor,
            now,
        );
        assert!(outcome.api_instance_lost);
        assert!(outcome.retire_worker);
        let rejection = outcome
            .receipt
            .rejection
            .as_ref()
            .expect("unknown completion rejects");
        assert_eq!(rejection.stage, "completion_unknown");
        assert_eq!(failure_notice_reason(&outcome), Some("completion_unknown"));
        assert!(outcome.receipt.product.is_none());
        let validation = validate_task_receipt(&outcome.receipt, &ticket).expect("receipt");
        assert!(validation.settled_readers.is_empty());
        assert_eq!(validation.unsettled_readers, vec![42]);
    }

    #[test]
    fn native_adapter_classes_flow_into_worker_notice_and_reader_isolation() {
        let binding = binding();
        let session = bound_session(binding);
        let now = monotonic_ns();
        let (plane_read, plane_write) = data_pipe();
        fill(&plane_write, b"plane-pixels");
        drop(plane_write);
        let (acquire_read, acquire_write) = data_pipe();
        fill(&acquire_write, b"x");
        drop(acquire_write);
        let fds = vec![plane_read, acquire_read];
        let cases = [
            (
                crate::hardware::classify_native_fence_export(0x300E, true),
                "api_instance",
                "egl_context_lost",
                true,
                false,
                Some("api_instance_lost"),
            ),
            (
                crate::hardware::classify_native_fence_export(0x3003, true),
                "completion_unknown",
                "native_fence_export_unknown_0x3003",
                true,
                true,
                Some("completion_unknown"),
            ),
            (
                crate::hardware::classify_native_fence_export(0x3003, false),
                "sync",
                "native_fence_export_failed_0x3003",
                false,
                false,
                None,
            ),
            (
                crate::vulkan::map_semaphore_fd_export(Err(ash::vk::Result::ERROR_DEVICE_LOST))
                    .expect_err("device loss"),
                "api_instance",
                "vulkan_device_lost",
                true,
                false,
                Some("api_instance_lost"),
            ),
            (
                crate::vulkan::map_semaphore_fd_export(Err(
                    ash::vk::Result::ERROR_OUT_OF_HOST_MEMORY,
                ))
                .expect_err("unknown export result"),
                "completion_unknown",
                "vulkan_release_fence_export_failed",
                true,
                true,
                Some("completion_unknown"),
            ),
        ];
        for (index, (rejection, stage, reason, lost, retire, notice)) in
            cases.into_iter().enumerate()
        {
            let ticket = ticket(binding, 200 + index as u64, 42, now);
            let mut executor = AdapterFaultExecutor {
                rejection,
                calls: 0,
            };
            let outcome = handle_ticket(
                &session,
                &ticket,
                &mut BTreeSet::new(),
                &BTreeSet::new(),
                &fds,
                &mut executor,
                now,
            );
            assert_eq!(executor.calls, 1, "{stage}:{reason}");
            assert_eq!(outcome.api_instance_lost, lost, "{stage}:{reason}");
            assert_eq!(outcome.retire_worker, retire, "{stage}:{reason}");
            assert_eq!(failure_notice_reason(&outcome), notice, "{stage}:{reason}");
            let rejection = outcome.receipt.rejection.as_ref().expect("rejection");
            assert_eq!(rejection.stage, stage);
            assert_eq!(rejection.reason_key, reason);
            assert!(outcome.receipt.product.is_none());
            assert!(outcome.product_fds.is_empty());
            let validation = validate_task_receipt(&outcome.receipt, &ticket).expect("receipt");
            assert!(validation.settled_readers.is_empty());
            assert_eq!(validation.unsettled_readers, vec![42]);
        }
    }

    struct AdapterFaultExecutor {
        rejection: TicketRejection,
        calls: usize,
    }

    impl TaskExecutor for AdapterFaultExecutor {
        fn execute_ticket(
            &mut self,
            _ticket: &TaskTicketRecord,
            _fds: &[OwnedFd],
            _started_ns: u64,
        ) -> Result<TaskExecution, ExecutionError> {
            self.calls += 1;
            Err(crate::hardware::device_error(self.rejection.clone()))
        }

        fn reset_api_instance(&mut self) {}
    }

    #[test]
    fn worker_probe_items_report_measured_evidence_instead_of_fixed_unknowns() {
        let binding = binding();
        let mut items = BTreeMap::new();
        for key in seatloom_protocol::worker::REQUIRED_PROBE_KEYS {
            items.insert(
                key.to_string(),
                ProofItem::Verified(format!("measured:{key}")),
            );
        }
        items.insert(
            "timeline".to_string(),
            ProofItem::NotApplicable("egl_sync_uses_sync_file_not_timeline".to_string()),
        );
        items.insert(
            seatloom_protocol::worker::format_probe_key(0x3432_5258, 0),
            ProofItem::Verified("34325258:0000000000000000".to_string()),
        );
        let combination = crate::software::CombinationEvidence {
            fourcc: 0x3432_5258,
            modifier: 0,
            sync_type: 1,
            output: 1,
            direction: seatloom_protocol::worker::PROBE_DIRECTION_IMPORT.to_string(),
            plane_constraint: seatloom_protocol::worker::PROBE_PLANE_FULL_COMPOSITION.to_string(),
            items: items.clone(),
        };
        let proof = crate::software::ApiProof {
            combinations: vec![combination],
            api: "gl".to_string(),
            fence_proven: true,
            acquire_proven: true,
            release_proven: true,
            formats: vec![crate::software::FormatSupport {
                fourcc: 0x3432_5258,
                modifier: 0,
            }],
            sync_types: vec![1],
            max_width: 4096,
            max_height: 4096,
            effects: Vec::new(),
            items,
        };
        let mut records = probe_proof_items(&binding, &proof, &[1]);
        assert!(
            !records
                .iter()
                .any(|record| record.key == "output_reachability"),
            "worker probe results must not fill M-4 output reachability"
        );
        // M-4 owns output reachability; the control plane injects this after
        // intersecting with the current output generation and terminal.
        records.push(seatloom_protocol::worker::ProbeItemRecord {
            key: "output_reachability".to_string(),
            api: "gl".to_string(),
            api_version: None,
            driver_version: None,
            combination: seatloom_protocol::worker::ProbeCombination {
                api: "gl".to_string(),
                gpu_generation: binding.gpu_generation,
                api_instance_generation: binding.api_instance_generation,
                fourcc: Some(0x3432_5258),
                modifier: Some(0),
                direction: Some("import".to_string()),
                sync_type: Some(1),
                output: Some(1),
                plane_constraint: Some("full_composition".to_string()),
            },
            result: seatloom_protocol::worker::ProbeItemResult::Verified,
            failure_stage: None,
            reason_key: None,
            observed: Some("m4-output:1:gen:1:full_composition".to_string()),
            evidence_source: seatloom_protocol::worker::M4_OUTPUT_EVIDENCE_SOURCE.to_string(),
        });
        let timeline = records
            .iter()
            .find(|record| record.key == "timeline")
            .expect("timeline item");
        assert_eq!(
            timeline.result,
            seatloom_protocol::worker::ProbeItemResult::NotApplicable
        );
        assert_eq!(
            timeline.reason_key.as_deref(),
            Some("egl_sync_uses_sync_file_not_timeline")
        );
        let driver = records
            .iter()
            .find(|record| record.key == "driver_version")
            .expect("driver item");
        assert_eq!(
            driver.result,
            seatloom_protocol::worker::ProbeItemResult::Verified
        );
        assert_eq!(
            driver.driver_version.as_deref(),
            Some("measured:driver_version")
        );
        assert!(records.iter().any(
            |record| record.key == seatloom_protocol::worker::format_probe_key(0x3432_5258, 0)
        ));
        let formats = vec![(0x3432_5258u32, 0u64)];
        let targets = probe_targets(&formats, &proof.sync_types, &[1]);
        let coverage = validate_probe_targets("gl", &binding, &formats, &targets, &records);
        assert!(
            coverage.schedulable,
            "complete measured items qualify: {coverage:?}"
        );
        let incomplete: Vec<_> = records
            .iter()
            .filter(|record| record.key != "driver_version")
            .cloned()
            .collect();
        let closed = validate_probe_targets("gl", &binding, &formats, &targets, &incomplete);
        assert!(!closed.schedulable);
        assert!(closed
            .missing_keys
            .iter()
            .any(|key| key == "driver_version"));
    }

    #[test]
    fn hardware_probe_without_a_render_node_stays_closed_with_measured_reasons() {
        let mut executor = DefaultExecutor::new(true);
        let (proofs, reasons) = executor.probe_hardware(None, &[1]);
        for api in ["gl", "gles", "vulkan"] {
            let proof = proofs
                .iter()
                .find(|proof| proof.api == api)
                .unwrap_or_else(|| panic!("missing proof for {api}"));
            assert!(!proof.items.is_empty(), "{api} has no measured items");
            assert!(!proof.fence_proven);
        }
        assert!(reasons
            .iter()
            .any(|reason| reason.contains("render_node_unavailable")));
        assert!(!executor.retains("gl"));
    }
}
