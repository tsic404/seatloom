//! Control-plane task authorization, read-ticket ledger and
//! `api_instance_generation` lifecycle for per-GPU Workers (C-95, M-13,
//! AC-212, AC-214, AC-217).
//!
//! `seatloomd` owns the opaque task tickets, capability snapshots and
//! generations; it never creates or holds an EGL/Vulkan object. Every
//! rejection here happens before a ticket is issued, so a rejected task can
//! never allocate a backend object, execute a node or consume a read ticket.

use std::collections::{BTreeMap, BTreeSet};

use seatloom_protocol::worker::{
    ticket_probe_target, validate_probe_items, validate_task_receipt, validate_ticket_admission,
    ApiInstanceRebuildNotice, GenerationBinding, ProbeItemsReport, ReceiptValidation, TaskInput,
    TaskReceiptRecord, TaskTicketRecord, TicketRejection, WORKER_SCHEMA_VERSION,
};

pub type GpuId = u64;

pub const MAX_TASK_EXECUTION_NS: u64 = 5_000_000_000;
pub const MAX_TASK_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_TASK_QUEUE_COUNT: u32 = 8;
pub const MAX_TASK_OBJECT_COUNT: u32 = 64;
pub const MAX_TASK_SYNC_WAIT_NS: u64 = 2_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskState {
    Issued {
        ticket: TaskTicketRecord,
        issued_ns: u64,
    },
    Started {
        ticket: TaskTicketRecord,
        started_ns: u64,
    },
    Completed {
        ticket: TaskTicketRecord,
        receipt: Box<TaskReceiptRecord>,
        validation: ReceiptValidation,
    },
    Rejected {
        ticket: TaskTicketRecord,
        rejection: TicketRejection,
    },
    Revoked {
        ticket: TaskTicketRecord,
        reason_key: String,
    },
    Quarantined {
        ticket: TaskTicketRecord,
        reason_key: String,
    },
}

impl TaskState {
    pub fn ticket(&self) -> &TaskTicketRecord {
        match self {
            TaskState::Issued { ticket, .. }
            | TaskState::Started { ticket, .. }
            | TaskState::Completed { ticket, .. }
            | TaskState::Rejected { ticket, .. }
            | TaskState::Revoked { ticket, .. }
            | TaskState::Quarantined { ticket, .. } => ticket,
        }
    }

    pub fn started(&self) -> bool {
        matches!(
            self,
            TaskState::Started { .. } | TaskState::Completed { .. } | TaskState::Quarantined { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadTicketEntry {
    pub reader_ticket: u64,
    pub resource_id: u64,
    pub task_id: u64,
    pub api_instance_generation: u64,
    pub settled: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskLedger {
    pub tasks: BTreeMap<u64, TaskState>,
    pub seen_task_ids: BTreeSet<u64>,
    pub revoked_task_ids: BTreeSet<u64>,
    pub read_tickets: BTreeMap<u64, ReadTicketEntry>,
    pub quarantined_resources: BTreeSet<u64>,
    pub old_generation_tasks: BTreeMap<u64, TaskState>,
    pub old_generation_read_tickets: BTreeMap<u64, ReadTicketEntry>,
    pub old_generation_quarantined_resources: BTreeSet<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiInstanceState {
    pub binding: GenerationBinding,
    pub capability_revision: u64,
    pub published: bool,
    pub probed: bool,
    pub api_reports: BTreeMap<String, ProbeItemsReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApiInstanceRebuild {
    pub previous_api_instance_generation: Option<u64>,
    pub new_api_instance_generation: u64,
    pub revoked_task_ids: Vec<u64>,
    pub retained_started_task_ids: Vec<u64>,
    pub retained_old_generation_read_tickets: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuarantineSummary {
    pub revoked_task_ids: Vec<u64>,
    pub quarantined_task_ids: Vec<u64>,
    pub quarantined_read_tickets: Vec<u64>,
    pub quarantined_resources: Vec<u64>,
}

#[derive(Debug, Default)]
pub struct ControlPlaneLedger {
    ledgers: BTreeMap<GpuId, TaskLedger>,
    instances: BTreeMap<GpuId, ApiInstanceState>,
    last_rebuild_notice: BTreeMap<GpuId, ApiInstanceRebuildNotice>,
}

impl ControlPlaneLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn instance(&self, gpu: GpuId) -> Option<&ApiInstanceState> {
        self.instances.get(&gpu)
    }

    pub fn ledger(&self, gpu: GpuId) -> Option<&TaskLedger> {
        self.ledgers.get(&gpu)
    }

    pub fn task(&self, gpu: GpuId, task_id: u64) -> Option<&TaskState> {
        self.ledgers.get(&gpu)?.tasks.get(&task_id)
    }

    pub fn old_generation_task(&self, gpu: GpuId, task_id: u64) -> Option<&TaskState> {
        self.ledgers.get(&gpu)?.old_generation_tasks.get(&task_id)
    }

    pub fn last_rebuild_notice(&self, gpu: GpuId) -> Option<&ApiInstanceRebuildNotice> {
        self.last_rebuild_notice.get(&gpu)
    }

    /// Begin a probe for `binding`. A new `api_instance_generation` seals the
    /// previous instance: unstarted tickets are revoked, started tasks and
    /// unsettled read tickets move to the old-generation ledger, and the new
    /// instance stays unprobed until `publish_probe` records complete items.
    pub fn start_api_instance(
        &mut self,
        gpu: GpuId,
        binding: GenerationBinding,
        capability_revision: u64,
    ) -> ApiInstanceRebuild {
        let ledger = self.ledgers.entry(gpu).or_default();
        let previous = self.instances.get(&gpu).map(|state| state.binding);
        let mut rebuild = ApiInstanceRebuild {
            previous_api_instance_generation: previous
                .map(|previous| previous.api_instance_generation),
            new_api_instance_generation: binding.api_instance_generation,
            ..ApiInstanceRebuild::default()
        };
        if let Some(previous) = previous {
            if previous.api_instance_generation != binding.api_instance_generation
                || previous.worker_generation != binding.worker_generation
                || previous.gpu_generation != binding.gpu_generation
                || previous.topology_generation != binding.topology_generation
                || previous.authority_generation != binding.authority_generation
            {
                for (task_id, state) in std::mem::take(&mut ledger.tasks) {
                    match state {
                        TaskState::Issued { ticket, .. } => {
                            ledger.revoked_task_ids.insert(task_id);
                            rebuild.revoked_task_ids.push(task_id);
                            ledger
                                .read_tickets
                                .retain(|_, entry| entry.task_id != task_id);
                            ledger.tasks.insert(
                                task_id,
                                TaskState::Revoked {
                                    ticket,
                                    reason_key: "api_instance_rebuild".to_string(),
                                },
                            );
                        }
                        started if started.started() => {
                            rebuild.retained_started_task_ids.push(task_id);
                            ledger.old_generation_tasks.insert(task_id, started);
                        }
                        other => {
                            ledger.old_generation_tasks.insert(task_id, other);
                        }
                    }
                }
                let unsettled: Vec<(u64, ReadTicketEntry)> = ledger
                    .read_tickets
                    .iter()
                    .filter(|(_, entry)| !entry.settled)
                    .map(|(id, entry)| (*id, entry.clone()))
                    .collect();
                for (reader_ticket, entry) in unsettled {
                    rebuild
                        .retained_old_generation_read_tickets
                        .push(reader_ticket);
                    ledger
                        .old_generation_read_tickets
                        .insert(reader_ticket, entry);
                    ledger.read_tickets.remove(&reader_ticket);
                }
                ledger
                    .old_generation_quarantined_resources
                    .extend(std::mem::take(&mut ledger.quarantined_resources));
            }
        }
        rebuild.revoked_task_ids.sort_unstable();
        rebuild.retained_started_task_ids.sort_unstable();
        rebuild.retained_old_generation_read_tickets.sort_unstable();
        self.instances.insert(
            gpu,
            ApiInstanceState {
                binding,
                capability_revision,
                published: false,
                probed: false,
                api_reports: BTreeMap::new(),
            },
        );
        rebuild
    }

    /// Publish the validated per-item probe reports for the current instance.
    /// New-generation tickets stay closed until every required item of the
    /// selected API is present and determinate.
    pub fn publish_probe(
        &mut self,
        gpu: GpuId,
        binding: GenerationBinding,
        capability_revision: u64,
        api_reports: BTreeMap<String, ProbeItemsReport>,
    ) -> Result<(), TicketRejection> {
        let instance = self
            .instances
            .get_mut(&gpu)
            .ok_or_else(|| TicketRejection::new("probe", "instance_not_started"))?;
        if instance.binding != binding {
            return Err(TicketRejection::new("probe", "generation_mismatch"));
        }
        if capability_revision <= instance.capability_revision {
            return Err(TicketRejection::new(
                "probe",
                "capability_revision_not_advanced",
            ));
        }
        if api_reports.is_empty() {
            return Err(TicketRejection::new("probe", "empty_probe_report"));
        }
        if !api_reports.values().any(|report| report.schedulable) {
            return Err(TicketRejection::new("probe", "probe_items_not_schedulable"));
        }
        instance.capability_revision = capability_revision;
        instance.api_reports = api_reports;
        instance.published = true;
        instance.probed = instance
            .api_reports
            .values()
            .any(|report| report.schedulable);
        Ok(())
    }

    pub fn record_rebuild_notice(
        &mut self,
        gpu: GpuId,
        notice: ApiInstanceRebuildNotice,
    ) -> Result<(), TicketRejection> {
        let instance = self
            .instances
            .get(&gpu)
            .ok_or_else(|| TicketRejection::new("rebuild", "instance_not_started"))?;
        if notice.new_api_instance_generation != instance.binding.api_instance_generation {
            return Err(TicketRejection::new("rebuild", "generation_mismatch"));
        }
        if notice.previous == instance.binding {
            return Err(TicketRejection::new(
                "rebuild",
                "rebuild_without_new_generation",
            ));
        }
        if notice.reason_key.trim().is_empty() {
            return Err(TicketRejection::new("rebuild", "missing_rebuild_reason"));
        }
        self.last_rebuild_notice.insert(gpu, notice);
        Ok(())
    }

    /// Issue a ticket only when every binding matches the current instance,
    /// the selected API's probe report is schedulable, the budget fits the
    /// system cap and the Worker admission gate accepts the transfer.
    pub fn issue_ticket(
        &mut self,
        gpu: GpuId,
        ticket: TaskTicketRecord,
        now_ns: u64,
        actual_fd_count: usize,
    ) -> Result<(), TicketRejection> {
        let instance = self
            .instances
            .get(&gpu)
            .ok_or_else(|| TicketRejection::new("admission", "instance_not_started"))?;
        if !instance.published {
            return Err(TicketRejection::new("admission", "instance_not_probed"));
        }
        if ticket.schema_version != WORKER_SCHEMA_VERSION {
            return Err(TicketRejection::new("schema", "unsupported_schema_version"));
        }
        if ticket.binding != instance.binding {
            return Err(TicketRejection::new("binding", "generation_mismatch"));
        }
        if ticket.capability_revision != instance.capability_revision {
            return Err(TicketRejection::new(
                "binding",
                "capability_revision_mismatch",
            ));
        }
        let report = instance
            .api_reports
            .get(&ticket.selected_api)
            .ok_or_else(|| TicketRejection::new("admission", "api_not_probed"))?;
        if !report.schedulable {
            return Err(TicketRejection::new("admission", "api_not_schedulable"));
        }
        if let Some((formats, target)) = ticket_probe_target(&ticket) {
            let coverage = validate_probe_items(
                &ticket.selected_api,
                &instance.binding,
                &formats,
                &target,
                &report.accepted,
            );
            if !coverage.schedulable {
                return Err(TicketRejection::new("admission", "api_not_schedulable"));
            }
        }
        let budget = ticket.budget;
        if budget.reserved_execution_ns > MAX_TASK_EXECUTION_NS
            || budget.memory_bytes > MAX_TASK_MEMORY_BYTES
            || budget.queue_count > MAX_TASK_QUEUE_COUNT
            || budget.object_count > MAX_TASK_OBJECT_COUNT
            || budget.sync_wait_limit_ns > MAX_TASK_SYNC_WAIT_NS
        {
            return Err(TicketRejection::new("budget", "budget_exceeds_cap"));
        }
        let ledger = self.ledgers.entry(gpu).or_default();
        validate_ticket_admission(
            &ticket,
            &instance.binding,
            instance.capability_revision,
            now_ns,
            &ledger.seen_task_ids,
            &ledger.revoked_task_ids,
            actual_fd_count,
        )?;
        if ledger.tasks.contains_key(&ticket.task_id)
            || ledger.old_generation_tasks.contains_key(&ticket.task_id)
        {
            return Err(TicketRejection::new("admission", "duplicate_task_id"));
        }
        let task_id = ticket.task_id;
        ledger.seen_task_ids.insert(task_id);
        ledger
            .read_tickets
            .extend(reader_tickets_for(&ticket, task_id));
        ledger.tasks.insert(
            task_id,
            TaskState::Issued {
                ticket,
                issued_ns: now_ns,
            },
        );
        Ok(())
    }

    pub fn mark_task_started(
        &mut self,
        gpu: GpuId,
        task_id: u64,
        now_ns: u64,
    ) -> Result<(), TicketRejection> {
        let ledger = self
            .ledgers
            .get_mut(&gpu)
            .ok_or_else(|| TicketRejection::new("start", "instance_not_started"))?;
        let Some(state) = ledger.tasks.get(&task_id).cloned() else {
            return Err(TicketRejection::new("start", "unknown_task"));
        };
        let TaskState::Issued { ticket, .. } = state else {
            return Err(TicketRejection::new("start", "task_not_issued"));
        };
        let rejection = if now_ns > ticket.deadline_ns {
            Some(TicketRejection::new("deadline", "expired_deadline"))
        } else if now_ns > ticket.latest_start_ns {
            Some(TicketRejection::new("deadline", "missed_latest_start"))
        } else {
            None
        };
        if let Some(rejection) = rejection {
            ledger.tasks.insert(
                task_id,
                TaskState::Rejected {
                    ticket,
                    rejection: rejection.clone(),
                },
            );
            return Err(rejection);
        }
        ledger.tasks.insert(
            task_id,
            TaskState::Started {
                ticket,
                started_ns: now_ns,
            },
        );
        Ok(())
    }

    /// Accept a receipt for a started task. A receipt from an old-generation
    /// task is recorded in the old-generation ledger and cannot touch the new
    /// instance; each reader ticket settles only through its own evidence.
    pub fn complete_task(
        &mut self,
        gpu: GpuId,
        receipt: TaskReceiptRecord,
    ) -> Result<ReceiptValidation, TicketRejection> {
        let ledger = self
            .ledgers
            .get_mut(&gpu)
            .ok_or_else(|| TicketRejection::new("receipt", "instance_not_started"))?;
        let task_id = receipt.task_id;
        let in_old_generation = !ledger.tasks.contains_key(&task_id)
            && ledger.old_generation_tasks.contains_key(&task_id);
        let table = if in_old_generation {
            &mut ledger.old_generation_tasks
        } else {
            &mut ledger.tasks
        };
        let Some(state) = table.get(&task_id).cloned() else {
            return Err(TicketRejection::new("receipt", "unknown_task"));
        };
        let ticket = match &state {
            TaskState::Started { ticket, .. } | TaskState::Completed { ticket, .. } => {
                ticket.clone()
            }
            TaskState::Issued { .. } => {
                return Err(TicketRejection::new("receipt", "task_not_started"));
            }
            _ => return Err(TicketRejection::new("receipt", "task_not_started")),
        };
        let validation = validate_task_receipt(&receipt, &ticket)?;
        for reader_ticket in &validation.settled_readers {
            let readers = if in_old_generation {
                &mut ledger.old_generation_read_tickets
            } else {
                &mut ledger.read_tickets
            };
            if let Some(entry) = readers.get_mut(reader_ticket) {
                if entry.api_instance_generation == ticket.binding.api_instance_generation {
                    entry.settled = true;
                    entry.evidence = receipt
                        .settlements
                        .iter()
                        .find(|settlement| settlement.reader_ticket == *reader_ticket)
                        .map(|settlement| settlement.evidence.clone())
                        .unwrap_or_default();
                }
            }
        }
        let quarantined: Vec<u64> = ticket
            .inputs
            .iter()
            .filter_map(|input| match input {
                TaskInput::Image(resource)
                    if validation
                        .unsettled_readers
                        .contains(&resource.reader_ticket) =>
                {
                    Some(resource.resource_id)
                }
                _ => None,
            })
            .collect();
        if in_old_generation {
            ledger
                .old_generation_quarantined_resources
                .extend(quarantined);
        } else {
            ledger.quarantined_resources.extend(quarantined);
        }
        table.insert(
            task_id,
            TaskState::Completed {
                ticket,
                receipt: Box::new(receipt),
                validation: validation.clone(),
            },
        );
        Ok(validation)
    }

    /// Settle one read ticket with explicit release evidence. A message
    /// receipt or acquire proof alone never settles a ticket.
    pub fn settle_reader(&mut self, gpu: GpuId, reader_ticket: u64, evidence: &str) -> bool {
        let Some(ledger) = self.ledgers.get_mut(&gpu) else {
            return false;
        };
        if evidence.trim().is_empty() {
            return false;
        }
        let mut resource_id = None;
        for table in [
            &mut ledger.read_tickets,
            &mut ledger.old_generation_read_tickets,
        ] {
            if let Some(entry) = table.get_mut(&reader_ticket) {
                entry.settled = true;
                entry.evidence = evidence.to_string();
                resource_id = Some(entry.resource_id);
                break;
            }
        }
        let Some(resource_id) = resource_id else {
            return false;
        };
        let still_reading = ledger
            .read_tickets
            .values()
            .chain(ledger.old_generation_read_tickets.values())
            .any(|entry| entry.resource_id == resource_id && !entry.settled);
        if !still_reading {
            ledger.quarantined_resources.remove(&resource_id);
            ledger
                .old_generation_quarantined_resources
                .remove(&resource_id);
        }
        true
    }

    pub fn resource_releasable(&self, gpu: GpuId, resource_id: u64) -> bool {
        let Some(ledger) = self.ledgers.get(&gpu) else {
            return false;
        };
        if ledger.quarantined_resources.contains(&resource_id)
            || ledger
                .old_generation_quarantined_resources
                .contains(&resource_id)
        {
            return false;
        }
        let any_unsettled = ledger
            .read_tickets
            .values()
            .chain(ledger.old_generation_read_tickets.values())
            .any(|entry| entry.resource_id == resource_id && !entry.settled);
        !any_unsettled
    }

    /// Worker exit or an unknown outcome keeps every old ticket, revokes
    /// unstarted work and quarantines resources instead of releasing them.
    pub fn quarantine_worker(&mut self, gpu: GpuId, reason_key: &str) -> QuarantineSummary {
        let Some(ledger) = self.ledgers.get_mut(&gpu) else {
            return QuarantineSummary::default();
        };
        let mut summary = QuarantineSummary::default();
        for (task_id, state) in ledger.tasks.iter_mut() {
            match state {
                TaskState::Issued { ticket, .. } => {
                    ledger.revoked_task_ids.insert(*task_id);
                    summary.revoked_task_ids.push(*task_id);
                    let ticket = ticket.clone();
                    *state = TaskState::Revoked {
                        ticket,
                        reason_key: reason_key.to_string(),
                    };
                }
                TaskState::Started { ticket, .. } => {
                    summary.quarantined_task_ids.push(*task_id);
                    let ticket = ticket.clone();
                    *state = TaskState::Quarantined {
                        ticket,
                        reason_key: reason_key.to_string(),
                    };
                }
                _ => {}
            }
        }
        for (reader_ticket, entry) in ledger
            .read_tickets
            .iter()
            .chain(ledger.old_generation_read_tickets.iter())
        {
            if !entry.settled {
                summary.quarantined_read_tickets.push(*reader_ticket);
                summary.quarantined_resources.push(entry.resource_id);
            }
        }
        summary.quarantined_resources.sort_unstable();
        summary.quarantined_resources.dedup();
        ledger
            .quarantined_resources
            .extend(summary.quarantined_resources.iter().copied());
        summary
    }
}

fn reader_tickets_for(ticket: &TaskTicketRecord, task_id: u64) -> Vec<(u64, ReadTicketEntry)> {
    ticket
        .inputs
        .iter()
        .filter_map(|input| match input {
            TaskInput::Image(resource) if resource.reader_ticket != 0 => Some((
                resource.reader_ticket,
                ReadTicketEntry {
                    reader_ticket: resource.reader_ticket,
                    resource_id: resource.resource_id,
                    task_id,
                    api_instance_generation: ticket.binding.api_instance_generation,
                    settled: false,
                    evidence: String::new(),
                },
            )),
            TaskInput::File { reader_ticket, .. } if *reader_ticket != 0 => Some((
                *reader_ticket,
                ReadTicketEntry {
                    reader_ticket: *reader_ticket,
                    resource_id: *reader_ticket,
                    task_id,
                    api_instance_generation: ticket.binding.api_instance_generation,
                    settled: false,
                    evidence: String::new(),
                },
            )),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_protocol::worker::{
        HardwareTaskProduct, NodeResult, PlaneRecord, ProbeCombination, ProbeItemRecord,
        ProbeItemResult, ReaderSettlementEvidence, ResourcePurpose, SyncBinding, SyncProof,
        TaskBudget, TaskInput,
    };

    fn gen_binding(api_instance_generation: u64) -> GenerationBinding {
        GenerationBinding {
            authority_generation: 4,
            gpu_generation: 2,
            topology_generation: 1,
            worker_generation: 3,
            api_instance_generation,
        }
    }

    fn report(binding: &GenerationBinding, schedulable: bool) -> ProbeItemsReport {
        use seatloom_protocol::worker::{
            format_probe_key, probe_targets, validate_probe_targets, ProbeCombination,
            ProbeItemRecord, ProbeItemResult,
        };
        let target = seatloom_protocol::worker::ProbeTarget {
            fourcc: Some(0x3432_5258),
            modifier: Some(0),
            direction: Some(seatloom_protocol::worker::PROBE_DIRECTION_IMPORT.to_string()),
            sync_type: Some(1),
            output: Some(1),
            plane_constraint: Some(
                seatloom_protocol::worker::PROBE_PLANE_FULL_COMPOSITION.to_string(),
            ),
        };
        let combination = ProbeCombination {
            api: "vulkan".to_string(),
            gpu_generation: binding.gpu_generation,
            api_instance_generation: binding.api_instance_generation,
            fourcc: target.fourcc,
            modifier: target.modifier,
            direction: target.direction.clone(),
            sync_type: target.sync_type,
            output: target.output,
            plane_constraint: target.plane_constraint.clone(),
        };
        let mut items: Vec<ProbeItemRecord> = seatloom_protocol::worker::REQUIRED_PROBE_KEYS
            .iter()
            .map(|key| ProbeItemRecord {
                key: (*key).to_string(),
                api: "vulkan".to_string(),
                api_version: Some("1.3".to_string()),
                driver_version: Some("1.0".to_string()),
                combination: combination.clone(),
                result: ProbeItemResult::Verified,
                failure_stage: None,
                reason_key: None,
                observed: Some("fixture".to_string()),
                evidence_source: if *key == "output_reachability" {
                    seatloom_protocol::worker::M4_OUTPUT_EVIDENCE_SOURCE.to_string()
                } else {
                    "worker_probe".to_string()
                },
            })
            .collect();
        items.push(ProbeItemRecord {
            key: format_probe_key(0x3432_5258, 0),
            api: "vulkan".to_string(),
            api_version: Some("1.3".to_string()),
            driver_version: Some("1.0".to_string()),
            combination,
            result: ProbeItemResult::Verified,
            failure_stage: None,
            reason_key: None,
            observed: Some("fixture".to_string()),
            evidence_source: "worker_probe".to_string(),
        });
        if !schedulable {
            return validate_probe_targets(
                "vulkan",
                binding,
                &[(0x3432_5258, 0)],
                &probe_targets(&[(0x3432_5258, 0)], &[1], &[1]),
                &items[..2],
            );
        }
        validate_probe_targets(
            "vulkan",
            binding,
            &[(0x3432_5258, 0)],
            &probe_targets(&[(0x3432_5258, 0)], &[1], &[1]),
            &items,
        )
    }

    fn probe_items(binding: &GenerationBinding) -> BTreeMap<String, ProbeItemsReport> {
        [("vulkan".to_string(), report(binding, true))]
            .into_iter()
            .collect()
    }

    fn image(reader_ticket: u64) -> TaskInput {
        TaskInput::Image(seatloom_protocol::worker::ImageResourceRef {
            resource_id: 70,
            content_revision: 5,
            purpose: ResourcePurpose::Read,
            auth_generation: 4,
            device_generation: 2,
            api_instance_generation: 1,
            reader_ticket,
            width: 64,
            height: 64,
            fourcc: 0x3432_5258,
            plane_count: 1,
            planes: vec![PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(0),
                stride: Some(256),
                modifier: Some(0),
            }],
            acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
            release_sync: SyncBinding::NoFence {
                verified: true,
                reason_key: Some("explicit_no_fence".to_string()),
            },
        })
    }

    fn ticket(task_id: u64, binding: GenerationBinding, reader_ticket: u64) -> TaskTicketRecord {
        let mut input = image(reader_ticket);
        if let TaskInput::Image(resource) = &mut input {
            resource.auth_generation = binding.authority_generation;
            resource.device_generation = binding.gpu_generation;
            resource.api_instance_generation = binding.api_instance_generation;
        }
        TaskTicketRecord {
            schema_version: WORKER_SCHEMA_VERSION,
            task_id,
            parent_frame_id: 100,
            parent_task_id: None,
            binding,
            capability_revision: 5,
            domain_id: 9,
            authorization_revision: 4,
            output_id: 1,
            output_generation: 1,
            content_revision: 5,
            selected_api: "vulkan".to_string(),
            capability_combo: "vulkan:xr24:0:sync1".to_string(),
            plan_nodes: vec![seatloom_protocol::worker::PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![input],
            budget: TaskBudget {
                reserved_execution_ns: 1_000,
                memory_bytes: 4_096,
                queue_count: 1,
                object_count: 1,
                sync_wait_limit_ns: 500,
            },
            deadline_ns: 1_000,
            latest_start_ns: 900,
            declared_fd_count: 2,
        }
    }

    fn receipt(ticket: &TaskTicketRecord, reader_ticket: u64) -> TaskReceiptRecord {
        TaskReceiptRecord {
            task_id: ticket.task_id,
            binding: ticket.binding,
            selected_api: ticket.selected_api.clone(),
            capability_combo: ticket.capability_combo.clone(),
            actual_api: ticket.selected_api.clone(),
            actual_device: "renderD128".to_string(),
            actual_queue: "compose".to_string(),
            started_ns: 100,
            ended_ns: 500,
            node_results: vec![NodeResult {
                node_id: 1,
                outcome: "composed".to_string(),
                detail: None,
            }],
            budget_consumed: TaskBudget {
                reserved_execution_ns: 400,
                memory_bytes: 2_048,
                queue_count: 1,
                object_count: 1,
                sync_wait_limit_ns: 100,
            },
            sync_proof: SyncProof {
                acquired: true,
                released: true,
                kind: "sync_file".to_string(),
                evidence: "fence signalled".to_string(),
            },
            settlements: vec![ReaderSettlementEvidence {
                reader_ticket,
                settled: true,
                evidence: "release fence observed".to_string(),
            }],
            rejection: None,
            software: None,
            product: Some(software_product()),
        }
    }

    fn software_product() -> HardwareTaskProduct {
        HardwareTaskProduct {
            width: 64,
            height: 64,
            fourcc: 0x3432_5258,
            modifier: 0,
            plane_count: 1,
            planes: vec![PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(0),
                stride: Some(256),
                modifier: Some(0),
            }],
            checksum: 1,
            sample_positions: vec![(0, 0)],
            sample_rgba: vec![[7, 8, 9, 255]],
        }
    }

    fn ready(gpu: u64, binding: GenerationBinding) -> ControlPlaneLedger {
        let mut ledger = ControlPlaneLedger::new();
        ledger.start_api_instance(gpu, binding, 4);
        ledger
            .publish_probe(gpu, binding, 5, probe_items(&binding))
            .expect("probe publishes");
        ledger
    }

    #[test]
    fn ticket_issue_rejects_duplicate_wrong_generation_and_over_budget() {
        let gpu = 1;
        let binding = gen_binding(1);
        let mut ledger = ready(gpu, binding);
        ledger
            .issue_ticket(gpu, ticket(10, binding, 44), 100, 2)
            .unwrap();
        assert_eq!(
            ledger
                .issue_ticket(gpu, ticket(10, binding, 45), 100, 2)
                .unwrap_err()
                .reason_key,
            "duplicate_task_id"
        );
        assert_eq!(
            ledger
                .issue_ticket(gpu, ticket(11, gen_binding(2), 45), 100, 2)
                .unwrap_err()
                .reason_key,
            "generation_mismatch"
        );
        let mut huge = ticket(12, binding, 46);
        huge.budget.memory_bytes = MAX_TASK_MEMORY_BYTES + 1;
        assert_eq!(
            ledger
                .issue_ticket(gpu, huge, 100, 2)
                .unwrap_err()
                .reason_key,
            "budget_exceeds_cap"
        );
        let mut expired = ticket(13, binding, 47);
        expired.deadline_ns = 50;
        expired.latest_start_ns = 40;
        assert_eq!(
            ledger
                .issue_ticket(gpu, expired, 100, 2)
                .unwrap_err()
                .reason_key,
            "expired_deadline"
        );
        assert!(ledger.task(gpu, 11).is_none());
        assert!(ledger.task(gpu, 12).is_none());
        assert!(!ledger.ledger(gpu).unwrap().read_tickets.contains_key(&45));
        assert!(!ledger.ledger(gpu).unwrap().read_tickets.contains_key(&46));
    }

    #[test]
    fn api_instance_rebuild_revokes_unstarted_and_keeps_started_old_generation() {
        let gpu = 1;
        let first = gen_binding(1);
        let mut ledger = ready(gpu, first);
        ledger
            .issue_ticket(gpu, ticket(20, first, 50), 100, 2)
            .unwrap();
        ledger.mark_task_started(gpu, 20, 110).unwrap();
        ledger
            .issue_ticket(gpu, ticket(21, first, 51), 100, 2)
            .unwrap();
        let second = gen_binding(2);
        let rebuild = ledger.start_api_instance(gpu, second, 6);
        assert_eq!(rebuild.revoked_task_ids, vec![21]);
        assert_eq!(rebuild.retained_started_task_ids, vec![20]);
        assert_eq!(rebuild.retained_old_generation_read_tickets, vec![50]);
        assert!(matches!(
            ledger.task(gpu, 21),
            Some(TaskState::Revoked { reason_key, .. }) if reason_key == "api_instance_rebuild"
        ));
        assert!(matches!(
            ledger.old_generation_task(gpu, 20),
            Some(TaskState::Started { .. })
        ));
        // Old-generation receipt stays in the old ledger.
        let validation = ledger
            .complete_task(gpu, receipt(&ticket(20, first, 50), 50))
            .unwrap();
        assert_eq!(validation.settled_readers, vec![50]);
        assert!(ledger.resource_releasable(gpu, 70));
        // New generation stays closed until its full probe is published.
        assert_eq!(
            ledger
                .issue_ticket(gpu, ticket(22, second, 52), 100, 2)
                .unwrap_err()
                .reason_key,
            "instance_not_probed"
        );
        ledger
            .publish_probe(gpu, second, 7, probe_items(&second))
            .unwrap();
        let mut next = ticket(22, second, 52);
        next.capability_revision = 7;
        ledger.issue_ticket(gpu, next, 100, 2).unwrap();
    }

    #[test]
    fn new_generation_requires_new_capability_revision_and_complete_probe() {
        let gpu = 1;
        let first = gen_binding(1);
        let mut ledger = ready(gpu, first);
        let second = gen_binding(2);
        ledger.start_api_instance(gpu, second, 5);
        assert_eq!(
            ledger
                .publish_probe(gpu, second, 5, probe_items(&second))
                .unwrap_err()
                .reason_key,
            "capability_revision_not_advanced"
        );
        assert_eq!(
            ledger
                .publish_probe(
                    gpu,
                    second,
                    6,
                    [("vulkan".to_string(), report(&second, false))]
                        .into_iter()
                        .collect(),
                )
                .unwrap_err()
                .reason_key,
            "probe_items_not_schedulable"
        );
        let mut next = ticket(30, second, 60);
        next.capability_revision = 6;
        assert_eq!(
            ledger
                .issue_ticket(gpu, next, 100, 2)
                .unwrap_err()
                .reason_key,
            "instance_not_probed"
        );
    }

    #[test]
    fn partial_receipt_settlement_quarantines_remaining_readers() {
        let gpu = 1;
        let binding = gen_binding(1);
        let mut ledger = ready(gpu, binding);
        let mut two_readers = ticket(40, binding, 80);
        let mut second = match image(81) {
            TaskInput::Image(resource) => resource,
            _ => unreachable!(),
        };
        second.resource_id = 71;
        two_readers.inputs.push(TaskInput::Image(second));
        two_readers.declared_fd_count = 2;
        ledger
            .issue_ticket(gpu, two_readers.clone(), 100, 2)
            .unwrap();
        ledger.mark_task_started(gpu, 40, 110).unwrap();
        let mut partial = receipt(&two_readers, 80);
        partial.settlements.truncate(1);
        let validation = ledger.complete_task(gpu, partial).unwrap();
        assert_eq!(validation.settled_readers, vec![80]);
        assert_eq!(validation.unsettled_readers, vec![81]);
        assert!(!ledger.resource_releasable(gpu, 71));
        assert!(ledger.resource_releasable(gpu, 70));
        assert!(ledger.settle_reader(gpu, 81, "release fence observed"));
        assert!(ledger.resource_releasable(gpu, 71));
    }

    #[test]
    fn worker_disconnect_quarantines_inflight_and_never_releases_early() {
        let gpu = 1;
        let binding = gen_binding(1);
        let mut ledger = ready(gpu, binding);
        ledger
            .issue_ticket(gpu, ticket(50, binding, 90), 100, 2)
            .unwrap();
        ledger.mark_task_started(gpu, 50, 110).unwrap();
        ledger
            .issue_ticket(gpu, ticket(51, binding, 91), 100, 2)
            .unwrap();
        let summary = ledger.quarantine_worker(gpu, "worker_exited");
        assert_eq!(summary.revoked_task_ids, vec![51]);
        assert_eq!(summary.quarantined_task_ids, vec![50]);
        assert_eq!(summary.quarantined_read_tickets, vec![90, 91]);
        assert_eq!(summary.quarantined_resources, vec![70]);
        assert!(!ledger.resource_releasable(gpu, 70));
        assert_eq!(
            ledger
                .issue_ticket(gpu, ticket(51, binding, 92), 100, 2)
                .unwrap_err()
                .reason_key,
            "revoked_task_id"
        );
    }

    #[test]
    fn rebuild_notice_must_match_the_allocated_generation() {
        let gpu = 1;
        let first = gen_binding(1);
        let mut ledger = ready(gpu, first);
        let second = gen_binding(2);
        ledger.start_api_instance(gpu, second, 6);
        let notice = ApiInstanceRebuildNotice {
            previous: first,
            new_api_instance_generation: 2,
            reason_key: "worker_detected_rebuild".to_string(),
        };
        ledger.record_rebuild_notice(gpu, notice.clone()).unwrap();
        assert_eq!(ledger.last_rebuild_notice(gpu), Some(&notice));
        let stale = ApiInstanceRebuildNotice {
            previous: first,
            new_api_instance_generation: 3,
            reason_key: "worker_detected_rebuild".to_string(),
        };
        assert_eq!(
            ledger
                .record_rebuild_notice(gpu, stale)
                .unwrap_err()
                .reason_key,
            "generation_mismatch"
        );
    }

    #[test]
    fn probe_items_are_required_for_schedulability() {
        let gpu = 1;
        let binding = gen_binding(1);
        let mut ledger = ControlPlaneLedger::new();
        ledger.start_api_instance(gpu, binding, 1);
        assert_eq!(
            ledger
                .publish_probe(
                    gpu,
                    binding,
                    2,
                    [("vulkan".to_string(), report(&binding, false))]
                        .into_iter()
                        .collect(),
                )
                .unwrap_err()
                .reason_key,
            "probe_items_not_schedulable"
        );
        assert!(!ledger.instance(gpu).unwrap().probed);
        let mut unschedulable = ticket(60, binding, 95);
        unschedulable.capability_revision = 2;
        assert_eq!(
            ledger
                .issue_ticket(gpu, unschedulable, 100, 2)
                .unwrap_err()
                .reason_key,
            "instance_not_probed"
        );
        let _ = ProbeCombination {
            api: "vulkan".to_string(),
            gpu_generation: 2,
            api_instance_generation: 1,
            fourcc: None,
            modifier: None,
            direction: None,
            sync_type: None,
            output: None,
            plane_constraint: None,
        };
        let _ = ProbeItemRecord {
            key: "timeline".to_string(),
            api: "vulkan".to_string(),
            api_version: None,
            driver_version: None,
            combination: ProbeCombination {
                api: "vulkan".to_string(),
                gpu_generation: 2,
                api_instance_generation: 1,
                fourcc: None,
                modifier: None,
                direction: None,
                sync_type: None,
                output: None,
                plane_constraint: None,
            },
            result: ProbeItemResult::Unknown,
            failure_stage: None,
            reason_key: None,
            observed: None,
            evidence_source: "worker_probe".to_string(),
        };
    }
}
