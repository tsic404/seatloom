//! Task execution boundary shared by the production Worker and controlled
//! fixtures. Admission and generation checks happen in `worker::handle_ticket`
//! before any executor is called; an executor is only allowed to wait on
//! fences, touch descriptors and report evidence after that gate.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use seatloom_protocol::worker::{
    HardwareTaskProduct, NodeResult, ReaderSettlementEvidence, SoftwareTaskOutput, SyncProof,
    TaskBudget, TaskInput, TaskReceiptRecord, TaskTicketRecord, TicketRejection,
};

use crate::software;

#[derive(Debug)]
pub struct TaskExecution {
    pub actual_api: String,
    pub actual_device: String,
    pub actual_queue: String,
    pub node_results: Vec<NodeResult>,
    pub budget_consumed: TaskBudget,
    pub sync_proof: SyncProof,
    pub settlements: Vec<ReaderSettlementEvidence>,
    pub software: Option<SoftwareTaskOutput>,
    pub product: Option<HardwareTaskProduct>,
    pub product_fds: Vec<OwnedFd>,
}

#[derive(Debug)]
pub enum ExecutionError {
    Rejected(TicketRejection),
    ApiInstanceLost(TicketRejection),
    /// GPU work may still be in flight or its completion could not be proven.
    /// The Worker must stop using the instance and retire its process.
    CompletionUnknown(TicketRejection),
}

impl ExecutionError {
    pub fn rejection(self) -> TicketRejection {
        match self {
            ExecutionError::Rejected(rejection)
            | ExecutionError::ApiInstanceLost(rejection)
            | ExecutionError::CompletionUnknown(rejection) => rejection,
        }
    }

    pub fn is_api_instance_lost(&self) -> bool {
        matches!(
            self,
            ExecutionError::ApiInstanceLost(_) | ExecutionError::CompletionUnknown(_)
        )
    }

    pub fn requires_worker_retirement(&self) -> bool {
        matches!(self, ExecutionError::CompletionUnknown(_))
    }
}

/// A per-Worker execution backend. `seatloomd` never calls this directly: the
/// Worker only invokes it after ticket admission, session binding and owned
/// API combination checks have passed.
pub trait TaskExecutor {
    fn execute_ticket(
        &mut self,
        ticket: &TaskTicketRecord,
        fds: &[OwnedFd],
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError>;

    /// Drop native backend objects bound to the old API instance. The Worker
    /// calls this when a new API instance generation is probed in place.
    fn reset_api_instance(&mut self) {}
}

pub fn monotonic_ns() -> u64 {
    seatloom_protocol::fence::monotonic_ns()
}

/// Wait until `fd` is readable or the bounded monotonic timeout elapses.
/// Used for acquire sync files, release fences and fixture-controlled pipes.
pub fn wait_readable(fd: RawFd, timeout_ns: u64) -> bool {
    seatloom_protocol::fence::poll_readable(fd, timeout_ns)
}

/// Wait on `fd` against an absolute monotonic deadline so repeated waits share
/// one remaining budget instead of re-granting the full timeout (C-99).
/// Readiness observed at or after the deadline is rejected: neither poll
/// rounding nor a late wakeup may extend the shared sync budget.
pub fn wait_signal(fd: RawFd, deadline_ns: u64) -> bool {
    seatloom_protocol::fence::wait_until_readable(fd, deadline_ns)
}

pub fn reader_settlements(
    ticket: &TaskTicketRecord,
    evidence: &str,
) -> Vec<ReaderSettlementEvidence> {
    let mut readers = BTreeSet::new();
    for input in &ticket.inputs {
        let reader = input.reader_ticket();
        if reader != 0 {
            readers.insert(reader);
        }
    }
    readers
        .into_iter()
        .map(|reader_ticket| ReaderSettlementEvidence {
            reader_ticket,
            settled: true,
            evidence: evidence.to_string(),
        })
        .collect()
}

pub fn node_results(ticket: &TaskTicketRecord, detail: &str) -> Vec<NodeResult> {
    ticket
        .plan_nodes
        .iter()
        .map(|node| NodeResult {
            node_id: node.node_id,
            outcome: "completed".to_string(),
            detail: Some(detail.to_string()),
        })
        .collect()
}

fn zero_budget() -> TaskBudget {
    TaskBudget {
        reserved_execution_ns: 0,
        memory_bytes: 0,
        queue_count: 0,
        object_count: 0,
        sync_wait_limit_ns: 0,
    }
}

pub struct SoftwareExecutor;

impl SoftwareExecutor {
    pub fn execute_files(
        &mut self,
        ticket: &TaskTicketRecord,
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError> {
        let reject = |stage: &str, reason: &str| {
            Err(ExecutionError::Rejected(TicketRejection::new(
                stage, reason,
            )))
        };
        let Some((path, width, height)) = ticket.inputs.iter().find_map(|input| match input {
            TaskInput::File {
                path,
                width,
                height,
                ..
            } => Some((path.clone(), *width, *height)),
            TaskInput::Image(_) => None,
        }) else {
            return reject("plan", "missing_file_input");
        };
        let expected = width as usize * height as usize * 4;
        if expected == 0 || expected > software::MAX_FRAME_BYTES {
            return reject("plan", "frame_size_out_of_bounds");
        }
        let mut input = Vec::with_capacity(expected);
        let read = std::fs::File::open(&path)
            .and_then(|file| file.take((expected as u64) + 1).read_to_end(&mut input));
        if read.is_err() {
            return reject("execution", "input_read_failed");
        }
        if input.len() != expected {
            return reject("execution", "input_size_mismatch");
        }
        let input_checksum = software::fnv1a(&input);
        let frame = match software::compose_from_input(&input, width, height) {
            Ok(frame) => frame,
            Err(_) => return reject("execution", "compose_failed"),
        };
        let input_path = std::path::Path::new(&path);
        let output_name = input_path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("input-"))
            .map(|rest| format!("output-{rest}"))
            .unwrap_or_else(|| format!("output-{}.rgba", ticket.task_id));
        let output_path = input_path
            .parent()
            .map(|parent| parent.join(&output_name))
            .unwrap_or_else(|| std::path::PathBuf::from(&output_name));
        let write = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&output_path)
            .and_then(|mut file| file.write_all(&frame.pixels));
        if write.is_err() {
            return reject("execution", "output_write_failed");
        }
        let ended_ns = monotonic_ns();
        Ok(TaskExecution {
            actual_api: "software".to_string(),
            actual_device: "cpu".to_string(),
            actual_queue: "compose".to_string(),
            node_results: node_results(ticket, "composed"),
            budget_consumed: TaskBudget {
                reserved_execution_ns: ended_ns.saturating_sub(started_ns).max(1),
                memory_bytes: (input.len() as u64).max(1),
                queue_count: 1,
                object_count: 1,
                sync_wait_limit_ns: 1,
            },
            sync_proof: SyncProof {
                acquired: true,
                released: true,
                kind: "file_handoff".to_string(),
                evidence: format!("task {} consumed its input file", ticket.task_id),
            },
            settlements: reader_settlements(
                ticket,
                &format!(
                    "software task {} read its input and released it",
                    ticket.task_id
                ),
            ),
            software: Some(SoftwareTaskOutput {
                input_bytes: input.len() as u64,
                input_checksum,
                output_bytes: frame.pixels.len() as u64,
                output_checksum: frame.checksum,
                width: frame.width,
                height: frame.height,
                sync_type: 1,
            }),
            product: None,
            product_fds: Vec::new(),
        })
    }
}

impl TaskExecutor for SoftwareExecutor {
    fn execute_ticket(
        &mut self,
        ticket: &TaskTicketRecord,
        _fds: &[OwnedFd],
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError> {
        self.execute_files(ticket, started_ns)
    }
}

use std::os::unix::fs::OpenOptionsExt;

pub fn rejection_receipt(
    ticket: &TaskTicketRecord,
    now_ns: u64,
    rejection: TicketRejection,
) -> TaskReceiptRecord {
    TaskReceiptRecord {
        task_id: ticket.task_id,
        binding: ticket.binding,
        selected_api: ticket.selected_api.clone(),
        capability_combo: ticket.capability_combo.clone(),
        actual_api: ticket.selected_api.clone(),
        actual_device: "worker".to_string(),
        actual_queue: "none".to_string(),
        started_ns: now_ns,
        ended_ns: now_ns,
        node_results: Vec::new(),
        budget_consumed: zero_budget(),
        sync_proof: SyncProof {
            acquired: false,
            released: false,
            kind: "none".to_string(),
            evidence: String::new(),
        },
        settlements: Vec::new(),
        rejection: Some(rejection),
        software: None,
        product: None,
    }
}

pub fn as_raw(fd: &OwnedFd) -> RawFd {
    fd.as_raw_fd()
}
