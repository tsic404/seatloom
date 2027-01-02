//! Internal `seatloomd` <-> per-GPU Worker control records (C-95, M-13).
//!
//! The channel is an authenticated local `AF_UNIX` `SOCK_SEQPACKET` socket
//! whose first byte sequence is a length-prefixed, schema-versioned control
//! record; file descriptors travel only as `SCM_RIGHTS` on the same record.
//! Every generation, budget and descriptor index is validated before any
//! resource is imported or executed, so an invalid record is rejected
//! atomically with zero side effects.

use std::collections::{BTreeMap, BTreeSet};
use std::io::IoSlice;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use nix::poll::{poll, PollFd, PollTimeout};
use nix::sys::socket::{
    cmsg_space, recvmsg, sendmsg, ControlMessage, ControlMessageOwned, MsgFlags,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use thiserror::Error;

pub const WORKER_SCHEMA_VERSION: u16 = 1;
pub const WORKER_PREFIX_LEN: usize = 8;
pub const MAX_WORKER_PAYLOAD: usize = 1024 * 1024;
pub const MAX_WORKER_FDS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WorkerRecordError {
    #[error("record is shorter than the length prefix")]
    Truncated,
    #[error("record length does not match the length prefix")]
    LengthMismatch,
    #[error("record payload exceeds the protocol limit")]
    PayloadTooLarge,
    #[error("unsupported worker schema version {0}")]
    UnsupportedSchema(u16),
    #[error("unknown worker record kind {0}")]
    UnknownKind(u16),
    #[error("invalid record payload")]
    InvalidPayload,
}

impl WorkerRecordError {
    pub fn code(&self) -> &'static str {
        match self {
            WorkerRecordError::Truncated => "truncated",
            WorkerRecordError::LengthMismatch => "length_mismatch",
            WorkerRecordError::PayloadTooLarge => "payload_too_large",
            WorkerRecordError::UnsupportedSchema(_) => "unsupported_schema",
            WorkerRecordError::UnknownKind(_) => "unknown_kind",
            WorkerRecordError::InvalidPayload => "invalid_payload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum WorkerRecordKind {
    ProbeRequest = 1,
    ProbeResponse = 2,
    TaskTicket = 3,
    TaskReceipt = 4,
    InstanceRebuildNotice = 5,
}

impl WorkerRecordKind {
    fn from_wire(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::ProbeRequest),
            2 => Some(Self::ProbeResponse),
            3 => Some(Self::TaskTicket),
            4 => Some(Self::TaskReceipt),
            5 => Some(Self::InstanceRebuildNotice),
            _ => None,
        }
    }
}

/// Encode one record as `[payload_len u32][schema u16][kind u16][payload]`.
pub fn encode_worker_record<T: Serialize>(
    kind: WorkerRecordKind,
    payload: &T,
) -> Result<Vec<u8>, WorkerRecordError> {
    let body = serde_json::to_vec(payload).map_err(|_| WorkerRecordError::InvalidPayload)?;
    encode_worker_bytes(kind, &body)
}

/// Encode one already-serialized record body with the common prefix.
pub fn encode_worker_bytes(
    kind: WorkerRecordKind,
    body: &[u8],
) -> Result<Vec<u8>, WorkerRecordError> {
    if body.len() > MAX_WORKER_PAYLOAD {
        return Err(WorkerRecordError::PayloadTooLarge);
    }
    let mut record = Vec::with_capacity(WORKER_PREFIX_LEN + body.len());
    record.extend_from_slice(&(body.len() as u32).to_le_bytes());
    record.extend_from_slice(&WORKER_SCHEMA_VERSION.to_le_bytes());
    record.extend_from_slice(&(kind as u16).to_le_bytes());
    record.extend_from_slice(body);
    Ok(record)
}

pub fn decode_worker_record(record: &[u8]) -> Result<(WorkerRecordKind, &[u8]), WorkerRecordError> {
    if record.len() < WORKER_PREFIX_LEN {
        return Err(WorkerRecordError::Truncated);
    }
    let length = u32::from_le_bytes(record[0..4].try_into().expect("prefix")) as usize;
    let schema = u16::from_le_bytes(record[4..6].try_into().expect("schema"));
    let kind_raw = u16::from_le_bytes(record[6..8].try_into().expect("kind"));
    if length > MAX_WORKER_PAYLOAD {
        return Err(WorkerRecordError::PayloadTooLarge);
    }
    if record.len() != WORKER_PREFIX_LEN + length {
        return Err(WorkerRecordError::LengthMismatch);
    }
    if schema != WORKER_SCHEMA_VERSION {
        return Err(WorkerRecordError::UnsupportedSchema(schema));
    }
    let kind =
        WorkerRecordKind::from_wire(kind_raw).ok_or(WorkerRecordError::UnknownKind(kind_raw))?;
    Ok((kind, &record[WORKER_PREFIX_LEN..]))
}

pub fn decode_worker_payload<T: DeserializeOwned>(body: &[u8]) -> Result<T, WorkerRecordError> {
    serde_json::from_slice(body).map_err(|_| WorkerRecordError::InvalidPayload)
}

/// One received control record with the descriptors passed on the same
/// message. Descriptor indexes in the payload only ever refer to `fds`.
#[derive(Debug)]
pub struct WorkerFrame {
    pub kind: WorkerRecordKind,
    pub payload: Vec<u8>,
    pub fds: Vec<OwnedFd>,
}

/// Send one control record plus its `SCM_RIGHTS` descriptors over the
/// authenticated local channel. Descriptors are never sent as bare integers.
pub fn send_worker_frame(
    fd: RawFd,
    kind: WorkerRecordKind,
    payload: &[u8],
    fds: &[RawFd],
) -> Result<(), WorkerRecordError> {
    if fds.len() > MAX_WORKER_FDS {
        return Err(WorkerRecordError::PayloadTooLarge);
    }
    let bytes = encode_worker_bytes(kind, payload)?;
    let iov = [IoSlice::new(&bytes)];
    let cmsgs = if fds.is_empty() {
        Vec::new()
    } else {
        vec![ControlMessage::ScmRights(fds)]
    };
    let sent = sendmsg::<()>(fd, &iov, &cmsgs, MsgFlags::MSG_NOSIGNAL, None)
        .map_err(|_| WorkerRecordError::InvalidPayload)?;
    if sent != bytes.len() {
        return Err(WorkerRecordError::LengthMismatch);
    }
    Ok(())
}

/// Receive one framed control record and every descriptor passed with it.
/// Returns `None` on disconnect, timeout or a truncated/oversized record.
pub fn recv_worker_frame(fd: RawFd, timeout: Option<Duration>) -> Option<WorkerFrame> {
    if let Some(timeout) = timeout {
        let millis = timeout.as_millis().clamp(1, u128::from(u16::MAX)) as u16;
        let mut poll_fds = [PollFd::new(
            unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
            nix::poll::PollFlags::POLLIN,
        )];
        let ready = poll(&mut poll_fds, PollTimeout::from(millis)).ok()?;
        if ready == 0 {
            return None;
        }
    }
    let mut buf = vec![0u8; WORKER_PREFIX_LEN + MAX_WORKER_PAYLOAD + 1];
    let mut cmsg_buf = Vec::with_capacity(cmsg_space::<RawFd>() * MAX_WORKER_FDS);
    let (bytes, flags, mut fds) = {
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            fd,
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .ok()?;
        let mut fds = Vec::new();
        for cmsg in msg.cmsgs().ok()? {
            if let ControlMessageOwned::ScmRights(list) = cmsg {
                for raw in list {
                    // SAFETY: SCM_RIGHTS descriptors are owned by this process.
                    fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
        (msg.bytes, msg.flags, fds)
    };
    if bytes == 0 {
        return None;
    }
    if flags.contains(MsgFlags::MSG_TRUNC) || fds.len() > MAX_WORKER_FDS {
        fds.clear();
        return None;
    }
    let (kind, body) = decode_worker_record(&buf[..bytes]).ok()?;
    Some(WorkerFrame {
        kind,
        payload: body.to_vec(),
        fds,
    })
}

/// Generations every Worker-side backend object and task ticket is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationBinding {
    pub authority_generation: u64,
    pub gpu_generation: u64,
    pub topology_generation: u64,
    pub worker_generation: u64,
    pub api_instance_generation: u64,
}

impl GenerationBinding {
    pub fn matches(&self, other: &Self) -> bool {
        self == other
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerFormatSupport {
    pub fourcc: u32,
    pub modifier: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerApiProof {
    pub api: String,
    pub fence_proven: bool,
    pub acquire_proven: bool,
    pub release_proven: bool,
    pub formats: Vec<WorkerFormatSupport>,
    pub sync_types: Vec<u16>,
    pub max_width: u32,
    pub max_height: u32,
    pub effects: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeItemResult {
    Verified,
    Unsupported,
    Unknown,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeCombination {
    pub api: String,
    pub gpu_generation: u64,
    pub api_instance_generation: u64,
    #[serde(default)]
    pub fourcc: Option<u32>,
    #[serde(default)]
    pub modifier: Option<u64>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub sync_type: Option<u16>,
    #[serde(default)]
    pub output: Option<u64>,
    #[serde(default)]
    pub plane_constraint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeItemRecord {
    pub key: String,
    pub api: String,
    #[serde(default)]
    pub api_version: Option<String>,
    #[serde(default)]
    pub driver_version: Option<String>,
    pub combination: ProbeCombination,
    pub result: ProbeItemResult,
    #[serde(default)]
    pub failure_stage: Option<String>,
    #[serde(default)]
    pub reason_key: Option<String>,
    #[serde(default)]
    pub observed: Option<String>,
    pub evidence_source: String,
}

/// A Worker declares which backend objects it owns; no native handle is ever
/// passed to the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedObjectDescriptor {
    pub kind: String,
    pub binding: GenerationBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiInstanceRebuildNotice {
    pub previous: GenerationBinding,
    pub new_api_instance_generation: u64,
    pub reason_key: String,
}

/// Worker-initiated report that its current API instance can no longer accept
/// tasks. The Worker keeps its process and `worker_generation`; `seatloomd`
/// allocates the new `api_instance_generation` and requests a full re-probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRebuildRequest {
    pub previous: GenerationBinding,
    pub reason_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequestRecord {
    pub request_id: u64,
    pub gpu: u64,
    pub binding: GenerationBinding,
    pub capability_revision: u64,
    pub device_identity: String,
    #[serde(default)]
    pub render_node: Option<String>,
    pub render_node_dev: u64,
    pub outputs: Vec<u64>,
    pub declared_fd_count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeResponseRecord {
    pub request_id: u64,
    pub gpu: u64,
    pub binding: GenerationBinding,
    pub proofs: Vec<WorkerApiProof>,
    #[serde(default)]
    pub software: Option<WorkerApiProof>,
    #[serde(default)]
    pub items: Vec<ProbeItemRecord>,
    #[serde(default)]
    pub retained_objects: Vec<OwnedObjectDescriptor>,
    #[serde(default)]
    pub rebuild_notice: Option<ApiInstanceRebuildNotice>,
    pub declared_fd_count: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourcePurpose {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneRecord {
    #[serde(default)]
    pub order: Option<u32>,
    #[serde(default)]
    pub fd_index: Option<u16>,
    #[serde(default)]
    pub offset: Option<u32>,
    #[serde(default)]
    pub stride: Option<u32>,
    #[serde(default)]
    pub modifier: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SyncBinding {
    SyncFile {
        #[serde(default)]
        fd_index: Option<u16>,
    },
    Timeline {
        #[serde(default)]
        handle: Option<u64>,
        #[serde(default)]
        point_ns: Option<u64>,
        #[serde(default)]
        device_generation: Option<u64>,
        #[serde(default)]
        object_generation: Option<u64>,
    },
    NoFence {
        #[serde(default)]
        verified: bool,
        #[serde(default)]
        reason_key: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageResourceRef {
    pub resource_id: u64,
    pub content_revision: u64,
    pub purpose: ResourcePurpose,
    pub auth_generation: u64,
    pub device_generation: u64,
    pub api_instance_generation: u64,
    pub reader_ticket: u64,
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
    pub plane_count: u32,
    #[serde(default)]
    pub planes: Vec<PlaneRecord>,
    pub acquire_sync: SyncBinding,
    pub release_sync: SyncBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskInput {
    Image(ImageResourceRef),
    File {
        path: String,
        width: u32,
        height: u32,
        content_revision: u64,
        reader_ticket: u64,
    },
}

impl TaskInput {
    pub fn reader_ticket(&self) -> u64 {
        match self {
            TaskInput::Image(resource) => resource.reader_ticket,
            TaskInput::File { reader_ticket, .. } => *reader_ticket,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskBudget {
    pub reserved_execution_ns: u64,
    pub memory_bytes: u64,
    pub queue_count: u32,
    pub object_count: u32,
    pub sync_wait_limit_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanNode {
    pub node_id: u32,
    pub operation: String,
    #[serde(default)]
    pub inputs: Vec<u32>,
    pub output: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskTicketRecord {
    pub schema_version: u16,
    pub task_id: u64,
    pub parent_frame_id: u64,
    #[serde(default)]
    pub parent_task_id: Option<u64>,
    pub binding: GenerationBinding,
    pub capability_revision: u64,
    pub domain_id: u64,
    pub authorization_revision: u64,
    pub output_id: u64,
    pub output_generation: u64,
    pub content_revision: u64,
    pub selected_api: String,
    pub capability_combo: String,
    pub plan_nodes: Vec<PlanNode>,
    pub inputs: Vec<TaskInput>,
    pub budget: TaskBudget,
    pub deadline_ns: u64,
    pub latest_start_ns: u64,
    pub declared_fd_count: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketRejection {
    pub stage: String,
    pub reason_key: String,
}

impl TicketRejection {
    pub fn new(stage: &str, reason_key: &str) -> Self {
        Self {
            stage: stage.to_string(),
            reason_key: reason_key.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncProof {
    pub acquired: bool,
    pub released: bool,
    pub kind: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeResult {
    pub node_id: u32,
    pub outcome: String,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderSettlementEvidence {
    pub reader_ticket: u64,
    pub settled: bool,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoftwareTaskOutput {
    pub input_bytes: u64,
    pub input_checksum: u64,
    pub output_bytes: u64,
    pub output_checksum: u64,
    pub width: u32,
    pub height: u32,
    pub sync_type: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReceiptRecord {
    pub task_id: u64,
    pub binding: GenerationBinding,
    pub selected_api: String,
    pub capability_combo: String,
    pub actual_api: String,
    pub actual_device: String,
    pub actual_queue: String,
    pub started_ns: u64,
    pub ended_ns: u64,
    pub node_results: Vec<NodeResult>,
    pub budget_consumed: TaskBudget,
    pub sync_proof: SyncProof,
    pub settlements: Vec<ReaderSettlementEvidence>,
    #[serde(default)]
    pub rejection: Option<TicketRejection>,
    #[serde(default)]
    pub software: Option<SoftwareTaskOutput>,
    /// Same-frame product produced by a hardware execution tier. The pixels
    /// travel as SCM_RIGHTS descriptors on the receipt frame; this record
    /// carries only the geometry and checksum needed to verify that handoff.
    #[serde(default)]
    pub product: Option<HardwareTaskProduct>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareTaskProduct {
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub plane_count: u32,
    pub planes: Vec<PlaneRecord>,
    pub checksum: u64,
    pub sample_positions: Vec<(u32, u32)>,
    pub sample_rgba: Vec<[u8; 4]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequestTransfer {
    pub record: ProbeRequestRecord,
}

pub const REQUIRED_PROBE_KEYS: [&str; 12] = [
    "api_version",
    "driver_version",
    "egl_platform_base",
    "gbm_platform",
    "surfaceless",
    "dma_buf_import",
    "dma_buf_export",
    "native_fence_sync_file",
    "timeline",
    "color_conversion",
    "output_reachability",
    "plane_constraints",
];

pub fn format_probe_key(fourcc: u32, modifier: u64) -> String {
    format!("format:{fourcc:08x}:{modifier:016x}")
}

pub fn required_probe_keys(formats: &[(u32, u64)]) -> Vec<String> {
    let mut keys: Vec<String> = REQUIRED_PROBE_KEYS
        .iter()
        .map(|key| (*key).to_string())
        .collect();
    for (fourcc, modifier) in formats {
        let key = format_probe_key(*fourcc, *modifier);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExcludedProbeItem {
    pub key: String,
    pub reason_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeItemsReport {
    pub api: String,
    pub accepted: Vec<ProbeItemRecord>,
    pub excluded: Vec<ExcludedProbeItem>,
    pub missing_keys: Vec<String>,
    pub unknown_keys: Vec<String>,
    #[serde(default)]
    pub unsupported_keys: Vec<String>,
    #[serde(default)]
    pub conflicting_keys: Vec<String>,
    pub schedulable: bool,
}

/// Target combination a probe item is required to describe. Every field is
/// compared exactly: a record for another format, direction, sync, output or
/// plane constraint never fills this target's requirement.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeTarget {
    #[serde(default)]
    pub fourcc: Option<u32>,
    #[serde(default)]
    pub modifier: Option<u64>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub sync_type: Option<u16>,
    #[serde(default)]
    pub output: Option<u64>,
    #[serde(default)]
    pub plane_constraint: Option<String>,
}

pub const PROBE_DIRECTION_IMPORT: &str = "import";
pub const PROBE_PLANE_FULL_COMPOSITION: &str = "full_composition";
pub const SYNC_TYPE_SYNC_FILE: u16 = 1;
/// Output reachability is owned by M-4, never attested by an offscreen Worker
/// probe. The control plane injects per-output records with this source after
/// intersecting them with the current M-4 output generation, plane and
/// terminal evidence.
pub const M4_OUTPUT_EVIDENCE_SOURCE: &str = "m4_output_evidence";

impl ProbeTarget {
    pub fn matches(&self, combination: &ProbeCombination) -> bool {
        self.fourcc == combination.fourcc
            && self.modifier == combination.modifier
            && self.direction == combination.direction
            && self.sync_type == combination.sync_type
            && self.output == combination.output
            && self.plane_constraint == combination.plane_constraint
    }

    pub fn label(&self) -> String {
        format!(
            "fourcc={:?}|modifier={:?}|direction={:?}|sync={:?}|output={:?}|plane={:?}",
            self.fourcc,
            self.modifier,
            self.direction,
            self.sync_type,
            self.output,
            self.plane_constraint
        )
    }
}

/// The complete set of render target combinations a Worker probe must cover
/// for the formats, synchronisation modes and outputs it advertises.
pub fn probe_targets(
    formats: &[(u32, u64)],
    sync_types: &[u16],
    outputs: &[u64],
) -> Vec<ProbeTarget> {
    let mut targets = Vec::new();
    for (fourcc, modifier) in formats {
        for sync_type in sync_types {
            for output in outputs {
                targets.push(ProbeTarget {
                    fourcc: Some(*fourcc),
                    modifier: Some(*modifier),
                    direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
                    sync_type: Some(*sync_type),
                    output: Some(*output),
                    plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
                });
            }
        }
    }
    targets
}

fn combination_identity(item: &ProbeItemRecord) -> String {
    let c = &item.combination;
    format!(
        "{}|{}|{}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        c.api,
        c.gpu_generation,
        c.api_instance_generation,
        c.fourcc,
        c.modifier,
        c.direction,
        c.sync_type,
        c.output,
        c.plane_constraint
    )
}

fn probe_item_rejection(
    item: &ProbeItemRecord,
    api: &str,
    binding: &GenerationBinding,
) -> Option<&'static str> {
    if item.key.is_empty() {
        Some("empty_probe_item_key")
    } else if item.evidence_source.is_empty() || item.evidence_source == "inferred" {
        Some("inferred_evidence")
    } else if item.key == "output_reachability" && item.evidence_source != M4_OUTPUT_EVIDENCE_SOURCE
    {
        Some("output_reachability_requires_m4_evidence")
    } else if item.api != api || item.combination.api != api {
        Some("probe_api_mismatch")
    } else if item.combination.gpu_generation != binding.gpu_generation
        || item.combination.api_instance_generation != binding.api_instance_generation
    {
        Some("combination_generation_mismatch")
    } else if item.result == ProbeItemResult::NotApplicable
        && item
            .reason_key
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
    {
        Some("missing_not_applicable_reason")
    } else {
        None
    }
}

/// Validate Worker-submitted per-item probe records for one target
/// combination. Coverage is judged on the full combination (format/modifier,
/// direction, sync, output and plane constraint); a record for a different
/// combination never fills the requirement. Conflicting records for the same
/// key and combination are never schedulable, and enumeration order of the
/// input records does not change the result.
pub fn validate_probe_items(
    api: &str,
    binding: &GenerationBinding,
    formats: &[(u32, u64)],
    target: &ProbeTarget,
    items: &[ProbeItemRecord],
) -> ProbeItemsReport {
    let mut excluded: Vec<ExcludedProbeItem> = Vec::new();
    let mut grouped: BTreeMap<(String, String), Vec<ProbeItemRecord>> = BTreeMap::new();
    for item in items {
        if let Some(reason) = probe_item_rejection(item, api, binding) {
            excluded.push(ExcludedProbeItem {
                key: item.key.clone(),
                reason_key: reason.to_string(),
            });
            continue;
        }
        let identity = format!("{}|{}", item.key, combination_identity(item));
        let entry = grouped.entry((item.key.clone(), identity)).or_default();
        if !entry.iter().any(|existing| existing == item) {
            entry.push(item.clone());
        }
    }

    let mut accepted: Vec<ProbeItemRecord> = Vec::new();
    let mut conflicted: BTreeSet<(String, String)> = BTreeSet::new();
    for ((key, identity), group) in &grouped {
        if group.len() > 1 {
            conflicted.insert((key.clone(), identity.clone()));
            excluded.push(ExcludedProbeItem {
                key: key.clone(),
                reason_key: "conflicting_duplicate_probe_item".to_string(),
            });
        }
        accepted.extend(group.iter().cloned());
    }
    accepted.sort_by_key(|item| (item.key.clone(), combination_identity(item)));

    let required = required_probe_keys(formats);
    let mut missing_keys = Vec::new();
    let mut unknown_keys = Vec::new();
    let mut unsupported_keys = Vec::new();
    let mut conflicting_keys = Vec::new();
    for key in &required {
        let matching: Vec<&ProbeItemRecord> = accepted
            .iter()
            .filter(|item| &item.key == key && target.matches(&item.combination))
            .collect();
        if matching.is_empty() {
            missing_keys.push(key.clone());
            continue;
        }
        let conflict = accepted.iter().any(|item| {
            &item.key == key
                && target.matches(&item.combination)
                && conflicted.contains(&(
                    item.key.clone(),
                    format!("{}|{}", item.key, combination_identity(item)),
                ))
        });
        if conflict {
            conflicting_keys.push(key.clone());
            continue;
        }
        if matching
            .iter()
            .any(|item| item.result == ProbeItemResult::Unknown)
        {
            unknown_keys.push(key.clone());
        } else if matching
            .iter()
            .any(|item| item.result == ProbeItemResult::Unsupported)
        {
            unsupported_keys.push(key.clone());
        }
    }
    // AC-211/TC-211: only a missing item, a required `unknown`, a generation
    // mismatch or a `not_applicable` without a reason key removes schedulable
    // eligibility. A measured `unsupported` stays visible in the report and
    // remains selectable only when every other required item is verified.
    let schedulable = !required.is_empty()
        && missing_keys.is_empty()
        && unknown_keys.is_empty()
        && conflicting_keys.is_empty();
    ProbeItemsReport {
        api: api.to_string(),
        accepted,
        excluded,
        missing_keys,
        unknown_keys,
        unsupported_keys,
        conflicting_keys,
        schedulable,
    }
}

/// Validate a set of required target combinations and merge their reports.
/// The merged report is schedulable only when every advertised combination
/// is covered; an empty target set is not schedulable.
pub fn validate_probe_targets(
    api: &str,
    binding: &GenerationBinding,
    formats: &[(u32, u64)],
    targets: &[ProbeTarget],
    items: &[ProbeItemRecord],
) -> ProbeItemsReport {
    if targets.is_empty() {
        return ProbeItemsReport {
            api: api.to_string(),
            accepted: Vec::new(),
            excluded: Vec::new(),
            missing_keys: required_probe_keys(formats),
            unknown_keys: Vec::new(),
            unsupported_keys: Vec::new(),
            conflicting_keys: Vec::new(),
            schedulable: false,
        };
    }
    let mut merged = ProbeItemsReport {
        api: api.to_string(),
        accepted: Vec::new(),
        excluded: Vec::new(),
        missing_keys: Vec::new(),
        unknown_keys: Vec::new(),
        unsupported_keys: Vec::new(),
        conflicting_keys: Vec::new(),
        schedulable: true,
    };
    for target in targets {
        let target_formats: Vec<(u32, u64)> = match (target.fourcc, target.modifier) {
            (Some(fourcc), Some(modifier)) => vec![(fourcc, modifier)],
            _ => formats.to_vec(),
        };
        let report = validate_probe_items(api, binding, &target_formats, target, items);
        merged.schedulable &= report.schedulable;
        for item in report.accepted {
            if !merged.accepted.contains(&item) {
                merged.accepted.push(item);
            }
        }
        for item in report.excluded {
            if !merged.excluded.contains(&item) {
                merged.excluded.push(item);
            }
        }
        for (list, incoming) in [
            (&mut merged.missing_keys, report.missing_keys),
            (&mut merged.unknown_keys, report.unknown_keys),
            (&mut merged.unsupported_keys, report.unsupported_keys),
            (&mut merged.conflicting_keys, report.conflicting_keys),
        ] {
            for key in incoming {
                if !list.contains(&key) {
                    list.push(key);
                }
            }
        }
    }
    merged
}

/// Required target combination and format list for an image-input ticket.
pub fn ticket_probe_target(ticket: &TaskTicketRecord) -> Option<(Vec<(u32, u64)>, ProbeTarget)> {
    let mut formats = Vec::new();
    let mut target: Option<ProbeTarget> = None;
    for input in &ticket.inputs {
        let TaskInput::Image(resource) = input else {
            continue;
        };
        let modifier = resource.planes.first().and_then(|plane| plane.modifier);
        if target.is_none() {
            if let Some(modifier) = modifier {
                formats.push((resource.fourcc, modifier));
            }
            let sync_type = match &resource.acquire_sync {
                SyncBinding::SyncFile { .. } => Some(SYNC_TYPE_SYNC_FILE),
                _ => None,
            };
            target = Some(ProbeTarget {
                fourcc: Some(resource.fourcc),
                modifier,
                direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
                sync_type,
                output: Some(ticket.output_id),
                plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
            });
        }
    }
    target.map(|target| (formats, target))
}

pub fn validate_probe_response(
    response: &ProbeResponseRecord,
    request: &ProbeRequestRecord,
    actual_fd_count: usize,
) -> Result<(), TicketRejection> {
    if response.request_id != request.request_id || response.gpu != request.gpu {
        return Err(TicketRejection::new("probe", "request_mismatch"));
    }
    if response.binding != request.binding {
        return Err(TicketRejection::new("binding", "generation_mismatch"));
    }
    if usize::from(response.declared_fd_count) != actual_fd_count {
        return Err(TicketRejection::new("transfer", "fd_count_mismatch"));
    }
    for owned in &response.retained_objects {
        if owned.binding != request.binding {
            return Err(TicketRejection::new(
                "binding",
                "object_generation_mismatch",
            ));
        }
    }
    Ok(())
}

fn validate_sync_binding(
    sync: &SyncBinding,
    binding: &GenerationBinding,
    actual_fd_count: usize,
) -> Result<(), TicketRejection> {
    match sync {
        SyncBinding::SyncFile { fd_index } => match fd_index {
            None => Err(TicketRejection::new("transfer", "sync_file_missing_fd")),
            Some(index) if usize::from(*index) >= actual_fd_count => Err(TicketRejection::new(
                "transfer",
                "sync_file_fd_index_out_of_bounds",
            )),
            Some(_) => Ok(()),
        },
        SyncBinding::Timeline {
            handle,
            point_ns,
            device_generation,
            object_generation,
        } => {
            if handle.is_none() {
                return Err(TicketRejection::new("transfer", "timeline_missing_handle"));
            }
            if point_ns.is_none() {
                return Err(TicketRejection::new("transfer", "timeline_missing_point"));
            }
            if *device_generation != Some(binding.gpu_generation)
                || *object_generation != Some(binding.api_instance_generation)
            {
                return Err(TicketRejection::new("binding", "sync_generation_mismatch"));
            }
            Ok(())
        }
        SyncBinding::NoFence { verified, .. } => {
            if !*verified {
                return Err(TicketRejection::new("transfer", "unverified_no_fence"));
            }
            Ok(())
        }
    }
}

pub fn validate_image_resource(
    resource: &ImageResourceRef,
    binding: &GenerationBinding,
    actual_fd_count: usize,
) -> Result<(), TicketRejection> {
    if resource.auth_generation != binding.authority_generation
        || resource.device_generation != binding.gpu_generation
        || resource.api_instance_generation != binding.api_instance_generation
    {
        return Err(TicketRejection::new(
            "binding",
            "resource_generation_mismatch",
        ));
    }
    if resource.plane_count == 0 || resource.plane_count as usize != resource.planes.len() {
        return Err(TicketRejection::new("transfer", "plane_count_mismatch"));
    }
    for (index, plane) in resource.planes.iter().enumerate() {
        if plane.order != Some(index as u32) {
            return Err(TicketRejection::new("transfer", "plane_order_mismatch"));
        }
        let Some(fd_index) = plane.fd_index else {
            return Err(TicketRejection::new("transfer", "plane_fd_index_missing"));
        };
        if usize::from(fd_index) >= actual_fd_count {
            return Err(TicketRejection::new(
                "transfer",
                "plane_fd_index_out_of_bounds",
            ));
        }
        if plane.offset.is_none() {
            return Err(TicketRejection::new("transfer", "missing_plane_offset"));
        }
        if plane.stride.is_none() {
            return Err(TicketRejection::new("transfer", "missing_plane_stride"));
        }
        if plane.stride == Some(0) {
            return Err(TicketRejection::new("transfer", "zero_plane_stride"));
        }
        if plane.modifier.is_none() {
            return Err(TicketRejection::new("transfer", "missing_plane_modifier"));
        }
    }
    validate_sync_binding(&resource.acquire_sync, binding, actual_fd_count)?;
    validate_sync_binding(&resource.release_sync, binding, actual_fd_count)?;
    Ok(())
}

/// Admission gate shared by the control plane and the Worker: every
/// binding, budget, deadline, duplicate/revocation state and descriptor
/// index is checked before any resource is imported or work is queued.
pub fn validate_ticket_admission(
    ticket: &TaskTicketRecord,
    worker_binding: &GenerationBinding,
    expected_capability_revision: u64,
    now_ns: u64,
    seen_task_ids: &BTreeSet<u64>,
    revoked_task_ids: &BTreeSet<u64>,
    actual_fd_count: usize,
) -> Result<(), TicketRejection> {
    if ticket.schema_version != WORKER_SCHEMA_VERSION {
        return Err(TicketRejection::new("schema", "unsupported_schema_version"));
    }
    if revoked_task_ids.contains(&ticket.task_id) {
        return Err(TicketRejection::new("admission", "revoked_task_id"));
    }
    if seen_task_ids.contains(&ticket.task_id) {
        return Err(TicketRejection::new("admission", "duplicate_task_id"));
    }
    if &ticket.binding != worker_binding {
        return Err(TicketRejection::new("binding", "generation_mismatch"));
    }
    if ticket.capability_revision != expected_capability_revision {
        return Err(TicketRejection::new(
            "binding",
            "capability_revision_mismatch",
        ));
    }
    if ticket.selected_api.is_empty() || ticket.capability_combo.is_empty() {
        return Err(TicketRejection::new("binding", "missing_api_selection"));
    }
    let budget = ticket.budget;
    if budget.reserved_execution_ns == 0 {
        return Err(TicketRejection::new("budget", "zero_execution_budget"));
    }
    if budget.memory_bytes == 0 {
        return Err(TicketRejection::new("budget", "zero_memory_budget"));
    }
    if budget.queue_count == 0 || budget.object_count == 0 {
        return Err(TicketRejection::new(
            "budget",
            "zero_queue_or_object_budget",
        ));
    }
    if budget.sync_wait_limit_ns == 0 {
        return Err(TicketRejection::new("budget", "zero_sync_wait_budget"));
    }
    if ticket.latest_start_ns > ticket.deadline_ns {
        return Err(TicketRejection::new(
            "deadline",
            "latest_start_after_deadline",
        ));
    }
    if now_ns > ticket.deadline_ns {
        return Err(TicketRejection::new("deadline", "expired_deadline"));
    }
    if now_ns > ticket.latest_start_ns {
        return Err(TicketRejection::new("deadline", "missed_latest_start"));
    }
    if ticket.plan_nodes.is_empty() {
        return Err(TicketRejection::new("plan", "empty_plan"));
    }
    if ticket.inputs.is_empty() {
        return Err(TicketRejection::new("plan", "missing_input"));
    }
    if usize::from(ticket.declared_fd_count) != actual_fd_count {
        return Err(TicketRejection::new("transfer", "fd_count_mismatch"));
    }
    for input in &ticket.inputs {
        match input {
            TaskInput::Image(resource) => {
                validate_image_resource(resource, &ticket.binding, actual_fd_count)?;
            }
            TaskInput::File {
                path,
                width,
                height,
                ..
            } => {
                if path.is_empty() || *width == 0 || *height == 0 {
                    return Err(TicketRejection::new("plan", "invalid_file_input"));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptValidation {
    pub settled_readers: Vec<u64>,
    pub unsettled_readers: Vec<u64>,
}

/// Validate a Worker receipt against the exact ticket that authorized it.
/// A receipt never settles a reader ticket implicitly: each reader needs its
/// own explicit settlement evidence, and a Worker cannot switch API, renew a
/// ticket or exceed its frozen budget.
pub fn validate_task_receipt(
    receipt: &TaskReceiptRecord,
    ticket: &TaskTicketRecord,
) -> Result<ReceiptValidation, TicketRejection> {
    if receipt.task_id != ticket.task_id {
        return Err(TicketRejection::new("receipt", "task_id_mismatch"));
    }
    if receipt.binding != ticket.binding {
        return Err(TicketRejection::new(
            "receipt",
            "api_instance_generation_mismatch",
        ));
    }
    if receipt.selected_api != ticket.selected_api
        || receipt.capability_combo != ticket.capability_combo
    {
        return Err(TicketRejection::new("receipt", "selection_changed"));
    }
    if receipt.actual_api != ticket.selected_api {
        return Err(TicketRejection::new("receipt", "api_switch_rejected"));
    }
    if receipt.actual_device.is_empty() || receipt.actual_queue.is_empty() {
        return Err(TicketRejection::new("receipt", "missing_execution_target"));
    }
    if let Some(rejection) = &receipt.rejection {
        if !receipt.node_results.is_empty()
            || !receipt.settlements.is_empty()
            || receipt.budget_consumed.reserved_execution_ns != 0
            || receipt.budget_consumed.memory_bytes != 0
            || receipt.budget_consumed.queue_count != 0
            || receipt.budget_consumed.object_count != 0
            || receipt.budget_consumed.sync_wait_limit_ns != 0
            || rejection.reason_key.is_empty()
        {
            return Err(TicketRejection::new("receipt", "rejected_task_executed"));
        }
        return Ok(ReceiptValidation {
            settled_readers: Vec::new(),
            unsettled_readers: ticket
                .inputs
                .iter()
                .map(TaskInput::reader_ticket)
                .filter(|ticket| *ticket != 0)
                .collect(),
        });
    }
    if receipt.ended_ns < receipt.started_ns {
        return Err(TicketRejection::new("receipt", "non_monotonic_time"));
    }
    if receipt.started_ns > ticket.latest_start_ns || receipt.ended_ns > ticket.deadline_ns {
        return Err(TicketRejection::new("receipt", "deadline_exceeded"));
    }
    let consumed = receipt.budget_consumed;
    if consumed.reserved_execution_ns > ticket.budget.reserved_execution_ns
        || consumed.memory_bytes > ticket.budget.memory_bytes
        || consumed.queue_count > ticket.budget.queue_count
        || consumed.object_count > ticket.budget.object_count
        || consumed.sync_wait_limit_ns > ticket.budget.sync_wait_limit_ns
    {
        return Err(TicketRejection::new("receipt", "budget_exceeded"));
    }
    let reported_nodes: BTreeSet<u32> = receipt
        .node_results
        .iter()
        .map(|result| result.node_id)
        .collect();
    for node in &ticket.plan_nodes {
        if !reported_nodes.contains(&node.node_id) {
            return Err(TicketRejection::new("receipt", "missing_node_result"));
        }
    }
    if receipt.sync_proof.evidence.is_empty() || receipt.sync_proof.kind.is_empty() {
        return Err(TicketRejection::new("receipt", "missing_sync_proof"));
    }
    if !receipt.sync_proof.acquired || !receipt.sync_proof.released {
        return Err(TicketRejection::new("receipt", "sync_not_proven"));
    }
    let ticket_readers: BTreeSet<u64> = ticket
        .inputs
        .iter()
        .map(TaskInput::reader_ticket)
        .filter(|reader_ticket| *reader_ticket != 0)
        .collect();
    for settlement in &receipt.settlements {
        if !ticket_readers.contains(&settlement.reader_ticket) {
            return Err(TicketRejection::new("receipt", "unknown_reader_ticket"));
        }
        if settlement.settled && settlement.evidence.trim().is_empty() {
            return Err(TicketRejection::new("receipt", "empty_settlement_evidence"));
        }
    }
    let mut settled_readers = Vec::new();
    let mut unsettled_readers = Vec::new();
    for reader_ticket in &ticket_readers {
        let evidence = receipt
            .settlements
            .iter()
            .find(|entry| entry.reader_ticket == *reader_ticket);
        match evidence {
            Some(entry) if entry.settled && !entry.evidence.trim().is_empty() => {
                settled_readers.push(*reader_ticket);
            }
            _ => unsettled_readers.push(*reader_ticket),
        }
    }
    if ticket
        .inputs
        .iter()
        .any(|input| matches!(input, TaskInput::File { .. }))
        && receipt.software.is_none()
    {
        return Err(TicketRejection::new("receipt", "missing_software_output"));
    }
    validate_receipt_product(receipt, ticket)?;
    Ok(ReceiptValidation {
        settled_readers,
        unsettled_readers,
    })
}

fn validate_receipt_product(
    receipt: &TaskReceiptRecord,
    ticket: &TaskTicketRecord,
) -> Result<(), TicketRejection> {
    let hardware_ticket = ticket.selected_api != "software";
    match (
        &receipt.product,
        hardware_ticket,
        receipt.software.is_some(),
    ) {
        (_, true, true) => Err(TicketRejection::new(
            "receipt",
            "hardware_ticket_reported_software_output",
        )),
        (None, true, false) => Err(TicketRejection::new("receipt", "missing_hardware_product")),
        (Some(_), false, _) => Err(TicketRejection::new(
            "receipt",
            "software_ticket_reported_hardware_product",
        )),
        (None, false, _) => Ok(()),
        (Some(product), true, false) => {
            let Some(TaskInput::Image(image)) = ticket.inputs.first() else {
                return Err(TicketRejection::new(
                    "receipt",
                    "hardware_product_without_image_input",
                ));
            };
            let input_modifier = image.planes.first().and_then(|plane| plane.modifier);
            if product.width != image.width
                || product.height != image.height
                || product.fourcc != image.fourcc
                || Some(product.modifier) != input_modifier
            {
                return Err(TicketRejection::new("receipt", "product_geometry_mismatch"));
            }
            if product.plane_count == 0
                || product.plane_count as usize != product.planes.len()
                || product.planes.len() != 1
            {
                return Err(TicketRejection::new(
                    "receipt",
                    "product_plane_count_mismatch",
                ));
            }
            let plane = &product.planes[0];
            let Some(fd_index) = plane.fd_index else {
                return Err(TicketRejection::new("receipt", "product_missing_plane_fd"));
            };
            if u32::from(fd_index) >= product.plane_count {
                return Err(TicketRejection::new(
                    "receipt",
                    "product_plane_fd_out_of_bounds",
                ));
            }
            let (Some(offset), Some(stride)) = (plane.offset, plane.stride) else {
                return Err(TicketRejection::new(
                    "receipt",
                    "product_plane_geometry_missing",
                ));
            };
            let Some(min_bytes) = (product.width as u64)
                .checked_mul(4)
                .and_then(|row| row.checked_mul(u64::from(product.height)))
                .and_then(|len| len.checked_add(u64::from(offset)))
            else {
                return Err(TicketRejection::new("receipt", "product_geometry_overflow"));
            };
            let row_end = u64::from(offset)
                .saturating_add(u64::from(stride).saturating_mul(u64::from(product.height)));
            if stride < product.width.saturating_mul(4) || row_end < min_bytes {
                return Err(TicketRejection::new("receipt", "product_stride_too_small"));
            }
            if plane.modifier != Some(product.modifier) {
                return Err(TicketRejection::new("receipt", "product_modifier_mismatch"));
            }
            if product.checksum == 0 {
                return Err(TicketRejection::new("receipt", "product_checksum_missing"));
            }
            if product.sample_positions.is_empty()
                || product.sample_positions.len() != product.sample_rgba.len()
            {
                return Err(TicketRejection::new(
                    "receipt",
                    "product_samples_incomplete",
                ));
            }
            for (x, y) in &product.sample_positions {
                if *x >= product.width || *y >= product.height {
                    return Err(TicketRejection::new(
                        "receipt",
                        "product_sample_out_of_bounds",
                    ));
                }
            }
            if product
                .sample_rgba
                .iter()
                .all(|sample| *sample == [0, 0, 0, 0])
            {
                return Err(TicketRejection::new("receipt", "product_samples_empty"));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> GenerationBinding {
        GenerationBinding {
            authority_generation: 4,
            gpu_generation: 2,
            topology_generation: 1,
            worker_generation: 3,
            api_instance_generation: 7,
        }
    }

    fn target() -> ProbeTarget {
        ProbeTarget {
            fourcc: Some(0x3432_5258),
            modifier: Some(0),
            direction: Some(PROBE_DIRECTION_IMPORT.to_string()),
            sync_type: Some(1),
            output: Some(1),
            plane_constraint: Some(PROBE_PLANE_FULL_COMPOSITION.to_string()),
        }
    }

    fn item_for(
        key: &str,
        result: ProbeItemResult,
        reason: Option<&str>,
        target: &ProbeTarget,
    ) -> ProbeItemRecord {
        ProbeItemRecord {
            key: key.to_string(),
            api: "vulkan".to_string(),
            api_version: Some("1.3".to_string()),
            driver_version: Some("1.0".to_string()),
            combination: ProbeCombination {
                api: "vulkan".to_string(),
                gpu_generation: 2,
                api_instance_generation: 7,
                fourcc: target.fourcc,
                modifier: target.modifier,
                direction: target.direction.clone(),
                sync_type: target.sync_type,
                output: target.output,
                plane_constraint: target.plane_constraint.clone(),
            },
            result,
            failure_stage: None,
            reason_key: reason.map(str::to_string),
            observed: None,
            evidence_source: if key == "output_reachability" {
                M4_OUTPUT_EVIDENCE_SOURCE.to_string()
            } else {
                "worker_probe".to_string()
            },
        }
    }

    fn complete_items_for(target: &ProbeTarget) -> Vec<ProbeItemRecord> {
        let mut items: Vec<ProbeItemRecord> = REQUIRED_PROBE_KEYS
            .iter()
            .map(|key| item_for(key, ProbeItemResult::Verified, None, target))
            .collect();
        items.push(item_for(
            &format_probe_key(
                target.fourcc.expect("target format"),
                target.modifier.expect("target modifier"),
            ),
            ProbeItemResult::Verified,
            None,
            target,
        ));
        items
    }

    fn complete_items() -> Vec<ProbeItemRecord> {
        complete_items_for(&target())
    }

    fn plane(fd: u16) -> PlaneRecord {
        PlaneRecord {
            order: Some(0),
            fd_index: Some(fd),
            offset: Some(0),
            stride: Some(256),
            modifier: Some(0),
        }
    }

    fn image(reader_ticket: u64) -> ImageResourceRef {
        ImageResourceRef {
            resource_id: 9,
            content_revision: 5,
            purpose: ResourcePurpose::Read,
            auth_generation: 4,
            device_generation: 2,
            api_instance_generation: 7,
            reader_ticket,
            width: 64,
            height: 64,
            fourcc: 0x3432_5258,
            plane_count: 1,
            planes: vec![plane(0)],
            acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
            release_sync: SyncBinding::NoFence {
                verified: true,
                reason_key: Some("explicit_no_fence".to_string()),
            },
        }
    }

    fn ticket() -> TaskTicketRecord {
        TaskTicketRecord {
            schema_version: WORKER_SCHEMA_VERSION,
            task_id: 11,
            parent_frame_id: 12,
            parent_task_id: None,
            binding: binding(),
            capability_revision: 9,
            domain_id: 1,
            authorization_revision: 4,
            output_id: 2,
            output_generation: 1,
            content_revision: 5,
            selected_api: "vulkan".to_string(),
            capability_combo: "vulkan:xr24:0:sync1".to_string(),
            plan_nodes: vec![PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![TaskInput::Image(image(44))],
            budget: TaskBudget {
                reserved_execution_ns: 1_000,
                memory_bytes: 1024,
                queue_count: 2,
                object_count: 2,
                sync_wait_limit_ns: 500,
            },
            deadline_ns: 1_000,
            latest_start_ns: 800,
            declared_fd_count: 3,
        }
    }

    #[test]
    fn record_framing_roundtrips_and_rejects_bad_lengths() {
        let payload = ProbeRequestRecord {
            request_id: 3,
            gpu: 1,
            binding: binding(),
            capability_revision: 9,
            device_identity: "pci-0000:00:02.0".to_string(),
            render_node: Some("renderD128".to_string()),
            render_node_dev: 226,
            outputs: vec![2],
            declared_fd_count: 0,
        };
        let encoded = encode_worker_record(WorkerRecordKind::ProbeRequest, &payload).unwrap();
        let (kind, body) = decode_worker_record(&encoded).unwrap();
        assert_eq!(kind, WorkerRecordKind::ProbeRequest);
        let decoded: ProbeRequestRecord = decode_worker_payload(body).unwrap();
        assert_eq!(decoded, payload);

        let mut truncated = encoded.clone();
        truncated.pop();
        assert_eq!(
            decode_worker_record(&truncated),
            Err(WorkerRecordError::LengthMismatch)
        );
        assert_eq!(
            decode_worker_record(&encoded[..4]),
            Err(WorkerRecordError::Truncated)
        );
        let mut unsupported = encoded.clone();
        unsupported[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(
            decode_worker_record(&unsupported),
            Err(WorkerRecordError::UnsupportedSchema(2))
        );
    }

    #[test]
    fn probe_items_require_all_combinations_and_reason_keys() {
        let binding = binding();
        let formats = [(0x3432_5258, 0)];
        let items = complete_items();
        let target = target();
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &items);
        assert!(report.schedulable);
        assert!(report.missing_keys.is_empty());
        assert!(report.excluded.is_empty());

        let mut missing = items.clone();
        missing.retain(|item| item.key != "color_conversion");
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &missing);
        assert!(!report.schedulable);
        assert_eq!(report.missing_keys, vec!["color_conversion".to_string()]);

        let mut unknown = items.clone();
        unknown
            .iter_mut()
            .find(|item| item.key == "timeline")
            .unwrap()
            .result = ProbeItemResult::Unknown;
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &unknown);
        assert!(!report.schedulable);
        assert_eq!(report.unknown_keys, vec!["timeline".to_string()]);

        let mut no_reason = items.clone();
        no_reason.push(item_for(
            "additional_probe",
            ProbeItemResult::NotApplicable,
            None,
            &target,
        ));
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &no_reason);
        assert!(report
            .excluded
            .iter()
            .any(|excluded| excluded.reason_key == "missing_not_applicable_reason"));
        assert!(report.schedulable);

        let mut wrong_gen = items.clone();
        wrong_gen[0].combination.api_instance_generation = 6;
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &wrong_gen);
        assert!(!report.schedulable);
        assert!(report
            .excluded
            .iter()
            .any(|excluded| excluded.reason_key == "combination_generation_mismatch"));

        let mut inferred = items.clone();
        inferred[0].evidence_source = "inferred".to_string();
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &inferred);
        assert!(!report.schedulable);
        assert!(report
            .excluded
            .iter()
            .any(|excluded| excluded.reason_key == "inferred_evidence"));
    }

    #[test]
    fn probe_coverage_requires_the_full_target_combination() {
        let binding = binding();
        let formats = [(0x3432_5258, 0)];
        let target = target();
        let items = complete_items_for(&target);
        assert!(validate_probe_items("vulkan", &binding, &formats, &target, &items).schedulable);

        type CombinationMutation = Box<dyn Fn(&mut ProbeCombination)>;
        let mismatches: Vec<CombinationMutation> = vec![
            Box::new(|c| c.fourcc = Some(0x3432_5241)),
            Box::new(|c| c.modifier = Some(1)),
            Box::new(|c| c.direction = Some("export".to_string())),
            Box::new(|c| c.sync_type = Some(2)),
            Box::new(|c| c.output = Some(2)),
            Box::new(|c| c.plane_constraint = Some("primary".to_string())),
        ];
        for mutate in mismatches {
            let mut candidate = items.clone();
            if let Some(item) = candidate.iter_mut().find(|item| item.key == "timeline") {
                mutate(&mut item.combination);
            }
            let report = validate_probe_items("vulkan", &binding, &formats, &target, &candidate);
            assert!(!report.schedulable, "mismatched combination must not cover");
            assert!(report.missing_keys.contains(&"timeline".to_string()));
        }

        // A format key for the right format but another combination is not coverage.
        let mut wrong_combination_format = items.clone();
        let format_key = format_probe_key(0x3432_5258, 0);
        let item = wrong_combination_format
            .iter_mut()
            .find(|item| item.key == format_key)
            .expect("format item");
        item.combination.direction = Some("export".to_string());
        let report = validate_probe_items(
            "vulkan",
            &binding,
            &formats,
            &target,
            &wrong_combination_format,
        );
        assert!(!report.schedulable);
        assert!(report.missing_keys.contains(&format_key));

        let mut unsupported = items.clone();
        unsupported
            .iter_mut()
            .find(|item| item.key == "dma_buf_import")
            .unwrap()
            .result = ProbeItemResult::Unsupported;
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &unsupported);
        assert!(report.schedulable);
        assert_eq!(report.unsupported_keys, vec!["dma_buf_import".to_string()]);
    }

    #[test]
    fn duplicate_probe_items_are_deduplicated_and_conflicts_rejected() {
        let binding = binding();
        let formats = [(0x3432_5258, 0)];
        let target = target();
        let items = complete_items();
        let mut with_duplicate = items.clone();
        with_duplicate.extend(items.clone());
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &with_duplicate);
        assert_eq!(report.accepted.len(), items.len());
        assert!(report.schedulable);

        let mut conflict = items.clone();
        let mut other = items[0].clone();
        other.observed = Some("different".to_string());
        conflict.push(other);
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &conflict);
        assert!(!report.schedulable);
        assert!(report.conflicting_keys.contains(&items[0].key));
        assert!(report
            .excluded
            .iter()
            .any(|excluded| excluded.reason_key == "conflicting_duplicate_probe_item"));

        // Swapping enumeration order must not change eligibility.
        let mut reversed = conflict.clone();
        reversed.reverse();
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &reversed);
        assert!(!report.schedulable);
        assert!(report.conflicting_keys.contains(&items[0].key));

        let mut reversed_ok = with_duplicate;
        reversed_ok.reverse();
        let report = validate_probe_items("vulkan", &binding, &formats, &target, &reversed_ok);
        assert!(report.schedulable);
    }

    #[test]
    fn aggregate_probe_targets_require_every_advertised_combination() {
        let binding = binding();
        let formats = [(0x3432_5258, 0), (0x3432_5241, 0)];
        let targets = probe_targets(&formats, &[1], &[1]);
        assert_eq!(targets.len(), 2);
        let mut items = Vec::new();
        for target in &targets {
            items.extend(complete_items_for(target));
        }
        let report = validate_probe_targets("vulkan", &binding, &formats, &targets, &items);
        assert!(report.schedulable, "{report:?}");

        // Reordering the targets and records keeps the same verdict.
        let mut reversed_targets = targets.clone();
        reversed_targets.reverse();
        items.reverse();
        let report =
            validate_probe_targets("vulkan", &binding, &formats, &reversed_targets, &items);
        assert!(report.schedulable);

        let mut partial = items.clone();
        partial.retain(|item| {
            !(item.key == "timeline" && item.combination.fourcc == Some(0x3432_5258))
        });
        let report = validate_probe_targets("vulkan", &binding, &formats, &targets, &partial);
        assert!(!report.schedulable);
        assert!(report.missing_keys.contains(&"timeline".to_string()));

        let empty = validate_probe_targets("vulkan", &binding, &formats, &[], &items);
        assert!(!empty.schedulable);
    }

    #[test]
    fn admission_rejects_invalid_tickets_before_any_resource_is_touched() {
        let binding = binding();
        let ticket = ticket();
        let empty = BTreeSet::new();
        assert!(validate_ticket_admission(&ticket, &binding, 9, 100, &empty, &empty, 3).is_ok());

        let seen: BTreeSet<u64> = [11].into_iter().collect();
        assert_eq!(
            validate_ticket_admission(&ticket, &binding, 9, 100, &seen, &empty, 3)
                .unwrap_err()
                .reason_key,
            "duplicate_task_id"
        );
        assert_eq!(
            validate_ticket_admission(&ticket, &binding, 9, 100, &empty, &seen, 3)
                .unwrap_err()
                .reason_key,
            "revoked_task_id"
        );
        assert_eq!(
            validate_ticket_admission(&ticket, &binding, 9, 900, &empty, &empty, 3)
                .unwrap_err()
                .reason_key,
            "missed_latest_start"
        );
        assert_eq!(
            validate_ticket_admission(&ticket, &binding, 9, 1_001, &empty, &empty, 3)
                .unwrap_err()
                .reason_key,
            "expired_deadline"
        );
        assert_eq!(
            validate_ticket_admission(&ticket, &binding, 9, 100, &empty, &empty, 2)
                .unwrap_err()
                .reason_key,
            "fd_count_mismatch"
        );
        let wrong = GenerationBinding {
            api_instance_generation: 6,
            ..binding
        };
        assert_eq!(
            validate_ticket_admission(&ticket, &wrong, 9, 100, &empty, &empty, 3)
                .unwrap_err()
                .reason_key,
            "generation_mismatch"
        );
        assert_eq!(
            validate_ticket_admission(&ticket, &binding, 8, 100, &empty, &empty, 3)
                .unwrap_err()
                .reason_key,
            "capability_revision_mismatch"
        );
        let mut over_budget = ticket.clone();
        over_budget.budget.memory_bytes = 0;
        assert_eq!(
            validate_ticket_admission(&over_budget, &binding, 9, 100, &empty, &empty, 3)
                .unwrap_err()
                .reason_key,
            "zero_memory_budget"
        );
        let mut expired_budget = ticket.clone();
        expired_budget.budget.reserved_execution_ns = 0;
        assert_eq!(
            validate_ticket_admission(&expired_budget, &binding, 9, 100, &empty, &empty, 3)
                .unwrap_err()
                .reason_key,
            "zero_execution_budget"
        );
    }

    #[test]
    fn image_transfer_requires_bounded_complete_plane_and_sync_records() {
        let binding = binding();
        let resource = image(44);
        assert!(validate_image_resource(&resource, &binding, 2).is_ok());

        let mut out_of_bounds = resource.clone();
        out_of_bounds.planes[0].fd_index = Some(2);
        assert_eq!(
            validate_image_resource(&out_of_bounds, &binding, 2)
                .unwrap_err()
                .reason_key,
            "plane_fd_index_out_of_bounds"
        );
        let mut missing_offset = resource.clone();
        missing_offset.planes[0].offset = None;
        assert_eq!(
            validate_image_resource(&missing_offset, &binding, 2)
                .unwrap_err()
                .reason_key,
            "missing_plane_offset"
        );
        let mut missing_stride = resource.clone();
        missing_stride.planes[0].stride = None;
        assert_eq!(
            validate_image_resource(&missing_stride, &binding, 2)
                .unwrap_err()
                .reason_key,
            "missing_plane_stride"
        );
        let mut missing_modifier = resource.clone();
        missing_modifier.planes[0].modifier = None;
        assert_eq!(
            validate_image_resource(&missing_modifier, &binding, 2)
                .unwrap_err()
                .reason_key,
            "missing_plane_modifier"
        );
        let mut sync_missing_fd = resource.clone();
        sync_missing_fd.acquire_sync = SyncBinding::SyncFile { fd_index: None };
        assert_eq!(
            validate_image_resource(&sync_missing_fd, &binding, 2)
                .unwrap_err()
                .reason_key,
            "sync_file_missing_fd"
        );
        let mut timeline_missing_handle = resource.clone();
        timeline_missing_handle.release_sync = SyncBinding::Timeline {
            handle: None,
            point_ns: Some(1),
            device_generation: Some(binding.gpu_generation),
            object_generation: Some(binding.api_instance_generation),
        };
        assert_eq!(
            validate_image_resource(&timeline_missing_handle, &binding, 2)
                .unwrap_err()
                .reason_key,
            "timeline_missing_handle"
        );
        let mut timeline_missing_point = resource.clone();
        timeline_missing_point.release_sync = SyncBinding::Timeline {
            handle: Some(5),
            point_ns: None,
            device_generation: Some(binding.gpu_generation),
            object_generation: Some(binding.api_instance_generation),
        };
        assert_eq!(
            validate_image_resource(&timeline_missing_point, &binding, 2)
                .unwrap_err()
                .reason_key,
            "timeline_missing_point"
        );
        let mut sync_wrong_gen = resource.clone();
        sync_wrong_gen.release_sync = SyncBinding::Timeline {
            handle: Some(5),
            point_ns: Some(1),
            device_generation: Some(binding.gpu_generation),
            object_generation: Some(binding.api_instance_generation + 1),
        };
        assert_eq!(
            validate_image_resource(&sync_wrong_gen, &binding, 2)
                .unwrap_err()
                .reason_key,
            "sync_generation_mismatch"
        );
        let mut unverified_no_fence = resource.clone();
        unverified_no_fence.release_sync = SyncBinding::NoFence {
            verified: false,
            reason_key: None,
        };
        assert_eq!(
            validate_image_resource(&unverified_no_fence, &binding, 2)
                .unwrap_err()
                .reason_key,
            "unverified_no_fence"
        );

        // Multiple planes may reference the same passed descriptor.
        let mut two_planes = resource.clone();
        two_planes.plane_count = 2;
        two_planes.acquire_sync = SyncBinding::SyncFile { fd_index: Some(0) };
        two_planes.planes.push(PlaneRecord {
            order: Some(1),
            fd_index: Some(0),
            offset: Some(4096),
            stride: Some(256),
            modifier: Some(0),
        });
        assert!(validate_image_resource(&two_planes, &binding, 1).is_ok());
    }

    #[test]
    fn receipt_must_match_frozen_ticket_budget_and_settle_each_reader() {
        let ticket = ticket();
        let receipt = TaskReceiptRecord {
            task_id: 11,
            binding: binding(),
            selected_api: "vulkan".to_string(),
            capability_combo: "vulkan:xr24:0:sync1".to_string(),
            actual_api: "vulkan".to_string(),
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
                memory_bytes: 512,
                queue_count: 1,
                object_count: 1,
                sync_wait_limit_ns: 100,
            },
            sync_proof: SyncProof {
                acquired: true,
                released: true,
                kind: "sync_file".to_string(),
                evidence: "fence fd signalled".to_string(),
            },
            settlements: vec![ReaderSettlementEvidence {
                reader_ticket: 44,
                settled: true,
                evidence: "read fence observed".to_string(),
            }],
            rejection: None,
            software: None,
            product: Some(HardwareTaskProduct {
                width: 64,
                height: 64,
                fourcc: 0x3432_5258,
                modifier: 0,
                plane_count: 1,
                planes: vec![plane(0)],
                checksum: 7,
                sample_positions: vec![(0, 0)],
                sample_rgba: vec![[1, 2, 3, 4]],
            }),
        };
        let validation = validate_task_receipt(&receipt, &ticket).unwrap();
        assert_eq!(validation.settled_readers, vec![44]);

        let mut no_settlement = receipt.clone();
        no_settlement.settlements.clear();
        let validation = validate_task_receipt(&no_settlement, &ticket).unwrap();
        assert_eq!(validation.settled_readers, Vec::<u64>::new());
        assert_eq!(validation.unsettled_readers, vec![44]);

        let mut api_switch = receipt.clone();
        api_switch.actual_api = "gl".to_string();
        assert_eq!(
            validate_task_receipt(&api_switch, &ticket)
                .unwrap_err()
                .reason_key,
            "api_switch_rejected"
        );
        let mut wrong_instance = receipt.clone();
        wrong_instance.binding.api_instance_generation = 8;
        assert_eq!(
            validate_task_receipt(&wrong_instance, &ticket)
                .unwrap_err()
                .reason_key,
            "api_instance_generation_mismatch"
        );
        let mut over_budget = receipt.clone();
        over_budget.budget_consumed.memory_bytes = 2048;
        assert_eq!(
            validate_task_receipt(&over_budget, &ticket)
                .unwrap_err()
                .reason_key,
            "budget_exceeded"
        );
        let mut over_deadline = receipt.clone();
        over_deadline.ended_ns = 1_001;
        assert_eq!(
            validate_task_receipt(&over_deadline, &ticket)
                .unwrap_err()
                .reason_key,
            "deadline_exceeded"
        );
    }
}
