//! Control-plane entry for the cross-GPU switch engine.
//!
//! The authority control socket is the only caller allowed to begin a switch
//! or report observed evidence, matching how trusted-coverage actions already
//! take proof booleans from the authority caller. Generations the daemon owns
//! (seat, output, layout, renderer, executor) are minted from the live
//! [`Engine`] and rechecked before every forward step, so a hotplug, reprobe or
//! relayout invalidates an in-flight operation instead of letting stale
//! evidence advance it. Source and target GPU generations, and the ready
//! copy Worker's GPU generation, are validated against the live GPU authority
//! observed under the render plane lock at admission ([`GpuAuthority`]);
//! unknown devices or stale generations are refused before the switch engine
//! or copy engine sees them. Accepted copy tasks get a daemon-minted unique
//! executor id so one healthy Worker can run successive distinct tasks while
//! replaying a task is refused by its original ticket and edge.
//!
//! [`crate::gpu_switch`] stays free of wire concerns. The DTOs here use
//! snake_case names and default missing evidence booleans to false, so an
//! incomplete report fails closed.

use std::collections::BTreeMap;

use seatloom_core::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::control::{ControlRequest, ControlResponse};
use crate::frame_scheduling::PresentationPath;
use crate::gpu_switch::{
    plan_copy, select_output_path, CloseOldRoadEvidence, CopyAuthorization, CopyDecision,
    CopyEngine, CopyFault, CopyPlanInput, CopyRejection, CopySegment, CopySegmentSpec,
    CopySegmentStage, CopyTicket, CopyTicketKind, DeviceGeneration, DrainEvidence, ExplicitCopy,
    FrameMeter, FrameMetrics, FrameObservation, HandoffSupport, MirrorSupport, MovementObservation,
    OperationIssuer, PathCost, PathRequest, PathSelection, PlaneRange, PrepareEvidence,
    ProbeEvidence, RejectReason, RelaySourceProof, RenderPathDiagnostic, StageClock, SwitchError,
    SwitchMachine, SwitchRequest, SwitchState, TargetFirstFrameEvidence, TargetSafeEvidence,
    TransferDirection, TransferKey, TransferMeter, TransferSegment, TransferSegmentReport,
    TransferWindow, TrialPresentation, WindowSource,
};
use crate::render_plane::{GpuAuthority, RenderPlane};

/// Caller intent for a switch. Everything the daemon owns is minted by
/// [`GpuSwitchControl::begin_switch`] instead of trusted from the caller:
/// `source_gpu`/`target_gpu` must be granted devices and their generations
/// must match the live GPU authority, otherwise the switch is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuSwitchSpec {
    pub domain: u64,
    pub source_output: u64,
    pub target_output: u64,
    pub source_gpu: u64,
    pub target_gpu: u64,
    pub source_gpu_generation: u64,
    pub target_gpu_generation: u64,
    #[serde(default)]
    pub required_consent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuStageClock {
    pub now_ns: u64,
    pub deadline_ns: u64,
}

impl From<GpuStageClock> for StageClock {
    fn from(clock: GpuStageClock) -> Self {
        StageClock {
            now_ns: clock.now_ns,
            deadline_ns: clock.deadline_ns,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuProbeEvidence {
    pub same_live_login: bool,
    pub request_revision_current: bool,
    pub consent_granted: bool,
    pub device_permission: bool,
    pub rescue_available: bool,
    pub target_fd_granted: bool,
    pub target_topology_ok: bool,
    pub target_color_ok: bool,
    pub target_sync_ok: bool,
    pub target_compat_ok: bool,
    pub target_kms_plane_ok: bool,
    pub target_trusted_underlay_ok: bool,
    pub target_busy: bool,
    pub target_pixels_accessed: bool,
}

impl From<GpuProbeEvidence> for ProbeEvidence {
    fn from(evidence: GpuProbeEvidence) -> Self {
        ProbeEvidence {
            same_live_login: evidence.same_live_login,
            request_revision_current: evidence.request_revision_current,
            consent_granted: evidence.consent_granted,
            device_permission: evidence.device_permission,
            rescue_available: evidence.rescue_available,
            target_fd_granted: evidence.target_fd_granted,
            target_topology_ok: evidence.target_topology_ok,
            target_color_ok: evidence.target_color_ok,
            target_sync_ok: evidence.target_sync_ok,
            target_compat_ok: evidence.target_compat_ok,
            target_kms_plane_ok: evidence.target_kms_plane_ok,
            target_trusted_underlay_ok: evidence.target_trusted_underlay_ok,
            target_busy: evidence.target_busy,
            target_pixels_accessed: evidence.target_pixels_accessed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuTrialPresentation {
    pub separately_approved_target: bool,
    pub trusted_underlay_only: bool,
    pub test_image_only: bool,
    pub ordinary_pixels: bool,
    pub target_input_opened: bool,
}

impl From<GpuTrialPresentation> for TrialPresentation {
    fn from(trial: GpuTrialPresentation) -> Self {
        TrialPresentation {
            separately_approved_target: trial.separately_approved_target,
            trusted_underlay_only: trial.trusted_underlay_only,
            test_image_only: trial.test_image_only,
            ordinary_pixels: trial.ordinary_pixels,
            target_input_opened: trial.target_input_opened,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuPrepareEvidence {
    pub prepare_scope_authorized: bool,
    pub task_bound: bool,
    pub task_ticket_issued: bool,
    pub worker_limited_view: bool,
    pub context_prepared: bool,
    pub pool_prepared: bool,
    pub static_resources_prepared: bool,
    pub full_frame_validated: bool,
    pub fallback_validated: bool,
    pub test_only_success: bool,
    pub trial_presentation: Option<GpuTrialPresentation>,
}

impl From<GpuPrepareEvidence> for PrepareEvidence {
    fn from(evidence: GpuPrepareEvidence) -> Self {
        PrepareEvidence {
            prepare_scope_authorized: evidence.prepare_scope_authorized,
            task_bound: evidence.task_bound,
            task_ticket_issued: evidence.task_ticket_issued,
            worker_limited_view: evidence.worker_limited_view,
            context_prepared: evidence.context_prepared,
            pool_prepared: evidence.pool_prepared,
            static_resources_prepared: evidence.static_resources_prepared,
            full_frame_validated: evidence.full_frame_validated,
            fallback_validated: evidence.fallback_validated,
            test_only_success: evidence.test_only_success,
            trial_presentation: evidence.trial_presentation.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuCloseOldRoadEvidence {
    pub bindings_rechecked: bool,
    pub old_direct_scan_closed: bool,
    pub old_plane_entry_closed: bool,
    pub new_reads_stopped: bool,
    pub new_ordinary_frames_stopped: bool,
    pub input_sealed: bool,
    pub capture_stopped: bool,
    pub remote_egress_stopped: bool,
    pub old_input_state_cleared: bool,
    pub write_gate_closed_proven: bool,
    pub old_planes_safe_proven: bool,
    pub write_result_unknown: bool,
}

impl From<GpuCloseOldRoadEvidence> for CloseOldRoadEvidence {
    fn from(evidence: GpuCloseOldRoadEvidence) -> Self {
        CloseOldRoadEvidence {
            bindings_rechecked: evidence.bindings_rechecked,
            old_direct_scan_closed: evidence.old_direct_scan_closed,
            old_plane_entry_closed: evidence.old_plane_entry_closed,
            new_reads_stopped: evidence.new_reads_stopped,
            new_ordinary_frames_stopped: evidence.new_ordinary_frames_stopped,
            input_sealed: evidence.input_sealed,
            capture_stopped: evidence.capture_stopped,
            remote_egress_stopped: evidence.remote_egress_stopped,
            old_input_state_cleared: evidence.old_input_state_cleared,
            write_gate_closed_proven: evidence.write_gate_closed_proven,
            old_planes_safe_proven: evidence.old_planes_safe_proven,
            write_result_unknown: evidence.write_result_unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuTargetSafeEvidence {
    pub target_authorization_current: bool,
    pub target_output_generation_current: bool,
    pub trusted_safety_frame_presented: bool,
    pub test_only_success: bool,
    pub import_success: bool,
    pub feedback_done: bool,
}

impl From<GpuTargetSafeEvidence> for TargetSafeEvidence {
    fn from(evidence: GpuTargetSafeEvidence) -> Self {
        TargetSafeEvidence {
            target_authorization_current: evidence.target_authorization_current,
            target_output_generation_current: evidence.target_output_generation_current,
            trusted_safety_frame_presented: evidence.trusted_safety_frame_presented,
            test_only_success: evidence.test_only_success,
            import_success: evidence.import_success,
            feedback_done: evidence.feedback_done,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuTargetFirstFrameEvidence {
    pub ordinary_full_frame: bool,
    pub actually_flipped: bool,
    pub full_frame: bool,
    pub hit_revision_matches: bool,
    pub layout_revision_matches: bool,
    pub attach_unlock_matches: bool,
    pub target_authorization_current: bool,
    pub target_output_generation_current: bool,
}

impl From<GpuTargetFirstFrameEvidence> for TargetFirstFrameEvidence {
    fn from(evidence: GpuTargetFirstFrameEvidence) -> Self {
        TargetFirstFrameEvidence {
            ordinary_full_frame: evidence.ordinary_full_frame,
            actually_flipped: evidence.actually_flipped,
            full_frame: evidence.full_frame,
            hit_revision_matches: evidence.hit_revision_matches,
            layout_revision_matches: evidence.layout_revision_matches,
            attach_unlock_matches: evidence.attach_unlock_matches,
            target_authorization_current: evidence.target_authorization_current,
            target_output_generation_current: evidence.target_output_generation_current,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuDrainEvidence {
    pub old_generation_refuses_work: bool,
    pub readers_reconciled: bool,
    pub old_storage_settled_or_isolated: bool,
}

impl From<GpuDrainEvidence> for DrainEvidence {
    fn from(evidence: GpuDrainEvidence) -> Self {
        DrainEvidence {
            old_generation_refuses_work: evidence.old_generation_refuses_work,
            readers_reconciled: evidence.readers_reconciled,
            old_storage_settled_or_isolated: evidence.old_storage_settled_or_isolated,
        }
    }
}

/// One switch stage transition. The caller supplies observed evidence; the
/// state machine keeps deciding whether that evidence is sufficient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum GpuSwitchStep {
    Probe {
        clock: GpuStageClock,
        #[serde(default)]
        evidence: GpuProbeEvidence,
    },
    AbortPrepare {
        reason: String,
    },
    Prepare {
        clock: GpuStageClock,
        #[serde(default)]
        evidence: GpuPrepareEvidence,
    },
    CloseOldRoad {
        clock: GpuStageClock,
        #[serde(default)]
        evidence: GpuCloseOldRoadEvidence,
    },
    ReachTargetSafe {
        clock: GpuStageClock,
        #[serde(default)]
        evidence: GpuTargetSafeEvidence,
    },
    PublishTargetFeedback,
    PresentTargetFirstFrame {
        clock: GpuStageClock,
        #[serde(default)]
        evidence: GpuTargetFirstFrameEvidence,
    },
    OpenOrdinaryTrial {
        clock: GpuStageClock,
        #[serde(default)]
        whole_group_satisfied: bool,
    },
    ConfirmRetention {
        clock: GpuStageClock,
    },
    BeginDrain,
    FinishDrain {
        #[serde(default)]
        evidence: GpuDrainEvidence,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuMirrorSupport {
    pub other_output: u64,
    pub transform_equivalent: bool,
    pub color_equivalent: bool,
    pub occlusion_equivalent: bool,
    pub import_sync_equivalent: bool,
}

impl From<&GpuMirrorSupport> for MirrorSupport {
    fn from(support: &GpuMirrorSupport) -> Self {
        MirrorSupport {
            other_output: support.other_output,
            transform_equivalent: support.transform_equivalent,
            color_equivalent: support.color_equivalent,
            occlusion_equivalent: support.occlusion_equivalent,
            import_sync_equivalent: support.import_sync_equivalent,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuHandoffSupport {
    pub direct_import: bool,
    pub gpu_copy: bool,
    pub relay: bool,
}

impl From<&GpuHandoffSupport> for HandoffSupport {
    fn from(support: &GpuHandoffSupport) -> Self {
        HandoffSupport {
            direct_import: support.direct_import,
            gpu_copy: support.gpu_copy,
            relay: support.relay,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuWindowSource {
    pub window: u64,
    pub gpu: u64,
    pub gpu_generation: u64,
    pub visible_bytes: u64,
    pub direct_import: bool,
    pub gpu_copy: bool,
    pub relay: bool,
}

impl From<&GpuWindowSource> for WindowSource {
    fn from(source: &GpuWindowSource) -> Self {
        WindowSource {
            window: source.window,
            gpu: source.gpu,
            gpu_generation: source.gpu_generation,
            visible_bytes: source.visible_bytes,
            direct_import: source.direct_import,
            gpu_copy: source.gpu_copy,
            relay: source.relay,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuPathRequest {
    pub output: u64,
    pub target_gpu: u64,
    pub target_gpu_generation: u64,
    pub composition_gpu: u64,
    pub composition_generation: u64,
    pub mirror: Option<GpuMirrorSupport>,
    pub final_frame: GpuHandoffSupport,
    pub full_frame_bytes: u64,
    pub sync_latency_ns: u64,
    pub windows: Vec<GpuWindowSource>,
    pub hardware_available: bool,
    pub software_proven: bool,
}

impl From<&GpuPathRequest> for PathRequest {
    fn from(request: &GpuPathRequest) -> Self {
        PathRequest {
            output: request.output,
            target_gpu: request.target_gpu,
            target_gpu_generation: request.target_gpu_generation,
            composition_gpu: request.composition_gpu,
            composition_generation: request.composition_generation,
            mirror: request.mirror.as_ref().map(Into::into),
            final_frame: (&request.final_frame).into(),
            full_frame_bytes: request.full_frame_bytes,
            sync_latency_ns: request.sync_latency_ns,
            windows: request.windows.iter().map(Into::into).collect(),
            hardware_available: request.hardware_available,
            software_proven: request.software_proven,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuDeviceGeneration {
    pub gpu: u64,
    pub generation: u64,
}

impl From<DeviceGeneration> for GpuDeviceGeneration {
    fn from(generation: DeviceGeneration) -> Self {
        GpuDeviceGeneration {
            gpu: generation.gpu,
            generation: generation.generation,
        }
    }
}

impl From<GpuDeviceGeneration> for DeviceGeneration {
    fn from(generation: GpuDeviceGeneration) -> Self {
        DeviceGeneration {
            gpu: generation.gpu,
            generation: generation.generation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuSourceKnowledge {
    Readable,
    Unreadable,
    Unknown,
}

impl From<GpuSourceKnowledge> for crate::gpu_switch::SourceKnowledge {
    fn from(knowledge: GpuSourceKnowledge) -> Self {
        match knowledge {
            GpuSourceKnowledge::Readable => crate::gpu_switch::SourceKnowledge::Readable,
            GpuSourceKnowledge::Unreadable => crate::gpu_switch::SourceKnowledge::Unreadable,
            GpuSourceKnowledge::Unknown => crate::gpu_switch::SourceKnowledge::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuCopyPlanInput {
    pub source: GpuDeviceGeneration,
    pub target: GpuDeviceGeneration,
    pub bytes: u64,
    pub source_knowledge: GpuSourceKnowledge,
    pub protected_content: bool,
    pub direct_import_verified: bool,
    pub single_gpu_copy_proven: bool,
    pub relay_proven: bool,
}

impl From<&GpuCopyPlanInput> for CopyPlanInput {
    fn from(input: &GpuCopyPlanInput) -> Self {
        CopyPlanInput {
            source: input.source.into(),
            target: input.target.into(),
            bytes: input.bytes,
            source_knowledge: input.source_knowledge.into(),
            protected_content: input.protected_content,
            direct_import_verified: input.direct_import_verified,
            single_gpu_copy_proven: input.single_gpu_copy_proven,
            relay_proven: input.relay_proven,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuCopySegmentStage {
    SourceToRelay,
    RelayToTarget,
    SourceToTarget,
}

impl From<GpuCopySegmentStage> for CopySegmentStage {
    fn from(stage: GpuCopySegmentStage) -> Self {
        match stage {
            GpuCopySegmentStage::SourceToRelay => CopySegmentStage::SourceToRelay,
            GpuCopySegmentStage::RelayToTarget => CopySegmentStage::RelayToTarget,
            GpuCopySegmentStage::SourceToTarget => CopySegmentStage::SourceToTarget,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuCopyTicketKind {
    CopyRead,
    TargetGpuRead,
    KmsScan,
    Capture,
}

impl From<GpuCopyTicketKind> for CopyTicketKind {
    fn from(kind: GpuCopyTicketKind) -> Self {
        match kind {
            GpuCopyTicketKind::CopyRead => CopyTicketKind::CopyRead,
            GpuCopyTicketKind::TargetGpuRead => CopyTicketKind::TargetGpuRead,
            GpuCopyTicketKind::KmsScan => CopyTicketKind::KmsScan,
            GpuCopyTicketKind::Capture => CopyTicketKind::Capture,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuCopyFault {
    Timeout,
    Fault,
    Revocation,
}

impl From<GpuCopyFault> for CopyFault {
    fn from(fault: GpuCopyFault) -> Self {
        match fault {
            GpuCopyFault::Timeout => CopyFault::Timeout,
            GpuCopyFault::Fault => CopyFault::Fault,
            GpuCopyFault::Revocation => CopyFault::Revocation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuCopyAuthorization {
    pub source_authorization_current: bool,
    pub target_authorization_current: bool,
    pub capability_proven: bool,
    pub c_us2_binding_current: bool,
}

impl From<GpuCopyAuthorization> for CopyAuthorization {
    fn from(authorization: GpuCopyAuthorization) -> Self {
        CopyAuthorization {
            source_authorization_current: authorization.source_authorization_current,
            target_authorization_current: authorization.target_authorization_current,
            capability_proven: authorization.capability_proven,
            c_us2_binding_current: authorization.c_us2_binding_current,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuRelaySourceProof {
    pub segment: u64,
    pub executor_generation: u64,
    pub target_write_ready_edge: u64,
}

impl From<GpuRelaySourceProof> for RelaySourceProof {
    fn from(proof: GpuRelaySourceProof) -> Self {
        RelaySourceProof {
            segment: proof.segment,
            executor_generation: proof.executor_generation,
            target_write_ready_edge: proof.target_write_ready_edge,
        }
    }
}

/// Wire form of one directed copy segment. `source` and `target` must carry
/// the live `gpu_generation` of granted GPUs (relay legs use the `{gpu: 0,
/// generation: 0}` relay placeholder). `executor` names the ready hardware
/// Worker's `worker_generation` and `executor_generation` must match the live
/// GPU generation of that Worker; both are validated at admission, and the
/// accepted segment reports a daemon-issued unique task executor alongside
/// the original `worker_generation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuCopySegmentSpec {
    pub stage: GpuCopySegmentStage,
    pub source: GpuDeviceGeneration,
    pub target: GpuDeviceGeneration,
    pub executor: u64,
    pub executor_generation: u64,
    pub bytes: u64,
    pub input_acquired: bool,
    pub copy_read_ticket: u64,
    pub target_write_ready_edge: u64,
    pub authorization: GpuCopyAuthorization,
    #[serde(default)]
    pub relay_source: Option<GpuRelaySourceProof>,
}

impl From<GpuCopySegmentSpec> for CopySegmentSpec {
    fn from(spec: GpuCopySegmentSpec) -> Self {
        CopySegmentSpec {
            stage: spec.stage.into(),
            source: spec.source.into(),
            target: spec.target.into(),
            executor: spec.executor,
            executor_generation: spec.executor_generation,
            bytes: spec.bytes,
            input_acquired: spec.input_acquired,
            copy_read_ticket: spec.copy_read_ticket,
            target_write_ready_edge: spec.target_write_ready_edge,
            authorization: spec.authorization.into(),
            relay_source: spec.relay_source.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuMeterWindow {
    pub start_ns: u64,
    pub duration_ns: u64,
}

impl From<GpuMeterWindow> for TransferWindow {
    fn from(window: GpuMeterWindow) -> Self {
        TransferWindow {
            start_ns: window.start_ns,
            duration_ns: window.duration_ns,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuTransferDirection {
    ToTarget,
    ToSource,
}

impl From<GpuTransferDirection> for TransferDirection {
    fn from(direction: GpuTransferDirection) -> Self {
        match direction {
            GpuTransferDirection::ToTarget => TransferDirection::ToTarget,
            GpuTransferDirection::ToSource => TransferDirection::ToSource,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuTransferSegment {
    Product,
    Source,
    Relay,
}

impl From<GpuTransferSegment> for TransferSegment {
    fn from(segment: GpuTransferSegment) -> Self {
        match segment {
            GpuTransferSegment::Product => TransferSegment::Product,
            GpuTransferSegment::Source => TransferSegment::Source,
            GpuTransferSegment::Relay => TransferSegment::Relay,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuPlaneRange {
    pub fourcc: u32,
    pub plane: u8,
    pub bytes_per_pixel: u64,
    pub x: u64,
    pub y: u64,
    pub width: u64,
    pub height: u64,
}

impl From<GpuPlaneRange> for PlaneRange {
    fn from(range: GpuPlaneRange) -> Self {
        PlaneRange {
            fourcc: range.fourcc,
            plane: range.plane,
            bytes_per_pixel: range.bytes_per_pixel,
            x: range.x,
            y: range.y,
            width: range.width,
            height: range.height,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuMeterCopy {
    pub direction: GpuTransferDirection,
    pub segment: GpuTransferSegment,
    pub planes: Vec<GpuPlaneRange>,
    pub executed: bool,
    pub failed: bool,
    pub known_moved_bytes: Option<u64>,
}

impl From<GpuMeterCopy> for ExplicitCopy {
    fn from(copy: GpuMeterCopy) -> Self {
        ExplicitCopy {
            key: TransferKey {
                direction: copy.direction.into(),
                segment: copy.segment.into(),
            },
            planes: copy.planes.into_iter().map(Into::into).collect(),
            executed: copy.executed,
            failed: copy.failed,
            known_moved_bytes: copy.known_moved_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GpuMovementObservation {
    Unknown,
    Observed { bytes: u64 },
}

impl From<GpuMovementObservation> for MovementObservation {
    fn from(movement: GpuMovementObservation) -> Self {
        match movement {
            GpuMovementObservation::Unknown => MovementObservation::Unknown,
            GpuMovementObservation::Observed { bytes } => MovementObservation::Observed(bytes),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuPresentationPath {
    DirectScanout,
    PlaneOverlay,
    FullComposition,
}

impl From<GpuPresentationPath> for PresentationPath {
    fn from(path: GpuPresentationPath) -> Self {
        match path {
            GpuPresentationPath::DirectScanout => PresentationPath::DirectScanout,
            GpuPresentationPath::PlaneOverlay => PresentationPath::PlaneOverlay,
            GpuPresentationPath::FullComposition => PresentationPath::FullComposition,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum GpuFrameObservation {
    OnTime { path: GpuPresentationPath },
    Late { path: GpuPresentationPath },
    TestOnly,
    NotPresented,
}

impl From<GpuFrameObservation> for FrameObservation {
    fn from(observation: GpuFrameObservation) -> Self {
        match observation {
            GpuFrameObservation::OnTime { path } => FrameObservation::OnTime { path: path.into() },
            GpuFrameObservation::Late { path } => FrameObservation::Late { path: path.into() },
            GpuFrameObservation::TestOnly => FrameObservation::TestOnly,
            GpuFrameObservation::NotPresented => FrameObservation::NotPresented,
        }
    }
}

#[derive(Default)]
pub(crate) struct GpuSwitchControl {
    issuer: OperationIssuer,
    switches: BTreeMap<u64, SwitchMachine>,
    latest: Option<u64>,
    next_request_revision: u64,
    next_copy_executor: u64,
    copy_worker_generations: BTreeMap<u64, u64>,
    copies: CopyEngine,
    transfer: Option<TransferMeter>,
    frames: FrameMeter,
}

impl GpuSwitchControl {
    pub(crate) fn new() -> Self {
        GpuSwitchControl {
            issuer: OperationIssuer::new(),
            switches: BTreeMap::new(),
            latest: None,
            next_request_revision: 1,
            next_copy_executor: 1,
            copy_worker_generations: BTreeMap::new(),
            copies: CopyEngine::new(),
            transfer: None,
            frames: FrameMeter::new(),
        }
    }

    pub(crate) fn handle(
        &mut self,
        request: ControlRequest,
        engine: &Engine,
        plane: Option<&mut RenderPlane>,
    ) -> ControlResponse {
        match request {
            ControlRequest::GpuSwitchBegin { spec } => {
                let authority = live_authority(plane);
                self.begin_switch(spec, engine, authority.as_ref())
            }
            ControlRequest::GpuSwitchAdvance { operation, step } => {
                let authority = live_authority(plane);
                self.advance_switch(operation, step, engine, authority.as_ref())
            }
            ControlRequest::GpuSwitchStatus { operation } => self.switch_status(operation),
            ControlRequest::GpuPathQuery { request } => {
                let selection = select_output_path(&PathRequest::from(&request));
                gpu_switch_json(path_selection_value(&selection))
            }
            ControlRequest::GpuCopyPlan { input } => {
                let plan_input = CopyPlanInput::from(&input);
                let plan = plan_copy(&plan_input);
                gpu_switch_json(copy_plan_value(&plan, &plan_input))
            }
            ControlRequest::GpuCopyEnqueue { spec } => {
                let authority = live_authority(plane);
                self.enqueue_copy_segment(spec, authority.as_ref())
            }
            ControlRequest::GpuCopyComplete {
                segment_id,
                target_write_ready_proven,
            } => match self
                .copies
                .complete_copy(segment_id, target_write_ready_proven)
            {
                Ok(completion) => {
                    let authority = live_authority(plane);
                    let Some(mut value) = self.copy_status_value(segment_id, authority.as_ref())
                    else {
                        return error_token("unknown_segment");
                    };
                    if let Some(object) = value.as_object_mut() {
                        object.insert(
                            "copy_read_ticket_settled".to_string(),
                            json!(completion.copy_read_ticket_settled),
                        );
                        object.insert(
                            "target_write_ready_proven".to_string(),
                            json!(completion.target_write_ready_proven),
                        );
                    }
                    gpu_switch_json(value)
                }
                Err(rejection) => error_token(copy_rejection_name(rejection)),
            },
            ControlRequest::GpuCopyIssueTicket { segment_id, kind } => {
                let authority = live_authority(plane);
                let Some(authority) = authority.as_ref() else {
                    return error_token("unavailable");
                };
                let Some(segment) = self.copies.segment(segment_id) else {
                    return error_token("segment_not_found");
                };
                if segment.spec.stage == CopySegmentStage::SourceToRelay {
                    return error_token("invalid_ticket_kind");
                }
                if let Err(token) = check_target_generation(&segment.spec, authority) {
                    return error_token(token);
                }
                match self.copies.issue_target_ticket(segment_id, kind.into()) {
                    Ok(ticket_id) => {
                        let Some(ticket) = self.copies.ticket(ticket_id) else {
                            return error_token("unknown_ticket");
                        };
                        let ticket_value = copy_ticket_value(ticket);
                        let status = self
                            .copy_status_value(segment_id, Some(authority))
                            .unwrap_or(Value::Null);
                        gpu_switch_json(json!({ "ticket": ticket_value, "status": status }))
                    }
                    Err(rejection) => error_token(copy_rejection_name(rejection)),
                }
            }
            ControlRequest::GpuCopySettleTicket { ticket_id } => {
                match self.copies.settle_ticket(ticket_id) {
                    Ok(()) => {
                        let authority = live_authority(plane);
                        let Some(ticket) = self.copies.ticket(ticket_id) else {
                            return error_token("unknown_ticket");
                        };
                        let segment_id = ticket.segment;
                        let ticket_value = copy_ticket_value(ticket);
                        let status = self
                            .copy_status_value(segment_id, authority.as_ref())
                            .unwrap_or(Value::Null);
                        gpu_switch_json(json!({ "ticket": ticket_value, "status": status }))
                    }
                    Err(rejection) => error_token(copy_rejection_name(rejection)),
                }
            }
            ControlRequest::GpuCopyFail {
                segment_id,
                fault,
                known_moved_bytes,
            } => match self
                .copies
                .fail_segment(segment_id, fault.into(), known_moved_bytes)
            {
                Ok(outcome) => {
                    let authority = live_authority(plane);
                    let outcome_value = json!({
                        "task_terminated": outcome.task_terminated,
                        "old_ticket_migrated": outcome.old_ticket_migrated,
                        "known_moved_bytes": outcome.known_moved_bytes,
                        "unknown_storage_isolated": outcome.unknown_storage_isolated,
                        "source_withdrawn": outcome.source_withdrawn,
                    });
                    let status = self
                        .copy_status_value(segment_id, authority.as_ref())
                        .unwrap_or(Value::Null);
                    gpu_switch_json(json!({ "outcome": outcome_value, "status": status }))
                }
                Err(rejection) => error_token(copy_rejection_name(rejection)),
            },
            ControlRequest::GpuCopyStatus { segment_id } => {
                let authority = live_authority(plane);
                self.copy_status_response(segment_id, authority.as_ref())
            }
            ControlRequest::GpuMeterBegin { window } => {
                self.transfer = Some(TransferMeter::new(window.into()));
                self.frames = FrameMeter::new();
                gpu_switch_json(self.meter_value())
            }
            ControlRequest::GpuMeterRecordCopy { copy } => {
                let Some(transfer) = self.transfer.as_mut() else {
                    return error_token("no_metering_window");
                };
                transfer.record_copy(copy.into());
                gpu_switch_json(self.meter_value())
            }
            ControlRequest::GpuMeterObserveMovement { movement } => {
                let Some(transfer) = self.transfer.as_mut() else {
                    return error_token("no_metering_window");
                };
                transfer.observe_device_activity(movement.into());
                gpu_switch_json(self.meter_value())
            }
            ControlRequest::GpuMeterRequestUpdate => {
                self.frames.request_update();
                gpu_switch_json(self.meter_value())
            }
            ControlRequest::GpuMeterObserveFrame { observation } => {
                self.frames.observe(observation.into());
                gpu_switch_json(self.meter_value())
            }
            ControlRequest::GpuMeterQuery => gpu_switch_json(self.meter_value()),
            _ => error_token("invalid"),
        }
    }

    fn begin_switch(
        &mut self,
        spec: GpuSwitchSpec,
        engine: &Engine,
        authority: Option<&GpuAuthority>,
    ) -> ControlResponse {
        if !engine.has_domain(spec.domain) {
            return error_token("unknown_domain");
        }
        if spec.source_output == spec.target_output {
            return error_token("same_output");
        }
        let (Some(source_output_generation), Some(target_output_generation)) = (
            engine.output_generation(spec.source_output),
            engine.output_generation(spec.target_output),
        ) else {
            return error_token("unknown_output");
        };
        if engine.is_output_quarantined(spec.source_output)
            || engine.is_output_quarantined(spec.target_output)
        {
            return error_token("output_quarantined");
        }
        let Some(authority) = authority else {
            return error_token("unavailable");
        };
        let (Some(source_gpu_generation), Some(target_gpu_generation)) = (
            authority.gpu_generation(spec.source_gpu),
            authority.gpu_generation(spec.target_gpu),
        ) else {
            return error_token("unknown_gpu");
        };
        if source_gpu_generation != spec.source_gpu_generation
            || target_gpu_generation != spec.target_gpu_generation
        {
            return error_token("stale_generation");
        }
        let request_revision = self.next_request_revision;
        self.next_request_revision = self.next_request_revision.saturating_add(1);
        let request = SwitchRequest {
            domain: spec.domain,
            seat: engine.seat_id(),
            source_output: spec.source_output,
            target_output: spec.target_output,
            source_gpu: spec.source_gpu,
            target_gpu: spec.target_gpu,
            source_gpu_generation,
            target_gpu_generation,
            source_output_generation: u64::from(source_output_generation),
            target_output_generation: u64::from(target_output_generation),
            request_revision,
            layout_revision: u64::from(engine.layout_generation()),
            authority_generation: u64::from(engine.system().lifecycle().seat_generation()),
            renderer_generation: engine.renderer_generation_for(spec.domain),
            executor_generation: u64::from(engine.system().lifecycle().device_generation()),
            required_consent: spec.required_consent,
        };
        let machine = SwitchMachine::begin(&mut self.issuer, request);
        let operation = machine.operation.0;
        let value = switch_status_value(&machine, Some(operation));
        self.switches.insert(operation, machine);
        self.latest = Some(operation);
        gpu_switch_json(value)
    }

    fn advance_switch(
        &mut self,
        operation: u64,
        step: GpuSwitchStep,
        engine: &Engine,
        authority: Option<&GpuAuthority>,
    ) -> ControlResponse {
        let Some(machine) = self.switches.get_mut(&operation) else {
            return error_token("unknown_operation");
        };
        let forward = !matches!(
            step,
            GpuSwitchStep::AbortPrepare { .. }
                | GpuSwitchStep::BeginDrain
                | GpuSwitchStep::FinishDrain { .. }
        );
        if forward && !bindings_current(machine, engine, authority) {
            return error_token("stale_generation");
        }
        let result = match step {
            GpuSwitchStep::Probe { clock, evidence } => {
                let evidence: ProbeEvidence = evidence.into();
                machine.probe(clock.into(), &evidence).map(|_| ())
            }
            GpuSwitchStep::AbortPrepare { reason } => match parse_reject_reason(&reason) {
                Some(reason) => machine.abort_prepare(reason).map(|_| ()),
                None => return error_token("invalid"),
            },
            GpuSwitchStep::Prepare { clock, evidence } => {
                let evidence: PrepareEvidence = evidence.into();
                machine.prepare(clock.into(), &evidence).map(|_| ())
            }
            GpuSwitchStep::CloseOldRoad { clock, evidence } => {
                let evidence: CloseOldRoadEvidence = evidence.into();
                machine.close_old_road(clock.into(), &evidence).map(|_| ())
            }
            GpuSwitchStep::ReachTargetSafe { clock, evidence } => {
                let evidence: TargetSafeEvidence = evidence.into();
                machine
                    .reach_target_safe(clock.into(), &evidence)
                    .map(|_| ())
            }
            GpuSwitchStep::PublishTargetFeedback => machine.publish_target_feedback(),
            GpuSwitchStep::PresentTargetFirstFrame { clock, evidence } => {
                let evidence: TargetFirstFrameEvidence = evidence.into();
                machine
                    .present_target_first_frame(clock.into(), &evidence)
                    .map(|_| ())
            }
            GpuSwitchStep::OpenOrdinaryTrial {
                clock,
                whole_group_satisfied,
            } => machine
                .open_ordinary_trial(clock.into(), whole_group_satisfied)
                .map(|_| ()),
            GpuSwitchStep::ConfirmRetention { clock } => machine.confirm_retention(clock.into()),
            GpuSwitchStep::BeginDrain => machine.begin_drain(),
            GpuSwitchStep::FinishDrain { evidence } => {
                let evidence: DrainEvidence = evidence.into();
                machine.finish_drain(&evidence)
            }
        };
        match result {
            Ok(()) => gpu_switch_json(switch_status_value(machine, self.latest)),
            Err(error) => error_token(switch_error_token(error)),
        }
    }

    fn switch_status(&self, operation: Option<u64>) -> ControlResponse {
        let Some(operation) = operation.or(self.latest) else {
            return error_token("unknown_operation");
        };
        let Some(machine) = self.switches.get(&operation) else {
            return error_token("unknown_operation");
        };
        gpu_switch_json(switch_status_value(machine, self.latest))
    }

    fn copy_status_response(
        &self,
        segment_id: u64,
        authority: Option<&GpuAuthority>,
    ) -> ControlResponse {
        match self.copy_status_value(segment_id, authority) {
            Some(value) => gpu_switch_json(value),
            None => error_token("unknown_segment"),
        }
    }

    fn copy_status_value(
        &self,
        segment_id: u64,
        authority: Option<&GpuAuthority>,
    ) -> Option<Value> {
        let segment = self.copies.segment(segment_id)?;
        let copy_read_ticket = self
            .copies
            .ticket(segment.spec.copy_read_ticket)
            .map(copy_ticket_value)
            .unwrap_or(Value::Null);
        let target_tickets: Vec<Value> = segment
            .target_tickets
            .iter()
            .filter_map(|ticket_id| self.copies.ticket(*ticket_id))
            .map(copy_ticket_value)
            .collect();
        let target_permitted = authority
            .is_some_and(|authority| target_generation_current(&segment.spec, authority))
            && self.copies.target_may_sample_or_scan(segment_id);
        let worker_generation = self.copy_worker_generations.get(&segment_id).copied();
        Some(json!({
            "segment": copy_segment_value(
                segment,
                &self.copies,
                worker_generation,
                target_permitted,
            ),
            "copy_read_ticket": copy_read_ticket,
            "target_tickets": target_tickets,
            "target_may_sample_or_scan": target_permitted,
        }))
    }

    fn enqueue_copy_segment(
        &mut self,
        spec: GpuCopySegmentSpec,
        authority: Option<&GpuAuthority>,
    ) -> ControlResponse {
        let Some(authority) = authority else {
            return error_token("unavailable");
        };
        let spec: CopySegmentSpec = spec.into();
        if let Err(token) = check_copy_generations(&spec, authority) {
            return error_token(token);
        }
        if let Err(token) = self.check_relay_source_current(&spec, authority) {
            return error_token(token);
        }
        let worker_generation = spec.executor;
        let mut task_spec = spec;
        task_spec.executor = self.next_copy_executor;
        self.next_copy_executor = self.next_copy_executor.saturating_add(1);
        match self.copies.enqueue(task_spec) {
            Ok(segment_id) => {
                self.copy_worker_generations
                    .insert(segment_id, worker_generation);
                self.copy_status_response(segment_id, Some(authority))
            }
            Err(rejection) => error_token(copy_rejection_name(rejection)),
        }
    }

    fn check_relay_source_current(
        &self,
        spec: &CopySegmentSpec,
        authority: &GpuAuthority,
    ) -> Result<(), &'static str> {
        if spec.stage != CopySegmentStage::RelayToTarget {
            return Ok(());
        }
        let Some(proof) = spec.relay_source else {
            return Ok(());
        };
        let Some(first) = self.copies.segment(proof.segment) else {
            return Ok(());
        };
        if first.spec.stage != CopySegmentStage::SourceToRelay {
            return Ok(());
        }
        check_gpu_generation(first.spec.source, authority)?;
        let Some(worker_generation) = self.copy_worker_generations.get(&proof.segment) else {
            return Err("stale_executor_generation");
        };
        if authority.executor_generation(*worker_generation) != Some(first.spec.executor_generation)
        {
            return Err("stale_executor_generation");
        }
        Ok(())
    }

    fn meter_value(&self) -> Value {
        let frames = frame_metrics_value(&self.frames.metrics());
        match &self.transfer {
            Some(transfer) => {
                let metrics = transfer.metrics();
                let window = GpuMeterWindow {
                    start_ns: metrics.window.start_ns,
                    duration_ns: metrics.window.duration_ns,
                };
                let segments: Vec<Value> = metrics
                    .segments
                    .iter()
                    .map(transfer_segment_value)
                    .collect();
                json!({
                    "window": window,
                    "segments": segments,
                    "device_activity": movement_value(metrics.device_activity),
                    "frames": frames,
                })
            }
            None => json!({
                "window": Value::Null,
                "segments": Vec::<Value>::new(),
                "device_activity": movement_value(MovementObservation::Unknown),
                "frames": frames,
            }),
        }
    }
}

pub(crate) fn is_gpu_switch_request(request: &ControlRequest) -> bool {
    matches!(
        request,
        ControlRequest::GpuSwitchBegin { .. }
            | ControlRequest::GpuSwitchAdvance { .. }
            | ControlRequest::GpuSwitchStatus { .. }
            | ControlRequest::GpuPathQuery { .. }
            | ControlRequest::GpuCopyPlan { .. }
            | ControlRequest::GpuCopyEnqueue { .. }
            | ControlRequest::GpuCopyComplete { .. }
            | ControlRequest::GpuCopyIssueTicket { .. }
            | ControlRequest::GpuCopySettleTicket { .. }
            | ControlRequest::GpuCopyFail { .. }
            | ControlRequest::GpuCopyStatus { .. }
            | ControlRequest::GpuMeterBegin { .. }
            | ControlRequest::GpuMeterRecordCopy { .. }
            | ControlRequest::GpuMeterObserveMovement { .. }
            | ControlRequest::GpuMeterRequestUpdate
            | ControlRequest::GpuMeterObserveFrame { .. }
            | ControlRequest::GpuMeterQuery
    )
}

fn bindings_current(
    machine: &SwitchMachine,
    engine: &Engine,
    authority: Option<&GpuAuthority>,
) -> bool {
    let request = &machine.request;
    let gpus_current = authority.is_some_and(|authority| {
        authority.gpu_generation(request.source_gpu) == Some(request.source_gpu_generation)
            && authority.gpu_generation(request.target_gpu) == Some(request.target_gpu_generation)
    });
    gpus_current
        && engine.seat_id() == request.seat
        && engine.has_domain(request.domain)
        && engine
            .output_generation(request.source_output)
            .map(u64::from)
            == Some(request.source_output_generation)
        && engine
            .output_generation(request.target_output)
            .map(u64::from)
            == Some(request.target_output_generation)
        && u64::from(engine.layout_generation()) == request.layout_revision
        && u64::from(engine.system().lifecycle().seat_generation()) == request.authority_generation
        && u64::from(engine.system().lifecycle().device_generation()) == request.executor_generation
        && engine.renderer_generation_for(request.domain) == request.renderer_generation
}

fn check_copy_generations(
    spec: &CopySegmentSpec,
    authority: &GpuAuthority,
) -> Result<(), &'static str> {
    let relay_endpoint = DeviceGeneration {
        gpu: 0,
        generation: 0,
    };
    match spec.stage {
        CopySegmentStage::SourceToTarget => {
            check_gpu_generation(spec.source, authority)?;
            check_gpu_generation(spec.target, authority)?;
        }
        CopySegmentStage::SourceToRelay => {
            check_gpu_generation(spec.source, authority)?;
            if spec.target != relay_endpoint {
                return Err("invalid_relay_endpoint");
            }
        }
        CopySegmentStage::RelayToTarget => {
            if spec.source != relay_endpoint {
                return Err("invalid_relay_endpoint");
            }
            check_gpu_generation(spec.target, authority)?;
        }
    }
    let Some(executor_generation) = authority.executor_generation(spec.executor) else {
        return Err("unknown_executor");
    };
    if executor_generation != spec.executor_generation {
        return Err("stale_executor_generation");
    }
    Ok(())
}

fn live_authority(plane: Option<&mut RenderPlane>) -> Option<GpuAuthority> {
    plane.map(RenderPlane::live_gpu_authority)
}

fn check_target_generation(
    spec: &CopySegmentSpec,
    authority: &GpuAuthority,
) -> Result<(), &'static str> {
    if matches!(spec.stage, CopySegmentStage::SourceToRelay) {
        return Ok(());
    }
    check_gpu_generation(spec.target, authority)
}

fn target_generation_current(spec: &CopySegmentSpec, authority: &GpuAuthority) -> bool {
    check_target_generation(spec, authority).is_ok()
}

fn check_gpu_generation(
    device: DeviceGeneration,
    authority: &GpuAuthority,
) -> Result<(), &'static str> {
    let Some(generation) = authority.gpu_generation(device.gpu) else {
        return Err("unknown_gpu");
    };
    if generation != device.generation {
        return Err("stale_generation");
    }
    Ok(())
}

fn gpu_switch_json(value: Value) -> ControlResponse {
    ControlResponse::GpuSwitch {
        json: value.to_string(),
    }
}

fn error_token(token: &str) -> ControlResponse {
    ControlResponse::Err {
        error: token.to_string(),
    }
}

fn device_generation_value(generation: DeviceGeneration) -> Value {
    json!({
        "gpu": generation.gpu,
        "generation": generation.generation,
    })
}

fn switch_state_name(state: SwitchState) -> &'static str {
    match state {
        SwitchState::SourceActive => "source_active",
        SwitchState::Probe => "probe",
        SwitchState::Prepare => "prepare",
        SwitchState::CloseOldRoad => "close_old_road",
        SwitchState::TargetSafe => "target_safe",
        SwitchState::TargetFirstFrame => "target_first_frame",
        SwitchState::TargetActive => "target_active",
        SwitchState::RecoverOrIsolate => "recover_or_isolate",
    }
}

const REJECT_REASONS: &[(&str, RejectReason)] = &[
    ("different_login", RejectReason::DifferentLogin),
    ("stale_request", RejectReason::StaleRequest),
    ("no_consent", RejectReason::NoConsent),
    ("unauthorized", RejectReason::Unauthorized),
    ("no_rescue", RejectReason::NoRescue),
    ("target_not_granted", RejectReason::TargetNotGranted),
    ("busy", RejectReason::Busy),
    ("target_pixels_read", RejectReason::TargetPixelsRead),
    ("probe_unsupported", RejectReason::ProbeUnsupported),
    ("prepare_not_authorized", RejectReason::PrepareNotAuthorized),
    ("task_not_bound", RejectReason::TaskNotBound),
    ("task_not_ticketed", RejectReason::TaskNotTicketed),
    ("worker_not_limited", RejectReason::WorkerNotLimited),
    ("context_not_prepared", RejectReason::ContextNotPrepared),
    ("pool_not_prepared", RejectReason::PoolNotPrepared),
    (
        "static_resources_not_prepared",
        RejectReason::StaticResourcesNotPrepared,
    ),
    (
        "full_frame_not_validated",
        RejectReason::FullFrameNotValidated,
    ),
    ("fallback_not_validated", RejectReason::FallbackNotValidated),
    ("trial_not_isolated", RejectReason::TrialNotIsolated),
    (
        "ordinary_pixels_in_trial",
        RejectReason::OrdinaryPixelsInTrial,
    ),
    ("target_input_in_trial", RejectReason::TargetInputInTrial),
    ("test_image_missing", RejectReason::TestImageMissing),
    ("bindings_not_rechecked", RejectReason::BindingsNotRechecked),
    ("old_direct_scan_open", RejectReason::OldDirectScanOpen),
    ("old_plane_open", RejectReason::OldPlaneOpen),
    ("new_reads_open", RejectReason::NewReadsOpen),
    ("new_frames_open", RejectReason::NewFramesOpen),
    ("input_not_sealed", RejectReason::InputNotSealed),
    ("capture_open", RejectReason::CaptureOpen),
    ("remote_open", RejectReason::RemoteOpen),
    ("old_input_not_cleared", RejectReason::OldInputNotCleared),
    ("write_gate_not_closed", RejectReason::WriteGateNotClosed),
    ("old_planes_not_safe", RejectReason::OldPlanesNotSafe),
    ("unknown_write_result", RejectReason::UnknownWriteResult),
    ("trusted_frame_missing", RejectReason::TrustedFrameMissing),
    (
        "test_only_not_qualification",
        RejectReason::TestOnlyNotQualification,
    ),
    (
        "import_success_not_qualification",
        RejectReason::ImportSuccessNotQualification,
    ),
    (
        "feedback_done_not_qualification",
        RejectReason::FeedbackDoneNotQualification,
    ),
    ("target_authority_stale", RejectReason::TargetAuthorityStale),
    (
        "target_generation_stale",
        RejectReason::TargetGenerationStale,
    ),
    ("not_ordinary_frame", RejectReason::NotOrdinaryFrame),
    ("not_full_frame", RejectReason::NotFullFrame),
    ("not_actually_flipped", RejectReason::NotActuallyFlipped),
    ("hit_revision_mismatch", RejectReason::HitRevisionMismatch),
    (
        "layout_revision_mismatch",
        RejectReason::LayoutRevisionMismatch,
    ),
    ("attach_unlock_mismatch", RejectReason::AttachUnlockMismatch),
    ("group_incomplete", RejectReason::GroupIncomplete),
    ("ordinary_gate_closed", RejectReason::OrdinaryGateClosed),
    ("recovery_not_proven", RejectReason::RecoveryNotProven),
    (
        "old_operation_cannot_resume",
        RejectReason::OldOperationCannotResume,
    ),
    (
        "old_generation_refuses_work",
        RejectReason::OldGenerationRefusesWork,
    ),
    ("reuses_old_receipt", RejectReason::ReusesOldReceipt),
    ("drain_not_complete", RejectReason::DrainNotComplete),
];

fn reject_reason_name(reason: RejectReason) -> &'static str {
    REJECT_REASONS
        .iter()
        .find(|(_, candidate)| *candidate == reason)
        .map(|(name, _)| *name)
        .unwrap_or("rejected")
}

fn parse_reject_reason(name: &str) -> Option<RejectReason> {
    REJECT_REASONS
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, reason)| *reason)
}

fn switch_error_token(error: SwitchError) -> &'static str {
    match error {
        SwitchError::WrongState { .. } => "wrong_state",
        SwitchError::DeadlineExpired { .. } => "deadline_expired",
        SwitchError::Rejected { reason, .. } => reject_reason_name(reason),
    }
}

fn switch_status_value(machine: &SwitchMachine, latest: Option<u64>) -> Value {
    let request = &machine.request;
    json!({
        "operation": machine.operation.0,
        "state": switch_state_name(machine.state()),
        "latest": latest == Some(machine.operation.0),
        "request": {
            "domain": request.domain,
            "seat": request.seat,
            "source_output": request.source_output,
            "target_output": request.target_output,
            "source_gpu": request.source_gpu,
            "target_gpu": request.target_gpu,
            "source_gpu_generation": request.source_gpu_generation,
            "target_gpu_generation": request.target_gpu_generation,
            "source_output_generation": request.source_output_generation,
            "target_output_generation": request.target_output_generation,
            "request_revision": request.request_revision,
            "layout_revision": request.layout_revision,
            "authority_generation": request.authority_generation,
            "renderer_generation": request.renderer_generation,
            "executor_generation": request.executor_generation,
            "required_consent": request.required_consent,
        },
        "flags": {
            "test_only_evidence": machine.test_only_evidence(),
            "candidate_torn_down": machine.candidate_torn_down(),
            "old_road_ticket_settled": machine.old_road_ticket_settled(),
            "source_continues": machine.source_continues(),
            "target_view_published": machine.target_view_published(),
            "target_trusted_input_open": machine.target_trusted_input_open(),
            "target_ordinary_input_open": machine.target_ordinary_input_open(),
            "target_ordinary_trial_open": machine.target_ordinary_trial_open(),
            "retention_confirmed": machine.retention_confirmed(),
            "preference_updated": machine.preference_updated(),
            "draining": machine.draining(),
            "drained": machine.drained(),
            "isolated": machine.isolated(),
        },
    })
}

fn path_name(path: crate::gpu_switch::OutputPath) -> &'static str {
    match path {
        crate::gpu_switch::OutputPath::SameGpuMultiContext => "same_gpu_multi_context",
        crate::gpu_switch::OutputPath::FinalFrameHandoff => "final_frame_handoff",
        crate::gpu_switch::OutputPath::PerWindowImport => "per_window_import",
        crate::gpu_switch::OutputPath::Mirror => "mirror",
    }
}

fn path_cost_value(cost: &PathCost) -> Value {
    json!({
        "path": path_name(cost.path),
        "transfer_bytes": cost.transfer_bytes,
        "explicit_copies": cost.explicit_copies,
        "relay_segments": cost.relay_segments,
        "sync_latency_ns": cost.sync_latency_ns,
        "read_tickets": cost.read_tickets,
    })
}

fn path_selection_value(selection: &PathSelection) -> Value {
    let rejected: Vec<Value> = selection
        .rejected
        .iter()
        .map(|(path, reason)| json!({ "path": path_name(*path), "reason": *reason }))
        .collect();
    let candidates: Vec<Value> = selection.candidates.iter().map(path_cost_value).collect();
    json!({
        "selected": selection.selected.map(path_name),
        "cost": selection.cost.as_ref().map(path_cost_value),
        "candidates": candidates,
        "software_fallback": selection.software_fallback,
        "rejected": rejected,
    })
}

fn copy_decision_name(decision: CopyDecision) -> &'static str {
    match decision {
        CopyDecision::DirectImport => "direct_import",
        CopyDecision::SingleGpuCopy => "single_gpu_copy",
        CopyDecision::SystemMemoryRelay => "system_memory_relay",
        CopyDecision::Unreadable => "unreadable",
        CopyDecision::Unknown => "unknown",
        CopyDecision::ProtectedPathOnly => "protected_path_only",
    }
}

fn copy_plan_value(plan: &crate::gpu_switch::CopyPlan, input: &CopyPlanInput) -> Value {
    let diagnostic = RenderPathDiagnostic::from_plan(plan);
    let (diagnostic_class, diagnostic_reason) = match diagnostic {
        RenderPathDiagnostic::DirectRead => ("direct_read", None),
        RenderPathDiagnostic::SingleCopy => ("single_copy", None),
        RenderPathDiagnostic::SystemMemoryRelay => ("system_memory_relay", None),
        RenderPathDiagnostic::Unreadable { reason } => ("unreadable", Some(reason)),
        RenderPathDiagnostic::Unknown { reason } => ("unknown", Some(reason)),
    };
    let segments: Vec<Value> = plan
        .segments
        .iter()
        .map(|segment| {
            json!({
                "stage": copy_stage_name(segment.stage),
                "source": device_generation_value(segment.source),
                "target": device_generation_value(segment.target),
                "bytes": segment.bytes,
                "explicit_copies": segment.explicit_copies,
            })
        })
        .collect();
    let disposition = plan.disposition.as_ref().map(|disposition| {
        json!({
            "withdrew_pixel": disposition.withdrew_pixel,
            "withdrew_hit": disposition.withdrew_hit,
            "kept_window": disposition.kept_window,
            "kept_endpoint": disposition.kept_endpoint,
            "kept_connection": disposition.kept_connection,
            "kept_logical_state": disposition.kept_logical_state,
            "redrew_background": disposition.redrew_background,
            "recovers_on_new_content": disposition.recovers_on_new_content,
            "reason": disposition.reason,
        })
    });
    json!({
        "decision": copy_decision_name(plan.decision),
        "explicit_copies": plan.explicit_copies,
        "ordinary_copy_allowed": plan.ordinary_copy_allowed,
        "protected_path_only": plan.protected_path_only,
        "diagnostic": {
            "class": diagnostic_class,
            "reason": diagnostic_reason,
        },
        "segments": segments,
        "disposition": disposition,
        "source": GpuDeviceGeneration::from(input.source),
        "target": GpuDeviceGeneration::from(input.target),
    })
}

fn copy_stage_name(stage: CopySegmentStage) -> &'static str {
    match stage {
        CopySegmentStage::SourceToRelay => "source_to_relay",
        CopySegmentStage::RelayToTarget => "relay_to_target",
        CopySegmentStage::SourceToTarget => "source_to_target",
    }
}

fn copy_ticket_kind_name(kind: CopyTicketKind) -> &'static str {
    match kind {
        CopyTicketKind::CopyRead => "copy_read",
        CopyTicketKind::TargetGpuRead => "target_gpu_read",
        CopyTicketKind::KmsScan => "kms_scan",
        CopyTicketKind::Capture => "capture",
    }
}

fn copy_rejection_name(rejection: CopyRejection) -> &'static str {
    match rejection {
        CopyRejection::SegmentNotFound => "segment_not_found",
        CopyRejection::AuthorizationStale => "authorization_stale",
        CopyRejection::CapabilityUnproven => "capability_unproven",
        CopyRejection::BindingStale => "binding_stale",
        CopyRejection::ExecutorReused => "executor_reused",
        CopyRejection::InputNotAcquired => "input_not_acquired",
        CopyRejection::MissingCopyReadTicket => "missing_copy_read_ticket",
        CopyRejection::MissingWriteReadyEdge => "missing_write_ready_edge",
        CopyRejection::DuplicateTicket => "duplicate_ticket",
        CopyRejection::DuplicateWriteReadyEdge => "duplicate_write_ready_edge",
        CopyRejection::SegmentFailed => "segment_failed",
        CopyRejection::TargetNotWriteReady => "target_not_write_ready",
        CopyRejection::RelaySourceMissing => "relay_source_missing",
        CopyRejection::RelaySourceNotReady => "relay_source_not_ready",
        CopyRejection::RelaySourceMismatch => "relay_source_mismatch",
        CopyRejection::RelayGenerationMismatch => "relay_generation_mismatch",
        CopyRejection::InvalidTicketKind => "invalid_ticket_kind",
        CopyRejection::UnknownTicket => "unknown_ticket",
    }
}

fn copy_ticket_value(ticket: &CopyTicket) -> Value {
    json!({
        "id": ticket.id,
        "kind": copy_ticket_kind_name(ticket.kind),
        "device": GpuDeviceGeneration::from(ticket.device),
        "segment": ticket.segment,
        "settled": ticket.settled,
        "isolated": ticket.isolated,
    })
}

fn copy_segment_value(
    segment: &CopySegment,
    engine: &CopyEngine,
    worker_generation: Option<u64>,
    target_permitted: bool,
) -> Value {
    let copy_read = engine.ticket(segment.spec.copy_read_ticket);
    json!({
        "id": segment.id,
        "stage": copy_stage_name(segment.spec.stage),
        "source": GpuDeviceGeneration::from(segment.spec.source),
        "target": GpuDeviceGeneration::from(segment.spec.target),
        "executor": segment.spec.executor,
        "executor_generation": segment.spec.executor_generation,
        "worker_generation": worker_generation,
        "bytes": segment.spec.bytes,
        "input_acquired": segment.spec.input_acquired,
        "copy_read_ticket": segment.spec.copy_read_ticket,
        "target_write_ready_edge": segment.spec.target_write_ready_edge,
        "copy_complete": segment.copy_complete,
        "target_write_ready": segment.target_write_ready,
        "failed": segment.failed,
        "isolated": segment.isolated,
        "known_moved_bytes": segment.known_moved_bytes,
        "target_ticket_ids": segment.target_tickets,
        "copy_read_ticket_settled": copy_read.is_some_and(|ticket| ticket.settled),
        "copy_read_ticket_isolated": copy_read.is_some_and(|ticket| ticket.isolated),
        "target_may_sample_or_scan": target_permitted,
    })
}

fn transfer_direction_name(direction: TransferDirection) -> &'static str {
    match direction {
        TransferDirection::ToTarget => "to_target",
        TransferDirection::ToSource => "to_source",
    }
}

fn transfer_segment_name(segment: TransferSegment) -> &'static str {
    match segment {
        TransferSegment::Product => "product",
        TransferSegment::Source => "source",
        TransferSegment::Relay => "relay",
    }
}

fn transfer_segment_value(segment: &TransferSegmentReport) -> Value {
    json!({
        "direction": transfer_direction_name(segment.key.direction),
        "segment": transfer_segment_name(segment.key.segment),
        "explicit_copies": segment.explicit_copies,
        "known_bytes": segment.known_bytes,
        "bytes_per_second": segment.bytes_per_second,
        "failed": segment.failed,
        "unknown_portion": segment.unknown_portion,
    })
}

fn movement_value(movement: MovementObservation) -> Value {
    match movement {
        MovementObservation::Unknown => json!({ "state": "unknown" }),
        MovementObservation::Observed(bytes) => json!({ "state": "observed", "bytes": bytes }),
    }
}

fn frame_metrics_value(metrics: &FrameMetrics) -> Value {
    json!({
        "updates_requested": metrics.updates_requested,
        "on_time_flips": metrics.on_time_flips,
        "late_flips": metrics.late_flips,
        "test_only": metrics.test_only,
        "not_presented": metrics.not_presented,
        "actual_flips": metrics.actual_flips,
        "direct_scanout": metrics.direct_scanout,
        "extra_overlay": metrics.extra_overlay,
        "hit_rate": metrics.hit_rate,
        "scanout_rate": metrics.scanout_rate,
        "extra_overlay_rate": metrics.extra_overlay_rate,
    })
}
