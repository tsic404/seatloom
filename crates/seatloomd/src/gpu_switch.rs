//! System-side cross-GPU output switching model (C-GM1-C-GM7, C-GM5-A).
//!
//! The model is deterministic: callers supply monotonic timestamps, probe and
//! KMS evidence, copy completions and frame flips. Nothing here opens a DRM
//! device, submits a task or presents a pixel, so each transition, ticket and
//! metering figure can be checked independently of a target host.

use std::collections::{BTreeMap, BTreeSet};

use crate::frame_scheduling::PresentationPath;
use crate::gpu_workers::{DomainId, GpuId, OutputId, SeatId};

pub const PREFERENCE_DEBOUNCE_NS: u64 = 250_000_000;
pub const FULL_FRAME_XRGB8888_3840X2160_BYTES: u64 = 33_177_600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageClock {
    pub now_ns: u64,
    pub deadline_ns: u64,
}

impl StageClock {
    pub fn expired(self) -> bool {
        self.now_ns > self.deadline_ns
    }
}

/// A non-reusable operation reference minted by seatloomd for one switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationRef(pub u64);

#[derive(Debug, Clone, Default)]
pub struct OperationIssuer {
    next: u64,
    issued: BTreeSet<u64>,
}

impl OperationIssuer {
    pub fn new() -> Self {
        OperationIssuer::default()
    }

    pub fn issue(&mut self) -> OperationRef {
        self.next += 1;
        self.issued.insert(self.next);
        OperationRef(self.next)
    }

    pub fn was_issued(&self, reference: OperationRef) -> bool {
        self.issued.contains(&reference.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceGeneration {
    pub gpu: GpuId,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourcePurpose {
    Probe,
    Prepare,
    Present,
    Sampling,
    CopyRead,
    CopyWrite,
    Scanout,
    Capture,
}

/// Per-output resource generation key. Subject, purpose, Renderer generation,
/// actual execution-device generation and target output generation are all
/// part of the key, so a legal cross-output share still revalidates on use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceGenerationKey {
    pub subject: DomainId,
    pub purpose: ResourcePurpose,
    pub renderer_generation: u64,
    pub executor_generation: u64,
    pub output_generation: u64,
}

impl ResourceGenerationKey {
    pub fn current_for(&self, purpose: ResourcePurpose, output_generation: u64) -> Self {
        ResourceGenerationKey {
            purpose,
            output_generation,
            ..*self
        }
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.subject == other.subject
            && self.purpose == other.purpose
            && self.renderer_generation == other.renderer_generation
            && self.executor_generation == other.executor_generation
            && self.output_generation == other.output_generation
    }
}

/// Client render device is recorded only from direct observation. Feedback,
/// an imported FD, a successful flip or output.enter cannot fill it in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientRenderDevice {
    Observed { allocation: GpuId, render: GpuId },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputPathRoles {
    pub presentation: DeviceGeneration,
    pub composition: DeviceGeneration,
    pub preferred_allocation: GpuId,
    pub client: ClientRenderDevice,
}

impl OutputPathRoles {
    pub fn new(
        presentation: DeviceGeneration,
        composition: DeviceGeneration,
        preferred_allocation: GpuId,
        client: ClientRenderDevice,
    ) -> Self {
        OutputPathRoles {
            presentation,
            composition,
            preferred_allocation,
            client,
        }
    }

    pub fn observe_client(&mut self, allocation: GpuId, render: GpuId) {
        self.client = ClientRenderDevice::Observed { allocation, render };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputPath {
    SameGpuMultiContext,
    FinalFrameHandoff,
    PerWindowImport,
    Mirror,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSource {
    pub window: u64,
    pub gpu: GpuId,
    pub gpu_generation: u64,
    /// Visible bytes after this output's own clip, scale and color rules.
    pub visible_bytes: u64,
    pub direct_import: bool,
    pub gpu_copy: bool,
    pub relay: bool,
}

impl WindowSource {
    fn same_device(&self, gpu: GpuId, generation: u64) -> Result<bool, &'static str> {
        if self.gpu != gpu {
            return Ok(false);
        }
        if self.gpu_generation != generation {
            return Err("stale_window_generation");
        }
        Ok(true)
    }

    fn copies_to(
        &self,
        target_gpu: GpuId,
        target_generation: u64,
    ) -> Result<(u32, u64, u64), &'static str> {
        if self.same_device(target_gpu, target_generation)? {
            return Ok((0, 0, 0));
        }
        if self.direct_import {
            return Ok((0, 0, 1));
        }
        if self.gpu_copy {
            return Ok((1, self.visible_bytes, 1));
        }
        if self.relay {
            return Ok((2, self.visible_bytes.saturating_mul(2), 2));
        }
        Err("source_unreadable")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffSupport {
    pub direct_import: bool,
    pub gpu_copy: bool,
    pub relay: bool,
}

impl HandoffSupport {
    fn copies(&self) -> Option<(u32, u32)> {
        if self.direct_import {
            Some((0, 0))
        } else if self.gpu_copy {
            Some((1, 1))
        } else if self.relay {
            Some((2, 2))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorSupport {
    pub other_output: OutputId,
    pub transform_equivalent: bool,
    pub color_equivalent: bool,
    pub occlusion_equivalent: bool,
    pub import_sync_equivalent: bool,
}

impl MirrorSupport {
    pub fn equivalent(&self) -> bool {
        self.transform_equivalent
            && self.color_equivalent
            && self.occlusion_equivalent
            && self.import_sync_equivalent
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRequest {
    pub output: OutputId,
    pub target_gpu: GpuId,
    pub target_gpu_generation: u64,
    pub composition_gpu: GpuId,
    pub composition_generation: u64,
    pub mirror: Option<MirrorSupport>,
    pub final_frame: HandoffSupport,
    pub full_frame_bytes: u64,
    pub sync_latency_ns: u64,
    pub windows: Vec<WindowSource>,
    pub hardware_available: bool,
    pub software_proven: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCost {
    pub path: OutputPath,
    /// Payload moved across every counted segment (a relay contributes both).
    pub transfer_bytes: u64,
    pub explicit_copies: u32,
    pub relay_segments: u32,
    pub sync_latency_ns: u64,
    /// Mirror keeps a separate read ticket on each output.
    pub read_tickets: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSelection {
    pub selected: Option<OutputPath>,
    pub cost: Option<PathCost>,
    pub candidates: Vec<PathCost>,
    pub software_fallback: bool,
    pub rejected: Vec<(OutputPath, &'static str)>,
}

fn window_imports(
    windows: &[WindowSource],
    gpu: GpuId,
    generation: u64,
) -> Result<(u32, u64, u64, u64), &'static str> {
    let mut copies = 0u32;
    let mut bytes = 0u64;
    let mut latency = 0u64;
    let mut relay_segments = 0u64;
    for window in windows {
        let (c, b, l) = window.copies_to(gpu, generation)?;
        copies += c;
        bytes = bytes.saturating_add(b);
        latency += l;
        if c == 2 {
            relay_segments += 2;
        }
    }
    Ok((copies, bytes, latency, relay_segments))
}

pub fn select_output_path(request: &PathRequest) -> PathSelection {
    let mut candidates = Vec::new();
    let mut rejected = Vec::new();

    if !request.hardware_available {
        if request.software_proven {
            return PathSelection {
                selected: None,
                cost: None,
                candidates,
                software_fallback: true,
                rejected: vec![(
                    OutputPath::SameGpuMultiContext,
                    "hardware_unavailable_software_tier",
                )],
            };
        }
        return PathSelection {
            selected: None,
            cost: None,
            candidates,
            software_fallback: false,
            rejected: vec![(OutputPath::SameGpuMultiContext, "no_qualified_target")],
        };
    }

    let sync = request.sync_latency_ns;

    // Mirror is a layout property: when both ends are equivalent and the
    // target can read every source, the shared product wins with two readers.
    if let Some(mirror) = &request.mirror {
        if mirror.equivalent() {
            match window_imports(
                &request.windows,
                request.target_gpu,
                request.target_gpu_generation,
            ) {
                Ok((copies, bytes, hops, relay)) => {
                    let handoff = if request.composition_gpu == request.target_gpu {
                        Some((0u32, 0u64, 0u64))
                    } else {
                        request.final_frame.copies().map(|(c, h)| {
                            (
                                c,
                                request.full_frame_bytes.saturating_mul(u64::from(c)),
                                u64::from(h),
                            )
                        })
                    };
                    if let Some((h_copies, h_bytes, h_hops)) = handoff {
                        let cost = PathCost {
                            path: OutputPath::Mirror,
                            transfer_bytes: bytes.saturating_add(h_bytes),
                            explicit_copies: copies + h_copies,
                            relay_segments: relay as u32 + if h_copies == 2 { 2 } else { 0 },
                            sync_latency_ns: sync.saturating_mul(hops + h_hops),
                            read_tickets: 2,
                        };
                        candidates.push(cost);
                    } else {
                        rejected.push((OutputPath::Mirror, "final_frame_handoff_unavailable"));
                    }
                }
                Err(reason) => rejected.push((OutputPath::Mirror, reason)),
            }
        } else {
            rejected.push((OutputPath::Mirror, "mirror_endpoints_not_equivalent"));
        }
    } else {
        rejected.push((OutputPath::Mirror, "not_a_mirror_output"));
    }

    // Path 1: every window already lives on the target composition card.
    if request.composition_gpu == request.target_gpu {
        match window_imports(
            &request.windows,
            request.target_gpu,
            request.target_gpu_generation,
        ) {
            Ok((copies, bytes, _hops, relay)) if copies == 0 && bytes == 0 => {
                let local_gpu_ok = request.windows.iter().all(|w| {
                    w.gpu == request.target_gpu && w.gpu_generation == request.target_gpu_generation
                }) && request.windows.iter().all(|w| {
                    w.same_device(request.target_gpu, request.target_gpu_generation)
                        .unwrap_or(false)
                });
                if local_gpu_ok {
                    candidates.push(PathCost {
                        path: OutputPath::SameGpuMultiContext,
                        transfer_bytes: 0,
                        explicit_copies: 0,
                        relay_segments: relay as u32,
                        sync_latency_ns: 0,
                        read_tickets: 1,
                    });
                } else {
                    rejected.push((OutputPath::SameGpuMultiContext, "source_not_on_target_gpu"));
                }
            }
            Ok(_) => rejected.push((OutputPath::SameGpuMultiContext, "source_not_on_target_gpu")),
            Err(reason) => rejected.push((OutputPath::SameGpuMultiContext, reason)),
        }
    } else {
        rejected.push((
            OutputPath::SameGpuMultiContext,
            "composition_device_differs",
        ));
    }

    // Path 2: one card composes and hands the final frame to the target card.
    if request.composition_gpu != request.target_gpu {
        match window_imports(
            &request.windows,
            request.composition_gpu,
            request.composition_generation,
        ) {
            Ok((w_copies, w_bytes, w_hops, w_relay)) => {
                if let Some((h_copies, h_hops)) = request.final_frame.copies() {
                    let h_bytes = match h_copies {
                        0 => 0,
                        1 => request.full_frame_bytes,
                        _ => request.full_frame_bytes.saturating_mul(2),
                    };
                    candidates.push(PathCost {
                        path: OutputPath::FinalFrameHandoff,
                        transfer_bytes: w_bytes.saturating_add(h_bytes),
                        explicit_copies: w_copies + h_copies,
                        relay_segments: w_relay as u32 + if h_copies == 2 { 2 } else { 0 },
                        sync_latency_ns: sync.saturating_mul(w_hops + u64::from(h_hops)),
                        read_tickets: 1,
                    });
                } else {
                    rejected.push((
                        OutputPath::FinalFrameHandoff,
                        "final_frame_handoff_unavailable",
                    ));
                }
            }
            Err(reason) => rejected.push((OutputPath::FinalFrameHandoff, reason)),
        }
    } else {
        rejected.push((
            OutputPath::FinalFrameHandoff,
            "composition_device_is_target",
        ));
    }

    // Path 3: import or copy each window to the target card and compose there.
    match window_imports(
        &request.windows,
        request.target_gpu,
        request.target_gpu_generation,
    ) {
        Ok((copies, bytes, hops, relay)) => {
            candidates.push(PathCost {
                path: OutputPath::PerWindowImport,
                transfer_bytes: bytes,
                explicit_copies: copies,
                relay_segments: relay as u32,
                sync_latency_ns: sync.saturating_mul(hops),
                read_tickets: 1,
            });
        }
        Err(reason) => rejected.push((OutputPath::PerWindowImport, reason)),
    }

    candidates.sort_by_key(|cost| {
        let rank = match cost.path {
            OutputPath::Mirror => 0,
            OutputPath::SameGpuMultiContext => 1,
            OutputPath::FinalFrameHandoff => 2,
            OutputPath::PerWindowImport => 3,
        };
        (
            cost.explicit_copies,
            cost.transfer_bytes,
            cost.sync_latency_ns,
            rank,
        )
    });
    let cost = candidates.first().cloned();
    PathSelection {
        selected: cost.as_ref().map(|cost| cost.path),
        cost,
        candidates,
        software_fallback: false,
        rejected,
    }
}

/// Per-output preparation budget: at most one prepared candidate and one
/// executing plus one pending frame; old-generation unsettled storage counts
/// against the same limit and is never evicted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OutputPreparationBudget {
    pub limit: u32,
    pub prepared: Option<u64>,
    pub executing: Option<u64>,
    pub pending: Option<u64>,
    pub old_unsettled_storage: u32,
    pub unsettled_read_tickets: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareAdmission {
    Prepared { withdrew_candidate: bool },
    Rejected { reason: &'static str },
}

impl OutputPreparationBudget {
    pub fn new(limit: u32) -> Self {
        OutputPreparationBudget {
            limit,
            ..OutputPreparationBudget::default()
        }
    }

    pub fn prepare(&mut self, frame: u64) -> PrepareAdmission {
        if self.limit == 0 {
            return PrepareAdmission::Rejected {
                reason: "no_budget",
            };
        }
        let used = self.old_unsettled_storage + self.prepared.is_some() as u32;
        if used >= self.limit {
            if self.prepared.take().is_some() {
                self.prepared = Some(frame);
                return PrepareAdmission::Prepared {
                    withdrew_candidate: true,
                };
            }
            return PrepareAdmission::Rejected {
                reason: "unsettled_storage_at_limit",
            };
        }
        self.prepared = Some(frame);
        PrepareAdmission::Prepared {
            withdrew_candidate: false,
        }
    }

    /// Timeout, exit, another output flip or a new first frame cannot release
    /// unsettled old storage; only its own settlement or an isolation proof does.
    pub fn settle_old_storage(&mut self, settled: bool) -> bool {
        if !settled {
            return false;
        }
        self.old_unsettled_storage = self.old_unsettled_storage.saturating_sub(1);
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchState {
    SourceActive,
    Probe,
    Prepare,
    CloseOldRoad,
    TargetSafe,
    TargetFirstFrame,
    TargetActive,
    RecoverOrIsolate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    DifferentLogin,
    StaleRequest,
    NoConsent,
    Unauthorized,
    NoRescue,
    TargetNotGranted,
    Busy,
    TargetPixelsRead,
    ProbeUnsupported,
    PrepareNotAuthorized,
    TaskNotBound,
    TaskNotTicketed,
    WorkerNotLimited,
    ContextNotPrepared,
    PoolNotPrepared,
    StaticResourcesNotPrepared,
    FullFrameNotValidated,
    FallbackNotValidated,
    TrialNotIsolated,
    OrdinaryPixelsInTrial,
    TargetInputInTrial,
    TestImageMissing,
    BindingsNotRechecked,
    OldDirectScanOpen,
    OldPlaneOpen,
    NewReadsOpen,
    NewFramesOpen,
    InputNotSealed,
    CaptureOpen,
    RemoteOpen,
    OldInputNotCleared,
    WriteGateNotClosed,
    OldPlanesNotSafe,
    UnknownWriteResult,
    TrustedFrameMissing,
    TestOnlyNotQualification,
    ImportSuccessNotQualification,
    FeedbackDoneNotQualification,
    TargetAuthorityStale,
    TargetGenerationStale,
    NotOrdinaryFrame,
    NotFullFrame,
    NotActuallyFlipped,
    HitRevisionMismatch,
    LayoutRevisionMismatch,
    AttachUnlockMismatch,
    GroupIncomplete,
    OrdinaryGateClosed,
    RecoveryNotProven,
    OldOperationCannotResume,
    OldGenerationRefusesWork,
    ReusesOldReceipt,
    DrainNotComplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchError {
    WrongState {
        expected: SwitchState,
        actual: SwitchState,
    },
    Rejected {
        stage: SwitchState,
        reason: RejectReason,
    },
    DeadlineExpired {
        stage: SwitchState,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchRequest {
    pub domain: DomainId,
    pub seat: SeatId,
    pub source_output: OutputId,
    pub target_output: OutputId,
    pub source_gpu: GpuId,
    pub target_gpu: GpuId,
    pub source_gpu_generation: u64,
    pub target_gpu_generation: u64,
    pub source_output_generation: u64,
    pub target_output_generation: u64,
    pub request_revision: u64,
    pub layout_revision: u64,
    pub authority_generation: u64,
    pub renderer_generation: u64,
    pub executor_generation: u64,
    pub required_consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProbeEvidence {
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrialPresentation {
    pub separately_approved_target: bool,
    pub trusted_underlay_only: bool,
    pub test_image_only: bool,
    pub ordinary_pixels: bool,
    pub target_input_opened: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrepareEvidence {
    pub prepare_scope_authorized: bool,
    pub task_bound: bool,
    pub task_ticket_issued: bool,
    pub worker_limited_view: bool,
    pub context_prepared: bool,
    pub pool_prepared: bool,
    pub static_resources_prepared: bool,
    pub full_frame_validated: bool,
    pub fallback_validated: bool,
    /// Qualification evidence only; never advances to target safe.
    pub test_only_success: bool,
    pub trial_presentation: Option<TrialPresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloseOldRoadEvidence {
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetSafeEvidence {
    pub target_authorization_current: bool,
    pub target_output_generation_current: bool,
    pub trusted_safety_frame_presented: bool,
    pub test_only_success: bool,
    pub import_success: bool,
    pub feedback_done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetFirstFrameEvidence {
    pub ordinary_full_frame: bool,
    pub actually_flipped: bool,
    pub full_frame: bool,
    pub hit_revision_matches: bool,
    pub layout_revision_matches: bool,
    pub attach_unlock_matches: bool,
    pub target_authorization_current: bool,
    pub target_output_generation_current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrainEvidence {
    pub old_generation_refuses_work: bool,
    pub readers_reconciled: bool,
    pub old_storage_settled_or_isolated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRoute {
    TrustedSafetyUnderlay,
    ApprovedFallback,
    IndependentRescue,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecoveryEvidence {
    pub current_permission: bool,
    pub new_route: bool,
    pub physical_safety: bool,
    pub full_new_frame: bool,
    pub test_only_success: bool,
    pub import_success: bool,
    pub feedback_done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchMachine {
    pub operation: OperationRef,
    pub request: SwitchRequest,
    state: SwitchState,
    test_only_evidence: bool,
    import_success_evidence: bool,
    feedback_done_evidence: bool,
    target_view_published: bool,
    target_trusted_input_open: bool,
    target_ordinary_input_open: bool,
    target_ordinary_trial_open: bool,
    ordinary_trial_deadline_ns: Option<u64>,
    candidate_torn_down: bool,
    old_road_ticket_settled: bool,
    source_continues: bool,
    draining: bool,
    drained: bool,
    retention_confirmed: bool,
    preference_updated: bool,
    isolated: bool,
}

impl SwitchMachine {
    pub fn begin(issuer: &mut OperationIssuer, request: SwitchRequest) -> Self {
        SwitchMachine {
            operation: issuer.issue(),
            request,
            state: SwitchState::SourceActive,
            test_only_evidence: false,
            import_success_evidence: false,
            feedback_done_evidence: false,
            target_view_published: false,
            target_trusted_input_open: false,
            target_ordinary_input_open: false,
            target_ordinary_trial_open: false,
            ordinary_trial_deadline_ns: None,
            candidate_torn_down: false,
            old_road_ticket_settled: false,
            source_continues: false,
            draining: false,
            drained: false,
            retention_confirmed: false,
            preference_updated: false,
            isolated: false,
        }
    }

    pub fn state(&self) -> SwitchState {
        self.state
    }

    pub fn test_only_evidence(&self) -> bool {
        self.test_only_evidence
    }

    pub fn candidate_torn_down(&self) -> bool {
        self.candidate_torn_down
    }

    pub fn old_road_ticket_settled(&self) -> bool {
        self.old_road_ticket_settled
    }

    pub fn source_continues(&self) -> bool {
        self.source_continues
    }

    pub fn target_view_published(&self) -> bool {
        self.target_view_published
    }

    pub fn target_trusted_input_open(&self) -> bool {
        self.target_trusted_input_open
    }

    pub fn target_ordinary_input_open(&self) -> bool {
        self.target_ordinary_input_open
    }

    pub fn target_ordinary_trial_open(&self) -> bool {
        self.target_ordinary_trial_open
    }

    pub fn retention_confirmed(&self) -> bool {
        self.retention_confirmed
    }

    pub fn preference_updated(&self) -> bool {
        self.preference_updated
    }

    pub fn draining(&self) -> bool {
        self.draining
    }

    pub fn drained(&self) -> bool {
        self.drained
    }

    pub fn isolated(&self) -> bool {
        self.isolated
    }

    fn expect(&self, expected: SwitchState) -> Result<(), SwitchError> {
        if self.state != expected {
            return Err(SwitchError::WrongState {
                expected,
                actual: self.state,
            });
        }
        Ok(())
    }

    fn reject(&self, stage: SwitchState, reason: RejectReason) -> SwitchError {
        SwitchError::Rejected { stage, reason }
    }

    fn isolate(&mut self) {
        self.state = SwitchState::RecoverOrIsolate;
        self.isolated = true;
        self.target_ordinary_input_open = false;
        self.target_ordinary_trial_open = false;
        self.target_trusted_input_open = false;
        self.target_view_published = false;
    }

    pub fn probe(
        &mut self,
        clock: StageClock,
        evidence: &ProbeEvidence,
    ) -> Result<SwitchState, SwitchError> {
        self.expect(SwitchState::SourceActive)?;
        if clock.expired() {
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::Probe,
            });
        }
        let checks = [
            (evidence.same_live_login, RejectReason::DifferentLogin),
            (
                evidence.request_revision_current,
                RejectReason::StaleRequest,
            ),
            (
                !self.request.required_consent || evidence.consent_granted,
                RejectReason::NoConsent,
            ),
            (evidence.device_permission, RejectReason::Unauthorized),
            (evidence.rescue_available, RejectReason::NoRescue),
            (evidence.target_fd_granted, RejectReason::TargetNotGranted),
            (!evidence.target_busy, RejectReason::Busy),
            (
                !evidence.target_pixels_accessed,
                RejectReason::TargetPixelsRead,
            ),
            (evidence.target_topology_ok, RejectReason::ProbeUnsupported),
            (evidence.target_color_ok, RejectReason::ProbeUnsupported),
            (evidence.target_sync_ok, RejectReason::ProbeUnsupported),
            (evidence.target_compat_ok, RejectReason::ProbeUnsupported),
            (evidence.target_kms_plane_ok, RejectReason::ProbeUnsupported),
            (
                evidence.target_trusted_underlay_ok,
                RejectReason::ProbeUnsupported,
            ),
        ];
        if let Some((_, reason)) = checks.iter().find(|(ok, _)| !*ok) {
            return Err(self.reject(SwitchState::Probe, *reason));
        }
        self.state = SwitchState::Probe;
        Ok(self.state)
    }

    pub fn abort_prepare(&mut self, reason: RejectReason) -> Result<SwitchState, SwitchError> {
        match self.state {
            SwitchState::Probe | SwitchState::Prepare => {
                self.candidate_torn_down = true;
                self.old_road_ticket_settled = true;
                self.source_continues = true;
                self.state = SwitchState::SourceActive;
                let _ = reason;
                Ok(self.state)
            }
            _ => Err(SwitchError::WrongState {
                expected: SwitchState::Prepare,
                actual: self.state,
            }),
        }
    }

    pub fn prepare(
        &mut self,
        clock: StageClock,
        evidence: &PrepareEvidence,
    ) -> Result<SwitchState, SwitchError> {
        self.expect(SwitchState::Probe)?;
        if clock.expired() {
            self.abort_prepare(RejectReason::PrepareNotAuthorized)?;
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::Prepare,
            });
        }
        let checks = [
            (
                evidence.prepare_scope_authorized,
                RejectReason::PrepareNotAuthorized,
            ),
            (evidence.task_bound, RejectReason::TaskNotBound),
            (evidence.task_ticket_issued, RejectReason::TaskNotTicketed),
            (evidence.worker_limited_view, RejectReason::WorkerNotLimited),
            (evidence.context_prepared, RejectReason::ContextNotPrepared),
            (evidence.pool_prepared, RejectReason::PoolNotPrepared),
            (
                evidence.static_resources_prepared,
                RejectReason::StaticResourcesNotPrepared,
            ),
            (
                evidence.full_frame_validated,
                RejectReason::FullFrameNotValidated,
            ),
            (
                evidence.fallback_validated,
                RejectReason::FallbackNotValidated,
            ),
        ];
        if let Some((_, reason)) = checks.iter().find(|(ok, _)| !*ok) {
            self.abort_prepare(*reason)?;
            return Err(self.reject(SwitchState::Prepare, *reason));
        }
        if let Some(trial) = &evidence.trial_presentation {
            let trial_checks = [
                (
                    trial.separately_approved_target,
                    RejectReason::TrialNotIsolated,
                ),
                (
                    trial.trusted_underlay_only && trial.test_image_only,
                    RejectReason::TestImageMissing,
                ),
                (!trial.ordinary_pixels, RejectReason::OrdinaryPixelsInTrial),
                (!trial.target_input_opened, RejectReason::TargetInputInTrial),
            ];
            if let Some((_, reason)) = trial_checks.iter().find(|(ok, _)| !*ok) {
                self.abort_prepare(*reason)?;
                return Err(self.reject(SwitchState::Prepare, *reason));
            }
        }
        self.test_only_evidence = evidence.test_only_success;
        self.state = SwitchState::Prepare;
        Ok(self.state)
    }

    pub fn close_old_road(
        &mut self,
        clock: StageClock,
        evidence: &CloseOldRoadEvidence,
    ) -> Result<SwitchState, SwitchError> {
        self.expect(SwitchState::Prepare)?;
        if clock.expired() {
            self.isolate();
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::CloseOldRoad,
            });
        }
        if evidence.write_result_unknown {
            self.isolate();
            return Err(self.reject(SwitchState::CloseOldRoad, RejectReason::UnknownWriteResult));
        }
        let checks = [
            (
                evidence.bindings_rechecked,
                RejectReason::BindingsNotRechecked,
            ),
            (
                evidence.old_direct_scan_closed,
                RejectReason::OldDirectScanOpen,
            ),
            (evidence.old_plane_entry_closed, RejectReason::OldPlaneOpen),
            (evidence.new_reads_stopped, RejectReason::NewReadsOpen),
            (
                evidence.new_ordinary_frames_stopped,
                RejectReason::NewFramesOpen,
            ),
            (evidence.input_sealed, RejectReason::InputNotSealed),
            (evidence.capture_stopped, RejectReason::CaptureOpen),
            (evidence.remote_egress_stopped, RejectReason::RemoteOpen),
            (
                evidence.old_input_state_cleared,
                RejectReason::OldInputNotCleared,
            ),
            (
                evidence.write_gate_closed_proven,
                RejectReason::WriteGateNotClosed,
            ),
            (
                evidence.old_planes_safe_proven,
                RejectReason::OldPlanesNotSafe,
            ),
        ];
        if let Some((_, reason)) = checks.iter().find(|(ok, _)| !*ok) {
            self.isolate();
            return Err(self.reject(SwitchState::CloseOldRoad, *reason));
        }
        self.state = SwitchState::CloseOldRoad;
        Ok(self.state)
    }

    pub fn reach_target_safe(
        &mut self,
        clock: StageClock,
        evidence: &TargetSafeEvidence,
    ) -> Result<SwitchState, SwitchError> {
        self.expect(SwitchState::CloseOldRoad)?;
        self.import_success_evidence = evidence.import_success;
        self.feedback_done_evidence = evidence.feedback_done;
        if clock.expired() {
            self.isolate();
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::TargetSafe,
            });
        }
        if !evidence.target_authorization_current {
            self.isolate();
            return Err(self.reject(SwitchState::TargetSafe, RejectReason::TargetAuthorityStale));
        }
        if !evidence.target_output_generation_current {
            self.isolate();
            return Err(self.reject(SwitchState::TargetSafe, RejectReason::TargetGenerationStale));
        }
        if !evidence.trusted_safety_frame_presented {
            self.isolate();
            let reason = if evidence.test_only_success {
                RejectReason::TestOnlyNotQualification
            } else if evidence.import_success {
                RejectReason::ImportSuccessNotQualification
            } else if evidence.feedback_done {
                RejectReason::FeedbackDoneNotQualification
            } else {
                RejectReason::TrustedFrameMissing
            };
            return Err(self.reject(SwitchState::TargetSafe, reason));
        }
        self.state = SwitchState::TargetSafe;
        self.target_view_published = true;
        self.target_trusted_input_open = true;
        self.target_ordinary_input_open = false;
        Ok(self.state)
    }

    /// Host may publish new target feedback once target safe is reached, even
    /// before the first ordinary frame is flipped.
    pub fn publish_target_feedback(&self) -> Result<(), SwitchError> {
        if matches!(
            self.state,
            SwitchState::TargetSafe | SwitchState::TargetFirstFrame | SwitchState::TargetActive
        ) {
            Ok(())
        } else {
            Err(self.reject(SwitchState::TargetSafe, RejectReason::OrdinaryGateClosed))
        }
    }

    pub fn present_target_first_frame(
        &mut self,
        clock: StageClock,
        evidence: &TargetFirstFrameEvidence,
    ) -> Result<SwitchState, SwitchError> {
        self.expect(SwitchState::TargetSafe)?;
        if clock.expired() {
            self.isolate();
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::TargetFirstFrame,
            });
        }
        let checks = [
            (
                evidence.target_authorization_current,
                RejectReason::TargetAuthorityStale,
            ),
            (
                evidence.target_output_generation_current,
                RejectReason::TargetGenerationStale,
            ),
            (evidence.ordinary_full_frame, RejectReason::NotOrdinaryFrame),
            (evidence.full_frame, RejectReason::NotFullFrame),
            (evidence.actually_flipped, RejectReason::NotActuallyFlipped),
            (
                evidence.hit_revision_matches,
                RejectReason::HitRevisionMismatch,
            ),
            (
                evidence.layout_revision_matches,
                RejectReason::LayoutRevisionMismatch,
            ),
            (
                evidence.attach_unlock_matches,
                RejectReason::AttachUnlockMismatch,
            ),
        ];
        if let Some((_, reason)) = checks.iter().find(|(ok, _)| !*ok) {
            self.isolate();
            return Err(self.reject(SwitchState::TargetFirstFrame, *reason));
        }
        self.state = SwitchState::TargetFirstFrame;
        Ok(self.state)
    }

    pub fn open_ordinary_trial(
        &mut self,
        clock: StageClock,
        whole_group_satisfied: bool,
    ) -> Result<SwitchState, SwitchError> {
        self.expect(SwitchState::TargetFirstFrame)?;
        if clock.expired() {
            self.isolate();
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::TargetActive,
            });
        }
        if !whole_group_satisfied {
            return Err(self.reject(SwitchState::TargetActive, RejectReason::GroupIncomplete));
        }
        self.state = SwitchState::TargetActive;
        self.target_ordinary_trial_open = true;
        self.target_ordinary_input_open = true;
        self.ordinary_trial_deadline_ns = Some(clock.deadline_ns);
        Ok(self.state)
    }

    /// Group trial success is not user confirmation; only this updates the
    /// stored preference.
    pub fn confirm_retention(&mut self, clock: StageClock) -> Result<(), SwitchError> {
        self.expect(SwitchState::TargetActive)?;
        if clock.expired()
            || self
                .ordinary_trial_deadline_ns
                .is_some_and(|deadline| clock.now_ns > deadline)
        {
            self.isolate();
            return Err(SwitchError::DeadlineExpired {
                stage: SwitchState::TargetActive,
            });
        }
        self.retention_confirmed = true;
        self.preference_updated = true;
        Ok(())
    }

    pub fn begin_drain(&mut self) -> Result<(), SwitchError> {
        self.expect(SwitchState::TargetActive)?;
        self.draining = true;
        Ok(())
    }

    pub fn finish_drain(&mut self, evidence: &DrainEvidence) -> Result<(), SwitchError> {
        if !self.draining {
            return Err(self.reject(SwitchState::TargetActive, RejectReason::DrainNotComplete));
        }
        if !evidence.old_generation_refuses_work {
            return Err(self.reject(
                SwitchState::TargetActive,
                RejectReason::OldGenerationRefusesWork,
            ));
        }
        if !evidence.readers_reconciled || !evidence.old_storage_settled_or_isolated {
            return Err(self.reject(SwitchState::TargetActive, RejectReason::DrainNotComplete));
        }
        self.drained = true;
        Ok(())
    }

    pub fn re_register_old_storage(
        &self,
        current_permission: bool,
        new_read_ticket: bool,
        operation_receipt: OperationRef,
    ) -> Result<(), SwitchError> {
        if operation_receipt != self.operation {
            return Err(self.reject(SwitchState::TargetActive, RejectReason::ReusesOldReceipt));
        }
        if !current_permission || !new_read_ticket {
            return Err(self.reject(
                SwitchState::TargetActive,
                RejectReason::OldGenerationRefusesWork,
            ));
        }
        Ok(())
    }

    pub fn accept_recovery_route(
        &mut self,
        route: RecoveryRoute,
        proven: bool,
    ) -> Result<RecoveryRoute, SwitchError> {
        if !matches!(
            self.state,
            SwitchState::CloseOldRoad
                | SwitchState::TargetSafe
                | SwitchState::TargetFirstFrame
                | SwitchState::TargetActive
                | SwitchState::RecoverOrIsolate
        ) {
            return Err(SwitchError::WrongState {
                expected: SwitchState::CloseOldRoad,
                actual: self.state,
            });
        }
        self.isolate();
        if !proven {
            return Err(self.reject(
                SwitchState::RecoverOrIsolate,
                RejectReason::RecoveryNotProven,
            ));
        }
        Ok(route)
    }

    pub fn restart_old_seat_as_new_operation(
        &self,
        issuer: &mut OperationIssuer,
        evidence: &RecoveryEvidence,
    ) -> Result<SwitchMachine, SwitchError> {
        if self.state != SwitchState::RecoverOrIsolate {
            return Err(SwitchError::WrongState {
                expected: SwitchState::RecoverOrIsolate,
                actual: self.state,
            });
        }
        let qualified = evidence.current_permission
            && evidence.new_route
            && evidence.physical_safety
            && evidence.full_new_frame;
        if !qualified {
            let reason = if evidence.test_only_success {
                RejectReason::TestOnlyNotQualification
            } else if evidence.import_success {
                RejectReason::ImportSuccessNotQualification
            } else if evidence.feedback_done {
                RejectReason::FeedbackDoneNotQualification
            } else {
                RejectReason::RecoveryNotProven
            };
            return Err(self.reject(SwitchState::RecoverOrIsolate, reason));
        }
        let mut request = self.request.clone();
        request.request_revision += 1;
        request.authority_generation += 1;
        request.source_output_generation += 1;
        request.target_output_generation += 1;
        Ok(SwitchMachine::begin(issuer, request))
    }

    pub fn old_device_accepts_new_work(&self) -> bool {
        matches!(
            self.state,
            SwitchState::SourceActive | SwitchState::Probe | SwitchState::Prepare
        )
    }

    pub fn non_plan_trigger(&mut self, trigger: &NonPlanTrigger) -> NonPlanOutcome {
        match trigger {
            NonPlanTrigger::ConnectorUnplug {
                output,
                stop_scan_proven,
            } => {
                let affected =
                    *output == self.request.source_output || *output == self.request.target_output;
                if !affected {
                    return NonPlanOutcome::unaffected();
                }
                self.isolate();
                NonPlanOutcome {
                    invalidated_outputs: vec![*output],
                    invalidated_layout: true,
                    write_gate_invalidated: true,
                    input_sealed: true,
                    ordinary_input_open: false,
                    stop_scan_proven: *stop_scan_proven,
                    isolated_seats: if *stop_scan_proven {
                        Vec::new()
                    } else {
                        vec![self.request.seat]
                    },
                    scope_isolated: !*stop_scan_proven,
                    replug_probes_new_generation: true,
                    auto_switch: false,
                    ..NonPlanOutcome::unaffected()
                }
            }
            NonPlanTrigger::GpuGone {
                gpu,
                stop_scan_proven,
            }
            | NonPlanTrigger::ForcedRevoke {
                gpu,
                stop_scan_proven,
            } => {
                let affected = *gpu == self.request.source_gpu || *gpu == self.request.target_gpu;
                if !affected {
                    return NonPlanOutcome::unaffected();
                }
                self.isolate();
                NonPlanOutcome {
                    invalidated_outputs: vec![
                        self.request.source_output,
                        self.request.target_output,
                    ],
                    invalidated_layout: true,
                    write_gate_invalidated: true,
                    input_sealed: true,
                    ordinary_input_open: false,
                    stop_scan_proven: *stop_scan_proven,
                    isolated_seats: if *stop_scan_proven {
                        Vec::new()
                    } else {
                        vec![self.request.seat]
                    },
                    scope_isolated: !*stop_scan_proven,
                    replug_probes_new_generation: true,
                    auto_switch: false,
                    ..NonPlanOutcome::unaffected()
                }
            }
            NonPlanTrigger::GpuReset {
                gpu,
                shared_fault,
                shared_fault_independence_proven,
                related_seats,
            } => {
                let affected = *gpu == self.request.source_gpu || *gpu == self.request.target_gpu;
                if !affected {
                    return NonPlanOutcome::unaffected();
                }
                self.isolate();
                let isolate_shared = *shared_fault && !*shared_fault_independence_proven;
                NonPlanOutcome {
                    invalidated_outputs: vec![
                        self.request.source_output,
                        self.request.target_output,
                    ],
                    invalidated_layout: true,
                    write_gate_invalidated: true,
                    input_sealed: true,
                    ordinary_input_open: false,
                    isolated_seats: if isolate_shared {
                        related_seats.clone()
                    } else {
                        Vec::new()
                    },
                    scope_isolated: isolate_shared,
                    generation_bump: Some(GenerationBump {
                        device: 1,
                        context: 1,
                        queue: 1,
                        resource: 1,
                        capability: 1,
                    }),
                    safety_underlay_reproval_required: true,
                    full_frame_reproval_required: true,
                    ..NonPlanOutcome::unaffected()
                }
            }
            NonPlanTrigger::WorkerCrash {
                gpu,
                host_alive,
                audience_continuous,
                authorization_continuous,
                scan_continuous,
                trusted_replacement_required,
            } => {
                let affected = *gpu == self.request.source_gpu || *gpu == self.request.target_gpu;
                if !affected {
                    return NonPlanOutcome::unaffected();
                }
                self.isolate();
                let can_keep = *host_alive
                    && *audience_continuous
                    && *authorization_continuous
                    && *scan_continuous
                    && !*trusted_replacement_required;
                NonPlanOutcome {
                    invalidated_outputs: Vec::new(),
                    invalidated_layout: false,
                    write_gate_invalidated: false,
                    input_sealed: true,
                    ordinary_input_open: false,
                    isolated_seats: if *host_alive {
                        Vec::new()
                    } else {
                        vec![self.request.seat]
                    },
                    scope_isolated: !*host_alive,
                    rebuilt_instance: *host_alive,
                    replay_full_projection: *host_alive,
                    re_grant_import_required: *host_alive,
                    last_frame_kept: can_keep,
                    ..NonPlanOutcome::unaffected()
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationBump {
    pub device: u64,
    pub context: u64,
    pub queue: u64,
    pub resource: u64,
    pub capability: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonPlanTrigger {
    ConnectorUnplug {
        output: OutputId,
        stop_scan_proven: bool,
    },
    GpuGone {
        gpu: GpuId,
        stop_scan_proven: bool,
    },
    ForcedRevoke {
        gpu: GpuId,
        stop_scan_proven: bool,
    },
    GpuReset {
        gpu: GpuId,
        shared_fault: bool,
        shared_fault_independence_proven: bool,
        related_seats: Vec<SeatId>,
    },
    WorkerCrash {
        gpu: GpuId,
        host_alive: bool,
        audience_continuous: bool,
        authorization_continuous: bool,
        scan_continuous: bool,
        trusted_replacement_required: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonPlanOutcome {
    pub invalidated_outputs: Vec<OutputId>,
    pub invalidated_layout: bool,
    pub write_gate_invalidated: bool,
    pub input_sealed: bool,
    pub ordinary_input_open: bool,
    pub stop_scan_proven: bool,
    pub isolated_seats: Vec<SeatId>,
    pub scope_isolated: bool,
    pub replug_probes_new_generation: bool,
    pub auto_switch: bool,
    pub rebuilt_instance: bool,
    pub replay_full_projection: bool,
    pub re_grant_import_required: bool,
    pub last_frame_kept: bool,
    pub generation_bump: Option<GenerationBump>,
    pub safety_underlay_reproval_required: bool,
    pub full_frame_reproval_required: bool,
}

impl NonPlanOutcome {
    pub fn unaffected() -> Self {
        NonPlanOutcome {
            invalidated_outputs: Vec::new(),
            invalidated_layout: false,
            write_gate_invalidated: false,
            input_sealed: false,
            ordinary_input_open: false,
            stop_scan_proven: false,
            isolated_seats: Vec::new(),
            scope_isolated: false,
            replug_probes_new_generation: false,
            auto_switch: false,
            rebuilt_instance: false,
            replay_full_projection: false,
            re_grant_import_required: false,
            last_frame_kept: false,
            generation_bump: None,
            safety_underlay_reproval_required: false,
            full_frame_reproval_required: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackVersion {
    V4,
    V5,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModifierKind {
    Explicit(u64),
    Implicit(u64),
    Invalid,
}

pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatModifier {
    pub fourcc: u32,
    pub modifier: u64,
    pub kind: ModifierKind,
}

impl FormatModifier {
    pub fn explicit(fourcc: u32, modifier: u64) -> Self {
        FormatModifier {
            fourcc,
            modifier,
            kind: ModifierKind::Explicit(modifier),
        }
    }

    pub fn implicit(fourcc: u32, modifier: u64) -> Self {
        FormatModifier {
            fourcc,
            modifier,
            kind: ModifierKind::Implicit(modifier),
        }
    }

    pub fn invalid(fourcc: u32) -> Self {
        FormatModifier {
            fourcc,
            modifier: 0,
            kind: ModifierKind::Invalid,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrancheFlags {
    pub scanout: bool,
    pub sampling: bool,
}

impl TrancheFlags {
    pub fn is_zero(self) -> bool {
        !self.scanout && !self.sampling
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tranche {
    pub target_device: GpuId,
    pub flags: TrancheFlags,
    pub formats: Vec<FormatModifier>,
    /// The main device (or proven sampling/relay reader for v6) can read these
    /// advertised formats; scanout capability alone is not enough.
    pub readable_on_main: bool,
    pub sampling_path_proven: bool,
    pub direct_scan_capable: bool,
    pub preserves_sampling: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedbackTemplate {
    pub version: FeedbackVersion,
    pub main_device: Option<GpuId>,
    pub tranches: Vec<Tranche>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedbackSnapshot {
    pub version: FeedbackVersion,
    pub main_device: Option<GpuId>,
    pub tranches: Vec<Tranche>,
    pub table_index: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackError {
    VersionMismatch,
    NoTable,
    PendingTable,
    TableIndexReused,
    EmptyTranches,
    EmptyFormats,
    ZeroFlags,
    MissingMainDevice,
    MainDeviceForbidden,
    NoMainDeviceTranche,
    MainDeviceCannotRead,
    NoSamplingTranche,
    SamplingPathUnproven,
    ScanoutNotQualified,
    TrancheIncomplete,
    TrancheOutOfOrder,
    DuplicateTrancheDone,
    InvalidModifier,
    ImplicitModifierNotProvenLinear,
    ModifierRequired,
    DifferentDeviceRequiresLinear,
    FormatNotAdvertised,
    DeviceNotAdvertised,
    UnknownBuffer,
}

pub fn validate_feedback(template: &FeedbackTemplate) -> Result<(), FeedbackError> {
    if template.tranches.is_empty() {
        return Err(FeedbackError::EmptyTranches);
    }
    for tranche in &template.tranches {
        if tranche.formats.is_empty() {
            return Err(FeedbackError::EmptyFormats);
        }
        if tranche.flags.is_zero() {
            return Err(FeedbackError::ZeroFlags);
        }
        if tranche.flags.scanout && !(tranche.direct_scan_capable && tranche.preserves_sampling) {
            return Err(FeedbackError::ScanoutNotQualified);
        }
        if tranche
            .formats
            .iter()
            .any(|format| format.kind == ModifierKind::Invalid)
        {
            return Err(FeedbackError::InvalidModifier);
        }
    }
    match template.version {
        FeedbackVersion::V4 | FeedbackVersion::V5 => {
            let main = template
                .main_device
                .ok_or(FeedbackError::MissingMainDevice)?;
            let has_main_tranche = template
                .tranches
                .iter()
                .any(|tranche| tranche.target_device == main);
            if !has_main_tranche {
                return Err(FeedbackError::NoMainDeviceTranche);
            }
            if template
                .tranches
                .iter()
                .any(|tranche| !tranche.readable_on_main)
            {
                return Err(FeedbackError::MainDeviceCannotRead);
            }
        }
        FeedbackVersion::V6 => {
            if template.main_device.is_some() {
                return Err(FeedbackError::MainDeviceForbidden);
            }
            let sampling: Vec<&Tranche> = template
                .tranches
                .iter()
                .filter(|tranche| tranche.flags.sampling)
                .collect();
            if sampling.is_empty() {
                return Err(FeedbackError::NoSamplingTranche);
            }
            if sampling.iter().any(|tranche| !tranche.sampling_path_proven) {
                return Err(FeedbackError::SamplingPathUnproven);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct PendingFeedback {
    snapshot: FeedbackSnapshot,
    tranche_done: Vec<bool>,
}

/// Immutable feedback table stream: a changed configuration stages a new
/// table with a fresh index, each tranche is acknowledged in order, and a
/// single done swaps the active snapshot atomically.
#[derive(Debug, Clone)]
pub struct FeedbackStream {
    version: FeedbackVersion,
    active: Option<FeedbackSnapshot>,
    pending: Option<PendingFeedback>,
    next_table_index: u64,
}

impl FeedbackStream {
    pub fn new(version: FeedbackVersion) -> Self {
        FeedbackStream {
            version,
            active: None,
            pending: None,
            next_table_index: 1,
        }
    }

    pub fn version(&self) -> FeedbackVersion {
        self.version
    }

    pub fn active(&self) -> Option<&FeedbackSnapshot> {
        self.active.as_ref()
    }

    pub fn pending_index(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|pending| pending.snapshot.table_index)
    }

    pub fn stage(&mut self, template: &FeedbackTemplate) -> Result<u64, FeedbackError> {
        if template.version != self.version {
            return Err(FeedbackError::VersionMismatch);
        }
        if self.pending.is_some() {
            return Err(FeedbackError::PendingTable);
        }
        validate_feedback(template)?;
        let table_index = self.next_table_index;
        self.next_table_index += 1;
        let snapshot = FeedbackSnapshot {
            version: template.version,
            main_device: template.main_device,
            tranches: template.tranches.clone(),
            table_index,
        };
        let count = snapshot.tranches.len();
        self.pending = Some(PendingFeedback {
            snapshot,
            tranche_done: vec![false; count],
        });
        Ok(table_index)
    }

    fn same_table(active: &FeedbackSnapshot, template: &FeedbackTemplate) -> bool {
        active.version == template.version
            && active.main_device == template.main_device
            && active.tranches == template.tranches
    }

    /// An unchanged configuration is not resent; a changed one stages a new
    /// table and returns its index.
    pub fn publish_if_changed(
        &mut self,
        template: &FeedbackTemplate,
    ) -> Result<Option<u64>, FeedbackError> {
        if let Some(active) = &self.active {
            if Self::same_table(active, template) {
                return Ok(None);
            }
        }
        self.stage(template).map(Some)
    }

    pub fn tranche_done(&mut self, index: usize) -> Result<(), FeedbackError> {
        let pending = self.pending.as_mut().ok_or(FeedbackError::NoTable)?;
        if index >= pending.tranche_done.len() {
            return Err(FeedbackError::TrancheOutOfOrder);
        }
        if pending.tranche_done[index] {
            return Err(FeedbackError::DuplicateTrancheDone);
        }
        let first_pending = pending
            .tranche_done
            .iter()
            .position(|done| !*done)
            .ok_or(FeedbackError::NoTable)?;
        if index != first_pending {
            return Err(FeedbackError::TrancheOutOfOrder);
        }
        pending.tranche_done[index] = true;
        Ok(())
    }

    pub fn done(&mut self) -> Result<u64, FeedbackError> {
        let all_done = self
            .pending
            .as_ref()
            .ok_or(FeedbackError::NoTable)?
            .tranche_done
            .iter()
            .all(|done| *done);
        if !all_done {
            return Err(FeedbackError::TrancheIncomplete);
        }
        let pending = self.pending.take().ok_or(FeedbackError::NoTable)?;
        let index = pending.snapshot.table_index;
        self.active = Some(pending.snapshot);
        Ok(index)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationModifier {
    Explicit(u64),
    Implicit(u64),
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationRequest {
    pub version: FeedbackVersion,
    pub device: GpuId,
    pub fourcc: u32,
    pub modifier: AllocationModifier,
}

fn format_matches(
    format: &FormatModifier,
    request: &AllocationRequest,
) -> Result<(), FeedbackError> {
    if format.fourcc != request.fourcc {
        return Ok(());
    }
    match (&format.kind, request.modifier) {
        (ModifierKind::Explicit(advertised), AllocationModifier::Explicit(requested))
            if *advertised == requested =>
        {
            Ok(())
        }
        (_, AllocationModifier::Implicit(_)) => Err(FeedbackError::ImplicitModifierNotProvenLinear),
        (ModifierKind::Explicit(_), AllocationModifier::Unspecified) => {
            Err(FeedbackError::ModifierRequired)
        }
        (ModifierKind::Implicit(_), _) | (ModifierKind::Invalid, _) => {
            Err(FeedbackError::InvalidModifier)
        }
        _ => Err(FeedbackError::FormatNotAdvertised),
    }
}

/// Validates a new allocation against the active snapshot. Different-device
/// allocations without an explicit linear modifier are rejected: an implicit
/// modifier marker is not proven linear.
pub fn validate_allocation(
    snapshot: &FeedbackSnapshot,
    request: &AllocationRequest,
) -> Result<(), FeedbackError> {
    if request.version != snapshot.version {
        return Err(FeedbackError::VersionMismatch);
    }
    if let Some(main) = snapshot.main_device {
        if request.device != main {
            match request.modifier {
                AllocationModifier::Explicit(modifier) if modifier == DRM_FORMAT_MOD_LINEAR => {}
                AllocationModifier::Explicit(_) | AllocationModifier::Unspecified => {
                    return Err(FeedbackError::DifferentDeviceRequiresLinear)
                }
                AllocationModifier::Implicit(_) => {
                    return Err(FeedbackError::ImplicitModifierNotProvenLinear)
                }
            }
        }
    }
    let tranches: Vec<&Tranche> = snapshot
        .tranches
        .iter()
        .filter(|tranche| tranche.target_device == request.device)
        .collect();
    if tranches.is_empty() {
        return Err(FeedbackError::DeviceNotAdvertised);
    }
    let usable: Vec<&Tranche> = tranches
        .into_iter()
        .filter(|tranche| {
            if snapshot.version == FeedbackVersion::V6 {
                tranche.flags.sampling && tranche.sampling_path_proven
            } else {
                tranche.readable_on_main
            }
        })
        .collect();
    if usable.is_empty() {
        return Err(FeedbackError::FormatNotAdvertised);
    }
    let mut last_error = FeedbackError::FormatNotAdvertised;
    for tranche in usable {
        for format in &tranche.formats {
            if format.fourcc != request.fourcc {
                continue;
            }
            match format_matches(format, request) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
    }
    Err(last_error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateBufferResult {
    Created,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReimportResult {
    Imported,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedbackBuffer {
    pub id: u64,
    pub device: GpuId,
    pub content_revision: u64,
    pub imported: bool,
}

/// Feedback object plus its created buffers. Feedback done only completes the
/// recommendation snapshot; an old created buffer stays alive and a later
/// re-import failure does not become a protocol error or disconnect.
#[derive(Debug, Clone)]
pub struct FeedbackEndpoint {
    pub stream: FeedbackStream,
    connected: bool,
    buffers: BTreeMap<u64, FeedbackBuffer>,
}

impl FeedbackEndpoint {
    pub fn new(version: FeedbackVersion) -> Self {
        FeedbackEndpoint {
            stream: FeedbackStream::new(version),
            connected: true,
            buffers: BTreeMap::new(),
        }
    }

    pub fn connected(&self) -> bool {
        self.connected
    }

    pub fn buffer(&self, id: u64) -> Option<&FeedbackBuffer> {
        self.buffers.get(&id)
    }

    pub fn create_buffer(
        &mut self,
        id: u64,
        request: &AllocationRequest,
        content_revision: u64,
    ) -> CreateBufferResult {
        let Some(snapshot) = self.stream.active() else {
            return CreateBufferResult::Failed;
        };
        if validate_allocation(snapshot, request).is_err() {
            return CreateBufferResult::Failed;
        }
        self.buffers.insert(
            id,
            FeedbackBuffer {
                id,
                device: request.device,
                content_revision,
                imported: true,
            },
        );
        CreateBufferResult::Created
    }

    pub fn reimport_existing(
        &mut self,
        id: u64,
        request: &AllocationRequest,
        content_revision: u64,
    ) -> ReimportResult {
        if !self.buffers.contains_key(&id) {
            return ReimportResult::Failed;
        }
        let Some(snapshot) = self.stream.active() else {
            return ReimportResult::Failed;
        };
        if validate_allocation(snapshot, request).is_err() {
            if let Some(buffer) = self.buffers.get_mut(&id) {
                buffer.imported = false;
            }
            // A failed re-import keeps the connection and the created object.
            self.connected = true;
            return ReimportResult::Failed;
        }
        if let Some(buffer) = self.buffers.get_mut(&id) {
            buffer.imported = true;
            buffer.content_revision = content_revision;
            buffer.device = request.device;
        }
        ReimportResult::Imported
    }

    /// Feedback done never invalidates an already created buffer.
    pub fn feedback_done(&mut self) -> Result<u64, FeedbackError> {
        self.stream.done()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainDeviceFacts {
    pub output: OutputId,
    pub samplable_path_device: Option<GpuId>,
    pub product_transfer_only: bool,
    pub app_source_readable: bool,
    pub app_source_composition_device: Option<GpuId>,
}

/// v4/v5 main_device: a proven samplable device of the selected output; when
/// the output only supports product transfer, use the readable app source's
/// domain composition device rather than the destination card.
pub fn select_main_device(facts: &MainDeviceFacts) -> Option<GpuId> {
    if facts.product_transfer_only {
        if facts.app_source_readable {
            facts.app_source_composition_device
        } else {
            None
        }
    } else {
        facts.samplable_path_device
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCandidate {
    pub output: OutputId,
    pub valid: bool,
    pub logical_area: u64,
    pub layout_order: u32,
    pub main: bool,
    pub mirror_group: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionReason {
    NoValidOutput,
    OnlyValid,
    MainDefault,
    NextValid,
    LargestArea,
    EqualAreaKeepsPreferred,
    MainAmongLargest,
    LayoutOrder,
}

pub fn select_default_output(outputs: &[OutputCandidate]) -> Option<(OutputId, SelectionReason)> {
    let valid: Vec<&OutputCandidate> = outputs.iter().filter(|o| o.valid).collect();
    let main = valid.iter().find(|o| o.main);
    if let Some(main) = main {
        return Some((main.output, SelectionReason::MainDefault));
    }
    valid
        .into_iter()
        .min_by_key(|o| o.layout_order)
        .map(|o| (o.output, SelectionReason::NextValid))
}

fn group_area(outputs: &[&OutputCandidate]) -> BTreeMap<u64, u64> {
    let mut areas = BTreeMap::new();
    for output in outputs {
        let key = output.mirror_group.unwrap_or(output.output);
        let area = areas.entry(key).or_insert(0);
        *area = (*area).max(output.logical_area);
    }
    areas
}

/// Per-Surface preference: largest post-clip logical area, mirror outputs
/// counted once; equal area keeps the still-valid preference, otherwise main
/// among the largest group, otherwise the first confirmed layout order.
pub fn select_surface_output(
    outputs: &[OutputCandidate],
    preferred: Option<OutputId>,
) -> Option<(OutputId, SelectionReason)> {
    let valid: Vec<&OutputCandidate> = outputs.iter().filter(|o| o.valid).collect();
    if valid.is_empty() {
        return None;
    }
    let areas = group_area(&valid);
    let max_area = areas.values().copied().max().unwrap_or(0);
    let max_groups: BTreeSet<u64> = areas
        .iter()
        .filter(|(_, area)| **area == max_area)
        .map(|(group, _)| *group)
        .collect();
    if valid.len() == 1 {
        return Some((valid[0].output, SelectionReason::OnlyValid));
    }
    if let Some(preferred) = preferred {
        if let Some(current) = valid.iter().find(|o| o.output == preferred) {
            let group = current.mirror_group.unwrap_or(current.output);
            if max_groups.contains(&group) {
                return Some((preferred, SelectionReason::EqualAreaKeepsPreferred));
            }
        }
    }
    let largest: Vec<&OutputCandidate> = valid
        .iter()
        .copied()
        .filter(|output| max_groups.contains(&output.mirror_group.unwrap_or(output.output)))
        .collect();
    if let Some(main) = largest.iter().find(|output| output.main) {
        return Some((main.output, SelectionReason::MainAmongLargest));
    }
    let first = largest
        .into_iter()
        .min_by_key(|output| output.layout_order)
        .unwrap();
    let all_same_area = valid.iter().all(|output| {
        areas
            .get(&output.mirror_group.unwrap_or(output.output))
            .copied()
            == Some(max_area)
    });
    let reason = if areas.len() == 1 || all_same_area {
        SelectionReason::LayoutOrder
    } else {
        SelectionReason::LargestArea
    };
    Some((first.output, reason))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreferenceAction {
    Unchanged { preferred: Option<OutputId> },
    Pending { candidate: OutputId },
    Updated { preferred: OutputId },
    Withdrawn,
}

#[derive(Debug, Clone, Default)]
pub struct FeedbackPreference {
    preferred: Option<OutputId>,
    pending: Option<(OutputId, u64)>,
    target_safe: bool,
}

impl FeedbackPreference {
    pub fn new() -> Self {
        FeedbackPreference::default()
    }

    pub fn preferred(&self) -> Option<OutputId> {
        self.preferred
    }

    pub fn set_target_safe(&mut self, safe: bool) {
        if !safe {
            self.pending = None;
        }
        self.target_safe = safe;
    }

    /// Current preference is withdrawn immediately when its target is
    /// invalid or revoked; no debounce delay applies to the withdrawal.
    pub fn withdraw(&mut self) -> PreferenceAction {
        self.preferred = None;
        self.pending = None;
        PreferenceAction::Withdrawn
    }

    pub fn observe(&mut self, now_ns: u64, outputs: &[OutputCandidate]) -> PreferenceAction {
        let preferred_valid = self.preferred.is_some_and(|preferred| {
            outputs
                .iter()
                .any(|output| output.output == preferred && output.valid)
        });
        if self.preferred.is_some() && !preferred_valid {
            return self.withdraw();
        }
        if !self.target_safe {
            self.pending = None;
            return PreferenceAction::Unchanged {
                preferred: self.preferred,
            };
        }
        let Some((candidate, _reason)) = select_surface_output(outputs, self.preferred) else {
            if self.preferred.is_some() {
                return self.withdraw();
            }
            return PreferenceAction::Unchanged { preferred: None };
        };
        if Some(candidate) == self.preferred {
            self.pending = None;
            return PreferenceAction::Unchanged {
                preferred: self.preferred,
            };
        }
        if self.preferred.is_none() {
            self.pending = None;
            self.preferred = Some(candidate);
            return PreferenceAction::Updated {
                preferred: candidate,
            };
        }
        match self.pending {
            Some((pending, since)) if pending == candidate => {
                if now_ns.saturating_sub(since) >= PREFERENCE_DEBOUNCE_NS {
                    self.preferred = Some(candidate);
                    self.pending = None;
                    PreferenceAction::Updated {
                        preferred: candidate,
                    }
                } else {
                    PreferenceAction::Pending { candidate }
                }
            }
            _ => {
                self.pending = Some((candidate, now_ns));
                PreferenceAction::Pending { candidate }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopySegmentStage {
    SourceToRelay,
    RelayToTarget,
    SourceToTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyStrategy {
    DirectImport,
    SingleGpuCopy,
    SystemMemoryRelay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKnowledge {
    Readable,
    Unreadable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableDisposition {
    pub withdrew_pixel: bool,
    pub withdrew_hit: bool,
    pub kept_window: bool,
    pub kept_endpoint: bool,
    pub kept_connection: bool,
    pub kept_logical_state: bool,
    pub redrew_background: bool,
    pub recovers_on_new_content: bool,
    pub reason: &'static str,
}

impl UnreadableDisposition {
    fn ordinary(reason: &'static str) -> Self {
        UnreadableDisposition {
            withdrew_pixel: true,
            withdrew_hit: true,
            kept_window: true,
            kept_endpoint: true,
            kept_connection: true,
            kept_logical_state: true,
            redrew_background: true,
            recovers_on_new_content: true,
            reason,
        }
    }

    fn protected_path_only() -> Self {
        UnreadableDisposition {
            withdrew_pixel: false,
            withdrew_hit: false,
            kept_window: true,
            kept_endpoint: true,
            kept_connection: true,
            kept_logical_state: true,
            redrew_background: false,
            recovers_on_new_content: false,
            reason: "protected_content_requires_c_pd5",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCopySegment {
    pub stage: CopySegmentStage,
    pub source: DeviceGeneration,
    pub target: DeviceGeneration,
    pub bytes: u64,
    /// Explicit copy count for this segment: one per relay hop.
    pub explicit_copies: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyDecision {
    DirectImport,
    SingleGpuCopy,
    SystemMemoryRelay,
    Unreadable,
    Unknown,
    ProtectedPathOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyPlan {
    pub decision: CopyDecision,
    pub segments: Vec<PlannedCopySegment>,
    pub explicit_copies: u32,
    pub ordinary_copy_allowed: bool,
    pub protected_path_only: bool,
    pub disposition: Option<UnreadableDisposition>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyPlanInput {
    pub source: DeviceGeneration,
    pub target: DeviceGeneration,
    pub bytes: u64,
    pub source_knowledge: SourceKnowledge,
    pub protected_content: bool,
    pub direct_import_verified: bool,
    pub single_gpu_copy_proven: bool,
    pub relay_proven: bool,
}

/// Degrade ladder: verified direct import (0 copies), then a proven single GPU
/// copy/convert (1), then a proven system-memory relay (2 segments, each
/// independently verified). Protected content never enters any ordinary path.
pub fn plan_copy(input: &CopyPlanInput) -> CopyPlan {
    if input.protected_content {
        return CopyPlan {
            decision: CopyDecision::ProtectedPathOnly,
            segments: Vec::new(),
            explicit_copies: 0,
            ordinary_copy_allowed: false,
            protected_path_only: true,
            disposition: Some(UnreadableDisposition::protected_path_only()),
        };
    }
    match input.source_knowledge {
        SourceKnowledge::Unreadable => {
            return CopyPlan {
                decision: CopyDecision::Unreadable,
                segments: Vec::new(),
                explicit_copies: 0,
                ordinary_copy_allowed: false,
                protected_path_only: false,
                disposition: Some(UnreadableDisposition::ordinary("source_unreadable")),
            };
        }
        SourceKnowledge::Unknown => {
            return CopyPlan {
                decision: CopyDecision::Unknown,
                segments: Vec::new(),
                explicit_copies: 0,
                ordinary_copy_allowed: false,
                protected_path_only: false,
                disposition: Some(UnreadableDisposition::ordinary(
                    "source_readability_unknown",
                )),
            };
        }
        SourceKnowledge::Readable => {}
    }
    if input.direct_import_verified {
        return CopyPlan {
            decision: CopyDecision::DirectImport,
            segments: Vec::new(),
            explicit_copies: 0,
            ordinary_copy_allowed: true,
            protected_path_only: false,
            disposition: None,
        };
    }
    if input.single_gpu_copy_proven {
        return CopyPlan {
            decision: CopyDecision::SingleGpuCopy,
            segments: vec![PlannedCopySegment {
                stage: CopySegmentStage::SourceToTarget,
                source: input.source,
                target: input.target,
                bytes: input.bytes,
                explicit_copies: 1,
            }],
            explicit_copies: 1,
            ordinary_copy_allowed: true,
            protected_path_only: false,
            disposition: None,
        };
    }
    if input.relay_proven {
        let relay = DeviceGeneration {
            gpu: 0,
            generation: 0,
        };
        return CopyPlan {
            decision: CopyDecision::SystemMemoryRelay,
            segments: vec![
                PlannedCopySegment {
                    stage: CopySegmentStage::SourceToRelay,
                    source: input.source,
                    target: relay,
                    bytes: input.bytes,
                    explicit_copies: 1,
                },
                PlannedCopySegment {
                    stage: CopySegmentStage::RelayToTarget,
                    source: relay,
                    target: input.target,
                    bytes: input.bytes,
                    explicit_copies: 1,
                },
            ],
            explicit_copies: 2,
            ordinary_copy_allowed: true,
            protected_path_only: false,
            disposition: None,
        };
    }
    CopyPlan {
        decision: CopyDecision::Unreadable,
        segments: Vec::new(),
        explicit_copies: 0,
        ordinary_copy_allowed: false,
        protected_path_only: false,
        disposition: Some(UnreadableDisposition::ordinary(
            "no_qualified_import_or_copy_path",
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyAuthorization {
    pub source_authorization_current: bool,
    pub target_authorization_current: bool,
    pub capability_proven: bool,
    pub c_us2_binding_current: bool,
}

impl CopyAuthorization {
    pub fn all_current(self) -> bool {
        self.source_authorization_current
            && self.target_authorization_current
            && self.capability_proven
            && self.c_us2_binding_current
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopySegmentSpec {
    pub stage: CopySegmentStage,
    pub source: DeviceGeneration,
    pub target: DeviceGeneration,
    pub executor: u64,
    pub executor_generation: u64,
    pub bytes: u64,
    pub input_acquired: bool,
    pub copy_read_ticket: u64,
    pub target_write_ready_edge: u64,
    pub authorization: CopyAuthorization,
    pub relay_source: Option<RelaySourceProof>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelaySourceProof {
    pub segment: u64,
    pub executor_generation: u64,
    pub target_write_ready_edge: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyTicketKind {
    CopyRead,
    TargetGpuRead,
    KmsScan,
    Capture,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyTicket {
    pub id: u64,
    pub kind: CopyTicketKind,
    pub device: DeviceGeneration,
    pub segment: u64,
    pub settled: bool,
    pub isolated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopySegment {
    pub id: u64,
    pub spec: CopySegmentSpec,
    pub copy_complete: bool,
    pub target_write_ready: bool,
    pub failed: bool,
    pub isolated: bool,
    pub known_moved_bytes: Option<u64>,
    pub target_tickets: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyRejection {
    SegmentNotFound,
    AuthorizationStale,
    CapabilityUnproven,
    BindingStale,
    ExecutorReused,
    InputNotAcquired,
    MissingCopyReadTicket,
    MissingWriteReadyEdge,
    DuplicateTicket,
    DuplicateWriteReadyEdge,
    SegmentFailed,
    TargetNotWriteReady,
    RelaySourceMissing,
    RelaySourceNotReady,
    RelaySourceMismatch,
    RelayGenerationMismatch,
    InvalidTicketKind,
    UnknownTicket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyFault {
    Timeout,
    Fault,
    Revocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyCompletion {
    pub copy_read_ticket_settled: bool,
    pub target_write_ready_proven: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyFailureOutcome {
    pub task_terminated: bool,
    pub old_ticket_migrated: bool,
    pub known_moved_bytes: Option<u64>,
    pub unknown_storage_isolated: bool,
    pub source_withdrawn: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CopyEngine {
    next_segment_id: u64,
    segments: BTreeMap<u64, CopySegment>,
    tickets: BTreeMap<u64, CopyTicket>,
    executors: BTreeSet<(u64, u64)>,
    write_edges: BTreeSet<u64>,
}

impl CopyEngine {
    pub fn new() -> Self {
        CopyEngine::default()
    }

    /// Rechecks both authorizations, capability and C-US2 binding before a
    /// directed copy segment may be enqueued. A segment owns a unique
    /// executor, a copy read ticket and a target write-ready edge.
    pub fn enqueue(&mut self, spec: CopySegmentSpec) -> Result<u64, CopyRejection> {
        if !spec.authorization.source_authorization_current
            || !spec.authorization.target_authorization_current
        {
            return Err(CopyRejection::AuthorizationStale);
        }
        if !spec.authorization.capability_proven {
            return Err(CopyRejection::CapabilityUnproven);
        }
        if !spec.authorization.c_us2_binding_current {
            return Err(CopyRejection::BindingStale);
        }
        if spec.stage == CopySegmentStage::RelayToTarget {
            let proof = spec.relay_source.ok_or(CopyRejection::RelaySourceMissing)?;
            let first = self
                .segments
                .get(&proof.segment)
                .ok_or(CopyRejection::RelaySourceMismatch)?;
            if first.spec.stage != CopySegmentStage::SourceToRelay
                || first.spec.target_write_ready_edge != proof.target_write_ready_edge
            {
                return Err(CopyRejection::RelaySourceMismatch);
            }
            if first.spec.executor_generation != proof.executor_generation
                || first.spec.target != spec.source
            {
                return Err(CopyRejection::RelayGenerationMismatch);
            }
            if first.failed || first.isolated || !first.copy_complete || !first.target_write_ready {
                return Err(CopyRejection::RelaySourceNotReady);
            }
        } else if spec.relay_source.is_some() {
            return Err(CopyRejection::RelaySourceMismatch);
        }
        if !spec.input_acquired {
            return Err(CopyRejection::InputNotAcquired);
        }
        if spec.copy_read_ticket == 0 {
            return Err(CopyRejection::MissingCopyReadTicket);
        }
        if spec.target_write_ready_edge == 0 {
            return Err(CopyRejection::MissingWriteReadyEdge);
        }
        let executor_key = (spec.executor, spec.executor_generation);
        if self.executors.contains(&executor_key) {
            return Err(CopyRejection::ExecutorReused);
        }
        if self.tickets.contains_key(&spec.copy_read_ticket) {
            return Err(CopyRejection::DuplicateTicket);
        }
        if self.write_edges.contains(&spec.target_write_ready_edge) {
            return Err(CopyRejection::DuplicateWriteReadyEdge);
        }
        self.next_segment_id += 1;
        let id = self.next_segment_id;
        self.executors.insert(executor_key);
        self.write_edges.insert(spec.target_write_ready_edge);
        let ticket = CopyTicket {
            id: spec.copy_read_ticket,
            kind: CopyTicketKind::CopyRead,
            device: spec.source,
            segment: id,
            settled: false,
            isolated: false,
        };
        self.tickets.insert(ticket.id, ticket);
        self.segments.insert(
            id,
            CopySegment {
                id,
                spec,
                copy_complete: false,
                target_write_ready: false,
                failed: false,
                isolated: false,
                known_moved_bytes: None,
                target_tickets: Vec::new(),
            },
        );
        Ok(id)
    }

    pub fn segment(&self, id: u64) -> Option<&CopySegment> {
        self.segments.get(&id)
    }

    pub fn ticket(&self, id: u64) -> Option<&CopyTicket> {
        self.tickets.get(&id)
    }

    /// Copy completion settles only the segment's own copy read ticket. The
    /// target may sample or scan only after explicit target write-ready proof.
    pub fn complete_copy(
        &mut self,
        segment_id: u64,
        target_write_ready_proven: bool,
    ) -> Result<CopyCompletion, CopyRejection> {
        let segment = self
            .segments
            .get_mut(&segment_id)
            .ok_or(CopyRejection::SegmentNotFound)?;
        if segment.failed || segment.isolated {
            return Err(CopyRejection::SegmentFailed);
        }
        segment.copy_complete = true;
        segment.target_write_ready = target_write_ready_proven;
        if let Some(ticket) = self.tickets.get_mut(&segment.spec.copy_read_ticket) {
            ticket.settled = true;
        }
        Ok(CopyCompletion {
            copy_read_ticket_settled: true,
            target_write_ready_proven,
        })
    }

    /// Target GPU reads, each KMS scan and each capture each take their own
    /// ticket, and none may be issued before the write-ready edge is proven.
    pub fn issue_target_ticket(
        &mut self,
        segment_id: u64,
        kind: CopyTicketKind,
    ) -> Result<u64, CopyRejection> {
        if kind == CopyTicketKind::CopyRead {
            return Err(CopyRejection::InvalidTicketKind);
        }
        let segment = self
            .segments
            .get_mut(&segment_id)
            .ok_or(CopyRejection::SegmentNotFound)?;
        if segment.failed || segment.isolated {
            return Err(CopyRejection::SegmentFailed);
        }
        if !segment.copy_complete || !segment.target_write_ready {
            return Err(CopyRejection::TargetNotWriteReady);
        }
        let mut id = self.next_segment_id.saturating_add(1);
        while self.tickets.contains_key(&id) {
            id += 1;
        }
        self.next_segment_id = id;
        self.tickets.insert(
            id,
            CopyTicket {
                id,
                kind,
                device: segment.spec.target,
                segment: segment_id,
                settled: false,
                isolated: false,
            },
        );
        segment.target_tickets.push(id);
        Ok(id)
    }

    pub fn settle_ticket(&mut self, ticket_id: u64) -> Result<(), CopyRejection> {
        let ticket = self
            .tickets
            .get_mut(&ticket_id)
            .ok_or(CopyRejection::UnknownTicket)?;
        if ticket.kind == CopyTicketKind::CopyRead {
            return Err(CopyRejection::InvalidTicketKind);
        }
        if ticket.isolated {
            return Err(CopyRejection::SegmentFailed);
        }
        ticket.settled = true;
        Ok(())
    }

    pub fn target_may_sample_or_scan(&self, segment_id: u64) -> bool {
        self.segments.get(&segment_id).is_some_and(|segment| {
            segment.spec.stage != CopySegmentStage::SourceToRelay
                && !segment.failed
                && !segment.isolated
                && segment.copy_complete
                && segment.target_write_ready
        })
    }

    /// A fault, timeout or revocation never migrates the old ticket: the
    /// segment is isolated, any known moved bytes stay marked failed, and
    /// storage with unknown movement is isolated rather than reused.
    pub fn fail_segment(
        &mut self,
        segment_id: u64,
        _fault: CopyFault,
        known_moved_bytes: Option<u64>,
    ) -> Result<CopyFailureOutcome, CopyRejection> {
        let segment = self
            .segments
            .get_mut(&segment_id)
            .ok_or(CopyRejection::SegmentNotFound)?;
        segment.failed = true;
        segment.isolated = true;
        segment.target_write_ready = false;
        segment.known_moved_bytes = known_moved_bytes;
        if let Some(ticket) = self.tickets.get_mut(&segment.spec.copy_read_ticket) {
            ticket.isolated = true;
        }
        for ticket_id in segment.target_tickets.clone() {
            if let Some(ticket) = self.tickets.get_mut(&ticket_id) {
                ticket.isolated = true;
            }
        }
        Ok(CopyFailureOutcome {
            task_terminated: true,
            old_ticket_migrated: false,
            known_moved_bytes,
            unknown_storage_isolated: known_moved_bytes.is_none(),
            source_withdrawn: true,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferConsumer {
    pub ticket: u64,
    pub settled: bool,
    pub isolated: bool,
}

/// Buffer reuse waits for all actual consumers to settle or for the storage to
/// be proven inaccessible. Timeout, worker exit, another output flip or a new
/// first frame is not a consumer completion.
#[derive(Debug, Clone, Default)]
pub struct BufferReuseLedger {
    consumers: BTreeMap<u64, Vec<BufferConsumer>>,
    inaccessible: BTreeSet<u64>,
}

impl BufferReuseLedger {
    pub fn new() -> Self {
        BufferReuseLedger::default()
    }

    pub fn add_consumer(&mut self, buffer: u64, ticket: u64) {
        self.consumers
            .entry(buffer)
            .or_default()
            .push(BufferConsumer {
                ticket,
                settled: false,
                isolated: false,
            });
    }

    pub fn settle_ticket(&mut self, buffer: u64, ticket: u64) -> bool {
        let Some(consumers) = self.consumers.get_mut(&buffer) else {
            return false;
        };
        let mut found = false;
        for consumer in consumers.iter_mut() {
            if consumer.ticket == ticket && !consumer.isolated {
                consumer.settled = true;
                found = true;
            }
        }
        found
    }

    pub fn isolate_ticket(&mut self, buffer: u64, ticket: u64) -> bool {
        let Some(consumers) = self.consumers.get_mut(&buffer) else {
            return false;
        };
        let mut found = false;
        for consumer in consumers.iter_mut() {
            if consumer.ticket == ticket {
                consumer.isolated = true;
                found = true;
            }
        }
        found
    }

    pub fn prove_inaccessible(&mut self, buffer: u64) {
        self.inaccessible.insert(buffer);
    }

    pub fn reusable(&self, buffer: u64) -> bool {
        if self.inaccessible.contains(&buffer) {
            return true;
        }
        let Some(consumers) = self.consumers.get(&buffer) else {
            return true;
        };
        consumers
            .iter()
            .all(|consumer| consumer.settled && !consumer.isolated)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceTransport {
    Wayland,
    Xwayland,
    NonWaylandProducer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedbackReceiver {
    WaylandEndpoint,
    XwaylandEndpoint,
    ClientDirect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceSwitchUpdate {
    pub surface: u64,
    pub transport: SurfaceTransport,
    pub feedback_receiver: FeedbackReceiver,
    pub forces_dri3_reopen: bool,
    pub waits_for_producer_reconnect: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceSwitchRejection {
    XwaylandFeedbackMustTargetWaylandEndpoint,
    XwaylandMustNotForceDri3Reopen,
    NonWaylandProducerMustNotBlockSwitch,
}

pub fn validate_surface_switch_update(
    update: &SurfaceSwitchUpdate,
) -> Result<(), SurfaceSwitchRejection> {
    if update.transport == SurfaceTransport::Xwayland {
        if update.feedback_receiver != FeedbackReceiver::WaylandEndpoint {
            return Err(SurfaceSwitchRejection::XwaylandFeedbackMustTargetWaylandEndpoint);
        }
        if update.forces_dri3_reopen {
            return Err(SurfaceSwitchRejection::XwaylandMustNotForceDri3Reopen);
        }
    }
    if update.transport == SurfaceTransport::NonWaylandProducer
        && update.waits_for_producer_reconnect
    {
        return Err(SurfaceSwitchRejection::NonWaylandProducerMustNotBlockSwitch);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectRebuildRejection {
    DefinitionLost,
    RuleLost,
    FirstFrameNotFullRedraw,
    OldHistorySampleReused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectRebuildInput {
    pub definitions_preserved: bool,
    pub rules_preserved: bool,
    pub first_frame_full_redraw: bool,
    pub reused_old_history_samples: bool,
}

/// After a switch the effect graph is rebuilt from retained definitions and
/// rules, but its first frame is a full redraw and no history sample from the
/// old device or output may be reused.
pub fn validate_effect_rebuild(input: &EffectRebuildInput) -> Result<(), EffectRebuildRejection> {
    if !input.definitions_preserved {
        return Err(EffectRebuildRejection::DefinitionLost);
    }
    if !input.rules_preserved {
        return Err(EffectRebuildRejection::RuleLost);
    }
    if !input.first_frame_full_redraw {
        return Err(EffectRebuildRejection::FirstFrameNotFullRedraw);
    }
    if input.reused_old_history_samples {
        return Err(EffectRebuildRejection::OldHistorySampleReused);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderPathDiagnostic {
    DirectRead,
    SingleCopy,
    SystemMemoryRelay,
    Unreadable { reason: &'static str },
    Unknown { reason: &'static str },
}

impl RenderPathDiagnostic {
    pub fn from_plan(plan: &CopyPlan) -> Self {
        match plan.decision {
            CopyDecision::DirectImport => RenderPathDiagnostic::DirectRead,
            CopyDecision::SingleGpuCopy => RenderPathDiagnostic::SingleCopy,
            CopyDecision::SystemMemoryRelay => RenderPathDiagnostic::SystemMemoryRelay,
            CopyDecision::Unreadable | CopyDecision::ProtectedPathOnly => {
                RenderPathDiagnostic::Unreadable {
                    reason: plan
                        .disposition
                        .as_ref()
                        .map(|d| d.reason)
                        .unwrap_or("unreadable"),
                }
            }
            CopyDecision::Unknown => RenderPathDiagnostic::Unknown {
                reason: plan
                    .disposition
                    .as_ref()
                    .map(|d| d.reason)
                    .unwrap_or("unknown"),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticAudience {
    Operator,
    OwningSeat,
    OtherSeat,
    Client,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderPathDiagnosticRecord {
    pub output: OutputId,
    pub frame_revision: u64,
    pub content_revision: u64,
    pub source: DeviceGeneration,
    pub target: DeviceGeneration,
    pub path: RenderPathDiagnostic,
    pub failure_stage: Option<CopySegmentStage>,
    pub feedback_published: bool,
    pub observed_client_device: ClientRenderDevice,
}

impl RenderPathDiagnosticRecord {
    /// Diagnostics stay with the owning seat and operators; they are never
    /// exposed to another seat or to clients.
    pub fn visible_to(&self, audience: DiagnosticAudience) -> bool {
        matches!(
            audience,
            DiagnosticAudience::Operator | DiagnosticAudience::OwningSeat
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneRange {
    pub fourcc: u32,
    pub plane: u8,
    pub bytes_per_pixel: u64,
    pub x: u64,
    pub y: u64,
    pub width: u64,
    pub height: u64,
}

impl PlaneRange {
    pub fn xrgb8888_full_3840x2160() -> Self {
        PlaneRange {
            fourcc: 0x3432_5852,
            plane: 0,
            bytes_per_pixel: 4,
            x: 0,
            y: 0,
            width: 3840,
            height: 2160,
        }
    }

    pub fn byte_count(&self) -> u64 {
        self.width
            .saturating_mul(self.height)
            .saturating_mul(self.bytes_per_pixel)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransferDirection {
    ToTarget,
    ToSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransferSegment {
    Product,
    Source,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransferKey {
    pub direction: TransferDirection,
    pub segment: TransferSegment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferWindow {
    pub start_ns: u64,
    pub duration_ns: u64,
}

impl TransferWindow {
    pub fn one_second(start_ns: u64) -> Self {
        TransferWindow {
            start_ns,
            duration_ns: 1_000_000_000,
        }
    }

    pub fn seconds(&self) -> f64 {
        self.duration_ns as f64 / 1_000_000_000.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplicitCopy {
    pub key: TransferKey,
    pub planes: Vec<PlaneRange>,
    /// A failed attempt that never executed moves neither bytes nor a copy.
    pub executed: bool,
    pub failed: bool,
    /// Actual known moved bytes for a partial/failed copy. `None` means
    /// unknown, which must never be reported as zero.
    pub known_moved_bytes: Option<u64>,
}

impl ExplicitCopy {
    fn known_bytes(&self) -> Option<u64> {
        if !self.executed {
            return Some(0);
        }
        if let Some(known) = self.known_moved_bytes {
            return Some(known);
        }
        if self.failed {
            return None;
        }
        Some(
            self.planes
                .iter()
                .map(PlaneRange::byte_count)
                .fold(0u64, u64::saturating_add),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MovementObservation {
    Unknown,
    Observed(u64),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TransferSegmentReport {
    pub key: TransferKey,
    pub explicit_copies: u32,
    pub known_bytes: u64,
    pub bytes_per_second: Option<f64>,
    pub failed: bool,
    pub unknown_portion: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WindowMetrics {
    pub window: TransferWindow,
    pub segments: Vec<TransferSegmentReport>,
    /// Driver, VRAM or link movement not explicitly observed stays unknown;
    /// zero explicit copies does not prove zero device activity.
    pub device_activity: MovementObservation,
}

impl WindowMetrics {
    pub fn segment(&self, key: TransferKey) -> Option<&TransferSegmentReport> {
        self.segments.iter().find(|segment| segment.key == key)
    }
}

#[derive(Debug, Clone)]
pub struct TransferMeter {
    window: TransferWindow,
    copies: Vec<ExplicitCopy>,
    device_activity: MovementObservation,
}

impl TransferMeter {
    pub fn new(window: TransferWindow) -> Self {
        TransferMeter {
            window,
            copies: Vec::new(),
            device_activity: MovementObservation::Unknown,
        }
    }

    pub fn record_copy(&mut self, copy: ExplicitCopy) {
        self.copies.push(copy);
    }

    /// Only a direct device observation may replace unknown driver movement;
    /// explicit copy events never claim it.
    pub fn observe_device_activity(&mut self, observation: MovementObservation) {
        self.device_activity = observation;
    }

    pub fn metrics(&self) -> WindowMetrics {
        let seconds = self.window.seconds();
        let mut grouped: BTreeMap<TransferKey, (u32, u64, bool, bool, bool)> = BTreeMap::new();
        for copy in &self.copies {
            let entry = grouped
                .entry(copy.key)
                .or_insert((0, 0, false, false, false));
            if copy.executed {
                entry.0 += 1;
            }
            if let Some(bytes) = copy.known_bytes() {
                entry.1 = entry.1.saturating_add(bytes);
                entry.4 = true;
            } else {
                entry.3 = true;
            }
            if copy.failed {
                entry.2 = true;
            }
        }
        let segments = grouped
            .into_iter()
            .map(
                |(key, (explicit_copies, known_bytes, failed, unknown_portion, has_known))| {
                    let rate = if has_known && !unknown_portion && seconds > 0.0 {
                        Some(known_bytes as f64 / seconds)
                    } else {
                        None
                    };
                    TransferSegmentReport {
                        key,
                        explicit_copies,
                        known_bytes,
                        bytes_per_second: rate,
                        failed,
                        unknown_portion,
                    }
                },
            )
            .collect();
        WindowMetrics {
            window: self.window.clone(),
            segments,
            device_activity: self.device_activity,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameObservation {
    OnTime { path: PresentationPath },
    Late { path: PresentationPath },
    TestOnly,
    NotPresented,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FrameMetrics {
    pub updates_requested: u32,
    pub on_time_flips: u32,
    pub late_flips: u32,
    pub test_only: u32,
    pub not_presented: u32,
    pub actual_flips: u32,
    pub direct_scanout: u32,
    pub extra_overlay: u32,
    pub hit_rate: f64,
    pub scanout_rate: f64,
    pub extra_overlay_rate: f64,
}

#[derive(Debug, Clone, Default)]
pub struct FrameMeter {
    updates_requested: u32,
    observations: Vec<FrameObservation>,
}

impl FrameMeter {
    pub fn new() -> Self {
        FrameMeter::default()
    }

    pub fn request_update(&mut self) {
        self.updates_requested += 1;
    }

    pub fn observe(&mut self, observation: FrameObservation) {
        self.observations.push(observation);
    }

    /// Hit rate uses all requested updates as denominator, actual flips count
    /// only on-time and late ordinary flips, and TEST_ONLY is never a flip.
    pub fn metrics(&self) -> FrameMetrics {
        let mut on_time = 0u32;
        let mut late = 0u32;
        let mut test_only = 0u32;
        let mut not_presented = 0u32;
        let mut direct_scanout = 0u32;
        let mut extra_overlay = 0u32;
        for observation in &self.observations {
            match observation {
                FrameObservation::OnTime { path } => {
                    on_time += 1;
                    match path {
                        PresentationPath::DirectScanout => direct_scanout += 1,
                        PresentationPath::PlaneOverlay => extra_overlay += 1,
                        PresentationPath::FullComposition => {}
                    }
                }
                FrameObservation::Late { path } => {
                    late += 1;
                    match path {
                        PresentationPath::DirectScanout => direct_scanout += 1,
                        PresentationPath::PlaneOverlay => extra_overlay += 1,
                        PresentationPath::FullComposition => {}
                    }
                }
                FrameObservation::TestOnly => test_only += 1,
                FrameObservation::NotPresented => not_presented += 1,
            }
        }
        let reported = on_time + late + not_presented;
        if reported < self.updates_requested {
            not_presented += self.updates_requested - reported;
        }
        let actual_flips = on_time + late;
        let hit_rate = if self.updates_requested == 0 {
            0.0
        } else {
            on_time as f64 / self.updates_requested as f64
        };
        let flip_denominator = actual_flips.max(1) as f64;
        FrameMetrics {
            updates_requested: self.updates_requested,
            on_time_flips: on_time,
            late_flips: late,
            test_only,
            not_presented,
            actual_flips,
            direct_scanout,
            extra_overlay,
            hit_rate,
            scanout_rate: direct_scanout as f64 / flip_denominator,
            extra_overlay_rate: extra_overlay as f64 / flip_denominator,
        }
    }
}
