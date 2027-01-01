use seatloomd::frame_scheduling::PresentationPath;
use seatloomd::gpu_switch::{
    plan_copy, select_default_output, select_main_device, select_output_path,
    select_surface_output, validate_allocation, validate_effect_rebuild, validate_feedback,
    validate_surface_switch_update, AllocationModifier, AllocationRequest, BufferReuseLedger,
    ClientRenderDevice, CloseOldRoadEvidence, CopyAuthorization, CopyDecision, CopyEngine,
    CopyFault, CopyPlanInput, CopyRejection, CopySegmentSpec, CopySegmentStage, CopyTicketKind,
    CreateBufferResult, DiagnosticAudience, DrainEvidence, EffectRebuildInput,
    EffectRebuildRejection, ExplicitCopy, FeedbackEndpoint, FeedbackError, FeedbackPreference,
    FeedbackReceiver, FeedbackStream, FeedbackTemplate, FeedbackVersion, FormatModifier,
    FrameMeter, FrameObservation, HandoffSupport, MainDeviceFacts, MirrorSupport,
    MovementObservation, NonPlanTrigger, OutputCandidate, OutputPath, OutputPathRoles,
    OutputPreparationBudget, PathRequest, PlaneRange, PreferenceAction, PrepareAdmission,
    PrepareEvidence, ProbeEvidence, RecoveryEvidence, RecoveryRoute, ReimportResult, RejectReason,
    RelaySourceProof, RenderPathDiagnostic, RenderPathDiagnosticRecord, ResourceGenerationKey,
    ResourcePurpose, SelectionReason, SourceKnowledge, StageClock, SurfaceSwitchRejection,
    SurfaceSwitchUpdate, SurfaceTransport, SwitchError, SwitchMachine, SwitchRequest, SwitchState,
    TargetFirstFrameEvidence, TargetSafeEvidence, Tranche, TrancheFlags, TransferDirection,
    TransferKey, TransferMeter, TransferSegment, TransferWindow, TrialPresentation, WindowSource,
};

const GPU_A: u64 = 1;
const GPU_B: u64 = 2;
const OUTPUT_A: u64 = 10;
const OUTPUT_B: u64 = 11;
const FOURCC: u32 = 0x3432_5258;

fn clock(now_ns: u64) -> StageClock {
    StageClock {
        now_ns,
        deadline_ns: now_ns + 5_000_000_000,
    }
}

fn switch_request() -> SwitchRequest {
    SwitchRequest {
        domain: 1,
        seat: 1,
        source_output: OUTPUT_A,
        target_output: OUTPUT_B,
        source_gpu: GPU_A,
        target_gpu: GPU_B,
        source_gpu_generation: 1,
        target_gpu_generation: 1,
        source_output_generation: 1,
        target_output_generation: 1,
        request_revision: 1,
        layout_revision: 1,
        authority_generation: 1,
        renderer_generation: 1,
        executor_generation: 1,
        required_consent: false,
    }
}

fn probe_evidence() -> ProbeEvidence {
    ProbeEvidence {
        same_live_login: true,
        request_revision_current: true,
        consent_granted: true,
        device_permission: true,
        rescue_available: true,
        target_fd_granted: true,
        target_topology_ok: true,
        target_color_ok: true,
        target_sync_ok: true,
        target_compat_ok: true,
        target_kms_plane_ok: true,
        target_trusted_underlay_ok: true,
        target_busy: false,
        target_pixels_accessed: false,
    }
}

fn prepare_evidence() -> PrepareEvidence {
    PrepareEvidence {
        prepare_scope_authorized: true,
        task_bound: true,
        task_ticket_issued: true,
        worker_limited_view: true,
        context_prepared: true,
        pool_prepared: true,
        static_resources_prepared: true,
        full_frame_validated: true,
        fallback_validated: true,
        test_only_success: false,
        trial_presentation: None,
    }
}

fn close_old_road_evidence() -> CloseOldRoadEvidence {
    CloseOldRoadEvidence {
        bindings_rechecked: true,
        old_direct_scan_closed: true,
        old_plane_entry_closed: true,
        new_reads_stopped: true,
        new_ordinary_frames_stopped: true,
        input_sealed: true,
        capture_stopped: true,
        remote_egress_stopped: true,
        old_input_state_cleared: true,
        write_gate_closed_proven: true,
        old_planes_safe_proven: true,
        write_result_unknown: false,
    }
}

fn target_safe_evidence() -> TargetSafeEvidence {
    TargetSafeEvidence {
        target_authorization_current: true,
        target_output_generation_current: true,
        trusted_safety_frame_presented: true,
        test_only_success: false,
        import_success: false,
        feedback_done: false,
    }
}

fn first_frame_evidence() -> TargetFirstFrameEvidence {
    TargetFirstFrameEvidence {
        ordinary_full_frame: true,
        actually_flipped: true,
        full_frame: true,
        hit_revision_matches: true,
        layout_revision_matches: true,
        attach_unlock_matches: true,
        target_authorization_current: true,
        target_output_generation_current: true,
    }
}

fn advance_to_target_safe(machine: &mut SwitchMachine) {
    assert_eq!(
        machine.probe(clock(10), &probe_evidence()),
        Ok(SwitchState::Probe)
    );
    assert_eq!(
        machine.prepare(clock(20), &prepare_evidence()),
        Ok(SwitchState::Prepare)
    );
    assert_eq!(
        machine.close_old_road(clock(30), &close_old_road_evidence()),
        Ok(SwitchState::CloseOldRoad)
    );
    assert_eq!(
        machine.reach_target_safe(clock(40), &target_safe_evidence()),
        Ok(SwitchState::TargetSafe)
    );
}

fn advance_to_target_active(machine: &mut SwitchMachine) {
    advance_to_target_safe(machine);
    assert_eq!(machine.publish_target_feedback(), Ok(()));
    assert_eq!(
        machine.present_target_first_frame(clock(50), &first_frame_evidence()),
        Ok(SwitchState::TargetFirstFrame)
    );
    assert_eq!(
        machine.open_ordinary_trial(clock(60), true),
        Ok(SwitchState::TargetActive)
    );
}

fn window(
    gpu: u64,
    gpu_generation: u64,
    bytes: u64,
    direct_import: bool,
    gpu_copy: bool,
    relay: bool,
) -> WindowSource {
    WindowSource {
        window: 1,
        gpu,
        gpu_generation,
        visible_bytes: bytes,
        direct_import,
        gpu_copy,
        relay,
    }
}

fn path_request(windows: Vec<WindowSource>) -> PathRequest {
    PathRequest {
        output: OUTPUT_B,
        target_gpu: GPU_B,
        target_gpu_generation: 1,
        composition_gpu: GPU_B,
        composition_generation: 1,
        mirror: None,
        final_frame: HandoffSupport {
            direct_import: false,
            gpu_copy: false,
            relay: false,
        },
        full_frame_bytes: 33_177_600,
        sync_latency_ns: 100,
        windows,
        hardware_available: true,
        software_proven: false,
    }
}

fn tranche(device: u64, scanout: bool, sampling: bool) -> Tranche {
    Tranche {
        target_device: device,
        flags: TrancheFlags { scanout, sampling },
        formats: vec![FormatModifier::explicit(FOURCC, 0)],
        readable_on_main: true,
        sampling_path_proven: true,
        direct_scan_capable: true,
        preserves_sampling: true,
    }
}

fn feedback_template(version: FeedbackVersion, main_device: Option<u64>) -> FeedbackTemplate {
    FeedbackTemplate {
        version,
        main_device,
        tranches: vec![tranche(GPU_A, true, true), tranche(GPU_B, false, true)],
    }
}

fn completed_endpoint(version: FeedbackVersion, template: &FeedbackTemplate) -> FeedbackEndpoint {
    let mut endpoint = FeedbackEndpoint::new(version);
    assert_eq!(endpoint.stream.publish_if_changed(template), Ok(Some(1)));
    for index in 0..template.tranches.len() {
        assert_eq!(endpoint.stream.tranche_done(index), Ok(()));
    }
    assert_eq!(endpoint.stream.done(), Ok(1));
    endpoint
}

fn allocation(
    version: FeedbackVersion,
    device: u64,
    modifier: AllocationModifier,
) -> AllocationRequest {
    AllocationRequest {
        version,
        device,
        fourcc: FOURCC,
        modifier,
    }
}

fn output_candidate(
    output: u64,
    valid: bool,
    logical_area: u64,
    layout_order: u32,
    main: bool,
    mirror_group: Option<u64>,
) -> OutputCandidate {
    OutputCandidate {
        output,
        valid,
        logical_area,
        layout_order,
        main,
        mirror_group,
    }
}

#[test]
fn switch_rows_require_real_trusted_frame_and_confirm_only_after_ordinary_flip() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let first_operation = issuer.issue();
    let second_operation = issuer.issue();
    assert_ne!(first_operation, second_operation);
    assert!(issuer.was_issued(first_operation));
    let foreign_operation = issuer.issue();

    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    assert_eq!(machine.state(), SwitchState::SourceActive);
    assert_eq!(
        machine.probe(clock(10), &probe_evidence()),
        Ok(SwitchState::Probe)
    );

    let mut prepare = prepare_evidence();
    prepare.test_only_success = true;
    assert_eq!(
        machine.prepare(clock(20), &prepare),
        Ok(SwitchState::Prepare)
    );
    assert!(machine.test_only_evidence());
    assert_eq!(
        machine.close_old_road(clock(30), &close_old_road_evidence()),
        Ok(SwitchState::CloseOldRoad)
    );

    let mut no_trusted_frame = target_safe_evidence();
    no_trusted_frame.trusted_safety_frame_presented = false;
    no_trusted_frame.test_only_success = true;
    assert_eq!(
        machine.reach_target_safe(clock(40), &no_trusted_frame),
        Err(SwitchError::Rejected {
            stage: SwitchState::TargetSafe,
            reason: RejectReason::TestOnlyNotQualification,
        })
    );
    assert!(machine.isolated());

    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_safe(&mut machine);
    assert!(machine.target_view_published());
    assert!(machine.target_trusted_input_open());
    assert!(!machine.target_ordinary_input_open());
    assert_eq!(machine.publish_target_feedback(), Ok(()));

    assert_eq!(
        machine.present_target_first_frame(clock(50), &first_frame_evidence()),
        Ok(SwitchState::TargetFirstFrame)
    );
    assert!(!machine.target_ordinary_input_open());
    assert_eq!(
        machine.open_ordinary_trial(clock(60), false),
        Err(SwitchError::Rejected {
            stage: SwitchState::TargetActive,
            reason: RejectReason::GroupIncomplete,
        })
    );
    assert_eq!(
        machine.open_ordinary_trial(clock(60), true),
        Ok(SwitchState::TargetActive)
    );
    assert!(machine.target_ordinary_trial_open());
    assert!(machine.target_ordinary_input_open());
    assert!(!machine.retention_confirmed());
    assert!(!machine.preference_updated());

    assert_eq!(machine.confirm_retention(clock(70)), Ok(()));
    assert!(machine.retention_confirmed());
    assert!(machine.preference_updated());
    assert_eq!(machine.begin_drain(), Ok(()));
    assert!(machine.draining());
    assert!(!machine.old_device_accepts_new_work());
    assert_eq!(
        machine.finish_drain(&DrainEvidence {
            old_generation_refuses_work: true,
            readers_reconciled: true,
            old_storage_settled_or_isolated: true,
        }),
        Ok(())
    );
    assert!(machine.drained());
    assert_eq!(
        machine.re_register_old_storage(true, true, foreign_operation),
        Err(SwitchError::Rejected {
            stage: SwitchState::TargetActive,
            reason: RejectReason::ReusesOldReceipt,
        })
    );
    assert_eq!(
        machine.re_register_old_storage(true, true, machine.operation),
        Ok(())
    );
    assert!(machine
        .re_register_old_storage(true, false, machine.operation)
        .is_err());
}

#[test]
fn expired_trial_confirmation_does_not_update_preference_and_isolates() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_safe(&mut machine);
    assert_eq!(machine.publish_target_feedback(), Ok(()));
    assert_eq!(
        machine.present_target_first_frame(clock(50), &first_frame_evidence()),
        Ok(SwitchState::TargetFirstFrame)
    );
    assert_eq!(
        machine.open_ordinary_trial(
            StageClock {
                now_ns: 60,
                deadline_ns: 100,
            },
            true,
        ),
        Ok(SwitchState::TargetActive)
    );

    assert_eq!(
        machine.confirm_retention(clock(101)),
        Err(SwitchError::DeadlineExpired {
            stage: SwitchState::TargetActive,
        })
    );
    assert!(machine.isolated());
    assert!(!machine.retention_confirmed());
    assert!(!machine.preference_updated());
    assert_eq!(
        machine.confirm_retention(clock(102)),
        Err(SwitchError::WrongState {
            expected: SwitchState::TargetActive,
            actual: SwitchState::RecoverOrIsolate,
        })
    );
    assert!(!machine.preference_updated());

    let mut legal = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_active(&mut legal);
    assert_eq!(legal.confirm_retention(clock(70)), Ok(()));
    assert!(legal.retention_confirmed());
    assert!(legal.preference_updated());
}

#[test]
fn old_storage_reregistration_requires_current_operation_receipt() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut old = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_active(&mut old);
    assert_eq!(old.confirm_retention(clock(70)), Ok(()));
    assert_eq!(old.begin_drain(), Ok(()));
    assert_eq!(
        old.finish_drain(&DrainEvidence {
            old_generation_refuses_work: true,
            readers_reconciled: true,
            old_storage_settled_or_isolated: true,
        }),
        Ok(())
    );
    let old_receipt = old.operation;
    assert_eq!(old.re_register_old_storage(true, true, old_receipt), Ok(()));

    let outcome = old.non_plan_trigger(&NonPlanTrigger::ForcedRevoke {
        gpu: GPU_B,
        stop_scan_proven: true,
    });
    assert!(!outcome.auto_switch);
    assert_eq!(old.state(), SwitchState::RecoverOrIsolate);
    assert!(!old.old_device_accepts_new_work());
    assert_eq!(
        old.accept_recovery_route(RecoveryRoute::TrustedSafetyUnderlay, true),
        Ok(RecoveryRoute::TrustedSafetyUnderlay)
    );
    let recovery = RecoveryEvidence {
        current_permission: true,
        new_route: true,
        physical_safety: true,
        full_new_frame: true,
        ..RecoveryEvidence::default()
    };
    let new = old
        .restart_old_seat_as_new_operation(&mut issuer, &recovery)
        .expect("new operation after recovery");
    let new_receipt = new.operation;
    assert_ne!(old_receipt, new_receipt);
    assert!(issuer.was_issued(old_receipt));
    assert!(issuer.was_issued(new_receipt));
    assert_eq!(
        new.request.request_revision,
        old.request.request_revision + 1
    );
    assert_eq!(
        new.request.authority_generation,
        old.request.authority_generation + 1
    );
    assert_eq!(
        new.request.source_output_generation,
        old.request.source_output_generation + 1
    );
    assert_eq!(
        new.request.target_output_generation,
        old.request.target_output_generation + 1
    );
    assert_eq!(
        new.re_register_old_storage(true, true, old_receipt),
        Err(SwitchError::Rejected {
            stage: SwitchState::TargetActive,
            reason: RejectReason::ReusesOldReceipt,
        })
    );
    assert_eq!(new.re_register_old_storage(true, true, new_receipt), Ok(()));
}

#[test]
fn switch_probe_rejections_leave_source_active_and_prepare_abort_returns_to_source() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    let mut unauthorized = probe_evidence();
    unauthorized.device_permission = false;
    assert_eq!(
        machine.probe(clock(10), &unauthorized),
        Err(SwitchError::Rejected {
            stage: SwitchState::Probe,
            reason: RejectReason::Unauthorized,
        })
    );
    assert_eq!(machine.state(), SwitchState::SourceActive);
    assert!(machine.old_device_accepts_new_work());

    let mut busy = probe_evidence();
    busy.target_busy = true;
    assert_eq!(
        machine.probe(clock(15), &busy),
        Err(SwitchError::Rejected {
            stage: SwitchState::Probe,
            reason: RejectReason::Busy,
        })
    );
    assert_eq!(machine.state(), SwitchState::SourceActive);

    let expired = StageClock {
        now_ns: 100,
        deadline_ns: 50,
    };
    assert_eq!(
        machine.probe(expired, &probe_evidence()),
        Err(SwitchError::DeadlineExpired {
            stage: SwitchState::Probe,
        })
    );
    assert_eq!(machine.state(), SwitchState::SourceActive);

    assert_eq!(
        machine.probe(clock(20), &probe_evidence()),
        Ok(SwitchState::Probe)
    );
    let mut bad_prepare = prepare_evidence();
    bad_prepare.prepare_scope_authorized = false;
    assert_eq!(
        machine.prepare(clock(30), &bad_prepare),
        Err(SwitchError::Rejected {
            stage: SwitchState::Prepare,
            reason: RejectReason::PrepareNotAuthorized,
        })
    );
    assert_eq!(machine.state(), SwitchState::SourceActive);
    assert!(machine.candidate_torn_down());
    assert!(machine.old_road_ticket_settled());
    assert!(machine.source_continues());
}

#[test]
fn switch_trial_presentation_must_not_contain_ordinary_pixels_or_target_input() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    assert_eq!(
        machine.probe(clock(10), &probe_evidence()),
        Ok(SwitchState::Probe)
    );
    let mut prepare = prepare_evidence();
    prepare.trial_presentation = Some(TrialPresentation {
        separately_approved_target: true,
        trusted_underlay_only: true,
        test_image_only: true,
        ordinary_pixels: true,
        target_input_opened: false,
    });
    assert_eq!(
        machine.prepare(clock(20), &prepare),
        Err(SwitchError::Rejected {
            stage: SwitchState::Prepare,
            reason: RejectReason::OrdinaryPixelsInTrial,
        })
    );
    assert_eq!(machine.state(), SwitchState::SourceActive);

    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    assert_eq!(
        machine.probe(clock(10), &probe_evidence()),
        Ok(SwitchState::Probe)
    );
    let mut prepare = prepare_evidence();
    prepare.trial_presentation = Some(TrialPresentation {
        separately_approved_target: true,
        trusted_underlay_only: true,
        test_image_only: true,
        ordinary_pixels: false,
        target_input_opened: false,
    });
    assert_eq!(
        machine.prepare(clock(20), &prepare),
        Ok(SwitchState::Prepare)
    );
}

#[test]
fn switch_close_old_road_unknown_write_isolates_and_recovery_requires_full_proof() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_safe(&mut machine);

    assert_eq!(
        machine.accept_recovery_route(RecoveryRoute::TrustedSafetyUnderlay, false),
        Err(SwitchError::Rejected {
            stage: SwitchState::RecoverOrIsolate,
            reason: RejectReason::RecoveryNotProven,
        })
    );
    assert!(machine.isolated());
    let mut new_operation = RecoveryEvidence {
        current_permission: true,
        new_route: true,
        physical_safety: true,
        full_new_frame: true,
        test_only_success: false,
        import_success: false,
        feedback_done: false,
    };
    let restarted = machine
        .restart_old_seat_as_new_operation(&mut issuer, &new_operation)
        .expect("full recovery evidence restarts as a new operation");
    assert_ne!(restarted.operation, machine.operation);
    assert_eq!(restarted.request.request_revision, 2);
    assert_eq!(restarted.request.authority_generation, 2);
    assert_eq!(restarted.request.target_output_generation, 2);
    assert_eq!(restarted.state(), SwitchState::SourceActive);

    new_operation.full_new_frame = false;
    new_operation.test_only_success = true;
    assert_eq!(
        machine.restart_old_seat_as_new_operation(&mut issuer, &new_operation),
        Err(SwitchError::Rejected {
            stage: SwitchState::RecoverOrIsolate,
            reason: RejectReason::TestOnlyNotQualification,
        })
    );

    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    assert_eq!(
        machine.probe(clock(10), &probe_evidence()),
        Ok(SwitchState::Probe)
    );
    assert_eq!(
        machine.prepare(clock(20), &prepare_evidence()),
        Ok(SwitchState::Prepare)
    );
    let mut unknown = close_old_road_evidence();
    unknown.write_result_unknown = true;
    assert_eq!(
        machine.close_old_road(clock(30), &unknown),
        Err(SwitchError::Rejected {
            stage: SwitchState::CloseOldRoad,
            reason: RejectReason::UnknownWriteResult,
        })
    );
    assert!(machine.isolated());
}

#[test]
fn switch_target_safe_rejects_import_and_feedback_done_as_qualification() {
    for (mut evidence, reason) in [
        (
            TargetSafeEvidence {
                import_success: true,
                ..target_safe_evidence()
            },
            RejectReason::ImportSuccessNotQualification,
        ),
        (
            TargetSafeEvidence {
                feedback_done: true,
                ..target_safe_evidence()
            },
            RejectReason::FeedbackDoneNotQualification,
        ),
    ] {
        evidence.trusted_safety_frame_presented = false;
        let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
        let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
        assert_eq!(
            machine.probe(clock(10), &probe_evidence()),
            Ok(SwitchState::Probe)
        );
        assert_eq!(
            machine.prepare(clock(20), &prepare_evidence()),
            Ok(SwitchState::Prepare)
        );
        assert_eq!(
            machine.close_old_road(clock(30), &close_old_road_evidence()),
            Ok(SwitchState::CloseOldRoad)
        );
        assert_eq!(
            machine.reach_target_safe(clock(40), &evidence),
            Err(SwitchError::Rejected {
                stage: SwitchState::TargetSafe,
                reason,
            })
        );
        assert!(machine.isolated());
    }
}

#[test]
fn switch_first_frame_requires_full_ordinary_actual_flip_and_current_revisions() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_safe(&mut machine);
    let mut not_flipped = first_frame_evidence();
    not_flipped.actually_flipped = false;
    assert_eq!(
        machine.present_target_first_frame(clock(50), &not_flipped),
        Err(SwitchError::Rejected {
            stage: SwitchState::TargetFirstFrame,
            reason: RejectReason::NotActuallyFlipped,
        })
    );
    assert!(machine.isolated());

    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    advance_to_target_safe(&mut machine);
    let mut stale = first_frame_evidence();
    stale.target_authorization_current = false;
    assert_eq!(
        machine.present_target_first_frame(clock(50), &stale),
        Err(SwitchError::Rejected {
            stage: SwitchState::TargetFirstFrame,
            reason: RejectReason::TargetAuthorityStale,
        })
    );
    assert!(machine.isolated());
}

#[test]
fn non_plan_triggers_invalidate_access_and_do_not_auto_switch() {
    let mut issuer = seatloomd::gpu_switch::OperationIssuer::new();
    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    let outcome = machine.non_plan_trigger(&NonPlanTrigger::ConnectorUnplug {
        output: OUTPUT_A,
        stop_scan_proven: false,
    });
    assert!(outcome.invalidated_layout);
    assert!(outcome.write_gate_invalidated);
    assert!(outcome.input_sealed);
    assert!(!outcome.ordinary_input_open);
    assert!(outcome.scope_isolated);
    assert_eq!(outcome.isolated_seats, vec![1]);
    assert!(outcome.replug_probes_new_generation);
    assert!(!outcome.auto_switch);

    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    let reset = machine.non_plan_trigger(&NonPlanTrigger::GpuReset {
        gpu: GPU_A,
        shared_fault: true,
        shared_fault_independence_proven: false,
        related_seats: vec![1, 2],
    });
    let bump = reset.generation_bump.expect("GPU reset bumps generations");
    assert_eq!(bump.device, 1);
    assert_eq!(bump.context, 1);
    assert_eq!(bump.queue, 1);
    assert_eq!(bump.resource, 1);
    assert_eq!(bump.capability, 1);
    assert!(reset.safety_underlay_reproval_required);
    assert!(reset.full_frame_reproval_required);
    assert_eq!(reset.isolated_seats, vec![1, 2]);
    assert!(reset.scope_isolated);

    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    let crash = machine.non_plan_trigger(&NonPlanTrigger::WorkerCrash {
        gpu: GPU_B,
        host_alive: true,
        audience_continuous: true,
        authorization_continuous: true,
        scan_continuous: true,
        trusted_replacement_required: false,
    });
    assert!(crash.rebuilt_instance);
    assert!(crash.replay_full_projection);
    assert!(crash.re_grant_import_required);
    assert!(crash.last_frame_kept);
    assert!(crash.input_sealed);
    assert!(!crash.ordinary_input_open);

    let mut machine = SwitchMachine::begin(&mut issuer, switch_request());
    let crash = machine.non_plan_trigger(&NonPlanTrigger::WorkerCrash {
        gpu: GPU_B,
        host_alive: true,
        audience_continuous: true,
        authorization_continuous: true,
        scan_continuous: true,
        trusted_replacement_required: true,
    });
    assert!(!crash.last_frame_kept);
}

#[test]
fn role_generations_and_observed_client_device_are_not_inferred() {
    let roles = OutputPathRoles::new(
        seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_A,
            generation: 1,
        },
        seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_B,
            generation: 1,
        },
        GPU_A,
        ClientRenderDevice::Unknown,
    );
    assert_eq!(roles.client, ClientRenderDevice::Unknown);
    let key = ResourceGenerationKey {
        subject: 1,
        purpose: ResourcePurpose::Sampling,
        renderer_generation: 3,
        executor_generation: 4,
        output_generation: 5,
    };
    assert!(key.matches(&key));
    assert!(!key.matches(&key.current_for(ResourcePurpose::Prepare, 5)));
    assert!(!key.matches(&key.current_for(ResourcePurpose::Sampling, 6)));
    let mut roles = roles;
    roles.observe_client(GPU_A, GPU_B);
    assert_eq!(
        roles.client,
        ClientRenderDevice::Observed {
            allocation: GPU_A,
            render: GPU_B,
        }
    );
}

#[test]
fn four_path_selection_exposes_cost_and_mirror_counts_one_area_two_readers() {
    let same_gpu = path_request(vec![window(GPU_B, 1, 1200, false, false, false)]);
    let same = select_output_path(&same_gpu);
    assert_eq!(same.selected, Some(OutputPath::SameGpuMultiContext));
    let same_cost = same.cost.expect("same-gpu cost");
    assert_eq!(same_cost.explicit_copies, 0);
    assert_eq!(same_cost.transfer_bytes, 0);
    assert_eq!(same_cost.read_tickets, 1);

    let mut handoff = path_request(vec![window(GPU_A, 1, 1200, false, false, false)]);
    handoff.composition_gpu = GPU_A;
    handoff.composition_generation = 1;
    handoff.final_frame = HandoffSupport {
        direct_import: false,
        gpu_copy: true,
        relay: false,
    };
    let handoff_selection = select_output_path(&handoff);
    assert_eq!(
        handoff_selection.selected,
        Some(OutputPath::FinalFrameHandoff)
    );
    let handoff_cost = handoff_selection.cost.expect("handoff cost");
    assert_eq!(handoff_cost.explicit_copies, 1);
    assert_eq!(handoff_cost.transfer_bytes, 33_177_600);

    let per_window = path_request(vec![
        window(GPU_A, 1, 1000, false, true, false),
        window(GPU_A, 1, 2000, false, true, false),
    ]);
    let per_window_selection = select_output_path(&per_window);
    assert_eq!(
        per_window_selection.selected,
        Some(OutputPath::PerWindowImport)
    );
    let per_window_cost = per_window_selection.cost.expect("per-window cost");
    assert_eq!(per_window_cost.explicit_copies, 2);
    assert_eq!(per_window_cost.transfer_bytes, 3000);

    let mut mirror = path_request(vec![window(GPU_A, 1, 1200, true, false, false)]);
    mirror.composition_gpu = GPU_B;
    mirror.composition_generation = 1;
    mirror.mirror = Some(MirrorSupport {
        other_output: OUTPUT_A,
        transform_equivalent: true,
        color_equivalent: true,
        occlusion_equivalent: true,
        import_sync_equivalent: true,
    });
    let mirror_selection = select_output_path(&mirror);
    assert_eq!(mirror_selection.selected, Some(OutputPath::Mirror));
    let mirror_cost = mirror_selection.cost.expect("mirror cost");
    assert_eq!(mirror_cost.read_tickets, 2);

    let mirror_support = MirrorSupport {
        other_output: OUTPUT_A,
        transform_equivalent: true,
        color_equivalent: true,
        occlusion_equivalent: true,
        import_sync_equivalent: true,
    };
    for (support, expected_copies, expected_bytes, expected_relay) in [
        (
            HandoffSupport {
                direct_import: true,
                gpu_copy: false,
                relay: false,
            },
            0,
            0,
            0,
        ),
        (
            HandoffSupport {
                direct_import: false,
                gpu_copy: true,
                relay: false,
            },
            1,
            33_177_600,
            0,
        ),
        (
            HandoffSupport {
                direct_import: false,
                gpu_copy: false,
                relay: true,
            },
            2,
            66_355_200,
            2,
        ),
    ] {
        let mut request = path_request(vec![window(GPU_B, 1, 1200, false, false, false)]);
        request.composition_gpu = GPU_A;
        request.composition_generation = 1;
        request.final_frame = support;
        request.mirror = Some(mirror_support.clone());
        let selection = select_output_path(&request);
        let cost = selection
            .candidates
            .iter()
            .find(|cost| cost.path == OutputPath::Mirror)
            .expect("mirror candidate");
        assert_eq!(cost.explicit_copies, expected_copies);
        assert_eq!(cost.transfer_bytes, expected_bytes);
        assert_eq!(cost.relay_segments, expected_relay);
        assert_eq!(cost.read_tickets, 2);
    }

    let mut non_equivalent = mirror.clone();
    non_equivalent.mirror = Some(MirrorSupport {
        other_output: OUTPUT_A,
        transform_equivalent: true,
        color_equivalent: false,
        occlusion_equivalent: true,
        import_sync_equivalent: true,
    });
    let non_equivalent_selection = select_output_path(&non_equivalent);
    assert_ne!(non_equivalent_selection.selected, Some(OutputPath::Mirror));

    let mut software = path_request(vec![window(GPU_A, 1, 1200, false, false, false)]);
    software.hardware_available = false;
    software.software_proven = true;
    let software_selection = select_output_path(&software);
    assert!(software_selection.software_fallback);
    assert_eq!(software_selection.selected, None);
}

#[test]
fn copy_count_matrix_matches_same_card_cross_card_and_failed_attempt() {
    let same = select_output_path(&path_request(vec![window(
        GPU_B, 1, 1200, false, false, false,
    )]));
    assert_eq!(same.cost.expect("same card cost").explicit_copies, 0);

    let direct = select_output_path(&path_request(vec![window(
        GPU_A, 1, 1200, true, false, false,
    )]));
    assert_eq!(direct.cost.expect("direct import cost").explicit_copies, 0);

    let mut one_product = path_request(vec![window(GPU_A, 1, 1200, false, false, false)]);
    one_product.composition_gpu = GPU_A;
    one_product.composition_generation = 1;
    one_product.final_frame = HandoffSupport {
        direct_import: false,
        gpu_copy: true,
        relay: false,
    };
    assert_eq!(
        select_output_path(&one_product)
            .cost
            .expect("one product copy")
            .explicit_copies,
        1
    );

    let three_windows = select_output_path(&path_request(vec![
        window(GPU_A, 1, 1000, false, true, false),
        window(GPU_A, 1, 1000, false, true, false),
        window(GPU_A, 1, 1000, false, true, false),
    ]));
    assert_eq!(
        three_windows
            .cost
            .expect("three window copies")
            .explicit_copies,
        3
    );

    let failed = plan_copy(&CopyPlanInput {
        source: seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_A,
            generation: 1,
        },
        target: seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_B,
            generation: 1,
        },
        bytes: 1200,
        source_knowledge: SourceKnowledge::Readable,
        protected_content: false,
        direct_import_verified: false,
        single_gpu_copy_proven: false,
        relay_proven: false,
    });
    assert_eq!(failed.decision, CopyDecision::Unreadable);
    assert_eq!(failed.explicit_copies, 0);
    assert!(failed.segments.is_empty());
}

#[test]
fn preparation_budget_withdraws_candidate_but_never_evicts_unsettled_storage() {
    let mut budget = OutputPreparationBudget::new(1);
    assert_eq!(
        budget.prepare(1),
        PrepareAdmission::Prepared {
            withdrew_candidate: false
        }
    );
    assert_eq!(
        budget.prepare(2),
        PrepareAdmission::Prepared {
            withdrew_candidate: true
        }
    );
    assert_eq!(budget.prepared, Some(2));
    assert!(!budget.settle_old_storage(false));
    budget.old_unsettled_storage = 1;
    budget.prepared = None;
    assert_eq!(
        budget.prepare(3),
        PrepareAdmission::Rejected {
            reason: "unsettled_storage_at_limit"
        }
    );
    assert!(budget.settle_old_storage(true));
    assert_eq!(budget.old_unsettled_storage, 0);
}

#[test]
fn feedback_templates_enforce_main_device_v6_sampling_and_immutable_snapshots() {
    let v4 = feedback_template(FeedbackVersion::V4, Some(GPU_A));
    assert_eq!(validate_feedback(&v4), Ok(()));
    let missing_main = feedback_template(FeedbackVersion::V4, None);
    assert_eq!(
        validate_feedback(&missing_main),
        Err(FeedbackError::MissingMainDevice)
    );
    let mut unreadable = v4.clone();
    unreadable.tranches[1].readable_on_main = false;
    assert_eq!(
        validate_feedback(&unreadable),
        Err(FeedbackError::MainDeviceCannotRead)
    );
    let mut no_main_tranche = v4.clone();
    no_main_tranche.main_device = Some(999);
    assert_eq!(
        validate_feedback(&no_main_tranche),
        Err(FeedbackError::NoMainDeviceTranche)
    );

    let v6 = feedback_template(FeedbackVersion::V6, None);
    assert_eq!(validate_feedback(&v6), Ok(()));
    let forbidden = feedback_template(FeedbackVersion::V6, Some(GPU_A));
    assert_eq!(
        validate_feedback(&forbidden),
        Err(FeedbackError::MainDeviceForbidden)
    );
    let mut no_sampling = v6.clone();
    for tranche in &mut no_sampling.tranches {
        tranche.flags.sampling = false;
        tranche.flags.scanout = true;
    }
    assert_eq!(
        validate_feedback(&no_sampling),
        Err(FeedbackError::NoSamplingTranche)
    );
    let mut unproven = v6.clone();
    unproven.tranches[1].sampling_path_proven = false;
    assert_eq!(
        validate_feedback(&unproven),
        Err(FeedbackError::SamplingPathUnproven)
    );
    let mut zero_flags = v6.clone();
    zero_flags.tranches[1].flags = TrancheFlags::default();
    assert_eq!(
        validate_feedback(&zero_flags),
        Err(FeedbackError::ZeroFlags)
    );
    let mut scanout_unqualified = v4.clone();
    scanout_unqualified.tranches[0].preserves_sampling = false;
    assert_eq!(
        validate_feedback(&scanout_unqualified),
        Err(FeedbackError::ScanoutNotQualified)
    );

    let mut stream = FeedbackStream::new(FeedbackVersion::V4);
    assert_eq!(stream.publish_if_changed(&v4), Ok(Some(1)));
    assert!(stream.active().is_none());
    assert_eq!(
        stream.publish_if_changed(&v4),
        Err(FeedbackError::PendingTable)
    );
    assert_eq!(stream.done(), Err(FeedbackError::TrancheIncomplete));
    assert_eq!(
        stream.tranche_done(1),
        Err(FeedbackError::TrancheOutOfOrder)
    );
    assert_eq!(stream.tranche_done(0), Ok(()));
    assert_eq!(
        stream.tranche_done(0),
        Err(FeedbackError::DuplicateTrancheDone)
    );
    assert_eq!(stream.tranche_done(1), Ok(()));
    assert_eq!(stream.done(), Ok(1));
    assert_eq!(stream.active().expect("active snapshot").table_index, 1);
    assert_eq!(stream.publish_if_changed(&v4), Ok(None));

    let mut changed = v4.clone();
    changed.tranches[1].formats = vec![FormatModifier::explicit(FOURCC, 1)];
    assert_eq!(stream.publish_if_changed(&changed), Ok(Some(2)));
    assert_eq!(stream.active().expect("old snapshot").table_index, 1);
    assert_eq!(stream.tranche_done(0), Ok(()));
    assert_eq!(stream.tranche_done(1), Ok(()));
    assert_eq!(stream.done(), Ok(2));
    assert_eq!(stream.active().expect("new snapshot").table_index, 2);

    let stream_v6 = FeedbackStream::new(FeedbackVersion::V6);
    assert_eq!(stream_v6.version(), FeedbackVersion::V6);
}

#[test]
fn main_device_selection_and_different_device_linear_requirement() {
    let facts = MainDeviceFacts {
        output: OUTPUT_A,
        samplable_path_device: Some(GPU_A),
        product_transfer_only: false,
        app_source_readable: true,
        app_source_composition_device: Some(GPU_B),
    };
    assert_eq!(select_main_device(&facts), Some(GPU_A));
    let product_only = MainDeviceFacts {
        product_transfer_only: true,
        ..facts
    };
    assert_eq!(select_main_device(&product_only), Some(GPU_B));
    let unreadable = MainDeviceFacts {
        app_source_readable: false,
        ..product_only
    };
    assert_eq!(select_main_device(&unreadable), None);

    let template = feedback_template(FeedbackVersion::V4, Some(GPU_A));
    let snapshot = seatloomd::gpu_switch::FeedbackSnapshot {
        version: template.version,
        main_device: template.main_device,
        tranches: template.tranches.clone(),
        table_index: 1,
    };
    assert_eq!(
        validate_allocation(
            &snapshot,
            &allocation(FeedbackVersion::V4, GPU_A, AllocationModifier::Explicit(0))
        ),
        Ok(())
    );
    assert_eq!(
        validate_allocation(
            &snapshot,
            &allocation(FeedbackVersion::V4, GPU_B, AllocationModifier::Unspecified)
        ),
        Err(FeedbackError::DifferentDeviceRequiresLinear)
    );
    assert_eq!(
        validate_allocation(
            &snapshot,
            &allocation(FeedbackVersion::V4, GPU_B, AllocationModifier::Implicit(0))
        ),
        Err(FeedbackError::ImplicitModifierNotProvenLinear)
    );
    assert_eq!(
        validate_allocation(
            &snapshot,
            &allocation(FeedbackVersion::V4, GPU_B, AllocationModifier::Explicit(0))
        ),
        Ok(())
    );
}

#[test]
fn feedback_endpoint_keeps_buffers_and_connection_after_failed_reimport() {
    let template = feedback_template(FeedbackVersion::V4, Some(GPU_A));
    let mut endpoint = completed_endpoint(FeedbackVersion::V4, &template);
    assert!(endpoint.connected());
    let request = allocation(FeedbackVersion::V4, GPU_A, AllocationModifier::Explicit(0));
    assert_eq!(
        endpoint.create_buffer(1, &request, 7),
        CreateBufferResult::Created
    );
    assert_eq!(endpoint.feedback_done(), Err(FeedbackError::NoTable));
    assert!(endpoint.buffer(1).is_some());

    let invalid = AllocationRequest {
        fourcc: 0xdead_beef,
        ..request.clone()
    };
    assert_eq!(
        endpoint.create_buffer(2, &invalid, 8),
        CreateBufferResult::Failed
    );
    assert_eq!(
        endpoint.reimport_existing(1, &invalid, 8),
        ReimportResult::Failed
    );
    assert!(endpoint.connected());
    assert_eq!(
        endpoint
            .buffer(1)
            .expect("buffer retained")
            .content_revision,
        7
    );
    assert!(!endpoint.buffer(1).expect("buffer retained").imported);

    assert_eq!(
        endpoint.reimport_existing(1, &request, 9),
        ReimportResult::Imported
    );
    assert_eq!(
        endpoint
            .buffer(1)
            .expect("buffer retained")
            .content_revision,
        9
    );

    let mut next = template.clone();
    next.tranches[1].formats = vec![FormatModifier::explicit(FOURCC, 5)];
    assert_eq!(endpoint.stream.publish_if_changed(&next), Ok(Some(2)));
    assert_eq!(endpoint.stream.tranche_done(0), Ok(()));
    assert_eq!(endpoint.stream.tranche_done(1), Ok(()));
    assert_eq!(endpoint.feedback_done(), Ok(2));
    assert!(endpoint.buffer(1).is_some());
    assert!(endpoint.connected());
}

#[test]
fn output_and_surface_selection_follow_main_area_mirror_and_layout_rules() {
    let outputs = vec![
        output_candidate(OUTPUT_A, true, 100, 1, false, None),
        output_candidate(OUTPUT_B, true, 200, 2, true, None),
    ];
    assert_eq!(
        select_default_output(&outputs),
        Some((OUTPUT_B, SelectionReason::MainDefault))
    );
    let mut no_main = outputs.clone();
    no_main[1].main = false;
    assert_eq!(
        select_default_output(&no_main),
        Some((OUTPUT_A, SelectionReason::NextValid))
    );
    assert_eq!(select_default_output(&[]), None);

    let mirror_group = vec![
        output_candidate(OUTPUT_A, true, 400, 1, false, Some(7)),
        output_candidate(OUTPUT_B, true, 400, 2, false, Some(7)),
        output_candidate(20, true, 700, 3, false, None),
    ];
    assert_eq!(
        select_surface_output(&mirror_group, None),
        Some((20, SelectionReason::LargestArea))
    );

    let equal = vec![
        output_candidate(OUTPUT_A, true, 200, 1, false, None),
        output_candidate(OUTPUT_B, true, 200, 2, true, None),
    ];
    assert_eq!(
        select_surface_output(&equal, None),
        Some((OUTPUT_B, SelectionReason::MainAmongLargest))
    );
    assert_eq!(
        select_surface_output(&equal, Some(OUTPUT_A)),
        Some((OUTPUT_A, SelectionReason::EqualAreaKeepsPreferred))
    );
    let mut both_secondary = equal.clone();
    both_secondary[0].mirror_group = Some(7);
    both_secondary[1].mirror_group = Some(7);
    both_secondary[1].main = false;
    assert_eq!(
        select_surface_output(&both_secondary, None),
        Some((OUTPUT_A, SelectionReason::LayoutOrder))
    );
}

#[test]
fn preference_debounces_250ms_continuous_lead_and_withdraws_revoked_target_immediately() {
    let a_larger = vec![
        output_candidate(OUTPUT_A, true, 300, 1, false, None),
        output_candidate(OUTPUT_B, true, 200, 2, true, None),
    ];
    let b_larger = vec![
        output_candidate(OUTPUT_A, true, 200, 1, false, None),
        output_candidate(OUTPUT_B, true, 300, 2, true, None),
    ];
    let equal = vec![
        output_candidate(OUTPUT_A, true, 250, 1, false, None),
        output_candidate(OUTPUT_B, true, 250, 2, true, None),
    ];

    let mut preference = FeedbackPreference::new();
    assert_eq!(
        preference.observe(0, &a_larger),
        PreferenceAction::Unchanged { preferred: None }
    );
    preference.set_target_safe(true);
    assert_eq!(
        preference.observe(1_000, &b_larger),
        PreferenceAction::Updated {
            preferred: OUTPUT_B
        }
    );
    assert_eq!(preference.preferred(), Some(OUTPUT_B));

    assert_eq!(
        preference.observe(2_000, &a_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_A
        }
    );
    assert_eq!(
        preference.observe(2_000 + 249_999_999, &a_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_A
        }
    );
    assert_eq!(
        preference.observe(2_000 + 250_000_000, &a_larger),
        PreferenceAction::Updated {
            preferred: OUTPUT_A
        }
    );

    assert_eq!(
        preference.observe(3_000, &b_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_B
        }
    );
    assert_eq!(
        preference.observe(3_100, &equal),
        PreferenceAction::Unchanged {
            preferred: Some(OUTPUT_A)
        }
    );
    assert_eq!(
        preference.observe(3_200, &b_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_B
        }
    );
    assert_eq!(
        preference.observe(3_200 + 100, &b_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_B
        }
    );

    let revoked = vec![
        output_candidate(OUTPUT_A, false, 300, 1, false, None),
        output_candidate(OUTPUT_B, true, 300, 2, true, None),
    ];
    assert_eq!(
        preference.observe(4_000, &revoked),
        PreferenceAction::Withdrawn
    );
    assert_eq!(preference.preferred(), None);

    let mut unsafe_gap = FeedbackPreference::new();
    unsafe_gap.set_target_safe(true);
    assert_eq!(
        unsafe_gap.observe(1_000, &b_larger),
        PreferenceAction::Updated {
            preferred: OUTPUT_B
        }
    );
    assert_eq!(
        unsafe_gap.observe(2_000, &a_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_A
        }
    );
    unsafe_gap.set_target_safe(false);
    assert_eq!(
        unsafe_gap.observe(2_100, &a_larger),
        PreferenceAction::Unchanged {
            preferred: Some(OUTPUT_B)
        }
    );
    unsafe_gap.set_target_safe(true);
    assert_eq!(
        unsafe_gap.observe(2_300, &a_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_A
        }
    );
    assert_eq!(
        unsafe_gap.observe(2_300 + 249_999_999, &a_larger),
        PreferenceAction::Pending {
            candidate: OUTPUT_A
        }
    );
    assert_eq!(
        unsafe_gap.observe(2_300 + 250_000_000, &a_larger),
        PreferenceAction::Updated {
            preferred: OUTPUT_A
        }
    );

    let revoked_b = vec![
        output_candidate(OUTPUT_A, true, 300, 1, false, None),
        output_candidate(OUTPUT_B, false, 300, 2, true, None),
    ];
    let mut revoked_while_unsafe = FeedbackPreference::new();
    revoked_while_unsafe.set_target_safe(true);
    assert_eq!(
        revoked_while_unsafe.observe(1_000, &b_larger),
        PreferenceAction::Updated {
            preferred: OUTPUT_B
        }
    );
    revoked_while_unsafe.set_target_safe(false);
    assert_eq!(
        revoked_while_unsafe.observe(1_100, &revoked_b),
        PreferenceAction::Withdrawn
    );
    assert_eq!(revoked_while_unsafe.preferred(), None);
}

#[test]
fn copy_plan_degrades_from_direct_import_through_single_copy_to_two_segment_relay() {
    let base = CopyPlanInput {
        source: seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_A,
            generation: 1,
        },
        target: seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_B,
            generation: 1,
        },
        bytes: 33_177_600,
        source_knowledge: SourceKnowledge::Readable,
        protected_content: false,
        direct_import_verified: false,
        single_gpu_copy_proven: false,
        relay_proven: false,
    };

    let direct = plan_copy(&CopyPlanInput {
        direct_import_verified: true,
        ..base.clone()
    });
    assert_eq!(direct.decision, CopyDecision::DirectImport);
    assert_eq!(direct.explicit_copies, 0);
    assert!(direct.segments.is_empty());

    let single = plan_copy(&CopyPlanInput {
        single_gpu_copy_proven: true,
        ..base.clone()
    });
    assert_eq!(single.decision, CopyDecision::SingleGpuCopy);
    assert_eq!(single.explicit_copies, 1);
    assert_eq!(single.segments.len(), 1);
    assert_eq!(single.segments[0].stage, CopySegmentStage::SourceToTarget);

    let relay = plan_copy(&CopyPlanInput {
        relay_proven: true,
        ..base.clone()
    });
    assert_eq!(relay.decision, CopyDecision::SystemMemoryRelay);
    assert_eq!(relay.explicit_copies, 2);
    assert_eq!(relay.segments.len(), 2);
    assert_eq!(relay.segments[0].stage, CopySegmentStage::SourceToRelay);
    assert_eq!(relay.segments[1].stage, CopySegmentStage::RelayToTarget);
    assert_eq!(relay.segments[0].explicit_copies, 1);
    assert_eq!(relay.segments[1].explicit_copies, 1);

    let unreadable = plan_copy(&CopyPlanInput {
        source_knowledge: SourceKnowledge::Unreadable,
        ..base.clone()
    });
    assert_eq!(unreadable.decision, CopyDecision::Unreadable);
    let disposition = unreadable.disposition.expect("unreadable disposition");
    assert!(disposition.withdrew_pixel);
    assert!(disposition.withdrew_hit);
    assert!(disposition.kept_window);
    assert!(disposition.kept_endpoint);
    assert!(disposition.kept_connection);
    assert!(disposition.kept_logical_state);
    assert!(disposition.redrew_background);
    assert!(disposition.recovers_on_new_content);

    let unknown = plan_copy(&CopyPlanInput {
        source_knowledge: SourceKnowledge::Unknown,
        ..base.clone()
    });
    assert_eq!(unknown.decision, CopyDecision::Unknown);

    let protected = plan_copy(&CopyPlanInput {
        protected_content: true,
        direct_import_verified: true,
        single_gpu_copy_proven: true,
        relay_proven: true,
        ..base
    });
    assert_eq!(protected.decision, CopyDecision::ProtectedPathOnly);
    assert!(protected.protected_path_only);
    assert!(!protected.ordinary_copy_allowed);
    assert_eq!(protected.explicit_copies, 0);
    assert!(protected.segments.is_empty());
}

fn authorization() -> CopyAuthorization {
    CopyAuthorization {
        source_authorization_current: true,
        target_authorization_current: true,
        capability_proven: true,
        c_us2_binding_current: true,
    }
}

#[test]
fn copy_segment_settles_only_own_ticket_and_target_needs_write_ready_edge() {
    let mut engine = CopyEngine::new();
    let source = seatloomd::gpu_switch::DeviceGeneration {
        gpu: GPU_A,
        generation: 1,
    };
    let target = seatloomd::gpu_switch::DeviceGeneration {
        gpu: GPU_B,
        generation: 1,
    };
    let spec = CopySegmentSpec {
        stage: CopySegmentStage::SourceToTarget,
        source,
        target,
        executor: 9,
        executor_generation: 1,
        bytes: 33_177_600,
        input_acquired: true,
        copy_read_ticket: 100,
        target_write_ready_edge: 200,
        relay_source: None,
        authorization: authorization(),
    };
    let segment = engine.enqueue(spec.clone()).expect("segment enqueued");
    assert!(engine
        .enqueue(CopySegmentSpec {
            executor_generation: 1,
            copy_read_ticket: 101,
            target_write_ready_edge: 201,
            ..spec.clone()
        })
        .is_err());
    assert_eq!(
        engine.issue_target_ticket(segment, CopyTicketKind::TargetGpuRead),
        Err(CopyRejection::TargetNotWriteReady)
    );
    assert!(!engine.ticket(100).expect("copy ticket").settled);
    assert_eq!(
        engine.settle_ticket(100),
        Err(CopyRejection::InvalidTicketKind)
    );
    assert!(!engine.ticket(100).expect("copy ticket").settled);
    let completion = engine.complete_copy(segment, true).expect("copy completes");
    assert!(completion.copy_read_ticket_settled);
    assert!(completion.target_write_ready_proven);
    assert!(engine.ticket(100).expect("copy ticket").settled);
    assert_eq!(
        engine.settle_ticket(100),
        Err(CopyRejection::InvalidTicketKind)
    );
    assert!(engine.target_may_sample_or_scan(segment));

    let read = engine
        .issue_target_ticket(segment, CopyTicketKind::TargetGpuRead)
        .expect("read ticket");
    let scan = engine
        .issue_target_ticket(segment, CopyTicketKind::KmsScan)
        .expect("scan ticket");
    let capture = engine
        .issue_target_ticket(segment, CopyTicketKind::Capture)
        .expect("capture ticket");
    assert_ne!(read, scan);
    assert_ne!(scan, capture);
    assert_eq!(engine.settle_ticket(read), Ok(()));
    assert!(!engine.ticket(scan).expect("scan ticket").settled);
    assert!(!engine.ticket(capture).expect("capture ticket").settled);

    let mut reused = spec.clone();
    reused.executor_generation = 1;
    reused.executor = 9;
    reused.copy_read_ticket = 102;
    reused.target_write_ready_edge = 202;
    assert_eq!(engine.enqueue(reused), Err(CopyRejection::ExecutorReused));
    let mut stale = spec;
    stale.executor = 10;
    stale.copy_read_ticket = 103;
    stale.target_write_ready_edge = 203;
    stale.authorization.target_authorization_current = false;
    assert_eq!(
        engine.enqueue(stale),
        Err(CopyRejection::AuthorizationStale)
    );
}

#[test]
fn relay_second_stage_requires_first_write_ready_and_own_write_ready_gates_target() {
    let mut engine = CopyEngine::new();
    let source = seatloomd::gpu_switch::DeviceGeneration {
        gpu: GPU_A,
        generation: 1,
    };
    let relay = seatloomd::gpu_switch::DeviceGeneration {
        gpu: 0,
        generation: 0,
    };
    let target = seatloomd::gpu_switch::DeviceGeneration {
        gpu: GPU_B,
        generation: 1,
    };
    let first = engine
        .enqueue(CopySegmentSpec {
            stage: CopySegmentStage::SourceToRelay,
            source,
            target: relay,
            executor: 11,
            executor_generation: 1,
            bytes: 33_177_600,
            input_acquired: true,
            copy_read_ticket: 300,
            target_write_ready_edge: 400,
            relay_source: None,
            authorization: authorization(),
        })
        .expect("first relay segment");
    let second_spec = CopySegmentSpec {
        stage: CopySegmentStage::RelayToTarget,
        source: relay,
        target,
        executor: 12,
        executor_generation: 1,
        bytes: 33_177_600,
        input_acquired: true,
        copy_read_ticket: 301,
        target_write_ready_edge: 401,
        relay_source: None,
        authorization: authorization(),
    };
    assert_eq!(
        engine.enqueue(second_spec.clone()),
        Err(CopyRejection::RelaySourceMissing)
    );
    let ready_proof = RelaySourceProof {
        segment: first,
        executor_generation: 1,
        target_write_ready_edge: 400,
    };
    let mut ready_second = second_spec.clone();
    ready_second.relay_source = Some(ready_proof);
    assert_eq!(
        engine.enqueue(ready_second.clone()),
        Err(CopyRejection::RelaySourceNotReady)
    );
    assert!(engine.ticket(301).is_none());
    let mut wrong_edge = ready_second.clone();
    wrong_edge.relay_source = Some(RelaySourceProof {
        target_write_ready_edge: 999,
        ..ready_proof
    });
    assert_eq!(
        engine.enqueue(wrong_edge),
        Err(CopyRejection::RelaySourceMismatch)
    );
    let mut wrong_generation = ready_second.clone();
    wrong_generation.relay_source = Some(RelaySourceProof {
        executor_generation: 2,
        ..ready_proof
    });
    assert_eq!(
        engine.enqueue(wrong_generation),
        Err(CopyRejection::RelayGenerationMismatch)
    );
    let mut wrong_relay_generation = ready_second.clone();
    wrong_relay_generation.source = seatloomd::gpu_switch::DeviceGeneration {
        gpu: 0,
        generation: 1,
    };
    assert_eq!(
        engine.enqueue(wrong_relay_generation),
        Err(CopyRejection::RelayGenerationMismatch)
    );
    assert!(!engine.target_may_sample_or_scan(first));
    assert!(engine.complete_copy(first, false).is_ok());
    assert_eq!(
        engine.enqueue(ready_second.clone()),
        Err(CopyRejection::RelaySourceNotReady)
    );
    assert!(engine.complete_copy(first, true).is_ok());
    let second = engine.enqueue(ready_second).expect("second relay segment");
    assert!(!engine.target_may_sample_or_scan(first));
    assert!(!engine.target_may_sample_or_scan(second));

    let mut ledger = BufferReuseLedger::new();
    ledger.add_consumer(77, 300);
    ledger.add_consumer(77, 501);
    assert!(!ledger.reusable(77));
    assert!(ledger.settle_ticket(77, 300));
    assert!(!ledger.reusable(77));
    assert!(ledger.settle_ticket(77, 501));
    assert!(ledger.reusable(77));

    assert!(engine.complete_copy(second, false).is_ok());
    assert!(!engine.target_may_sample_or_scan(second));
    assert_eq!(
        engine.issue_target_ticket(second, CopyTicketKind::KmsScan),
        Err(CopyRejection::TargetNotWriteReady)
    );
    assert!(engine.complete_copy(second, true).is_ok());
    assert!(engine.target_may_sample_or_scan(second));
    assert!(engine
        .issue_target_ticket(second, CopyTicketKind::KmsScan)
        .is_ok());
    assert!(engine
        .issue_target_ticket(second, CopyTicketKind::TargetGpuRead)
        .is_ok());

    let mut failing_ledger = BufferReuseLedger::new();
    failing_ledger.add_consumer(88, 600);
    let failure = engine
        .fail_segment(second, CopyFault::Timeout, None)
        .expect("failure outcome");
    assert!(failure.task_terminated);
    assert!(!failure.old_ticket_migrated);
    assert!(failure.unknown_storage_isolated);
    assert!(failure.source_withdrawn);
    assert!(failing_ledger.isolate_ticket(88, 600));
    assert!(!failing_ledger.reusable(88));
    failing_ledger.prove_inaccessible(88);
    assert!(failing_ledger.reusable(88));
}

#[test]
fn surface_switch_and_effect_rebuild_constraints() {
    let xwayland = SurfaceSwitchUpdate {
        surface: 1,
        transport: SurfaceTransport::Xwayland,
        feedback_receiver: FeedbackReceiver::WaylandEndpoint,
        forces_dri3_reopen: false,
        waits_for_producer_reconnect: false,
    };
    assert_eq!(validate_surface_switch_update(&xwayland), Ok(()));
    assert_eq!(
        validate_surface_switch_update(&SurfaceSwitchUpdate {
            feedback_receiver: FeedbackReceiver::XwaylandEndpoint,
            ..xwayland.clone()
        }),
        Err(SurfaceSwitchRejection::XwaylandFeedbackMustTargetWaylandEndpoint)
    );
    assert_eq!(
        validate_surface_switch_update(&SurfaceSwitchUpdate {
            forces_dri3_reopen: true,
            ..xwayland
        }),
        Err(SurfaceSwitchRejection::XwaylandMustNotForceDri3Reopen)
    );
    assert_eq!(
        validate_surface_switch_update(&SurfaceSwitchUpdate {
            surface: 2,
            transport: SurfaceTransport::NonWaylandProducer,
            feedback_receiver: FeedbackReceiver::ClientDirect,
            forces_dri3_reopen: false,
            waits_for_producer_reconnect: true,
        }),
        Err(SurfaceSwitchRejection::NonWaylandProducerMustNotBlockSwitch)
    );

    let good = EffectRebuildInput {
        definitions_preserved: true,
        rules_preserved: true,
        first_frame_full_redraw: true,
        reused_old_history_samples: false,
    };
    assert_eq!(validate_effect_rebuild(&good), Ok(()));
    assert_eq!(
        validate_effect_rebuild(&EffectRebuildInput {
            first_frame_full_redraw: false,
            ..good
        }),
        Err(EffectRebuildRejection::FirstFrameNotFullRedraw)
    );
    assert_eq!(
        validate_effect_rebuild(&EffectRebuildInput {
            reused_old_history_samples: true,
            ..good
        }),
        Err(EffectRebuildRejection::OldHistorySampleReused)
    );
}

#[test]
fn diagnostics_distinguish_paths_and_stay_private_to_owning_seat() {
    let record = RenderPathDiagnosticRecord {
        output: OUTPUT_B,
        frame_revision: 3,
        content_revision: 4,
        source: seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_A,
            generation: 1,
        },
        target: seatloomd::gpu_switch::DeviceGeneration {
            gpu: GPU_B,
            generation: 1,
        },
        path: RenderPathDiagnostic::SystemMemoryRelay,
        failure_stage: Some(CopySegmentStage::RelayToTarget),
        feedback_published: true,
        observed_client_device: ClientRenderDevice::Unknown,
    };
    assert!(record.visible_to(DiagnosticAudience::Operator));
    assert!(record.visible_to(DiagnosticAudience::OwningSeat));
    assert!(!record.visible_to(DiagnosticAudience::OtherSeat));
    assert!(!record.visible_to(DiagnosticAudience::Client));

    let base = CopyPlanInput {
        source: record.source,
        target: record.target,
        bytes: 1200,
        source_knowledge: SourceKnowledge::Readable,
        protected_content: false,
        direct_import_verified: true,
        single_gpu_copy_proven: false,
        relay_proven: false,
    };
    assert_eq!(
        RenderPathDiagnostic::from_plan(&plan_copy(&base)),
        RenderPathDiagnostic::DirectRead
    );
    assert_eq!(
        RenderPathDiagnostic::from_plan(&plan_copy(&CopyPlanInput {
            direct_import_verified: false,
            single_gpu_copy_proven: true,
            ..base.clone()
        })),
        RenderPathDiagnostic::SingleCopy
    );
    assert_eq!(
        RenderPathDiagnostic::from_plan(&plan_copy(&CopyPlanInput {
            direct_import_verified: false,
            relay_proven: true,
            ..base.clone()
        })),
        RenderPathDiagnostic::SystemMemoryRelay
    );
    assert!(matches!(
        RenderPathDiagnostic::from_plan(&plan_copy(&CopyPlanInput {
            source_knowledge: SourceKnowledge::Unknown,
            ..base
        })),
        RenderPathDiagnostic::Unknown { .. }
    ));
}

#[test]
fn metering_attributes_each_relay_segment_and_excludes_test_only_from_actual_flips() {
    let planes = vec![PlaneRange::xrgb8888_full_3840x2160()];
    assert_eq!(planes[0].byte_count(), 33_177_600);
    assert_eq!(
        seatloomd::gpu_switch::FULL_FRAME_XRGB8888_3840X2160_BYTES,
        33_177_600
    );

    let mut meter = TransferMeter::new(TransferWindow::one_second(0));
    for _ in 0..2 {
        meter.record_copy(ExplicitCopy {
            key: TransferKey {
                direction: TransferDirection::ToTarget,
                segment: TransferSegment::Source,
            },
            planes: planes.clone(),
            executed: true,
            failed: false,
            known_moved_bytes: None,
        });
        meter.record_copy(ExplicitCopy {
            key: TransferKey {
                direction: TransferDirection::ToTarget,
                segment: TransferSegment::Relay,
            },
            planes: planes.clone(),
            executed: true,
            failed: false,
            known_moved_bytes: None,
        });
    }
    let metrics = meter.metrics();
    for segment in [TransferSegment::Source, TransferSegment::Relay] {
        let report = metrics
            .segment(TransferKey {
                direction: TransferDirection::ToTarget,
                segment,
            })
            .expect("segment report");
        assert_eq!(report.explicit_copies, 2);
        assert_eq!(report.known_bytes, 66_355_200);
        assert_eq!(report.bytes_per_second, Some(66_355_200.0));
        assert!(!report.failed);
        assert!(!report.unknown_portion);
    }
    assert_eq!(metrics.device_activity, MovementObservation::Unknown);

    let mut partial = TransferMeter::new(TransferWindow::one_second(0));
    let key = TransferKey {
        direction: TransferDirection::ToTarget,
        segment: TransferSegment::Product,
    };
    partial.record_copy(ExplicitCopy {
        key,
        planes: planes.clone(),
        executed: true,
        failed: true,
        known_moved_bytes: Some(1_000),
    });
    let report = partial
        .metrics()
        .segment(key)
        .expect("partial report")
        .clone();
    assert!(report.failed);
    assert_eq!(report.known_bytes, 1_000);
    assert_eq!(report.bytes_per_second, Some(1_000.0));
    assert!(!report.unknown_portion);

    let mut failures = TransferMeter::new(TransferWindow::one_second(0));
    let not_executed_key = TransferKey {
        direction: TransferDirection::ToTarget,
        segment: TransferSegment::Product,
    };
    let partial_key = TransferKey {
        direction: TransferDirection::ToSource,
        segment: TransferSegment::Product,
    };
    let unknown_key = TransferKey {
        direction: TransferDirection::ToTarget,
        segment: TransferSegment::Source,
    };
    failures.record_copy(ExplicitCopy {
        key: not_executed_key,
        planes: planes.clone(),
        executed: false,
        failed: true,
        known_moved_bytes: None,
    });
    failures.record_copy(ExplicitCopy {
        key: partial_key,
        planes: planes.clone(),
        executed: true,
        failed: true,
        known_moved_bytes: Some(1_000),
    });
    failures.record_copy(ExplicitCopy {
        key: unknown_key,
        planes: planes.clone(),
        executed: true,
        failed: true,
        known_moved_bytes: None,
    });
    let failure_metrics = failures.metrics();
    let not_executed = failure_metrics
        .segment(not_executed_key)
        .expect("not executed report");
    assert_eq!(not_executed.explicit_copies, 0);
    assert_eq!(not_executed.known_bytes, 0);
    assert_eq!(not_executed.bytes_per_second, Some(0.0));
    assert!(not_executed.failed);
    assert!(!not_executed.unknown_portion);
    let partial_report = failure_metrics
        .segment(partial_key)
        .expect("partial report");
    assert_eq!(partial_report.explicit_copies, 1);
    assert_eq!(partial_report.known_bytes, 1_000);
    assert_eq!(partial_report.bytes_per_second, Some(1_000.0));
    assert!(partial_report.failed);
    assert!(!partial_report.unknown_portion);
    let unknown_report = failure_metrics
        .segment(unknown_key)
        .expect("unknown report");
    assert_eq!(unknown_report.explicit_copies, 1);
    assert!(unknown_report.failed);
    assert!(unknown_report.unknown_portion);
    assert_eq!(unknown_report.bytes_per_second, None);

    let mut unknown = TransferMeter::new(TransferWindow::one_second(0));
    unknown.record_copy(ExplicitCopy {
        key,
        planes: planes.clone(),
        executed: true,
        failed: true,
        known_moved_bytes: None,
    });
    let report = unknown
        .metrics()
        .segment(key)
        .expect("unknown report")
        .clone();
    assert!(report.failed);
    assert!(report.unknown_portion);
    assert_eq!(report.bytes_per_second, None);
    assert_eq!(
        unknown.metrics().device_activity,
        MovementObservation::Unknown
    );
    unknown.observe_device_activity(MovementObservation::Observed(42));
    assert_eq!(
        unknown.metrics().device_activity,
        MovementObservation::Observed(42)
    );

    let mut frames = FrameMeter::new();
    for _ in 0..60 {
        frames.request_update();
    }
    for index in 0..48 {
        let path = if index < 6 {
            PresentationPath::DirectScanout
        } else if index < 10 {
            PresentationPath::PlaneOverlay
        } else {
            PresentationPath::FullComposition
        };
        frames.observe(FrameObservation::OnTime { path });
    }
    for _ in 0..2 {
        frames.observe(FrameObservation::Late {
            path: PresentationPath::FullComposition,
        });
    }
    for _ in 0..10 {
        frames.observe(FrameObservation::NotPresented);
    }
    let frame_metrics = frames.metrics();
    assert_eq!(frame_metrics.updates_requested, 60);
    assert_eq!(frame_metrics.on_time_flips, 48);
    assert_eq!(frame_metrics.late_flips, 2);
    assert_eq!(frame_metrics.not_presented, 10);
    assert_eq!(frame_metrics.test_only, 0);
    assert_eq!(frame_metrics.actual_flips, 50);
    assert_eq!(frame_metrics.direct_scanout, 6);
    assert_eq!(frame_metrics.extra_overlay, 4);
    assert!((frame_metrics.hit_rate - 0.8).abs() < f64::EPSILON);
    assert!((frame_metrics.scanout_rate - 0.12).abs() < f64::EPSILON);
    assert!((frame_metrics.extra_overlay_rate - 0.08).abs() < f64::EPSILON);

    let mut test_only = FrameMeter::new();
    test_only.request_update();
    test_only.observe(FrameObservation::TestOnly);
    let metrics = test_only.metrics();
    assert_eq!(metrics.actual_flips, 0);
    assert_eq!(metrics.test_only, 1);
    assert_eq!(metrics.not_presented, 1);
    assert_eq!(metrics.hit_rate, 0.0);

    let mut test_only_missing = FrameMeter::new();
    for _ in 0..60 {
        test_only_missing.request_update();
    }
    for _ in 0..48 {
        test_only_missing.observe(FrameObservation::OnTime {
            path: PresentationPath::FullComposition,
        });
    }
    for _ in 0..2 {
        test_only_missing.observe(FrameObservation::Late {
            path: PresentationPath::FullComposition,
        });
    }
    for _ in 0..10 {
        test_only_missing.observe(FrameObservation::TestOnly);
    }
    let metrics = test_only_missing.metrics();
    assert_eq!(metrics.test_only, 10);
    assert_eq!(metrics.not_presented, 10);
    assert_eq!(metrics.actual_flips, 50);
    assert!((metrics.hit_rate - 0.8).abs() < f64::EPSILON);
}
