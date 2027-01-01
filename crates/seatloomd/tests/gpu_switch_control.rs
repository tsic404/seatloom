use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use nix::unistd::getuid;
use seatloom_core::{
    HeadlessBackend, LoginGrant, OutputConfig, SeatConfig, SystemClock, FOURCC_XR24,
};
use seatloom_protocol::worker::{
    probe_targets, required_probe_keys, GenerationBinding, ProbeCombination, ProbeItemRecord,
    ProbeItemResult,
};
use seatloomd::control::{ControlRequest, SeatTarget};
use seatloomd::display_manager::DisplayOutput;
use seatloomd::gpu_workers::{ApiProof, FormatSupport, ProbeResult, RenderApi, RenderNode};
use seatloomd::managed_session::DeviceNode;
use seatloomd::multi_seat::{SeatRuntime, SeatSpec};
use seatloomd::render_plane::{ProbeEvidence, ProbeRequest, RenderDeviceProvider};
use seatloomd::vt::VtProof;
use seatloomd::ControlResponse;
use serde_json::{json, Value};

const FULL_FRAME_XRGB8888: u32 = 0x3432_5852;
const FRAME_BYTES: u64 = 33_177_600;

struct ControlledRenderProvider {
    exited: Mutex<BTreeMap<u64, u64>>,
}

impl ControlledRenderProvider {
    fn new() -> Self {
        ControlledRenderProvider {
            exited: Mutex::new(BTreeMap::new()),
        }
    }

    fn exit_worker(&self, gpu: u64, worker_generation: u64) {
        self.exited
            .lock()
            .expect("exited worker lock")
            .insert(gpu, worker_generation);
    }
}

impl RenderDeviceProvider for ControlledRenderProvider {
    fn render_nodes(&self, device: &DeviceNode) -> Vec<RenderNode> {
        vec![RenderNode {
            node_name: format!("renderD{}", 128 + device.rdev),
            dev_id: device.rdev,
        }]
    }

    fn exited_worker(&self, gpu: u64) -> Option<u64> {
        self.exited.lock().expect("exited worker lock").remove(&gpu)
    }

    fn probe(&self, request: &ProbeRequest) -> Option<ProbeEvidence> {
        let formats = vec![(FOURCC_XR24, 0)];
        let targets = probe_targets(&formats, &[1], &request.outputs);
        let keys = required_probe_keys(&formats);
        let mut items = Vec::new();
        for target in &targets {
            for key in &keys {
                if key == "output_reachability" {
                    continue;
                }
                items.push(ProbeItemRecord {
                    key: key.clone(),
                    api: RenderApi::Vulkan.label().to_string(),
                    api_version: Some("test".to_string()),
                    driver_version: Some("test".to_string()),
                    combination: ProbeCombination {
                        api: RenderApi::Vulkan.label().to_string(),
                        gpu_generation: request.gpu_generation,
                        api_instance_generation: request.api_instance_generation,
                        fourcc: target.fourcc,
                        modifier: target.modifier,
                        direction: target.direction.clone(),
                        sync_type: target.sync_type,
                        output: target.output,
                        plane_constraint: target.plane_constraint.clone(),
                    },
                    result: ProbeItemResult::Verified,
                    failure_stage: None,
                    reason_key: None,
                    observed: Some("test".to_string()),
                    evidence_source: "worker_probe".to_string(),
                });
            }
        }
        Some(ProbeEvidence {
            result: ProbeResult {
                proofs: vec![ApiProof {
                    api: RenderApi::Vulkan,
                    fence_proven: true,
                    acquire_proven: true,
                    release_proven: true,
                    formats: vec![FormatSupport {
                        fourcc: FOURCC_XR24,
                        modifier: 0,
                    }],
                    sync_types: vec![1],
                    max_width: 3840,
                    max_height: 2160,
                    effects: Vec::new(),
                }],
                software: None,
            },
            profiles: Vec::new(),
            items,
            retained_objects: Vec::new(),
            rebuild_notice: None,
            binding: GenerationBinding {
                authority_generation: request.authority_generation,
                gpu_generation: request.gpu_generation,
                topology_generation: request.topology_generation,
                worker_generation: request.worker_generation,
                api_instance_generation: request.api_instance_generation,
            },
        })
    }
}

struct Seat {
    runtime: SeatRuntime,
    provider: Arc<ControlledRenderProvider>,
    _dir: tempfile::TempDir,
}

impl Seat {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let provider = Arc::new(ControlledRenderProvider::new());
        let mut primary = OutputConfig::standard("primary", 3840, 2160);
        primary.direct_scanout = false;
        primary.full_system_composition = true;
        let mut secondary = OutputConfig::standard("secondary", 3840, 2160);
        secondary.direct_scanout = false;
        secondary.full_system_composition = true;
        let runtime = SeatRuntime::start_managed(
            SeatSpec {
                seat_id: 1,
                name: "primary".to_string(),
            },
            SeatConfig {
                seat_id: 1,
                outputs: vec![primary, secondary],
            },
            vec![
                DisplayOutput {
                    output_id: 1,
                    width: 3840,
                    height: 2160,
                },
                DisplayOutput {
                    output_id: 2,
                    width: 3840,
                    height: 2160,
                },
            ],
            Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
            dir.path().join("producer.sock"),
            dir.path().join("control.sock"),
            getuid().as_raw(),
            true,
            None,
            false,
            Some(Arc::new(VtProof::new(true))),
            Some("card0".to_string()),
            None,
            None,
            provider.clone(),
        )
        .expect("managed seat runtime");
        runtime
            .configure_managed_render_device(&device_node(1), &[1])
            .expect("configure first GPU");
        runtime
            .configure_managed_render_device(&device_node(2), &[2])
            .expect("configure second GPU");
        Seat {
            runtime,
            provider,
            _dir: dir,
        }
    }

    fn call(&self, value: Value) -> ControlResponse {
        let request: ControlRequest = serde_json::from_value(value).expect("control request");
        self.runtime.control_request(
            SeatTarget {
                seat_id: 1,
                seat_generation: self.runtime.generation(),
            },
            request,
        )
    }
}

fn device_node(rdev: u64) -> DeviceNode {
    DeviceNode {
        major: 226,
        minor: rdev as u32,
        rdev,
        gpu_parent: None,
        connectors: vec!["DP-1".to_string()],
    }
}

fn ready_worker_generation(seat: &Seat, gpu: u64) -> u64 {
    *seat
        .runtime
        .render_plane()
        .expect("managed render plane")
        .lock()
        .expect("render plane lock")
        .ready_worker_generations()
        .get(&gpu)
        .expect("ready hardware worker")
}

fn reselect_topology(seat: &Seat) {
    seat.runtime
        .render_plane()
        .expect("managed render plane")
        .lock()
        .expect("render plane lock")
        .reselect_topology();
}

fn reset_gpus(seat: &Seat) {
    seat.runtime
        .render_plane()
        .expect("managed render plane")
        .lock()
        .expect("render plane lock")
        .reset_gpus();
}

fn framed(stream: &mut Seat, value: Value) -> ControlResponse {
    stream.call(value)
}

fn report(response: ControlResponse) -> Value {
    match response {
        ControlResponse::GpuSwitch { json } => serde_json::from_str(&json).expect("report json"),
        other => panic!("expected gpu_switch report, got {other:?}"),
    }
}

fn error_token(response: ControlResponse) -> String {
    match response {
        ControlResponse::Err { error } => error,
        other => panic!("expected error, got {other:?}"),
    }
}

fn call_report(stream: &mut Seat, value: Value) -> Value {
    report(framed(stream, value))
}

fn grant_login(stream: &mut Seat) {
    stream
        .runtime
        .engine()
        .lock()
        .expect("engine lock")
        .grant_login(LoginGrant {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: getuid().as_raw(),
            authorized_outputs: None,
        })
        .expect("grant login");
    if let Some(plane) = stream.runtime.render_plane() {
        plane.lock().expect("render plane lock").login_domain(1, 1);
    }
}

fn stage_clock(now_ns: u64) -> Value {
    json!({ "now_ns": now_ns, "deadline_ns": now_ns + 5_000_000_000u64 })
}

fn begin_switch(stream: &mut Seat) -> Value {
    call_report(
        stream,
        json!({
            "op": "gpu_switch_begin",
            "spec": {
                "domain": 1,
                "source_output": 1,
                "target_output": 2,
                "source_gpu": 1,
                "target_gpu": 2,
                "source_gpu_generation": 1,
                "target_gpu_generation": 1,
                "required_consent": false,
            }
        }),
    )
}

fn advance(stream: &mut Seat, operation: u64, step: Value) -> ControlResponse {
    framed(
        stream,
        json!({ "op": "gpu_switch_advance", "operation": operation, "step": step }),
    )
}

fn probe_step(now_ns: u64) -> Value {
    json!({
        "stage": "probe",
        "clock": stage_clock(now_ns),
        "evidence": {
            "same_live_login": true,
            "request_revision_current": true,
            "consent_granted": true,
            "device_permission": true,
            "rescue_available": true,
            "target_fd_granted": true,
            "target_topology_ok": true,
            "target_color_ok": true,
            "target_sync_ok": true,
            "target_compat_ok": true,
            "target_kms_plane_ok": true,
            "target_trusted_underlay_ok": true,
            "target_busy": false,
            "target_pixels_accessed": false,
        },
    })
}

fn prepare_step(now_ns: u64) -> Value {
    json!({
        "stage": "prepare",
        "clock": stage_clock(now_ns),
        "evidence": {
            "prepare_scope_authorized": true,
            "task_bound": true,
            "task_ticket_issued": true,
            "worker_limited_view": true,
            "context_prepared": true,
            "pool_prepared": true,
            "static_resources_prepared": true,
            "full_frame_validated": true,
            "fallback_validated": true,
            "test_only_success": false,
            "trial_presentation": null,
        },
    })
}

fn close_old_road_step(now_ns: u64) -> Value {
    json!({
        "stage": "close_old_road",
        "clock": stage_clock(now_ns),
        "evidence": {
            "bindings_rechecked": true,
            "old_direct_scan_closed": true,
            "old_plane_entry_closed": true,
            "new_reads_stopped": true,
            "new_ordinary_frames_stopped": true,
            "input_sealed": true,
            "capture_stopped": true,
            "remote_egress_stopped": true,
            "old_input_state_cleared": true,
            "write_gate_closed_proven": true,
            "old_planes_safe_proven": true,
            "write_result_unknown": false,
        },
    })
}

fn reach_target_safe_step(now_ns: u64) -> Value {
    json!({
        "stage": "reach_target_safe",
        "clock": stage_clock(now_ns),
        "evidence": {
            "target_authorization_current": true,
            "target_output_generation_current": true,
            "trusted_safety_frame_presented": true,
            "test_only_success": false,
            "import_success": false,
            "feedback_done": false,
        },
    })
}

fn present_first_frame_step(now_ns: u64) -> Value {
    json!({
        "stage": "present_target_first_frame",
        "clock": stage_clock(now_ns),
        "evidence": {
            "ordinary_full_frame": true,
            "actually_flipped": true,
            "full_frame": true,
            "hit_revision_matches": true,
            "layout_revision_matches": true,
            "attach_unlock_matches": true,
            "target_authorization_current": true,
            "target_output_generation_current": true,
        },
    })
}

fn advance_to_target_safe(stream: &mut Seat, operation: u64) -> Value {
    let state = report(advance(stream, operation, probe_step(10)));
    assert_eq!(state["state"], "probe");
    let state = report(advance(stream, operation, prepare_step(20)));
    assert_eq!(state["state"], "prepare");
    let state = report(advance(stream, operation, close_old_road_step(30)));
    assert_eq!(state["state"], "close_old_road");
    report(advance(stream, operation, reach_target_safe_step(40)))
}

#[test]
fn real_control_entry_triggers_switch_and_advances_only_with_current_bindings() {
    let mut stream = Seat::start();
    grant_login(&mut stream);

    let started = begin_switch(&mut stream);
    assert_eq!(started["operation"], 1);
    assert_eq!(started["state"], "source_active");
    assert_eq!(started["latest"], true);
    let request = &started["request"];
    assert_eq!(request["domain"], 1);
    assert_eq!(request["seat"], 1);
    assert_eq!(request["source_output"], 1);
    assert_eq!(request["target_output"], 2);
    assert_eq!(request["source_output_generation"], 1);
    assert_eq!(request["target_output_generation"], 1);
    assert_eq!(request["request_revision"], 1);
    assert_eq!(request["renderer_generation"], 1);
    assert_eq!(request["required_consent"], false);
    assert!(request["layout_revision"].as_u64().expect("layout") >= 1);
    assert!(request["authority_generation"].as_u64().expect("authority") >= 1);
    assert!(request["executor_generation"].as_u64().expect("executor") >= 1);
    assert_eq!(started["flags"]["source_continues"], false);
    assert_eq!(started["flags"]["target_view_published"], false);

    let status = call_report(
        &mut stream,
        json!({"op": "gpu_switch_status", "operation": null}),
    );
    assert_eq!(status["operation"], 1);
    assert_eq!(status["state"], "source_active");

    let wrong = advance(&mut stream, 1, prepare_step(20));
    assert_eq!(error_token(wrong), "wrong_state");

    let probed = report(advance(&mut stream, 1, probe_step(10)));
    assert_eq!(probed["state"], "probe");

    let prepared = report(advance(&mut stream, 1, prepare_step(20)));
    assert_eq!(prepared["state"], "prepare");

    let closed = report(advance(&mut stream, 1, close_old_road_step(30)));
    assert_eq!(closed["state"], "close_old_road");

    let safe = report(advance(&mut stream, 1, reach_target_safe_step(40)));
    assert_eq!(safe["state"], "target_safe");
    assert_eq!(safe["flags"]["target_view_published"], true);
    assert_eq!(safe["flags"]["target_trusted_input_open"], true);
    assert_eq!(safe["flags"]["target_ordinary_input_open"], false);

    let feedback = report(advance(
        &mut stream,
        1,
        json!({"stage": "publish_target_feedback"}),
    ));
    assert_eq!(feedback["state"], "target_safe");

    let first_frame = report(advance(&mut stream, 1, present_first_frame_step(50)));
    assert_eq!(first_frame["state"], "target_first_frame");

    let incomplete = framed(
        &mut stream,
        json!({
            "op": "gpu_switch_advance",
            "operation": 1,
            "step": {
                "stage": "open_ordinary_trial",
                "clock": stage_clock(60),
                "whole_group_satisfied": false,
            },
        }),
    );
    assert_eq!(error_token(incomplete), "group_incomplete");
    let active = report(advance(
        &mut stream,
        1,
        json!({
            "stage": "open_ordinary_trial",
            "clock": stage_clock(60),
            "whole_group_satisfied": true,
        }),
    ));
    assert_eq!(active["state"], "target_active");
    assert_eq!(active["flags"]["target_ordinary_trial_open"], true);
    assert_eq!(active["flags"]["target_ordinary_input_open"], true);

    let retained = report(advance(
        &mut stream,
        1,
        json!({"stage": "confirm_retention", "clock": stage_clock(70)}),
    ));
    assert_eq!(retained["state"], "target_active");
    assert_eq!(retained["flags"]["retention_confirmed"], true);
    assert_eq!(retained["flags"]["preference_updated"], true);

    let draining = report(advance(&mut stream, 1, json!({"stage": "begin_drain"})));
    assert_eq!(draining["flags"]["draining"], true);

    let drained = report(advance(
        &mut stream,
        1,
        json!({
            "stage": "finish_drain",
            "evidence": {
                "old_generation_refuses_work": true,
                "readers_reconciled": true,
                "old_storage_settled_or_isolated": true,
            },
        }),
    ));
    assert_eq!(drained["state"], "target_active");
    assert_eq!(drained["flags"]["drained"], true);

    // Second operation: abort returns the source to active without touching it.
    let second = begin_switch(&mut stream);
    assert_eq!(second["operation"], 2);
    assert_eq!(second["request"]["request_revision"], 2);
    let wrong = advance(&mut stream, 2, prepare_step(20));
    assert_eq!(error_token(wrong), "wrong_state");
    let probed = report(advance(&mut stream, 2, probe_step(10)));
    assert_eq!(probed["state"], "probe");
    let prepared = report(advance(&mut stream, 2, prepare_step(20)));
    assert_eq!(prepared["state"], "prepare");
    let invalid = advance(
        &mut stream,
        2,
        json!({"stage": "abort_prepare", "reason": "not_a_reject_reason"}),
    );
    assert_eq!(error_token(invalid), "invalid");
    let aborted = report(advance(
        &mut stream,
        2,
        json!({"stage": "abort_prepare", "reason": "busy"}),
    ));
    assert_eq!(aborted["state"], "source_active");
    assert_eq!(aborted["flags"]["candidate_torn_down"], true);
    assert_eq!(aborted["flags"]["old_road_ticket_settled"], true);
    assert_eq!(aborted["flags"]["source_continues"], true);

    // Third operation goes stale as soon as the output generation moves.
    let third = begin_switch(&mut stream);
    assert_eq!(third["operation"], 3);
    assert_eq!(third["request"]["source_output_generation"], 1);
    assert!(stream
        .runtime
        .engine()
        .lock()
        .expect("engine lock")
        .reprobe_output(1, 2));
    let stale = advance(&mut stream, 3, probe_step(10));
    assert_eq!(error_token(stale), "stale_generation");

    let fourth = begin_switch(&mut stream);
    assert_eq!(fourth["operation"], 4);
    assert_eq!(fourth["request"]["source_output_generation"], 2);
    assert_eq!(fourth["request"]["request_revision"], 4);

    let group_incomplete = advance(&mut stream, 4, {
        let mut step = reach_target_safe_step(40);
        let _ = &mut step;
        step
    });
    assert_eq!(error_token(group_incomplete), "wrong_state");
    assert_eq!(
        advance_to_target_safe(&mut stream, 4)["state"],
        "target_safe"
    );
    report(advance(
        &mut stream,
        4,
        json!({"stage": "publish_target_feedback"}),
    ));
    report(advance(&mut stream, 4, present_first_frame_step(50)));
    let incomplete = advance(
        &mut stream,
        4,
        json!({
            "stage": "open_ordinary_trial",
            "clock": stage_clock(60),
            "whole_group_satisfied": false,
        }),
    );
    assert_eq!(error_token(incomplete), "group_incomplete");

    assert_eq!(
        error_token(advance(&mut stream, 999, probe_step(10))),
        "unknown_operation"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_switch_status", "operation": 999}),
        )),
        "unknown_operation"
    );

    let unknown_domain = framed(
        &mut stream,
        json!({
            "op": "gpu_switch_begin",
            "spec": {
                "domain": 9,
                "source_output": 1,
                "target_output": 2,
                "source_gpu": 1,
                "target_gpu": 2,
                "source_gpu_generation": 1,
                "target_gpu_generation": 1,
            }
        }),
    );
    assert_eq!(error_token(unknown_domain), "unknown_domain");
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({
                "op": "gpu_switch_begin",
                "spec": {
                    "domain": 1,
                    "source_output": 99,
                    "target_output": 2,
                    "source_gpu": 1,
                    "target_gpu": 2,
                    "source_gpu_generation": 1,
                    "target_gpu_generation": 1,
                }
            }),
        )),
        "unknown_output"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({
                "op": "gpu_switch_begin",
                "spec": {
                    "domain": 1,
                    "source_output": 2,
                    "target_output": 2,
                    "source_gpu": 1,
                    "target_gpu": 2,
                    "source_gpu_generation": 1,
                    "target_gpu_generation": 1,
                }
            }),
        )),
        "same_output"
    );

    let first_status = call_report(
        &mut stream,
        json!({"op": "gpu_switch_status", "operation": 1}),
    );
    assert_eq!(first_status["state"], "target_active");
    assert_eq!(first_status["latest"], false);
    assert_eq!(first_status["flags"]["drained"], true);
}

fn window_json(
    window: u64,
    gpu: u64,
    visible_bytes: u64,
    direct_import: bool,
    gpu_copy: bool,
    relay: bool,
) -> Value {
    json!({
        "window": window,
        "gpu": gpu,
        "gpu_generation": 1,
        "visible_bytes": visible_bytes,
        "direct_import": direct_import,
        "gpu_copy": gpu_copy,
        "relay": relay,
    })
}

fn path_query(
    stream: &mut Seat,
    composition_gpu: u64,
    final_frame: (bool, bool, bool),
    mirror: Option<Value>,
    windows: Vec<Value>,
    hardware_available: bool,
    software_proven: bool,
) -> Value {
    call_report(
        stream,
        json!({
            "op": "gpu_path_query",
            "request": {
                "output": 2,
                "target_gpu": 2,
                "target_gpu_generation": 1,
                "composition_gpu": composition_gpu,
                "composition_generation": 1,
                "mirror": mirror,
                "final_frame": {
                    "direct_import": final_frame.0,
                    "gpu_copy": final_frame.1,
                    "relay": final_frame.2,
                },
                "full_frame_bytes": FRAME_BYTES,
                "sync_latency_ns": 100,
                "windows": windows,
                "hardware_available": hardware_available,
                "software_proven": software_proven,
            }
        }),
    )
}

#[test]
fn real_control_entry_queries_four_path_costs_and_software_fallback() {
    let mut stream = Seat::start();

    let same = path_query(
        &mut stream,
        2,
        (false, false, false),
        None,
        vec![window_json(1, 2, 1200, false, false, false)],
        true,
        false,
    );
    assert_eq!(same["selected"], "same_gpu_multi_context");
    assert_eq!(same["cost"]["path"], "same_gpu_multi_context");
    assert_eq!(same["cost"]["explicit_copies"], 0);
    assert_eq!(same["cost"]["transfer_bytes"], 0);
    assert_eq!(same["cost"]["read_tickets"], 1);
    assert_eq!(same["software_fallback"], false);

    let handoff = path_query(
        &mut stream,
        1,
        (false, true, false),
        None,
        vec![window_json(1, 1, 1200, false, false, false)],
        true,
        false,
    );
    assert_eq!(handoff["selected"], "final_frame_handoff");
    assert_eq!(handoff["cost"]["explicit_copies"], 1);
    assert_eq!(handoff["cost"]["transfer_bytes"], FRAME_BYTES);
    assert_eq!(handoff["cost"]["relay_segments"], 0);

    let per_window = path_query(
        &mut stream,
        2,
        (false, false, false),
        None,
        vec![
            window_json(1, 1, 1000, false, true, false),
            window_json(2, 1, 2000, false, true, false),
        ],
        true,
        false,
    );
    assert_eq!(per_window["selected"], "per_window_import");
    assert_eq!(per_window["cost"]["explicit_copies"], 2);
    assert_eq!(per_window["cost"]["transfer_bytes"], 3000);

    let mirror_support = json!({
        "other_output": 1,
        "transform_equivalent": true,
        "color_equivalent": true,
        "occlusion_equivalent": true,
        "import_sync_equivalent": true,
    });
    let mirror = path_query(
        &mut stream,
        2,
        (false, false, false),
        Some(mirror_support.clone()),
        vec![window_json(1, 1, 1200, true, false, false)],
        true,
        false,
    );
    assert_eq!(mirror["selected"], "mirror");
    assert_eq!(mirror["cost"]["read_tickets"], 2);
    assert_eq!(mirror["cost"]["explicit_copies"], 0);

    let non_equivalent = path_query(
        &mut stream,
        2,
        (false, false, false),
        Some(json!({
            "other_output": 1,
            "transform_equivalent": true,
            "color_equivalent": false,
            "occlusion_equivalent": true,
            "import_sync_equivalent": true,
        })),
        vec![window_json(1, 1, 1200, true, false, false)],
        true,
        false,
    );
    assert_ne!(non_equivalent["selected"], "mirror");
    assert!(non_equivalent["rejected"]
        .as_array()
        .expect("rejected")
        .iter()
        .any(|entry| entry["path"] == "mirror"
            && entry["reason"] == "mirror_endpoints_not_equivalent"));

    let software = path_query(
        &mut stream,
        1,
        (false, false, false),
        None,
        vec![window_json(1, 1, 1200, false, false, false)],
        false,
        true,
    );
    assert_eq!(software["selected"], Value::Null);
    assert_eq!(software["software_fallback"], true);
    assert!(software["rejected"]
        .as_array()
        .expect("rejected")
        .iter()
        .any(|entry| entry["path"] == "same_gpu_multi_context"
            && entry["reason"] == "hardware_unavailable_software_tier"));

    let mirror_candidates = path_query(
        &mut stream,
        1,
        (false, true, false),
        Some(mirror_support),
        vec![window_json(1, 2, 1200, false, false, false)],
        true,
        false,
    );
    let mirror_cost = mirror_candidates["candidates"]
        .as_array()
        .expect("candidates")
        .iter()
        .find(|cost| cost["path"] == "mirror")
        .expect("mirror candidate");
    assert_eq!(mirror_cost["explicit_copies"], 1);
    assert_eq!(mirror_cost["transfer_bytes"], FRAME_BYTES);
    assert_eq!(mirror_cost["relay_segments"], 0);
    assert_eq!(mirror_cost["read_tickets"], 2);
    assert!(mirror_candidates["rejected"]
        .as_array()
        .expect("rejected")
        .iter()
        .any(|entry| entry["path"] == "final_frame_handoff"
            && entry["reason"] == "source_unreadable"));
}

fn copy_plan_input(
    knowledge: &str,
    protected: bool,
    direct: bool,
    single: bool,
    relay: bool,
) -> Value {
    json!({
        "op": "gpu_copy_plan",
        "input": {
            "source": {"gpu": 1, "generation": 1},
            "target": {"gpu": 2, "generation": 1},
            "bytes": FRAME_BYTES,
            "source_knowledge": knowledge,
            "protected_content": protected,
            "direct_import_verified": direct,
            "single_gpu_copy_proven": single,
            "relay_proven": relay,
        }
    })
}

fn copy_spec(
    stage: &str,
    source: (u64, u64),
    target: (u64, u64),
    executor: u64,
    copy_read_ticket: u64,
    target_write_ready_edge: u64,
    relay_source: Option<Value>,
) -> Value {
    copy_spec_with_executor(
        stage,
        source,
        target,
        (executor, 1),
        copy_read_ticket,
        target_write_ready_edge,
        relay_source,
    )
}

fn copy_spec_with_executor(
    stage: &str,
    source: (u64, u64),
    target: (u64, u64),
    executor: (u64, u64),
    copy_read_ticket: u64,
    target_write_ready_edge: u64,
    relay_source: Option<Value>,
) -> Value {
    json!({
        "op": "gpu_copy_enqueue",
        "spec": {
            "stage": stage,
            "source": {"gpu": source.0, "generation": source.1},
            "target": {"gpu": target.0, "generation": target.1},
            "executor": executor.0,
            "executor_generation": executor.1,
            "bytes": FRAME_BYTES,
            "input_acquired": true,
            "copy_read_ticket": copy_read_ticket,
            "target_write_ready_edge": target_write_ready_edge,
            "authorization": {
                "source_authorization_current": true,
                "target_authorization_current": true,
                "capability_proven": true,
                "c_us2_binding_current": true,
            },
            "relay_source": relay_source,
        }
    })
}

#[test]
fn real_control_entry_plans_degradation_and_gates_per_segment_copy_tickets() {
    let mut stream = Seat::start();

    let direct = call_report(
        &mut stream,
        copy_plan_input("readable", false, true, false, false),
    );
    assert_eq!(direct["decision"], "direct_import");
    assert_eq!(direct["explicit_copies"], 0);
    assert_eq!(direct["diagnostic"]["class"], "direct_read");
    assert_eq!(direct["segments"], json!([]));
    assert_eq!(direct["ordinary_copy_allowed"], true);

    let single = call_report(
        &mut stream,
        copy_plan_input("readable", false, false, true, false),
    );
    assert_eq!(single["decision"], "single_gpu_copy");
    assert_eq!(single["explicit_copies"], 1);
    assert_eq!(single["diagnostic"]["class"], "single_copy");
    assert_eq!(single["segments"].as_array().expect("segments").len(), 1);
    assert_eq!(single["segments"][0]["stage"], "source_to_target");
    assert_eq!(single["segments"][0]["explicit_copies"], 1);

    let relay = call_report(
        &mut stream,
        copy_plan_input("readable", false, false, false, true),
    );
    assert_eq!(relay["decision"], "system_memory_relay");
    assert_eq!(relay["explicit_copies"], 2);
    assert_eq!(relay["diagnostic"]["class"], "system_memory_relay");
    let relay_segments = relay["segments"].as_array().expect("segments");
    assert_eq!(relay_segments.len(), 2);
    assert_eq!(relay_segments[0]["stage"], "source_to_relay");
    assert_eq!(relay_segments[1]["stage"], "relay_to_target");
    assert_eq!(relay_segments[0]["explicit_copies"], 1);
    assert_eq!(relay_segments[1]["explicit_copies"], 1);
    assert_eq!(
        relay_segments[0]["target"],
        json!({"gpu": 0, "generation": 0})
    );
    assert_eq!(
        relay_segments[1]["source"],
        json!({"gpu": 0, "generation": 0})
    );

    let unreadable = call_report(
        &mut stream,
        copy_plan_input("unreadable", false, false, false, false),
    );
    assert_eq!(unreadable["decision"], "unreadable");
    assert_eq!(unreadable["explicit_copies"], 0);
    assert_eq!(unreadable["diagnostic"]["class"], "unreadable");
    assert_eq!(unreadable["ordinary_copy_allowed"], false);
    assert_eq!(unreadable["disposition"]["withdrew_pixel"], true);
    assert_eq!(unreadable["disposition"]["withdrew_hit"], true);
    assert_eq!(unreadable["disposition"]["kept_endpoint"], true);
    assert_eq!(unreadable["disposition"]["recovers_on_new_content"], true);
    assert_eq!(unreadable["disposition"]["reason"], "source_unreadable");

    let unknown = call_report(
        &mut stream,
        copy_plan_input("unknown", false, false, false, false),
    );
    assert_eq!(unknown["decision"], "unknown");
    assert_eq!(unknown["diagnostic"]["class"], "unknown");
    assert_eq!(unknown["explicit_copies"], 0);
    assert_eq!(unknown["ordinary_copy_allowed"], false);

    let protected = call_report(
        &mut stream,
        copy_plan_input("readable", true, true, true, true),
    );
    assert_eq!(protected["decision"], "protected_path_only");
    assert_eq!(protected["explicit_copies"], 0);
    assert_eq!(protected["protected_path_only"], true);
    assert_eq!(protected["ordinary_copy_allowed"], false);
    assert_eq!(protected["diagnostic"]["class"], "unreadable");
    assert_eq!(
        protected["diagnostic"]["reason"],
        "protected_content_requires_c_pd5"
    );

    // Single-segment copy: own read ticket settles on completion, target stays
    // gated until the write-ready edge is proven.
    let first_executor = ready_worker_generation(&stream, 1);
    let second_executor = ready_worker_generation(&stream, 2);
    let enqueued = call_report(
        &mut stream,
        copy_spec(
            "source_to_target",
            (1, 1),
            (2, 1),
            first_executor,
            100,
            200,
            None,
        ),
    );
    let segment = enqueued["segment"]["id"].as_u64().expect("segment id");
    assert_eq!(enqueued["segment"]["stage"], "source_to_target");
    assert_eq!(enqueued["segment"]["copy_complete"], false);
    assert_eq!(enqueued["segment"]["target_write_ready"], false);
    assert_eq!(enqueued["copy_read_ticket"]["id"], 100);
    assert_eq!(enqueued["copy_read_ticket"]["kind"], "copy_read");
    assert_eq!(
        enqueued["copy_read_ticket"]["device"],
        json!({"gpu": 1, "generation": 1})
    );
    assert_eq!(enqueued["copy_read_ticket"]["settled"], false);
    assert_eq!(enqueued["target_may_sample_or_scan"], false);

    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_settle_ticket", "ticket_id": 100}),
        )),
        "invalid_ticket_kind"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": segment, "kind": "kms_scan"}),
        )),
        "target_not_write_ready"
    );

    let withheld = call_report(
        &mut stream,
        json!({"op": "gpu_copy_complete", "segment_id": segment, "target_write_ready_proven": false}),
    );
    assert_eq!(withheld["copy_read_ticket_settled"], true);
    assert_eq!(withheld["target_write_ready_proven"], false);
    assert_eq!(withheld["segment"]["copy_complete"], true);
    assert_eq!(withheld["segment"]["target_write_ready"], false);
    assert_eq!(withheld["target_may_sample_or_scan"], false);
    assert_eq!(withheld["copy_read_ticket"]["settled"], true);
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": segment, "kind": "kms_scan"}),
        )),
        "target_not_write_ready"
    );

    let proven = call_report(
        &mut stream,
        json!({"op": "gpu_copy_complete", "segment_id": segment, "target_write_ready_proven": true}),
    );
    assert_eq!(proven["copy_read_ticket_settled"], true);
    assert_eq!(proven["target_write_ready_proven"], true);
    assert_eq!(proven["segment"]["target_write_ready"], true);
    assert_eq!(proven["target_may_sample_or_scan"], true);

    let mut target_tickets = Vec::new();
    for kind in ["target_gpu_read", "kms_scan", "capture"] {
        let issued = call_report(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": segment, "kind": kind}),
        );
        assert_eq!(issued["ticket"]["kind"], kind);
        assert_eq!(issued["ticket"]["segment"], segment);
        assert_eq!(
            issued["ticket"]["device"],
            json!({"gpu": 2, "generation": 1})
        );
        assert_eq!(issued["ticket"]["settled"], false);
        assert_eq!(issued["ticket"]["isolated"], false);
        target_tickets.push(issued["ticket"]["id"].as_u64().expect("ticket id"));
    }
    assert_eq!(target_tickets.len(), 3);
    assert!(target_tickets[0] != target_tickets[1]);
    assert!(target_tickets[1] != target_tickets[2]);

    let settled = call_report(
        &mut stream,
        json!({"op": "gpu_copy_settle_ticket", "ticket_id": target_tickets[0]}),
    );
    assert_eq!(settled["ticket"]["settled"], true);
    assert_eq!(
        settled["status"]["segment"]["target_ticket_ids"],
        json!(target_tickets)
    );
    assert_eq!(settled["status"]["target_may_sample_or_scan"], true);
    assert_eq!(settled["status"]["target_tickets"][0]["settled"], true);
    assert_eq!(settled["status"]["target_tickets"][1]["settled"], false);
    assert_eq!(settled["status"]["target_tickets"][2]["settled"], false);

    // One healthy Worker runs a second independent task under a fresh task
    // executor, while replaying the first task is refused by its own ticket.
    let second_task = call_report(
        &mut stream,
        copy_spec(
            "source_to_target",
            (1, 1),
            (2, 1),
            first_executor,
            101,
            201,
            None,
        ),
    );
    assert_eq!(second_task["segment"]["worker_generation"], first_executor);
    assert_ne!(
        second_task["segment"]["executor"],
        proven["segment"]["executor"]
    );
    assert_ne!(second_task["segment"]["id"], segment);
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "source_to_target",
                (1, 1),
                (2, 1),
                first_executor,
                100,
                200,
                None,
            ),
        )),
        "duplicate_ticket"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "source_to_target",
                (1, 1),
                (2, 1),
                first_executor,
                102,
                200,
                None,
            ),
        )),
        "duplicate_write_ready_edge"
    );
    // Duplicate tickets, edges and stale authorization are refused.
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "source_to_target",
                (1, 1),
                (2, 1),
                second_executor,
                100,
                205,
                None,
            ),
        )),
        "duplicate_ticket"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "source_to_target",
                (1, 1),
                (2, 1),
                second_executor,
                104,
                200,
                None,
            ),
        )),
        "duplicate_write_ready_edge"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "source_to_target",
                (1, 1),
                (2, 1),
                second_executor,
                0,
                206,
                None,
            ),
        )),
        "missing_copy_read_ticket"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "source_to_target",
                (1, 1),
                (2, 1),
                second_executor,
                105,
                0,
                None,
            ),
        )),
        "missing_write_ready_edge"
    );
    let mut stale_auth = copy_spec(
        "source_to_target",
        (1, 1),
        (2, 1),
        second_executor,
        106,
        207,
        None,
    );
    stale_auth["spec"]["authorization"]["target_authorization_current"] = json!(false);
    assert_eq!(
        error_token(framed(&mut stream, stale_auth)),
        "authorization_stale"
    );
    let mut no_capability = copy_spec(
        "source_to_target",
        (1, 1),
        (2, 1),
        second_executor,
        107,
        208,
        None,
    );
    no_capability["spec"]["authorization"]["capability_proven"] = json!(false);
    assert_eq!(
        error_token(framed(&mut stream, no_capability)),
        "capability_unproven"
    );
    let mut stale_binding = copy_spec(
        "source_to_target",
        (1, 1),
        (2, 1),
        second_executor,
        108,
        209,
        None,
    );
    stale_binding["spec"]["authorization"]["c_us2_binding_current"] = json!(false);
    assert_eq!(
        error_token(framed(&mut stream, stale_binding)),
        "binding_stale"
    );
    let mut no_input = copy_spec(
        "source_to_target",
        (1, 1),
        (2, 1),
        second_executor,
        109,
        210,
        None,
    );
    no_input["spec"]["input_acquired"] = json!(false);
    assert_eq!(
        error_token(framed(&mut stream, no_input)),
        "input_not_acquired"
    );

    // Relay: two segments, the second needs the first write-ready proof, and a
    // withheld fence on the second segment still blocks target scan.
    reselect_topology(&stream);
    let relay_executor = ready_worker_generation(&stream, 1);
    let relay_second_executor = ready_worker_generation(&stream, 2);
    let first = call_report(
        &mut stream,
        copy_spec(
            "source_to_relay",
            (1, 1),
            (0, 0),
            relay_executor,
            300,
            400,
            None,
        ),
    );
    let first_id = first["segment"]["id"].as_u64().expect("first segment");
    assert_eq!(first["segment"]["stage"], "source_to_relay");
    assert_eq!(first["target_may_sample_or_scan"], false);
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "relay_to_target",
                (0, 0),
                (2, 1),
                relay_second_executor,
                301,
                401,
                None,
            ),
        )),
        "relay_source_missing"
    );
    let proof = |edge: u64| {
        json!({
            "segment": first_id,
            "executor_generation": 1,
            "target_write_ready_edge": edge,
        })
    };
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "relay_to_target",
                (0, 0),
                (2, 1),
                relay_second_executor,
                301,
                401,
                Some(proof(999))
            ),
        )),
        "relay_source_mismatch"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "relay_to_target",
                (0, 0),
                (2, 1),
                relay_second_executor,
                301,
                401,
                Some(proof(400))
            ),
        )),
        "relay_source_not_ready"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "relay_to_target",
                (0, 1),
                (2, 1),
                relay_second_executor,
                301,
                401,
                Some(proof(400))
            ),
        )),
        "invalid_relay_endpoint"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "relay_to_target",
                (0, 0),
                (2, 1),
                relay_second_executor,
                301,
                401,
                Some(json!({
                    "segment": first_id,
                    "executor_generation": 2,
                    "target_write_ready_edge": 400,
                }))
            ),
        )),
        "relay_generation_mismatch"
    );
    let first_withheld = call_report(
        &mut stream,
        json!({"op": "gpu_copy_complete", "segment_id": first_id, "target_write_ready_proven": false}),
    );
    assert_eq!(first_withheld["target_may_sample_or_scan"], false);
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec(
                "relay_to_target",
                (0, 0),
                (2, 1),
                relay_second_executor,
                301,
                401,
                Some(proof(400))
            ),
        )),
        "relay_source_not_ready"
    );
    let first_ready = call_report(
        &mut stream,
        json!({"op": "gpu_copy_complete", "segment_id": first_id, "target_write_ready_proven": true}),
    );
    assert_eq!(first_ready["target_may_sample_or_scan"], false);
    assert_eq!(first_ready["segment"]["target_write_ready"], true);

    let second = call_report(
        &mut stream,
        copy_spec(
            "relay_to_target",
            (0, 0),
            (2, 1),
            relay_second_executor,
            301,
            401,
            Some(proof(400)),
        ),
    );
    let second_id = second["segment"]["id"].as_u64().expect("second segment");
    assert_eq!(second["segment"]["stage"], "relay_to_target");
    assert_eq!(second["target_may_sample_or_scan"], false);
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": second_id, "kind": "kms_scan"}),
        )),
        "target_not_write_ready"
    );
    let second_withheld = call_report(
        &mut stream,
        json!({"op": "gpu_copy_complete", "segment_id": second_id, "target_write_ready_proven": false}),
    );
    assert_eq!(second_withheld["target_may_sample_or_scan"], false);
    assert_eq!(second_withheld["copy_read_ticket"]["settled"], true);
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": second_id, "kind": "kms_scan"}),
        )),
        "target_not_write_ready"
    );
    let second_ready = call_report(
        &mut stream,
        json!({"op": "gpu_copy_complete", "segment_id": second_id, "target_write_ready_proven": true}),
    );
    assert_eq!(second_ready["target_may_sample_or_scan"], true);
    let scan = call_report(
        &mut stream,
        json!({"op": "gpu_copy_issue_ticket", "segment_id": second_id, "kind": "kms_scan"}),
    );
    let scan_ticket = scan["ticket"]["id"].as_u64().expect("scan ticket");

    let failed = call_report(
        &mut stream,
        json!({
            "op": "gpu_copy_fail",
            "segment_id": second_id,
            "fault": "timeout",
            "known_moved_bytes": null,
        }),
    );
    assert_eq!(failed["outcome"]["task_terminated"], true);
    assert_eq!(failed["outcome"]["old_ticket_migrated"], false);
    assert_eq!(failed["outcome"]["known_moved_bytes"], Value::Null);
    assert_eq!(failed["outcome"]["unknown_storage_isolated"], true);
    assert_eq!(failed["outcome"]["source_withdrawn"], true);
    assert_eq!(failed["status"]["segment"]["failed"], true);
    assert_eq!(failed["status"]["segment"]["isolated"], true);
    assert_eq!(failed["status"]["target_may_sample_or_scan"], false);
    assert_eq!(failed["status"]["copy_read_ticket"]["isolated"], true);
    assert_eq!(failed["status"]["target_tickets"][0]["isolated"], true);
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_settle_ticket", "ticket_id": 301}),
        )),
        "invalid_ticket_kind"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_settle_ticket", "ticket_id": scan_ticket}),
        )),
        "segment_failed"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": second_id, "kind": "target_gpu_read"}),
        )),
        "segment_failed"
    );

    let partial = call_report(
        &mut stream,
        json!({
            "op": "gpu_copy_fail",
            "segment_id": first_id,
            "fault": "fault",
            "known_moved_bytes": 1024,
        }),
    );
    assert_eq!(partial["outcome"]["known_moved_bytes"], 1024);
    assert_eq!(partial["outcome"]["unknown_storage_isolated"], false);
    assert_eq!(partial["status"]["segment"]["known_moved_bytes"], 1024);

    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_status", "segment_id": 999}),
        )),
        "unknown_segment"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_settle_ticket", "ticket_id": 999}),
        )),
        "unknown_ticket"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_complete", "segment_id": 999, "target_write_ready_proven": true}),
        )),
        "segment_not_found"
    );
}

fn begin_switch_with_gpus(
    stream: &mut Seat,
    source_gpu: u64,
    source_generation: u64,
    target_gpu: u64,
    target_generation: u64,
) -> ControlResponse {
    framed(
        stream,
        json!({
            "op": "gpu_switch_begin",
            "spec": {
                "domain": 1,
                "source_output": 1,
                "target_output": 2,
                "source_gpu": source_gpu,
                "target_gpu": target_gpu,
                "source_gpu_generation": source_generation,
                "target_gpu_generation": target_generation,
                "required_consent": false,
            }
        }),
    )
}

#[test]
fn real_control_entry_rejects_unknown_and_stale_gpu_and_executor_generations() {
    let mut stream = Seat::start();
    grant_login(&mut stream);

    assert_eq!(
        error_token(begin_switch_with_gpus(&mut stream, 9, 1, 2, 1)),
        "unknown_gpu"
    );
    assert_eq!(
        error_token(begin_switch_with_gpus(&mut stream, 1, 1, 9, 1)),
        "unknown_gpu"
    );
    assert_eq!(
        error_token(begin_switch_with_gpus(&mut stream, 1, 2, 2, 1)),
        "stale_generation"
    );
    assert_eq!(
        error_token(begin_switch_with_gpus(&mut stream, 1, 1, 2, 2)),
        "stale_generation"
    );

    let started = report(begin_switch_with_gpus(&mut stream, 1, 1, 2, 1));
    assert_eq!(started["operation"], 1);
    assert_eq!(started["request"]["source_gpu_generation"], 1);
    assert_eq!(started["request"]["target_gpu_generation"], 1);
    let probed = report(advance(&mut stream, 1, probe_step(10)));
    assert_eq!(probed["state"], "probe");

    // A GPU reset moves both device generations: the in-flight operation and
    // any caller value derived from the old generations go stale.
    reset_gpus(&stream);
    assert_eq!(
        error_token(advance(&mut stream, 1, prepare_step(20))),
        "stale_generation"
    );
    assert_eq!(
        error_token(begin_switch_with_gpus(&mut stream, 1, 1, 2, 1)),
        "stale_generation"
    );

    let restarted = report(begin_switch_with_gpus(&mut stream, 1, 2, 2, 2));
    assert_eq!(restarted["operation"], 2);
    assert_eq!(restarted["request"]["source_gpu_generation"], 2);
    assert_eq!(restarted["request"]["target_gpu_generation"], 2);

    let executor = ready_worker_generation(&stream, 1);
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_target",
                (9, 2),
                (2, 2),
                (executor, 2),
                500,
                600,
                None
            ),
        )),
        "unknown_gpu"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_target",
                (1, 2),
                (9, 2),
                (executor, 2),
                500,
                600,
                None
            ),
        )),
        "unknown_gpu"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_target",
                (1, 1),
                (2, 2),
                (executor, 2),
                500,
                600,
                None
            ),
        )),
        "stale_generation"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_target",
                (1, 2),
                (2, 1),
                (executor, 2),
                500,
                600,
                None
            ),
        )),
        "stale_generation"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_target",
                (1, 2),
                (2, 2),
                (99_999, 2),
                500,
                600,
                None
            ),
        )),
        "unknown_executor"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_target",
                (1, 2),
                (2, 2),
                (executor, 1),
                500,
                600,
                None
            ),
        )),
        "stale_executor_generation"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "source_to_relay",
                (1, 2),
                (2, 2),
                (executor, 2),
                500,
                600,
                None
            ),
        )),
        "invalid_relay_endpoint"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "relay_to_target",
                (1, 2),
                (2, 2),
                (executor, 2),
                500,
                600,
                None
            ),
        )),
        "invalid_relay_endpoint"
    );

    let enqueued = call_report(
        &mut stream,
        copy_spec_with_executor(
            "source_to_target",
            (1, 2),
            (2, 2),
            (executor, 2),
            500,
            600,
            None,
        ),
    );
    assert_eq!(enqueued["segment"]["stage"], "source_to_target");
    assert_eq!(
        enqueued["copy_read_ticket"]["device"],
        json!({"gpu": 1, "generation": 2})
    );
}

fn frame_observation(state: &str, path: Option<&str>) -> Value {
    match path {
        Some(path) => json!({
            "op": "gpu_meter_observe_frame",
            "observation": {"state": state, "path": path},
        }),
        None => json!({
            "op": "gpu_meter_observe_frame",
            "observation": {"state": state},
        }),
    }
}

fn meter_copy(
    stream: &mut Seat,
    direction: &str,
    segment: &str,
    executed: bool,
    failed: bool,
    known_moved_bytes: Option<u64>,
) -> Value {
    call_report(
        stream,
        json!({
            "op": "gpu_meter_record_copy",
            "copy": {
                "direction": direction,
                "segment": segment,
                "planes": [{
                    "fourcc": FULL_FRAME_XRGB8888,
                    "plane": 0,
                    "bytes_per_pixel": 4,
                    "x": 0,
                    "y": 0,
                    "width": 3840,
                    "height": 2160,
                }],
                "executed": executed,
                "failed": failed,
                "known_moved_bytes": known_moved_bytes,
            }
        }),
    )
}

fn segment_report<'a>(report: &'a Value, direction: &str, segment: &str) -> &'a Value {
    report["segments"]
        .as_array()
        .expect("segments")
        .iter()
        .find(|entry| entry["direction"] == direction && entry["segment"] == segment)
        .unwrap_or_else(|| panic!("missing segment {direction}/{segment}: {report}"))
}

fn approx(actual: &Value, expected: f64) {
    let value = actual
        .as_f64()
        .unwrap_or_else(|| panic!("expected number, got {actual}"));
    assert!(
        (value - expected).abs() <= 1e-9 * expected.abs().max(1.0),
        "expected {expected}, got {value}"
    );
}

#[test]
fn real_control_entry_meters_cg7_counts_rates_and_frame_ratios() {
    let mut stream = Seat::start();

    let idle = call_report(&mut stream, json!({"op": "gpu_meter_query"}));
    assert_eq!(idle["window"], Value::Null);
    assert_eq!(idle["segments"], json!([]));
    assert_eq!(idle["device_activity"], json!({"state": "unknown"}));
    assert_eq!(idle["frames"]["updates_requested"], 0);
    approx(&idle["frames"]["hit_rate"], 0.0);

    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({
                "op": "gpu_meter_record_copy",
                "copy": {
                    "direction": "to_target",
                    "segment": "product",
                    "planes": [],
                    "executed": true,
                    "failed": false,
                    "known_moved_bytes": null,
                }
            }),
        )),
        "no_metering_window"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_meter_observe_movement", "movement": {"state": "observed", "bytes": 1}}),
        )),
        "no_metering_window"
    );

    // TC-GM7: a failed attempt that performed no copy reports zero copies.
    let started = call_report(
        &mut stream,
        json!({"op": "gpu_meter_begin", "window": {"start_ns": 0, "duration_ns": 1_000_000_000u64}}),
    );
    assert_eq!(
        started["window"],
        json!({"start_ns": 0, "duration_ns": 1_000_000_000u64})
    );
    let failed_attempt = meter_copy(&mut stream, "to_target", "product", false, true, None);
    let product = segment_report(&failed_attempt, "to_target", "product");
    assert_eq!(product["explicit_copies"], 0);
    assert_eq!(product["known_bytes"], 0);
    approx(&product["bytes_per_second"], 0.0);
    assert_eq!(product["failed"], true);
    assert_eq!(product["unknown_portion"], false);

    // TC-GM7: one final-frame copy.
    let _ = call_report(
        &mut stream,
        json!({"op": "gpu_meter_begin", "window": {"start_ns": 0, "duration_ns": 1_000_000_000u64}}),
    );
    let one_copy = meter_copy(&mut stream, "to_target", "product", true, false, None);
    let product = segment_report(&one_copy, "to_target", "product");
    assert_eq!(product["explicit_copies"], 1);
    assert_eq!(product["known_bytes"], FRAME_BYTES);
    approx(&product["bytes_per_second"], FRAME_BYTES as f64);

    // TC-GM7: three windows copied once each.
    let _ = call_report(
        &mut stream,
        json!({"op": "gpu_meter_begin", "window": {"start_ns": 0, "duration_ns": 1_000_000_000u64}}),
    );
    let mut three_windows = Value::Null;
    for _ in 0..3 {
        three_windows = call_report(
            &mut stream,
            json!({
                "op": "gpu_meter_record_copy",
                "copy": {
                    "direction": "to_target",
                    "segment": "source",
                    "planes": [{
                        "fourcc": FULL_FRAME_XRGB8888,
                        "plane": 0,
                        "bytes_per_pixel": 4,
                        "x": 0,
                        "y": 0,
                        "width": 100,
                        "height": 100,
                    }],
                    "executed": true,
                    "failed": false,
                    "known_moved_bytes": null,
                }
            }),
        );
    }
    let source = segment_report(&three_windows, "to_target", "source");
    assert_eq!(source["explicit_copies"], 3);
    assert_eq!(source["known_bytes"], 3 * 40_000);

    // TC-GM7-A: one second window, both relay segments move twice per frame,
    // 60 updates, 48 on-time, 2 late, 10 not presented, TEST_ONLY excluded.
    let _ = call_report(
        &mut stream,
        json!({"op": "gpu_meter_begin", "window": {"start_ns": 0, "duration_ns": 1_000_000_000u64}}),
    );
    let mut report = Value::Null;
    for _ in 0..2 {
        let _ = meter_copy(&mut stream, "to_target", "source", true, false, None);
        report = meter_copy(&mut stream, "to_target", "relay", true, false, None);
    }
    for (direction, segment) in [("to_target", "source"), ("to_target", "relay")] {
        let entry = segment_report(&report, direction, segment);
        assert_eq!(entry["explicit_copies"], 2);
        assert_eq!(entry["known_bytes"], 66_355_200);
        approx(&entry["bytes_per_second"], 66_355_200.0);
        assert_eq!(entry["failed"], false);
        assert_eq!(entry["unknown_portion"], false);
    }
    assert_eq!(report["device_activity"], json!({"state": "unknown"}));

    for _ in 0..60 {
        report = call_report(&mut stream, json!({"op": "gpu_meter_request_update"}));
    }
    for _ in 0..6 {
        report = call_report(
            &mut stream,
            frame_observation("on_time", Some("direct_scanout")),
        );
    }
    for _ in 0..4 {
        report = call_report(
            &mut stream,
            frame_observation("on_time", Some("plane_overlay")),
        );
    }
    for _ in 0..38 {
        report = call_report(
            &mut stream,
            frame_observation("on_time", Some("full_composition")),
        );
    }
    for _ in 0..2 {
        report = call_report(
            &mut stream,
            frame_observation("late", Some("full_composition")),
        );
    }
    for _ in 0..10 {
        report = call_report(&mut stream, frame_observation("not_presented", None));
    }
    let frames = &report["frames"];
    assert_eq!(frames["updates_requested"], 60);
    assert_eq!(frames["on_time_flips"], 48);
    assert_eq!(frames["late_flips"], 2);
    assert_eq!(frames["test_only"], 0);
    assert_eq!(frames["not_presented"], 10);
    assert_eq!(frames["actual_flips"], 50);
    assert_eq!(frames["direct_scanout"], 6);
    assert_eq!(frames["extra_overlay"], 4);
    approx(&frames["hit_rate"], 0.8);
    approx(&frames["scanout_rate"], 0.12);
    approx(&frames["extra_overlay_rate"], 0.08);

    // Failed partial keeps known bytes; unknown movement stays unknown and
    // never becomes zero; explicit copies do not fill device activity.
    let partial = meter_copy(&mut stream, "to_target", "product", true, true, Some(1000));
    let product = segment_report(&partial, "to_target", "product");
    assert_eq!(product["explicit_copies"], 1);
    assert_eq!(product["known_bytes"], 1000);
    approx(&product["bytes_per_second"], 1000.0);
    assert_eq!(product["failed"], true);
    assert_eq!(product["unknown_portion"], false);
    let unknown = meter_copy(&mut stream, "to_source", "product", true, true, None);
    let product = segment_report(&unknown, "to_source", "product");
    assert_eq!(product["explicit_copies"], 1);
    assert_eq!(product["known_bytes"], 0);
    assert_eq!(product["bytes_per_second"], Value::Null);
    assert_eq!(product["failed"], true);
    assert_eq!(product["unknown_portion"], true);
    assert_eq!(unknown["device_activity"], json!({"state": "unknown"}));

    let observed = call_report(
        &mut stream,
        json!({"op": "gpu_meter_observe_movement", "movement": {"state": "observed", "bytes": 4096}}),
    );
    assert_eq!(
        observed["device_activity"],
        json!({"state": "observed", "bytes": 4096})
    );

    // TEST_ONLY is never counted as an actual flip.
    let test_only = call_report(
        &mut stream,
        json!({
            "op": "gpu_meter_begin",
            "window": {"start_ns": 2_000_000_000u64, "duration_ns": 1_000_000_000u64},
        }),
    );
    assert_eq!(test_only["segments"], json!([]));
    assert_eq!(test_only["device_activity"], json!({"state": "unknown"}));
    let _ = call_report(&mut stream, json!({"op": "gpu_meter_request_update"}));
    let test_only = call_report(&mut stream, frame_observation("test_only", None));
    assert_eq!(test_only["frames"]["updates_requested"], 1);
    assert_eq!(test_only["frames"]["test_only"], 1);
    assert_eq!(test_only["frames"]["actual_flips"], 0);
    assert_eq!(test_only["frames"]["not_presented"], 1);
    approx(&test_only["frames"]["hit_rate"], 0.0);
    approx(&test_only["frames"]["scanout_rate"], 0.0);
}

#[test]
fn real_control_entry_refuses_worker_exit_reported_before_admission() {
    let mut stream = Seat::start();
    let executor = ready_worker_generation(&stream, 1);

    // The Worker exited after the previous authority view but before this
    // admission; the entry must observe it and refuse instead of issuing a
    // copy read ticket from the old snapshot.
    stream.provider.exit_worker(1, executor);
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec("source_to_target", (1, 1), (2, 1), executor, 700, 800, None,),
        )),
        "unknown_executor"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_status", "segment_id": 1}),
        )),
        "unknown_segment"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_settle_ticket", "ticket_id": 700}),
        )),
        "unknown_ticket"
    );

    let refreshed = ready_worker_generation(&stream, 1);
    assert_ne!(refreshed, executor);
    let admitted = call_report(
        &mut stream,
        copy_spec(
            "source_to_target",
            (1, 1),
            (2, 1),
            refreshed,
            700,
            800,
            None,
        ),
    );
    assert_eq!(admitted["segment"]["worker_generation"], refreshed);
    assert_eq!(
        admitted["copy_read_ticket"]["device"],
        json!({"gpu": 1, "generation": 1})
    );
}

#[test]
fn real_control_entry_settles_late_old_generation_copy_without_new_target_ticket() {
    let mut stream = Seat::start();
    let executor = ready_worker_generation(&stream, 1);
    let enqueued = call_report(
        &mut stream,
        copy_spec("source_to_target", (1, 1), (2, 1), executor, 900, 901, None),
    );
    let segment = enqueued["segment"]["id"].as_u64().expect("segment id");

    reset_gpus(&stream);

    // The old segment may still settle its original copy read ticket, but it
    // must not open a new target read, scan or capture permit on the old target
    // GPU generation.
    let late = call_report(
        &mut stream,
        json!({
            "op": "gpu_copy_complete",
            "segment_id": segment,
            "target_write_ready_proven": true,
        }),
    );
    assert_eq!(late["copy_read_ticket_settled"], true);
    assert_eq!(late["copy_read_ticket"]["settled"], true);
    assert_eq!(late["target_write_ready_proven"], true);
    assert_eq!(late["target_may_sample_or_scan"], false);
    assert_eq!(late["segment"]["target_may_sample_or_scan"], false);
    for kind in ["target_gpu_read", "kms_scan", "capture"] {
        assert_eq!(
            error_token(framed(
                &mut stream,
                json!({"op": "gpu_copy_issue_ticket", "segment_id": segment, "kind": kind}),
            )),
            "stale_generation"
        );
    }
    let status = call_report(
        &mut stream,
        json!({"op": "gpu_copy_status", "segment_id": segment}),
    );
    assert_eq!(status["target_may_sample_or_scan"], false);
    assert_eq!(status["target_tickets"], json!([]));
}

#[test]
fn real_control_entry_refuses_relay_after_old_first_segment_late_completion() {
    let mut stream = Seat::start();
    let old_executor = ready_worker_generation(&stream, 1);
    let old_first = call_report(
        &mut stream,
        copy_spec_with_executor(
            "source_to_relay",
            (1, 1),
            (0, 0),
            (old_executor, 1),
            1000,
            1001,
            None,
        ),
    );
    let old_first_id = old_first["segment"]["id"].as_u64().expect("old first id");

    reset_gpus(&stream);
    let late_first = call_report(
        &mut stream,
        json!({
            "op": "gpu_copy_complete",
            "segment_id": old_first_id,
            "target_write_ready_proven": true,
        }),
    );
    assert_eq!(late_first["copy_read_ticket_settled"], true);
    assert_eq!(late_first["copy_read_ticket"]["settled"], true);
    assert_eq!(late_first["target_write_ready_proven"], true);
    for kind in ["target_gpu_read", "kms_scan", "capture"] {
        assert_eq!(
            error_token(framed(
                &mut stream,
                json!({"op": "gpu_copy_issue_ticket", "segment_id": old_first_id, "kind": kind}),
            )),
            "invalid_ticket_kind"
        );
    }
    let old_first_status = call_report(
        &mut stream,
        json!({"op": "gpu_copy_status", "segment_id": old_first_id}),
    );
    assert_eq!(old_first_status["target_may_sample_or_scan"], false);
    assert_eq!(old_first_status["target_tickets"], json!([]));

    let current_second_executor = ready_worker_generation(&stream, 2);
    let old_proof = json!({
        "segment": old_first_id,
        "executor_generation": 1,
        "target_write_ready_edge": 1001,
    });
    assert_eq!(
        error_token(framed(
            &mut stream,
            copy_spec_with_executor(
                "relay_to_target",
                (0, 0),
                (2, 2),
                (current_second_executor, 2),
                1002,
                1003,
                Some(old_proof),
            ),
        )),
        "stale_generation"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_status", "segment_id": old_first_id + 1}),
        )),
        "unknown_segment"
    );
    assert_eq!(
        error_token(framed(
            &mut stream,
            json!({"op": "gpu_copy_settle_ticket", "ticket_id": 1002}),
        )),
        "unknown_ticket"
    );

    let current_first_executor = ready_worker_generation(&stream, 1);
    let current_first = call_report(
        &mut stream,
        copy_spec_with_executor(
            "source_to_relay",
            (1, 2),
            (0, 0),
            (current_first_executor, 2),
            1004,
            1005,
            None,
        ),
    );
    let current_first_id = current_first["segment"]["id"]
        .as_u64()
        .expect("current first id");
    let current_first_settled = call_report(
        &mut stream,
        json!({
            "op": "gpu_copy_complete",
            "segment_id": current_first_id,
            "target_write_ready_proven": true,
        }),
    );
    assert_eq!(current_first_settled["copy_read_ticket"]["settled"], true);
    assert_eq!(current_first_settled["target_write_ready_proven"], true);
    for kind in ["target_gpu_read", "kms_scan", "capture"] {
        assert_eq!(
            error_token(framed(
                &mut stream,
                json!({"op": "gpu_copy_issue_ticket", "segment_id": current_first_id, "kind": kind}),
            )),
            "invalid_ticket_kind"
        );
    }
    let current_first_status = call_report(
        &mut stream,
        json!({"op": "gpu_copy_status", "segment_id": current_first_id}),
    );
    assert_eq!(current_first_status["target_may_sample_or_scan"], false);
    assert_eq!(current_first_status["target_tickets"], json!([]));
    let current_second = call_report(
        &mut stream,
        copy_spec_with_executor(
            "relay_to_target",
            (0, 0),
            (2, 2),
            (current_second_executor, 2),
            1006,
            1007,
            Some(json!({
                "segment": current_first_id,
                "executor_generation": 2,
                "target_write_ready_edge": 1005,
            })),
        ),
    );
    assert_eq!(current_second["segment"]["stage"], "relay_to_target");
    let current_second_id = current_second["segment"]["id"]
        .as_u64()
        .expect("current second id");
    let current_second_settled = call_report(
        &mut stream,
        json!({
            "op": "gpu_copy_complete",
            "segment_id": current_second_id,
            "target_write_ready_proven": true,
        }),
    );
    assert_eq!(current_second_settled["target_may_sample_or_scan"], true);
    for kind in ["target_gpu_read", "kms_scan", "capture"] {
        let issued = call_report(
            &mut stream,
            json!({"op": "gpu_copy_issue_ticket", "segment_id": current_second_id, "kind": kind}),
        );
        assert_eq!(issued["ticket"]["kind"], kind);
        assert_eq!(issued["ticket"]["segment"], current_second_id);
        assert_eq!(
            issued["ticket"]["device"],
            json!({"gpu": 2, "generation": 2})
        );
    }
}
