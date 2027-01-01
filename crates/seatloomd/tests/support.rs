//! Stage 3-5 support entry and runtime capability gate surfaces: control-plane
//! report, explicit tier refusal, and the shipped tools.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{HeadlessBackend, OutputConfig, SeatConfig, SeatState, SystemClock};
use seatloom_domain_host::ControlPeer;
use seatloomd::control::{
    read_request, read_response, write_request, write_response, ControlRequest, ControlResponse,
    TrustedInputEvent,
};
use seatloomd::display_manager::{DisplayManager, DisplayManagerConfig, DisplayOutput};
use seatloomd::multi_seat::SeatSupervisor;
use seatloomd::ops_access::{
    ControlRoleProof, RoleCheck, OPERATIONS_DIAGNOSTIC_ROLE, SYSTEM_CONTROL_ROLE,
};
use seatloomd::{start_with_backend_mode, start_with_control_roles, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
}

struct FixedRole(&'static str);

impl ControlRoleProof for FixedRole {
    fn verify(&self, _peer: &ControlPeer) -> RoleCheck {
        RoleCheck::Allowed(self.0.to_string())
    }
}

struct ForeignUidRole(u32);

impl ControlRoleProof for ForeignUidRole {
    fn verify(&self, peer: &ControlPeer) -> RoleCheck {
        if peer.uid == self.0 {
            RoleCheck::Allowed(SYSTEM_CONTROL_ROLE.to_string())
        } else {
            RoleCheck::Denied
        }
    }
}

struct UnavailableRole(&'static str);

impl ControlRoleProof for UnavailableRole {
    fn verify(&self, _peer: &ControlPeer) -> RoleCheck {
        RoleCheck::Unavailable(self.0.to_string())
    }
}

struct DeniedRole;

impl ControlRoleProof for DeniedRole {
    fn verify(&self, _peer: &ControlPeer) -> RoleCheck {
        RoleCheck::Denied
    }
}

struct SwitchableRole {
    allowed: AtomicBool,
    role: &'static str,
}

impl ControlRoleProof for SwitchableRole {
    fn verify(&self, _peer: &ControlPeer) -> RoleCheck {
        if self.allowed.load(Ordering::SeqCst) {
            RoleCheck::Allowed(self.role.to_string())
        } else {
            RoleCheck::Denied
        }
    }
}

fn fixture() -> Fixture {
    role_fixture(SYSTEM_CONTROL_ROLE)
}

fn role_fixture(role: &'static str) -> Fixture {
    fixture_with_roles(Arc::new(FixedRole(role)))
}

fn fixture_with_roles(roles: Arc<dyn ControlRoleProof>) -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = start_with_control_roles(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        },
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        false,
        roles,
    )
    .expect("daemon starts");
    Fixture { _dir: dir, handle }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
}

fn support_value(handle: &DaemonHandle) -> serde_json::Value {
    let mut stream = UnixStream::connect(handle.control_path()).expect("control connect");
    match control_call(&mut stream, ControlRequest::SupportInfo) {
        ControlResponse::Support { json } => {
            serde_json::from_str(&json).expect("support report json")
        }
        other => panic!("expected support report, got {other:?}"),
    }
}

fn keys(value: &serde_json::Value) -> BTreeSet<String> {
    value.as_object().expect("object").keys().cloned().collect()
}

#[test]
fn runtime_support_report_announces_only_proven_tiers_and_records_refusals() {
    let fixture = fixture();
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");

    let response = control_call(
        &mut stream,
        ControlRequest::EnableTier {
            tier: "refresh.144".to_string(),
        },
    );
    match response {
        ControlResponse::Tier {
            wire,
            announced,
            spec_status,
            reason,
            unlift,
            ..
        } => {
            assert_eq!(wire, "refresh.144");
            assert!(!announced);
            assert_eq!(spec_status, "unverified");
            assert_eq!(reason.as_deref(), Some("not_announced"));
            assert!(!unlift.is_empty());
        }
        other => panic!("expected tier refusal, got {other:?}"),
    }

    let response = control_call(
        &mut stream,
        ControlRequest::EnableTier {
            tier: "render.v1".to_string(),
        },
    );
    match response {
        ControlResponse::Tier {
            wire,
            announced,
            spec_status,
            evidence,
            reason,
            unlift,
            ..
        } => {
            assert_eq!(wire, "render.v1");
            assert!(!announced, "render.v1 needs a verified managed render path");
            assert_eq!(spec_status, "frozen");
            assert_eq!(evidence, "proven");
            assert_eq!(reason.as_deref(), Some("not_effective"));
            assert_eq!(unlift, seatloom_core::support::RENDER_UNLIFT);
        }
        other => panic!("expected render tier refusal, got {other:?}"),
    }

    let response = control_call(
        &mut stream,
        ControlRequest::EnableTier {
            tier: "effect.v1".to_string(),
        },
    );
    match response {
        ControlResponse::Tier {
            wire,
            announced,
            spec_status,
            evidence,
            reason,
            unlift,
            ..
        } => {
            assert_eq!(wire, "effect.v1");
            assert!(!announced);
            assert_eq!(spec_status, "frozen");
            assert_eq!(evidence, "pending");
            assert_eq!(reason.as_deref(), Some("not_announced"));
            assert!(!unlift.is_empty());
        }
        other => panic!("expected effect tier refusal, got {other:?}"),
    }

    // An explicit input.v1 request must follow the effective state too.
    let response = control_call(
        &mut stream,
        ControlRequest::EnableTier {
            tier: "input.v1".to_string(),
        },
    );
    match response {
        ControlResponse::Tier {
            announced,
            spec_status,
            reason,
            ..
        } => {
            assert!(!announced, "input.v1 is not effective without routing");
            assert_eq!(spec_status, "frozen");
            assert_eq!(reason.as_deref(), Some("not_effective"));
        }
        other => panic!("expected input refusal, got {other:?}"),
    }

    let response = control_call(&mut stream, ControlRequest::SupportInfo);
    let body = match response {
        ControlResponse::Support { json } => json,
        other => panic!("expected support report, got {other:?}"),
    };
    let value: serde_json::Value = serde_json::from_str(&body).expect("support json");
    assert_eq!(value["schema"], 1);
    // Input routing is not effective in this fixture, so input.v1 must not
    // be announced even though its table row is frozen and proven. The same
    // applies to render.v1 without a verified managed render path.
    assert_eq!(value["announced"], serde_json::json!(["buffer.v1"]));
    assert!(value.get("package").is_none());
    assert_eq!(value["backend"], "headless");
    assert_eq!(value["outputs"][0]["modes"], serde_json::json!(["buffer"]));
    assert_eq!(value["outputs"][0]["refresh_announced"], false);
    assert!(value["tiers"]
        .as_array()
        .expect("tiers")
        .iter()
        .any(|tier| tier["wire"] == "scene.v1" && tier["announced"] == false));
    let refused = value["refused"].as_array().expect("refused");
    let refresh = refused
        .iter()
        .find(|entry| entry["wire"] == "refresh.144")
        .expect("refresh refusal");
    assert_eq!(
        keys(refresh),
        ["wire", "count"].into_iter().map(str::to_string).collect()
    );
    assert!(refresh["wire"].is_string());
    assert!(refresh["count"].is_u64());
    assert_eq!(refresh["count"], 1);
    let input = refused
        .iter()
        .find(|entry| entry["wire"] == "input.v1")
        .expect("input refusal");
    assert_eq!(input["count"], 1);
    let input_tier = value["tiers"]
        .as_array()
        .expect("tiers")
        .iter()
        .find(|tier| tier["wire"] == "input.v1")
        .expect("input tier");
    assert_eq!(input_tier["announced"], false);
    assert_eq!(input_tier["status"], "frozen");
    assert_eq!(input_tier["evidence"], "proven");
    let render_tier = value["tiers"]
        .as_array()
        .expect("tiers")
        .iter()
        .find(|tier| tier["wire"] == "render.v1")
        .expect("render tier");
    assert_eq!(render_tier["announced"], false);
    assert_eq!(render_tier["status"], "frozen");
    assert_eq!(render_tier["evidence"], "proven");
    assert_eq!(render_tier["unlift"], seatloom_core::support::RENDER_UNLIFT);

    // Enabling input routing makes input.v1 effective and announced.
    fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .set_input_enabled(true);
    let response = control_call(&mut stream, ControlRequest::SupportInfo);
    let body = match response {
        ControlResponse::Support { json } => json,
        other => panic!("expected support report, got {other:?}"),
    };
    let value: serde_json::Value = serde_json::from_str(&body).expect("support json");
    assert_eq!(
        value["announced"],
        serde_json::json!(["buffer.v1", "input.v1"])
    );
    assert_eq!(
        value["tiers"]
            .as_array()
            .expect("tiers")
            .iter()
            .find(|tier| tier["wire"] == "input.v1")
            .expect("input tier")["announced"],
        true
    );
    assert_eq!(
        value["tiers"]
            .as_array()
            .expect("tiers")
            .iter()
            .find(|tier| tier["wire"] == "render.v1")
            .expect("render tier")["announced"],
        false
    );

    // With routing effective the same explicit request is accepted.
    let response = control_call(
        &mut stream,
        ControlRequest::EnableTier {
            tier: "input.v1".to_string(),
        },
    );
    match response {
        ControlResponse::Tier {
            announced, reason, ..
        } => {
            assert!(announced);
            assert_eq!(reason, None);
        }
        other => panic!("expected input acceptance, got {other:?}"),
    }

    // An announced tier is accepted and leaves the refused counters alone.
    let response = control_call(
        &mut stream,
        ControlRequest::EnableTier {
            tier: "buffer.v1".to_string(),
        },
    );
    match response {
        ControlResponse::Tier {
            announced, reason, ..
        } => {
            assert!(announced);
            assert_eq!(reason, None);
        }
        other => panic!("expected tier acceptance, got {other:?}"),
    }
}

#[test]
fn daemon_refuses_a_closed_tier_at_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_seatloomd"))
        .args(["--enable-tier", "refresh.120"])
        .output()
        .expect("run seatloomd");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refresh.120 refused"), "{stderr}");
    assert!(stderr.contains("unlift"), "{stderr}");
}

#[test]
fn daemon_refuses_an_ineffective_tier_at_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_seatloomd"))
        .args(["--enable-tier", "input.v1"])
        .output()
        .expect("run seatloomd");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("input.v1 refused"), "{stderr}");
    assert!(stderr.contains("reason=not_effective"), "{stderr}");
}

#[test]
fn daemon_prints_matrix_and_identity_without_opening_a_device() {
    let output = Command::new(env!("CARGO_BIN_EXE_seatloomd"))
        .args(["--support-info", "--output", "primary=640x480"])
        .output()
        .expect("run seatloomd");
    assert!(output.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("support info json");
    assert_eq!(value["announced"], serde_json::json!(["buffer.v1"]));
    assert_eq!(
        value["tiers"]
            .as_array()
            .expect("tiers")
            .iter()
            .find(|tier| tier["wire"] == "input.v1")
            .expect("input tier")["announced"],
        false
    );
    assert_eq!(
        value["deployment"]["outputs"][0]["modes"],
        serde_json::json!(["buffer"])
    );
    assert!(value["tiers"]
        .as_array()
        .expect("tiers")
        .iter()
        .all(|tier| tier["wire"] != "scene.v1" || tier["unlift"] != ""));

    let output = Command::new(env!("CARGO_BIN_EXE_seatloomd"))
        .arg("--package-identity")
        .output()
        .expect("run seatloomd");
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("identity json");
    assert_eq!(value["name"], "seatloomd");
    assert_eq!(value["version"], env!("CARGO_PKG_VERSION"));
    assert!(value["target"]
        .as_str()
        .is_some_and(|target| !target.is_empty()));
}

#[test]
fn support_tool_prints_the_matrix_and_refuses_a_closed_tier() {
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .output()
        .expect("run seatloom-support");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("announced: buffer.v1\n"), "{stdout}");
    assert!(
        !stdout.contains("announced: buffer.v1 render.v1"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("announced: buffer.v1 input.v1"),
        "{stdout}"
    );
    assert!(stdout.contains("scene.v1"), "{stdout}");
    assert!(stdout.contains("unlift"), "{stdout}");

    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args(["--tier", "graph.v1"])
        .output()
        .expect("run seatloom-support");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("refused"), "{stdout}");
    assert!(stdout.contains("unlift"), "{stdout}");

    // A frozen-and-proven tier that is not effective is still refused.
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args(["--tier", "input.v1"])
        .output()
        .expect("run seatloom-support");
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("input.v1: refused"), "{stdout}");
    assert!(stdout.contains("not_effective"), "{stdout}");
}

#[test]
fn support_tool_queries_a_running_daemon() {
    let fixture = fixture();
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            fixture.handle.control_path().to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("run seatloom-support");
    assert!(output.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("runtime support json");
    assert_eq!(value["announced"], serde_json::json!(["buffer.v1"]));
    assert_eq!(value["seat"]["state"], "checking");

    // The same tool follows the running daemon once input routing is effective.
    fixture
        .handle
        .engine()
        .lock()
        .expect("engine lock")
        .set_input_enabled(true);
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            fixture.handle.control_path().to_str().expect("path"),
            "--json",
        ])
        .output()
        .expect("run seatloom-support");
    assert!(output.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("runtime support json");
    assert_eq!(
        value["announced"],
        serde_json::json!(["buffer.v1", "input.v1"])
    );

    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            fixture.handle.control_path().to_str().expect("path"),
            "--tier",
            "cross-gpu",
        ])
        .output()
        .expect("run seatloom-support");
    assert_eq!(output.status.code(), Some(1));
}

struct DaemonProcess(std::process::Child);

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn support_tool_reports_seat_and_refuses_display_actions_without_a_manager() {
    let fixture = fixture();
    let socket = fixture.handle.control_path().to_string_lossy().to_string();
    let status = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            &socket,
            "--seat",
            "1",
            "--seat-generation",
            "1",
            "--status",
        ])
        .output()
        .expect("run seatloom-support --status");
    assert!(status.status.success());
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(stdout.contains("seat:"), "status output: {stdout}");
    assert!(stdout.contains("checking"), "status output: {stdout}");

    // A non-managed daemon has no display-manager consumer, so the privileged
    // display actions are refused instead of reported as success.
    for action in ["--lock", "--logout"] {
        let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
            .args([
                "--control-socket",
                &socket,
                "--seat",
                "1",
                "--seat-generation",
                "1",
                action,
            ])
            .output()
            .expect("run seatloom-support action");
        assert_eq!(
            output.status.code(),
            Some(2),
            "no-consumer {action} must be refused"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("no display manager"),
            "action {action}: {stderr}"
        );
    }
    assert!(fixture.handle.display_commands().is_empty());
}

#[test]
fn managed_support_tool_verifies_seat_and_generation_for_display_actions() {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 640, 480)],
    };
    let handle = start_with_backend_mode(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        },
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        true,
    )
    .expect("managed daemon starts");
    let socket = handle.control_path().to_string_lossy().to_string();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
            .args(args)
            .output()
            .expect("run seatloom-support")
    };

    // A managed daemon with no display-manager consumer must refuse instead
    // of reporting success with the request left in the queue.
    for action in ["--lock", "--logout"] {
        let output = run(&[
            "--control-socket",
            &socket,
            "--seat",
            "1",
            "--seat-generation",
            "1",
            action,
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "managed no-consumer {action} must be refused"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("no display manager"),
            "action {action}: {stderr}"
        );
    }
    assert!(handle.display_commands().is_empty());

    // Connect a real display manager to the daemon's queues; its start
    // registers the queue's sole live consumer and presents the Greeter
    // surface.
    let mut manager = DisplayManager::with_authority(
        handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        DisplayManagerConfig::default(),
        None,
        None,
        handle.trusted_input_handle(),
        Some(handle.display_commands()),
        handle.revocation_authority(),
    );
    manager.start().expect("display manager start");
    assert_eq!(
        handle.engine().lock().expect("engine").system().state(),
        SeatState::Greeter
    );

    // The correct target reaches the display-manager queue and is reported ok.
    for action in ["--lock", "--logout"] {
        let output = run(&[
            "--control-socket",
            &socket,
            "--seat",
            "1",
            "--seat-generation",
            "1",
            action,
        ]);
        assert!(output.status.success(), "action {action} failed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout.trim(), "ok", "action {action}: {stdout}");
    }
    let queued = handle.display_commands().len();
    assert_eq!(
        queued, 2,
        "both display actions must be queued for the manager"
    );
    // The real display manager consumes both commands; the goal is that the
    // queue is drained by the manager's poll, not merely left for a reader.
    manager.poll();
    assert!(handle.display_commands().is_empty());

    // A wrong Seat target is refused before anything is queued.
    let wrong_seat = run(&[
        "--control-socket",
        &socket,
        "--seat",
        "9",
        "--seat-generation",
        "1",
        "--lock",
    ]);
    assert_eq!(wrong_seat.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&wrong_seat.stderr);
    assert!(stderr.contains("seat mismatch"), "wrong seat: {stderr}");

    // A stale generation is refused too.
    let stale = run(&[
        "--control-socket",
        &socket,
        "--seat",
        "1",
        "--seat-generation",
        "7",
        "--lock",
    ]);
    assert_eq!(stale.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&stale.stderr);
    assert!(
        stderr.contains("seat mismatch"),
        "stale generation: {stderr}"
    );
    assert!(handle.display_commands().is_empty());

    // An unconsumed action is invalidated when its manager exits: the queue
    // has no live consumer, so the same request is refused instead of being
    // left for a later instance.
    for action in ["--lock", "--logout"] {
        let unconsumed = run(&[
            "--control-socket",
            &socket,
            "--seat",
            "1",
            "--seat-generation",
            "1",
            action,
        ]);
        assert!(unconsumed.status.success());
    }
    assert_eq!(handle.display_commands().len(), 2);
    drop(manager);
    assert!(handle.display_commands().is_empty());
    assert!(!handle.display_commands().has_live_consumer());
    for action in ["--lock", "--logout"] {
        let output = run(&[
            "--control-socket",
            &socket,
            "--seat",
            "1",
            "--seat-generation",
            "1",
            action,
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "destroyed-manager {action} must be refused"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("no display manager"),
            "destroyed manager {action}: {stderr}"
        );
    }
    assert!(handle.display_commands().is_empty());

    // A replacement instance must start before it can consume commands, and
    // the old unconsumed action must not reach it.
    let mut replacement = DisplayManager::with_authority(
        handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        DisplayManagerConfig::default(),
        None,
        None,
        handle.trusted_input_handle(),
        Some(handle.display_commands()),
        handle.revocation_authority(),
    );
    let before_start = run(&[
        "--control-socket",
        &socket,
        "--seat",
        "1",
        "--seat-generation",
        "1",
        "--lock",
    ]);
    assert_eq!(before_start.status.code(), Some(2));
    replacement
        .start()
        .expect("replacement display manager start");
    assert!(
        handle.display_commands().is_empty(),
        "the previous manager's actions must not carry over to the replacement"
    );
    let replacement_action = run(&[
        "--control-socket",
        &socket,
        "--seat",
        "1",
        "--seat-generation",
        "1",
        "--lock",
    ]);
    assert!(replacement_action.status.success());
    assert_eq!(handle.display_commands().len(), 1);
    replacement.poll();
    assert!(handle.display_commands().is_empty());
    drop(replacement);
    assert!(!handle.display_commands().has_live_consumer());

    handle.shutdown();
}

#[test]
fn managed_control_socket_refuses_trusted_input_poll_without_draining_the_queue() {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 640, 480)],
    };
    let handle = start_with_backend_mode(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        },
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        true,
    )
    .expect("managed daemon starts");
    handle
        .engine()
        .lock()
        .expect("engine")
        .display_manager_ready(true, true);
    handle
        .trusted_input_handle()
        .lock()
        .expect("trusted")
        .push(TrustedInputEvent {
            challenge_id: 1,
            challenge_generation: 1,
            device_id: 1,
            kind: "key".to_string(),
            code: 28,
            pressed: true,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "down".to_string(),
        });
    let mut stream = UnixStream::connect(handle.control_path()).expect("control connect");
    write_request(&mut stream, &ControlRequest::TrustedInputPoll).expect("write request");
    let response = read_response(&mut stream)
        .expect("read response")
        .expect("response");
    assert!(
        matches!(response, ControlResponse::Err { ref error } if error == "managed"),
        "managed socket must refuse TrustedInputPoll, got {response:?}"
    );
    assert_eq!(
        handle.trusted_input_handle().lock().expect("trusted").len(),
        1,
        "the refused poll must not drain the display manager's trusted-input queue"
    );
    handle.shutdown();
}

#[test]
fn managed_control_socket_refuses_low_level_vt_and_authority_loss_without_effect() {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 640, 480)],
    };
    let handle = start_with_backend_mode(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        },
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        true,
    )
    .expect("managed daemon starts");
    handle
        .engine()
        .lock()
        .expect("engine")
        .display_manager_ready(true, true);
    let before = {
        let engine_arc = handle.engine();
        let engine = engine_arc.lock().expect("engine");
        (
            engine.system().state(),
            engine.system().trusted_challenge(),
            engine.system().trusted_layers(1).len(),
            engine.login_count(),
            engine.system().lifecycle().effects_sealed(),
        )
    };
    let mut stream = UnixStream::connect(handle.control_path()).expect("control connect");
    for request in [
        ControlRequest::SeatVtYield {
            trusted_coverage_proven: true,
            stop_scan_proven: true,
        },
        ControlRequest::SeatVtResume {
            device_reprobed: true,
            new_device_generation: 9,
            target: "greeter".to_string(),
        },
        ControlRequest::SeatControlPlaneLost {
            safe_state_proven: true,
        },
        ControlRequest::SeatGpuReset,
    ] {
        let response = control_call(&mut stream, request.clone());
        assert!(
            matches!(response, ControlResponse::Err { ref error } if error == "managed"),
            "managed socket must refuse {request:?}, got {response:?}"
        );
    }
    let after = {
        let engine_arc = handle.engine();
        let engine = engine_arc.lock().expect("engine");
        (
            engine.system().state(),
            engine.system().trusted_challenge(),
            engine.system().trusted_layers(1).len(),
            engine.login_count(),
            engine.system().lifecycle().effects_sealed(),
        )
    };
    assert_eq!(
        before, after,
        "refused low-level requests must have no effect"
    );
    assert!(handle.display_commands().is_empty());
    handle.shutdown();
}

#[test]
fn default_startup_without_composition_mode_flag_applies_direct_and_fallback() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ready = dir.path().join("ready");
    let log_path = dir.path().join("daemon.log");
    let log = std::fs::File::create(&log_path).expect("daemon log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_seatloomd"));
    command
        .arg("--seat")
        .arg("seat0")
        .arg("--backend")
        .arg("headless")
        .arg("--session")
        .arg("none")
        .arg("--input")
        .arg("none")
        .arg("--producer-socket")
        .arg(dir.path().join("producer.sock"))
        .arg("--control-socket")
        .arg(dir.path().join("control.sock"))
        .arg("--output")
        .arg("primary=640x480")
        .arg("--ready-file")
        .arg(&ready)
        .stdout(log.try_clone().expect("stdout log"))
        .stderr(log);
    let child = command.spawn().expect("spawn seatloomd");
    let mut daemon = DaemonProcess(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready.exists() {
        if let Some(status) = daemon.0.try_wait().expect("wait for daemon") {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            panic!("seatloomd exited with {status}\n{log}");
        }
        if Instant::now() >= deadline {
            let log = std::fs::read_to_string(&log_path).unwrap_or_default();
            panic!("seatloomd did not become ready\n{log}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut stream = UnixStream::connect(dir.path().join("control.sock")).expect("control connect");
    let response = control_call(&mut stream, ControlRequest::SupportInfo);
    assert!(
        matches!(response, ControlResponse::Err { ref error } if error == "unauthorized"),
        "a legacy daemon declares no release control role, got {response:?}"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_seatloomd"))
        .args([
            "--support-info",
            "--backend",
            "headless",
            "--output",
            "primary=640x480",
        ])
        .output()
        .expect("run seatloomd --support-info");
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("support json");
    assert_eq!(value["deployment"]["backend"], "headless");
    assert_eq!(value["deployment"]["outputs"][0]["direct_scanout"], true);
    assert_eq!(
        value["deployment"]["outputs"][0]["full_system_composition"], true,
        "default startup mode without --composition-mode must apply the direct fallback request"
    );
}

#[test]
fn capability_snapshot_is_served_to_declared_operations_roles() {
    for role in [SYSTEM_CONTROL_ROLE, OPERATIONS_DIAGNOSTIC_ROLE] {
        let fixture = role_fixture(role);
        let report = support_value(&fixture.handle);
        assert_eq!(
            keys(&report),
            [
                "schema",
                "backend",
                "announced",
                "tiers",
                "refused",
                "seat",
                "outputs",
                "capability_snapshot"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(report["schema"], 1);
        assert_eq!(report["backend"], "headless");
        assert_eq!(report["announced"], serde_json::json!(["buffer.v1"]));
        assert!(report["tiers"].is_array());
        assert!(report["refused"].is_array());
        assert!(report["outputs"].is_array());

        let tier = &report["tiers"][0];
        assert_eq!(
            keys(tier),
            [
                "wire",
                "status",
                "evidence",
                "announced",
                "clause",
                "note",
                "unlift"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert!(tier["wire"].is_string());
        assert!(tier["status"].is_string());
        assert!(tier["evidence"].is_string());
        assert!(tier["announced"].is_boolean());
        assert!(tier["clause"].is_string());
        assert!(tier["note"].is_string());
        assert!(tier["unlift"].is_string());

        let seat = &report["seat"];
        assert_eq!(
            keys(seat),
            [
                "seat_id",
                "state",
                "device_generation",
                "input_sealed",
                "quarantined_outputs"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(seat["seat_id"], 1);
        assert!(seat["state"].is_string());
        assert!(seat["device_generation"].is_number());
        assert!(seat["input_sealed"].is_boolean());
        assert!(seat["quarantined_outputs"].is_array());

        let output = &report["outputs"][0];
        assert_eq!(
            keys(output),
            [
                "alias",
                "output_id",
                "generation",
                "capability_generation",
                "width",
                "height",
                "refresh_min_mhz",
                "refresh_max_mhz",
                "refresh_announced",
                "modes",
                "direct_scanout",
                "plane_composition",
                "full_system_composition"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(output["alias"], "primary");
        assert_eq!(output["width"], 320);
        assert_eq!(output["height"], 240);
        assert_eq!(output["modes"], serde_json::json!(["buffer"]));
        assert_eq!(output["refresh_announced"], false);
        assert!(output["direct_scanout"].is_boolean());
        assert!(output["plane_composition"].is_boolean());
        assert!(output["full_system_composition"].is_boolean());

        let snapshot = &report["capability_snapshot"];
        assert_eq!(
            keys(snapshot),
            [
                "schema_version",
                "capability_revision",
                "generated_at_monotonic_ns",
                "seat_count",
                "managed_sessions",
                "seats",
                "backends",
                "errors"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(snapshot["schema_version"], 1);
        assert!(snapshot["capability_revision"].is_u64());
        assert!(snapshot["generated_at_monotonic_ns"].is_u64());
        assert_eq!(snapshot["seat_count"], 1);
        assert_eq!(snapshot["managed_sessions"], 0);
        assert!(snapshot["backends"].is_array());
        assert!(snapshot["errors"].is_array());
        let snapshot_seat = &snapshot["seats"][0];
        assert_eq!(
            keys(snapshot_seat),
            [
                "system_seat",
                "state",
                "seat_generation",
                "managed_session_count",
                "current_generation"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(snapshot_seat["system_seat"], "seat-1");
        assert!(seatloom_core::support::SEAT_STATES
            .contains(&snapshot_seat["state"].as_str().expect("state")));
        assert!(snapshot_seat["seat_generation"].is_u64());
        assert_eq!(snapshot_seat["managed_session_count"], 0);
        assert_eq!(snapshot_seat["current_generation"], serde_json::Value::Null);
    }
}

#[test]
fn capability_snapshot_reads_are_complete_and_compared_over_the_same_socket() {
    let fixture = fixture();
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let first = match control_call(&mut stream, ControlRequest::GetCapabilitySnapshot) {
        ControlResponse::CapabilitySnapshot { json } => {
            serde_json::from_str::<serde_json::Value>(&json).expect("snapshot json")
        }
        other => panic!("expected snapshot, got {other:?}"),
    };
    let second = match control_call(&mut stream, ControlRequest::GetCapabilitySnapshot) {
        ControlResponse::CapabilitySnapshot { json } => {
            serde_json::from_str::<serde_json::Value>(&json).expect("snapshot json")
        }
        other => panic!("expected snapshot, got {other:?}"),
    };
    assert_eq!(first["capability_revision"], second["capability_revision"]);
    let first_ns = first["generated_at_monotonic_ns"]
        .as_u64()
        .expect("timestamp");
    let second_ns = second["generated_at_monotonic_ns"]
        .as_u64()
        .expect("timestamp");
    assert!(second_ns >= first_ns, "{first_ns} -> {second_ns}");
    assert_eq!(
        first["seats"].as_array().expect("seats"),
        second["seats"].as_array().expect("seats")
    );
    assert_eq!(
        first["backends"].as_array().expect("backends"),
        second["backends"].as_array().expect("backends")
    );

    let report = support_value(&fixture.handle);
    let embedded = &report["capability_snapshot"];
    assert_eq!(embedded["schema_version"], first["schema_version"]);
    assert_eq!(embedded["seat_count"], first["seat_count"]);
    assert_eq!(embedded["seats"], first["seats"]);
    assert_eq!(embedded["backends"], first["backends"]);
    assert_eq!(embedded["errors"], first["errors"]);

    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .arg("--control-socket")
        .arg(fixture.handle.control_path())
        .arg("--json")
        .output()
        .expect("run seatloom-support --json");
    assert!(output.status.success(), "{:?}", output);
    let stdout: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("support command json");
    assert_eq!(stdout["capability_snapshot"]["seat_count"], 1);
    assert_eq!(stdout["capability_snapshot"]["seats"], first["seats"]);
    assert!(stdout["capability_snapshot"]["generated_at_monotonic_ns"].is_u64());
    assert_eq!(stdout["backend"], "headless");
}

#[test]
fn capability_snapshot_rejects_denied_host_session_and_stale_role_connections() {
    let denied = fixture_with_roles(Arc::new(DeniedRole));
    let mut stream = UnixStream::connect(denied.handle.control_path()).expect("control connect");
    for request in [
        ControlRequest::SupportInfo,
        ControlRequest::GetCapabilitySnapshot,
    ] {
        match control_call(&mut stream, request) {
            ControlResponse::Err { error } => assert_eq!(error, "unauthorized"),
            other => panic!("denied role must not get a snapshot, got {other:?}"),
        }
    }
    let base = denied.handle.control_path().to_path_buf();
    for suffix in ["host", "session"] {
        let companion = base.with_file_name(format!(
            "{}.{suffix}",
            base.file_name().expect("control name").to_string_lossy()
        ));
        let mut stream = UnixStream::connect(&companion).expect("companion connect");
        for request in [
            ControlRequest::SupportInfo,
            ControlRequest::GetCapabilitySnapshot,
        ] {
            match control_call(&mut stream, request) {
                ControlResponse::Err { error } => assert_eq!(error, "unauthorized"),
                other => panic!("{suffix} socket must not get a snapshot, got {other:?}"),
            }
        }
    }

    let switchable = Arc::new(SwitchableRole {
        allowed: AtomicBool::new(true),
        role: SYSTEM_CONTROL_ROLE,
    });
    let fixture = fixture_with_roles(switchable.clone());
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    match control_call(&mut stream, ControlRequest::GetCapabilitySnapshot) {
        ControlResponse::CapabilitySnapshot { json } => {
            assert!(json.contains("\"schema_version\":1"));
        }
        other => panic!("allowed role must read the snapshot, got {other:?}"),
    }
    switchable.allowed.store(false, Ordering::SeqCst);
    for request in [
        ControlRequest::SupportInfo,
        ControlRequest::GetCapabilitySnapshot,
    ] {
        match control_call(&mut stream, request) {
            ControlResponse::Err { error } => assert_eq!(error, "unauthorized"),
            other => panic!("stale role on the same connection must be rejected, got {other:?}"),
        }
    }
}

#[test]
fn unavailable_authority_returns_unified_error_json_and_nonzero_exit() {
    let fixture = fixture_with_roles(Arc::new(UnavailableRole("role_authority")));
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    for request in [
        ControlRequest::SupportInfo,
        ControlRequest::GetCapabilitySnapshot,
    ] {
        let body = match control_call(&mut stream, request) {
            ControlResponse::Support { json } | ControlResponse::CapabilitySnapshot { json } => {
                json
            }
            other => panic!("expected unavailable envelope, got {other:?}"),
        };
        let value: serde_json::Value = serde_json::from_str(&body).expect("error json");
        assert_eq!(
            value,
            serde_json::json!({
                "schema_version": 1,
                "error": {
                    "code": "authority_unavailable",
                    "stage": "role_authority",
                    "detail": null
                }
            })
        );
    }

    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .arg("--control-socket")
        .arg(fixture.handle.control_path())
        .arg("--json")
        .output()
        .expect("run seatloom-support --json");
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("authority unavailable json");
    assert_eq!(value["error"]["code"], "authority_unavailable");
    assert_eq!(value["error"]["stage"], "role_authority");
    assert_eq!(value["error"]["detail"], serde_json::Value::Null);
    assert_eq!(
        keys(&value),
        ["schema_version", "error"]
            .into_iter()
            .map(str::to_string)
            .collect()
    );

    let missing = tempfile::tempdir()
        .expect("temp dir")
        .path()
        .join("missing.sock");
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .arg("--control-socket")
        .arg(&missing)
        .arg("--json")
        .output()
        .expect("run seatloom-support --json");
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("control channel json");
    assert_eq!(value["error"]["code"], "authority_unavailable");
    assert_eq!(value["error"]["stage"], "control-channel");
    assert_eq!(value["error"]["detail"], serde_json::Value::Null);
}

#[test]
fn zero_seat_supervisor_reports_the_empty_sentinel() {
    let dir = tempfile::tempdir().expect("temp dir");
    let socket = dir.path().join("control.sock");
    let mut supervisor = SeatSupervisor::new(socket.clone(), getuid().as_raw());
    supervisor.set_control_roles(Arc::new(FixedRole(SYSTEM_CONTROL_ROLE)));
    supervisor.start_public_control().expect("public control");

    let mut stream = UnixStream::connect(&socket).expect("control connect");
    let report = match control_call(&mut stream, ControlRequest::SupportInfo) {
        ControlResponse::Support { json } => {
            serde_json::from_str::<serde_json::Value>(&json).expect("report json")
        }
        other => panic!("expected zero-seat report, got {other:?}"),
    };
    assert_eq!(report["backend"], "none");
    assert_eq!(report["outputs"], serde_json::json!([]));
    assert_eq!(report["refused"], serde_json::json!([]));
    assert_eq!(
        report["seat"],
        serde_json::json!({
            "seat_id": 0,
            "state": "empty",
            "device_generation": 0,
            "input_sealed": true,
            "quarantined_outputs": []
        })
    );
    let snapshot = &report["capability_snapshot"];
    assert_eq!(snapshot["seat_count"], 0);
    assert_eq!(snapshot["managed_sessions"], 0);
    assert_eq!(snapshot["seats"], serde_json::json!([]));
    assert_eq!(snapshot["backends"], serde_json::json!([]));
    assert_eq!(snapshot["errors"], serde_json::json!([]));
    assert!(snapshot["generated_at_monotonic_ns"].is_u64());

    let snapshot_response = match control_call(&mut stream, ControlRequest::GetCapabilitySnapshot) {
        ControlResponse::CapabilitySnapshot { json } => {
            serde_json::from_str::<serde_json::Value>(&json).expect("snapshot json")
        }
        other => panic!("expected zero-seat snapshot, got {other:?}"),
    };
    assert_eq!(snapshot_response["seat_count"], 0);
    assert_eq!(snapshot_response["seats"], serde_json::json!([]));
    assert_eq!(snapshot_response["backends"], serde_json::json!([]));
    assert_eq!(snapshot_response["errors"], serde_json::json!([]));

    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .arg("--control-socket")
        .arg(&socket)
        .arg("--json")
        .output()
        .expect("run seatloom-support --json");
    assert!(output.status.success(), "{:?}", output);
    let cli: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("zero-seat cli json");
    assert_eq!(cli["seat"]["state"], "empty");
    assert_eq!(cli["capability_snapshot"]["seat_count"], 0);
    assert_eq!(cli["capability_snapshot"]["seats"], serde_json::json!([]));

    supervisor.stop();
}

fn spawn_support_server(path: &std::path::Path, body: String) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(path).expect("bind fake control socket");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept support client");
        let request = read_request(&mut stream)
            .expect("read support request")
            .expect("support request");
        assert!(matches!(request, ControlRequest::SupportInfo));
        write_response(&mut stream, &ControlResponse::Support { json: body })
            .expect("write fake support report");
    })
}

#[test]
fn support_cli_rejects_old_incomplete_and_unreadable_reports() {
    let fixture = fixture();
    let valid = support_value(&fixture.handle);
    let dir = tempfile::tempdir().expect("temp dir");

    let mut old_envelope = valid.clone();
    old_envelope
        .as_object_mut()
        .expect("report object")
        .remove("capability_snapshot");
    let mut old_with_package = valid.clone();
    old_with_package["package"] = serde_json::json!({"name": "seatloom"});
    let mut incomplete = valid.clone();
    incomplete["capability_snapshot"]["errors"] = serde_json::json!([{
        "code": "snapshot_incomplete",
        "stage": "snapshot",
        "backend_id": null,
        "detail": null
    }]);
    let mut empty_seat_object = valid.clone();
    empty_seat_object["seat"] = serde_json::json!({});
    let mut wrong_seat_field_type = valid.clone();
    wrong_seat_field_type["seat"]["quarantined_outputs"] = serde_json::json!("none");
    let mut empty_output_object = valid.clone();
    empty_output_object["outputs"] = serde_json::json!([{}]);
    let mut bad_tier_status = valid.clone();
    bad_tier_status["tiers"][0]["status"] = serde_json::json!("broken");
    let mut zero_seat_not_sentinel = valid.clone();
    zero_seat_not_sentinel["capability_snapshot"]["seat_count"] = serde_json::json!(0);
    zero_seat_not_sentinel["capability_snapshot"]["managed_sessions"] = serde_json::json!(0);
    zero_seat_not_sentinel["capability_snapshot"]["seats"] = serde_json::json!([]);
    let mut malformed_sentinel = valid.clone();
    malformed_sentinel["seat"]["state"] = serde_json::json!("empty");
    malformed_sentinel["capability_snapshot"]["seat_count"] = serde_json::json!(0);
    malformed_sentinel["capability_snapshot"]["managed_sessions"] = serde_json::json!(0);
    malformed_sentinel["capability_snapshot"]["seats"] = serde_json::json!([]);

    let cases = [
        ("old-envelope", old_envelope.to_string(), "malformed"),
        ("old-package", old_with_package.to_string(), "malformed"),
        ("incomplete", incomplete.to_string(), "incomplete"),
        ("unreadable", "{not json".to_string(), "unreadable"),
        (
            "seat-empty-object",
            empty_seat_object.to_string(),
            "malformed",
        ),
        (
            "seat-wrong-field-type",
            wrong_seat_field_type.to_string(),
            "malformed",
        ),
        (
            "output-missing-fields",
            empty_output_object.to_string(),
            "malformed",
        ),
        ("tier-bad-status", bad_tier_status.to_string(), "closed set"),
        (
            "zero-seat-not-sentinel",
            zero_seat_not_sentinel.to_string(),
            "empty sentinel",
        ),
        (
            "zero-seat-malformed-sentinel",
            malformed_sentinel.to_string(),
            "sentinel is malformed",
        ),
    ];
    for (name, body, expected) in cases {
        let socket = dir.path().join(format!("{name}.sock"));
        let server = spawn_support_server(&socket, body);
        let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
            .arg("--control-socket")
            .arg(&socket)
            .arg("--json")
            .output()
            .expect("run seatloom-support --json");
        server.join().expect("fake server exits");
        assert!(!output.status.success(), "{name} must fail: {:?}", output);
        assert!(
            output.stdout.is_empty(),
            "{name} printed a success body: {:?}",
            output
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "{name} diagnostic {stderr:?} lacks {expected:?}"
        );
    }
}

fn fixed_nullable_paths(value: &serde_json::Value) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(seats) = value["capability_snapshot"]["seats"].as_array() {
        for index in 0..seats.len() {
            paths.push(format!(
                "/capability_snapshot/seats/{index}/current_generation"
            ));
        }
    }
    if let Some(backends) = value["capability_snapshot"]["backends"].as_array() {
        for index in 0..backends.len() {
            for key in [
                "gpu_generation",
                "topology_generation",
                "worker_generation",
                "driver_version",
            ] {
                paths.push(format!("/capability_snapshot/backends/{index}/{key}"));
            }
            paths.push(format!(
                "/capability_snapshot/backends/{index}/proof/failure_stage"
            ));
            paths.push(format!(
                "/capability_snapshot/backends/{index}/render_worker_profiles/selected"
            ));
            paths.push(format!(
                "/capability_snapshot/backends/{index}/render_worker_profiles/source"
            ));
        }
    }
    if let Some(errors) = value["capability_snapshot"]["errors"].as_array() {
        for index in 0..errors.len() {
            paths.push(format!("/capability_snapshot/errors/{index}/backend_id"));
            paths.push(format!("/capability_snapshot/errors/{index}/detail"));
        }
    }
    paths.retain(|path| value.pointer(path).is_some());
    paths
}

fn remove_pointer_key(value: &mut serde_json::Value, path: &str) {
    let (parent, key) = path.rsplit_once('/').expect("nullable pointer");
    value
        .pointer_mut(parent)
        .and_then(|parent| parent.as_object_mut())
        .expect("nullable parent")
        .remove(key)
        .expect("nullable key present");
}

#[test]
fn support_cli_requires_fixed_nullable_keys_and_accepts_explicit_null() {
    let fixture = fixture();
    let valid = support_value(&fixture.handle);
    let paths = fixed_nullable_paths(&valid);
    assert!(
        paths
            .iter()
            .any(|path| path.ends_with("/current_generation")),
        "fixture must include a nullable seat generation: {valid}"
    );
    let mut explicit_null = valid.clone();
    for path in &paths {
        *explicit_null.pointer_mut(path).expect("nullable pointer") = serde_json::Value::Null;
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let socket = dir.path().join("explicit-null.sock");
    let server = spawn_support_server(&socket, explicit_null.to_string());
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .arg("--control-socket")
        .arg(&socket)
        .arg("--json")
        .output()
        .expect("run explicit-null seatloom-support --json");
    server.join().expect("fake server exits");
    assert!(
        output.status.success(),
        "explicit null rejected: {output:?}"
    );
    let printed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("explicit-null cli json");
    for path in &paths {
        assert_eq!(
            printed.pointer(path),
            Some(&serde_json::Value::Null),
            "explicit null was not forwarded at {path}"
        );
    }

    for (index, path) in paths.iter().enumerate() {
        let mut missing = valid.clone();
        remove_pointer_key(&mut missing, path);
        let socket = dir.path().join(format!("missing-nullable-{index}.sock"));
        let server = spawn_support_server(&socket, missing.to_string());
        let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
            .arg("--control-socket")
            .arg(&socket)
            .arg("--json")
            .output()
            .expect("run missing-nullable seatloom-support --json");
        server.join().expect("fake server exits");
        assert!(
            !output.status.success(),
            "missing {path} must fail: {output:?}"
        );
        assert!(
            output.stdout.is_empty(),
            "missing {path} printed a success body: {output:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("missing fixed nullable key"),
            "missing {path} diagnostic {stderr:?}"
        );
    }
}

fn candidate_foreign_uid() -> u32 {
    let authority_uid = getuid().as_raw();
    if let Ok(text) = std::fs::read_to_string("/etc/subuid") {
        for line in text.lines() {
            let mut parts = line.split(':');
            let (Some(user), Some(start), Some(count)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if user != std::env::var("USER").unwrap_or_default() {
                continue;
            }
            if let (Ok(start), Ok(count)) = (start.parse::<u32>(), count.parse::<u32>()) {
                if count > 0 && start != 0 && start != authority_uid {
                    return start;
                }
            }
        }
    }
    100_000
}

fn foreign_uid_namespace_available(foreign_uid: u32) -> bool {
    Command::new("unshare")
        .arg("--user")
        .arg(format!("--map-users=1:{foreign_uid}:1"))
        .args(["--setuid", "1", "true"])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[test]
fn declared_different_uid_role_reads_public_control_socket() {
    let foreign_uid = candidate_foreign_uid();
    if !foreign_uid_namespace_available(foreign_uid) {
        eprintln!(
            "MISSING_EVIDENCE: declared_different_uid_role_reads_public_control_socket: \
             unprivileged user namespaces are unavailable on this host"
        );
        return;
    }
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o711))
        .expect("runtime dir mode");
    let socket = dir.path().join("public-control.sock");
    let mut supervisor = SeatSupervisor::new(socket.clone(), getuid().as_raw());
    supervisor.set_control_roles(Arc::new(ForeignUidRole(foreign_uid)));
    supervisor.start_public_control().expect("public control");

    let denied_socket = dir.path().join("denied-control.sock");
    let mut denied = SeatSupervisor::new(denied_socket.clone(), getuid().as_raw());
    denied.set_control_roles(Arc::new(ForeignUidRole(foreign_uid + 1)));
    denied
        .start_public_control()
        .expect("denied public control");

    let staging = tempfile::tempdir_in("/tmp").expect("staging dir");
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o755))
        .expect("staging mode");
    let staged_cli = staging.path().join("seatloom-support");
    std::fs::copy(env!("CARGO_BIN_EXE_seatloom-support"), &staged_cli).expect("stage support cli");
    std::fs::set_permissions(&staged_cli, std::fs::Permissions::from_mode(0o755))
        .expect("staged cli mode");

    let run_foreign = |socket: &std::path::Path| {
        Command::new("unshare")
            .arg("--user")
            .arg(format!("--map-users=1:{foreign_uid}:1"))
            .args(["--setuid", "1"])
            .arg(&staged_cli)
            .arg("--control-socket")
            .arg(socket)
            .arg("--json")
            .output()
            .expect("run foreign UID seatloom-support")
    };
    let output = run_foreign(&socket);
    assert!(
        output.status.success(),
        "declared foreign-UID role could not read: {output:?}"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("foreign role json");
    assert_eq!(report["seat"]["state"], "empty");
    assert_eq!(report["capability_snapshot"]["seat_count"], 0);

    let output = run_foreign(&denied_socket);
    assert!(
        !output.status.success(),
        "undeclared UID read a snapshot: {output:?}"
    );
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unexpected response"), "{stderr}");
    assert_eq!(
        std::fs::metadata(&socket)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777,
        0o666
    );

    denied.stop();
    supervisor.stop();
}

#[test]
fn single_seat_supervisor_control_bounds_connections_and_recovers_idle_waiters() {
    let fixture = fixture();
    let socket = fixture.handle.control_path().to_path_buf();
    let mut idle = Vec::new();
    for _ in 0..16 {
        idle.push(UnixStream::connect(&socket).expect("idle supervisor connect"));
    }
    let mut over_limit = UnixStream::connect(&socket).expect("over-limit supervisor connect");
    over_limit
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("read timeout");
    let mut byte = [0u8; 1];
    let read = std::io::Read::read(&mut over_limit, &mut byte);
    assert!(
        matches!(read, Ok(0)),
        "over-limit supervisor connection was not closed promptly: {read:?}"
    );

    std::thread::sleep(Duration::from_millis(2400));
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut stream = UnixStream::connect(&socket).expect("legitimate supervisor connect");
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("read timeout");
        if write_request(&mut stream, &ControlRequest::SupportInfo).is_ok() {
            if let Ok(Some(ControlResponse::Support { json })) = read_response(&mut stream) {
                let report: serde_json::Value =
                    serde_json::from_str(&json).expect("authorized support report");
                assert_eq!(report["seat"]["seat_id"], 1);
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "single-seat supervisor did not reclaim idle connections"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(idle);
    fixture.handle.stop();
}

#[test]
fn declared_different_uid_role_reads_single_seat_supervisor_socket() {
    let foreign_uid = candidate_foreign_uid();
    if !foreign_uid_namespace_available(foreign_uid) {
        eprintln!(
            "MISSING_EVIDENCE: declared_different_uid_role_reads_single_seat_supervisor_socket: \
             unprivileged user namespaces are unavailable on this host"
        );
        return;
    }
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o711))
        .expect("runtime dir mode");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let start = |name: &str, roles: Arc<dyn ControlRoleProof>| {
        start_with_control_roles(
            DaemonConfig {
                producer_socket: dir.path().join(format!("{name}-producer.sock")),
                control_socket: dir.path().join(format!("{name}-control.sock")),
                seat: seat.clone(),
                authority_uid: getuid().as_raw(),
                trusted_supervisor: None,
            },
            Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
            false,
            roles,
        )
        .expect("daemon starts")
    };
    let allowed = start("allowed", Arc::new(ForeignUidRole(foreign_uid)));
    let denied = start("denied", Arc::new(ForeignUidRole(foreign_uid + 1)));

    let staging = tempfile::tempdir_in("/tmp").expect("staging dir");
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o755))
        .expect("staging mode");
    let staged_cli = staging.path().join("seatloom-support");
    std::fs::copy(env!("CARGO_BIN_EXE_seatloom-support"), &staged_cli).expect("stage support cli");
    std::fs::set_permissions(&staged_cli, std::fs::Permissions::from_mode(0o755))
        .expect("staged cli mode");

    let run_foreign = |socket: &std::path::Path| {
        Command::new("unshare")
            .arg("--user")
            .arg(format!("--map-users=1:{foreign_uid}:1"))
            .args(["--setuid", "1"])
            .arg(&staged_cli)
            .arg("--control-socket")
            .arg(socket)
            .arg("--json")
            .output()
            .expect("run foreign UID seatloom-support")
    };

    let output = run_foreign(allowed.control_path());
    assert!(
        output.status.success(),
        "declared foreign-UID role could not read single-seat supervisor: {output:?}"
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("foreign role json");
    assert_eq!(report["seat"]["seat_id"], 1);
    assert_eq!(
        std::fs::metadata(allowed.control_path())
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777,
        0o666
    );

    let output = run_foreign(denied.control_path());
    assert!(
        !output.status.success(),
        "undeclared UID read a single-seat snapshot: {output:?}"
    );
    assert!(output.stdout.is_empty());

    denied.stop();
    allowed.stop();
}
