//! Stage 3-5 support entry and runtime capability gate surfaces: control-plane
//! report, explicit tier refusal, and the shipped tools.

use std::os::unix::net::UnixStream;
use std::process::Command;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{OutputConfig, SeatConfig};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::{start, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat,
        authority_uid: getuid().as_raw(),
    })
    .expect("daemon starts");
    Fixture { _dir: dir, handle }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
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
    // be announced even though its table row is frozen and proven.
    assert_eq!(value["announced"], serde_json::json!(["buffer.v1"]));
    assert_eq!(value["package"]["name"], "seatloomd");
    assert_eq!(value["package"]["version"], env!("CARGO_PKG_VERSION"));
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
    assert!(stdout.contains("announced: buffer.v1"), "{stdout}");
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
fn default_startup_without_composition_mode_flag_applies_direct_and_fallback() {
    let dir = tempfile::tempdir().expect("temp dir");
    let ready = dir.path().join("ready");
    let log_path = dir.path().join("daemon.log");
    let log = std::fs::File::create(&log_path).expect("daemon log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_seatloomd"));
    command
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
    let body = match response {
        ControlResponse::Support { json } => json,
        other => panic!("expected support report, got {other:?}"),
    };
    let value: serde_json::Value = serde_json::from_str(&body).expect("support json");
    assert_eq!(value["backend"], "headless");
    assert_eq!(value["outputs"][0]["direct_scanout"], true);
    assert_eq!(
        value["outputs"][0]["full_system_composition"], true,
        "default startup mode without --composition-mode must apply the direct fallback request"
    );
}
