use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloom_core::{HeadlessBackend, OutputConfig, SeatConfig, SystemClock};
use seatloomd::control::{read_frame, write_frame};
use seatloomd::display_manager::DisplayOutput;
use seatloomd::multi_seat::{
    device_identity, logical_seats, shared_card_seats, SeatRuntime, SeatSpec, SeatSupervisor,
};
use seatloomd::vt::VtProof;
use seatloomd::ControlResponse;

fn headless_runtime(
    dir: &Path,
    seat_id: u64,
    name: &str,
    quarantined: bool,
    vt_proof: Option<Arc<VtProof>>,
) -> SeatRuntime {
    SeatRuntime::start(
        SeatSpec {
            seat_id,
            name: name.to_string(),
        },
        SeatConfig {
            seat_id,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        },
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        dir.join(format!("producer-{seat_id}.sock")),
        dir.join(format!("control-{seat_id}.sock")),
        getuid().as_raw(),
        false,
        None,
        quarantined,
        vt_proof,
        None,
        None,
        None,
    )
    .expect("seat runtime")
}

fn framed(stream: &mut UnixStream, value: serde_json::Value) -> ControlResponse {
    write_frame(stream, &serde_json::to_vec(&value).expect("json")).expect("write");
    let body = read_frame(stream).expect("read").expect("frame");
    serde_json::from_slice(&body).expect("response")
}

fn base_command(
    dir: &Path,
    extra_args: &[&str],
    envs: &[(&str, &str)],
) -> (Command, PathBuf, PathBuf, PathBuf, PathBuf) {
    let producer = dir.join("producer.sock");
    let control = dir.join("control.sock");
    let ready = dir.join("ready");
    let log = dir.join("daemon.log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_seatloomd"));
    command.args([
        "--authority-uid",
        &getuid().as_raw().to_string(),
        "--producer-socket",
        producer.to_str().expect("producer"),
        "--control-socket",
        control.to_str().expect("control"),
        "--ready-file",
        ready.to_str().expect("ready"),
    ]);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.args(extra_args);
    let log_file = std::fs::File::create(&log).expect("log file");
    command.stdout(Stdio::null()).stderr(Stdio::from(log_file));
    (command, control, ready, log, producer)
}

fn wait_ready(path: &Path, child: &mut Child, log: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        if let Ok(Some(_)) = child.try_wait() {
            return path.exists();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!(
        "seatloomd did not become ready: {}",
        std::fs::read_to_string(log).unwrap_or_default()
    );
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn seat_states(stream: &mut UnixStream) -> Vec<(u64, String)> {
    match framed(stream, serde_json::json!({"op": "seat_status"})) {
        ControlResponse::Seats { seats } => seats
            .into_iter()
            .map(|seat| (seat.seat_id, seat.state))
            .collect(),
        other => panic!("expected seat list, got {other:?}"),
    }
}

#[test]
fn logical_seat_source_has_no_implicit_seat0_and_filters_configuration() {
    assert!(logical_seats(&[], &[]).is_err(), "no default Seat exists");
    let seats = logical_seats(
        &["logical-left".to_string(), "logical-right".to_string()],
        &[],
    )
    .expect("logical names");
    assert_eq!(
        seats,
        vec![
            SeatSpec {
                seat_id: 1,
                name: "logical-left".to_string(),
            },
            SeatSpec {
                seat_id: 2,
                name: "logical-right".to_string(),
            },
        ]
    );
    let filtered = logical_seats(
        &["seat-alpha".to_string(), "seat-beta".to_string()],
        &["seat-beta".to_string()],
    )
    .expect("filtered seats");
    assert_eq!(
        filtered,
        vec![SeatSpec {
            seat_id: 2,
            name: "seat-beta".to_string(),
        }]
    );
    assert!(logical_seats(&["seat-alpha".to_string()], &["seat-missing".to_string()]).is_err());
}

#[test]
fn shared_card_mapping_quarantines_only_affected_logical_seats() {
    let left = device_identity(Path::new("/dev/null"));
    let middle = device_identity(Path::new("/dev/zero"));
    assert_ne!(left, middle, "distinct DRM devices keep separate domains");
    let cards = vec![
        (1, Some(left.clone())),
        (2, Some(middle.clone())),
        (3, Some(left)),
    ];
    let shared = shared_card_seats(&cards);
    assert_eq!(shared.iter().copied().collect::<Vec<_>>(), vec![1, 3]);
    assert!(!shared.contains(&2));

    let dir = tempfile::tempdir().expect("tempdir");
    let mut supervisor = SeatSupervisor::new(dir.path().join("control.sock"), getuid().as_raw());
    for (seat_id, name) in [(1, "left"), (2, "middle"), (3, "right")] {
        let runtime = headless_runtime(dir.path(), seat_id, name, shared.contains(&seat_id), None);
        supervisor.add(runtime);
    }
    let states = supervisor
        .seats()
        .map(|runtime| (runtime.seat_id(), runtime.state().label().to_string()))
        .collect::<Vec<_>>();
    assert_eq!(
        states,
        vec![
            (1, "quarantined".to_string()),
            (2, "checking".to_string()),
            (3, "quarantined".to_string()),
        ]
    );
    supervisor.stop();
}

#[test]
fn logical_seat_rejects_vt_yield_and_resume_even_with_live_proof() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut supervisor = SeatSupervisor::new(dir.path().join("control.sock"), getuid().as_raw());
    supervisor.add(headless_runtime(
        dir.path(),
        1,
        "logical-main",
        false,
        Some(Arc::new(VtProof::new(true))),
    ));
    {
        let runtime = supervisor.seat(1).expect("seat");
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        engine.system_mut().startup_checked(true, true);
    }
    let generation = supervisor.seat(1).expect("seat").generation();
    let response = supervisor.route_control(serde_json::json!({
        "op": "seat_vt_yield",
        "seat_id": 1,
        "seat_generation": generation,
        "trusted_coverage_proven": true,
        "stop_scan_proven": true,
    }));
    assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
    assert_eq!(supervisor.seat(1).expect("seat").state().label(), "greeter");
    let device_generation = {
        let runtime = supervisor.seat(1).expect("seat");
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        engine
            .system_mut()
            .vt_yield(seatloom_core::TransitionProof::complete(true, true));
        engine.system().device_generation()
    };
    assert_eq!(supervisor.seat(1).expect("seat").state().label(), "paused");
    let resume = supervisor.route_control(serde_json::json!({
        "op": "seat_vt_resume",
        "seat_id": 1,
        "seat_generation": generation,
        "device_reprobed": true,
        "new_device_generation": device_generation + 1,
        "target": "greeter",
    }));
    assert!(matches!(resume, ControlResponse::Err { error } if error == "unavailable"));
    assert_eq!(supervisor.seat(1).expect("seat").state().label(), "paused");
    supervisor.stop();
}

#[test]
fn supervisor_public_status_keeps_published_seat_response_for_support_tool() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut supervisor = SeatSupervisor::new(dir.path().join("control.sock"), getuid().as_raw());
    supervisor.add(headless_runtime(dir.path(), 1, "logical-main", false, None));
    supervisor.start_public_control().expect("listener");
    let generation = supervisor.seat(1).expect("seat").generation().to_string();
    let control = dir.path().join("control.sock");
    let output = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            control.to_str().expect("control"),
            "--seat",
            "1",
            "--seat-generation",
            &generation,
            "--status",
        ])
        .output()
        .expect("run seatloom-support");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("seat:"), "stdout: {stdout}");
    assert!(stdout.contains("checking"), "stdout: {stdout}");
    supervisor.stop();
}

#[test]
fn formal_entry_uses_configured_logical_seats_and_ignores_logind_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logind = dir.path().join("logind-seats");
    std::fs::create_dir(&logind).expect("logind dir");
    std::fs::write(logind.join("seat0"), "").expect("seat0");
    let (mut command, _control, ready, _log, _producer) = base_command(
        dir.path(),
        &[
            "--backend",
            "headless",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[("SEATLOOM_SEAT_DIR", logind.to_str().expect("dir"))],
    );
    let mut child = command.spawn().expect("spawn seatloomd");
    let status = wait_exit(&mut child, Duration::from_secs(5)).expect("must exit");
    assert!(!status.success());
    assert!(!ready.exists());

    let dir2 = tempfile::tempdir().expect("tempdir2");
    let (mut command2, control2, ready2, log2, _producer2) = base_command(
        dir2.path(),
        &[
            "--seat",
            "logical-left",
            "--seat",
            "logical-right",
            "--backend",
            "headless",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[],
    );
    let mut child2 = command2.spawn().expect("spawn seatloomd");
    assert!(
        wait_ready(&ready2, &mut child2, &log2),
        "logical deployment ready"
    );
    let mut stream = UnixStream::connect(&control2).expect("connect");
    let states = seat_states(&mut stream);
    assert_eq!(
        states,
        vec![(1, "checking".to_string()), (2, "checking".to_string())]
    );
    stop(&mut child2);
}

#[test]
fn formal_entry_physical_multi_seat_refuses_incomplete_mapping_before_any_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut command, control, ready, log, _producer) = base_command(
        dir.path(),
        &[
            "--seat",
            "seat0",
            "--seat",
            "seat1",
            "--backend",
            "auto",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[("SEATLOOM_SEAT_DEVICES", "seat0=/dev/null")],
    );
    let mut child = command.spawn().expect("spawn seatloomd");
    let status = wait_exit(&mut child, Duration::from_secs(5)).expect("must exit");
    assert!(!status.success());
    assert!(!ready.exists());
    assert!(!control.exists());
    let log = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(
        log.contains("requires a DRM mapping for every Seat"),
        "diagnostic must name missing mapping: {log}"
    );
}

#[test]
fn display_manager_entry_requires_protected_deployment_and_session_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut command, control, ready, log, _producer) =
        base_command(dir.path(), &["--display-manager"], &[]);
    let mut child = command.spawn().expect("spawn seatloomd");
    let status = wait_exit(&mut child, Duration::from_secs(5)).expect("must exit");
    assert_eq!(status.code(), Some(2));
    let output = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(output.contains("unconfigured"), "{output}");
    assert!(output.contains("--deployment-config"), "{output}");
    assert!(!ready.exists());
    assert!(!control.exists());

    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("deployment.json");
    std::fs::write(&config, b"{}").expect("write deployment config");
    let (mut command, control, ready, log, _producer) = base_command(
        dir.path(),
        &[
            "--display-manager",
            "--deployment-config",
            config.to_str().expect("config"),
        ],
        &[],
    );
    let mut child = command.spawn().expect("spawn seatloomd");
    let status = wait_exit(&mut child, Duration::from_secs(5)).expect("must exit");
    assert_eq!(status.code(), Some(2));
    let output = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(output.contains("unconfigured"), "{output}");
    assert!(output.contains("--session-command"), "{output}");
    assert!(!ready.exists());
    assert!(!control.exists());
}

#[test]
fn supervisor_public_control_routes_domain_host_operations_with_the_real_peer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut supervisor = SeatSupervisor::new(dir.path().join("control.sock"), getuid().as_raw());
    // Production multi-Seat startup configures the daemon itself as the
    // trusted supervisor, so its own control plane is not fail-closed.
    let runtime = SeatRuntime::start(
        SeatSpec {
            seat_id: 1,
            name: "logical-main".to_string(),
        },
        SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        },
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        dir.path().join("producer-1.sock"),
        dir.path().join("control-1.sock"),
        getuid().as_raw(),
        false,
        None,
        false,
        None,
        None,
        Some(seatloomd::domain::self_binding()),
        None,
    )
    .expect("seat runtime");
    supervisor.add(runtime);
    supervisor.start_public_control().expect("listener");
    let generation = supervisor.seat(1).expect("seat").generation();
    let mut stream = UnixStream::connect(dir.path().join("control.sock")).expect("connect");
    let granted = framed(
        &mut stream,
        serde_json::json!({
            "op": "grant_login",
            "seat_id": 1,
            "seat_generation": generation,
            "login_instance": 1,
            "login_generation": 1,
            "domain": 1,
            "seat": 1,
            "uid": getuid().as_raw(),
            "authorized_outputs": null,
        }),
    );
    assert!(matches!(granted, ControlResponse::Ok { .. }), "{granted:?}");
    let mut child = Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("launch child");
    let pid = child.id();
    let started = framed(
        &mut stream,
        serde_json::json!({
            "op": "start_domain_host",
            "seat_id": 1,
            "seat_generation": generation,
            "domain": 1,
            "process_pid": pid,
            "process_start_time": seatloomd::proc::process_start_time(pid).expect("start"),
            "process_uid": getuid().as_raw(),
            "supervised_instance": seatloomd::proc::process_group(pid).expect("group"),
        }),
    );
    assert!(
        matches!(started, ControlResponse::Host { .. }),
        "{started:?}"
    );
    let _ = child.kill();
    let _ = child.wait();
    supervisor.stop();
}
