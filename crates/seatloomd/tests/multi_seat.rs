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

#[test]
fn restart_after_seat_removal_rejects_old_reference_and_keeps_new_seat_quarantined() {
    let dir = tempfile::tempdir().expect("tempdir");
    let args = [
        "--seat",
        "seat-a",
        "--backend",
        "headless",
        "--session",
        "none",
        "--input",
        "none",
    ];
    let (mut command, control, ready, log, producer) = base_command(dir.path(), &args, &[]);
    let mut child = command.spawn().expect("spawn seatloomd");
    assert!(wait_ready(&ready, &mut child, &log), "first daemon ready");
    let mut stream = UnixStream::connect(&control).expect("control connect");
    assert_eq!(seat_states(&mut stream), vec![(1, "checking".to_string())]);
    let removed = framed(
        &mut stream,
        serde_json::json!({
            "op": "seat_remove",
            "seat_id": 1,
            "seat_generation": 1,
            "source": "device_authority",
            "discovery_instance": 2,
        }),
    );
    assert!(
        matches!(&removed, ControlResponse::Removed { phase, .. } if phase == "retiring"),
        "removal accepted: {removed:?}"
    );
    let after_remove = framed(
        &mut stream,
        serde_json::json!({"op": "seat_status", "seat_id": 1, "seat_generation": 1}),
    );
    assert!(
        matches!(&after_remove, ControlResponse::Err { error } if error == "unavailable"),
        "removed reference is unavailable: {after_remove:?}"
    );
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id() as i32),
        nix::sys::signal::Signal::SIGTERM,
    );
    assert!(
        wait_exit(&mut child, Duration::from_secs(5)).is_some(),
        "the daemon stops on SIGTERM"
    );
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_file(&control);
    let _ = std::fs::remove_file(&producer);

    let (mut command2, control2, ready2, log2, _producer2) = base_command(dir.path(), &args, &[]);
    let mut child2 = command2.spawn().expect("spawn restarted seatloomd");
    assert!(
        wait_ready(&ready2, &mut child2, &log2),
        "restarted daemon ready"
    );
    let mut stream2 = UnixStream::connect(&control2).expect("restart control connect");
    let old_reference = framed(
        &mut stream2,
        serde_json::json!({"op": "seat_status", "seat_id": 1, "seat_generation": 1}),
    );
    assert!(
        matches!(&old_reference, ControlResponse::Err { error } if error == "unavailable"),
        "an old reference must not hit the new Seat object: {old_reference:?}"
    );
    match framed(&mut stream2, serde_json::json!({"op": "seat_status"})) {
        ControlResponse::Seats { seats } => {
            assert_eq!(seats.len(), 1);
            assert_ne!(seats[0].seat_id, 1, "a new opaque reference is issued");
            assert_eq!(seats[0].seat_generation, 2);
            assert_eq!(
                seats[0].state, "quarantined",
                "unsettled old obligations keep the replacement quarantined"
            );
        }
        other => panic!("expected seat list, got {other:?}"),
    }
    match framed(
        &mut stream2,
        serde_json::json!({"op": "trace_dump", "seat_id": 1, "seat_generation": 1}),
    ) {
        ControlResponse::Trace { json } => {
            let diagnostic: serde_json::Value =
                serde_json::from_str(&json).expect("diagnostic json");
            assert_eq!(diagnostic["removal"]["seat_id"], 1);
            assert_eq!(diagnostic["removal"]["seat_generation"], 1);
            assert_eq!(diagnostic["removal"]["phase"], "retiring");
            assert!(
                matches!(
                    diagnostic["removal"]["last_proven_stage"].as_str(),
                    Some("sealed" | "safety_surface_proven")
                ),
                "removal record reports a proven stage: {diagnostic}"
            );
            assert!(
                diagnostic["removal"]["unmet"]
                    .as_array()
                    .is_some_and(|unmet| !unmet.is_empty()),
                "unmet obligations are listed: {diagnostic}"
            );
        }
        other => panic!("expected targeted diagnostic trace, got {other:?}"),
    }
    match framed(&mut stream2, serde_json::json!({"op": "trace_dump"})) {
        ControlResponse::Trace { json } => {
            assert!(json.contains("seat_removed") || json.contains("\"removals\""));
            let diagnostic: serde_json::Value =
                serde_json::from_str(&json).expect("diagnostic json");
            let removals = diagnostic["removals"].as_array().expect("removals");
            assert_eq!(removals.len(), 1);
            assert_eq!(removals[0]["seat_id"], 1);
        }
        other => panic!("expected aggregated diagnostic trace, got {other:?}"),
    }
    let support_trace = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            control2.to_str().expect("control2"),
            "--seat",
            "1",
            "--seat-generation",
            "1",
            "--trace",
        ])
        .output()
        .expect("run seatloom-support --trace");
    assert!(
        support_trace.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&support_trace.stderr)
    );
    let support_stdout = String::from_utf8_lossy(&support_trace.stdout);
    assert!(
        support_stdout.contains("seatloom.diagnostic.v1")
            && support_stdout.contains("\"removal\"")
            && support_stdout.contains("\"last_proven_stage\""),
        "support --trace reaches the persisted removal record: {support_stdout}"
    );
    let login = framed(
        &mut stream2,
        serde_json::json!({
            "op": "grant_login",
            "seat_id": 1,
            "seat_generation": 1,
            "login_instance": 1,
            "login_generation": 1,
            "domain": 1,
            "seat": 1,
            "uid": getuid().as_raw(),
        }),
    );
    assert!(
        matches!(&login, ControlResponse::Err { error } if error == "unavailable"),
        "a new authorization with the old Seat reference must be refused: {login:?}"
    );
    stop(&mut child2);
}

/// C-87-R5: an aggregate diagnostic over one control frame stays reachable
/// through the public control socket and the CLI, paged with `next_cursor`,
/// without dropping any of the persisted unsettled removal records.
#[test]
fn aggregate_diagnostic_over_one_frame_is_paged_through_the_control_socket_and_cli() {
    let dir = tempfile::tempdir().expect("tempdir");
    let records = 160usize;
    let removals: Vec<serde_json::Value> = (1..=records)
        .map(|seat_id| {
            serde_json::json!({
                "seat_id": seat_id,
                "seat_generation": 1,
                "source": "device_authority",
                "discovery_instance": seat_id,
                "accepted_at_ns": 10,
                "deadline_ns": 20,
                "phase": "retiring",
                "closure": {
                    "input_route_closed": false,
                    "challenge_closed": false,
                    "old_frame_gate_closed": false,
                    "capture_egress_closed": false,
                    "remote_egress_closed": false,
                    "safe_replacement": false,
                    "stop_scan_proven": false,
                    "device_returned": false,
                    "read_tickets_isolated": false,
                },
            })
        })
        .collect();
    let state = serde_json::json!({
        "version": 1,
        "next_seat_id": 200,
        "seats": {
            "seat-a": {
                "seat_id": 1,
                "seat_generation": 1,
                "removals": removals,
                "quarantined": true,
            }
        }
    });
    std::fs::write(
        dir.path().join("seat-state.json"),
        serde_json::to_vec(&state).expect("state json"),
    )
    .expect("seed seat state");
    let args = [
        "--seat",
        "seat-a",
        "--backend",
        "headless",
        "--session",
        "none",
        "--input",
        "none",
    ];
    let (mut command, control, ready, log, _producer) = base_command(dir.path(), &args, &[]);
    let mut child = command.spawn().expect("spawn seatloomd");
    assert!(wait_ready(&ready, &mut child, &log), "daemon ready");
    let mut stream = UnixStream::connect(&control).expect("control connect");
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    let mut collected = Vec::new();
    loop {
        let request = match &cursor {
            Some(cursor) => serde_json::json!({"op": "trace_dump", "cursor": cursor}),
            None => serde_json::json!({"op": "trace_dump"}),
        };
        write_frame(&mut stream, &serde_json::to_vec(&request).expect("json")).expect("write");
        let body = read_frame(&mut stream).expect("read").expect("frame");
        assert!(
            body.len() <= 64 * 1024,
            "each diagnostic page fits one control frame: {}",
            body.len()
        );
        let response: ControlResponse = serde_json::from_slice(&body).expect("response");
        let ControlResponse::Trace { json } = response else {
            panic!("expected trace diagnostic, got {response:?}");
        };
        let page: serde_json::Value = serde_json::from_str(&json).expect("page json");
        pages += 1;
        assert!(pages < 512, "pagination must terminate");
        collected.extend(
            page["removals"]
                .as_array()
                .expect("removals")
                .iter()
                .cloned(),
        );
        match page.get("next_cursor").and_then(|value| value.as_str()) {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    assert!(pages > 1, "the oversized aggregate must be paged: {pages}");
    assert_eq!(
        collected.len(),
        records,
        "every persisted unsettled removal record is reachable"
    );
    assert!(collected.iter().any(|record| record["seat_id"] == 1));
    assert!(collected
        .iter()
        .any(|record| record["seat_id"] == records as u64));
    let support_trace = Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .args([
            "--control-socket",
            control.to_str().expect("control"),
            "--trace",
        ])
        .output()
        .expect("run seatloom-support --trace");
    assert!(
        support_trace.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&support_trace.stderr)
    );
    let merged: serde_json::Value =
        serde_json::from_slice(&support_trace.stdout).expect("merged diagnostic json");
    assert_eq!(merged["schema"], "seatloom.diagnostic.v1");
    let merged_removals = merged["removals"].as_array().expect("merged removals");
    assert_eq!(
        merged_removals.len(),
        records,
        "the CLI merges every page into one document"
    );
    assert!(
        !merged.to_string().contains("next_cursor"),
        "the merged document does not leak a paging cursor"
    );
    stop(&mut child);
}
