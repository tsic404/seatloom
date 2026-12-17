use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use nix::unistd::getuid;
use seatloomd::control::{read_frame, write_frame};
use seatloomd::ControlResponse;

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
fn formal_entry_uses_configured_logical_seats_and_ignores_logind_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logind = dir.path().join("logind-seats");
    std::fs::create_dir(&logind).expect("logind dir");
    std::fs::write(logind.join("seat0"), "").expect("seat0");
    // A logind seat directory is not a Seatloom Seat source; empty config fails.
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

    // Logical Seat names are deployment configuration, not Linux seat names.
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

    // SEATLOOM_SEATS is the deployment equivalent of repeatable --seat.
    let dir3 = tempfile::tempdir().expect("tempdir3");
    let (mut command3, control3, ready3, log3, _producer3) = base_command(
        dir3.path(),
        &[
            "--backend",
            "headless",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[("SEATLOOM_SEATS", "alpha,beta")],
    );
    let mut child3 = command3.spawn().expect("spawn seatloomd");
    assert!(wait_ready(&ready3, &mut child3, &log3));
    let mut stream3 = UnixStream::connect(&control3).expect("connect");
    assert_eq!(seat_states(&mut stream3).len(), 2);
    stop(&mut child3);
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
fn formal_entry_logical_seats_map_independent_cards_without_logind_or_per_seat_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut command, control, ready, log, _producer) = base_command(
        dir.path(),
        &[
            "--seat",
            "left",
            "--seat",
            "right",
            "--backend",
            "auto",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[("SEATLOOM_SEAT_DEVICES", "left=/dev/null,right=/dev/zero")],
    );
    let mut child = command.spawn().expect("spawn seatloomd");
    assert!(wait_ready(&ready, &mut child, &log));
    let mut stream = UnixStream::connect(&control).expect("connect");
    let states = seat_states(&mut stream);
    assert_eq!(states.len(), 2);
    for (_, state) in &states {
        assert_ne!(state, "quarantined", "independent cards stay available");
    }
    stop(&mut child);
}

#[test]
fn formal_entry_shared_card_mapping_quarantines_only_affected_logical_seats() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut command, control, ready, log, _producer) = base_command(
        dir.path(),
        &[
            "--seat",
            "left",
            "--seat",
            "middle",
            "--seat",
            "right",
            "--backend",
            "auto",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[(
            "SEATLOOM_SEAT_DEVICES",
            "left=/dev/null,middle=/dev/zero,right=/dev/null",
        )],
    );
    let mut child = command.spawn().expect("spawn seatloomd");
    assert!(wait_ready(&ready, &mut child, &log));
    let mut stream = UnixStream::connect(&control).expect("connect");
    let states = seat_states(&mut stream);
    let state_of = |id: u64| {
        states
            .iter()
            .find(|(seat_id, _)| *seat_id == id)
            .map(|(_, state)| state.as_str())
    };
    assert_eq!(state_of(1), Some("quarantined"));
    assert_eq!(state_of(2), Some("checking"));
    assert_eq!(state_of(3), Some("quarantined"));
    stop(&mut child);
}

#[test]
fn formal_entry_logical_seat_rejects_vt_yield_without_platform_evidence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut command, control, ready, log, _producer) = base_command(
        dir.path(),
        &[
            "--seat",
            "logical-main",
            "--backend",
            "headless",
            "--session",
            "none",
            "--input",
            "none",
        ],
        &[],
    );
    let mut child = command.spawn().expect("spawn seatloomd");
    assert!(wait_ready(&ready, &mut child, &log));
    let mut stream = UnixStream::connect(&control).expect("connect");
    let response = framed(
        &mut stream,
        serde_json::json!({
            "op": "seat_vt_yield",
            "seat_id": 1,
            "seat_generation": 1,
            "trusted_coverage_proven": true,
            "stop_scan_proven": true,
        }),
    );
    assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
    stop(&mut child);
}
