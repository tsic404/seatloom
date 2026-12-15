use std::os::unix::process::ExitStatusExt;
use std::process::Command;

use nix::unistd::getuid;
use seatloom_core::{OutputConfig, SeatConfig};
use seatloomd::{start, DaemonConfig};
use tempfile::TempDir;

fn daemon(dir: &TempDir) -> seatloomd::DaemonHandle {
    start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat: SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        },
        authority_uid: getuid().as_raw(),
    })
    .expect("daemon starts")
}

fn run_producer(handle: &seatloomd::DaemonHandle, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_seatloom-example-producer"))
        .arg("--control-socket")
        .arg(handle.control_path())
        .arg("--producer-socket")
        .arg(handle.producer_path())
        .arg("--login")
        .arg("1")
        .arg("--domain")
        .arg("1")
        .arg("--seat")
        .arg("1")
        .arg("--output")
        .arg("primary")
        .arg("--width")
        .arg("640")
        .arg("--height")
        .arg("480")
        .args(extra)
        .output()
        .expect("run example producer")
}

#[test]
fn minimal_producer_runs_end_to_end() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir);
    let output = run_producer(&handle, &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "producer failed: status={:?} signal={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code(),
        output.status.signal()
    );
    assert!(
        stdout.contains("producer: presented frame=1"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("producer: reusable buffer"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("producer: buffer destroyed"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("producer: ok"), "stdout:\n{stdout}");
    assert!(
        handle
            .engine()
            .lock()
            .expect("engine")
            .active_producer(1)
            .is_none(),
        "producer should be disconnected after the run"
    );
}

#[test]
fn two_frame_producer_settles_the_first_read_ticket() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir);
    let output = run_producer(&handle, &["--frames", "2"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "producer failed: status={:?} signal={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code(),
        output.status.signal()
    );
    assert!(
        stdout.contains("producer: submitted frame 2"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("producer: reusable buffer"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("producer: first frame read ticket settled"),
        "stdout:\n{stdout}"
    );
}
