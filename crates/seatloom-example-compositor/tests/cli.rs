use std::process::Command;

use nix::unistd::getuid;
use seatloom_core::{OutputConfig, SeatConfig, TraceName};
use seatloomd::{start, DaemonConfig};
use tempfile::TempDir;

fn daemon(dir: &TempDir, outputs: Vec<OutputConfig>) -> seatloomd::DaemonHandle {
    start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat: SeatConfig {
            seat_id: 1,
            outputs,
        },
        authority_uid: getuid().as_raw(),
        trusted_supervisor: None,
    })
    .expect("daemon starts")
}

fn two_outputs() -> Vec<OutputConfig> {
    vec![
        OutputConfig::standard("primary", 320, 240),
        OutputConfig::standard("secondary", 160, 120),
    ]
}

fn run(handle: &seatloomd::DaemonHandle, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_seatloom-example-compositor"))
        .arg("--control-socket")
        .arg(handle.control_path())
        .arg("--producer-socket")
        .arg(handle.producer_path())
        .args(extra)
        .output()
        .expect("run example compositor")
}

fn accepted_frames(
    handle: &seatloomd::DaemonHandle,
) -> Vec<(Option<u64>, Option<u64>, Option<u32>)> {
    let engine = handle.engine();
    let engine = engine.lock().expect("engine");
    engine
        .trace()
        .events()
        .iter()
        .filter(|event| event.event_name == TraceName::FrameAccepted)
        .map(|event| (event.request_id, event.output_id, event.output_generation))
        .collect()
}

fn frame_count(handle: &seatloomd::DaemonHandle) -> usize {
    accepted_frames(handle).len()
}

#[test]
fn the_example_presents_on_every_output_and_labels_its_evidence() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir, two_outputs());
    let output = run(&handle, &["--frames", "2", "--refresh-hz", "60"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "compositor failed: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    for expected in [
        "compositor: activated producer=",
        "compositor: output primary id=1 320x240 generation=1 capability=1 modes=[\"buffer\"]",
        "compositor: output secondary id=2 160x120 generation=1 capability=1 modes=[\"buffer\"]",
        "compositor: tier=scene decision=fallback_to_buffer reason=not_announced",
        "compositor: tier=graph decision=fallback_to_buffer reason=not_announced",
        "compositor: tier=shader decision=fallback_to_buffer reason=not_announced",
        "compositor: tier=x11_dri3 decision=refused reason=not_representable",
        "compositor: tier=x11_glx decision=refused reason=not_representable",
        "compositor: tier=guest_window_export decision=refused reason=not_representable",
        "compositor: tier=cross_gpu_zero_copy decision=fallback_to_buffer reason=unverified_copy",
        "compositor: tier=second_seat decision=refused reason=not_representable",
        "compositor: refresh refused output=primary hz=60 reason=unmeasured_refresh",
        "compositor: refresh refused output=secondary hz=60 reason=unmeasured_refresh",
        "compositor: settled request=",
        "tickets=1 complete=true usable=true",
        "compositor: presented request=",
        "backend label=stand-in",
        "no KMS/flip evidence",
        "compositor: retired buffer=",
        "compositor: ok",
    ] {
        assert!(stdout.contains(expected), "missing {expected:?}:\n{stdout}");
    }
    assert!(
        stdout.matches("compositor: presented request=").count() >= 4,
        "two outputs with two frames each must present: {stdout}"
    );
    assert!(
        !stdout.contains("KMS flip confirmed") && !stdout.contains("physical output confirmed"),
        "the example must not claim physical presentation: {stdout}"
    );
}

#[test]
fn a_requested_tier_that_falls_back_submits_the_same_attempt_on_the_selected_output() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir, two_outputs());
    let before = frame_count(&handle);
    let output = run(
        &handle,
        &[
            "--output",
            "secondary",
            "--tier",
            "scene",
            "--fallback",
            "--frames",
            "1",
        ],
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stdout:\n{stdout}");
    for expected in [
        "compositor: tier=scene fallback=buffer reason=not_announced output=secondary",
        "compositor: output secondary id=2 160x120",
        "compositor: retired buffer=",
        "compositor: ok",
    ] {
        assert!(stdout.contains(expected), "missing {expected:?}:\n{stdout}");
    }
    let marker = "fallback=buffer reason=not_announced output=secondary request=";
    let start = stdout.find(marker).expect("fallback line") + marker.len();
    let request: u64 = stdout[start..]
        .chars()
        .take_while(|value| value.is_ascii_digit())
        .collect::<String>()
        .parse()
        .expect("request id");
    let accepted: Vec<_> = accepted_frames(&handle).into_iter().skip(before).collect();
    assert_eq!(
        accepted,
        vec![(Some(request), Some(2), Some(1))],
        "the fallback must add exactly one accepted frame on the selected output and generation"
    );
}

#[test]
fn zero_frames_submits_nothing_and_closes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir, two_outputs());
    let before = frame_count(&handle);
    let output = run(&handle, &["--frames", "0"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stdout:\n{stdout}");
    assert_eq!(
        frame_count(&handle),
        before,
        "a zero-frame request must not accept a frame"
    );
    assert!(
        !stdout.contains("compositor: submitted request="),
        "zero frames must not submit: {stdout}"
    );
    assert!(
        !stdout.contains("compositor: settled request="),
        "zero frames must not settle: {stdout}"
    );
    assert!(stdout.contains("compositor: ok"), "{stdout}");
}

#[test]
fn a_fallback_attempt_runs_on_every_selected_output() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir, two_outputs());
    let before = frame_count(&handle);
    let output = run(&handle, &["--tier", "scene", "--fallback", "--frames", "1"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stdout:\n{stdout}");
    for alias in ["primary", "secondary"] {
        assert!(
            stdout.contains(&format!(
                "compositor: tier=scene fallback=buffer reason=not_announced output={alias} request="
            )),
            "missing fallback evidence for {alias}:\n{stdout}"
        );
    }
    assert_eq!(
        stdout.matches("complete=true usable=true").count(),
        2,
        "each selected output must settle its own attempt:\n{stdout}"
    );

    let request_for = |alias: &str| {
        let marker = format!("output={alias} request=");
        let start = stdout.find(&marker).expect("fallback line") + marker.len();
        stdout[start..]
            .chars()
            .take_while(|value| value.is_ascii_digit())
            .collect::<String>()
            .parse::<u64>()
            .expect("request id")
    };
    let accepted: Vec<_> = accepted_frames(&handle).into_iter().skip(before).collect();
    assert_eq!(
        accepted,
        vec![
            (Some(request_for("primary")), Some(1), Some(1)),
            (Some(request_for("secondary")), Some(2), Some(1)),
        ],
        "each attempt must produce exactly one frame on its own output and generation"
    );
}

#[test]
fn a_configured_refresh_window_never_authorises_a_claim() {
    let mut primary = OutputConfig::standard("primary", 320, 240);
    primary.refresh_min_mhz = 59_000;
    primary.refresh_max_mhz = 144_000;
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(
        &dir,
        vec![primary, OutputConfig::standard("secondary", 160, 120)],
    );

    // A window is timing information only: no refresh tier is negotiated, so
    // the producer entry point refuses every claim and falls back to Buffer.
    for (output, hz) in [("primary", "60"), ("primary", "144"), ("secondary", "60")] {
        let run = run(&handle, &["--output", output, "--refresh-hz", hz]);
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "stdout:\n{stdout}");
        assert!(
            stdout.contains(&format!(
                "compositor: refresh refused output={output} hz={hz} reason=unmeasured_refresh"
            )),
            "an unproven window must not authorise a {hz} Hz claim on {output}:\n{stdout}"
        );
        assert!(
            !stdout.contains("refresh accepted"),
            "no claim may be accepted without a negotiated tier:\n{stdout}"
        );
    }
}

#[test]
fn a_requested_candidate_tier_is_refused_before_any_frame_reaches_the_daemon() {
    let dir = tempfile::tempdir().expect("temp dir");
    let handle = daemon(&dir, two_outputs());
    for (tier, reason) in [
        ("scene", "not_announced"),
        ("second-seat", "not_representable"),
    ] {
        let output = run(&handle, &["--tier", tier]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!output.status.success(), "stdout:\n{stdout}");
        assert!(
            stdout.contains(&format!(
                "compositor: tier={} required=true decision=refused reason={reason}",
                tier.replace('-', "_")
            )),
            "stdout:\n{stdout}"
        );
        assert!(
            !stdout.contains("compositor: imported buffer="),
            "a refused tier must not import: {stdout}"
        );
        assert_eq!(
            frame_count(&handle),
            0,
            "a refused tier must not submit a frame, even transiently"
        );
        assert!(
            handle
                .engine()
                .lock()
                .expect("engine")
                .active_producer(1)
                .is_none(),
            "the refused run must not leave an active producer"
        );
    }
}
