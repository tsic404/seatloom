use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::getuid;
use seatloom_core::{
    BackendError, DrmKmsBackend, FlipCompletion, FramebufferId, KmsOps, KmsOutput, OutputConfig,
    PlaneRequest, PlaneState, PlaneType, ScanoutStopEvidence, SeatConfig, SystemClock, VblankStamp,
};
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
        trusted_supervisor: None,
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

#[test]
fn default_startup_composition_presents_non_dmabuf_producer_frame() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut outputs = vec![OutputConfig::standard("primary", 640, 480)];
    seatloomd::apply_composition_mode(&mut outputs, seatloomd::DEFAULT_COMPOSITION_MODE)
        .expect("default composition mode");
    let backend = DrmKmsBackend::new(
        Box::new(DirectImportRejectingKms::new(640, 480)),
        Arc::new(SystemClock),
    );
    let handle = seatloomd::start_with_backend(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs,
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: None,
        },
        Box::new(backend),
    )
    .expect("daemon starts");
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
        stdout.contains("producer: presented frame=1"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("producer: presented frame=2"),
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
    assert!(
        !stderr.contains("discarded"),
        "default startup path must not discard the frame:\n{stderr}"
    );
}

/// KMS device whose direct import rejects the reference producer's non-DMA-BUF
/// storage, as the real driver does, while full-system composition allocates
/// and presents a dumb scanout buffer.
struct DirectImportRejectingKms {
    outputs: Vec<KmsOutput>,
    width: u32,
    height: u32,
    next_fb: u32,
}

impl DirectImportRejectingKms {
    fn new(width: u32, height: u32) -> Self {
        DirectImportRejectingKms {
            outputs: vec![KmsOutput {
                output_id: 1,
                width,
                height,
                connector_id: 10,
                crtc_id: 20,
            }],
            width,
            height,
            next_fb: 200,
        }
    }
}

impl KmsOps for DirectImportRejectingKms {
    fn outputs(&self) -> &[KmsOutput] {
        &self.outputs
    }

    fn import_framebuffer(
        &mut self,
        _output_id: u64,
        _descriptor: &seatloom_protocol::BufferDescriptor,
        _storage: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<FramebufferId, BackendError> {
        Err(BackendError::Unsupported(
            "buffer fd is not a DRM DMA-BUF".to_string(),
        ))
    }

    fn create_dumb(
        &mut self,
        _output_id: u64,
        _width: u32,
        _height: u32,
    ) -> Result<FramebufferId, BackendError> {
        let fb = FramebufferId(self.next_fb);
        self.next_fb += 1;
        Ok(fb)
    }

    fn overlay_formats(&self, _output_id: u64, _overlay_index: usize) -> Vec<u32> {
        Vec::new()
    }

    fn create_dumb_with_format(
        &mut self,
        _output_id: u64,
        _width: u32,
        _height: u32,
        _format: u32,
    ) -> Result<FramebufferId, BackendError> {
        Err(BackendError::Unsupported("no overlay plane".to_string()))
    }

    fn write_dumb(&mut self, _fb: FramebufferId, _pixels: &[u8]) -> Result<(), BackendError> {
        Ok(())
    }

    fn present(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        _timeout: Duration,
    ) -> Result<FlipCompletion, BackendError> {
        let plane = planes
            .first()
            .ok_or_else(|| BackendError::Unavailable("present without a plane".to_string()))?;
        Ok(FlipCompletion {
            output_id,
            output_generation: 0,
            output_frame_id: submission_sequence,
            submission_sequence,
            vblank: VblankStamp {
                sequence: 7,
                tv_sec: 1,
                tv_usec: 2,
                monotonic_time_ns: 1_000_002_000,
            },
            planes: vec![PlaneState {
                plane_id: 11,
                plane_type: PlaneType::Primary,
                crtc_id: 20,
                fb_id: plane.fb.0,
                src_x: 0,
                src_y: 0,
                src_w: self.width << 16,
                src_h: self.height << 16,
                crtc_x: 0,
                crtc_y: 0,
                crtc_w: self.width,
                crtc_h: self.height,
                zpos: Some(0),
            }],
        })
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        Ok(ScanoutStopEvidence {
            output_id,
            output_generation,
            crtc_id: 20,
            crtc_active: false,
            planes: Vec::new(),
            observed_at_ns: 1,
        })
    }

    fn destroy_framebuffer(&mut self, _fb: FramebufferId) {}
}
