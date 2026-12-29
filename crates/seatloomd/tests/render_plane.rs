use std::os::fd::AsFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::getuid;
use seatloom_core::{
    HeadlessBackend, IssueRequest, LoginGrant, OutputConfig, SeatConfig, SystemClock, FOURCC_XR24,
};
use seatloom_protocol::{BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind, SdkError};
use seatloomd::display_manager::{DisplayManagerConfig, DisplayOutput};
use seatloomd::frame_scheduling::{ReaderKind, TicketEvent};
use seatloomd::gpu_workers::{GpuId, RenderNode};
use seatloomd::managed_session::DeviceNode;
use seatloomd::multi_seat::{SeatDisplayDeps, SeatRuntime, SeatSpec};
use seatloomd::proc::{process_start_time, process_uid};
use seatloomd::render_plane::{
    ProbeEvidence, ProbeRequest, RenderDeviceProvider, SoftwareProbeRequest, SoftwareTaskRequest,
    SoftwareTaskResult,
};
use seatloomd::render_workers::{ManagedRenderDeviceProvider, ManagedRenderWorkerConfig};
use seatloomd::vt::VtProof;

const WIDTH: u32 = 320;
const HEIGHT: u32 = 240;

fn managed_runtime(
    dir: &std::path::Path,
    with_display: bool,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    managed_runtime_with_output(
        dir,
        with_display,
        OutputConfig::standard("primary", WIDTH, HEIGHT),
        provider,
    )
}

fn managed_software_runtime(
    dir: &std::path::Path,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.full_system_composition = true;
    managed_runtime_with_output(dir, false, output, provider)
}

fn managed_runtime_with_output(
    dir: &std::path::Path,
    with_display: bool,
    output: OutputConfig,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    let uid = getuid().as_raw();
    let display: Option<SeatDisplayDeps> = with_display.then(|| {
        (
            DisplayManagerConfig {
                input_available: false,
                ..DisplayManagerConfig::default()
            },
            None,
            None,
            false,
            None,
        )
    });
    SeatRuntime::start_managed(
        SeatSpec {
            seat_id: 1,
            name: "primary".to_string(),
        },
        SeatConfig {
            seat_id: 1,
            outputs: vec![output],
        },
        vec![DisplayOutput {
            output_id: 1,
            width: WIDTH,
            height: HEIGHT,
        }],
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        dir.join("producer.sock"),
        dir.join("control.sock"),
        uid,
        true,
        display,
        false,
        Some(Arc::new(VtProof::new(true))),
        Some("card0".to_string()),
        None,
        None,
        provider,
    )
    .expect("managed seat runtime")
}

struct DeviceFixture {
    device: DeviceNode,
    provider: Arc<dyn RenderDeviceProvider>,
    mode_file: std::path::PathBuf,
    profile_file: std::path::PathBuf,
    stop_file: std::path::PathBuf,
    exited_file: std::path::PathBuf,
    requests_file: std::path::PathBuf,
}

fn device_fixture(root: &std::path::Path) -> DeviceFixture {
    let sysfs = root.join("sysfs");
    let parent = sysfs.join("devices/pci0000:00/0000:00:02.0");
    let render = sysfs.join("class/drm/renderD128");
    std::fs::create_dir_all(&parent).expect("gpu parent");
    std::fs::create_dir_all(&render).expect("render node");
    symlink(&parent, render.join("device")).expect("render device link");
    let parent = std::fs::canonicalize(parent).expect("canonical gpu parent");
    let device = DeviceNode {
        major: 226,
        minor: 0,
        rdev: 226,
        gpu_parent: Some(parent),
        connectors: vec!["DP-1".to_string()],
    };
    let mode_file = root.join("worker-mode");
    let profile_file = root.join("profiles.json");
    let stop_file = root.join("worker-stop");
    let exited_file = root.join("worker-exited");
    let requests_file = root.join("worker-requests");
    let executable = root.join("render-worker");
    let script = format!(
        "#!/bin/sh\n\
         mode=$(cat {mode})\n\
         [ \"$mode\" = absent ] && exit 1\n\
         IFS= read -r req\n\
         gpu=$(printf '%s' \"$req\" | sed -n 's/.*\"gpu_generation\":\\([0-9][0-9]*\\).*/\\1/p')\n\
         worker=$(printf '%s' \"$req\" | sed -n 's/.*\"worker_generation\":\\([0-9][0-9]*\\).*/\\1/p')\n\
         printf '%s %s\\n' \"$gpu\" \"$worker\" >> {requests}\n\
         [ \"$mode\" = stale-gpu ] && gpu=$((gpu-1))\n\
         [ \"$mode\" = stale-worker ] && worker=$((worker-1))\n\
         formats='[{{\"fourcc\":{fourcc},\"modifier\":0}}]'\n\
         [ \"$mode\" = empty-formats ] && formats='[]'\n\
         printf '{{\"gpu_generation\":%s,\"worker_generation\":%s,\"proofs\":[{{\"api\":\"vulkan\",\"fence_proven\":true,\"acquire_proven\":true,\"release_proven\":true,\"formats\":%s,\"sync_types\":[1],\"max_width\":4096,\"max_height\":4096,\"effects\":[]}}],\"software\":null}}\\n' \"$gpu\" \"$worker\" \"$formats\"\n\
         while [ ! -f {stop} ]; do sleep 0.01; done\n\
         : > {exited}\n",
        mode = mode_file.display(),
        fourcc = FOURCC_XR24,
        stop = stop_file.display(),
        exited = exited_file.display(),
        requests = requests_file.display(),
    );
    std::fs::write(&executable, script).expect("worker script");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
        .expect("worker executable mode");
    std::fs::write(&mode_file, "absent").expect("initial worker mode");
    let provider: Arc<dyn RenderDeviceProvider> = Arc::new(
        ManagedRenderDeviceProvider::with_worker(ManagedRenderWorkerConfig {
            executable,
            profiles: profile_file.clone(),
            sysfs_root: sysfs,
            service_uid: None,
            probe_timeout: Duration::from_secs(5),
        }),
    );
    DeviceFixture {
        device,
        provider,
        mode_file,
        profile_file,
        stop_file,
        exited_file,
        requests_file,
    }
}

fn request_generations(fixture: &DeviceFixture) -> Vec<(u64, u64)> {
    std::fs::read_to_string(&fixture.requests_file)
        .expect("worker requests")
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let gpu_generation = fields
                .next()
                .expect("gpu generation")
                .parse()
                .expect("number");
            let worker_generation = fields
                .next()
                .expect("worker generation")
                .parse()
                .expect("number");
            (gpu_generation, worker_generation)
        })
        .collect()
}

fn write_profiles(fixture: &DeviceFixture) {
    write_profiles_with(fixture, 10_000_000, 1_000_000, 1_000_000);
}

fn write_profiles_with(
    fixture: &DeviceFixture,
    target_ns: u64,
    submit_reserve_ns: u64,
    verified_cost_bound_ns: u64,
) {
    let body = serde_json::json!({
        "schema_version": 1,
        "profiles": [{
            "device_identity": fixture.device.control_domain(),
            "api": "vulkan",
            "fourcc": FOURCC_XR24,
            "modifier": 0,
            "sync": 1,
            "profile_version": 1,
            "evidence_digest": "controlled-test-proof",
            "validated_at_ns": 1,
            "submit_reserve_ns": submit_reserve_ns,
            "verified_cost_bound_ns": verified_cost_bound_ns,
            "target_ns": target_ns,
            "max_queue_depth": 4,
        }]
    });
    std::fs::write(&fixture.profile_file, body.to_string()).expect("profile file");
    std::fs::set_permissions(
        &fixture.profile_file,
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("profile mode");
}

#[test]
fn admission_uses_target_relative_time_not_process_uptime() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = device_fixture(dir.path());
    write_profiles_with(&fixture, 16_000_000, 2_000_000, 4_000_000);
    std::fs::write(&fixture.mode_file, "current").expect("worker available");
    let runtime = managed_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.set_now_ns(20_000_000_000);
        plane.login_domain(1, 1);
    }
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    let client = connect_producer(&runtime);

    expect_presented(&client, 1);
    let plane = plane.lock().expect("render plane");
    assert_eq!(plane.admitted_count(), 1);
    assert_eq!(plane.presented_count(), 1);
}

struct SoftwareFixture {
    device: DeviceNode,
    provider: Arc<ManagedRenderDeviceProvider>,
    profile_file: std::path::PathBuf,
}

fn renderer_executable() -> PathBuf {
    static RENDERER: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    RENDERER
        .get_or_init(|| {
            let profile_dir = std::env::current_exe()
                .expect("current test binary")
                .ancestors()
                .find(|path| {
                    matches!(
                        path.file_name().and_then(|name| name.to_str()),
                        Some("debug" | "release")
                    )
                })
                .expect("target profile directory")
                .to_path_buf();
            let renderer = profile_dir.join("seatloom-renderer");
            // The integration test exercises the production Worker binary;
            // build it through Cargo so it always matches the tested sources.
            let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|crates| crates.parent())
                .expect("workspace root")
                .join("Cargo.toml");
            let status = process::Command::new("cargo")
                .arg("build")
                .arg("--offline")
                .arg("--target-dir")
                .arg(profile_dir.parent().expect("target directory"))
                .arg("--manifest-path")
                .arg(&manifest)
                .arg("-p")
                .arg("seatloom-renderer")
                .status()
                .expect("build seatloom-renderer");
            assert!(status.success(), "building seatloom-renderer failed");
            assert!(
                renderer.exists(),
                "production renderer binary missing at {}",
                renderer.display()
            );
            renderer
        })
        .clone()
}

fn software_fixture(root: &std::path::Path) -> SoftwareFixture {
    let sysfs = root.join("sysfs");
    let parent = sysfs.join("devices/pci0000:00/0000:00:02.0");
    std::fs::create_dir_all(&parent).expect("display parent");
    let parent = std::fs::canonicalize(parent).expect("canonical display parent");
    // A display-only card has no renderD node, so only the CPU software tier
    // can be probed for it.
    let device = DeviceNode {
        major: 226,
        minor: 0,
        rdev: 227,
        gpu_parent: Some(parent),
        connectors: vec!["DP-1".to_string()],
    };
    let profile_file = root.join("profiles.json");
    let provider = Arc::new(ManagedRenderDeviceProvider::with_worker(
        ManagedRenderWorkerConfig {
            executable: renderer_executable(),
            profiles: profile_file.clone(),
            sysfs_root: sysfs,
            service_uid: None,
            probe_timeout: Duration::from_secs(5),
        },
    ));
    SoftwareFixture {
        device,
        provider,
        profile_file,
    }
}

fn write_software_profiles(fixture: &SoftwareFixture) {
    write_software_profiles_for(fixture, &fixture.device.control_domain());
}

fn write_software_profiles_for(fixture: &SoftwareFixture, device_identity: &str) {
    let body = serde_json::json!({
        "schema_version": 1,
        "profiles": [{
            "device_identity": device_identity,
            "api": "software",
            "fourcc": FOURCC_XR24,
            "modifier": 0,
            "sync": 1,
            "profile_version": 1,
            "evidence_digest": "controlled-software-proof",
            "validated_at_ns": 1,
            "submit_reserve_ns": 1_000_000,
            "verified_cost_bound_ns": 1_000_000,
            "target_ns": 10_000_000,
            "max_queue_depth": 4,
        }]
    });
    std::fs::write(&fixture.profile_file, body.to_string()).expect("software profile file");
    std::fs::set_permissions(
        &fixture.profile_file,
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("software profile mode");
}

fn descriptor() -> BufferDescriptor {
    BufferDescriptor {
        width: WIDTH,
        height: HEIGHT,
        fourcc: FOURCC_XR24,
        modifier: 0,
        planes: vec![PlaneDesc {
            fd_slot: 0,
            offset: 0,
            stride: WIDTH * 4,
        }],
        sync_type: 1,
    }
}

fn connect_producer(runtime: &SeatRuntime) -> Client {
    let pid = process::id();
    let uid = process_uid(pid).unwrap_or_else(|| getuid().as_raw());
    let start_time = process_start_time(pid).expect("start time");
    let credential = {
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        engine
            .grant_login(LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid,
                authorized_outputs: None,
            })
            .expect("grant login");
        engine
            .issue_credential(IssueRequest {
                login_instance: 1,
                login_generation: 1,
                process_pid: pid,
                process_start_time: start_time,
                role: 1,
                purpose: 1,
                domain: 1,
                seat: 1,
            })
            .expect("credential")
    };
    Client::connect(ConnectOptions::new(runtime.producer_path(), credential))
        .expect("producer connects")
}

fn prepared_submission(client: &Client, frame_id: u64) -> (SubmitBuffer, std::os::fd::OwnedFd) {
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(WIDTH * 4) * u64::from(HEIGHT))
        .expect("size");
    let buffer = client
        .register_buffer(&descriptor(), &[file.as_fd()])
        .expect("buffer registered");
    let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
    drop(fence_write);
    (
        SubmitBuffer {
            frame_id,
            output_id: output.output_id,
            output_generation: output.output_generation,
            capability_generation: capabilities.capability_generation,
            buffer_id: buffer.id,
            buffer_generation: buffer.generation,
            content_revision: 1,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: WIDTH as i32,
                height: HEIGHT as i32,
            }],
            desired_present_time_ns: None,
            acquire_fence_slot: 0,
            color_space: output.color_spaces.first().cloned(),
            transfer_function: output.transfer_functions.first().cloned(),
            transform: Some(output.transform),
            host_generation: None,
            launch_id: None,
            window: None,
            view: None,
            host_hit_revision: None,
        },
        fence_read,
    )
}

fn submit_frame(client: &Client, frame_id: u64) -> u64 {
    let (submission, fence_read) = prepared_submission(client, frame_id);
    client
        .submit(submission, fence_read.as_fd())
        .expect("frame submitted")
}

fn next_request_event(client: &Client, request: u64) -> EventKind {
    loop {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) if event.request_id == request => return event.kind,
            Ok(_) => continue,
            Err(err) => panic!("no submission event: {err}"),
        }
    }
}

fn expect_rejected(client: &Client, frame_id: u64) -> String {
    let request = submit_frame(client, frame_id);
    match next_request_event(client, request) {
        EventKind::Error { detail, .. } => {
            assert!(
                detail
                    .as_deref()
                    .is_some_and(|detail| detail.starts_with("render_plane:")),
                "rejection must come from the render plane: {detail:?}"
            );
            detail.unwrap_or_default()
        }
        other => panic!("expected pre-dispatch render-plane rejection: {other:?}"),
    }
}

fn expect_presented(client: &Client, frame_id: u64) {
    let request = submit_frame(client, frame_id);
    let mut accepted = false;
    loop {
        match next_request_event(client, request) {
            EventKind::Accepted { frame_id: id, .. } if id == frame_id => accepted = true,
            EventKind::Presented { frame_id: id, .. } if id == frame_id => {
                assert!(accepted, "presentation requires prior acceptance");
                return;
            }
            EventKind::Error { reason, detail, .. } => {
                panic!("unexpected submission error: {reason:?} {detail:?}")
            }
            _ => continue,
        }
    }
}

#[test]
fn managed_producer_path_requires_probe_evidence_and_settles_scanout_ticket() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = device_fixture(dir.path());
    let mut runtime = managed_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.set_now_ns(1_000);
        plane.login_domain(1, 1);
    }
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    let client = connect_producer(&runtime);

    let missing = expect_rejected(&client, 1);
    assert!(missing.contains("domain has no GPU binding"), "{missing}");
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert!(plane.ready_worker_generations().is_empty());
        assert!(!plane.pool_input_open(1));
        assert_eq!(
            plane.last_rejection().map(|err| err.detail.as_str()),
            Some("domain has no GPU binding")
        );
    }

    write_profiles(&fixture);
    std::fs::write(&fixture.mode_file, "stale-worker").expect("stale worker generation mode");
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("stale worker evidence configured");
    let stale_worker = expect_rejected(&client, 2);
    assert!(
        stale_worker.contains("domain has no GPU binding"),
        "{stale_worker}"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.profile_count(), 0);
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert!(plane.ready_worker_generations().is_empty());
        assert!(!plane.pool_input_open(1));
    }
    assert_eq!(request_generations(&fixture).len(), 1);

    std::fs::write(&fixture.mode_file, "stale-gpu").expect("stale GPU generation mode");
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("stale GPU evidence configured");
    let stale_gpu = expect_rejected(&client, 3);
    assert!(
        stale_gpu.contains("domain has no GPU binding"),
        "{stale_gpu}"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.profile_count(), 0);
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert!(plane.ready_worker_generations().is_empty());
        assert!(!plane.pool_input_open(1));
    }
    assert_eq!(request_generations(&fixture).len(), 2);

    std::fs::remove_file(&fixture.profile_file).expect("remove profile rows");
    std::fs::write(&fixture.mode_file, "current").expect("worker available");
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("worker probe without profile rows");
    let missing_profile = expect_rejected(&client, 4);
    assert!(missing_profile.contains("profile"), "{missing_profile}");
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.profile_count(), 0);
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert_eq!(
            plane.ready_worker_generations().get(&fixture.device.rdev),
            Some(&request_generations(&fixture)[2].1)
        );
    }

    write_profiles(&fixture);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("current device evidence configured");
    expect_presented(&client, 5);
    let current_generations = request_generations(&fixture);
    let current_request = *current_generations.last().expect("current probe request");
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.profile_count(), 1);
        assert_eq!(plane.admitted_count(), 1);
        assert_eq!(plane.presented_count(), 1);
        assert_eq!(
            plane.ready_worker_generations().get(&fixture.device.rdev),
            Some(&current_request.1)
        );
        assert!(plane.queue_input_open(1));
        let tickets = plane.read_tickets();
        assert_eq!(tickets.len(), 1);
        assert_eq!(tickets[0].kind, ReaderKind::Scanout);
        assert_eq!(tickets[0].settle_event, Some(TicketEvent::KmsFlip));
    }

    std::fs::write(&fixture.stop_file, "stop").expect("stop worker");
    for _ in 0..200 {
        if fixture.exited_file.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(fixture.exited_file.exists(), "worker did not exit");
    std::thread::sleep(Duration::from_millis(20));
    std::fs::remove_file(&fixture.stop_file).expect("allow worker restart");
    std::fs::remove_file(&fixture.exited_file).expect("clear exit marker");
    let exited = expect_rejected(&client, 6);
    assert!(exited.contains("worker exited"), "{exited}");
    let reprobe_generations = request_generations(&fixture);
    let reprobe_request = *reprobe_generations.last().expect("reprobe request");
    assert_eq!(reprobe_generations.len(), current_generations.len() + 1);
    assert_eq!(reprobe_request.0, current_request.0);
    assert_eq!(reprobe_request.1, current_request.1 + 1);
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 1);
        assert_eq!(plane.presented_count(), 1);
        assert_eq!(plane.read_tickets().len(), 1);
        assert_eq!(
            plane.ready_worker_generations().get(&fixture.device.rdev),
            Some(&reprobe_request.1)
        );
    }
    expect_presented(&client, 7);
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 2);
        assert_eq!(plane.presented_count(), 2);
    }

    runtime.quarantine_live();
    expect_rejected(&client, 8);
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.read_tickets().len(), 2);
        assert_eq!(plane.admitted_count(), 2);
    }
}

#[test]
fn sealed_effect_latch_refuses_valid_submission_without_render_plane_accounting() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = device_fixture(dir.path());
    write_profiles(&fixture);
    std::fs::write(&fixture.mode_file, "current").expect("worker available");
    let runtime = managed_runtime(dir.path(), true, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.set_now_ns(1_000);
        plane.login_domain(1, 1);
    }
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    let valid_client = connect_producer(&runtime);
    let (valid, valid_fence) = prepared_submission(&valid_client, 2);
    let gate = runtime.gate().expect("start gate");
    gate.seal_effect_latch();

    // An otherwise valid submission that loses to the terminal seal is
    // diagnosed read-only and refused before any queue ticket, ledger
    // buffer, pending frame or presentation is created. The wire write
    // itself is refused by the write-port gate, so the sealed connection may
    // disconnect before delivering the error.
    let _valid_request = valid_client
        .submit(valid, valid_fence.as_fd())
        .expect("valid frame submitted");
    match valid_client.next_event(Some(Duration::from_secs(5))) {
        Ok(event) => match event.kind {
            EventKind::Error { detail, .. } => {
                assert_eq!(detail.as_deref(), Some("effects sealed"))
            }
            other => panic!("expected effects sealed: {other:?}"),
        },
        Err(SdkError::Disconnected) => {}
        Err(err) => panic!("unexpected valid submission error: {err:?}"),
    }
    let plane = plane.lock().expect("render plane");
    assert_eq!(plane.admitted_count(), 0);
    assert_eq!(plane.presented_count(), 0);
    assert_eq!(plane.pending_count(), 0);
    assert_eq!(plane.ledger_buffer_count(), 0);
    assert_eq!(plane.queued_count(1), 0);
    assert!(plane.read_tickets().is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn seal_winning_inside_the_write_port_commit_blocks_render_plane_accounting() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = device_fixture(dir.path());
    write_profiles(&fixture);
    std::fs::write(&fixture.mode_file, "current").expect("worker available");
    let runtime = managed_runtime(dir.path(), true, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.set_now_ns(1_000);
        plane.login_domain(1, 1);
    }
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    let client = connect_producer(&runtime);
    let (valid, fence) = prepared_submission(&client, 1);
    let gate = runtime.gate().expect("start gate");
    let hook_gate = gate.clone();
    // Seal the latch after the write-port admission check but before the
    // admission closure accounts the submission.
    gate.set_after_write_port_check(move || hook_gate.seal_effect_latch_without_wait());

    let _request = client
        .submit(valid, fence.as_fd())
        .expect("valid frame submitted");
    match client.next_event(Some(Duration::from_secs(5))) {
        Ok(event) => match event.kind {
            EventKind::Error { detail, .. } => {
                assert_eq!(detail.as_deref(), Some("effects sealed"))
            }
            other => panic!("expected effects sealed: {other:?}"),
        },
        Err(SdkError::Disconnected) => {}
        Err(err) => panic!("unexpected submission error: {err:?}"),
    }
    let plane = plane.lock().expect("render plane");
    assert_eq!(plane.admitted_count(), 0);
    assert_eq!(plane.presented_count(), 0);
    assert_eq!(plane.pending_count(), 0);
    assert_eq!(plane.ledger_buffer_count(), 0);
    assert_eq!(plane.queued_count(1), 0);
    assert!(plane.read_tickets().is_empty());
}

fn software_runtime_ready(
    dir: &std::path::Path,
    fixture: &SoftwareFixture,
) -> (
    SeatRuntime,
    Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
) {
    let runtime = managed_software_runtime(dir, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
    plane.lock().expect("render plane").login_domain(1, 1);
    (runtime, plane)
}

#[test]
fn software_worker_probe_enables_cpu_tier_and_settles_cpu_ticket() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = software_fixture(dir.path());
    write_software_profiles(&fixture);
    let (runtime, plane) = software_runtime_ready(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let worker_generation = plane
        .lock()
        .expect("render plane")
        .software_worker_generation(1)
        .expect("software generation");

    expect_presented(&client, 1);
    let consumed = runtime
        .engine()
        .lock()
        .expect("engine")
        .last_consumed_product_checksum();
    assert!(
        consumed.is_some(),
        "the terminal must consume the Worker product, not the original buffer"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.profile_count(), 1);
        assert_eq!(plane.admitted_count(), 1);
        assert_eq!(plane.presented_count(), 1);
        assert!(
            plane.ready_worker_generations().is_empty(),
            "CPU tier never counts as a hardware Worker"
        );
        assert_eq!(plane.software_worker_generation(1), Some(worker_generation));
        assert!(plane.software_proof().is_some());
        assert!(plane.queue_input_open(1));
        let tickets = plane.read_tickets();
        let cpu = tickets
            .iter()
            .find(|ticket| ticket.kind == ReaderKind::RenderCpu)
            .expect("CPU render ticket");
        assert_eq!(cpu.gpu, 0);
        assert_eq!(cpu.worker_generation, worker_generation);
        assert_eq!(cpu.settle_event, Some(TicketEvent::CpuDone));
        let scanout = tickets
            .iter()
            .find(|ticket| ticket.kind == ReaderKind::Scanout)
            .expect("scanout ticket");
        assert_eq!(scanout.settle_event, Some(TicketEvent::KmsFlip));
        let copy = tickets
            .iter()
            .find(|ticket| ticket.kind == ReaderKind::Copy)
            .expect("copy ticket");
        assert_eq!(copy.settle_event, Some(TicketEvent::CopyDone));
    }

    assert!(fixture.provider.terminate_worker_process(0));
    std::thread::sleep(Duration::from_millis(150));
    let exited = expect_rejected(&client, 2);
    assert!(exited.contains("worker exited"), "{exited}");
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(
            plane.software_worker_generation(1),
            Some(worker_generation + 1)
        );
        assert!(
            !plane.queue_input_open(1),
            "Worker exit must seal the old route and queue"
        );
        assert_eq!(plane.admitted_count(), 1);
        assert_eq!(plane.presented_count(), 1);
    }

    expect_presented(&client, 3);
    let consumed = runtime
        .engine()
        .lock()
        .expect("engine")
        .last_consumed_product_checksum();
    assert!(consumed.is_some());
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 2);
        assert_eq!(plane.presented_count(), 2);
        assert_eq!(
            plane.software_worker_generation(1),
            Some(worker_generation + 1)
        );
        assert!(plane.queue_input_open(1));
        let tickets = plane.read_tickets();
        let cpu = tickets
            .iter()
            .rev()
            .find(|ticket| ticket.kind == ReaderKind::RenderCpu)
            .expect("current CPU ticket");
        assert_eq!(cpu.worker_generation, worker_generation + 1);
        assert_eq!(cpu.settle_event, Some(TicketEvent::CpuDone));
    }
}

#[test]
fn software_worker_reset_and_topology_reselect_reprobe_with_new_generation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = software_fixture(dir.path());
    write_software_profiles(&fixture);
    let (runtime, plane) = software_runtime_ready(dir.path(), &fixture);
    let client = connect_producer(&runtime);

    expect_presented(&client, 1);
    let first = plane
        .lock()
        .expect("render plane")
        .software_worker_generation(1)
        .expect("first generation");

    plane.lock().expect("render plane").reset_gpus();
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.software_worker_generation(1), Some(first + 1));
        assert!(
            !plane.queue_input_open(1),
            "GPU reset must seal the software route"
        );
    }
    expect_presented(&client, 2);

    plane.lock().expect("render plane").reselect_topology();
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.software_worker_generation(1), Some(first + 2));
        assert!(
            !plane.queue_input_open(1),
            "topology reselect must seal the software route"
        );
    }
    expect_presented(&client, 3);
    assert!(plane.lock().expect("render plane").queue_input_open(1));
}

#[test]
fn software_profile_is_rejected_for_another_device_identity() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = software_fixture(dir.path());
    write_software_profiles_for(&fixture, "device:some-other");
    let (runtime, plane) = software_runtime_ready(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let rejected = expect_rejected(&client, 1);
    assert!(rejected.contains("another device"), "{rejected}");
    assert_eq!(plane.lock().expect("render plane").profile_count(), 0);

    write_software_profiles(&fixture);
    let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
    expect_presented(&client, 2);
    assert_eq!(plane.lock().expect("render plane").profile_count(), 1);
}

enum SoftwareFault {
    NoTaskResult,
    WrongGeneration,
    ForgedInputChecksum,
}

struct FaultySoftwareProvider {
    inner: Arc<ManagedRenderDeviceProvider>,
    fault: SoftwareFault,
}

impl RenderDeviceProvider for FaultySoftwareProvider {
    fn render_nodes(&self, device: &DeviceNode) -> Vec<RenderNode> {
        self.inner.render_nodes(device)
    }

    fn probe(&self, request: &ProbeRequest) -> Option<ProbeEvidence> {
        self.inner.probe(request)
    }

    fn probe_software(&self, request: &SoftwareProbeRequest) -> Option<ProbeEvidence> {
        self.inner.probe_software(request)
    }

    fn retire_worker(&self, gpu: GpuId) {
        self.inner.retire_worker(gpu);
    }

    fn exited_worker(&self, gpu: GpuId) -> Option<u64> {
        self.inner.exited_worker(gpu)
    }

    fn execute_software_task(
        &self,
        request: &SoftwareTaskRequest,
        timeout: Duration,
    ) -> Option<SoftwareTaskResult> {
        let result = self.inner.execute_software_task(request, timeout)?;
        match self.fault {
            SoftwareFault::NoTaskResult => None,
            SoftwareFault::WrongGeneration => Some(SoftwareTaskResult {
                worker_generation: result.worker_generation + 1,
                ..result
            }),
            SoftwareFault::ForgedInputChecksum => Some(SoftwareTaskResult {
                input_checksum: result.input_checksum.wrapping_mul(31).wrapping_add(7),
                ..result
            }),
        }
    }
}

#[test]
fn software_task_without_verified_evidence_is_rejected() {
    for fault in [
        SoftwareFault::NoTaskResult,
        SoftwareFault::WrongGeneration,
        SoftwareFault::ForgedInputChecksum,
    ] {
        let dir = tempfile::tempdir().expect("temp dir");
        let fixture = software_fixture(dir.path());
        write_software_profiles(&fixture);
        let provider = Arc::new(FaultySoftwareProvider {
            inner: fixture.provider.clone(),
            fault,
        });
        let runtime = managed_software_runtime(dir.path(), provider);
        let plane = runtime.render_plane().expect("managed render plane");
        plane.lock().expect("render plane").set_now_ns(1_000);
        let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
        plane.lock().expect("render plane").login_domain(1, 1);
        let client = connect_producer(&runtime);
        let rejected = expect_rejected(&client, 1);
        assert!(
            rejected.contains("did not produce verified evidence"),
            "{rejected}"
        );
        {
            let plane = plane.lock().expect("render plane");
            assert_eq!(plane.admitted_count(), 1);
            assert_eq!(plane.presented_count(), 0);
            assert!(
                plane.read_tickets().is_empty(),
                "no read ticket without verified Worker evidence"
            );
            assert!(!plane.queue_input_open(1));
            assert!(plane.pool_input_open(1));
        }
        assert_eq!(
            runtime
                .engine()
                .lock()
                .expect("engine")
                .last_consumed_product_checksum(),
            None
        );
    }
}

#[test]
fn hardware_probe_with_empty_formats_keeps_worker_closed() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = device_fixture(dir.path());
    std::fs::write(&fixture.mode_file, "empty-formats").expect("probe mode");
    write_profiles(&fixture);
    let runtime = managed_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
    plane.lock().expect("render plane").login_domain(1, 1);
    let client = connect_producer(&runtime);
    let rejected = expect_rejected(&client, 1);
    assert!(rejected.contains("domain has no GPU binding"), "{rejected}");
    {
        let plane = plane.lock().expect("render plane");
        assert!(plane.ready_worker_generations().is_empty());
        assert_eq!(plane.profile_count(), 0);
    }
}

#[test]
fn software_tier_rejects_output_without_full_composition() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = software_fixture(dir.path());
    write_software_profiles(&fixture);
    let runtime = managed_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
    plane.lock().expect("render plane").login_domain(1, 1);
    let client = connect_producer(&runtime);
    let rejected = expect_rejected(&client, 1);
    assert!(
        rejected.contains("software worker output path is not verified for output"),
        "{rejected}"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert!(plane.software_proof().is_some());
    }
}
