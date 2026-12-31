use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::getuid;
use seatloom_core::{
    HeadlessBackend, IssueRequest, LoginGrant, OutputConfig, SeatConfig, SystemClock, FOURCC_AR24,
    FOURCC_XR24,
};
use seatloom_domain_host::ControlPeer;
use seatloom_protocol::{BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::display_manager::{DisplayManagerConfig, DisplayOutput};
use seatloomd::frame_scheduling::{ReaderKind, TicketEvent};
use seatloomd::gpu_workers::{GpuId, RenderNode};
use seatloomd::managed_session::DeviceNode;
use seatloomd::multi_seat::{SeatDisplayDeps, SeatRuntime, SeatSpec, SeatSupervisor};
use seatloomd::ops_access::{ControlRoleProof, RoleCheck, SYSTEM_CONTROL_ROLE};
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

fn managed_software_runtime_for_seat(
    dir: &std::path::Path,
    seat_id: u64,
    name: &str,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.full_system_composition = true;
    let uid = getuid().as_raw();
    SeatRuntime::start_managed(
        SeatSpec {
            seat_id,
            name: name.to_string(),
        },
        SeatConfig {
            seat_id,
            outputs: vec![output],
        },
        vec![DisplayOutput {
            output_id: 1,
            width: WIDTH,
            height: HEIGHT,
        }],
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        dir.join(format!("producer-{seat_id}.sock")),
        dir.join(format!("control-{seat_id}.sock")),
        uid,
        true,
        None,
        false,
        Some(Arc::new(VtProof::new(true))),
        Some(format!("card{seat_id}")),
        None,
        None,
        provider,
    )
    .expect("managed seat runtime")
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
            "submit_reserve_ns": 1_000_000,
            "verified_cost_bound_ns": 1_000_000,
            "target_ns": 10_000_000,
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
    write_software_profiles_formats(fixture, &fixture.device.control_domain(), &[FOURCC_XR24]);
}

fn write_software_profiles_for(fixture: &SoftwareFixture, device_identity: &str) {
    write_software_profiles_formats(fixture, device_identity, &[FOURCC_XR24]);
}

fn write_software_profiles_formats(
    fixture: &SoftwareFixture,
    device_identity: &str,
    formats: &[u32],
) {
    let profiles: Vec<_> = formats
        .iter()
        .map(|fourcc| {
            serde_json::json!({
                "device_identity": device_identity,
                "api": "software",
                "fourcc": fourcc,
                "modifier": 0,
                "sync": 1,
                "profile_version": 1,
                "evidence_digest": "controlled-software-proof",
                "validated_at_ns": 1,
                "submit_reserve_ns": 1_000_000,
                "verified_cost_bound_ns": 1_000_000,
                "target_ns": 10_000_000,
                "max_queue_depth": 4,
            })
        })
        .collect();
    let body = serde_json::json!({
        "schema_version": 1,
        "profiles": profiles,
    });
    std::fs::write(&fixture.profile_file, body.to_string()).expect("software profile file");
    std::fs::set_permissions(
        &fixture.profile_file,
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("software profile mode");
}

fn descriptor() -> BufferDescriptor {
    descriptor_for(FOURCC_XR24)
}

fn descriptor_for(fourcc: u32) -> BufferDescriptor {
    BufferDescriptor {
        width: WIDTH,
        height: HEIGHT,
        fourcc,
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

fn submit_frame(client: &Client, frame_id: u64) -> u64 {
    submit_frame_with_descriptor(client, frame_id, descriptor())
}

fn submit_frame_with_descriptor(
    client: &Client,
    frame_id: u64,
    descriptor: BufferDescriptor,
) -> u64 {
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
        .register_buffer(&descriptor, &[file.as_fd()])
        .expect("buffer registered");
    let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
    drop(fence_write);
    client
        .submit(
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
            fence_read.as_fd(),
        )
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
    {
        let handle = runtime.engine();
        let engine = handle.lock().expect("engine");
        assert!(
            engine.render_available(),
            "a verified software render path must make render.v1 effective"
        );
        assert!(
            engine.announced_capabilities().contains(&"render.v1"),
            "the live announcement must include render.v1"
        );
    }
    let client = connect_producer(&runtime);
    let worker_generation = plane
        .lock()
        .expect("render plane")
        .software_worker_generation(1)
        .expect("software generation");
    {
        let handle = runtime.engine();
        let engine = handle.lock().expect("engine");
        let plane = plane.lock().expect("render plane");
        let snapshot = seatloomd::support_info::snapshot(&engine, Some(&plane), "seat-1");
        assert!(snapshot.validate().is_ok(), "{:?}", snapshot.validate());
        assert_eq!(snapshot.seat_count, 1);
        assert_eq!(snapshot.seats[0].system_seat, "seat-1");
        assert_eq!(snapshot.seats[0].state, engine.system().state().label());
        assert!(seatloom_core::support::SEAT_STATES.contains(&snapshot.seats[0].state.as_str()));
        assert_eq!(snapshot.seats[0].managed_session_count, 1);
        assert_eq!(
            snapshot.seats[0].current_generation.as_deref(),
            Some("seat-1-gen-1")
        );
        assert_eq!(snapshot.backends.len(), 1);
        let backend = &snapshot.backends[0];
        assert_eq!(backend.kind, "software");
        assert_eq!(backend.domain_ownership, "per_domain");
        assert_eq!(backend.domain_count, 1);
        assert_eq!(backend.generation, worker_generation);
        assert_eq!(backend.gpu_generation, None);
        assert_eq!(backend.topology_generation, None);
        assert_eq!(backend.worker_generation, Some(worker_generation));
        assert_eq!(backend.api, "software");
        assert_eq!(backend.proof.status, "verified");
        assert_eq!(backend.proof.failure_stage, None);
        assert_eq!(backend.sync_types, vec![1]);
        assert!(!backend.formats.is_empty());
        assert_eq!(backend.resource_limits.max_width, 4096);
        assert_eq!(backend.render_worker_profiles.count, 1);
        assert_eq!(
            backend.render_worker_profiles.source.as_deref(),
            Some("package-profile")
        );
        assert_eq!(backend.render_worker_profiles.selected, None);
        assert_eq!(backend.driver_version, None);
        assert_eq!(backend.outputs.len(), 1);
        assert_eq!(backend.outputs[0].system_seat, "seat-1");
        assert_eq!(backend.outputs[0].output_id, 1);
        assert!(backend.outputs[0].reachable);
        assert!(snapshot.errors.is_empty());

        let json = serde_json::to_value(&snapshot).expect("snapshot json");
        let backend_json = &json["backends"][0];
        assert_eq!(
            keys(backend_json),
            [
                "backend_id",
                "kind",
                "domain_ownership",
                "domain_count",
                "generation",
                "gpu_generation",
                "topology_generation",
                "worker_generation",
                "api",
                "driver_version",
                "formats",
                "sync_types",
                "color_conversion",
                "outputs",
                "resource_limits",
                "proof",
                "render_worker_profiles"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(
            keys(&backend_json["proof"]),
            [
                "fence_proven",
                "acquire_proven",
                "release_proven",
                "effects",
                "status",
                "failure_stage"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
        assert_eq!(
            keys(&backend_json["render_worker_profiles"]),
            ["count", "selected", "source"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
        assert_eq!(
            keys(&backend_json["resource_limits"]),
            ["max_width", "max_height"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
        assert_eq!(
            keys(&backend_json["formats"][0]),
            ["fourcc", "modifier"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
        assert_eq!(
            keys(&backend_json["outputs"][0]),
            ["system_seat", "output_id", "generation", "reachable"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
        let serialized = json.to_string();
        assert!(!serialized.contains("/dev/"));
        assert!(!serialized.contains("Domain"));
    }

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
fn software_profile_selection_is_reported_from_the_actual_admitted_profile() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = software_fixture(dir.path());
    write_software_profiles_formats(
        &fixture,
        &fixture.device.control_domain(),
        &[FOURCC_XR24, FOURCC_AR24],
    );
    let (runtime, plane) = software_runtime_ready(dir.path(), &fixture);
    let client = connect_producer(&runtime);

    let selected = || {
        let engine = runtime.engine();
        let engine = engine.lock().expect("engine");
        let plane = plane.lock().expect("render plane");
        let snapshot = seatloomd::support_info::snapshot(&engine, Some(&plane), "seat-1");
        assert!(snapshot.validate().is_ok(), "{:?}", snapshot.validate());
        assert_eq!(snapshot.backends[0].render_worker_profiles.count, 2);
        assert_eq!(
            snapshot.backends[0]
                .render_worker_profiles
                .source
                .as_deref(),
            Some("package-profile")
        );
        snapshot.backends[0].render_worker_profiles.selected.clone()
    };

    assert_eq!(selected(), None);
    let first_request = submit_frame(&client, 1);
    let mut placed = false;
    while !placed {
        match next_request_event(&client, first_request) {
            EventKind::Presented { frame_id: 1, .. } => placed = true,
            EventKind::Error { reason, detail, .. } => {
                panic!("unexpected submission error: {reason:?} {detail:?}")
            }
            _ => continue,
        }
    }
    let xr24_selected = selected().expect("first admitted profile is selected");
    assert_eq!(
        xr24_selected,
        format!("software-profile-{:08x}-0-1", FOURCC_XR24)
    );

    let second_request = submit_frame_with_descriptor(&client, 2, descriptor_for(FOURCC_AR24));
    let mut placed = false;
    while !placed {
        match next_request_event(&client, second_request) {
            EventKind::Presented { frame_id: 2, .. } => placed = true,
            EventKind::Error { reason, detail, .. } => {
                panic!("unexpected submission error: {reason:?} {detail:?}")
            }
            _ => continue,
        }
    }
    let ar24_selected = selected().expect("second admitted profile is selected");
    assert_eq!(
        ar24_selected,
        format!("software-profile-{:08x}-0-1", FOURCC_AR24)
    );
    assert_ne!(xr24_selected, ar24_selected);
}

struct AllowSystemControlRole;

impl ControlRoleProof for AllowSystemControlRole {
    fn verify(&self, _peer: &ControlPeer) -> RoleCheck {
        RoleCheck::Allowed(SYSTEM_CONTROL_ROLE.to_string())
    }
}

fn supervisor_control(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write supervisor request");
    read_response(stream)
        .expect("read supervisor response")
        .expect("supervisor response")
}

#[test]
fn supervisor_capability_snapshot_aggregates_all_seats_and_matches_support_report() {
    let base = tempfile::tempdir().expect("temp dir");
    let root1 = base.path().join("seat1");
    let root2 = base.path().join("seat2");
    std::fs::create_dir_all(&root1).expect("seat1 dir");
    std::fs::create_dir_all(&root2).expect("seat2 dir");
    let fixture1 = software_fixture(&root1);
    let fixture2 = software_fixture(&root2);
    write_software_profiles_formats(&fixture1, &fixture1.device.control_domain(), &[FOURCC_XR24]);
    write_software_profiles_formats(
        &fixture2,
        &fixture2.device.control_domain(),
        &[FOURCC_XR24, FOURCC_AR24],
    );

    let runtime1 =
        managed_software_runtime_for_seat(&root1, 1, "seat-1", fixture1.provider.clone());
    let runtime2 =
        managed_software_runtime_for_seat(&root2, 2, "seat-2", fixture2.provider.clone());
    for (runtime, fixture, domains) in [
        (&runtime1, &fixture1, &[1u64][..]),
        (&runtime2, &fixture2, &[1u64, 2][..]),
    ] {
        let seat_id = runtime.seat_id();
        let plane = runtime.render_plane().expect("managed render plane");
        plane.lock().expect("render plane").set_now_ns(1_000);
        let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        for (index, domain) in domains.iter().copied().enumerate() {
            plane
                .lock()
                .expect("render plane")
                .login_domain(domain, seat_id);
            engine
                .grant_login(LoginGrant {
                    login_instance: index as u64 + 1,
                    login_generation: 1,
                    domain,
                    seat: seat_id,
                    uid: getuid().as_raw(),
                    authorized_outputs: None,
                })
                .expect("grant session");
        }
    }

    let public = base.path().join("public-control.sock");
    let mut supervisor = SeatSupervisor::new(public.clone(), getuid().as_raw());
    supervisor.set_control_roles(Arc::new(AllowSystemControlRole));
    supervisor.add(runtime1);
    supervisor.add(runtime2);
    supervisor.start_public_control().expect("public control");

    let mut stream = UnixStream::connect(&public).expect("public control connect");
    let report = match supervisor_control(&mut stream, ControlRequest::SupportInfo) {
        ControlResponse::Support { json } => {
            serde_json::from_str::<serde_json::Value>(&json).expect("support report json")
        }
        other => panic!("expected supervisor support report, got {other:?}"),
    };
    let embedded = &report["capability_snapshot"];
    assert_eq!(embedded["seat_count"], 2);
    assert_eq!(embedded["managed_sessions"], 3);
    let seats = embedded["seats"].as_array().expect("seats").clone();
    assert_eq!(seats.len(), 2);
    assert_eq!(seats[0]["system_seat"], "seat-1");
    assert_eq!(seats[0]["managed_session_count"], 1);
    assert_eq!(seats[0]["current_generation"], "seat-1-gen-1");
    assert_eq!(seats[1]["system_seat"], "seat-2");
    assert_eq!(seats[1]["managed_session_count"], 2);
    assert_eq!(seats[1]["current_generation"], "seat-2-gen-1");
    let backends = embedded["backends"].as_array().expect("backends").clone();
    assert_eq!(backends.len(), 3);
    let backend_ids: BTreeSet<_> = backends
        .iter()
        .map(|backend| backend["backend_id"].as_str().expect("backend id"))
        .collect();
    assert_eq!(backend_ids.len(), 3);
    assert_eq!(backends[0]["outputs"][0]["system_seat"], "seat-1");
    assert_eq!(backends[1]["outputs"][0]["system_seat"], "seat-2");
    assert_eq!(backends[2]["outputs"][0]["system_seat"], "seat-2");
    assert_eq!(backends[0]["render_worker_profiles"]["count"], 1);
    assert_eq!(backends[1]["render_worker_profiles"]["count"], 2);
    assert_eq!(backends[2]["render_worker_profiles"]["count"], 2);
    assert_eq!(embedded["errors"], serde_json::json!([]));

    let snapshot = match supervisor_control(&mut stream, ControlRequest::GetCapabilitySnapshot) {
        ControlResponse::CapabilitySnapshot { json } => {
            serde_json::from_str::<serde_json::Value>(&json).expect("snapshot json")
        }
        other => panic!("expected supervisor snapshot, got {other:?}"),
    };
    assert_eq!(snapshot["seat_count"], embedded["seat_count"]);
    assert_eq!(snapshot["managed_sessions"], embedded["managed_sessions"]);
    assert_eq!(snapshot["seats"], embedded["seats"]);
    assert_eq!(snapshot["backends"], embedded["backends"]);
    assert_eq!(snapshot["errors"], embedded["errors"]);

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_seatloom-support"))
        .arg("--control-socket")
        .arg(&public)
        .arg("--json")
        .output()
        .expect("run seatloom-support --json");
    assert!(output.status.success(), "{:?}", output);
    let cli: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("supervisor cli json");
    assert_eq!(cli["capability_snapshot"]["seat_count"], 2);
    assert_eq!(cli["capability_snapshot"]["managed_sessions"], 3);
    assert_eq!(cli["capability_snapshot"]["seats"], embedded["seats"]);
    assert_eq!(cli["capability_snapshot"]["backends"], embedded["backends"]);

    supervisor.stop();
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
        let handle = runtime.engine();
        let engine = handle.lock().expect("engine");
        let snapshot = seatloomd::support_info::snapshot(&engine, Some(&plane), "seat-1");
        assert!(snapshot.validate().is_ok(), "{:?}", snapshot.validate());
        assert_eq!(snapshot.backends.len(), 1);
        let backend = &snapshot.backends[0];
        assert_eq!(backend.kind, "gpu");
        assert_ne!(backend.proof.status, "verified");
        assert_eq!(backend.proof.failure_stage.as_deref(), Some("worker"));
        assert_eq!(backend.render_worker_profiles.selected, None);
        assert_eq!(snapshot.errors.len(), 1);
        assert_eq!(
            snapshot.errors[0].stage.as_str(),
            backend.proof.failure_stage.as_deref().unwrap()
        );
        assert_eq!(
            snapshot.errors[0].backend_id.as_deref(),
            Some(backend.backend_id.as_str())
        );
        assert_eq!(
            snapshot.errors[0].code,
            if backend.proof.status == "unsupported" {
                "backend_unsupported"
            } else {
                "backend_unverified"
            }
        );
        assert_eq!(snapshot.errors[0].detail, None);

        let errors = serde_json::to_value(&snapshot).expect("snapshot json");
        assert_eq!(
            keys(&errors["errors"][0]),
            ["code", "stage", "backend_id", "detail"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
    }
}

fn keys(value: &serde_json::Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("object value")
        .keys()
        .cloned()
        .collect()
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
