use std::os::fd::AsFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process;
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::getuid;
use seatloom_core::{
    HeadlessBackend, IssueRequest, LoginGrant, OutputConfig, SeatConfig, SystemClock, FOURCC_XR24,
};
use seatloom_protocol::{BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::display_manager::{DisplayManagerConfig, DisplayOutput};
use seatloomd::frame_scheduling::{ReaderKind, TicketEvent};
use seatloomd::managed_session::DeviceNode;
use seatloomd::multi_seat::{SeatDisplayDeps, SeatRuntime, SeatSpec};
use seatloomd::proc::{process_start_time, process_uid};
use seatloomd::render_plane::RenderDeviceProvider;
use seatloomd::render_workers::{ManagedRenderDeviceProvider, ManagedRenderWorkerConfig};
use seatloomd::vt::VtProof;

const WIDTH: u32 = 320;
const HEIGHT: u32 = 240;

fn managed_runtime(
    dir: &std::path::Path,
    with_display: bool,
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
            outputs: vec![OutputConfig::standard("primary", WIDTH, HEIGHT)],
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
         printf '{{\"gpu_generation\":%s,\"worker_generation\":%s,\"proofs\":[{{\"api\":\"vulkan\",\"fence_proven\":true,\"formats\":[{{\"fourcc\":{fourcc},\"modifier\":0}}],\"sync_types\":[1],\"max_width\":4096,\"max_height\":4096,\"effects\":[]}}],\"software\":null}}\\n' \"$gpu\" \"$worker\"\n\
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

fn submit_frame(client: &Client, frame_id: u64) -> u64 {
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
