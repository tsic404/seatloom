use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::getuid;
use seatloom_core::{
    HeadlessBackend, IssueRequest, LoginGrant, OutputConfig, SeatConfig, SystemClock, FOURCC_XR24,
};
use seatloom_protocol::{BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::display_manager::DisplayOutput;
use seatloomd::gpu_workers::RenderApi;
use seatloomd::managed_session::DeviceNode;
use seatloomd::multi_seat::{SeatRuntime, SeatSpec};
use seatloomd::proc::{process_start_time, process_uid};
use seatloomd::render_plane::RenderDeviceProvider;
use seatloomd::render_workers::{ManagedRenderDeviceProvider, ManagedRenderWorkerConfig};
use seatloomd::vt::VtProof;

const WIDTH: u32 = 320;
const HEIGHT: u32 = 240;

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

fn submit_frame(client: &Client, frame_id: u64, fill: u8) -> u64 {
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|o| o.alias == "primary")
        .expect("primary output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(WIDTH * 4) * u64::from(HEIGHT))
        .expect("size");
    let mut bytes = vec![fill; (WIDTH * HEIGHT * 4) as usize];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = fill.wrapping_add((index & 0x3f) as u8);
    }
    use std::io::{Seek, SeekFrom, Write};
    let mut file = file;
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&bytes).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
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

#[test]
#[ignore = "requires a QEMU guest with only card0 and SEATLOOM_RENDERER_BIN"]
fn qemu_card0_managed_cold_start_publishes_software_snapshot_and_presents_product() {
    let uevent =
        std::fs::read_to_string("/sys/class/drm/card0/device/uevent").expect("card0 uevent");
    let pci = uevent
        .lines()
        .find(|line| line.starts_with("PCI_ID="))
        .expect("pci id");
    assert_eq!(pci, "PCI_ID=1234:1111", "QEMU std VGA device expected");
    let mut dri: Vec<String> = std::fs::read_dir("/dev/dri")
        .expect("dri dir")
        .filter_map(|entry| {
            entry
                .ok()
                .map(|e| e.file_name().to_string_lossy().into_owned())
        })
        .collect();
    dri.sort();
    assert_eq!(
        dri,
        vec!["by-path", "card0"],
        "only card0 is expected on this guest"
    );
    let device =
        DeviceNode::from_card_path(Path::new("/dev/dri/card0")).expect("card0 device node");
    let dir = tempfile::tempdir().expect("temp dir");
    let profile_file = dir.path().join("render-profiles.json");
    let body = serde_json::json!({
        "schema_version": 1,
        "profiles": [{
            "device_identity": device.control_domain(),
            "api": "software",
            "fourcc": FOURCC_XR24,
            "modifier": 0,
            "sync": 1,
            "profile_version": 1,
            "evidence_digest": "qemu-card0-software-evidence",
            "validated_at_ns": 1,
            "submit_reserve_ns": 1_000_000,
            "verified_cost_bound_ns": 1_000_000,
            "target_ns": 10_000_000,
            "max_queue_depth": 4,
        }]
    });
    std::fs::write(&profile_file, body.to_string()).expect("profile file");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&profile_file, std::fs::Permissions::from_mode(0o600))
        .expect("profile mode");
    let renderer = PathBuf::from(
        std::env::var("SEATLOOM_RENDERER_BIN")
            .expect("SEATLOOM_RENDERER_BIN must point at seatloom-renderer"),
    );
    let provider = Arc::new(ManagedRenderDeviceProvider::with_worker(
        ManagedRenderWorkerConfig {
            executable: renderer.clone(),
            profiles: profile_file.clone(),
            sysfs_root: PathBuf::from("/sys"),
            service_uid: None,
            probe_timeout: Duration::from_secs(5),
        },
    ));
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.full_system_composition = true;
    let uid = getuid().as_raw();
    let runtime = SeatRuntime::start_managed(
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
        dir.path().join("producer.sock"),
        dir.path().join("control.sock"),
        uid,
        true,
        None,
        false,
        Some(Arc::new(VtProof::new(true))),
        Some("card0".to_string()),
        None,
        None,
        provider.clone() as Arc<dyn RenderDeviceProvider>,
    )
    .expect("managed seat runtime");
    let plane = runtime.render_plane().expect("managed render plane");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.set_now_ns(1_000);
    }
    let configure = runtime.configure_managed_render_device(&device, &[1]);
    {
        let mut plane = plane.lock().expect("render plane");
        plane.login_domain(1, 1);
    }
    let client = connect_producer(&runtime);
    let outputs = client.outputs().expect("outputs");
    let primary = outputs
        .outputs
        .iter()
        .find(|o| o.alias == "primary")
        .unwrap();
    let caps = client
        .capabilities(primary.output_id, primary.output_generation)
        .expect("capabilities");
    let (generation, proofs, profile_count, ready_workers) = {
        let plane = plane.lock().expect("render plane");
        (
            plane.software_worker_generation(1),
            plane.software_proof().cloned(),
            plane.profile_count(),
            plane.ready_worker_generations(),
        )
    };
    println!(
        "QEMU_DEVICE pci={pci} dri={dri:?} identity={}",
        device.control_domain()
    );
    println!(
        "QEMU_CONFIGURE result={configure:?} renderer={} profile={}",
        renderer.display(),
        profile_file.display()
    );
    println!(
        "QEMU_COLD_START_SNAPSHOT capabilities={:?} capability_generation={} software_worker_generation={:?} ready_hardware_workers={:?} profile_count={} software_proof={:?}",
        caps.capabilities,
        caps.capability_generation,
        generation,
        ready_workers,
        profile_count,
        proofs
    );
    assert!(
        generation.is_some(),
        "software generation was not published"
    );
    assert!(
        proofs
            .as_ref()
            .is_some_and(|proof| proof.api == RenderApi::Software
                && proof.fence_proven
                && proof.acquire_proven
                && proof.release_proven
                && !proof.formats.is_empty()
                && !proof.sync_types.is_empty()),
        "software proof missing"
    );
    assert_eq!(profile_count, 1);
    let request = submit_frame(&client, 1, 7);
    let mut accepted = false;
    let presented = loop {
        match client
            .next_event(Some(Duration::from_secs(5)))
            .expect("submission event")
        {
            event if event.request_id == request => match event.kind {
                EventKind::Accepted { frame_id: 1, .. } => accepted = true,
                EventKind::Presented { frame_id: 1, .. } => break true,
                EventKind::Error { reason, detail, .. } => {
                    panic!("rejected: {reason:?} {detail:?}")
                }
                _ => {}
            },
            _ => {}
        }
    };
    let (tickets, presented_count, queue_open) = {
        let plane = plane.lock().expect("render plane");
        (
            plane.read_tickets(),
            plane.presented_count(),
            plane.queue_input_open(1),
        )
    };
    let consumed = {
        let guard = runtime.engine();
        let engine = guard.lock().expect("engine");
        engine.last_consumed_product_checksum()
    };
    println!(
        "QEMU_PRESENT accepted={accepted} presented={presented} consumed_checksum={consumed:?} tickets={} presented_count={presented_count} queue_input_open={queue_open}",
        tickets
            .iter()
            .map(|ticket| format!("{:?}:{:?}", ticket.kind, ticket.settle_event))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(accepted && presented);
    assert!(
        consumed.is_some(),
        "terminal did not consume the worker product"
    );
    assert_eq!(presented_count, 1);
    assert!(queue_open);
}
