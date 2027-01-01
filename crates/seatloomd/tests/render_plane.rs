use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::Duration;

use nix::unistd::getuid;
use seatloom_core::{
    BackendDecision, BackendFrame, Clock, FlipEvidence, HeadlessBackend, IssueRequest, LoginGrant,
    OutputConfig, PresentationBackend, PresentationPath, SeatConfig, SystemClock, TrustedLayerKind,
    FOURCC_XR24,
};
use seatloom_protocol::{
    encode_record, parse_record, ActivateProducer, BufferDescriptor, DiscardReason,
    GetCapabilities, Header, Hello, Message, PlaneDesc, Reason, Rect, SubmitBuffer, VersionRange,
};
use seatloom_sdk::transport::SeqPacket;
use seatloom_sdk::{Client, ConnectOptions, EventKind};
use seatloomd::backend_manager::{BackendState, CapabilityState};
use seatloomd::control::{ControlRequest, ControlResponse, SeatTarget};
use seatloomd::display_manager::{DisplayCommand, DisplayManagerConfig, DisplayOutput};
use seatloomd::effect::AuthorityKind;
use seatloomd::frame_scheduling::{ReaderKind, TicketEvent};
use seatloomd::gpu_workers::{GpuId, RenderApi, RenderNode};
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

fn managed_composition_runtime(
    dir: &std::path::Path,
    with_display: bool,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.direct_scanout = false;
    output.full_system_composition = true;
    managed_runtime_with_output(dir, with_display, output, provider)
}

fn managed_software_runtime(
    dir: &std::path::Path,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.direct_scanout = false;
    output.full_system_composition = true;
    managed_runtime_with_output(dir, false, output, provider)
}

fn managed_two_output_composition_runtime(
    dir: &std::path::Path,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    managed_two_output_runtime(dir, provider, false)
}

fn managed_two_output_runtime(
    dir: &std::path::Path,
    provider: Arc<dyn RenderDeviceProvider>,
    with_display: bool,
) -> SeatRuntime {
    let uid = getuid().as_raw();
    let mut primary = OutputConfig::standard("primary", WIDTH, HEIGHT);
    primary.direct_scanout = false;
    primary.full_system_composition = true;
    let mut secondary = OutputConfig::standard("secondary", WIDTH, HEIGHT);
    secondary.direct_scanout = false;
    secondary.full_system_composition = true;
    SeatRuntime::start_managed(
        SeatSpec {
            seat_id: 1,
            name: "primary".to_string(),
        },
        SeatConfig {
            seat_id: 1,
            outputs: vec![primary, secondary],
        },
        vec![
            DisplayOutput {
                output_id: 1,
                width: WIDTH,
                height: HEIGHT,
            },
            DisplayOutput {
                output_id: 2,
                width: WIDTH,
                height: HEIGHT,
            },
        ],
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        dir.join("producer.sock"),
        dir.join("control.sock"),
        uid,
        true,
        with_display.then(|| {
            (
                DisplayManagerConfig {
                    input_available: false,
                    ..DisplayManagerConfig::default()
                },
                None,
                None,
                false,
            )
        }),
        false,
        Some(Arc::new(VtProof::new(true))),
        Some("card0".to_string()),
        None,
        None,
        provider,
    )
    .expect("managed two-output seat runtime")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedPresent {
    path: PresentationPath,
    width: u32,
    height: u32,
    fourcc: u32,
    bytes: Vec<u8>,
}

struct RecordingBackend {
    clock: Arc<SystemClock>,
    next_output_frame_id: u64,
    recorded: Arc<std::sync::Mutex<Vec<RecordedPresent>>>,
    reject_direct_import: bool,
}

impl RecordingBackend {
    fn new(recorded: Arc<std::sync::Mutex<Vec<RecordedPresent>>>) -> Self {
        RecordingBackend {
            clock: Arc::new(SystemClock),
            next_output_frame_id: 1,
            recorded,
            reject_direct_import: false,
        }
    }

    fn rejecting_direct_import(recorded: Arc<std::sync::Mutex<Vec<RecordedPresent>>>) -> Self {
        RecordingBackend {
            reject_direct_import: true,
            ..RecordingBackend::new(recorded)
        }
    }
}

impl PresentationBackend for RecordingBackend {
    fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
        if self.reject_direct_import && frame.path == PresentationPath::DirectScanout {
            return BackendDecision::Rejected(Reason::Unsupported);
        }
        let mut bytes = Vec::new();
        if let Some(fd) = storage.first() {
            let mut buffer = vec![0u8; (frame.width as usize) * (frame.height as usize) * 4];
            // SAFETY: buffer is valid for its length and fd is borrowed for the call.
            let count = unsafe {
                nix::libc::pread(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0)
            };
            if count > 0 {
                buffer.truncate(count as usize);
                bytes = buffer;
            }
        }
        self.recorded
            .lock()
            .expect("recorded frames")
            .push(RecordedPresent {
                path: frame.path,
                width: frame.width,
                height: frame.height,
                fourcc: frame.descriptor.fourcc,
                bytes,
            });
        let output_frame_id = self.next_output_frame_id;
        self.next_output_frame_id += 1;
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id,
            monotonic_time_ns: self.clock.mono_ns(),
            scanout_complete: true,
            copy_complete: true,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }

    fn label(&self) -> &'static str {
        "recording"
    }
}

fn recording_runtime(
    dir: &std::path::Path,
    output: OutputConfig,
    provider: Arc<dyn RenderDeviceProvider>,
    recorded: Arc<std::sync::Mutex<Vec<RecordedPresent>>>,
    reject_direct_import: bool,
) -> SeatRuntime {
    let backend = if reject_direct_import {
        RecordingBackend::rejecting_direct_import(recorded)
    } else {
        RecordingBackend::new(recorded)
    };
    managed_runtime_with_backend(dir, false, output, provider, Box::new(backend))
}

fn managed_runtime_with_output(
    dir: &std::path::Path,
    with_display: bool,
    output: OutputConfig,
    provider: Arc<dyn RenderDeviceProvider>,
) -> SeatRuntime {
    managed_runtime_with_backend(
        dir,
        with_display,
        output,
        provider,
        Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
    )
}

fn managed_runtime_with_backend(
    dir: &std::path::Path,
    with_display: bool,
    output: OutputConfig,
    provider: Arc<dyn RenderDeviceProvider>,
    backend: Box<dyn PresentationBackend>,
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
        backend,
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
    pid_file: std::path::PathBuf,
    tickets_file: std::path::PathBuf,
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
        "#!/usr/bin/env python3\n\
         import array, json, os, select, socket, struct, sys, time\n\
         SEND_SOCK = socket.socket(fileno=1)\n\
         MODE_PATH = {mode:?}\n\
         REQUESTS_PATH = {requests:?}\n\
         STOP_PATH = {stop:?}\n\
         EXITED_PATH = {exited:?}\n\
         FOURCC = {fourcc}\n\
         try:\n\
         \x20   mode = open(MODE_PATH).read().strip()\n\
         except OSError:\n\
         \x20   mode = 'absent'\n\
         if mode == 'absent':\n\
         \x20   sys.exit(1)\n\
         REQUEST_KEYS = ['api_version', 'driver_version', 'egl_platform_base', 'gbm_platform', 'surfaceless', 'dma_buf_import', 'dma_buf_export', 'native_fence_sync_file', 'timeline', 'color_conversion', 'plane_constraints']\n\
         def recv_frame():\n\
         \x20   data = os.read(0, 4 * 1024 * 1024)\n\
         \x20   if len(data) < 8:\n\
         \x20       return None, None\n\
         \x20   length, _schema, kind = struct.unpack('<IHH', data[:8])\n\
         \x20   return kind, json.loads(data[8:8 + length])\n\
         def send_frame(kind, obj):\n\
         \x20   payload = json.dumps(obj).encode()\n\
         \x20   os.write(1, struct.pack('<IHH', len(payload), 1, kind) + payload)\n\
         def send_frame_fd(kind, obj, fd):\n\
         \x20   payload = json.dumps(obj).encode()\n\
         \x20   frame = struct.pack('<IHH', len(payload), 1, kind) + payload\n\
         \x20   SEND_SOCK.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])\n\
         def send_receipt_with_product(ticket, receipt):\n\
         \x20   image = next(r for r in ticket['inputs'] if r.get('kind') == 'image')\n\
         \x20   plane = image['planes'][0]\n\
         \x20   width, height = image['width'], image['height']\n\
         \x20   offset, stride, modifier = plane['offset'], plane['stride'], plane['modifier']\n\
         \x20   rows = [bytes([((y % 251) + 1)]) * (width * 4) for y in range(height)]\n\
         \x20   checksum = 0xcbf29ce484222325\n\
         \x20   for row in rows:\n\
         \x20       for byte in row:\n\
         \x20           checksum = ((checksum ^ byte) * 0x100000001b3) & 0xffffffffffffffff\n\
         \x20   fd = os.memfd_create('product', os.MFD_CLOEXEC)\n\
         \x20   data = bytearray(offset + stride * height)\n\
         \x20   for y, row in enumerate(rows):\n\
         \x20       start = offset + y * stride\n\
         \x20       data[start:start + width * 4] = row\n\
         \x20   os.pwrite(fd, bytes(data), 0)\n\
         \x20   positions = []\n\
         \x20   for pos in [(0, 0), (width - 1, 0), (0, height - 1), (width - 1, height - 1), (width // 2, height // 2)]:\n\
         \x20       if pos not in positions:\n\
         \x20           positions.append(pos)\n\
         \x20   receipt['product'] = {{'width': width, 'height': height, 'fourcc': image['fourcc'], 'modifier': modifier, 'plane_count': 1, 'planes': [{{'order': 0, 'fd_index': 0, 'offset': offset, 'stride': stride, 'modifier': modifier}}], 'checksum': checksum, 'sample_positions': [[x, y] for x, y in positions], 'sample_rgba': [[1, 2, 3, 255] for _ in positions]}}\n\
         \x20   send_frame_fd(4, receipt, fd)\n\
         \x20   os.close(fd)\n\
         kind, request = recv_frame()\n\
         if kind != 1:\n\
         \x20   sys.exit(2)\n\
         binding = dict(request['binding'])\n\
         with open(REQUESTS_PATH, 'a') as handle:\n\
         \x20   handle.write('%d %d\\n' % (binding['gpu_generation'], binding['worker_generation']))\n\
         if mode == 'stale-gpu':\n\
         \x20   binding['gpu_generation'] = max(0, binding['gpu_generation'] - 1)\n\
         if mode == 'stale-worker':\n\
         \x20   binding['worker_generation'] = max(0, binding['worker_generation'] - 1)\n\
         formats = [] if mode == 'empty-formats' else [{{'fourcc': FOURCC, 'modifier': 0}}]\n\
         proof = {{'api': 'vulkan', 'fence_proven': True, 'acquire_proven': True, 'release_proven': True, 'formats': formats, 'sync_types': [1], 'max_width': 4096, 'max_height': 4096, 'effects': []}}\n\
         keys = ['api_version', 'driver_version', 'egl_platform_base', 'gbm_platform', 'surfaceless', 'dma_buf_import', 'dma_buf_export', 'native_fence_sync_file', 'timeline', 'color_conversion', 'plane_constraints']\n\
         items = []\n\
         for output in request['outputs']:\n\
         \x20   for fmt in formats:\n\
         \x20       combination = {{'api': 'vulkan', 'gpu_generation': binding['gpu_generation'], 'api_instance_generation': binding['api_instance_generation'], 'fourcc': fmt['fourcc'], 'modifier': fmt['modifier'], 'direction': 'import', 'sync_type': 1, 'output': output, 'plane_constraint': 'full_composition'}}\n\
         \x20       for key in keys:\n\
         \x20           items.append({{'key': key, 'api': 'vulkan', 'combination': combination, 'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe'}})\n\
         \x20       items.append({{'key': 'format:%08x:%016x' % (fmt['fourcc'], fmt['modifier']), 'api': 'vulkan', 'combination': combination, 'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe'}})\n\
         response = {{'request_id': request['request_id'], 'gpu': request['gpu'], 'binding': binding, 'proofs': [proof], 'software': None, 'items': items, 'retained_objects': [], 'rebuild_notice': None, 'declared_fd_count': 0}}\n\
         send_frame(2, response)\n\
         while not os.path.exists(STOP_PATH):\n\
         \x20   ready, _, _ = select.select([0], [], [], 0.01)\n\
         \x20   if not ready:\n\
         \x20       continue\n\
         \x20   kind, ticket = recv_frame()\n\
         \x20   if kind is None:\n\
         \x20       break\n\
         \x20   if kind != 3:\n\
         \x20       continue\n\
         \x20   now = time.monotonic_ns()\n\
         \x20   if ticket['selected_api'] != 'vulkan' or ticket['declared_fd_count'] < 1:\n\
         \x20       send_frame(4, {{'task_id': ticket['task_id'], 'binding': ticket['binding'], 'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'], 'actual_api': ticket['selected_api'], 'actual_device': 'worker', 'actual_queue': 'none', 'started_ns': now, 'ended_ns': now, 'node_results': [], 'budget_consumed': {{'reserved_execution_ns': 0, 'memory_bytes': 0, 'queue_count': 0, 'object_count': 0, 'sync_wait_limit_ns': 0}}, 'sync_proof': {{'acquired': False, 'released': False, 'kind': 'none', 'evidence': ''}}, 'settlements': [], 'rejection': {{'stage': 'transfer', 'reason_key': 'unsupported_ticket'}}, 'software': None}})\n\
         \x20       continue\n\
         \x20   node_results = [{{'node_id': node['node_id'], 'outcome': 'completed', 'detail': 'fixture executed'}} for node in ticket['plan_nodes']]\n\
         \x20   settlements = [{{'reader_ticket': resource['reader_ticket'], 'settled': True, 'evidence': 'fixture released the resource'}} for resource in ticket['inputs'] if resource.get('kind') == 'image']\n\
         \x20   receipt = {{'task_id': ticket['task_id'], 'binding': ticket['binding'], 'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'], 'actual_api': ticket['selected_api'], 'actual_device': 'renderD128', 'actual_queue': 'egl_worker_0', 'started_ns': now, 'ended_ns': max(now, time.monotonic_ns()), 'node_results': node_results, 'budget_consumed': {{'reserved_execution_ns': 1, 'memory_bytes': 1, 'queue_count': 1, 'object_count': 1, 'sync_wait_limit_ns': 1}}, 'sync_proof': {{'acquired': True, 'released': True, 'kind': 'sync_file', 'evidence': 'fixture waited for the acquire fence and released the resource'}}, 'settlements': settlements, 'rejection': None, 'software': None}}\n\
         \x20   send_receipt_with_product(ticket, receipt)\n\
         open(EXITED_PATH, 'w').close()\n",
        mode = mode_file.display().to_string(),
        stop = stop_file.display().to_string(),
        exited = exited_file.display().to_string(),
        requests = requests_file.display().to_string(),
        fourcc = FOURCC_XR24,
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
        pid_file: root.join("worker-pid"),
        tickets_file: root.join("worker-tickets"),
    }
}

fn scripted_device_fixture(root: &std::path::Path, mode: &str) -> DeviceFixture {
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
    let pid_file = root.join("worker-pid");
    let tickets_file = root.join("worker-tickets");
    let executable = root.join("render-worker-scripted");
    let script = r#"#!/usr/bin/env python3
import array, json, os, select, socket, struct, sys, time
MODE = "__MODE__"
REQUESTS_PATH = "__REQUESTS__"
TICKETS_PATH = "__TICKETS__"
PID_PATH = "__PID__"
STOP_PATH = "__STOP__"
EXITED_PATH = "__EXITED__"
FOURCC = __FOURCC__
OTHER_FOURCC = 0x34325241
KEYS = ['api_version', 'driver_version', 'egl_platform_base', 'gbm_platform', 'surfaceless', 'dma_buf_import', 'dma_buf_export', 'native_fence_sync_file', 'timeline', 'color_conversion', 'plane_constraints']
open(PID_PATH, 'w').write(str(os.getpid()))
def recv_frame():
    data = os.read(0, 4 * 1024 * 1024)
    if len(data) < 8:
        return None, None
    length, _schema, kind = struct.unpack('<IHH', data[:8])
    return kind, json.loads(data[8:8 + length])
def send_frame(kind, obj):
    payload = json.dumps(obj).encode()
    os.write(1, struct.pack('<IHH', len(payload), 1, kind) + payload)
def send_frame_fd(kind, obj, fd):
    payload = json.dumps(obj).encode()
    frame = struct.pack('<IHH', len(payload), 1, kind) + payload
    sock = socket.socket(fileno=1)
    try:
        sock.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
    finally:
        sock.detach()
def send_receipt_with_product(ticket, receipt):
    image = next(r for r in ticket['inputs'] if r.get('kind') == 'image')
    plane = image['planes'][0]
    width, height = image['width'], image['height']
    offset, stride, modifier = plane['offset'], plane['stride'], plane['modifier']
    if MODE == 'asymmetric-product':
        red = bytes([0, 0, 255, 255])
        blue = bytes([255, 0, 0, 255])
        rows = [red * (width // 2) + blue * (width - width // 2) for _ in range(height)]
    else:
        rows = [bytes([((y % 251) + 1)]) * (width * 4) for y in range(height)]
    checksum = 0xcbf29ce484222325
    for row in rows:
        for byte in row:
            checksum = ((checksum ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    fd = os.memfd_create('product', os.MFD_CLOEXEC)
    data = bytearray(offset + stride * height)
    for y, row in enumerate(rows):
        start = offset + y * stride
        data[start:start + width * 4] = row
    os.pwrite(fd, bytes(data), 0)
    positions = []
    for pos in [(0, 0), (width - 1, 0), (0, height - 1), (width - 1, height - 1), (width // 2, height // 2)]:
        if pos not in positions:
            positions.append(pos)
    receipt['product'] = {
        'width': width, 'height': height, 'fourcc': image['fourcc'], 'modifier': modifier,
        'plane_count': 1,
        'planes': [{'order': 0, 'fd_index': 0, 'offset': offset, 'stride': stride, 'modifier': modifier}],
        'checksum': checksum,
        'sample_positions': [[x, y] for x, y in positions],
        'sample_rgba': [[1, 2, 3, 255] for _ in positions],
    }
    send_frame_fd(4, receipt, fd)
    os.close(fd)
def build_items(request, binding, apis):
    if MODE == 'one-format-fails':
        items = []
        for api in apis:
            for output in request['outputs']:
                for fourcc in (FOURCC, OTHER_FOURCC):
                    combination = {'api': api, 'gpu_generation': binding['gpu_generation'], 'api_instance_generation': binding['api_instance_generation'], 'fourcc': fourcc, 'modifier': 0, 'direction': 'import', 'sync_type': 1, 'output': output, 'plane_constraint': 'full_composition'}
                    target = dict(combination)
                    for key in KEYS:
                        if fourcc == OTHER_FOURCC and key == 'color_conversion':
                            continue
                        items.append({'key': key, 'api': api, 'combination': target, 'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe'})
                    items.append({'key': 'format:%08x:%016x' % (fourcc, 0), 'api': api, 'combination': target, 'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe'})
        return items
    items = []
    for api in apis:
        for output in request['outputs']:
            combination = {'api': api, 'gpu_generation': binding['gpu_generation'], 'api_instance_generation': binding['api_instance_generation'], 'fourcc': FOURCC, 'modifier': 0, 'direction': 'import', 'sync_type': 1, 'output': output, 'plane_constraint': 'full_composition'}
            target = dict(combination)
            if MODE == 'wrong-combination':
                target['direction'] = 'export'
            for key in KEYS:
                if MODE == 'missing-item' and key == 'color_conversion':
                    continue
                items.append({'key': key, 'api': api, 'combination': target, 'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe'})
            if MODE != 'wrong-combination':
                items.append({'key': 'format:%08x:%016x' % (FOURCC, 0), 'api': api, 'combination': target, 'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe'})
            if MODE == 'output-conflict' and output == 2:
                items.append({'key': 'output_reachability', 'api': api, 'combination': target, 'result': 'verified', 'observed': 'worker-claimed-output', 'evidence_source': 'worker_probe'})
            if MODE == 'conflicting-items':
                items.append({'key': 'color_conversion', 'api': api, 'combination': target, 'result': 'verified', 'observed': 'conflicting-observation', 'evidence_source': 'worker_probe'})
    return items
proofs = [{'api': 'vulkan', 'fence_proven': True, 'acquire_proven': True, 'release_proven': True, 'formats': [{'fourcc': FOURCC, 'modifier': 0}] + ([{'fourcc': OTHER_FOURCC, 'modifier': 0}] if MODE == 'one-format-fails' else []), 'sync_types': [1], 'max_width': 4096, 'max_height': 4096, 'effects': []}]
if MODE == 'gl-fallback':
    proofs.append({'api': 'gl', 'fence_proven': True, 'acquire_proven': True, 'release_proven': True, 'formats': [{'fourcc': FOURCC, 'modifier': 0}], 'sync_types': [1], 'max_width': 4096, 'max_height': 4096, 'effects': []})
items_apis = ['gl'] if MODE == 'gl-fallback' else ['vulkan']
expected_api = 'gl' if MODE == 'gl-fallback' else 'vulkan'
rebuilt = MODE in ('rebuild-once', 'rebuild-unschedulable-once', 'rebuild-once-slow-reprobe', 'two-gpu-retire') and os.path.exists(TICKETS_PATH + '.rebuilt')
worker_gpu = 0
probes = 0
while not os.path.exists(STOP_PATH):
    ready, _, _ = select.select([0], [], [], 0.01)
    if not ready:
        continue
    kind, message = recv_frame()
    if kind is None:
        break
    if kind == 1:
        request = message
        probes += 1
        worker_gpu = request.get('gpu') or 0
        binding = dict(request['binding'])
        with open(REQUESTS_PATH, 'a') as handle:
            handle.write('%d %d %d\n' % (binding['gpu_generation'], binding['worker_generation'], binding['api_instance_generation']))
        if (MODE == 'rebuild-once-slow-reprobe' and binding['api_instance_generation'] > 1) or (MODE == 'two-gpu-latch' and worker_gpu == 227 and os.path.exists(TICKETS_PATH + '.rebuilt')):
            open(TICKETS_PATH + '.probe-entered', 'w').close()
            while not os.path.exists(TICKETS_PATH + '.probe-release'):
                time.sleep(0.01)
        items = build_items(request, binding, items_apis)
        if MODE == 'rebuild-unschedulable-once' and probes > 1:
            items = [item for item in items if item['key'] != 'color_conversion']
        if MODE == 'two-gpu-retire' and worker_gpu == 227 and os.path.exists(TICKETS_PATH + '.rebuilt') and not os.path.exists(TICKETS_PATH + '.retire-failed-once'):
            open(TICKETS_PATH + '.retire-failed-once', 'w').close()
            items = [item for item in items if item['key'] != 'color_conversion']
        response = {'request_id': request['request_id'], 'gpu': request['gpu'], 'binding': binding, 'proofs': proofs, 'software': None, 'items': items, 'retained_objects': [], 'rebuild_notice': None, 'declared_fd_count': 0}
        send_frame(2, response)
        continue
    if kind != 3:
        continue
    ticket = message
    with open(TICKETS_PATH, 'a') as handle:
        handle.write('%s %d %d\n' % (ticket['selected_api'], ticket['task_id'], ticket['binding'].get('api_instance_generation', 0)))
    if MODE == 'slow-ticket':
        open(TICKETS_PATH + '.entered', 'w').close()
        while not os.path.exists(TICKETS_PATH + '.release'):
            time.sleep(0.01)
    if MODE == 'two-gpu-latch' and worker_gpu == 227 and rebuilt:
        open(TICKETS_PATH + '.entered', 'w').close()
        while not os.path.exists(TICKETS_PATH + '.release'):
            time.sleep(0.01)
    now = time.monotonic_ns()
    if (MODE in ('rebuild-once', 'wrong-notice', 'rebuild-unschedulable-once', 'rebuild-once-slow-reprobe') or (MODE in ('two-gpu-latch', 'two-gpu-retire') and worker_gpu == 227)) and not rebuilt:
        rebuilt = True
        open(TICKETS_PATH + '.rebuilt', 'w').close()
        previous = dict(ticket['binding'])
        if MODE == 'wrong-notice':
            previous['worker_generation'] = max(0, previous['worker_generation'] - 1)
            previous['api_instance_generation'] = 0
        send_frame(5, {'previous': previous, 'reason_key': 'api_instance_lost'})
        send_frame(4, {'task_id': ticket['task_id'], 'binding': ticket['binding'], 'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'], 'actual_api': ticket['selected_api'], 'actual_device': 'worker', 'actual_queue': 'none', 'started_ns': now, 'ended_ns': now, 'node_results': [], 'budget_consumed': {'reserved_execution_ns': 0, 'memory_bytes': 0, 'queue_count': 0, 'object_count': 0, 'sync_wait_limit_ns': 0}, 'sync_proof': {'acquired': False, 'released': False, 'kind': 'none', 'evidence': ''}, 'settlements': [], 'rejection': {'stage': 'binding', 'reason_key': 'api_instance_lost'}, 'software': None})
        continue
    if ticket['selected_api'] != expected_api or ticket['declared_fd_count'] < 1:
        send_frame(4, {'task_id': ticket['task_id'], 'binding': ticket['binding'], 'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'], 'actual_api': ticket['selected_api'], 'actual_device': 'worker', 'actual_queue': 'none', 'started_ns': now, 'ended_ns': now, 'node_results': [], 'budget_consumed': {'reserved_execution_ns': 0, 'memory_bytes': 0, 'queue_count': 0, 'object_count': 0, 'sync_wait_limit_ns': 0}, 'sync_proof': {'acquired': False, 'released': False, 'kind': 'none', 'evidence': ''}, 'settlements': [], 'rejection': {'stage': 'transfer', 'reason_key': 'unsupported_ticket'}, 'software': None})
        continue
    node_results = [{'node_id': node['node_id'], 'outcome': 'completed', 'detail': 'fixture executed'} for node in ticket['plan_nodes']]
    settlements = [{'reader_ticket': resource['reader_ticket'], 'settled': True, 'evidence': 'fixture released the resource'} for resource in ticket['inputs'] if resource.get('kind') == 'image']
    receipt = {'task_id': ticket['task_id'], 'binding': ticket['binding'], 'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'], 'actual_api': ticket['selected_api'], 'actual_device': 'renderD128', 'actual_queue': 'egl_worker_0', 'started_ns': now, 'ended_ns': max(now, time.monotonic_ns()), 'node_results': node_results, 'budget_consumed': {'reserved_execution_ns': 1, 'memory_bytes': 1, 'queue_count': 1, 'object_count': 1, 'sync_wait_limit_ns': 1}, 'sync_proof': {'acquired': True, 'released': True, 'kind': 'sync_file', 'evidence': 'fixture waited for the acquire fence and released the resource'}, 'settlements': settlements, 'rejection': None, 'software': None}
    send_receipt_with_product(ticket, receipt)
open(EXITED_PATH, 'w').close()
"#
    .replace("__MODE__", mode)
    .replace("__REQUESTS__", &requests_file.display().to_string())
    .replace("__TICKETS__", &tickets_file.display().to_string())
    .replace("__PID__", &pid_file.display().to_string())
    .replace("__STOP__", &stop_file.display().to_string())
    .replace("__EXITED__", &exited_file.display().to_string())
    .replace("__FOURCC__", &FOURCC_XR24.to_string());
    std::fs::write(&executable, script).expect("scripted worker script");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
        .expect("scripted worker executable mode");
    std::fs::write(&mode_file, mode).expect("scripted worker mode");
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
        pid_file,
        tickets_file,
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
    write_profiles_for_api(fixture, "vulkan");
}

fn write_profiles_for_api(fixture: &DeviceFixture, api: &str) {
    write_profiles_for_formats(fixture, api, &[FOURCC_XR24]);
}

fn write_profiles_for_formats(fixture: &DeviceFixture, api: &str, formats: &[u32]) {
    let profiles: Vec<serde_json::Value> = formats
        .iter()
        .map(|fourcc| {
            serde_json::json!({
                "device_identity": fixture.device.control_domain(),
                "api": api,
                "fourcc": fourcc,
                "modifier": 0,
                "sync": 1,
                "profile_version": 1,
                "evidence_digest": "controlled-test-proof",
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
    std::fs::write(&fixture.profile_file, body.to_string()).expect("profile file");
    std::fs::set_permissions(
        &fixture.profile_file,
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("profile mode");
}

fn write_profiles_for_devices(fixture: &DeviceFixture, api: &str, devices: &[&DeviceNode]) {
    let profiles: Vec<serde_json::Value> = devices
        .iter()
        .flat_map(|device| {
            [FOURCC_XR24].into_iter().map(move |fourcc| {
                serde_json::json!({
                    "device_identity": device.control_domain(),
                    "api": api,
                    "fourcc": fourcc,
                    "modifier": 0,
                    "sync": 1,
                    "profile_version": 1,
                    "evidence_digest": "controlled-test-proof",
                    "validated_at_ns": 1,
                    "submit_reserve_ns": 1_000_000,
                    "verified_cost_bound_ns": 1_000_000,
                    "target_ns": 10_000_000,
                    "max_queue_depth": 4,
                })
            })
        })
        .collect();
    let body = serde_json::json!({
        "schema_version": 1,
        "profiles": profiles,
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
    descriptor_for(FOURCC_XR24)
}

fn second_device(root: &std::path::Path) -> DeviceNode {
    let sysfs = root.join("sysfs");
    let parent = sysfs.join("devices/pci0000:00/0000:00:03.0");
    let render = sysfs.join("class/drm/renderD129");
    std::fs::create_dir_all(&parent).expect("second gpu parent");
    std::fs::create_dir_all(&render).expect("second render node");
    symlink(&parent, render.join("device")).expect("second render device link");
    let parent = std::fs::canonicalize(parent).expect("canonical second gpu parent");
    DeviceNode {
        major: 226,
        minor: 1,
        rdev: 227,
        gpu_parent: Some(parent),
        connectors: vec!["DP-2".to_string()],
    }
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
    connect_producer_for(runtime, 1, 1, None)
}

fn connect_producer_for(
    runtime: &SeatRuntime,
    domain: u64,
    login_instance: u64,
    authorized_outputs: Option<Vec<String>>,
) -> Client {
    let pid = process::id();
    let uid = process_uid(pid).unwrap_or_else(|| getuid().as_raw());
    let start_time = process_start_time(pid).expect("start time");
    let credential = {
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        engine
            .grant_login(LoginGrant {
                login_instance,
                login_generation: 1,
                domain,
                seat: 1,
                uid,
                authorized_outputs,
            })
            .expect("grant login");
        engine
            .issue_credential(IssueRequest {
                login_instance,
                login_generation: 1,
                process_pid: pid,
                process_start_time: start_time,
                role: 1,
                purpose: 1,
                domain,
                seat: 1,
            })
            .expect("credential")
    };
    Client::connect(ConnectOptions::new(runtime.producer_path(), credential))
        .expect("producer connects")
}

fn submit_frame(client: &Client, frame_id: u64) -> u64 {
    submit_frame_at_output_generation(client, frame_id, None)
}

fn submit_frame_at_output_generation(
    client: &Client,
    frame_id: u64,
    output_generation: Option<u32>,
) -> u64 {
    submit_frame_with(client, frame_id, output_generation, &descriptor())
}

fn submit_frame_with(
    client: &Client,
    frame_id: u64,
    output_generation: Option<u32>,
    descriptor: &BufferDescriptor,
) -> u64 {
    submit_frame_to_alias(client, frame_id, "primary", output_generation, descriptor)
}

fn submit_frame_to_alias(
    client: &Client,
    frame_id: u64,
    alias: &str,
    output_generation: Option<u32>,
    descriptor: &BufferDescriptor,
) -> u64 {
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == alias)
        .expect("named output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(WIDTH * 4) * u64::from(HEIGHT))
        .expect("size");
    let buffer = client
        .register_buffer(descriptor, &[file.as_fd()])
        .expect("buffer registered");
    let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
    drop(fence_write);
    client
        .submit(
            SubmitBuffer {
                frame_id,
                output_id: output.output_id,
                output_generation: output_generation.unwrap_or(output.output_generation),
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

fn submit_buffer_for(
    client: &Client,
    frame_id: u64,
    buffer_id: u64,
    buffer_generation: u32,
) -> SubmitBuffer {
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    SubmitBuffer {
        frame_id,
        output_id: output.output_id,
        output_generation: output.output_generation,
        capability_generation: capabilities.capability_generation,
        buffer_id,
        buffer_generation,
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
    }
}

fn submit_frame_with_fence(
    client: &Client,
    frame_id: u64,
    alias: &str,
    fence: std::os::fd::OwnedFd,
) -> u64 {
    let outputs = client.outputs().expect("outputs");
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == alias)
        .expect("named output");
    let capabilities = client
        .capabilities(output.output_id, output.output_generation)
        .expect("capabilities");
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(WIDTH * 4) * u64::from(HEIGHT))
        .expect("size");
    let buffer = client
        .register_buffer(&descriptor(), &[file.as_fd()])
        .expect("buffer registered");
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
            fence.as_fd(),
        )
        .expect("frame submitted")
}

fn hung_up_fence() -> std::os::fd::OwnedFd {
    let (read, write) = nix::unistd::pipe().expect("fence pipe");
    drop(write);
    read
}

fn ready_fence() -> std::os::fd::OwnedFd {
    let (read, write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(&write, b"x").expect("signal fence");
    drop(write);
    read
}

fn submit_registered_frame(
    client: &Client,
    frame_id: u64,
    buffer_id: u64,
    buffer_generation: u32,
) -> u64 {
    let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
    drop(fence_write);
    client
        .submit(
            submit_buffer_for(client, frame_id, buffer_id, buffer_generation),
            fence_read.as_fd(),
        )
        .expect("frame submitted")
}

fn raw_recv(transport: &SeqPacket) -> (Header, Message) {
    let (bytes, fds) = transport
        .recv()
        .expect("raw recv")
        .expect("connection closed");
    let (header, payload) = parse_record(&bytes, fds.len()).expect("parse record");
    let message = Message::decode_payload(header.kind, payload).expect("decode payload");
    (header, message)
}

fn raw_send(
    transport: &SeqPacket,
    message: &Message,
    request_id: u64,
    generation: u32,
    fds: &[std::os::fd::OwnedFd],
) {
    let bytes = encode_record(message, request_id, generation, fds.len()).expect("encode record");
    transport.send(&bytes, fds).expect("raw send");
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

fn error_diagnostics(
    event: EventKind,
    plane: &Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
) -> (Option<String>, String) {
    let EventKind::Error { detail, .. } = event else {
        panic!("expected rejection: {event:?}");
    };
    let diagnostic = detail.clone().unwrap_or_else(|| {
        plane
            .lock()
            .expect("render plane")
            .last_rejection()
            .map(|rejection| rejection.detail.clone())
            .unwrap_or_default()
    });
    (detail, diagnostic)
}

fn expect_rejected_event(client: &Client, frame_id: u64) -> EventKind {
    let request = submit_frame(client, frame_id);
    next_request_event(client, request)
}

fn expect_rejected_with_descriptor(
    client: &Client,
    frame_id: u64,
    plane: &Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
    descriptor: &BufferDescriptor,
) -> String {
    let request = submit_frame_with(client, frame_id, None, descriptor);
    let (detail, diagnostic) = error_diagnostics(next_request_event(client, request), plane);
    assert_eq!(
        detail.as_deref(),
        None,
        "render-plane rejections carry only the stable protocol reason"
    );
    diagnostic
}

fn expect_rejected(
    client: &Client,
    frame_id: u64,
    plane: &Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
) -> String {
    expect_rejected_with_descriptor(client, frame_id, plane, &descriptor())
}

fn expect_presented(client: &Client, frame_id: u64) {
    expect_presented_to_alias(client, frame_id, "primary");
}

fn expect_presented_to_alias(client: &Client, frame_id: u64, alias: &str) {
    let request = submit_frame_to_alias(client, frame_id, alias, None, &descriptor());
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
    let mut runtime = managed_composition_runtime(dir.path(), false, fixture.provider.clone());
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

    let missing = expect_rejected(&client, 1, &plane);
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
    let stale_worker = expect_rejected(&client, 2, &plane);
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
    let stale_gpu = expect_rejected(&client, 3, &plane);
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
    let missing_profile = expect_rejected(&client, 4, &plane);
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
        assert_eq!(tickets.len(), 2);
        assert_eq!(tickets[0].kind, ReaderKind::Scanout);
        assert_eq!(tickets[0].settle_event, Some(TicketEvent::KmsFlip));
        assert_eq!(tickets[1].kind, ReaderKind::Copy);
        assert_eq!(tickets[1].settle_event, Some(TicketEvent::CopyDone));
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
    let exited = expect_rejected(&client, 6, &plane);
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
        assert_eq!(plane.read_tickets().len(), 2);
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
    let request = submit_frame(&client, 8);
    match next_request_event(&client, request) {
        EventKind::Error { detail, .. } => assert_eq!(detail.as_deref(), Some("effects sealed")),
        other => panic!("expected sealed engine rejection: {other:?}"),
    }
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.read_tickets().len(), 4);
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
    let exited = expect_rejected(&client, 2, &plane);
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
    let rejected = expect_rejected(&client, 1, &plane);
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
        let rejected = expect_rejected(&client, 1, &plane);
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
    let runtime = managed_composition_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
    plane.lock().expect("render plane").login_domain(1, 1);
    let client = connect_producer(&runtime);
    let rejected = expect_rejected(&client, 1, &plane);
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
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.direct_scanout = false;
    output.full_system_composition = false;
    let runtime = managed_runtime_with_output(dir.path(), false, output, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    let _ = runtime.configure_managed_render_device(&fixture.device, &[1]);
    plane.lock().expect("render plane").login_domain(1, 1);
    let client = connect_producer(&runtime);
    let (
        output_id,
        output_generation,
        capability_generation,
        color_space,
        transfer_function,
        transform,
    ) = {
        let outputs = client.outputs().expect("outputs");
        let output = outputs
            .outputs
            .iter()
            .find(|output| output.alias == "primary")
            .expect("primary output");
        let capabilities = client
            .capabilities(output.output_id, output.output_generation)
            .expect("capabilities");
        (
            output.output_id,
            output.output_generation,
            capabilities.capability_generation,
            output.color_spaces.first().cloned(),
            output.transfer_functions.first().cloned(),
            output.transform,
        )
    };
    let submit = SubmitBuffer {
        frame_id: 1,
        output_id,
        output_generation,
        capability_generation,
        buffer_id: 1,
        buffer_generation: 1,
        content_revision: 1,
        damage: vec![Rect {
            x: 0,
            y: 0,
            width: WIDTH as i32,
            height: HEIGHT as i32,
        }],
        desired_present_time_ns: None,
        acquire_fence_slot: 0,
        color_space,
        transfer_function,
        transform: Some(transform),
        host_generation: None,
        launch_id: None,
        window: None,
        view: None,
        host_hit_revision: None,
    };
    let rejected = plane
        .lock()
        .expect("render plane")
        .prepare_submission(1, 1, 1, &descriptor(), &submit)
        .expect_err("software worker must require a verified composition output")
        .detail;
    assert!(
        rejected.contains("M-4 output evidence does not match this output generation"),
        "{rejected}"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert!(plane.software_proof().is_none());
    }
}

#[test]
fn backend_manager_tracks_probe_snapshot_quarantine_and_new_generation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = device_fixture(dir.path());
    write_profiles(&fixture);
    std::fs::write(&fixture.mode_file, "current").expect("worker mode");
    let runtime = managed_composition_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("configured");
    let gpu = fixture.device.rdev;
    let first_generation = {
        let plane = plane.lock().expect("render plane");
        let backends = plane.backends();
        assert_eq!(backends.state(gpu), Some(BackendState::Ready));
        let entry = backends.entry(gpu).expect("backend entry");
        let snapshot = entry.snapshot.as_ref().expect("capability snapshot");
        assert_eq!(
            snapshot.format_state(RenderApi::Vulkan, FOURCC_XR24, 0),
            CapabilityState::Verified
        );
        // The fixture's full per-item probe attests every required combination
        // key, including color conversion, so capability is published.
        assert_eq!(
            snapshot.color_state(RenderApi::Vulkan),
            CapabilityState::Verified
        );
        assert!(!snapshot.backends.is_empty());
        let projection = serde_json::to_string(&backends.producer_projection()).expect("json");
        assert!(!projection.contains("vulkan"), "{projection}");
        assert!(!projection.contains("gpu:"), "{projection}");
        entry.instance_generation
    };

    {
        let mut plane = plane.lock().expect("render plane");
        plane.quarantine_output(1);
        assert!(plane.backends().output_quarantined(1));
        plane.reprobe_output(1);
        assert!(!plane.backends().output_quarantined(1));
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
    std::fs::remove_file(&fixture.stop_file).expect("allow restart");
    std::fs::remove_file(&fixture.exited_file).expect("clear exit marker");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.poll_worker_exit(gpu);
        let backends = plane.backends();
        assert_eq!(backends.state(gpu), Some(BackendState::Ready));
        let entry = backends.entry(gpu).expect("backend entry");
        assert!(entry.instance_generation > first_generation);
        assert!(entry
            .history
            .iter()
            .any(|step| step.to == BackendState::Lost));
    }
}

fn request_instances(fixture: &DeviceFixture) -> Vec<(u64, u64, u64)> {
    std::fs::read_to_string(&fixture.requests_file)
        .expect("worker requests")
        .lines()
        .map(|line| {
            let fields = line
                .split_whitespace()
                .map(|field| field.parse::<u64>().expect("number"))
                .collect::<Vec<_>>();
            (fields[0], fields[1], fields[2])
        })
        .collect()
}

fn worker_pid(fixture: &DeviceFixture) -> u32 {
    std::fs::read_to_string(&fixture.pid_file)
        .expect("worker pid")
        .trim()
        .parse()
        .expect("pid number")
}

fn scripted_ready_runtime(
    dir: &std::path::Path,
    fixture: &DeviceFixture,
) -> (
    SeatRuntime,
    std::sync::Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
) {
    scripted_ready_runtime_with_formats(dir, fixture, &[FOURCC_XR24])
}

fn scripted_ready_runtime_with_formats(
    dir: &std::path::Path,
    fixture: &DeviceFixture,
    formats: &[u32],
) -> (
    SeatRuntime,
    std::sync::Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
) {
    write_profiles_for_formats(fixture, "vulkan", formats);
    let runtime = managed_composition_runtime(dir, false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    plane.lock().expect("render plane").login_domain(1, 1);
    (runtime, plane)
}

#[test]
fn production_path_closes_on_missing_mismatched_and_conflicting_probe_items() {
    for mode in ["missing-item", "wrong-combination", "conflicting-items"] {
        let dir = tempfile::tempdir().expect("temp dir");
        let fixture = scripted_device_fixture(dir.path(), mode);
        let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
        let gpu = fixture.device.rdev;
        {
            let plane = plane.lock().expect("render plane");
            assert_ne!(
                plane.backends().state(gpu),
                Some(BackendState::Ready),
                "{mode} must not activate a hardware tier"
            );
            assert!(plane.ready_worker_generations().is_empty(), "{mode}");
            assert_eq!(plane.profile_count(), 0, "{mode}");
        }
        let client = connect_producer(&runtime);
        let rejected = expect_rejected(&client, 1, &plane);
        assert!(
            rejected.contains("domain has no GPU binding") || rejected.contains("probe"),
            "{mode}: {rejected}"
        );
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0, "{mode}");
        assert!(plane.read_tickets().is_empty(), "{mode}");
        assert!(
            !fixture.tickets_file.exists(),
            "{mode} must never dispatch a task"
        );
    }
}

#[test]
fn production_path_falls_back_to_next_api_when_priority_api_lacks_probe_items() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "gl-fallback");
    write_profiles_for_api(&fixture, "gl");
    let runtime = managed_composition_runtime(dir.path(), false, fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    plane.lock().expect("render plane").login_domain(1, 1);
    let client = connect_producer(&runtime);
    expect_presented(&client, 1);
    let tickets = std::fs::read_to_string(&fixture.tickets_file).expect("ticket log");
    assert!(
        tickets.starts_with("gl "),
        "priority API must fall through to GL: {tickets}"
    );
}

#[test]
fn production_path_recovers_api_instance_without_restarting_the_worker() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "rebuild-once");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let gpu = fixture.device.rdev;
    let client = connect_producer(&runtime);
    let first_pid = worker_pid(&fixture);
    let before = request_instances(&fixture);
    assert_eq!(before.len(), 1);

    let rejected = expect_rejected(&client, 1, &plane);
    assert!(
        rejected.contains("api_instance_lost") || rejected.contains("no task receipt"),
        "{rejected}"
    );
    // Recovery is claimed by the affected GPU on its next request, after the
    // rejection response has already reached the producer.
    expect_presented(&client, 2);
    let after = request_instances(&fixture);
    assert_eq!(
        after.len(),
        2,
        "worker must re-probe after the rebuild notice"
    );
    assert_eq!(after[1].0, before[0].0, "gpu_generation must not change");
    assert_eq!(after[1].1, before[0].1, "worker_generation must not change");
    assert!(
        after[1].2 > before[0].2,
        "api_instance_generation must advance"
    );
    assert_eq!(
        worker_pid(&fixture),
        first_pid,
        "the same worker process must rebuild in place"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(
            plane.ready_worker_generations().get(&gpu),
            Some(&after[1].1)
        );
        assert_eq!(
            plane.backends().state(gpu),
            Some(BackendState::Ready),
            "new instance must be published before new tickets"
        );
        let entry = plane.backends().entry(gpu).expect("backend entry");
        assert_eq!(entry.api_instance_generation, after[1].2);
    }

    let tickets = std::fs::read_to_string(&fixture.tickets_file).expect("ticket log");
    let lines = tickets.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2, "{tickets}");
    assert!(
        lines[1].ends_with(&format!(" {}", after[1].2)),
        "new frame must use the published api instance: {tickets}"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 2);
        assert_eq!(plane.presented_count(), 1);
    }
}

#[test]
fn production_path_prevalidates_engine_admission_before_dispatching_a_worker_task() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let request = submit_frame_at_output_generation(&client, 1, Some(99));
    match next_request_event(&client, request) {
        EventKind::Error { detail, .. } => {
            assert_eq!(detail.as_deref(), Some("generation stale"))
        }
        other => panic!("expected authoritative admission rejection: {other:?}"),
    }
    assert!(
        !fixture.tickets_file.exists(),
        "rejected admission must not dispatch a worker task"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
    }
}

#[test]
fn production_path_ignores_rebuild_notice_for_another_binding() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "wrong-notice");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let pid = worker_pid(&fixture);
    let before = request_instances(&fixture);
    assert_eq!(before.len(), 1);
    let rejected = expect_rejected(&client, 1, &plane);
    assert!(rejected.contains("api_instance_lost"), "{rejected}");
    expect_presented(&client, 2);
    let after = request_instances(&fixture);
    assert_eq!(
        after.len(),
        before.len(),
        "a rebuild notice for another binding must not trigger a re-probe"
    );
    assert_eq!(worker_pid(&fixture), pid);
}

#[test]
fn fault_detail_stays_out_of_producer_messages_and_in_authority_diagnostics() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "rebuild-once");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let (wire_detail, diagnostic) = error_diagnostics(expect_rejected_event(&client, 1), &plane);
    assert_eq!(
        wire_detail, None,
        "producer-facing rejection must not carry the internal Worker stage or reason"
    );
    assert!(
        diagnostic.contains("api_instance_lost"),
        "authorized diagnostic must keep the internal reason: {diagnostic}"
    );

    let response = runtime.control_request(
        SeatTarget {
            seat_id: 1,
            seat_generation: runtime.generation(),
        },
        ControlRequest::RenderDiagnostics,
    );
    let ControlResponse::RenderDiagnostics { json } = response else {
        panic!("expected authorized render diagnostics, got {response:?}");
    };
    assert!(
        json.contains("api_instance_lost") && json.contains("binding"),
        "diagnostics must link the internal Worker stage/reason: {json}"
    );
    assert!(
        json.contains("last_rejection") && json.contains("api_instance_generation"),
        "diagnostics must carry the instance generation: {json}"
    );
}

#[test]
fn slow_hardware_task_does_not_hold_the_engine_or_plane_lock() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "slow-ticket");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client_a = connect_producer(&runtime);
    let marker = fixture.tickets_file.display().to_string();
    let entered = PathBuf::from(format!("{marker}.entered"));
    let release = PathBuf::from(format!("{marker}.release"));
    let (tx, rx) = std::sync::mpsc::channel();
    let submit = std::thread::spawn(move || {
        expect_presented(&client_a, 1);
        let _ = tx.send(());
    });
    for _ in 0..500 {
        if entered.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        entered.exists(),
        "slow worker never received the task ticket"
    );
    let started = std::time::Instant::now();
    {
        let engine = runtime.engine();
        let _guard = engine.lock().expect("engine lock must be free");
    }
    {
        let _guard = plane.lock().expect("render plane lock must be free");
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "daemon locks were held across the slow Worker task"
    );
    std::fs::write(&release, "1").expect("release marker");
    rx.recv_timeout(Duration::from_secs(5))
        .expect("slow task must finish after release");
    submit.join().expect("submit thread");
}

#[test]
fn production_path_refuses_direct_scanout_when_the_trusted_layer_is_active() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    {
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        engine
            .show_trusted_layer(1, TrustedLayerKind::Greeter, 1, true, true)
            .expect("trusted layer shown");
    }
    let client = connect_producer(&runtime);
    let request = submit_frame(&client, 1);
    match next_request_event(&client, request) {
        EventKind::Error { detail, .. } => {
            let detail = detail.unwrap_or_default();
            assert!(detail.contains("trusted layer"), "{detail}");
        }
        other => panic!("expected trusted layer rejection: {other:?}"),
    }
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
        assert!(!fixture.tickets_file.exists());
    }
}

#[test]
fn backend_manager_prefers_direct_scanout_only_when_all_scanout_conditions_hold() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let (_runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let gpu = fixture.device.rdev;
    let mut plane = plane.lock().expect("render plane");
    let requirement = seatloomd::gpu_workers::TargetRequirement {
        target: "ordinary".to_string(),
        format: seatloomd::gpu_workers::FormatSupport {
            fourcc: FOURCC_XR24,
            modifier: 0,
        },
        sync_type: 1,
        width: WIDTH,
        height: HEIGHT,
        effect: None,
    };
    let satisfied =
        plane
            .backends_mut()
            .select_backend(seatloomd::backend_manager::SelectionRequest {
                seat: 1,
                domain: 1,
                output: 1,
                requirement: requirement.clone(),
                preference: seatloomd::gpu_workers::ApiPreference::Auto,
                narrow_tier: None,
                direct_scanout: seatloomd::backend_manager::DirectScanoutConditions {
                    single_fullscreen_domain: true,
                    no_system_ui_overlay: true,
                    no_transition: true,
                    buffer_expressible_on_primary: true,
                    commit_passed: true,
                },
                output_full_composition: false,
                allowed_gpus: None,
            });
    assert_eq!(
        satisfied.chosen,
        seatloomd::backend_manager::SelectedBackend::DirectScanout
    );
    let refused =
        plane
            .backends_mut()
            .select_backend(seatloomd::backend_manager::SelectionRequest {
                seat: 1,
                domain: 1,
                output: 1,
                requirement,
                preference: seatloomd::gpu_workers::ApiPreference::Auto,
                narrow_tier: None,
                direct_scanout: seatloomd::backend_manager::DirectScanoutConditions {
                    single_fullscreen_domain: true,
                    no_system_ui_overlay: false,
                    no_transition: true,
                    buffer_expressible_on_primary: true,
                    commit_passed: true,
                },
                output_full_composition: false,
                allowed_gpus: None,
            });
    assert!(
        matches!(
            refused.chosen,
            seatloomd::backend_manager::SelectedBackend::Hardware { gpu: selected, .. }
                if selected == gpu
        ),
        "direct scanout must never substitute for a missing C-96 condition"
    );
}

#[test]
fn production_path_selects_only_the_format_with_schedulable_probe_evidence() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "one-format-fails");
    let (runtime, plane) =
        scripted_ready_runtime_with_formats(dir.path(), &fixture, &[FOURCC_XR24, 0x3432_5241]);
    {
        let plane = plane.lock().expect("render plane");
        let snapshot = plane
            .backends()
            .snapshot(fixture.device.rdev)
            .expect("snapshot");
        assert_eq!(
            snapshot.format_state(seatloomd::gpu_workers::RenderApi::Vulkan, FOURCC_XR24, 0),
            seatloomd::backend_manager::CapabilityState::Verified
        );
        assert_ne!(
            snapshot.format_state(seatloomd::gpu_workers::RenderApi::Vulkan, 0x3432_5241, 0),
            seatloomd::backend_manager::CapabilityState::Verified
        );
    }
    let client = connect_producer(&runtime);
    expect_presented(&client, 1);
    let rejected =
        expect_rejected_with_descriptor(&client, 2, &plane, &descriptor_for(0x3432_5241));
    assert!(
        rejected.contains("not schedulable")
            || rejected.contains("required format/modifier is not verified"),
        "unexpected rejection: {rejected}"
    );
}

#[test]
fn trusted_layer_activation_during_dispatch_keeps_product_out_of_ordinary_terminal() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "slow-ticket");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let slow_client = connect_producer(&runtime);
    let marker = fixture.tickets_file.display().to_string();
    let entered = PathBuf::from(format!("{marker}.entered"));
    let release = PathBuf::from(format!("{marker}.release"));
    let thread_plane = plane.clone();
    let submit = std::thread::spawn(move || {
        let request = submit_frame(&slow_client, 1);
        let (_, diagnostic) =
            error_diagnostics(next_request_event(&slow_client, request), &thread_plane);
        diagnostic
    });
    for _ in 0..500 {
        if entered.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(entered.exists(), "slow worker never received the ticket");
    {
        let engine = runtime.engine();
        let mut engine = engine.lock().expect("engine");
        engine
            .show_trusted_layer(1, TrustedLayerKind::Greeter, 1, true, true)
            .expect("trusted layer shown");
    }
    std::fs::write(&release, "1").expect("release marker");
    let rejected = submit.join().expect("submit thread");
    assert!(
        rejected.contains("trusted layer") || rejected.contains("generation stale"),
        "{rejected}"
    );
    let engine = runtime.engine();
    let engine = engine.lock().expect("engine");
    assert!(
        engine.last_consumed_product_checksum().is_none(),
        "old product must not enter the ordinary terminal after the trusted layer became active"
    );
}

#[test]
fn unpublishable_recovery_reply_retires_worker_and_opens_new_generation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "rebuild-unschedulable-once");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let first_pid = worker_pid(&fixture);
    let before = request_instances(&fixture);
    let rejected = expect_rejected(&client, 1, &plane);
    assert!(rejected.contains("api_instance_lost"), "{rejected}");
    expect_presented(&client, 2);
    let after = request_instances(&fixture);
    assert!(
        after.len() > before.len() + 1,
        "unpublishable recovery reply must retire the worker and open a new generation"
    );
    let new_pid = worker_pid(&fixture);
    assert_ne!(new_pid, first_pid, "old worker process must be retired");
    let latest_worker_generation = after.last().map(|entry| entry.1).expect("latest request");
    let old_worker_generation = before.last().map(|entry| entry.1).expect("old request");
    assert!(
        latest_worker_generation > old_worker_generation,
        "recovery must allocate a new worker generation"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert!(
            plane
                .backends()
                .snapshot(fixture.device.rdev)
                .is_some_and(|snapshot| snapshot
                    .backend(seatloomd::gpu_workers::RenderApi::Vulkan)
                    .is_some_and(|backend| backend.probe_state
                        == seatloomd::backend_manager::CapabilityState::Verified)),
            "new worker generation must republish a verified snapshot"
        );
    }
}

#[test]
fn blocked_recovery_probe_does_not_hold_engine_or_plane_or_public_submissions() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "rebuild-once-slow-reprobe");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(WIDTH * 4) * u64::from(HEIGHT))
        .expect("size");
    let buffer = client
        .register_buffer(&descriptor(), &[file.as_fd()])
        .expect("buffer registered");
    let (
        output_id,
        output_generation,
        capability_generation,
        color_space,
        transfer_function,
        transform,
    ) = {
        let outputs = client.outputs().expect("outputs");
        let output = outputs
            .outputs
            .iter()
            .find(|output| output.alias == "primary")
            .expect("primary output");
        let capabilities = client
            .capabilities(output.output_id, output.output_generation)
            .expect("capabilities");
        (
            output.output_id,
            output.output_generation,
            capabilities.capability_generation,
            output.color_spaces.first().cloned(),
            output.transfer_functions.first().cloned(),
            output.transform,
        )
    };
    let (connection, generation) = {
        let engine = runtime.engine();
        let engine = engine.lock().expect("engine");
        let producer = engine.active_producer(1).expect("active producer");
        let connection = engine.producer_connection(producer).expect("connection");
        (connection, engine.connection_generation(connection))
    };
    let marker = fixture.tickets_file.display().to_string();
    let entered = PathBuf::from(format!("{marker}.probe-entered"));
    let release = PathBuf::from(format!("{marker}.probe-release"));
    let first_request = submit_registered_frame(&client, 1, buffer.id, buffer.generation);
    let first_event = next_request_event(&client, first_request);
    let (wire_detail, diagnostic) = error_diagnostics(first_event, &plane);
    assert!(
        wire_detail
            .as_deref()
            .is_none_or(|detail| !detail.contains("api_instance_lost")),
        "producer-visible detail leaked an internal worker reason: {wire_detail:?}"
    );
    assert!(
        diagnostic.contains("api_instance_lost"),
        "unexpected recovery rejection diagnostic: {diagnostic}"
    );
    let (entered_seen, locks_free, prevalidate_ok, prepare_result, elapsed, request) =
        std::thread::scope(|scope| {
            let submit =
                scope.spawn(|| submit_registered_frame(&client, 2, buffer.id, buffer.generation));
            let mut entered_seen = false;
            for _ in 0..500 {
                if entered.exists() {
                    entered_seen = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let started = std::time::Instant::now();
            let locks_free = {
                let engine = runtime.engine();
                let engine = engine.lock();
                let plane = if entered_seen {
                    Some(plane.lock())
                } else {
                    None
                };
                engine.is_ok() && plane.is_some_and(|plane| plane.is_ok())
            };
            let submit_buffer = SubmitBuffer {
                frame_id: 9,
                output_id,
                output_generation,
                capability_generation,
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
                color_space,
                transfer_function,
                transform: Some(transform),
                host_generation: None,
                launch_id: None,
                window: None,
                view: None,
                host_hit_revision: None,
            };
            let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
            nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
            drop(fence_write);
            let fence_fds = vec![fence_read];
            let prevalidate_ok = {
                let engine = runtime.engine();
                let mut engine = engine.lock().expect("engine lock must be free");
                engine
                    .prevalidate_submit(connection, 900, generation, &submit_buffer, &fence_fds)
                    .is_ok()
            };
            let prepare_result = {
                let mut plane = plane.lock().expect("render plane lock must be free");
                let prepared =
                    plane.prepare_submission(connection, 900, 1, &descriptor(), &submit_buffer);
                if prepared.is_ok() {
                    plane.cancel_hardware_submission(connection, 9, "independent request cleanup");
                }
                prepared.map_err(|error| format!("{error:?}"))
            };
            let elapsed = started.elapsed();
            std::fs::write(&release, "1").expect("release marker");
            let request = submit.join().expect("submit thread");
            (
                entered_seen,
                locks_free,
                prevalidate_ok,
                prepare_result,
                elapsed,
                request,
            )
        });
    assert!(entered_seen, "slow recovery probe never started");
    assert!(
        locks_free,
        "recovery probe held the engine or render plane lock"
    );
    assert!(
        prevalidate_ok,
        "engine could not admit an independent request"
    );
    if let Err(detail) = &prepare_result {
        assert!(
            detail.contains("no published capability snapshot") || detail.contains("NotReady"),
            "unexpected independent rejection during recovery probe: {detail}"
        );
    }
    assert!(
        elapsed < Duration::from_secs(1),
        "independent request waited on the blocked recovery probe"
    );
    let mut accepted = false;
    loop {
        match next_request_event(&client, request) {
            EventKind::Accepted { frame_id: 2, .. } => accepted = true,
            EventKind::Presented { frame_id: 2, .. } => {
                assert!(accepted, "presentation requires prior acceptance");
                break;
            }
            EventKind::Error { reason, detail, .. } => {
                panic!("unexpected submission error: {reason:?} {detail:?}")
            }
            _ => continue,
        }
    }
}
#[test]
fn stale_connection_generation_is_rejected_before_worker_dispatch() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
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
    let transport = SeqPacket::connect(runtime.producer_path()).expect("raw connect");
    raw_send(
        &transport,
        &Message::Hello(Hello {
            versions: vec![VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            }],
            required: vec!["buffer.v1".to_string()],
            optional: vec!["input.v1".to_string()],
        }),
        1,
        0,
        &[],
    );
    let (welcome_header, welcome) = raw_recv(&transport);
    assert!(matches!(welcome, Message::Welcome(_)), "{welcome:?}");
    let generation = welcome_header.generation;
    assert_ne!(generation, 0);
    raw_send(
        &transport,
        &Message::ActivateProducer(ActivateProducer { credential }),
        2,
        generation,
        &[],
    );
    loop {
        let (_, message) = raw_recv(&transport);
        match message {
            Message::ProducerActive(_) => break,
            Message::Error(error) => panic!("activation rejected: {error:?}"),
            _ => continue,
        }
    }
    raw_send(&transport, &Message::GetOutputs, 3, generation, &[]);
    let outputs = loop {
        let (_, message) = raw_recv(&transport);
        match message {
            Message::Outputs(outputs) => break outputs,
            Message::Error(error) => panic!("outputs rejected: {error:?}"),
            _ => continue,
        }
    };
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == "primary")
        .expect("primary output")
        .clone();
    raw_send(
        &transport,
        &Message::GetCapabilities(GetCapabilities {
            output_id: output.output_id,
            output_generation: output.output_generation,
        }),
        4,
        generation,
        &[],
    );
    let capabilities = loop {
        let (_, message) = raw_recv(&transport);
        match message {
            Message::Capabilities(capabilities) => break capabilities,
            Message::Error(error) => panic!("capabilities rejected: {error:?}"),
            _ => continue,
        }
    };
    let file = tempfile::tempfile().expect("temp file");
    file.set_len(u64::from(WIDTH * 4) * u64::from(HEIGHT))
        .expect("size");
    let buffer_fd = file.as_fd().try_clone_to_owned().expect("dup");
    raw_send(
        &transport,
        &Message::RegisterBuffer(descriptor()),
        5,
        generation,
        &[buffer_fd],
    );
    let registered = loop {
        let (_, message) = raw_recv(&transport);
        match message {
            Message::BufferRegistered(registered) => break registered,
            Message::Error(error) => panic!("register rejected: {error:?}"),
            _ => continue,
        }
    };
    let (fence_read, fence_write) = nix::unistd::pipe().expect("fence pipe");
    nix::unistd::write(fence_write.as_fd(), b"x").expect("signal fence");
    drop(fence_write);
    let submit = SubmitBuffer {
        frame_id: 1,
        output_id: output.output_id,
        output_generation: output.output_generation,
        capability_generation: capabilities.capability_generation,
        buffer_id: registered.buffer_id,
        buffer_generation: registered.buffer_generation,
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
    };
    raw_send(
        &transport,
        &Message::SubmitBuffer(submit),
        6,
        generation.wrapping_add(7),
        &[fence_read],
    );
    let (_, message) = raw_recv(&transport);
    match message {
        Message::Error(error) => {
            assert_eq!(
                error.detail.as_deref(),
                Some("unknown connection generation")
            );
        }
        other => panic!("expected stale-generation error, got {other:?}"),
    }
    assert!(
        !fixture.tickets_file.exists(),
        "stale connection generation must not dispatch a worker task"
    );
    let plane = plane.lock().expect("render plane");
    assert_eq!(plane.admitted_count(), 0);
    assert!(plane.read_tickets().is_empty());
}

#[test]
fn two_public_connections_keep_other_gpu_responsive_while_recovery_and_task_are_blocked() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "two-gpu-latch");
    let device_two = second_device(dir.path());
    write_profiles_for_devices(&fixture, "vulkan", &[&fixture.device, &device_two]);
    let runtime = managed_two_output_composition_runtime(dir.path(), fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("gpu 1 configured");
    runtime
        .configure_managed_render_device(&device_two, &[2])
        .expect("gpu 2 configured");
    let (gpu_one_binding, gpu_two_binding) = {
        let mut plane = plane.lock().expect("render plane");
        plane.login_domain(1, 1);
        plane.login_domain(2, 1);
        assert_eq!(
            plane.backends().state(fixture.device.rdev),
            Some(BackendState::Ready)
        );
        assert_eq!(
            plane.backends().state(device_two.rdev),
            Some(BackendState::Ready)
        );
        let one = plane
            .backends()
            .binding(fixture.device.rdev)
            .expect("gpu one binding");
        let two = plane
            .backends()
            .binding(device_two.rdev)
            .expect("gpu two binding");
        (one, two)
    };
    let client_primary = connect_producer_for(&runtime, 1, 1, Some(vec!["primary".to_string()]));
    let client_secondary =
        connect_producer_for(&runtime, 2, 2, Some(vec!["secondary".to_string()]));
    let marker = fixture.tickets_file.display().to_string();
    let entered = PathBuf::from(format!("{marker}.entered"));
    let release = PathBuf::from(format!("{marker}.release"));
    let probe_entered = PathBuf::from(format!("{marker}.probe-entered"));
    let probe_release = PathBuf::from(format!("{marker}.probe-release"));

    std::thread::scope(|scope| {
        // The rejection response is sent before any recovery work: GPU 2's
        // recovery is queued but unclaimed while the unrelated GPU serves.
        let request = submit_frame_to_alias(&client_secondary, 1, "secondary", None, &descriptor());
        let event = next_request_event(&client_secondary, request);
        let (wire_detail, diagnostic) = error_diagnostics(event, &plane);
        assert_eq!(
            wire_detail, None,
            "producer detail must stay protocol-only during recovery"
        );
        assert!(diagnostic.contains("api_instance_lost"), "{diagnostic}");
        expect_presented(&client_primary, 1);
        assert!(
            !probe_entered.exists(),
            "an unrelated GPU request must not claim gpu 2's queued recovery"
        );
        let request = submit_frame_with_fence(&client_primary, 2, "primary", hung_up_fence());
        match next_request_event(&client_primary, request) {
            EventKind::Error { .. } => {}
            other => panic!("expected acquire rejection, got {other:?}"),
        }
        assert!(
            !probe_entered.exists(),
            "an unrelated GPU rejection must not claim gpu 2's queued recovery"
        );
        let (presented_tx, presented_rx) = std::sync::mpsc::channel();
        let client_secondary = &client_secondary;
        let submit_secondary = scope.spawn(move || {
            expect_presented_to_alias(client_secondary, 2, "secondary");
            let _ = presented_tx.send(());
        });
        for _ in 0..500 {
            if probe_entered.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            probe_entered.exists(),
            "gpu 2 recovery probe never reached the worker"
        );
        let started = std::time::Instant::now();
        expect_presented(&client_primary, 3);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "gpu 1 public request waited on gpu 2 recovery"
        );
        assert!(
            probe_entered.exists(),
            "gpu 1 must finish before gpu 2 recovery is released"
        );
        std::fs::write(&probe_release, "1").expect("release recovery probe");
        for _ in 0..500 {
            if entered.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(entered.exists(), "gpu 2 task never reached the worker");
        expect_presented(&client_primary, 4);
        assert!(
            entered.exists(),
            "gpu 1 must finish before gpu 2 task is released"
        );
        std::fs::write(&release, "1").expect("release gpu 2 task");
        submit_secondary.join().expect("secondary present thread");
        presented_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("gpu 2 presented after release");
    });

    let plane = plane.lock().expect("render plane");
    assert_eq!(
        plane.backends().binding(fixture.device.rdev),
        Some(gpu_one_binding),
        "unrelated GPU binding and generations must stay unchanged"
    );
    assert!(
        plane
            .backends()
            .entry(device_two.rdev)
            .expect("gpu two entry")
            .api_instance_generation
            > gpu_two_binding.api_instance_generation,
        "affected GPU must republish a new api instance"
    );
}

#[test]
fn production_direct_scanout_reaches_m4_without_any_worker_task() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let runtime = recording_runtime(
        dir.path(),
        OutputConfig::standard("primary", WIDTH, HEIGHT),
        fixture.provider.clone(),
        recorded.clone(),
        false,
    );
    let client = connect_producer(&runtime);
    expect_presented(&client, 1);
    let frames = recorded.lock().expect("recorded frames").clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].path, PresentationPath::DirectScanout);
    assert_eq!(frames[0].width, WIDTH);
    assert_eq!(frames[0].height, HEIGHT);
    assert_eq!(
        frames[0].bytes.len(),
        (WIDTH as usize) * (HEIGHT as usize) * 4
    );
    assert!(
        !fixture.tickets_file.exists(),
        "direct scanout must never dispatch a Worker task"
    );
    assert!(
        !fixture.requests_file.exists(),
        "direct scanout must never start a Worker probe"
    );
    let plane = runtime.render_plane().expect("render plane");
    assert_eq!(plane.lock().expect("render plane").admitted_count(), 0);
}

#[test]
fn production_direct_import_rejects_non_dma_buf_storage() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let runtime = recording_runtime(
        dir.path(),
        OutputConfig::standard("primary", WIDTH, HEIGHT),
        fixture.provider.clone(),
        recorded.clone(),
        true,
    );
    let client = connect_producer(&runtime);
    let request = submit_frame(&client, 1);
    loop {
        match client.next_event(Some(Duration::from_secs(5))) {
            Ok(event) if event.request_id == request => match event.kind {
                EventKind::Discarded {
                    reason: DiscardReason::Rejected,
                    ..
                } => break,
                EventKind::Presented { .. } => panic!("expected direct import rejection"),
                _ => continue,
            },
            Ok(_) => continue,
            Err(err) => panic!("no submission event: {err}"),
        }
    }
    assert!(
        recorded.lock().expect("recorded frames").is_empty(),
        "rejected direct import must not be recorded as presented"
    );
    assert!(!fixture.tickets_file.exists());
}

#[test]
fn production_hardware_product_is_consumed_by_m4_full_composition() {
    fn fnv1a(bytes: &[u8]) -> u64 {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in bytes {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "asymmetric-product");
    write_profiles_for_formats(&fixture, "vulkan", &[FOURCC_XR24]);
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.direct_scanout = false;
    output.full_system_composition = true;
    let runtime = recording_runtime(
        dir.path(),
        output,
        fixture.provider.clone(),
        recorded.clone(),
        false,
    );
    let plane = runtime.render_plane().expect("render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("managed device configured");
    plane.lock().expect("render plane").login_domain(1, 1);
    let client = connect_producer(&runtime);
    expect_presented(&client, 1);
    let frames = recorded.lock().expect("recorded frames").clone();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].path, PresentationPath::FullSystemComposition);
    assert_eq!(frames[0].fourcc, FOURCC_XR24);
    let red = [0u8, 0, 255, 255];
    let blue = [255u8, 0, 0, 255];
    let mut expected = Vec::with_capacity((WIDTH as usize) * (HEIGHT as usize) * 4);
    for _ in 0..HEIGHT {
        for x in 0..WIDTH {
            expected.extend_from_slice(if x < WIDTH / 2 { &red } else { &blue });
        }
    }
    assert_eq!(frames[0].bytes, expected);
    assert_eq!(
        runtime
            .engine()
            .lock()
            .expect("engine")
            .last_consumed_product_checksum(),
        Some(fnv1a(&expected))
    );
    assert!(
        frames
            .iter()
            .all(|frame| frame.path != PresentationPath::DirectScanout),
        "a worker product must never be attempted as a direct scanout import"
    );
}

#[test]
fn production_isolate_rejection_quarantines_output_and_seals_ordinary_input() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let mut output = OutputConfig::standard("primary", WIDTH, HEIGHT);
    output.direct_scanout = false;
    output.full_system_composition = false;
    output.plane_composition = false;
    let runtime = managed_runtime_with_output(dir.path(), false, output, fixture.provider.clone());
    let client = connect_producer(&runtime);
    let request = submit_frame(&client, 1);
    match next_request_event(&client, request) {
        EventKind::Error { .. } => {}
        other => panic!("expected isolate-shaped rejection, got {other:?}"),
    }
    let response = runtime.control_request(
        SeatTarget {
            seat_id: 1,
            seat_generation: runtime.generation(),
        },
        ControlRequest::SeatStatus,
    );
    match response {
        ControlResponse::Seat {
            input_sealed,
            quarantined_outputs,
            ..
        } => {
            assert!(
                input_sealed,
                "isolate-shaped rejection must seal ordinary input"
            );
            assert!(
                quarantined_outputs.contains(&1),
                "isolate-shaped rejection must quarantine the output: {quarantined_outputs:?}"
            );
        }
        other => panic!("unexpected seat status: {other:?}"),
    }
    assert!(!fixture.tickets_file.exists());
    let plane = runtime.render_plane().expect("render plane");
    assert_eq!(plane.lock().expect("render plane").admitted_count(), 0);
}

fn m4_output_evidence_for(
    output: u64,
    generation: u64,
    terminal_ready: bool,
) -> seatloom_core::M4OutputEvidence {
    seatloom_core::M4OutputEvidence {
        output_id: output,
        output_generation: generation,
        formats: vec![(FOURCC_XR24, 0), (0x3432_5241, 0)],
        sync_types: vec![1],
        full_system_composition: true,
        plane_composition: false,
        direct_scanout: false,
        terminal_ready,
        trusted_layer_active: false,
    }
}

fn snapshot_outputs(
    plane: &Arc<std::sync::Mutex<seatloomd::render_plane::RenderPlane>>,
    gpu: u64,
) -> Vec<u64> {
    plane
        .lock()
        .expect("render plane")
        .backends()
        .snapshot(gpu)
        .expect("capability snapshot")
        .outputs
        .iter()
        .map(|output| output.output)
        .collect()
}

#[test]
fn dual_output_probe_evidence_closes_only_the_output_without_m4_intersection() {
    for scenario in [
        "missing",
        "wrong-generation",
        "conflict",
        "no-full-composition",
    ] {
        let dir = tempfile::tempdir().expect("temp dir");
        let mode = if scenario == "conflict" {
            "output-conflict"
        } else {
            "current"
        };
        let fixture = scripted_device_fixture(dir.path(), mode);
        write_profiles_for_formats(&fixture, "vulkan", &[FOURCC_XR24]);
        let runtime = managed_two_output_composition_runtime(dir.path(), fixture.provider.clone());
        let plane = runtime.render_plane().expect("managed render plane");
        plane.lock().expect("render plane").set_now_ns(1_000);
        {
            let mut plane = plane.lock().expect("render plane");
            plane.sync_output_generation(1, 1);
            plane.sync_m4_output_evidence(m4_output_evidence_for(1, 1, true));
            match scenario {
                "missing" => {
                    plane.sync_output_generation(2, 1);
                }
                "wrong-generation" => {
                    plane.sync_output_generation(2, 2);
                    plane.sync_m4_output_evidence(m4_output_evidence_for(2, 1, true));
                }
                "conflict" => {
                    plane.sync_output_generation(2, 1);
                    plane.sync_m4_output_evidence(m4_output_evidence_for(2, 1, true));
                }
                _ => {
                    plane.sync_output_generation(2, 1);
                    let mut evidence = m4_output_evidence_for(2, 1, true);
                    evidence.full_system_composition = false;
                    plane.sync_m4_output_evidence(evidence);
                }
            }
        }
        plane
            .lock()
            .expect("render plane")
            .configure_managed_device(&fixture.device, &[1, 2])
            .expect("device configured with M-4 evidence");
        plane.lock().expect("render plane").login_domain(1, 1);
        assert_eq!(
            plane
                .lock()
                .expect("render plane")
                .backends()
                .state(fixture.device.rdev),
            Some(BackendState::Ready),
            "{scenario}: GPU must remain usable through output A"
        );
        let outputs = snapshot_outputs(&plane, fixture.device.rdev);
        assert!(
            outputs.contains(&1),
            "{scenario}: output A must stay published: {outputs:?}"
        );
        assert!(
            !outputs.contains(&2),
            "{scenario}: output B must not publish usable capability: {outputs:?}"
        );
        let client = connect_producer_for(
            &runtime,
            1,
            1,
            Some(vec!["primary".to_string(), "secondary".to_string()]),
        );
        {
            let request = submit_frame_to_alias(&client, 1, "primary", None, &descriptor());
            let mut accepted = false;
            loop {
                match next_request_event(&client, request) {
                    EventKind::Accepted { frame_id: 1, .. } => accepted = true,
                    EventKind::Presented { frame_id: 1, .. } => {
                        assert!(accepted);
                        break;
                    }
                    EventKind::Error { reason, detail, .. } => panic!(
                        "{scenario}: output A rejected: {reason:?} {detail:?} diag {:?}",
                        plane.lock().expect("render plane").last_rejection()
                    ),
                    _ => continue,
                }
            }
        }
        let tickets_after_a = std::fs::read_to_string(&fixture.tickets_file)
            .expect("ticket log")
            .lines()
            .count();
        assert!(
            tickets_after_a > 0,
            "{scenario}: output A must sign Worker tickets"
        );
        let request = submit_frame_to_alias(&client, 2, "secondary", None, &descriptor());
        match next_request_event(&client, request) {
            EventKind::Error { .. } => {}
            other => panic!("{scenario}: output B must be rejected, got {other:?}"),
        }
        let tickets_after_b = std::fs::read_to_string(&fixture.tickets_file)
            .expect("ticket log")
            .lines()
            .count();
        assert_eq!(
            tickets_after_a, tickets_after_b,
            "{scenario}: output B must not issue a Worker ticket"
        );
    }
}

#[test]
fn output_generation_change_withdraws_only_the_changed_output() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    write_profiles_for_formats(&fixture, "vulkan", &[FOURCC_XR24]);
    let runtime = managed_two_output_composition_runtime(dir.path(), fixture.provider.clone());
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1, 2])
        .expect("device configured");
    plane.lock().expect("render plane").login_domain(1, 1);
    let initial = snapshot_outputs(&plane, fixture.device.rdev);
    assert!(initial.contains(&1) && initial.contains(&2), "{initial:?}");
    let client = connect_producer_for(
        &runtime,
        1,
        1,
        Some(vec!["primary".to_string(), "secondary".to_string()]),
    );
    expect_presented_to_alias(&client, 1, "primary");
    assert!(
        runtime
            .engine()
            .lock()
            .expect("engine")
            .reprobe_output(2, 2),
        "engine output generation must advance"
    );
    expect_presented_to_alias(&client, 2, "primary");
    let after_change = snapshot_outputs(&plane, fixture.device.rdev);
    assert!(
        after_change.contains(&1),
        "output A must remain published: {after_change:?}"
    );
    assert!(
        !after_change.contains(&2),
        "output B must be withdrawn after its generation changed: {after_change:?}"
    );
    let tickets_before_b = std::fs::read_to_string(&fixture.tickets_file)
        .expect("ticket log")
        .lines()
        .count();
    let request = submit_frame_to_alias(&client, 3, "secondary", None, &descriptor());
    match next_request_event(&client, request) {
        EventKind::Error { .. } => {}
        other => panic!("changed output must reject: {other:?}"),
    }
    let tickets_after_b = std::fs::read_to_string(&fixture.tickets_file)
        .expect("ticket log")
        .lines()
        .count();
    assert_eq!(
        tickets_before_b, tickets_after_b,
        "changed output must not issue a Worker ticket"
    );
}

#[test]
fn shared_acquire_readiness_rejects_pure_hangup_without_side_effects() {
    // Direct-scanout path: the Engine gate rejects a pure HUP fence before any
    // terminal commit, even though this path never enters a Worker.
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let runtime = recording_runtime(
        dir.path(),
        OutputConfig::standard("primary", WIDTH, HEIGHT),
        fixture.provider.clone(),
        recorded.clone(),
        false,
    );
    let client = connect_producer(&runtime);
    let plane = runtime.render_plane().expect("render plane");
    let request = submit_frame_with_fence(&client, 1, "primary", hung_up_fence());
    match next_request_event(&client, request) {
        EventKind::Error { reason, detail, .. } => {
            assert_eq!(reason, Reason::NotReady);
            assert_eq!(detail.as_deref(), Some("acquire fence not ready"));
        }
        other => panic!("pure HUP must be rejected, got {other:?}"),
    }
    assert!(recorded.lock().expect("recorded").is_empty());
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
    }
    assert!(!fixture.tickets_file.exists());
    let request = submit_frame_with_fence(&client, 2, "primary", ready_fence());
    let mut accepted = false;
    loop {
        match next_request_event(&client, request) {
            EventKind::Accepted { frame_id: 2, .. } => accepted = true,
            EventKind::Presented { frame_id: 2, .. } => {
                assert!(accepted);
                break;
            }
            EventKind::Error { reason, detail, .. } => {
                panic!("valid fence must commit: {reason:?} {detail:?}")
            }
            _ => continue,
        }
    }
    assert_eq!(recorded.lock().expect("recorded").len(), 1);

    // Worker path: the same readiness gate rejects before ticket issuance or
    // dispatch, and a valid fence still executes and presents.
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "current");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let client = connect_producer(&runtime);
    let request = submit_frame_with_fence(&client, 1, "primary", hung_up_fence());
    match next_request_event(&client, request) {
        EventKind::Error { reason, detail, .. } => {
            assert_eq!(reason, Reason::NotReady);
            assert_eq!(detail.as_deref(), Some("acquire fence not ready"));
        }
        other => panic!("pure HUP must be rejected, got {other:?}"),
    }
    assert!(
        !fixture.tickets_file.exists(),
        "rejected acquire fence must not dispatch a Worker task"
    );
    {
        let plane = plane.lock().expect("render plane");
        assert_eq!(plane.admitted_count(), 0);
        assert!(plane.read_tickets().is_empty());
    }
    let request = submit_frame_with_fence(&client, 2, "primary", ready_fence());
    let mut accepted = false;
    loop {
        match next_request_event(&client, request) {
            EventKind::Accepted { frame_id: 2, .. } => accepted = true,
            EventKind::Presented { frame_id: 2, .. } => {
                assert!(accepted);
                break;
            }
            EventKind::Error { reason, detail, .. } => {
                panic!("valid fence must commit: {reason:?} {detail:?}")
            }
            _ => continue,
        }
    }
    assert_eq!(
        std::fs::read_to_string(&fixture.tickets_file)
            .expect("ticket log")
            .lines()
            .count(),
        1
    );
}

#[test]
fn fault_record_keeps_original_instance_binding_across_recovery() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "rebuild-once");
    let (runtime, plane) = scripted_ready_runtime(dir.path(), &fixture);
    let gpu = fixture.device.rdev;
    let old_binding = plane
        .lock()
        .expect("render plane")
        .backends()
        .binding(gpu)
        .expect("old binding");
    let client = connect_producer_for(&runtime, 1, 1, Some(vec!["primary".to_string()]));
    let request = submit_frame(&client, 1);
    let event = next_request_event(&client, request);
    let EventKind::Error { detail, .. } = &event else {
        panic!("expected rejection, got {event:?}");
    };
    assert_eq!(*detail, None, "producer message must stay protocol-only");
    let producer_debug = format!("{event:?}");
    assert!(!producer_debug.contains("api_instance_lost"));
    assert!(!producer_debug.contains("/dev/dri"));
    assert!(!producer_debug.contains("worker rejected"));
    assert!(!producer_debug.contains("completion_unknown"));
    assert!(!producer_debug.contains("stage"));

    expect_presented(&client, 2);
    let new_binding = plane
        .lock()
        .expect("render plane")
        .backends()
        .binding(gpu)
        .expect("new binding");
    assert!(
        new_binding.api_instance_generation > old_binding.api_instance_generation,
        "recovery must rotate the API instance"
    );
    let response = runtime.control_request(
        SeatTarget {
            seat_id: 1,
            seat_generation: runtime.generation(),
        },
        ControlRequest::RenderDiagnostics,
    );
    let ControlResponse::RenderDiagnostics { json } = response else {
        panic!("expected authorized render diagnostics, got {response:?}");
    };
    let value: serde_json::Value = serde_json::from_str(&json).expect("diagnostics json");
    let faults = value
        .get("faults")
        .and_then(|faults| faults.as_array())
        .expect("faults array");
    let fault = faults
        .iter()
        .find(|fault| fault.get("frame_id").and_then(|id| id.as_u64()) == Some(1))
        .expect("fault record for frame 1");
    assert_eq!(
        fault.get("stage").and_then(|stage| stage.as_str()),
        Some("binding")
    );
    assert_eq!(
        fault.get("reason_key").and_then(|reason| reason.as_str()),
        Some("api_instance_lost")
    );
    assert_eq!(fault.get("gpu").and_then(|gpu| gpu.as_u64()), Some(gpu));
    let binding = fault.get("binding").expect("fault binding");
    assert_eq!(
        binding
            .get("gpu_generation")
            .and_then(|value| value.as_u64()),
        Some(old_binding.gpu_generation)
    );
    assert_eq!(
        binding
            .get("worker_generation")
            .and_then(|value| value.as_u64()),
        Some(old_binding.worker_generation)
    );
    assert_eq!(
        binding
            .get("api_instance_generation")
            .and_then(|value| value.as_u64()),
        Some(old_binding.api_instance_generation)
    );
    assert_eq!(
        binding
            .get("authority_generation")
            .and_then(|value| value.as_u64()),
        Some(old_binding.authority_generation)
    );
    assert_eq!(
        binding
            .get("topology_generation")
            .and_then(|value| value.as_u64()),
        Some(old_binding.topology_generation)
    );
    assert_ne!(
        binding
            .get("api_instance_generation")
            .and_then(|value| value.as_u64()),
        Some(new_binding.api_instance_generation),
        "fault record must point at the old instance, not the recovered one"
    );
    let task_id = std::fs::read_to_string(&fixture.tickets_file)
        .expect("ticket log")
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|token| token.parse::<u64>().ok())
        .expect("first worker ticket id");
    assert_eq!(
        fault.get("task_id").and_then(|id| id.as_u64()),
        Some(task_id),
        "fault record must carry the exact original task id"
    );
}

struct RetirementLatchingProvider {
    inner: Arc<dyn RenderDeviceProvider>,
    active: Arc<std::sync::atomic::AtomicBool>,
    gpu: GpuId,
    entered: PathBuf,
    release: PathBuf,
}

impl RenderDeviceProvider for RetirementLatchingProvider {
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
        if gpu == self.gpu && self.active.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = std::fs::write(&self.entered, "1");
            while !self.release.exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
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
        self.inner.execute_software_task(request, timeout)
    }

    fn execute_hardware_task(
        &self,
        gpu: GpuId,
        ticket: &seatloom_protocol::worker::TaskTicketRecord,
        fds: Vec<std::os::fd::OwnedFd>,
        timeout: Duration,
    ) -> Option<seatloomd::render_plane::HardwareTaskResult> {
        self.inner.execute_hardware_task(gpu, ticket, fds, timeout)
    }

    fn take_rebuild_request(
        &self,
        gpu: GpuId,
    ) -> Option<seatloom_protocol::worker::WorkerRebuildRequest> {
        self.inner.take_rebuild_request(gpu)
    }

    fn worker_pid(&self, gpu: GpuId) -> Option<u32> {
        self.inner.worker_pid(gpu)
    }

    fn worker_generation(&self, gpu: GpuId) -> Option<u64> {
        self.inner.worker_generation(gpu)
    }
}

#[test]
fn retirement_wait_on_one_gpu_does_not_hold_locks_or_block_other_gpu() {
    let dir = tempfile::tempdir().expect("temp dir");
    let fixture = scripted_device_fixture(dir.path(), "two-gpu-retire");
    let device_two = second_device(dir.path());
    write_profiles_for_devices(&fixture, "vulkan", &[&fixture.device, &device_two]);
    let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let retire_entered = dir.path().join("retire-entered");
    let retire_release = dir.path().join("retire-release");
    let provider: Arc<dyn RenderDeviceProvider> = Arc::new(RetirementLatchingProvider {
        inner: fixture.provider.clone(),
        active: active.clone(),
        gpu: device_two.rdev,
        entered: retire_entered.clone(),
        release: retire_release.clone(),
    });
    let runtime = managed_two_output_composition_runtime(dir.path(), provider);
    let plane = runtime.render_plane().expect("managed render plane");
    plane.lock().expect("render plane").set_now_ns(1_000);
    runtime
        .configure_managed_render_device(&fixture.device, &[1])
        .expect("gpu 1 configured");
    runtime
        .configure_managed_render_device(&device_two, &[2])
        .expect("gpu 2 configured");
    {
        let mut plane = plane.lock().expect("render plane");
        plane.login_domain(1, 1);
        plane.login_domain(2, 1);
    }
    active.store(true, std::sync::atomic::Ordering::SeqCst);
    let client_primary = connect_producer_for(&runtime, 1, 1, Some(vec!["primary".to_string()]));
    let client_secondary =
        connect_producer_for(&runtime, 2, 2, Some(vec!["secondary".to_string()]));
    let old_pid = worker_pid(&fixture);
    let before = request_instances(&fixture);

    let request = submit_frame_to_alias(&client_secondary, 1, "secondary", None, &descriptor());
    let event = next_request_event(&client_secondary, request);
    let (wire_detail, diagnostic) = error_diagnostics(event, &plane);
    assert_eq!(wire_detail, None);
    assert!(diagnostic.contains("api_instance_lost"), "{diagnostic}");

    std::thread::scope(|scope| {
        let client_secondary = &client_secondary;
        let submit = scope.spawn(move || {
            expect_presented_to_alias(client_secondary, 2, "secondary");
        });
        for _ in 0..1000 {
            if retire_entered.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            retire_entered.exists(),
            "gpu 2 retirement never reached the provider latch"
        );
        {
            let engine = runtime.engine();
            let _engine = engine.lock().expect("engine lock must be free");
            let _plane = plane.lock().expect("render plane lock must be free");
        }
        let started = std::time::Instant::now();
        expect_presented(&client_primary, 1);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "gpu 1 request waited on gpu 2 retirement"
        );
        assert!(
            retire_entered.exists(),
            "gpu 1 must finish before gpu 2 retirement is released"
        );
        std::fs::write(&retire_release, "1").expect("release retirement latch");
        submit.join().expect("secondary thread");
    });

    let after = request_instances(&fixture);
    assert!(
        after.len() > before.len() + 1,
        "retired worker must be replaced with a new probe: before={before:?} after={after:?}"
    );
    assert_ne!(
        worker_pid(&fixture),
        old_pid,
        "old worker process must retire"
    );
    assert!(
        after.last().map(|entry| entry.1) > before.last().map(|entry| entry.1),
        "retirement must allocate a new worker generation"
    );
}

#[test]
fn display_reset_and_hotplug_wait_for_worker_retirement_outside_locks() {
    for action in ["gpu_reset", "hotplug"] {
        let label = action;
        let dir = tempfile::tempdir().expect("temp dir");
        let fixture = scripted_device_fixture(dir.path(), "two-gpu-retire");
        let device_two = second_device(dir.path());
        write_profiles_for_devices(&fixture, "vulkan", &[&fixture.device, &device_two]);
        let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let retire_entered = dir.path().join(format!("{label}-retire-entered"));
        let retire_release = dir.path().join(format!("{label}-retire-release"));
        let provider: Arc<dyn RenderDeviceProvider> = Arc::new(RetirementLatchingProvider {
            inner: fixture.provider.clone(),
            active: active.clone(),
            gpu: device_two.rdev,
            entered: retire_entered.clone(),
            release: retire_release.clone(),
        });
        let runtime = managed_two_output_runtime(dir.path(), provider, true);
        let display = runtime.display().expect("display manager");
        let commands = runtime.commands();
        let plane = runtime.render_plane().expect("managed render plane");
        plane.lock().expect("render plane").set_now_ns(1_000);
        runtime
            .configure_managed_render_device(&fixture.device, &[1])
            .expect("gpu 1 configured");
        runtime
            .configure_managed_render_device(&device_two, &[2])
            .expect("gpu 2 configured");
        {
            let mut plane = plane.lock().expect("render plane");
            plane.login_domain(1, 1);
            plane.login_domain(2, 1);
        }
        let client_primary =
            connect_producer_for(&runtime, 1, 1, Some(vec!["primary".to_string()]));
        active.store(true, std::sync::atomic::Ordering::SeqCst);
        std::thread::scope(|scope| {
            let plane = &plane;
            let retire_entered = &retire_entered;
            let display = display.clone();
            let entered_path = retire_entered.clone();
            let command = if label == "gpu_reset" {
                DisplayCommand::Authority(AuthorityKind::GpuReset)
            } else {
                DisplayCommand::Hotplug {
                    layout_generation: 2,
                }
            };
            assert!(
                commands.enqueue(command),
                "{label}: enqueue display command"
            );
            let control = scope.spawn(move || {
                let mut manager = display.lock().expect("display manager");
                while !entered_path.exists() {
                    manager.poll();
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            for _ in 0..1000 {
                if retire_entered.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(
                retire_entered.exists(),
                "{label}: gpu 2 retirement never reached the provider latch"
            );
            assert!(
                plane.try_lock().is_ok(),
                "{label}: shared render plane lock must be free during Worker wait"
            );
            assert!(
                runtime.engine().try_lock().is_ok(),
                "{label}: engine lock must be free during Worker wait"
            );
            let started = std::time::Instant::now();
            let request_id = submit_frame(&client_primary, 1);
            let event = client_primary
                .next_event(Some(Duration::from_secs(2)))
                .expect("other public connection receives a response");
            assert_eq!(event.request_id, request_id);
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{label}: primary connection waited on gpu 2 retirement"
            );
            assert!(retire_entered.exists());
            std::fs::write(&retire_release, "1").expect("release retirement latch");
            control.join().expect("display command thread");
            assert!(
                commands.is_empty(),
                "{label}: reset/hotplug command must be consumed"
            );
        });
    }
}
