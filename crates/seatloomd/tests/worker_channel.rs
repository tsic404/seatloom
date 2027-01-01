use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use nix::time::{clock_gettime, ClockId};
use seatloom_protocol::worker::{
    validate_image_resource, validate_task_receipt, validate_ticket_admission, GenerationBinding,
    ImageResourceRef, PlanNode, PlaneRecord, ResourcePurpose, SyncBinding, TaskBudget, TaskInput,
    TaskTicketRecord, WORKER_SCHEMA_VERSION,
};
use seatloomd::managed_session::DeviceNode;
use seatloomd::render_plane::{ProbeRequest, RenderDeviceProvider};
use seatloomd::render_workers::{ManagedRenderDeviceProvider, ManagedRenderWorkerConfig};
use seatloomd::worker_control::ControlPlaneLedger;

const FOURCC_XR24: u32 = 0x3432_5258;
const GPU: u64 = 1;
type ResourceMutation = Box<dyn Fn(&mut ImageResourceRef)>;

fn host_now_ns() -> u64 {
    let spec = clock_gettime(ClockId::CLOCK_MONOTONIC).expect("monotonic clock");
    spec.tv_sec() as u64 * 1_000_000_000 + spec.tv_nsec() as u64
}

fn device_fixture(root: &Path, log_file: &Path) -> (DeviceNode, ManagedRenderDeviceProvider) {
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
    let executable = root.join("hardware-worker");
    let script = r#"#!/usr/bin/env python3
import array, json, os, socket, struct, sys, time

LOG = "__LOG__"
FOURCC = __FOURCC__
sock = socket.socket(fileno=0)


def recv_record():
    data, anc, _flags, _addr = sock.recvmsg(4 * 1024 * 1024, socket.CMSG_SPACE(4 * 16))
    fds = []
    for level, typ, cdata in anc:
        if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
            count = len(cdata) // 4
            fds.extend(struct.unpack('<' + 'i' * count, cdata[:count * 4]))
    if len(data) < 8:
        return None, None, []
    length, _schema, kind = struct.unpack('<IHH', data[:8])
    return kind, json.loads(data[8:8 + length]), fds


def send_record(kind, obj):
    body = json.dumps(obj).encode()
    sock.send(struct.pack('<IHH', len(body), 1, kind) + body)


def send_receipt_with_product(ticket, receipt):
    image = next(r for r in ticket['inputs'] if r.get('kind') == 'image')
    plane = image['planes'][0]
    width, height = image['width'], image['height']
    offset, stride, modifier = plane['offset'], plane['stride'], plane['modifier']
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
    body = json.dumps(receipt).encode()
    sock.sendmsg([struct.pack('<IHH', len(body), 1, 4) + body],
                 [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])
    os.close(fd)


def log(line):
    with open(LOG, 'a') as handle:
        handle.write(line + '\n')


def pause_for_test(request):
    if request.get('gpu') == 2 and os.path.exists(LOG + '.block'):
        open(LOG + '.entered', 'w').close()
        while not os.path.exists(LOG + '.release'):
            time.sleep(0.01)


def rejection(ticket, now, stage, reason):
    return {
        'task_id': ticket['task_id'], 'binding': ticket['binding'],
        'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'],
        'actual_api': ticket['selected_api'], 'actual_device': 'worker', 'actual_queue': 'none',
        'started_ns': now, 'ended_ns': now, 'node_results': [],
        'budget_consumed': {'reserved_execution_ns': 0, 'memory_bytes': 0, 'queue_count': 0, 'object_count': 0, 'sync_wait_limit_ns': 0},
        'sync_proof': {'acquired': False, 'released': False, 'kind': 'none', 'evidence': ''},
        'settlements': [], 'rejection': {'stage': stage, 'reason_key': reason}, 'software': None,
    }


def probe_response(request):
    binding = request['binding']
    keys = ['api_version', 'driver_version', 'egl_platform_base', 'gbm_platform', 'surfaceless',
            'dma_buf_import', 'dma_buf_export', 'native_fence_sync_file', 'timeline',
            'color_conversion', 'plane_constraints']
    items = []
    for output in request.get('outputs') or [1]:
        combination = {
            'api': 'vulkan',
            'gpu_generation': binding['gpu_generation'],
            'api_instance_generation': binding['api_instance_generation'],
            'fourcc': FOURCC, 'modifier': 0, 'direction': 'import',
            'sync_type': 1, 'output': output, 'plane_constraint': 'full_composition',
        }
        for key in keys:
            items.append({
                'key': key, 'api': 'vulkan', 'combination': combination,
                'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe',
            })
        items.append({
            'key': 'format:%08x:%016x' % (FOURCC, 0), 'api': 'vulkan',
            'combination': combination,
            'result': 'verified', 'observed': 'fixture', 'evidence_source': 'worker_probe',
        })
    notice = None
    if binding['api_instance_generation'] > 1:
        previous = dict(binding)
        previous['api_instance_generation'] = binding['api_instance_generation'] - 1
        notice = {
            'previous': previous,
            'new_api_instance_generation': binding['api_instance_generation'],
            'reason_key': 'api_instance_rebuild',
        }
    return {
        'request_id': request['request_id'], 'gpu': request['gpu'], 'binding': binding,
        'proofs': [{
            'api': 'vulkan', 'fence_proven': True, 'acquire_proven': True, 'release_proven': True,
            'formats': [{'fourcc': FOURCC, 'modifier': 0}], 'sync_types': [1],
            'max_width': 4096, 'max_height': 4096, 'effects': [],
        }],
        'software': None, 'items': items,
        'retained_objects': [
            {'kind': 'vk_instance', 'binding': binding},
            {'kind': 'vk_device', 'binding': binding},
            {'kind': 'vk_queue', 'binding': binding},
        ],
        'rebuild_notice': notice, 'declared_fd_count': 0,
    }


kind, request, _fds = recv_record()
if kind != 1:
    sys.exit(2)
pause_for_test(request)
send_record(2, probe_response(request))

while True:
    kind, ticket, fds = recv_record()
    if kind is None:
        break
    if kind == 1:
        if os.path.exists(LOG + '.fail-reprobe'):
            sys.exit(3)
        pause_for_test(ticket)
        send_record(2, probe_response(ticket))
        continue
    if kind != 3:
        continue
    task_id = ticket['task_id']
    log('received %d %d' % (task_id, len(fds)))
    if (ticket.get('binding', {}).get('gpu_generation') == 3
            and os.path.exists(LOG + '.block-task')):
        open(LOG + '.task-entered', 'w').close()
        while not os.path.exists(LOG + '.task-release'):
            time.sleep(0.01)
    if ticket['declared_fd_count'] != len(fds):
        send_record(4, rejection(ticket, time.monotonic_ns(), 'transfer', 'fd_count_mismatch'))
        continue
    ok = True
    reason = ''
    total_read = 0
    for resource in ticket['inputs']:
        if resource.get('kind') != 'image':
            continue
        planes = resource.get('planes', [])
        if resource['plane_count'] != len(planes):
            ok, reason = False, 'plane_count_mismatch'
            break
        for plane in planes:
            index = plane.get('fd_index')
            if (index is None or index >= len(fds) or plane.get('offset') is None
                    or plane.get('stride') is None or plane.get('modifier') is None):
                ok, reason = False, 'plane_record_invalid'
                break
            try:
                data = os.pread(fds[index], plane['offset'] + plane['stride'] * resource['height'], 0)
                total_read += len(data)
            except OSError:
                ok, reason = False, 'plane_read_failed'
                break
        if not ok:
            break
        for sync_name in ('acquire_sync', 'release_sync'):
            sync = resource.get(sync_name) or {}
            sync_kind = sync.get('kind')
            if sync_kind == 'sync_file':
                sync_fd = sync.get('fd_index')
                if sync_fd is None:
                    ok, reason = False, 'sync_file_missing_fd'
                elif sync_fd >= len(fds):
                    ok, reason = False, 'sync_file_fd_index_out_of_bounds'
            elif sync_kind == 'timeline':
                if sync.get('handle') is None:
                    ok, reason = False, 'timeline_missing_handle'
                elif sync.get('point_ns') is None:
                    ok, reason = False, 'timeline_missing_point'
                elif (sync.get('device_generation') != ticket['binding']['gpu_generation']
                      or sync.get('object_generation') != ticket['binding']['api_instance_generation']):
                    ok, reason = False, 'sync_generation_mismatch'
            if not ok:
                break
        if not ok:
            break
    if not ok:
        log('rejected %d %s' % (task_id, reason))
        send_record(4, rejection(ticket, time.monotonic_ns(), 'transfer', reason))
        continue
    started = time.monotonic_ns()
    log('executed %d %d %d' % (task_id, len(fds), total_read))
    node_results = [
        {'node_id': node['node_id'], 'outcome': 'completed', 'detail': 'fixture executed'}
        for node in ticket['plan_nodes']
    ]
    settlements = []
    for resource in ticket['inputs']:
        settlements.append({
            'reader_ticket': resource['reader_ticket'], 'settled': True,
            'evidence': 'worker released the imported resource',
        })
    receipt = {
        'task_id': task_id, 'binding': ticket['binding'],
        'selected_api': ticket['selected_api'], 'capability_combo': ticket['capability_combo'],
        'actual_api': ticket['selected_api'], 'actual_device': 'renderD128',
        'actual_queue': 'vk_queue_0', 'started_ns': started,
        'ended_ns': max(started, time.monotonic_ns()), 'node_results': node_results,
        'budget_consumed': {
            'reserved_execution_ns': 1, 'memory_bytes': 1, 'queue_count': 1,
            'object_count': 1, 'sync_wait_limit_ns': 1,
        },
        'sync_proof': {
            'acquired': True, 'released': True, 'kind': 'sync_file',
            'evidence': 'worker waited on the acquire fence and signalled release',
        },
        'settlements': settlements, 'rejection': None, 'software': None,
    }
    send_receipt_with_product(ticket, receipt)
"#
    .replace("__LOG__", &log_file.display().to_string())
    .replace("__FOURCC__", &FOURCC_XR24.to_string());
    std::fs::write(&executable, script).expect("worker script");
    let mut permissions = std::fs::metadata(&executable)
        .expect("script metadata")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&executable, permissions).expect("script permissions");
    let provider = ManagedRenderDeviceProvider::with_worker(ManagedRenderWorkerConfig {
        executable,
        profiles: root.join("profiles.json"),
        sysfs_root: sysfs,
        service_uid: None,
        probe_timeout: Duration::from_secs(5),
    });
    (device, provider)
}

fn binding(api_instance_generation: u64) -> GenerationBinding {
    GenerationBinding {
        authority_generation: 3,
        gpu_generation: 2,
        topology_generation: 4,
        worker_generation: 5,
        api_instance_generation,
    }
}

fn probe(
    provider: &ManagedRenderDeviceProvider,
    device: &DeviceNode,
    binding: GenerationBinding,
) -> seatloomd::render_plane::ProbeEvidence {
    provider
        .probe(&ProbeRequest {
            gpu: GPU,
            gpu_generation: binding.gpu_generation,
            worker_generation: binding.worker_generation,
            topology_generation: binding.topology_generation,
            authority_generation: binding.authority_generation,
            api_instance_generation: binding.api_instance_generation,
            capability_revision: 6,
            device: device.clone(),
            outputs: vec![1],
        })
        .expect("hardware probe evidence")
}

fn image_resource(binding: GenerationBinding, reader_ticket: u64) -> ImageResourceRef {
    ImageResourceRef {
        resource_id: 70,
        content_revision: 3,
        purpose: ResourcePurpose::Read,
        auth_generation: binding.authority_generation,
        device_generation: binding.gpu_generation,
        api_instance_generation: binding.api_instance_generation,
        reader_ticket,
        width: 16,
        height: 4,
        fourcc: FOURCC_XR24,
        plane_count: 2,
        planes: vec![
            PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(0),
                stride: Some(64),
                modifier: Some(0),
            },
            PlaneRecord {
                order: Some(1),
                fd_index: Some(0),
                offset: Some(32),
                stride: Some(64),
                modifier: Some(0),
            },
        ],
        acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
        release_sync: SyncBinding::SyncFile { fd_index: Some(1) },
    }
}

fn ticket(binding: GenerationBinding, task_id: u64, reader_ticket: u64) -> TaskTicketRecord {
    let now = host_now_ns();
    TaskTicketRecord {
        schema_version: WORKER_SCHEMA_VERSION,
        task_id,
        parent_frame_id: 100,
        parent_task_id: None,
        binding,
        capability_revision: 6,
        domain_id: 9,
        authorization_revision: binding.authority_generation,
        output_id: 1,
        output_generation: 1,
        content_revision: 3,
        selected_api: "vulkan".to_string(),
        capability_combo: "vulkan:xr24:0:sync1".to_string(),
        plan_nodes: vec![PlanNode {
            node_id: 1,
            operation: "compose".to_string(),
            inputs: vec![0],
            output: 1,
        }],
        inputs: vec![TaskInput::Image(image_resource(binding, reader_ticket))],
        budget: TaskBudget {
            reserved_execution_ns: 1_000_000_000,
            memory_bytes: 1 << 20,
            queue_count: 2,
            object_count: 4,
            sync_wait_limit_ns: 500_000_000,
        },
        deadline_ns: now + 5_000_000_000,
        latest_start_ns: now + 2_000_000_000,
        declared_fd_count: 2,
    }
}

fn data_fd(payload: &[u8]) -> OwnedFd {
    use std::io::Write;
    let mut file = tempfile::tempfile().expect("backing file");
    file.write_all(payload).expect("backing payload");
    OwnedFd::from(file)
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn hardware_worker_receives_plane_and_sync_fds_and_returns_bound_receipt() {
    let root = tempfile::tempdir().expect("tempdir");
    let log = root.path().join("worker.log");
    let (device, provider) = device_fixture(root.path(), &log);
    let evidence = probe(&provider, &device, binding(1));
    assert!(!evidence.items.is_empty());
    assert_eq!(evidence.retained_objects.len(), 3);
    assert!(evidence
        .retained_objects
        .iter()
        .all(|object| object.binding == binding(1)));
    let plane_read = data_fd(&[7u8; 1024]);
    let sync_read = data_fd(&[1u8; 8]);
    let ticket = ticket(binding(1), 55, 42);
    let result = provider
        .execute_hardware_task(
            GPU,
            &ticket,
            vec![plane_read, sync_read],
            Duration::from_secs(5),
        )
        .expect("hardware receipt");
    let receipt = result.receipt;
    let log = read_log(&log);
    assert!(
        receipt.rejection.is_none(),
        "rejection {:?} log {log}",
        receipt.rejection
    );
    assert_eq!(receipt.actual_api, "vulkan");
    assert_eq!(receipt.binding, binding(1));
    let validation = validate_task_receipt(&receipt, &ticket).expect("receipt validates");
    assert_eq!(validation.settled_readers, vec![42]);
    assert!(validation.unsettled_readers.is_empty());
    assert!(log.contains("received 55 2"), "log was {log}");
    assert!(log.contains("executed 55 2 "), "log was {log}");
}

#[test]
fn hardware_worker_refuses_mismatched_fd_count_and_binding_before_execution() {
    let root = tempfile::tempdir().expect("tempdir");
    let log = root.path().join("worker.log");
    let (device, provider) = device_fixture(root.path(), &log);
    probe(&provider, &device, binding(1));
    let plane_read = data_fd(&[7u8; 1024]);
    let sync_read = data_fd(&[1u8; 8]);
    let mut wrong_count = ticket(binding(1), 56, 43);
    wrong_count.declared_fd_count = 1;
    assert!(provider
        .execute_hardware_task(
            GPU,
            &wrong_count,
            vec![plane_read, sync_read],
            Duration::from_secs(5)
        )
        .is_none());
    let plane_read = data_fd(&[7u8; 1024]);
    let sync_read = data_fd(&[1u8; 8]);
    let wrong_binding = ticket(binding(2), 57, 44);
    assert!(provider
        .execute_hardware_task(
            GPU,
            &wrong_binding,
            vec![plane_read, sync_read],
            Duration::from_secs(5)
        )
        .is_none());
    let log = read_log(&log);
    assert!(!log.contains("received 56"), "log was {log}");
    assert!(!log.contains("received 57"), "log was {log}");
    assert!(!log.contains("executed"), "log was {log}");
}

#[test]
fn api_instance_only_rebuild_closes_old_binding_until_reprobe() {
    let root = tempfile::tempdir().expect("tempdir");
    let log = root.path().join("worker.log");
    let (device, provider) = device_fixture(root.path(), &log);
    let first = probe(&provider, &device, binding(1));
    assert!(first.rebuild_notice.is_none());
    let first_ticket = ticket(binding(1), 60, 50);
    let plane_read = data_fd(&[7u8; 1024]);
    let sync_read = data_fd(&[1u8; 8]);
    assert!(provider
        .execute_hardware_task(
            GPU,
            &first_ticket,
            vec![plane_read, sync_read],
            Duration::from_secs(5)
        )
        .is_some());
    let second = probe(&provider, &device, binding(2));
    let rebuild = second.rebuild_notice.expect("worker reports rebuild");
    assert_eq!(rebuild.previous.api_instance_generation, 1);
    assert_eq!(rebuild.new_api_instance_generation, 2);
    assert!(second
        .retained_objects
        .iter()
        .all(|object| object.binding == binding(2)));
    let mut control = ControlPlaneLedger::new();
    control.start_api_instance(GPU, binding(2), 7);
    control
        .record_rebuild_notice(GPU, rebuild)
        .expect("rebuild notice is recorded for the new generation");
    let plane_read = data_fd(&[7u8; 1024]);
    let sync_read = data_fd(&[1u8; 8]);
    let stale = ticket(binding(1), 61, 51);
    assert!(provider
        .execute_hardware_task(
            GPU,
            &stale,
            vec![plane_read, sync_read],
            Duration::from_secs(5)
        )
        .is_none());
    let plane_read = data_fd(&[7u8; 1024]);
    let sync_read = data_fd(&[1u8; 8]);
    let fresh = ticket(binding(2), 62, 52);
    assert!(provider
        .execute_hardware_task(
            GPU,
            &fresh,
            vec![plane_read, sync_read],
            Duration::from_secs(5)
        )
        .is_some());
    let log = read_log(&log);
    assert!(!log.contains("received 61"), "log was {log}");
    assert!(log.contains("executed 62 2 "), "log was {log}");
}

#[test]
fn ticket_and_sync_bindings_reject_before_any_worker_read() {
    let binding = binding(1);
    let base = ticket(binding, 70, 60);
    let now = host_now_ns();
    let seen = std::collections::BTreeSet::new();
    let revoked = std::collections::BTreeSet::new();

    let mut count_mismatch = base.clone();
    count_mismatch.declared_fd_count = 1;
    assert_eq!(
        validate_ticket_admission(&count_mismatch, &binding, 6, now, &seen, &revoked, 2)
            .unwrap_err()
            .reason_key,
        "fd_count_mismatch"
    );

    let gpu_generation = binding.gpu_generation;
    let api_instance_generation = binding.api_instance_generation;
    let cases: Vec<(ResourceMutation, &str)> = vec![
        (
            Box::new(|r| r.planes[1].fd_index = Some(2)),
            "plane_fd_index_out_of_bounds",
        ),
        (
            Box::new(|r| r.planes[0].offset = None),
            "missing_plane_offset",
        ),
        (
            Box::new(|r| r.planes[0].stride = None),
            "missing_plane_stride",
        ),
        (
            Box::new(|r| r.planes[0].modifier = None),
            "missing_plane_modifier",
        ),
        (
            Box::new(|r| r.acquire_sync = SyncBinding::SyncFile { fd_index: None }),
            "sync_file_missing_fd",
        ),
        (
            Box::new(|r| r.release_sync = SyncBinding::SyncFile { fd_index: Some(3) }),
            "sync_file_fd_index_out_of_bounds",
        ),
        (
            Box::new(move |r| {
                r.acquire_sync = SyncBinding::Timeline {
                    handle: None,
                    point_ns: Some(10),
                    device_generation: Some(gpu_generation),
                    object_generation: Some(api_instance_generation),
                }
            }),
            "timeline_missing_handle",
        ),
        (
            Box::new(move |r| {
                r.release_sync = SyncBinding::Timeline {
                    handle: Some(99),
                    point_ns: None,
                    device_generation: Some(gpu_generation),
                    object_generation: Some(api_instance_generation),
                }
            }),
            "timeline_missing_point",
        ),
        (
            Box::new(move |r| {
                r.release_sync = SyncBinding::Timeline {
                    handle: Some(99),
                    point_ns: Some(10),
                    device_generation: Some(gpu_generation),
                    object_generation: Some(api_instance_generation + 1),
                }
            }),
            "sync_generation_mismatch",
        ),
    ];
    for (mutate, expected) in cases {
        let mut candidate = base.clone();
        if let TaskInput::Image(resource) = &mut candidate.inputs[0] {
            mutate(resource);
        }
        assert_eq!(
            validate_ticket_admission(&candidate, &binding, 6, now, &seen, &revoked, 2)
                .unwrap_err()
                .reason_key,
            expected
        );
    }
    // Two planes may reference one descriptor when the index is in range.
    assert!(validate_ticket_admission(&base, &binding, 6, now, &seen, &revoked, 2).is_ok());
    if let TaskInput::Image(resource) = &base.inputs[0] {
        assert!(validate_image_resource(resource, &binding, 2).is_ok());
    }
}

fn probe_request(device: &DeviceNode, gpu: u64, binding: GenerationBinding) -> ProbeRequest {
    ProbeRequest {
        gpu,
        gpu_generation: binding.gpu_generation,
        worker_generation: binding.worker_generation,
        topology_generation: binding.topology_generation,
        authority_generation: binding.authority_generation,
        api_instance_generation: binding.api_instance_generation,
        capability_revision: 6,
        device: device.clone(),
        outputs: vec![1],
    }
}

#[test]
fn failed_in_place_probe_retires_the_worker_until_a_new_generation_is_requested() {
    let root = tempfile::tempdir().expect("tempdir");
    let log = root.path().join("worker.log");
    let (device, provider) = device_fixture(root.path(), &log);
    let first = probe(&provider, &device, binding(1));
    assert_eq!(first.binding.worker_generation, 5);
    let first_pid = provider.worker_pid(GPU).expect("worker pid");

    let fail_marker = root.path().join("worker.log.fail-reprobe");
    std::fs::write(&fail_marker, "1").expect("fail marker");
    let failed = provider.probe(&probe_request(&device, GPU, binding(2)));
    assert!(failed.is_none(), "failed in-place probe must not publish");
    assert!(
        provider.worker_pid(GPU).is_none(),
        "failed in-place probe must retire the old process"
    );

    std::fs::remove_file(&fail_marker).expect("clear fail marker");
    let mut replacement = binding(2);
    replacement.worker_generation = 6;
    let evidence = probe(&provider, &device, replacement);
    assert_eq!(evidence.binding.worker_generation, 6);
    let replacement_pid = provider.worker_pid(GPU).expect("replacement pid");
    assert_ne!(replacement_pid, first_pid);
}

#[test]
fn blocked_hardware_task_on_one_gpu_does_not_serialize_another_gpu() {
    let root = tempfile::tempdir().expect("tempdir");
    let log = root.path().join("worker.log");
    let (device, provider) = device_fixture(root.path(), &log);
    let binding_one = binding(1);
    let mut binding_two = binding(1);
    binding_two.gpu_generation = 3;
    assert!(provider
        .probe(&probe_request(&device, 1, binding_one))
        .is_some());
    assert!(provider
        .probe(&probe_request(&device, 2, binding_two))
        .is_some());
    std::fs::write(root.path().join("worker.log.block-task"), "1").expect("block marker");
    let entered = root.path().join("worker.log.task-entered");
    let release = root.path().join("worker.log.task-release");
    let (tx_blocked, rx_blocked) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let provider = &provider;
        let slow_ticket = ticket(binding_two, 80, 70);
        let blocked = scope.spawn(move || {
            let plane = data_fd(&[7u8; 1024]);
            let sync = data_fd(&[1u8; 8]);
            let _ = tx_blocked.send(
                provider
                    .execute_hardware_task(
                        2,
                        &slow_ticket,
                        vec![plane, sync],
                        Duration::from_secs(5),
                    )
                    .is_some(),
            );
        });
        for _ in 0..300 {
            if entered.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(entered.exists(), "slow GPU never entered its task");
        let fast_ticket = ticket(binding_one, 81, 71);
        let plane = data_fd(&[7u8; 1024]);
        let sync = data_fd(&[1u8; 8]);
        let started = std::time::Instant::now();
        let fast = provider.execute_hardware_task(
            1,
            &fast_ticket,
            vec![plane, sync],
            Duration::from_secs(2),
        );
        let elapsed = started.elapsed();
        std::fs::write(&release, "1").expect("release marker");
        blocked.join().expect("blocked task thread");
        assert!(
            fast.is_some(),
            "other GPU task must complete while one is blocked"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "other GPU waited {elapsed:?}"
        );
        assert!(rx_blocked.recv().expect("blocked result"));
    });
}

#[test]
fn slow_probe_on_one_gpu_does_not_block_another_gpu() {
    let root = tempfile::tempdir().expect("tempdir");
    let log = root.path().join("worker.log");
    let (device, provider) = device_fixture(root.path(), &log);
    std::fs::write(root.path().join("worker.log.block"), "1").expect("block marker");
    let entered = root.path().join("worker.log.entered");
    let release = root.path().join("worker.log.release");
    let (tx2, rx2) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let provider = &provider;
        let request = probe_request(&device, 2, binding(1));
        let slow = scope.spawn(move || {
            let _ = tx2.send(provider.probe(&request).is_some());
        });
        for _ in 0..300 {
            if entered.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(entered.exists(), "slow worker never received its probe");
        let (tx1, rx1) = std::sync::mpsc::channel();
        let request = probe_request(&device, 1, binding(1));
        scope.spawn(move || {
            let _ = tx1.send(provider.probe(&request).is_some());
        });
        let fast = rx1.recv_timeout(Duration::from_secs(3));
        std::fs::write(&release, "1").expect("release marker");
        let slow_result = rx2.recv_timeout(Duration::from_secs(5));
        slow.join().expect("slow probe thread");
        assert!(fast.expect("other GPU probe must not wait on the slow worker"));
        assert!(slow_result.expect("slow probe result"));
    });
}
