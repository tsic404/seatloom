//! Production Worker launch and deployment profile loading for render
//! admission (C-PD3, C-US2, C-95).
//!
//! The daemon starts one deployment-provided Worker process per render-capable
//! GPU and talks to it over an authenticated local `SOCK_SEQPACKET` channel:
//! length-prefixed, schema-versioned control records with descriptors passed
//! only as `SCM_RIGHTS` on the same message. Capability profile rows are read
//! from a protected deployment file owned by the device authority; the daemon
//! never creates or upgrades them from Worker claims.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::sys::socket::{setsockopt, socketpair, sockopt, AddressFamily, SockFlag, SockType};
use nix::unistd::{Uid, User};
use seatloom_protocol::worker::{
    decode_worker_payload, recv_worker_frame, send_worker_frame, validate_probe_response,
    validate_task_receipt, GenerationBinding, ProbeRequestRecord, ProbeResponseRecord,
    TaskReceiptRecord, TaskTicketRecord, WorkerApiProof, WorkerFrame, WorkerRebuildRequest,
    WorkerRecordKind,
};
use serde::Deserialize;

use crate::deployment::DeploymentConfig;
use crate::frame_scheduling::{DeviceProfile, ProfileKey};
use crate::gpu_workers::{ApiProof, FormatSupport, GpuId, ProbeResult, RenderApi, RenderNode};
use crate::managed_session::DeviceNode;
use crate::render_plane::{
    HardwareTaskResult, ManagedDeviceProfile, ProbeEvidence, ProbeRequest, RenderDeviceProvider,
    SoftwareProbeRequest, SoftwareTaskRequest, SoftwareTaskResult,
};

const MAX_PROFILE_BYTES: u64 = 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET_BUFFER_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ManagedRenderWorkerConfig {
    pub executable: PathBuf,
    pub profiles: PathBuf,
    pub sysfs_root: PathBuf,
    pub service_uid: Option<u32>,
    pub probe_timeout: Duration,
}

impl ManagedRenderWorkerConfig {
    pub fn new(executable: PathBuf, profiles: PathBuf) -> Self {
        Self {
            executable,
            profiles,
            sysfs_root: PathBuf::from("/sys"),
            service_uid: None,
            probe_timeout: PROBE_TIMEOUT,
        }
    }
}

pub struct ManagedRenderDeviceProvider {
    sysfs_root: PathBuf,
    worker: Option<ManagedRenderWorkerConfig>,
    workers: Mutex<BTreeMap<GpuId, Arc<Mutex<Option<SupervisedWorker>>>>>,
    notices: Mutex<BTreeMap<GpuId, WorkerRebuildRequest>>,
}

struct SupervisedWorker {
    child: Child,
    channel: OwnedFd,
    worker_generation: u64,
    binding: GenerationBinding,
}

impl Drop for ManagedRenderDeviceProvider {
    fn drop(&mut self) {
        let workers = self.workers.get_mut().expect("worker map");
        for (_, slot) in std::mem::take(workers) {
            let mut worker = slot.lock().expect("worker slot").take();
            if let Some(worker) = worker.as_mut() {
                let _ = worker.child.kill();
                let _ = worker.child.wait();
            }
        }
    }
}

impl ManagedRenderDeviceProvider {
    pub fn from_deployment(config: &DeploymentConfig) -> Self {
        let worker =
            config
                .render_worker_executable
                .as_ref()
                .map(|executable| ManagedRenderWorkerConfig {
                    executable: executable.clone(),
                    profiles: config.render_worker_profiles.clone().unwrap_or_default(),
                    sysfs_root: PathBuf::from("/sys"),
                    service_uid: Some(config.service_uid),
                    probe_timeout: PROBE_TIMEOUT,
                });
        Self {
            sysfs_root: PathBuf::from("/sys"),
            worker,
            workers: Mutex::new(BTreeMap::new()),
            notices: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn with_worker(worker: ManagedRenderWorkerConfig) -> Self {
        Self {
            sysfs_root: worker.sysfs_root.clone(),
            worker: Some(worker),
            workers: Mutex::new(BTreeMap::new()),
            notices: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn stop_worker(&self, gpu: GpuId) {
        let old = self.workers.lock().expect("worker map").remove(&gpu);
        if let Some(slot) = old {
            let mut worker = slot.lock().expect("worker slot").take();
            if let Some(worker) = worker.as_mut() {
                let _ = worker.child.kill();
                let _ = worker.child.wait();
            }
        }
    }

    fn slot(&self, gpu: GpuId) -> Option<Arc<Mutex<Option<SupervisedWorker>>>> {
        self.workers.lock().expect("worker map").get(&gpu).cloned()
    }

    fn insert_slot(&self, gpu: GpuId, worker: SupervisedWorker) {
        let slot = self
            .workers
            .lock()
            .expect("worker map")
            .entry(gpu)
            .or_insert_with(|| Arc::new(Mutex::new(None)))
            .clone();
        *slot.lock().expect("worker slot") = Some(worker);
    }

    /// Terminate the supervised child but keep its slot, so supervision
    /// observes the exit through the normal `poll_exited_worker` path.
    pub fn terminate_worker_process(&self, gpu: GpuId) -> bool {
        let Some(slot) = self.slot(gpu) else {
            return false;
        };
        let mut guard = slot.lock().expect("worker slot");
        let Some(worker) = guard.as_mut() else {
            return false;
        };
        worker.child.kill().is_ok()
    }

    pub fn poll_exited_worker(&self, gpu: GpuId) -> Option<u64> {
        let slot = self.slot(gpu)?;
        // A live IPC exchange holds the slot for its bounded timeout; treat
        // that as "not observed exited" so unrelated submissions are never
        // serialized behind another GPU's probe (C-99).
        let mut guard = slot.try_lock().ok()?;
        let exited = match guard.as_mut()?.child.try_wait() {
            Ok(Some(_)) | Err(_) => true,
            Ok(None) => false,
        };
        if exited {
            let generation = guard.take().map(|worker| worker.worker_generation);
            drop(guard);
            let mut workers = self.workers.lock().expect("worker map");
            if workers
                .get(&gpu)
                .is_some_and(|current| Arc::ptr_eq(current, &slot))
            {
                workers.remove(&gpu);
            }
            generation
        } else {
            None
        }
    }

    /// Re-probe the live Worker in place when its `worker_generation` is
    /// unchanged. A Worker whose process exited or whose generation moved
    /// must be replaced.
    fn reprobe_live_worker(
        &self,
        gpu: GpuId,
        worker_generation: u64,
        record: &ProbeRequestRecord,
        timeout: Duration,
    ) -> Option<ProbeResponseRecord> {
        let slot = self.slot(gpu)?;
        let mut guard = slot.lock().expect("worker slot");
        let worker = guard.as_mut()?;
        if worker.worker_generation != worker_generation {
            return None;
        }
        if !matches!(worker.child.try_wait(), Ok(None)) {
            return None;
        }
        let route = NoticeRoute {
            notices: &self.notices,
            gpu,
            expected: record.binding,
        };
        let response = exchange_probe(&worker.channel, record, timeout, route)?;
        worker.binding = record.binding;
        Some(response)
    }

    fn supervised_worker_pid(&self, gpu: GpuId) -> Option<u32> {
        let slot = self.slot(gpu)?;
        let guard = slot.lock().expect("worker slot");
        guard.as_ref().map(|worker| worker.child.id())
    }

    fn probe_evidence(
        response: ProbeResponseRecord,
        profiles: Vec<ManagedDeviceProfile>,
        binding: GenerationBinding,
    ) -> ProbeEvidence {
        let proofs = response
            .proofs
            .into_iter()
            .map(convert_proof)
            .collect::<Option<Vec<_>>>()
            .unwrap_or_default();
        let software = response.software.and_then(convert_proof);
        ProbeEvidence {
            result: ProbeResult { proofs, software },
            profiles,
            items: response.items,
            retained_objects: response.retained_objects,
            rebuild_notice: response.rebuild_notice,
            binding,
        }
    }

    fn software_probe_evidence(
        response: ProbeResponseRecord,
        profiles: Vec<ManagedDeviceProfile>,
        binding: GenerationBinding,
    ) -> ProbeEvidence {
        let software = response.software.and_then(convert_proof);
        ProbeEvidence {
            result: ProbeResult {
                proofs: Vec::new(),
                software,
            },
            profiles,
            items: response.items,
            retained_objects: response.retained_objects,
            rebuild_notice: response.rebuild_notice,
            binding,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    schema_version: u32,
    profiles: Vec<ProfileRow>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileRow {
    device_identity: String,
    api: String,
    fourcc: u32,
    modifier: u64,
    sync: u16,
    profile_version: u32,
    evidence_digest: String,
    validated_at_ns: u64,
    submit_reserve_ns: u64,
    verified_cost_bound_ns: u64,
    target_ns: u64,
    max_queue_depth: u32,
}

fn parse_api(label: &str) -> Option<RenderApi> {
    match label {
        "vulkan" => Some(RenderApi::Vulkan),
        "gl" => Some(RenderApi::Gl),
        "gles" => Some(RenderApi::Gles),
        "software" => Some(RenderApi::Software),
        _ => None,
    }
}

fn convert_proof(proof: WorkerApiProof) -> Option<ApiProof> {
    let api = parse_api(&proof.api)?;
    Some(ApiProof {
        api,
        fence_proven: proof.fence_proven,
        acquire_proven: proof.acquire_proven,
        release_proven: proof.release_proven,
        formats: proof
            .formats
            .into_iter()
            .map(|format| FormatSupport {
                fourcc: format.fourcc,
                modifier: format.modifier,
            })
            .collect(),
        sync_types: proof.sync_types,
        max_width: proof.max_width,
        max_height: proof.max_height,
        effects: proof.effects,
    })
}

fn probe_record(request: &ProbeRequest, render_node: Option<&RenderNode>) -> ProbeRequestRecord {
    ProbeRequestRecord {
        request_id: 1,
        gpu: request.gpu,
        binding: GenerationBinding {
            authority_generation: request.authority_generation,
            gpu_generation: request.gpu_generation,
            topology_generation: request.topology_generation,
            worker_generation: request.worker_generation,
            api_instance_generation: request.api_instance_generation,
        },
        capability_revision: request.capability_revision,
        device_identity: request.device.control_domain(),
        render_node: render_node.map(|node| node.node_name.clone()),
        render_node_dev: render_node.map_or(0, |node| node.dev_id),
        outputs: request.outputs.clone(),
        declared_fd_count: 0,
    }
}

fn probe_software_record(request: &SoftwareProbeRequest) -> ProbeRequestRecord {
    ProbeRequestRecord {
        request_id: 1,
        gpu: 0,
        binding: GenerationBinding {
            authority_generation: request.authority_generation,
            gpu_generation: 0,
            topology_generation: request.topology_generation,
            worker_generation: request.worker_generation,
            api_instance_generation: request.api_instance_generation,
        },
        capability_revision: request.capability_revision,
        device_identity: request.device_identity.clone(),
        render_node: None,
        render_node_dev: 0,
        outputs: request.outputs.clone(),
        declared_fd_count: 0,
    }
}

impl RenderDeviceProvider for ManagedRenderDeviceProvider {
    fn retire_worker(&self, gpu: GpuId) {
        self.stop_worker(gpu);
    }

    fn exited_worker(&self, gpu: GpuId) -> Option<u64> {
        self.poll_exited_worker(gpu)
    }

    fn take_rebuild_request(&self, gpu: GpuId) -> Option<WorkerRebuildRequest> {
        self.notices.lock().expect("notice map").remove(&gpu)
    }

    fn worker_pid(&self, gpu: GpuId) -> Option<u32> {
        self.supervised_worker_pid(gpu)
    }

    fn worker_generation(&self, gpu: GpuId) -> Option<u64> {
        let slot = self.slot(gpu)?;
        let guard = slot.lock().expect("worker slot");
        guard.as_ref().map(|worker| worker.worker_generation)
    }

    fn render_nodes(&self, device: &DeviceNode) -> Vec<RenderNode> {
        let Some(parent) = device.gpu_parent.as_ref() else {
            return Vec::new();
        };
        let Ok(parent) = std::fs::canonicalize(parent) else {
            return Vec::new();
        };
        let Ok(entries) = std::fs::read_dir(self.sysfs_root.join("class/drm")) else {
            return Vec::new();
        };
        let mut nodes = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(suffix) = name.strip_prefix("renderD") else {
                continue;
            };
            if suffix.is_empty() || !suffix.chars().all(|digit| digit.is_ascii_digit()) {
                continue;
            }
            let Ok(real) = std::fs::canonicalize(entry.path().join("device")) else {
                continue;
            };
            if real != parent {
                continue;
            }
            nodes.push(RenderNode {
                node_name: name,
                dev_id: device.rdev,
            });
        }
        nodes.sort_by(|left, right| left.node_name.cmp(&right.node_name));
        nodes
    }

    fn probe(&self, request: &ProbeRequest) -> Option<ProbeEvidence> {
        let worker = self.worker.as_ref()?;
        let node = self.render_nodes(&request.device).into_iter().next();
        let record = probe_record(request, node.as_ref());
        let live = self.slot(request.gpu).and_then(|slot| {
            let mut guard = slot.lock().expect("worker slot");
            let worker = guard.as_mut()?;
            matches!(worker.child.try_wait(), Ok(None)).then_some(worker.worker_generation)
        });
        if let Some(generation) = live {
            if generation == request.worker_generation {
                let Some(response) = self.reprobe_live_worker(
                    request.gpu,
                    request.worker_generation,
                    &record,
                    worker.probe_timeout,
                ) else {
                    // A failed in-place probe must retire this process: a
                    // replacement needs a new `worker_generation` allocated by
                    // the control plane, never a silent respawn under the old one.
                    self.stop_worker(request.gpu);
                    return None;
                };
                let profiles = load_profiles(
                    worker,
                    request.gpu,
                    request.gpu_generation,
                    request.worker_generation,
                )
                .unwrap_or_default();
                return Some(Self::probe_evidence(response, profiles, record.binding));
            }
            // A newer probe generation supersedes the previous process; the
            // replacement always runs under the newly allocated generation.
            self.stop_worker(request.gpu);
        }
        let (response, child, channel) = run_worker(worker, &record)?;
        let profiles = load_profiles(
            worker,
            request.gpu,
            request.gpu_generation,
            request.worker_generation,
        )
        .unwrap_or_default();
        let binding = record.binding;
        self.insert_slot(
            request.gpu,
            SupervisedWorker {
                child,
                channel,
                worker_generation: request.worker_generation,
                binding,
            },
        );
        Some(Self::probe_evidence(response, profiles, record.binding))
    }

    fn probe_software(&self, request: &SoftwareProbeRequest) -> Option<ProbeEvidence> {
        let worker = self.worker.as_ref()?;
        let record = probe_software_record(request);
        let live = self.slot(0).and_then(|slot| {
            let mut guard = slot.lock().expect("worker slot");
            let worker = guard.as_mut()?;
            matches!(worker.child.try_wait(), Ok(None)).then_some(worker.worker_generation)
        });
        if let Some(generation) = live {
            if generation == request.worker_generation {
                let Some(response) = self.reprobe_live_worker(
                    0,
                    request.worker_generation,
                    &record,
                    worker.probe_timeout,
                ) else {
                    self.stop_worker(0);
                    return None;
                };
                let profiles =
                    load_profiles(worker, 0, 0, request.worker_generation).unwrap_or_default();
                return Some(Self::software_probe_evidence(
                    response,
                    profiles,
                    record.binding,
                ));
            }
            self.stop_worker(0);
        }
        let (response, child, channel) = run_worker(worker, &record)?;
        let profiles = load_profiles(worker, 0, 0, request.worker_generation).unwrap_or_default();
        let binding = record.binding;
        self.insert_slot(
            0,
            SupervisedWorker {
                child,
                channel,
                worker_generation: request.worker_generation,
                binding,
            },
        );
        Some(Self::software_probe_evidence(response, profiles, binding))
    }

    fn execute_software_task(
        &self,
        request: &SoftwareTaskRequest,
        timeout: Duration,
    ) -> Option<SoftwareTaskResult> {
        let slot = self.slot(0)?;
        let mut guard = slot.lock().expect("worker slot");
        let worker = guard.as_mut()?;
        if worker.worker_generation != request.worker_generation
            || request.ticket.task_id != request.task_id
        {
            return None;
        }
        let body = serde_json::to_vec(&request.ticket).ok()?;
        let frame = exchange(
            &worker.channel,
            WorkerRecordKind::TaskTicket,
            WorkerRecordKind::TaskReceipt,
            &body,
            &[],
            timeout,
            NoticeRoute {
                notices: &self.notices,
                gpu: 0,
                expected: request.ticket.binding,
            },
        )?;
        let receipt: TaskReceiptRecord = decode_worker_payload(&frame.payload).ok()?;
        let validation = validate_task_receipt(&receipt, &request.ticket).ok()?;
        if !validation.unsettled_readers.is_empty() || receipt.rejection.is_some() {
            return None;
        }
        let software = receipt.software.clone()?;
        let expected = u64::from(request.width) * u64::from(request.height) * 4;
        if software.input_bytes != expected
            || software.output_bytes != expected
            || software.output_checksum == 0
            || software.sync_type != request.sync_type
            || software.width != request.width
            || software.height != request.height
        {
            return None;
        }
        Some(SoftwareTaskResult {
            task_id: request.task_id,
            worker_generation: request.worker_generation,
            sync_type: software.sync_type,
            input_bytes: software.input_bytes,
            input_checksum: software.input_checksum,
            output_bytes: software.output_bytes,
            output_checksum: software.output_checksum,
            receipt: Some(receipt),
        })
    }

    fn execute_hardware_task(
        &self,
        gpu: GpuId,
        ticket: &TaskTicketRecord,
        fds: Vec<OwnedFd>,
        timeout: Duration,
    ) -> Option<HardwareTaskResult> {
        if ticket.declared_fd_count as usize != fds.len() {
            return None;
        }
        let body = serde_json::to_vec(ticket).ok()?;
        let raw: Vec<RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
        // Lock only the selected GPU's slot so a slow Worker on another GPU
        // can never serialize this dispatch (C-99).
        let slot = self.slot(gpu)?;
        let mut guard = slot.lock().expect("worker slot");
        let worker = guard.as_mut()?;
        if worker.binding != ticket.binding {
            return None;
        }
        let frame = exchange(
            &worker.channel,
            WorkerRecordKind::TaskTicket,
            WorkerRecordKind::TaskReceipt,
            &body,
            &raw,
            timeout,
            NoticeRoute {
                notices: &self.notices,
                gpu,
                expected: ticket.binding,
            },
        )?;
        let receipt: TaskReceiptRecord = decode_worker_payload(&frame.payload).ok()?;
        validate_task_receipt(&receipt, ticket).ok()?;
        let product_fds = match &receipt.product {
            Some(product) => {
                if frame.fds.len() != product.plane_count as usize {
                    return None;
                }
                frame.fds
            }
            None => Vec::new(),
        };
        Some(HardwareTaskResult {
            receipt,
            product_fds,
        })
    }
}

fn dup_fd(fd: RawFd) -> Option<OwnedFd> {
    let raw = nix::unistd::dup(fd).ok()?;
    // SAFETY: `dup` returned a fresh descriptor owned by this process.
    Some(unsafe { OwnedFd::from_raw_fd(raw) })
}

struct NoticeRoute<'a> {
    notices: &'a Mutex<BTreeMap<GpuId, WorkerRebuildRequest>>,
    gpu: GpuId,
    expected: GenerationBinding,
}

fn recv_expecting(
    channel: &OwnedFd,
    response_kind: WorkerRecordKind,
    timeout: Duration,
    route: NoticeRoute<'_>,
) -> Option<WorkerFrame> {
    let frame = recv_worker_frame(channel.as_raw_fd(), Some(timeout))?;
    if frame.kind == WorkerRecordKind::InstanceRebuildNotice {
        if let Ok(notice) = decode_worker_payload::<WorkerRebuildRequest>(&frame.payload) {
            // A notice may only seal the exact generation the request was
            // bound to; anything else is discarded instead of poisoning the
            // control plane with an unvalidated rebuild claim.
            if notice.previous == route.expected && !notice.reason_key.is_empty() {
                route
                    .notices
                    .lock()
                    .expect("notice map")
                    .insert(route.gpu, notice);
            }
        }
        return recv_expecting(channel, response_kind, timeout, route);
    }
    (frame.kind == response_kind).then_some(frame)
}

fn exchange(
    channel: &OwnedFd,
    request_kind: WorkerRecordKind,
    response_kind: WorkerRecordKind,
    payload: &[u8],
    fds: &[RawFd],
    timeout: Duration,
    route: NoticeRoute<'_>,
) -> Option<WorkerFrame> {
    send_worker_frame(channel.as_raw_fd(), request_kind, payload, fds).ok()?;
    recv_expecting(channel, response_kind, timeout, route)
}

fn exchange_probe(
    channel: &OwnedFd,
    request: &ProbeRequestRecord,
    timeout: Duration,
    route: NoticeRoute<'_>,
) -> Option<ProbeResponseRecord> {
    let body = serde_json::to_vec(request).ok()?;
    let frame = exchange(
        channel,
        WorkerRecordKind::ProbeRequest,
        WorkerRecordKind::ProbeResponse,
        &body,
        &[],
        timeout,
        route,
    )?;
    let response: ProbeResponseRecord = decode_worker_payload(&frame.payload).ok()?;
    validate_probe_response(&response, request, frame.fds.len()).ok()?;
    Some(response)
}

fn run_worker(
    worker: &ManagedRenderWorkerConfig,
    request: &ProbeRequestRecord,
) -> Option<(ProbeResponseRecord, Child, OwnedFd)> {
    let body = serde_json::to_vec(request).ok()?;
    let (parent, child_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .ok()?;
    for fd in [&parent, &child_end] {
        let _ = setsockopt(fd, sockopt::SndBuf, &SOCKET_BUFFER_BYTES);
        let _ = setsockopt(fd, sockopt::RcvBuf, &SOCKET_BUFFER_BYTES);
    }
    let stdin_fd = dup_fd(child_end.as_raw_fd())?;
    let stdout_fd = dup_fd(child_end.as_raw_fd())?;
    let mut command = Command::new(&worker.executable);
    command
        .stdin(Stdio::from(stdin_fd))
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir("/");
    if let Some(uid) = worker.service_uid {
        let current = Uid::effective().as_raw();
        if uid != current {
            let user = User::from_uid(Uid::from_raw(uid)).ok().flatten()?;
            let name = CString::new(user.name).ok()?;
            let gid = user.gid.as_raw();
            // SAFETY: only async-signal-safe libc calls run in the child.
            unsafe {
                command.pre_exec(move || {
                    if nix::libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if nix::libc::initgroups(name.as_ptr(), gid) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if nix::libc::setgid(gid) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if nix::libc::setuid(uid) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
    }
    let mut child = command.spawn().ok()?;
    drop(child_end);
    if send_worker_frame(
        parent.as_raw_fd(),
        WorkerRecordKind::ProbeRequest,
        &body,
        &[],
    )
    .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let frame = match recv_worker_frame(parent.as_raw_fd(), Some(worker.probe_timeout)) {
        Some(frame) if frame.kind == WorkerRecordKind::ProbeResponse => frame,
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let response: ProbeResponseRecord = match decode_worker_payload(&frame.payload) {
        Ok(response) => response,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    if validate_probe_response(&response, request, frame.fds.len()).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    Some((response, child, parent))
}

fn load_profiles(
    worker: &ManagedRenderWorkerConfig,
    gpu: u64,
    gpu_generation: u64,
    worker_generation: u64,
) -> Option<Vec<ManagedDeviceProfile>> {
    if worker.profiles.as_os_str().is_empty() {
        return None;
    }
    let body = read_protected(&worker.profiles, worker.service_uid)?;
    let file: ProfileFile = serde_json::from_str(&body).ok()?;
    if file.schema_version != 1 {
        return None;
    }
    Some(
        file.profiles
            .into_iter()
            .map(|row| ManagedDeviceProfile {
                gpu_generation,
                worker_generation,
                device_identity: row.device_identity,
                profile: DeviceProfile {
                    key: ProfileKey {
                        gpu: if row.api == RenderApi::Software.label() {
                            0
                        } else {
                            gpu
                        },
                        api: row.api,
                        format: format!("{:08x}:{}", row.fourcc, row.modifier),
                        sync: row.sync.to_string(),
                    },
                    profile_version: row.profile_version,
                    evidence_digest: row.evidence_digest,
                    validated_at_ns: row.validated_at_ns,
                    submit_reserve_ns: row.submit_reserve_ns,
                    verified_cost_bound_ns: row.verified_cost_bound_ns,
                    target_ns: row.target_ns,
                    max_queue_depth: row.max_queue_depth,
                },
            })
            .collect(),
    )
}

fn read_protected(path: &Path, service_uid: Option<u32>) -> Option<String> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.file_type().is_file() || metadata.size() > MAX_PROFILE_BYTES {
        return None;
    }
    if (metadata.mode() & 0o7777) & 0o077 != 0 {
        return None;
    }
    let effective = Uid::effective().as_raw();
    let owner_ok = metadata.uid() == 0
        || metadata.uid() == effective
        || service_uid.is_some_and(|uid| metadata.uid() == uid);
    if !owner_ok {
        return None;
    }
    let mut body = String::new();
    file.read_to_string(&mut body).ok()?;
    Some(body)
}
