//! Production Worker launch and deployment profile loading for render
//! admission (C-PD3, C-US2).
//!
//! The daemon starts one deployment-provided Worker process per render-capable
//! GPU, sends the generation-bound probe request on stdin and accepts one JSON
//! proof line from stdout within the probe deadline. The process stays
//! supervised by the provider and is retired when its generation is replaced
//! or the GPU is reset. Capability profile
//! rows are read from a protected deployment file owned by the device
//! authority; the daemon never creates or upgrades them from Worker claims.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::Duration;

use nix::unistd::{Uid, User};
use serde::{Deserialize, Serialize};

use crate::deployment::DeploymentConfig;
use crate::frame_scheduling::{DeviceProfile, ProfileKey};
use crate::gpu_workers::{ApiProof, GpuId, ProbeResult, RenderApi, RenderNode};
use crate::managed_session::DeviceNode;
use crate::render_plane::{
    ManagedDeviceProfile, ProbeEvidence, ProbeRequest, RenderDeviceProvider, SoftwareProbeRequest,
    SoftwareTaskRequest, SoftwareTaskResult,
};

const MAX_PROFILE_BYTES: u64 = 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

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
    workers: Mutex<BTreeMap<GpuId, SupervisedWorker>>,
}

struct SupervisedWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    responses: Option<mpsc::Receiver<String>>,
    worker_generation: u64,
}

impl Drop for ManagedRenderDeviceProvider {
    fn drop(&mut self) {
        let workers = self.workers.get_mut().expect("worker map");
        for (_, mut worker) in std::mem::take(workers) {
            let _ = worker.child.kill();
            let _ = worker.child.wait();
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
        }
    }

    pub fn with_worker(worker: ManagedRenderWorkerConfig) -> Self {
        Self {
            sysfs_root: worker.sysfs_root.clone(),
            worker: Some(worker),
            workers: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn stop_worker(&self, gpu: GpuId) {
        let old = self.workers.lock().expect("worker map").remove(&gpu);
        if let Some(mut worker) = old {
            let _ = worker.child.kill();
            let _ = worker.child.wait();
        }
    }

    /// Terminate the supervised child but keep its slot, so supervision
    /// observes the exit through the normal `poll_exited_worker` path.
    pub fn terminate_worker_process(&self, gpu: GpuId) -> bool {
        let mut workers = self.workers.lock().expect("worker map");
        let Some(worker) = workers.get_mut(&gpu) else {
            return false;
        };
        worker.child.kill().is_ok()
    }

    pub fn poll_exited_worker(&self, gpu: GpuId) -> Option<u64> {
        let mut workers = self.workers.lock().expect("worker map");
        let exited = match workers.get_mut(&gpu)?.child.try_wait() {
            Ok(Some(_)) | Err(_) => true,
            Ok(None) => false,
        };
        if exited {
            workers.remove(&gpu).map(|worker| worker.worker_generation)
        } else {
            None
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkerRequest<'a> {
    gpu: u64,
    gpu_generation: u64,
    worker_generation: u64,
    topology_generation: u64,
    device_identity: String,
    render_node: Option<&'a str>,
    render_node_dev: u64,
    outputs: &'a [u64],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerResponse {
    gpu_generation: u64,
    worker_generation: u64,
    proofs: Vec<ApiProof>,
    software: Option<ApiProof>,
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

impl RenderDeviceProvider for ManagedRenderDeviceProvider {
    fn retire_worker(&self, gpu: GpuId) {
        self.stop_worker(gpu);
    }

    fn exited_worker(&self, gpu: GpuId) -> Option<u64> {
        self.poll_exited_worker(gpu)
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
        // A device without a render node can still probe the software tier;
        // hardware proofs stay closed and are reported as closed by the
        // Worker itself rather than silently omitted.
        let node = self.render_nodes(&request.device).into_iter().next();
        self.stop_worker(request.gpu);
        let payload = WorkerRequest {
            gpu: request.gpu,
            gpu_generation: request.gpu_generation,
            worker_generation: request.worker_generation,
            topology_generation: request.topology_generation,
            device_identity: request.device.control_domain(),
            render_node: node.as_ref().map(|node| node.node_name.as_str()),
            render_node_dev: node.as_ref().map_or(0, |node| node.dev_id),
            outputs: &request.outputs,
        };
        let (response, child, stdin, responses) = run_worker(worker, &payload)?;
        let profiles = load_profiles(
            worker,
            request.gpu,
            request.gpu_generation,
            request.worker_generation,
        )
        .unwrap_or_default();
        self.workers.lock().expect("worker map").insert(
            request.gpu,
            SupervisedWorker {
                child,
                stdin,
                responses: Some(responses),
                worker_generation: request.worker_generation,
            },
        );
        let result = ProbeResult {
            proofs: response.proofs,
            software: response.software,
        };
        Some(ProbeEvidence { result, profiles })
    }

    fn probe_software(&self, request: &SoftwareProbeRequest) -> Option<ProbeEvidence> {
        let worker = self.worker.as_ref()?;
        self.stop_worker(0);
        let payload = WorkerRequest {
            gpu: 0,
            gpu_generation: 0,
            worker_generation: request.worker_generation,
            topology_generation: request.topology_generation,
            device_identity: request.device_identity.clone(),
            render_node: None,
            render_node_dev: 0,
            outputs: &request.outputs,
        };
        let (response, child, stdin, responses) = run_worker(worker, &payload)?;
        let profiles = load_profiles(worker, 0, 0, request.worker_generation).unwrap_or_default();
        self.workers.lock().expect("worker map").insert(
            0,
            SupervisedWorker {
                child,
                stdin,
                responses: Some(responses),
                worker_generation: request.worker_generation,
            },
        );
        let result = ProbeResult {
            proofs: Vec::new(),
            software: response.software,
        };
        Some(ProbeEvidence { result, profiles })
    }

    fn execute_software_task(
        &self,
        request: &SoftwareTaskRequest,
        timeout: Duration,
    ) -> Option<SoftwareTaskResult> {
        let mut workers = self.workers.lock().expect("worker map");
        let worker = workers.get_mut(&0)?;
        if worker.worker_generation != request.worker_generation {
            return None;
        }
        let payload = TaskRequest {
            task_id: request.task_id,
            gpu_generation: 0,
            worker_generation: request.worker_generation,
            width: request.width,
            height: request.height,
            sync_type: request.sync_type,
            input: request.input.to_string_lossy().into_owned(),
            output: request.output.to_string_lossy().into_owned(),
        };
        let mut body = serde_json::to_vec(&payload).ok()?;
        body.push(b'\n');
        let stdin = worker.stdin.as_mut()?;
        if stdin.write_all(&body).is_err() || stdin.flush().is_err() {
            return None;
        }
        let responses = worker.responses.as_ref()?;
        let line = responses.recv_timeout(timeout).ok()?;
        let response: TaskResponse = serde_json::from_str(line.trim()).ok()?;
        let expected = u64::from(request.width) * u64::from(request.height) * 4;
        if response.error.is_some()
            || response.task_id != request.task_id
            || response.worker_generation != request.worker_generation
            || response.gpu_generation != 0
            || !response.fence_proven
            || response.sync_type != request.sync_type
            || response.input_bytes != expected
            || response.output_bytes != expected
            || response.output_checksum == 0
        {
            return None;
        }
        Some(SoftwareTaskResult {
            task_id: response.task_id,
            worker_generation: response.worker_generation,
            sync_type: response.sync_type,
            input_bytes: response.input_bytes,
            input_checksum: response.input_checksum,
            output_bytes: response.output_bytes,
            output_checksum: response.output_checksum,
        })
    }
}

#[derive(Debug, Serialize)]
struct TaskRequest {
    task_id: u64,
    gpu_generation: u64,
    worker_generation: u64,
    width: u32,
    height: u32,
    sync_type: u16,
    input: String,
    output: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TaskResponse {
    task_id: u64,
    error: Option<String>,
    gpu_generation: u64,
    worker_generation: u64,
    api: String,
    fence_proven: bool,
    sync_type: u16,
    input_bytes: u64,
    input_checksum: u64,
    output_bytes: u64,
    output_checksum: u64,
    width: u32,
    height: u32,
}

fn run_worker(
    worker: &ManagedRenderWorkerConfig,
    request: &WorkerRequest<'_>,
) -> Option<(
    WorkerResponse,
    Child,
    Option<ChildStdin>,
    mpsc::Receiver<String>,
)> {
    let mut body = serde_json::to_vec(request).ok()?;
    body.push(b'\n');
    let mut command = Command::new(&worker.executable);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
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
    let mut stdin = child.stdin.take()?;
    if stdin.write_all(&body).is_err() || stdin.flush().is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let stdout = child.stdout.take()?;
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let text = match receiver.recv_timeout(worker.probe_timeout) {
        Ok(text) => text,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let response: WorkerResponse = match serde_json::from_str(text.trim()) {
        Ok(response) => response,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    if response.gpu_generation != request.gpu_generation
        || response.worker_generation != request.worker_generation
    {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    Some((response, child, Some(stdin), receiver))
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
