//! Protected domain-host control operations.
//!
//! Each request arrives on one of three protected channels - supervisor,
//! host, or session - and carries the kernel-authenticated peer for that
//! connection. The service binds roles to real peer identities; the request
//! body never authorizes itself.

use std::collections::HashMap;
use std::ops::Deref;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use seatloom_core::{Engine, EnginePresentationReceipt, HostWindowBinding};
use seatloom_domain_host::host::FramePresentationProof;
use seatloom_domain_host::{
    ControlPeer, DomainHostService, EndpointReport, HostError, HostGeneration, HostLoss, HostScope,
    InputGateEvidence, LaunchError, LaunchId, LaunchQuery, ProcessIdentity, ProcessProofSource,
    SessionBinding, SessionRole, SupervisedProcess, SupervisorBinding, SystemHostClock,
    SystemPresentationReceipt,
};

use crate::control::{ControlRequest, ControlResponse};
use crate::domain_supervision::{DomainHostLaunch, DomainHostSupervision};
use crate::host_render::{
    BackendSelectionModeWire, CapabilitySnapshotWire, FrameDescriptorWire, InstanceStateWire,
    SelectionOutcomeWire, SettingsResponseWire, SubmitOutcomeWire, SystemSnapshotWire,
    VisibleSizeWire,
};

/// Generation of the system supervisor role admitted by this daemon build.
pub const SUPERVISOR_GENERATION: u64 = 1;

/// A host process's private companion channel, bound to the exact domain
/// generation it proved on connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HostLaneBinding {
    pub domain: u64,
    pub generation: HostGeneration,
}

pub(crate) struct HostLaneConnection {
    pub stream: UnixStream,
    pub binding: Option<HostLaneBinding>,
}

pub(crate) type HostLanes = Arc<Mutex<HashMap<u64, HostLaneConnection>>>;

pub(crate) fn insert_lane(lanes: &HostLanes, id: u64, stream: UnixStream) {
    lanes.lock().expect("host connections lock").insert(
        id,
        HostLaneConnection {
            stream,
            binding: None,
        },
    );
}

pub(crate) fn set_lane_binding(lanes: &HostLanes, id: u64, binding: Option<HostLaneBinding>) {
    if let Some(connection) = lanes.lock().expect("host connections lock").get_mut(&id) {
        connection.binding = binding;
    }
}

pub(crate) fn lane_binding(lanes: &HostLanes, id: u64) -> Option<HostLaneBinding> {
    lanes
        .lock()
        .expect("host connections lock")
        .get(&id)
        .and_then(|connection| connection.binding)
}

/// Close every host lane bound to exactly this settled generation.
pub(crate) fn notify_lane_retired(lanes: &HostLanes, domain: u64, generation: HostGeneration) {
    let mut guard = lanes.lock().expect("host connections lock");
    let target = HostLaneBinding { domain, generation };
    let ids: Vec<u64> = guard
        .iter()
        .filter(|(_, connection)| connection.binding == Some(target))
        .map(|(id, _)| *id)
        .collect();
    for id in ids {
        if let Some(connection) = guard.remove(&id) {
            let _ = connection.stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

pub(crate) fn close_all_lanes(lanes: &HostLanes) {
    let connections: Vec<HostLaneConnection> = lanes
        .lock()
        .expect("host connections lock")
        .drain()
        .map(|(_, connection)| connection)
        .collect();
    for connection in connections {
        let _ = connection.stream.shutdown(std::net::Shutdown::Both);
    }
}

pub(crate) fn close_one_lane(lanes: &HostLanes, id: u64) {
    if let Some(connection) = lanes.lock().expect("host connections lock").remove(&id) {
        let _ = connection.stream.shutdown(std::net::Shutdown::Both);
    }
}

/// Shared domain-host ledger plus the system supervision worker that launches
/// and rebuilds managed host processes (C-PD1/C-R9). Derefs to the ledger
/// mutex so existing control operations keep locking the ledger directly.
#[derive(Clone)]
pub struct DomainHosts {
    service: Arc<Mutex<DomainHostService>>,
    supervision: Arc<DomainHostSupervision>,
    lanes: HostLanes,
    settings_entry: Option<PathBuf>,
    session_control_socket: PathBuf,
    settings_entries: Arc<Mutex<SettingsEntries>>,
    render_snapshots: Arc<Mutex<HashMap<(u64, HostGeneration), RenderSnapshotState>>>,
    render_next_revision: Arc<Mutex<u64>>,
}

#[derive(Default)]
struct SettingsEntries {
    next_instance: u64,
    entries: HashMap<(u64, u64), SettingsEntryRecord>,
}

#[derive(Clone, Copy)]
struct SettingsEntryRecord {
    session_instance: u64,
    uid: u32,
    pid: u32,
    start_time: u64,
}

#[derive(Clone)]
struct RenderSnapshotState {
    published_shape: Option<CapabilitySnapshotWire>,
    published_generation: u64,
}

#[derive(serde::Serialize)]
struct SettingsEntryView {
    session_instance: u64,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
    host_generation: HostGeneration,
    pid: u32,
    reused: bool,
}

pub type SharedDomainHosts = DomainHosts;

impl Deref for DomainHosts {
    type Target = Mutex<DomainHostService>;

    fn deref(&self) -> &Self::Target {
        &self.service
    }
}

impl DomainHosts {
    pub fn start_supervised_host(&self, scope: HostScope) {
        self.supervision.start_login(scope);
    }

    pub fn notify_host_lost(&self, domain: u64, loss: &HostLoss) {
        self.supervision.host_lost(domain, loss);
    }

    pub fn notify_retired(&self, domain: u64) {
        self.settings_entries
            .lock()
            .expect("settings entries lock")
            .entries
            .retain(|(entry_domain, _), _| *entry_domain != domain);
        self.render_snapshots
            .lock()
            .expect("render snapshots lock")
            .retain(|(entry_domain, _), _| *entry_domain != domain);
        self.supervision.retire(domain);
    }

    pub(crate) fn lanes(&self) -> &HostLanes {
        &self.lanes
    }

    /// Close the private lane of the generation this retirement actually
    /// settled. A constrained service cannot rely on signals to stop an
    /// unprivileged host, so the lane EOF is the authoritative stop signal.
    pub(crate) fn close_settled_lane(&self, domain: u64, generation: HostGeneration) {
        notify_lane_retired(&self.lanes, domain, generation);
    }

    pub fn shutdown(&self) {
        self.supervision.shutdown();
    }
}

struct ProcProbe;

impl seatloom_domain_host::ProcessProbe for ProcProbe {
    fn alive(&self, pid: u32, start_time: u64, uid: u32) -> bool {
        crate::proc::verify_process_instance(pid, start_time, uid)
    }

    fn in_group(&self, pid: u32, start_time: u64, uid: u32, supervised_instance: u64) -> bool {
        crate::proc::verify_process_group(pid, start_time, uid, supervised_instance)
    }
}

pub fn new_service(supervisor: Option<SupervisorBinding>) -> SharedDomainHosts {
    new_service_with_supervision(supervisor, None, PathBuf::new(), PathBuf::new(), None)
}

/// Build the ledger and, when this daemon is itself the configured system
/// supervisor and a protected launch configuration is present, start the
/// process supervision worker that launches and rebuilds hosts.
pub fn new_service_with_supervision(
    supervisor: Option<SupervisorBinding>,
    launch: Option<DomainHostLaunch>,
    host_control_socket: PathBuf,
    session_control_socket: PathBuf,
    engine: Option<Arc<Mutex<Engine>>>,
) -> SharedDomainHosts {
    let service = Arc::new(Mutex::new(DomainHostService::new(
        Arc::new(SystemHostClock),
        Arc::new(ProcProbe),
        SUPERVISOR_GENERATION,
        supervisor,
    )));
    let supervisor_is_self = supervisor.is_some_and(|binding| binding == self_binding());
    // A daemon that is itself the configured system supervisor binds that
    // role in-process so the production control path is not permanently
    // fail-closed. A supervisor configured as another process binds over the
    // protected control channel instead.
    if supervisor_is_self {
        let _ = service
            .lock()
            .expect("domain host lock")
            .bind_supervisor(self_peer(), SUPERVISOR_GENERATION);
    }
    let settings_entry = if supervisor_is_self {
        launch
            .as_ref()
            .and_then(|launch| launch.settings_entry.clone())
    } else {
        None
    };
    let supervision = if supervisor_is_self {
        DomainHostSupervision::start(
            launch,
            host_control_socket,
            Arc::downgrade(&service),
            engine.map(|engine| Arc::downgrade(&engine)),
        )
    } else {
        DomainHostSupervision::disabled()
    };
    DomainHosts {
        service,
        supervision,
        lanes: Arc::new(Mutex::new(HashMap::new())),
        settings_entry,
        session_control_socket,
        settings_entries: Arc::new(Mutex::new(SettingsEntries {
            // Settings role instances use the high-bit namespace so they can
            // never collide with login/session instance ids.
            next_instance: 0x8000_0000_0000_0000,
            entries: HashMap::new(),
        })),
        render_snapshots: Arc::new(Mutex::new(HashMap::new())),
        render_next_revision: Arc::new(Mutex::new(0)),
    }
}

/// Identity of the running daemon process as the system supervisor.
pub fn self_binding() -> SupervisorBinding {
    let pid = std::process::id();
    SupervisorBinding {
        pid,
        start_time: crate::proc::process_start_time(pid).unwrap_or(0),
        uid: nix::unistd::Uid::effective().as_raw(),
    }
}

/// Kernel-authenticated peer identity of the running daemon process.
pub fn self_peer() -> ControlPeer {
    let binding = self_binding();
    ControlPeer {
        channel: seatloom_domain_host::ControlChannel::Supervisor,
        pid: binding.pid,
        start_time: binding.start_time,
        uid: binding.uid,
    }
}

fn error_code(code: &str) -> ControlResponse {
    ControlResponse::Err {
        error: code.to_string(),
    }
}

fn launch_error(error: LaunchError) -> ControlResponse {
    error_code(error.code())
}

fn presentation_receipt(last: &EnginePresentationReceipt) -> SystemPresentationReceipt {
    SystemPresentationReceipt {
        domain: last.domain,
        producer_id: last.producer_id,
        authorization_generation: last.authorization_generation,
        renderer_generation: last.renderer_generation,
        presentation_sequence: last.presentation_sequence,
        frame_id: last.frame_id,
        output_id: last.output_id,
        output_generation: last.output_generation,
        layout_generation: last.layout_generation,
        presented_at_ns: last.presented_at_ns,
        route_generation: last.route_generation,
        first_frame_proven: last.first_frame_proven,
        content_revision: last.content_revision,
        content_digest: last.content_digest,
        width: last.width,
        height: last.height,
        host_generation: HostGeneration::from_bytes(last.host_generation),
        launch_id: LaunchId::from_bytes(last.launch_id),
        window: last.window,
        view: last.view,
        host_hit_revision: last.host_hit_revision,
    }
}

/// Apply the host-side first-frame proof once the system accepted the
/// presented frame, reopening ordinary input only for the recovery or input
/// gate the engine actually observes.
fn settle_presented_proof(
    engine_guard: &mut Engine,
    guard: &mut DomainHostService,
    peer: ControlPeer,
    domain: u64,
    host_generation: HostGeneration,
    proof: FramePresentationProof,
) -> Result<(), String> {
    let renderer_generation = proof.renderer_generation;
    let frame_revision = proof.frame_revision;
    let host_hit_revision = proof.host_hit_revision;
    if engine_guard.host_recovery_pending(domain).is_some() {
        if engine_guard.can_reopen_after_host_recovery(
            domain,
            host_generation.as_bytes(),
            frame_revision,
            host_hit_revision,
        ) {
            guard
                .reopen_route(peer, domain, host_generation, proof)
                .map_err(|error| error.code().to_string())?;
            if !engine_guard.reopen_after_host_recovery(
                domain,
                host_generation.as_bytes(),
                frame_revision,
                host_hit_revision,
            ) {
                return Err("invalid".to_string());
            }
        }
    } else if engine_guard.renderer_recovery_pending(domain).is_some() {
        if engine_guard.can_reopen_after_renderer_recovery(
            domain,
            renderer_generation,
            frame_revision,
            host_hit_revision,
        ) {
            guard
                .reopen_route(peer, domain, host_generation, proof)
                .map_err(|error| error.code().to_string())?;
            if !engine_guard.reopen_after_renderer_recovery(
                domain,
                renderer_generation,
                frame_revision,
                host_hit_revision,
            ) {
                return Err("invalid".to_string());
            }
        }
    } else if engine_guard.input_gate(domain).ordinary_input_open {
        guard
            .reopen_route(peer, domain, host_generation, proof)
            .map_err(|error| error.code().to_string())?;
    }
    Ok(())
}

/// System side of the C-R8 first-window read-back for one domain. The
/// managed deployment binds the daemon itself as launch supervisor, so a
/// launch only becomes `presented`/`interactive` if the daemon reports the
/// engine's own commit receipt and input gate here. This runs inside the
/// formal poll loop, so it must never wait for either lock: when the Engine
/// or Host ledger is busy it yields the round and leaves the receipts for
/// the next poll.
pub fn drive_managed_launch_readback(hosts: &SharedDomainHosts, engine: &Arc<Mutex<Engine>>) {
    let peer = self_peer();
    let mut engine_guard = match engine.try_lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    let domains = engine_guard.pending_presentation_domains();
    if domains.is_empty() {
        return;
    }
    let mut guard = match hosts.try_lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    if !guard.is_bound_supervisor(peer) {
        return;
    }
    for domain in domains {
        let gate = engine_guard.input_gate(domain);
        if gate.route_generation == 0 || !gate.first_frame_proven {
            continue;
        }
        // Each launch flips under its own producer, but the ordinary input
        // gate is one domain route: only the launch whose frame and sequence
        // the gate names may advance to `interactive`.
        for last in engine_guard.take_pending_presentations(domain) {
            if last.domain != domain || last.route_generation == 0 || !last.first_frame_proven {
                continue;
            }
            let (Some(host_generation), Some(launch_id)) = (
                HostGeneration::from_bytes(last.host_generation),
                LaunchId::from_bytes(last.launch_id),
            ) else {
                continue;
            };
            let receipt = presentation_receipt(&last);
            if let Ok(Some(proof)) = guard.record_system_presented(peer, receipt) {
                if settle_presented_proof(
                    &mut engine_guard,
                    &mut guard,
                    peer,
                    domain,
                    host_generation,
                    proof,
                )
                .is_err()
                {
                    continue;
                }
            }
            // Settling a recovery frame reopens the ordinary route with that
            // frame's producer and a new route generation, so the gate must
            // be read after the settlement, not from the sealed snapshot.
            let gate = engine_guard.input_gate(domain);
            if gate.ordinary_input_open {
                let evidence = InputGateEvidence {
                    domain: gate.domain,
                    producer_id: gate.producer_id,
                    input_route_generation: u64::from(gate.route_generation),
                    ordinary_input_open: gate.ordinary_input_open,
                    first_frame_proven: gate.first_frame_proven,
                    presented_frame_id: gate.presented_frame_id,
                    presentation_sequence: gate.presentation_sequence,
                };
                let _ = guard.record_system_interactive(peer, launch_id, evidence);
            }
        }
    }
}

/// Publish the effective render snapshot for every logged Domain whose Host
/// is current. Host verifies revision ordering, generation and bindings, so
/// this runs from the display poll rather than from a fixture: unchanged
/// snapshots are skipped and every retry advances the revision.
pub fn drive_managed_render_sync(
    hosts: &SharedDomainHosts,
    engine: &Arc<Mutex<Engine>>,
    render_plane: Option<&Arc<Mutex<crate::render_plane::RenderPlane>>>,
    operating_output: Option<u64>,
    outputs: &[crate::display_manager::DisplayOutput],
) {
    let Some(plane) = render_plane else {
        return;
    };
    let Some(output) = outputs
        .iter()
        .find(|output| Some(output.output_id) == operating_output)
        .or_else(|| outputs.first())
    else {
        return;
    };
    let (layout_generation, output_generation) = {
        let engine_guard = match engine.try_lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let Some(output_generation) = engine_guard.output_generation(output.output_id) else {
            return;
        };
        (engine_guard.layout_generation(), output_generation)
    };
    let peer = self_peer();
    let mut guard = match hosts.try_lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    if !guard.is_bound_supervisor(peer) {
        return;
    }
    let plane_guard = match plane.try_lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    for domain in plane_guard.logged_domains() {
        let Some(host_generation) = guard.current_host(domain).map(|record| record.generation)
        else {
            continue;
        };
        let shape = CapabilitySnapshotWire {
            snapshot: SystemSnapshotWire {
                schema_version: 1,
                capability_generation: 0,
                capability_revision: 0,
                topology_generation: plane_guard.topology_generation(),
                candidates: plane_guard.render_host_candidates(domain, output.output_id),
            },
            mode: BackendSelectionModeWire::Auto,
            output_id: output.output_id,
            output_generation: u64::from(output_generation),
            layout_generation: u64::from(layout_generation),
            visible_size: VisibleSizeWire {
                width: output.width,
                height: output.height,
            },
        };
        let key = (domain, host_generation);
        let mut snapshots = hosts
            .render_snapshots
            .lock()
            .expect("render snapshots lock");
        let state = snapshots.entry(key).or_insert(RenderSnapshotState {
            published_shape: None,
            published_generation: 0,
        });
        if state.published_shape.as_ref() == Some(&shape) {
            continue;
        }
        // A Host replacement starts a new verifier with no revision history,
        // but the design forbids reusing a revision within one device
        // generation, so the counter stays daemon-wide.
        let revision = {
            let mut next = hosts
                .render_next_revision
                .lock()
                .expect("render revision lock");
            *next += 1;
            *next
        };
        let generation = if state.published_shape.is_none() {
            plane_guard.capability_revision()
        } else {
            state
                .published_generation
                .max(plane_guard.capability_revision())
        };
        let mut snapshot = shape.clone();
        snapshot.snapshot.capability_generation = generation;
        snapshot.snapshot.capability_revision = revision;
        drop(snapshots);
        if guard
            .publish_capability_snapshot(peer, domain, snapshot.into_host())
            .is_ok()
        {
            let mut snapshots = hosts
                .render_snapshots
                .lock()
                .expect("render snapshots lock");
            snapshots.retain(|(entry_domain, entry_generation), _| {
                *entry_domain != domain || *entry_generation == host_generation
            });
            if let Some(state) = snapshots.get_mut(&key) {
                state.published_shape = Some(shape);
                state.published_generation = generation;
            }
        }
    }
}

pub fn host_error_response(error: HostError) -> ControlResponse {
    let code = match error {
        HostError::DomainUnavailable => "not_available",
        HostError::AlreadyExists | HostError::HostAlreadyRunning => "conflict",
        HostError::NoCurrentHost => "not_ready",
        HostError::StaleGeneration => "stale_generation",
        HostError::RecoveryExhausted => "recovery_exhausted",
        HostError::EndpointRefReused => "stale_generation",
        HostError::InstanceExhausted
        | HostError::BridgeWithoutEndpoints
        | HostError::InvalidEndpoints
        | HostError::PresentationNotCurrent => "invalid",
    };
    error_code(code)
}

fn json<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).expect("domain host payload serializes")
}

/// Handle one domain-host operation. Unrelated requests are handed back to
/// the daemon's original control dispatcher.
pub fn is_domain_request(request: &ControlRequest) -> bool {
    matches!(
        request,
        ControlRequest::BindSupervisor { .. }
            | ControlRequest::StartDomainHost { .. }
            | ControlRequest::PublishDomainEndpoints { .. }
            | ControlRequest::GetHostBinding { .. }
            | ControlRequest::GetHostAppAccess { .. }
            | ControlRequest::ReportWindowFact { .. }
            | ControlRequest::ReportHostWindowState { .. }
            | ControlRequest::PublishCapabilitySnapshot { .. }
            | ControlRequest::SubmitHostFrame { .. }
            | ControlRequest::CompleteHostFrame { .. }
            | ControlRequest::HostDeviceLost { .. }
            | ControlRequest::HostBeginDeviceRecovery { .. }
            | ControlRequest::SettingsRequest { .. }
            | ControlRequest::OpenSettingsEntry { .. }
            | ControlRequest::DomainRendererLost { .. }
            | ControlRequest::DomainHostLost { .. }
            | ControlRequest::RetireDomain { .. }
            | ControlRequest::BindSessionRole { .. }
            | ControlRequest::GetEndpoints { .. }
            | ControlRequest::PrepareLaunch { .. }
            | ControlRequest::ConfirmLaunch { .. }
            | ControlRequest::LaunchSupervised { .. }
            | ControlRequest::RecordPresented { .. }
            | ControlRequest::RecordInteractive { .. }
            | ControlRequest::GetLaunch { .. }
            | ControlRequest::FailLaunch { .. }
            | ControlRequest::MarkLaunchUnknown { .. }
            | ControlRequest::GetBridgeStatus { .. }
    )
}

pub fn handle_domain_request(
    request: ControlRequest,
    hosts: &SharedDomainHosts,
    peer: ControlPeer,
    engine: &Arc<Mutex<Engine>>,
    retired: &mut Vec<(u64, HostGeneration)>,
) -> Result<ControlResponse, Box<ControlRequest>> {
    match request {
        ControlRequest::BindSupervisor { generation } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.bind_supervisor(peer, generation) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::StartDomainHost {
            domain,
            process_pid,
            process_start_time,
            process_uid,
            supervised_instance,
        } => {
            let process = ProcessIdentity {
                pid: process_pid,
                start_time: process_start_time,
                uid: process_uid,
                supervised_instance,
            };
            // Engine before Hosts keeps a single lock order; the engine
            // supplies the current Renderer generation the host ledger must
            // bind to even before the ledger is locked.
            let mut engine_guard = engine.lock().expect("engine lock");
            let renderer_generation = engine_guard.renderer_generation_for(domain);
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.start_host_with_renderer(peer, domain, process, renderer_generation) {
                    Ok(start) => {
                        engine_guard
                            .host_replacement_started(domain, start.host_generation.as_bytes());
                        ControlResponse::Host { json: json(&start) }
                    }
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::PublishDomainEndpoints {
            domain,
            host_generation,
            endpoints,
            x07,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.publish_endpoints(
                    peer,
                    EndpointReport {
                        domain,
                        host_generation,
                        endpoints,
                        x07,
                    },
                ) {
                    Ok(()) => ControlResponse::Ok { credential: None },
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::GetHostBinding { domain } => {
            let guard = hosts.lock().expect("domain host lock");
            Ok(match guard.host_binding(peer, domain) {
                Ok(binding) => ControlResponse::Host {
                    json: json(&binding),
                },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::GetHostAppAccess {
            domain,
            host_generation,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.host_app_access(peer, domain, host_generation) {
                Ok(access) => ControlResponse::Host {
                    json: json(&access),
                },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::ReportWindowFact { fact } => {
            let observed = fact.clone();
            let mut engine_guard = engine.lock().expect("engine lock");
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.report_window_fact(peer, fact) {
                Ok(()) => {
                    engine_guard.record_host_window_fact(
                        observed.domain,
                        HostWindowBinding {
                            host_generation: observed.host_generation.as_bytes(),
                            launch_id: observed.launch_id.as_bytes(),
                            window: observed.window,
                            view: observed.view,
                            revision: observed.revision,
                            content_revision: observed.content_revision,
                            content_digest: observed.content_digest,
                            width: observed.width,
                            height: observed.height,
                        },
                    );
                    ControlResponse::Ok { credential: None }
                }
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::ReportHostWindowState { report } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.host_report_window_state(peer, report.into_host()) {
                    Ok(()) => ControlResponse::Ok { credential: None },
                    Err(error) => crate::host_render::host_render_error(error),
                },
            )
        }
        ControlRequest::PublishCapabilitySnapshot { domain, snapshot } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.publish_capability_snapshot(peer, domain, snapshot.into_host()) {
                    Ok(outcome) => ControlResponse::Host {
                        json: json(&SelectionOutcomeWire::from(outcome)),
                    },
                    Err(error) => crate::host_render::host_render_error(error),
                },
            )
        }
        ControlRequest::SubmitHostFrame {
            domain,
            host_generation,
            descriptor,
            expected_fd_generation,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.host_submit_frame(
                    peer,
                    domain,
                    host_generation,
                    descriptor.into_host(),
                    expected_fd_generation,
                ) {
                    Ok(outcome) => ControlResponse::Host {
                        json: json(&SubmitOutcomeWire::from(outcome)),
                    },
                    Err(error) => crate::host_render::host_render_error(error),
                },
            )
        }
        ControlRequest::CompleteHostFrame {
            domain,
            host_generation,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.host_complete_frame(peer, domain, host_generation) {
                    Ok(frame) => ControlResponse::Host {
                        json: json(&frame.map(FrameDescriptorWire::from_host)),
                    },
                    Err(error) => crate::host_render::host_render_error(error),
                },
            )
        }
        ControlRequest::HostDeviceLost {
            domain,
            host_generation,
            loss,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.host_device_lost(peer, domain, host_generation, loss.into_host()) {
                    Ok(state) => ControlResponse::Host {
                        json: json(&InstanceStateWire::from(state)),
                    },
                    Err(error) => crate::host_render::host_render_error(error),
                },
            )
        }
        ControlRequest::HostBeginDeviceRecovery {
            domain,
            host_generation,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.host_begin_device_recovery(peer, domain, host_generation) {
                    Ok(()) => ControlResponse::Ok { credential: None },
                    Err(error) => crate::host_render::host_render_error(error),
                },
            )
        }
        ControlRequest::SettingsRequest { request } => {
            let request = match request.into_host() {
                Ok(request) => request,
                Err(_) => return Ok(error_code("invalid")),
            };
            // effect.v1 stays frozen while no execution backend is proven, so
            // package management is refused here instead of reaching the Host
            // whose Settings handler has no tier gate. Base read-back and
            // policy operations remain available.
            let package_operation = matches!(
                &request,
                seatloom_domain_host::host_runtime::SettingsRequest::ValidatePackage { .. }
                    | seatloom_domain_host::host_runtime::SettingsRequest::RegisterPackage { .. }
                    | seatloom_domain_host::host_runtime::SettingsRequest::ListPackages
                    | seatloom_domain_host::host_runtime::SettingsRequest::SetPackageEnabled { .. }
                    | seatloom_domain_host::host_runtime::SettingsRequest::WithdrawPackage { .. }
            );
            if package_operation {
                let announced = engine
                    .lock()
                    .expect("engine lock")
                    .announced_capabilities()
                    .contains(&"effect.v1");
                if !announced {
                    return Ok(error_code("not_announced"));
                }
            }
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.handle_settings_request(peer, request) {
                Ok(response) => ControlResponse::Host {
                    json: json(&SettingsResponseWire::from(response)),
                },
                Err(error) => crate::host_render::host_render_error(error),
            })
        }
        ControlRequest::OpenSettingsEntry {
            session_instance,
            login_instance,
            login_generation,
            domain,
        } => Ok(open_settings_entry(
            hosts,
            peer,
            session_instance,
            login_instance,
            login_generation,
            domain,
        )),
        ControlRequest::DomainRendererLost {
            domain,
            host_generation,
            renderer_generation,
        } => {
            let mut engine_guard = engine.lock().expect("engine lock");
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.renderer_lost(peer, domain, host_generation, renderer_generation) {
                    Ok(loss) => {
                        engine_guard.renderer_lost(domain, loss.renderer_generation);
                        ControlResponse::Host { json: json(&loss) }
                    }
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::DomainHostLost {
            domain,
            lost_generation,
        } => {
            let mut engine_guard = engine.lock().expect("engine lock");
            let mut guard = hosts.lock().expect("domain host lock");
            let outcome = guard.host_lost(peer, domain, lost_generation);
            match outcome {
                Ok(loss) => {
                    retired.push((domain, loss.lost_generation));
                    engine_guard.host_lost(domain);
                    drop(guard);
                    drop(engine_guard);
                    hosts.notify_host_lost(domain, &loss);
                    Ok(ControlResponse::Host { json: json(&loss) })
                }
                Err(error) => Ok(launch_error(error)),
            }
        }
        ControlRequest::RetireDomain { domain, reason } => {
            let mut engine_guard = engine.lock().expect("engine lock");
            let mut guard = hosts.lock().expect("domain host lock");
            let outcome = guard.retire_domain(peer, domain, &reason);
            match outcome {
                Ok(loss) => {
                    if let Some(loss) = &loss {
                        retired.push((domain, loss.lost_generation));
                        engine_guard.host_lost(domain);
                    }
                    drop(guard);
                    drop(engine_guard);
                    hosts.notify_retired(domain);
                    Ok(ControlResponse::Host { json: json(&loss) })
                }
                Err(error) => Ok(launch_error(error)),
            }
        }
        ControlRequest::BindSessionRole { binding } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.bind_session_role(peer, binding) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::GetEndpoints {
            session_instance,
            login_instance,
            login_generation,
            domain,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.get_endpoints(
                    peer,
                    session_instance,
                    login_instance,
                    login_generation,
                    domain,
                ) {
                    Ok(view) => ControlResponse::Endpoints { json: json(&view) },
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::PrepareLaunch {
            session_instance,
            request,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.prepare_launch(peer, session_instance, request) {
                    Ok(prepared) => ControlResponse::Launch {
                        json: json(&prepared),
                    },
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::ConfirmLaunch {
            slot,
            process_pid,
            process_start_time,
            process_uid,
            supervised_instance,
        } => {
            let identity = ProcessIdentity {
                pid: process_pid,
                start_time: process_start_time,
                uid: process_uid,
                supervised_instance,
            };
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.confirm_launch(
                    peer,
                    SupervisedProcess {
                        slot,
                        identity,
                        source: ProcessProofSource::SupervisedLaunch,
                    },
                ) {
                    Ok(()) => ControlResponse::Ok { credential: None },
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::LaunchSupervised {
            session_instance,
            launch_id,
            slot,
            program,
            args,
            environment,
        } => {
            let target = {
                let mut guard = hosts.lock().expect("domain host lock");
                match guard.launch_target(peer, session_instance, launch_id, slot) {
                    Ok(target) => target,
                    Err(error) => return Ok(launch_error(error)),
                }
            };
            let spawned = match crate::domain_supervision::spawn_supervised_app(
                &program,
                &args,
                &environment,
                target.uid,
                target.supervised_instance,
            ) {
                Ok(spawned) => spawned,
                Err(error) => {
                    return Ok(ControlResponse::Err {
                        error: format!("launch failed: {error}"),
                    })
                }
            };
            let identity = spawned.identity;
            let confirmed = {
                let mut guard = hosts.lock().expect("domain host lock");
                guard.confirm_launch(
                    self_peer(),
                    SupervisedProcess {
                        slot,
                        identity,
                        source: ProcessProofSource::SupervisedLaunch,
                    },
                )
            };
            match confirmed {
                Ok(()) => {
                    crate::domain_supervision::reap_supervised_app(spawned.child);
                    Ok(ControlResponse::Ok { credential: None })
                }
                Err(error) => {
                    crate::domain_supervision::terminate_supervised_app(spawned.child);
                    Ok(launch_error(error))
                }
            }
        }
        ControlRequest::RecordPresented { commit } => {
            let host_generation = commit.host_generation;
            let launch_id = commit.launch_id;
            let mut engine_guard = engine.lock().expect("engine lock");
            let mut guard = hosts.lock().expect("domain host lock");
            let Some(domain) = guard.launch_domain(launch_id) else {
                return Ok(error_code("not_available"));
            };
            let gate = engine_guard.input_gate(domain);
            let Some(last) = engine_guard.last_presentation(domain) else {
                return Ok(error_code("invalid"));
            };
            if gate.route_generation == 0
                || !gate.first_frame_proven
                || !last.first_frame_proven
                || last.domain != domain
            {
                return Ok(error_code("invalid"));
            }
            let receipt = presentation_receipt(&last);
            Ok(match guard.record_presented(peer, commit, receipt) {
                Ok(proof) => {
                    if let Some(proof) = proof {
                        match settle_presented_proof(
                            &mut engine_guard,
                            &mut guard,
                            peer,
                            domain,
                            host_generation,
                            proof,
                        ) {
                            Ok(()) => {}
                            Err(code) => return Ok(error_code(&code)),
                        }
                    }
                    ControlResponse::Ok { credential: None }
                }
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::RecordInteractive { launch_id } => {
            let engine_guard = engine.lock().expect("engine lock");
            let mut guard = hosts.lock().expect("domain host lock");
            let Some(domain) = guard.launch_domain(launch_id) else {
                return Ok(error_code("not_available"));
            };
            let gate = engine_guard.input_gate(domain);
            let evidence = InputGateEvidence {
                domain: gate.domain,
                producer_id: gate.producer_id,
                input_route_generation: u64::from(gate.route_generation),
                ordinary_input_open: gate.ordinary_input_open,
                first_frame_proven: gate.first_frame_proven,
                presented_frame_id: gate.presented_frame_id,
                presentation_sequence: gate.presentation_sequence,
            };
            Ok(match guard.record_interactive(peer, launch_id, evidence) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::GetLaunch {
            session_instance,
            login_instance,
            login_generation,
            domain,
            launch_id,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.get_launch(
                    peer,
                    LaunchQuery {
                        session_instance,
                        login_instance,
                        login_generation,
                        domain,
                        launch_id,
                    },
                ) {
                    Ok(view) => ControlResponse::Launch { json: json(&view) },
                    Err(error) => launch_error(error),
                },
            )
        }
        ControlRequest::FailLaunch { launch_id, reason } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.fail_launch(peer, launch_id, &reason) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::MarkLaunchUnknown { launch_id } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(match guard.mark_unknown(peer, launch_id) {
                Ok(()) => ControlResponse::Ok { credential: None },
                Err(error) => launch_error(error),
            })
        }
        ControlRequest::GetBridgeStatus {
            domain,
            host_generation,
        } => {
            let mut guard = hosts.lock().expect("domain host lock");
            Ok(
                match guard.get_bridge_status(peer, domain, host_generation) {
                    Ok(status) => ControlResponse::Host {
                        json: json(&status),
                    },
                    Err(error) => launch_error(error),
                },
            )
        }
        other => Err(Box::new(other)),
    }
}

fn open_settings_entry(
    hosts: &DomainHosts,
    peer: ControlPeer,
    session_instance: u64,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
) -> ControlResponse {
    let Some(entry) = hosts.settings_entry.as_ref() else {
        return error_code("not_available");
    };
    if hosts.session_control_socket.as_os_str().is_empty() {
        return error_code("not_available");
    }
    let (endpoints, scope) = {
        let mut guard = hosts.lock().expect("domain host lock");
        let endpoints = match guard.get_endpoints(
            peer,
            session_instance,
            login_instance,
            login_generation,
            domain,
        ) {
            Ok(endpoints) => endpoints,
            Err(error) => return launch_error(error),
        };
        let Some(scope) = guard.supervisor().scope(domain) else {
            return error_code("not_available");
        };
        (endpoints, scope)
    };
    let Some(supervisor_instance) = crate::proc::process_group(peer.pid) else {
        return error_code("invalid");
    };
    if supervisor_instance == 0 {
        return error_code("invalid");
    }
    let program = entry.to_string_lossy().into_owned();
    let mut entries = hosts
        .settings_entries
        .lock()
        .expect("settings entries lock");
    let key = (domain, login_instance);
    if let Some(record) = entries.entries.get(&key).copied() {
        if crate::proc::verify_process_instance(record.pid, record.start_time, record.uid) {
            return ControlResponse::Host {
                json: json(&SettingsEntryView {
                    session_instance: record.session_instance,
                    login_instance,
                    login_generation,
                    domain,
                    host_generation: endpoints.host_generation,
                    pid: record.pid,
                    reused: true,
                }),
            };
        }
        entries.entries.remove(&key);
    }
    let settings_instance = entries.next_instance;
    let Some(next_instance) = settings_instance.checked_add(1) else {
        return error_code("exhausted");
    };
    entries.next_instance = next_instance;
    let environment = vec![
        ("SEATLOOM_DOMAIN".to_string(), domain.to_string()),
        (
            "SEATLOOM_LOGIN_INSTANCE".to_string(),
            login_instance.to_string(),
        ),
        (
            "SEATLOOM_LOGIN_GENERATION".to_string(),
            login_generation.to_string(),
        ),
        (
            "SEATLOOM_SESSION_INSTANCE".to_string(),
            settings_instance.to_string(),
        ),
        (
            "SEATLOOM_SESSION_CONTROL_SOCKET".to_string(),
            hosts.session_control_socket.to_string_lossy().into_owned(),
        ),
    ];
    let spawned = match crate::domain_supervision::spawn_supervised_settings(
        &program,
        &environment,
        scope.uid,
        supervisor_instance,
    ) {
        Ok(spawned) => spawned,
        Err(error) => {
            return ControlResponse::Err {
                error: format!("settings launch failed: {error}"),
            }
        }
    };
    let identity = spawned.identity;
    let bound = {
        let mut guard = hosts.lock().expect("domain host lock");
        guard.bind_session_role(
            self_peer(),
            SessionBinding {
                session_instance: settings_instance,
                login_instance,
                login_generation,
                domain,
                uid: scope.uid,
                role: SessionRole::Settings,
                supervisor_instance,
                pid: identity.pid,
                start_time: identity.start_time,
            },
        )
    };
    match bound {
        Ok(()) => {
            crate::domain_supervision::reap_supervised_app(spawned.child);
            entries.entries.insert(
                key,
                SettingsEntryRecord {
                    session_instance: settings_instance,
                    uid: scope.uid,
                    pid: identity.pid,
                    start_time: identity.start_time,
                },
            );
            ControlResponse::Host {
                json: json(&SettingsEntryView {
                    session_instance: settings_instance,
                    login_instance,
                    login_generation,
                    domain,
                    host_generation: endpoints.host_generation,
                    pid: identity.pid,
                    reused: false,
                }),
            }
        }
        Err(error) => {
            crate::domain_supervision::terminate_supervised_app(spawned.child);
            launch_error(error)
        }
    }
}

/// Bind the launched session agent as the login's `SessionLauncher` role. The
/// system supervisor derives the role from the real session process it
/// verified, never from a requester-supplied identity.
pub fn bind_launcher_session(
    hosts: &SharedDomainHosts,
    domain: u64,
    login_instance: u64,
    login_generation: u32,
    uid: u32,
    session_pid: u32,
) -> Result<(), String> {
    let Some(start_time) = crate::proc::process_start_time(session_pid) else {
        return Err("session process has no kernel start time".to_string());
    };
    let Some(supervisor_instance) = crate::proc::process_group(session_pid) else {
        return Err("session process has no kernel process group".to_string());
    };
    let peer = self_peer();
    let mut guard = hosts.lock().expect("domain host lock");
    if !guard.is_bound_supervisor(peer) {
        return Err("daemon is not the bound launch supervisor".to_string());
    }
    guard
        .bind_session_role(
            peer,
            SessionBinding {
                session_instance: login_instance,
                login_instance,
                login_generation,
                domain,
                uid,
                role: SessionRole::SessionLauncher,
                supervisor_instance,
                pid: session_pid,
                start_time,
            },
        )
        .map_err(|error| error.code().to_string())
}

/// Register the login scope for a granted login. Called after the engine has
/// accepted the grant.
pub fn register_login(hosts: &SharedDomainHosts, scope: HostScope) -> Result<(), HostError> {
    hosts
        .lock()
        .expect("domain host lock")
        .register_login(scope)
}

/// Retire the domain's host and sessions after a revocation.
pub fn retire_domain(hosts: &SharedDomainHosts, peer: ControlPeer, domain: u64, reason: &str) {
    let retired = hosts
        .lock()
        .expect("domain host lock")
        .retire_domain(peer, domain, reason);
    if let Ok(loss) = retired {
        if let Some(loss) = loss {
            hosts.close_settled_lane(domain, loss.lost_generation);
        }
        hosts.notify_retired(domain);
    }
}

/// A current host's private channel closed. Treat it as the same C-R9 host
/// loss the host would report itself: retire only that actual host generation
/// and seal the Engine domain route/candidate gate. A connection that is not
/// the current host, or a stale generation, leaves the successor untouched.
pub fn settle_host_channel_eof(
    hosts: &SharedDomainHosts,
    engine: &Arc<Mutex<Engine>>,
    peer: ControlPeer,
    binding: Option<(u64, HostGeneration)>,
) -> Option<seatloom_domain_host::HostLoss> {
    // Only the connection that was verified and bound to a specific host
    // generation may settle that generation. An unbound connection (or one
    // bound to an already replaced generation) leaves the successor intact.
    let (domain, generation) = binding?;
    // Engine before Hosts is the single cross-account order: the engine
    // seals the C-R9 route only after the ledger actually settled the old
    // generation, and never waits on Engine while holding the Host lock.
    let mut engine_guard = engine.lock().expect("engine lock");
    let mut guard = hosts.lock().expect("domain host lock");
    let loss = guard.host_lost(peer, domain, generation).ok()?;
    engine_guard.host_lost(domain);
    drop(guard);
    drop(engine_guard);
    hosts.notify_host_lost(domain, &loss);
    Some(loss)
}
