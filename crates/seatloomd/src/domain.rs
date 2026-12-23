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

use seatloom_core::{Engine, HostWindowBinding};
use seatloom_domain_host::{
    ControlPeer, DomainHostService, EndpointReport, HostError, HostGeneration, HostLoss, HostScope,
    InputGateEvidence, LaunchError, LaunchId, LaunchQuery, ProcessIdentity, ProcessProofSource,
    SupervisedProcess, SupervisorBinding, SystemHostClock, SystemPresentationReceipt,
};

use crate::control::{ControlRequest, ControlResponse};
use crate::domain_supervision::{DomainHostLaunch, DomainHostSupervision};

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
    new_service_with_supervision(supervisor, None, PathBuf::new(), None)
}

/// Build the ledger and, when this daemon is itself the configured system
/// supervisor and a protected launch configuration is present, start the
/// process supervision worker that launches and rebuilds hosts.
pub fn new_service_with_supervision(
    supervisor: Option<SupervisorBinding>,
    launch: Option<DomainHostLaunch>,
    host_control_socket: PathBuf,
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
            | ControlRequest::DomainRendererLost { .. }
            | ControlRequest::DomainHostLost { .. }
            | ControlRequest::RetireDomain { .. }
            | ControlRequest::BindSessionRole { .. }
            | ControlRequest::GetEndpoints { .. }
            | ControlRequest::PrepareLaunch { .. }
            | ControlRequest::ConfirmLaunch { .. }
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
                            width: observed.width,
                            height: observed.height,
                        },
                    );
                    ControlResponse::Ok { credential: None }
                }
                Err(error) => launch_error(error),
            })
        }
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
        ControlRequest::RecordPresented { commit } => {
            let host_generation = commit.host_generation;
            let renderer_generation = commit.renderer_generation;
            let frame_revision = commit.frame_revision;
            let host_hit_revision = commit.host_hit_revision;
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
            let receipt = SystemPresentationReceipt {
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
                width: last.width,
                height: last.height,
                host_generation: HostGeneration::from_bytes(last.host_generation),
                launch_id: LaunchId::from_bytes(last.launch_id),
                window: last.window,
                view: last.view,
                host_hit_revision: last.host_hit_revision,
            };
            Ok(match guard.record_presented(peer, commit, receipt) {
                Ok(proof) => {
                    if let Some(proof) = proof {
                        if engine_guard.host_recovery_pending(domain).is_some() {
                            let can_reopen = engine_guard.can_reopen_after_host_recovery(
                                domain,
                                host_generation.as_bytes(),
                                frame_revision,
                                host_hit_revision,
                            );
                            if can_reopen {
                                if let Err(error) =
                                    guard.reopen_route(peer, domain, host_generation, proof)
                                {
                                    return Ok(launch_error(error));
                                }
                                let reopened = engine_guard.reopen_after_host_recovery(
                                    domain,
                                    host_generation.as_bytes(),
                                    frame_revision,
                                    host_hit_revision,
                                );
                                if !reopened {
                                    return Ok(error_code("invalid"));
                                }
                            }
                        } else if engine_guard.renderer_recovery_pending(domain).is_some() {
                            let can_reopen = engine_guard.can_reopen_after_renderer_recovery(
                                domain,
                                renderer_generation,
                                frame_revision,
                                host_hit_revision,
                            );
                            if can_reopen {
                                if let Err(error) =
                                    guard.reopen_route(peer, domain, host_generation, proof)
                                {
                                    return Ok(launch_error(error));
                                }
                                let reopened = engine_guard.reopen_after_renderer_recovery(
                                    domain,
                                    renderer_generation,
                                    frame_revision,
                                    host_hit_revision,
                                );
                                if !reopened {
                                    return Ok(error_code("invalid"));
                                }
                            }
                        } else if engine_guard.input_gate(domain).ordinary_input_open {
                            if let Err(error) =
                                guard.reopen_route(peer, domain, host_generation, proof)
                            {
                                return Ok(launch_error(error));
                            }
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
