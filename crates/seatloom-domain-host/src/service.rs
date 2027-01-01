//! Combined domain host service: supervision, endpoint publication and
//! protected launch association.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::bridge::{BridgeStatus, X07};
use crate::effect_registry::{PackageRegistry, SupervisorState};
use crate::endpoint::{Endpoint, EndpointSet};
use crate::generation::{EndpointRef, HostGeneration, LaunchId, LaunchSlot};
use crate::host::{
    FramePresentationProof, HostBinding, HostError, HostLoss, HostRecord, HostReservation,
    HostScope, HostStart, HostSupervisor, ProcessIdentity, ProcessProofSource, RendererLoss,
};
use crate::host_runtime::{
    frame_status, HostRenderError, HostWindowStateReport, ManagedDomainRuntime, SettingsRequest,
    SettingsResponse,
};
use crate::launch::{
    layout_generation_token, AuthorityView, ConfirmedLaunchAccess, ControlChannel, ControlPeer,
    EndpointView, HostAppAccess, HostEndpointAccess, HostWindowFact, InputGateEvidence,
    LaunchError, LaunchPhase, LaunchRecord, LaunchRequest, LaunchView, PreparedLaunch,
    PresentationCommit, Publisher, SessionBinding, SessionRole, SlotRecord, SupervisedProcess,
    SupervisorBinding, SystemPresentationReceipt, LAUNCH_SLOT_TTL_NS,
};
use crate::render_projection::{
    DeviceLoss, FrameDescriptor, FrameStatusReport, InstanceState, LateCompletion, LossStage,
    ReaderKind, RecoveryOutcome, SelectionOutcome, SubmitOutcome, TicketOutcome,
};

/// Monotonic clock used for launch-slot expiry and bridge deadlines. Injected
/// so tests advance time explicitly.
pub trait HostClock: Send + Sync {
    fn mono_ns(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemHostClock;

impl HostClock for SystemHostClock {
    fn mono_ns(&self) -> u64 {
        use std::sync::LazyLock;
        static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
        START.elapsed().as_nanos() as u64
    }
}

/// Deterministic clock for tests.
#[derive(Debug)]
pub struct ManualHostClock {
    mono_ns: AtomicU64,
}

impl ManualHostClock {
    pub fn new(start_mono_ns: u64) -> Self {
        ManualHostClock {
            mono_ns: AtomicU64::new(start_mono_ns),
        }
    }

    pub fn advance(&self, delta_ns: u64) -> u64 {
        self.mono_ns.fetch_add(delta_ns, Ordering::SeqCst) + delta_ns
    }
}

impl HostClock for ManualHostClock {
    fn mono_ns(&self) -> u64 {
        self.mono_ns.load(Ordering::SeqCst)
    }
}

/// Verifies a supervisor-reported process instance against the operating
/// system. `in_group` covers the supervised launch group as well as the PID,
/// start time and UID.
pub trait ProcessProbe: Send + Sync {
    fn alive(&self, pid: u32, start_time: u64, uid: u32) -> bool;
    fn in_group(&self, pid: u32, start_time: u64, uid: u32, supervised_instance: u64) -> bool;
}

#[derive(Debug, Default, Clone)]
pub struct StaticProcessProbe {
    entries: Arc<Mutex<HashMap<u32, ProcessEntry>>>,
}

type ProcessEntry = (u64, u32, u64);

impl StaticProcessProbe {
    pub fn new() -> Self {
        StaticProcessProbe::default()
    }

    pub fn add(&self, pid: u32, start_time: u64, uid: u32, supervised_instance: u64) {
        self.entries
            .lock()
            .expect("probe lock")
            .insert(pid, (start_time, uid, supervised_instance));
    }

    pub fn remove(&self, pid: u32) {
        self.entries.lock().expect("probe lock").remove(&pid);
    }
}

impl ProcessProbe for StaticProcessProbe {
    fn alive(&self, pid: u32, start_time: u64, uid: u32) -> bool {
        self.entries
            .lock()
            .expect("probe lock")
            .get(&pid)
            .is_some_and(|(known_start, known_uid, _)| {
                *known_start == start_time && *known_uid == uid
            })
    }

    fn in_group(&self, pid: u32, start_time: u64, uid: u32, supervised_instance: u64) -> bool {
        self.entries
            .lock()
            .expect("probe lock")
            .get(&pid)
            .is_some_and(|(known_start, known_uid, known_group)| {
                *known_start == start_time
                    && *known_uid == uid
                    && *known_group == supervised_instance
            })
    }
}

/// Endpoint publication reported by the current host generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EndpointReport {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub endpoints: Vec<Endpoint>,
    pub x07: X07,
}

/// Reference-only query for one previously registered launch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LaunchQuery {
    pub session_instance: u64,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub launch_id: LaunchId,
}

/// System-side service for managed domains.
pub struct DomainHostService {
    clock: Arc<dyn HostClock>,
    probe: Arc<dyn ProcessProbe>,
    supervisor: HostSupervisor,
    supervisor_generation: u64,
    authorized_supervisor: Option<SupervisorBinding>,
    supervisor_peer: Option<ControlPeer>,
    sessions: HashMap<u64, SessionBinding>,
    launches: HashMap<LaunchId, LaunchRecord>,
    slots: HashMap<LaunchSlot, SlotRecord>,
    domain_authority: HashMap<u64, u32>,
    domain_revision: HashMap<u64, u64>,
    runtimes: HashMap<u64, ManagedDomainRuntime>,
    package_supervisor: SupervisorState,
}

/// Supervisor-side description of the real process it should create for a
/// session's registered launch slot. Only the login UID and the supervised
/// process group the ledger verified come from the registration; the process
/// identity itself is read back from the kernel after creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisedLaunchTarget {
    pub domain: u64,
    pub login_instance: u64,
    pub login_generation: u32,
    pub uid: u32,
    pub supervised_instance: u64,
}

impl DomainHostService {
    pub fn new(
        clock: Arc<dyn HostClock>,
        probe: Arc<dyn ProcessProbe>,
        supervisor_generation: u64,
        authorized_supervisor: Option<SupervisorBinding>,
    ) -> Self {
        DomainHostService {
            clock,
            probe,
            supervisor: HostSupervisor::new(),
            supervisor_generation: supervisor_generation.max(1),
            authorized_supervisor,
            supervisor_peer: None,
            sessions: HashMap::new(),
            launches: HashMap::new(),
            slots: HashMap::new(),
            domain_authority: HashMap::new(),
            domain_revision: HashMap::new(),
            runtimes: HashMap::new(),
            package_supervisor: SupervisorState::new(),
        }
    }

    /// Bind the one system-supervisor peer that may issue supervised reports.
    /// The daemon establishes this from the protected supervisor channel; it
    /// is not a request field.
    pub fn bind_supervisor(
        &mut self,
        caller: ControlPeer,
        generation: u64,
    ) -> Result<(), LaunchError> {
        if caller.channel != ControlChannel::Supervisor || generation != self.supervisor_generation
        {
            return Err(LaunchError::Unauthenticated);
        }
        let Some(expected) = self.authorized_supervisor else {
            return Err(LaunchError::AuthorityUnavailable);
        };
        if caller.pid != expected.pid
            || caller.start_time != expected.start_time
            || caller.uid != expected.uid
            || !self.peer_alive(caller)
        {
            return Err(LaunchError::Unauthenticated);
        }
        if let Some(existing) = self.supervisor_peer {
            return if existing == caller {
                Ok(())
            } else {
                Err(LaunchError::Conflict)
            };
        }
        self.supervisor_peer = Some(caller);
        Ok(())
    }

    pub fn authority_view(&self, domain: u64) -> AuthorityView {
        AuthorityView {
            authority_generation: self.domain_authority.get(&domain).copied().unwrap_or(0),
            revision: self.domain_revision.get(&domain).copied().unwrap_or(0),
        }
    }

    pub fn supervisor(&self) -> &HostSupervisor {
        &self.supervisor
    }

    pub fn current_host(&self, domain: u64) -> Option<&HostRecord> {
        self.supervisor.current(domain)
    }

    /// Domain and generation currently owned by this real host process, if
    /// the process is still the approved host for a live domain.
    pub fn host_for_peer(&self, peer: ControlPeer) -> Option<(u64, HostGeneration)> {
        self.supervisor
            .domain_for_process(peer.pid, peer.start_time, peer.uid)
    }

    /// The attached host process reads the generation allocated to it over
    /// the private host channel. Its kernel peer identity must match the
    /// process the supervisor recorded, so this is not a self-report.
    pub fn host_binding(
        &self,
        caller: ControlPeer,
        domain: u64,
    ) -> Result<HostBinding, LaunchError> {
        if caller.channel != ControlChannel::Host {
            return Err(LaunchError::Unauthenticated);
        }
        let host = self
            .supervisor
            .current(domain)
            .ok_or(LaunchError::NotReady)?;
        let process = host.process.ok_or(LaunchError::AuthorityUnavailable)?;
        if !self.peer_matches_process(caller, process) {
            return Err(LaunchError::NotAuthorized);
        }
        if !self.probe.in_group(
            process.pid,
            process.start_time,
            process.uid,
            process.supervised_instance,
        ) {
            return Err(LaunchError::AuthorityUnavailable);
        }
        Ok(HostBinding {
            domain,
            host_generation: host.generation,
            instance_generation: host.instance_generation,
            protocol_epoch: host.protocol_epoch,
            scope: host.scope,
        })
    }

    pub fn launch_domain(&self, launch_id: LaunchId) -> Option<u64> {
        self.launches.get(&launch_id).map(|record| record.domain)
    }

    /// Record a login grant. The domain is live but has no host yet.
    pub fn register_login(&mut self, scope: HostScope) -> Result<(), HostError> {
        let previous = self.supervisor.scope(scope.domain);
        self.supervisor.register_domain(scope)?;
        if previous != Some(scope) {
            self.bump_authority(scope.domain);
            self.bump_revision(scope.domain);
        }
        Ok(())
    }

    /// Allocate a host generation for a live domain after the system
    /// supervisor proves the real process it created. The process must be in
    /// the supervised launch group reported by the operating system.
    pub fn start_host(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        process: ProcessIdentity,
    ) -> Result<HostStart, LaunchError> {
        self.start_host_with_renderer(caller, domain, process, 1)
    }

    /// Allocate a host generation bound to the system's current Renderer
    /// generation. External `StartDomainHost` callers use this after a
    /// Renderer replacement so the host ledger and Engine stay bound.
    pub fn start_host_with_renderer(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        process: ProcessIdentity,
        renderer_generation: u64,
    ) -> Result<HostStart, LaunchError> {
        self.require_supervisor(caller)?;
        let scope = self
            .supervisor
            .scope(domain)
            .ok_or(LaunchError::NotAvailable)?;
        self.validate_supervised_process(scope.uid, process)?;
        let reservation = self
            .supervisor
            .reserve_host_with_renderer(domain, renderer_generation)
            .map_err(map_host_error)?;
        let start = self
            .supervisor
            .install_host(reservation, Some(process))
            .map_err(map_host_error)?;
        self.bind_runtime_host(domain, start.host_generation, renderer_generation)?;
        self.bump_revision(domain);
        Ok(start)
    }

    /// Deduct one login-generation creation before the system supervisor
    /// spawns a replacement host process. The reservation must be completed
    /// with `install_supervised_host`; a failed spawn still consumes the
    /// quota and leaves the domain in trusted recovery.
    pub fn reserve_supervised_host(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        renderer_generation: u64,
    ) -> Result<HostReservation, LaunchError> {
        self.require_supervisor(caller)?;
        self.supervisor
            .scope(domain)
            .ok_or(LaunchError::NotAvailable)?;
        self.supervisor
            .reserve_host_with_renderer(domain, renderer_generation)
            .map_err(map_host_error)
    }

    /// Complete a reserved creation with the real process the supervisor
    /// launched. The process must still be the verified member of the
    /// domain's supervised launch group.
    pub fn install_supervised_host(
        &mut self,
        caller: ControlPeer,
        reservation: HostReservation,
        process: ProcessIdentity,
    ) -> Result<HostStart, LaunchError> {
        self.require_supervisor(caller)?;
        let domain = reservation.domain;
        let scope = self
            .supervisor
            .scope(domain)
            .ok_or(LaunchError::NotAvailable)?;
        if scope != reservation.scope {
            return Err(LaunchError::NotAvailable);
        }
        self.validate_supervised_process(scope.uid, process)?;
        let renderer_generation = reservation.renderer_generation;
        let start = self
            .supervisor
            .install_host(reservation, Some(process))
            .map_err(map_host_error)?;
        self.bind_runtime_host(domain, start.host_generation, renderer_generation)?;
        self.bump_revision(domain);
        Ok(start)
    }

    fn bind_runtime_host(
        &mut self,
        domain: u64,
        host_generation: HostGeneration,
        renderer_generation: u64,
    ) -> Result<(), LaunchError> {
        let scope = self
            .supervisor
            .scope(domain)
            .ok_or(LaunchError::NotAvailable)?;
        let authorization_generation = u64::from(self.authority_view(domain).authority_generation);
        if self
            .runtimes
            .get(&domain)
            .is_some_and(|runtime| runtime.matches_scope(scope))
        {
            if let Some(runtime) = self.runtimes.get_mut(&domain) {
                runtime.rebind_host(
                    host_generation,
                    renderer_generation,
                    authorization_generation,
                );
            }
            return Ok(());
        }
        let snapshot = self
            .package_supervisor
            .snapshot(scope.login_instance, domain);
        let registry = PackageRegistry::from_snapshot(&snapshot, scope.login_instance, domain)
            .map_err(|_| LaunchError::NotAvailable)?;
        self.runtimes.insert(
            domain,
            ManagedDomainRuntime::new(
                scope,
                host_generation,
                renderer_generation,
                authorization_generation,
                registry,
            ),
        );
        Ok(())
    }

    fn validate_supervised_process(
        &self,
        scope_uid: u32,
        process: ProcessIdentity,
    ) -> Result<(), LaunchError> {
        if process.uid != scope_uid
            || process.pid == 0
            || process.start_time == 0
            || process.supervised_instance == 0
        {
            return Err(LaunchError::NotAuthorized);
        }
        if !self.probe.in_group(
            process.pid,
            process.start_time,
            process.uid,
            process.supervised_instance,
        ) {
            return Err(LaunchError::NotAuthorized);
        }
        Ok(())
    }

    /// Publish endpoint and bridge state for the current host generation. Only
    /// the current host process may publish its own listeners.
    pub fn publish_endpoints(
        &mut self,
        caller: ControlPeer,
        report: EndpointReport,
    ) -> Result<(), LaunchError> {
        self.require_current_host(caller, report.domain, report.host_generation)?;
        let set = EndpointSet::new(report.endpoints).map_err(|_| LaunchError::Invalid)?;
        self.supervisor
            .publish(report.domain, report.host_generation, set, report.x07)
            .map_err(map_host_error)?;
        self.bump_revision(report.domain);
        Ok(())
    }

    /// Protected X07 diagnostic read-back for the system supervisor. Ordinary
    /// session endpoint queries do not carry bridge state.
    pub fn get_bridge_status(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<BridgeStatus, LaunchError> {
        self.require_supervisor(caller)?;
        let host = self
            .supervisor
            .current(domain)
            .ok_or(LaunchError::NotReady)?;
        if host.generation != host_generation {
            return Err(LaunchError::StaleGeneration);
        }
        Ok(host.bridge.clone())
    }

    /// Protected host-channel read-back of the endpoints and confirmed launch
    /// process associations the current host generation must admit on real
    /// protocol connections. A session's self-reported PID, environment or
    /// UID is never used; only the supervisor-confirmed process identity is.
    pub fn host_app_access(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<HostAppAccess, LaunchError> {
        self.require_current_host(caller, domain, host_generation)?;
        let host = self
            .supervisor
            .current(domain)
            .ok_or(LaunchError::NotReady)?;
        let endpoints: Vec<HostEndpointAccess> = host
            .endpoints
            .endpoints()
            .iter()
            .filter(|endpoint| endpoint.state == crate::endpoint::EndpointState::Ready)
            .map(|endpoint| HostEndpointAccess {
                endpoint: endpoint.endpoint,
                protocol: endpoint.protocol,
            })
            .collect();
        let launches: Vec<ConfirmedLaunchAccess> = self
            .launches
            .values()
            .filter(|record| {
                record.domain == domain
                    && record.host_generation == host_generation
                    && matches!(
                        record.phase,
                        LaunchPhase::Dispatched | LaunchPhase::Presented | LaunchPhase::Interactive
                    )
            })
            .filter_map(|record| {
                let process = record.process?;
                self.probe
                    .in_group(
                        process.pid,
                        process.start_time,
                        process.uid,
                        process.supervised_instance,
                    )
                    .then(|| ConfirmedLaunchAccess {
                        launch_id: record.launch_id,
                        process,
                        endpoints: record.allowed_endpoints.clone(),
                    })
            })
            .collect();
        Ok(HostAppAccess {
            domain,
            host_generation,
            endpoints,
            launches,
        })
    }

    /// Record a window fact observed by the current host from a real protocol
    /// peer. The launch must already be dispatched to this exact process and
    /// the endpoint must be current and allowed for the launch. The first
    /// observed window becomes the launch's first window; later frames on it
    /// only advance its revision. Once the launch is interactive, further
    /// frames never rewrite the settled first window, and a different window
    /// on the same confirmed peer is ignored instead of failing the host.
    pub fn report_window_fact(
        &mut self,
        caller: ControlPeer,
        fact: HostWindowFact,
    ) -> Result<(), LaunchError> {
        self.require_current_host(caller, fact.domain, fact.host_generation)?;
        let host = self
            .supervisor
            .current(fact.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if host.generation != fact.host_generation {
            return Err(LaunchError::StaleGeneration);
        }
        let endpoint = host
            .endpoints
            .get_by_ref(fact.endpoint)
            .ok_or(LaunchError::StaleGeneration)?;
        if endpoint.protocol != fact.protocol {
            return Err(LaunchError::Invalid);
        }
        if endpoint.state != crate::endpoint::EndpointState::Ready {
            return Err(LaunchError::NotReady);
        }
        if fact.window == 0 || fact.view == 0 || fact.revision == 0 {
            return Err(LaunchError::Invalid);
        }
        if fact.width == 0 || fact.height == 0 {
            return Err(LaunchError::Invalid);
        }
        let record = self
            .launches
            .get(&fact.launch_id)
            .ok_or(LaunchError::NotAvailable)?;
        if record.domain != fact.domain
            || record.host_generation != fact.host_generation
            || record.process != Some(fact.owner)
            || !record.allowed_endpoints.contains(&fact.endpoint)
            || !matches!(
                record.phase,
                LaunchPhase::Dispatched | LaunchPhase::Presented | LaunchPhase::Interactive
            )
        {
            return Err(LaunchError::NotAuthorized);
        }
        if !self.probe.in_group(
            fact.owner.pid,
            fact.owner.start_time,
            fact.owner.uid,
            fact.owner.supervised_instance,
        ) {
            return Err(LaunchError::NotAuthorized);
        }
        if record.phase == LaunchPhase::Interactive {
            // The first window is settled. Continuous frames on any window of
            // this confirmed launch must not rewrite it or stop the host.
            return Ok(());
        }
        let Some(existing) = &record.window_fact else {
            if let Some(record) = self.launches.get_mut(&fact.launch_id) {
                record.window_fact = Some(fact.clone());
            }
            self.observe_runtime_window(&fact)?;
            return Ok(());
        };
        if existing == &fact {
            self.observe_runtime_window(&fact)?;
            return Ok(());
        }
        // The same window/view keeps its identity across content revisions; a
        // later commit on it advances the revision while a different
        // window/view is another window of the same confirmed peer and never
        // replaces the first window or fails the whole domain.
        let same_window = existing.launch_id == fact.launch_id
            && existing.domain == fact.domain
            && existing.host_generation == fact.host_generation
            && existing.endpoint == fact.endpoint
            && existing.protocol == fact.protocol
            && existing.owner == fact.owner
            && existing.window == fact.window
            && existing.view == fact.view;
        if !same_window {
            return Ok(());
        }
        if fact.revision < existing.revision {
            return Err(LaunchError::StaleGeneration);
        }
        if fact.revision == existing.revision {
            return Err(LaunchError::Conflict);
        }
        if let Some(record) = self.launches.get_mut(&fact.launch_id) {
            record.window_fact = Some(fact.clone());
        }
        self.observe_runtime_window(&fact)?;
        Ok(())
    }

    /// Trusted Host report of the current window state (maximized, tiled,
    /// fullscreen, focused). The state is bound to the current Host channel
    /// and an already observed window fact; a change refreshes the effect
    /// plan and invalidates old receipts until a new frame is presented.
    pub fn host_report_window_state(
        &mut self,
        caller: ControlPeer,
        report: HostWindowStateReport,
    ) -> Result<(), HostRenderError> {
        self.require_current_host(caller, report.domain, report.host_generation)
            .map_err(HostRenderError::Launch)?;
        let host = self
            .supervisor
            .current(report.domain)
            .ok_or(HostRenderError::Launch(LaunchError::StaleGeneration))?;
        if host.generation != report.host_generation {
            return Err(HostRenderError::Launch(LaunchError::StaleGeneration));
        }
        let record = self
            .launches
            .get(&report.launch_id)
            .ok_or(HostRenderError::Launch(LaunchError::NotAvailable))?;
        if record.domain != report.domain
            || record.host_generation != report.host_generation
            || !matches!(
                record.phase,
                LaunchPhase::Dispatched | LaunchPhase::Presented | LaunchPhase::Interactive
            )
        {
            return Err(HostRenderError::Launch(LaunchError::NotAuthorized));
        }
        let fact = record
            .window_fact
            .clone()
            .ok_or(HostRenderError::Launch(LaunchError::NotReady))?;
        if fact.domain != report.domain
            || fact.host_generation != report.host_generation
            || fact.launch_id != report.launch_id
            || fact.window != report.window
            || fact.view != report.view
        {
            return Err(HostRenderError::Launch(LaunchError::Invalid));
        }
        let runtime = self
            .runtimes
            .get_mut(&report.domain)
            .ok_or(HostRenderError::NotAvailable)?;
        runtime.report_window_state(&fact, report.state)
    }

    fn observe_runtime_window(&mut self, fact: &HostWindowFact) -> Result<(), LaunchError> {
        if let Some(runtime) = self.runtimes.get_mut(&fact.domain) {
            runtime.observe_window(fact).map_err(map_render_error)?;
        }
        Ok(())
    }

    /// A renderer exit withdraws ordinary input and candidate rights only.
    /// Endpoint publication, host generation and launch associations stay
    /// current.
    pub fn renderer_lost(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        renderer_generation: u64,
    ) -> Result<RendererLoss, LaunchError> {
        self.require_supervisor(caller)?;
        let loss = self
            .supervisor
            .renderer_lost(domain, host_generation, renderer_generation)
            .map_err(map_host_error)?;
        if let Some(runtime) = self.runtimes.get_mut(&domain) {
            if runtime.host_generation() == host_generation {
                runtime.on_renderer_lost();
            }
        }
        Ok(loss)
    }

    /// A stale host-loss report must not revoke a successor. The lost
    /// generation is part of the settlement.
    pub fn host_lost(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        lost_generation: HostGeneration,
    ) -> Result<HostLoss, LaunchError> {
        let host_caller = caller.channel == ControlChannel::Host
            && self
                .current_host(domain)
                .is_some_and(|host| host.generation == lost_generation)
            && self
                .current_host(domain)
                .and_then(|host| host.process)
                .is_some_and(|process| self.peer_matches_process(caller, process));
        if !host_caller {
            self.require_supervisor(caller)?;
        }
        let loss = self
            .supervisor
            .host_lost(domain, lost_generation)
            .map_err(map_host_error)?;
        self.bump_authority(domain);
        self.bump_revision(domain);
        if let Some(runtime) = self.runtimes.get_mut(&domain) {
            if runtime.host_generation() == lost_generation {
                runtime.on_host_lost();
            }
        }
        Ok(loss)
    }

    /// Logout or domain teardown. Sessions for the domain end immediately.
    pub fn retire_domain(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        reason: &str,
    ) -> Result<Option<HostLoss>, LaunchError> {
        self.require_supervisor(caller)?;
        self.retire_domain_inner(domain, reason)
    }

    /// Legacy authority-UID domain revocation retires the same host and
    /// session records as the supervisor path so both ledgers stay aligned.
    pub fn retire_domain_by_authority(
        &mut self,
        domain: u64,
        reason: &str,
    ) -> Result<Option<HostLoss>, LaunchError> {
        self.retire_domain_inner(domain, reason)
    }

    fn retire_domain_inner(
        &mut self,
        domain: u64,
        reason: &str,
    ) -> Result<Option<HostLoss>, LaunchError> {
        let loss = self
            .supervisor
            .retire_domain(domain, reason)
            .map_err(map_host_error)?;
        self.sessions.retain(|_, binding| binding.domain != domain);
        self.runtimes.remove(&domain);
        self.bump_authority(domain);
        self.bump_revision(domain);
        Ok(loss)
    }

    /// Bind a supervised session process to its login/domain. Only the system
    /// supervisor can establish this role, and the real process group is
    /// verified.
    pub fn bind_session_role(
        &mut self,
        caller: ControlPeer,
        binding: SessionBinding,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        if binding.session_instance == 0
            || binding.supervisor_instance == 0
            || binding.pid == 0
            || binding.start_time == 0
        {
            return Err(LaunchError::Invalid);
        }
        let scope = self
            .supervisor
            .scope(binding.domain)
            .ok_or(LaunchError::NotAvailable)?;
        if scope.login_instance != binding.login_instance
            || scope.login_generation != binding.login_generation
            || scope.uid != binding.uid
        {
            return Err(LaunchError::NotAvailable);
        }
        if !self.probe.in_group(
            binding.pid,
            binding.start_time,
            binding.uid,
            binding.supervisor_instance,
        ) {
            return Err(LaunchError::NotAuthorized);
        }
        if let Some(existing) = self.sessions.get(&binding.session_instance) {
            if existing != &binding {
                return Err(LaunchError::Conflict);
            }
        }
        self.sessions.insert(binding.session_instance, binding);
        Ok(())
    }

    /// Protected endpoint read-back for this login's verified session.
    pub fn get_endpoints(
        &mut self,
        caller: ControlPeer,
        session_instance: u64,
        login_instance: u64,
        login_generation: u32,
        domain: u64,
    ) -> Result<EndpointView, LaunchError> {
        let binding = self.require_session(caller, session_instance)?.clone();
        if binding.role != SessionRole::SessionLauncher {
            return Err(LaunchError::NotAuthorized);
        }
        check_scope(&binding, login_instance, login_generation, domain)?;
        let scope = self
            .supervisor
            .scope(domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if scope.login_instance != binding.login_instance
            || scope.login_generation != binding.login_generation
        {
            return Err(LaunchError::StaleGeneration);
        }
        let host = self
            .supervisor
            .current(domain)
            .ok_or(LaunchError::NotReady)?;
        let authority = self.authority_view(domain);
        Ok(EndpointView {
            publisher: Publisher::managed(),
            login_instance: binding.login_instance,
            login_generation: binding.login_generation,
            domain,
            host_generation: host.generation,
            authority_generation: authority.authority_generation,
            revision: authority.revision,
            endpoints: host.endpoints.public(),
        })
    }

    /// Register a launch for the current host generation. Repeating the
    /// identical request returns the original registration; reusing the same
    /// launch id for a different registration is a conflict.
    pub fn prepare_launch(
        &mut self,
        caller: ControlPeer,
        session_instance: u64,
        request: LaunchRequest,
    ) -> Result<PreparedLaunch, LaunchError> {
        let binding = self.require_session(caller, session_instance)?.clone();
        if binding.role != SessionRole::SessionLauncher {
            return Err(LaunchError::NotAuthorized);
        }
        check_scope(
            &binding,
            request.login_instance,
            request.login_generation,
            request.domain,
        )?;
        let scope = self
            .supervisor
            .scope(request.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if scope.login_instance != request.login_instance
            || scope.login_generation != request.login_generation
        {
            return Err(LaunchError::StaleGeneration);
        }
        let host = self
            .supervisor
            .current(request.domain)
            .ok_or(LaunchError::NotReady)?;
        if host.generation != request.host_generation {
            return Err(LaunchError::StaleGeneration);
        }
        let authority = self.authority_view(request.domain);
        if request.authority_generation != authority.authority_generation
            || request.revision != authority.revision
        {
            return Err(LaunchError::StaleGeneration);
        }
        let allowed_endpoints: Vec<EndpointRef> = match request.endpoint {
            Some(endpoint_ref) => {
                let endpoint = host
                    .endpoints
                    .get_by_ref(endpoint_ref)
                    .ok_or(LaunchError::StaleGeneration)?;
                if endpoint.state != crate::endpoint::EndpointState::Ready {
                    return Err(LaunchError::NotReady);
                }
                vec![endpoint_ref]
            }
            None => host
                .endpoints
                .endpoints()
                .iter()
                .filter(|endpoint| endpoint.state == crate::endpoint::EndpointState::Ready)
                .map(|endpoint| endpoint.endpoint)
                .collect(),
        };
        if allowed_endpoints.is_empty() {
            return Err(LaunchError::NotReady);
        }
        if let Some(existing) = self.launches.get(&request.launch_id).cloned() {
            if existing.session_instance != session_instance
                || !existing.same_registration(&request)
            {
                return Err(LaunchError::Conflict);
            }
            let slot = self
                .slots
                .get(&existing.slot)
                .ok_or(LaunchError::Conflict)?
                .clone();
            return Ok(PreparedLaunch {
                launch_slot: slot.slot,
                launch_id: existing.launch_id,
                host_generation: existing.host_generation,
                expires_at_mono_ns: slot.expires_mono_ns,
                already_registered: true,
            });
        }
        let now = self.clock.mono_ns();
        let expires_at_mono_ns = now.saturating_add(LAUNCH_SLOT_TTL_NS);
        let mut launch_slot = LaunchSlot::random();
        while self.slots.contains_key(&launch_slot) {
            launch_slot = LaunchSlot::random();
        }
        let slot = SlotRecord {
            slot: launch_slot,
            session_instance,
            launch_id: request.launch_id,
            login_instance: request.login_instance,
            login_generation: request.login_generation,
            domain: request.domain,
            host_generation: request.host_generation,
            authority_generation: request.authority_generation,
            allowed_endpoints: allowed_endpoints.clone(),
            expires_mono_ns: expires_at_mono_ns,
            consumed: false,
        };
        let record = LaunchRecord {
            launch_id: request.launch_id,
            session_instance,
            login_instance: request.login_instance,
            login_generation: request.login_generation,
            domain: request.domain,
            host_generation: request.host_generation,
            requested_endpoint: request.endpoint,
            allowed_endpoints,
            slot: launch_slot,
            phase: LaunchPhase::Registered,
            process: None,
            endpoint: None,
            protocol: None,
            window: None,
            view: None,
            layout_generation: None,
            frame_id: None,
            presented_at_ns: None,
            producer_id: None,
            renderer_generation: None,
            frame_revision: None,
            host_hit_revision: None,
            presentation_sequence: 0,
            window_fact: None,
            interactive: false,
            failure: None,
        };
        self.slots.insert(launch_slot, slot);
        self.launches.insert(request.launch_id, record);
        Ok(PreparedLaunch {
            launch_slot,
            launch_id: request.launch_id,
            host_generation: request.host_generation,
            expires_at_mono_ns,
            already_registered: false,
        })
    }

    /// Resolve the login/domain socket a launch slot was registered for and
    /// verify the registration is still current. Shared by the supervisor's
    /// confirmation and by the protected launch handoff so both see the same
    /// generation and session-role checks.
    fn validated_slot(
        &mut self,
        slot: &SlotRecord,
    ) -> Result<(HostScope, SessionBinding), LaunchError> {
        if slot.consumed {
            return Err(LaunchError::Invalid);
        }
        let now = self.clock.mono_ns();
        if slot.is_expired(now) {
            self.fail_slot(slot, "expired");
            return Err(LaunchError::Expired);
        }
        let scope = match self.supervisor.scope(slot.domain) {
            Some(scope) => scope,
            None => {
                self.fail_slot(slot, "stale_generation");
                return Err(LaunchError::StaleGeneration);
            }
        };
        let current_host = self
            .supervisor
            .current(slot.domain)
            .filter(|host| host.generation == slot.host_generation)
            .cloned();
        if current_host.is_none()
            || scope.login_instance != slot.login_instance
            || scope.login_generation != slot.login_generation
            || slot.authority_generation != self.authority_view(slot.domain).authority_generation
        {
            self.fail_slot(slot, "stale_generation");
            return Err(LaunchError::StaleGeneration);
        }
        let host = current_host.expect("current host checked");
        for endpoint_ref in &slot.allowed_endpoints {
            match host.endpoints.get_by_ref(*endpoint_ref) {
                None => {
                    self.fail_slot(slot, "stale_generation");
                    return Err(LaunchError::StaleGeneration);
                }
                Some(endpoint) if endpoint.state == crate::endpoint::EndpointState::Retired => {
                    self.fail_slot(slot, "stale_generation");
                    return Err(LaunchError::StaleGeneration);
                }
                Some(endpoint) if endpoint.state != crate::endpoint::EndpointState::Ready => {
                    self.fail_slot(slot, "endpoint_unavailable");
                    return Err(LaunchError::NotReady);
                }
                Some(_) => {}
            }
        }
        let binding = match self.sessions.get(&slot.session_instance).cloned() {
            Some(binding) => binding,
            None => {
                self.fail_slot(slot, "stale_generation");
                return Err(LaunchError::Unauthenticated);
            }
        };
        if binding.role != SessionRole::SessionLauncher
            || binding.login_instance != slot.login_instance
            || binding.login_generation != slot.login_generation
            || binding.domain != slot.domain
        {
            return Err(LaunchError::NotAuthorized);
        }
        if !self.probe.in_group(
            binding.pid,
            binding.start_time,
            binding.uid,
            binding.supervisor_instance,
        ) {
            self.fail_slot(slot, "stale_generation");
            return Err(LaunchError::StaleGeneration);
        }
        Ok((scope, binding))
    }

    /// Resolve a session's protected launch request into the login identity
    /// and supervised process group the supervisor must spawn the application
    /// into. The slot stays unconsumed until the supervisor confirms the real
    /// child it created.
    pub fn launch_target(
        &mut self,
        caller: ControlPeer,
        session_instance: u64,
        launch_id: LaunchId,
        slot: LaunchSlot,
    ) -> Result<SupervisedLaunchTarget, LaunchError> {
        self.require_session(caller, session_instance)?;
        let launch = self
            .launches
            .get(&launch_id)
            .cloned()
            .ok_or(LaunchError::Invalid)?;
        if launch.session_instance != session_instance || launch.slot != slot {
            return Err(LaunchError::NotAuthorized);
        }
        let slot_record = self.slots.get(&slot).cloned().ok_or(LaunchError::Invalid)?;
        if slot_record.launch_id != launch_id
            || slot_record.session_instance != session_instance
            || slot_record.domain != launch.domain
        {
            return Err(LaunchError::NotAuthorized);
        }
        let (scope, binding) = self.validated_slot(&slot_record)?;
        Ok(SupervisedLaunchTarget {
            domain: scope.domain,
            login_instance: scope.login_instance,
            login_generation: scope.login_generation,
            uid: scope.uid,
            supervised_instance: binding.supervisor_instance,
        })
    }

    /// Supervisor confirmation of the spawned process for a slot. This is the
    /// only path that changes a launch to `dispatched`.
    pub fn confirm_launch(
        &mut self,
        caller: ControlPeer,
        supervised: SupervisedProcess,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        if supervised.source != ProcessProofSource::SupervisedLaunch {
            return Err(LaunchError::Invalid);
        }
        let slot = self
            .slots
            .get(&supervised.slot)
            .cloned()
            .ok_or(LaunchError::Invalid)?;
        let (scope, binding) = self.validated_slot(&slot)?;
        let host = self
            .supervisor
            .current(slot.domain)
            .filter(|host| host.generation == slot.host_generation)
            .cloned()
            .expect("current host checked by validated_slot");
        let identity = supervised.identity;
        if identity.uid != scope.uid
            || identity.pid == 0
            || identity.start_time == 0
            || identity.supervised_instance == 0
            || identity.start_time < binding.start_time
            || identity.pid == binding.pid
        {
            return Err(LaunchError::NotAuthorized);
        }
        if identity.supervised_instance != binding.supervisor_instance {
            return Err(LaunchError::NotAuthorized);
        }
        if self.identity_is_reserved(&identity, &binding, host.process) {
            return Err(LaunchError::Conflict);
        }
        if self.identity_already_dispatched(&identity, slot.launch_id) {
            return Err(LaunchError::Conflict);
        }
        if !self.probe.in_group(
            identity.pid,
            identity.start_time,
            identity.uid,
            identity.supervised_instance,
        ) {
            return Err(LaunchError::NotAuthorized);
        }
        if let Some(slot_mut) = self.slots.get_mut(&supervised.slot) {
            slot_mut.consumed = true;
        }
        if let Some(record) = self.launches.get_mut(&slot.launch_id) {
            record.process = Some(identity);
            record.phase = LaunchPhase::Dispatched;
            record.failure = None;
        }
        Ok(())
    }

    /// Record real presentation of the launch's first window from a system
    /// commit receipt. The renderer generation comes from the commit and is
    /// checked against the ledger; it is never backfilled from the ledger.
    pub fn record_presented(
        &mut self,
        caller: ControlPeer,
        commit: PresentationCommit,
        receipt: SystemPresentationReceipt,
    ) -> Result<Option<FramePresentationProof>, LaunchError> {
        self.require_supervisor(caller)?;
        let record = self
            .launches
            .get(&commit.launch_id)
            .cloned()
            .ok_or(LaunchError::NotAvailable)?;
        if record.phase == LaunchPhase::Interactive {
            return Ok(None);
        }
        if record.phase != LaunchPhase::Dispatched && record.phase != LaunchPhase::Presented {
            return Err(LaunchError::Invalid);
        }
        if !receipt.first_frame_proven
            || receipt.route_generation == 0
            || receipt.domain != record.domain
            || receipt.producer_id == 0
            || receipt.presentation_sequence == 0
            || receipt.renderer_generation == 0
            || receipt.frame_id != commit.frame_id
            || receipt.output_id != commit.output_id
            || receipt.output_generation != commit.output_generation
            || receipt.presented_at_ns != commit.presented_at_ns
        {
            return Err(LaunchError::Invalid);
        }
        if record
            .producer_id
            .is_some_and(|producer_id| producer_id != receipt.producer_id)
        {
            return Err(LaunchError::Invalid);
        }
        // The first-window layout must be the layout the system actually
        // flipped, not a non-zero value copied from the presentation request.
        if receipt.layout_generation == 0
            || commit.layout_generation != layout_generation_token(receipt.layout_generation)
        {
            return Err(LaunchError::Invalid);
        }
        if record.presentation_sequence > 0 {
            if receipt.presentation_sequence < record.presentation_sequence {
                return Err(LaunchError::StaleGeneration);
            }
            if receipt.presentation_sequence == record.presentation_sequence {
                let same_commit = record.endpoint == Some(commit.endpoint)
                    && record.protocol == Some(commit.protocol)
                    && record.window == Some(commit.window)
                    && record.view == Some(commit.view)
                    && record.layout_generation == Some(commit.layout_generation)
                    && record.frame_id == Some(commit.frame_id)
                    && record.presented_at_ns == Some(commit.presented_at_ns)
                    && record.renderer_generation == Some(commit.renderer_generation);
                let same_geometry = record.frame_revision == Some(commit.frame_revision)
                    && record.host_hit_revision == Some(commit.host_hit_revision);
                return if same_commit && same_geometry {
                    Ok(None)
                } else {
                    Err(LaunchError::Invalid)
                };
            }
        }
        let host = self
            .supervisor
            .current(record.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if host.generation != record.host_generation
            || commit.host_generation != record.host_generation
        {
            return Err(LaunchError::StaleGeneration);
        }
        if commit.renderer_generation == 0
            || commit.renderer_generation != host.renderer_generation
            || commit.renderer_generation != receipt.renderer_generation
        {
            return Err(LaunchError::StaleGeneration);
        }
        let scope = self
            .supervisor
            .scope(record.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if scope.login_instance != record.login_instance
            || scope.login_generation != record.login_generation
        {
            return Err(LaunchError::StaleGeneration);
        }
        if !record.allowed_endpoints.contains(&commit.endpoint) {
            return Err(LaunchError::StaleGeneration);
        }
        if record
            .endpoint
            .is_some_and(|endpoint| endpoint != commit.endpoint)
        {
            return Err(LaunchError::StaleGeneration);
        }
        let endpoint = host
            .endpoints
            .get_by_ref(commit.endpoint)
            .ok_or(LaunchError::StaleGeneration)?;
        if endpoint.protocol != commit.protocol {
            return Err(LaunchError::Invalid);
        }
        if endpoint.state == crate::endpoint::EndpointState::Retired {
            return Err(LaunchError::StaleGeneration);
        }
        if endpoint.state != crate::endpoint::EndpointState::Ready {
            return Err(LaunchError::NotReady);
        }
        if record.process != Some(commit.owner)
            || !self.probe.in_group(
                commit.owner.pid,
                commit.owner.start_time,
                commit.owner.uid,
                commit.owner.supervised_instance,
            )
        {
            return Err(LaunchError::NotAuthorized);
        }
        // The first window must come from a window fact the host observed on
        // the same launch's real protocol peer and endpoint; a commit that
        // only names a window/view is not enough.
        let Some(window_fact) = record.window_fact.as_ref() else {
            return Err(LaunchError::Invalid);
        };
        if window_fact.launch_id != commit.launch_id
            || window_fact.domain != record.domain
            || window_fact.host_generation != record.host_generation
            || window_fact.endpoint != commit.endpoint
            || window_fact.protocol != commit.protocol
            || window_fact.owner != commit.owner
            || window_fact.window != commit.window
            || window_fact.view != commit.view
        {
            return Err(LaunchError::Invalid);
        }
        if commit.window == 0
            || commit.view == 0
            || commit.frame_id == 0
            || commit.presented_at_ns == 0
        {
            return Err(LaunchError::Invalid);
        }
        // The frame and hit revisions must be the content revision the host
        // actually observed for this window, never a caller-supplied value.
        if commit.frame_revision == 0
            || commit.frame_revision != window_fact.revision
            || commit.host_hit_revision != window_fact.revision
        {
            return Err(LaunchError::Invalid);
        }
        // The receipt comes from the frame the system actually flipped, so
        // its Host-verified window/launch/hit identity, content revision and
        // geometry must match the same window the host observed. Another
        // window on this domain/producer with identical numbers cannot stand
        // in for this one.
        if receipt.host_generation != Some(commit.host_generation)
            || receipt.launch_id != Some(commit.launch_id)
            || receipt.window != commit.window
            || receipt.view != commit.view
            || receipt.host_hit_revision != commit.host_hit_revision
        {
            return Err(LaunchError::Invalid);
        }
        if window_fact.content_revision == 0
            || receipt.content_revision != window_fact.content_revision
            || receipt.width != window_fact.width
            || receipt.height != window_fact.height
            || receipt.content_digest != window_fact.content_digest
        {
            return Err(LaunchError::Invalid);
        }
        let proof = (commit.frame_revision != 0
            && commit.frame_revision == commit.host_hit_revision)
            .then_some(FramePresentationProof {
                renderer_generation: commit.renderer_generation,
                frame_revision: commit.frame_revision,
                host_hit_revision: commit.host_hit_revision,
            });
        if proof.is_some() {
            if let Some(runtime) = self.runtimes.get_mut(&record.domain) {
                runtime
                    .present_window(window_fact, commit.frame_id)
                    .map_err(map_render_error)?;
            }
        }
        if let Some(stored) = self.launches.get_mut(&record.launch_id) {
            stored.phase = LaunchPhase::Presented;
            stored.endpoint = Some(commit.endpoint);
            stored.protocol = Some(commit.protocol);
            stored.window = Some(commit.window);
            stored.view = Some(commit.view);
            stored.layout_generation = Some(commit.layout_generation);
            stored.frame_id = Some(commit.frame_id);
            stored.presented_at_ns = Some(commit.presented_at_ns);
            stored.producer_id = Some(receipt.producer_id);
            stored.renderer_generation = Some(commit.renderer_generation);
            stored.frame_revision = Some(commit.frame_revision);
            stored.host_hit_revision = Some(commit.host_hit_revision);
            stored.presentation_sequence = receipt.presentation_sequence;
            stored.failure = None;
        }
        Ok(proof)
    }

    /// Apply the host-side first-frame proof only after the system input gate
    /// accepted the same renderer generation and geometry.
    pub fn reopen_route(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        proof: FramePresentationProof,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        self.supervisor
            .reopen_ordinary_input(domain, host_generation, proof)
            .map_err(map_host_error)
    }

    /// True when this service has bound `caller` as its launch supervisor.
    /// The daemon uses it to tell whether it owns the C-R8 read-back for the
    /// deployed supervisor role or an external supervisor does.
    pub fn is_bound_supervisor(&self, caller: ControlPeer) -> bool {
        caller.channel == ControlChannel::Supervisor && self.supervisor_peer == Some(caller)
    }

    /// System read-back of first-window presentation from a C-91 commit
    /// receipt. Window identity and geometry come from the host's own reported
    /// window fact, so the system never invents them; a launch without a
    /// window fact yet simply has nothing to present.
    pub fn record_system_presented(
        &mut self,
        caller: ControlPeer,
        receipt: SystemPresentationReceipt,
    ) -> Result<Option<FramePresentationProof>, LaunchError> {
        self.require_supervisor(caller)?;
        let Some(launch_id) = receipt.launch_id else {
            return Ok(None);
        };
        let Some(record) = self.launches.get(&launch_id).cloned() else {
            return Ok(None);
        };
        if record.domain != receipt.domain {
            return Err(LaunchError::Invalid);
        }
        if record.phase != LaunchPhase::Dispatched && record.phase != LaunchPhase::Presented {
            return Ok(None);
        }
        let Some(window_fact) = record.window_fact.clone() else {
            return Ok(None);
        };
        let commit = PresentationCommit {
            launch_id,
            host_generation: window_fact.host_generation,
            renderer_generation: receipt.renderer_generation,
            endpoint: window_fact.endpoint,
            protocol: window_fact.protocol,
            owner: window_fact.owner,
            window: window_fact.window,
            view: window_fact.view,
            layout_generation: layout_generation_token(receipt.layout_generation),
            frame_id: receipt.frame_id,
            presented_at_ns: receipt.presented_at_ns,
            frame_revision: window_fact.revision,
            host_hit_revision: window_fact.revision,
            output_id: receipt.output_id,
            output_generation: receipt.output_generation,
        };
        self.record_presented(caller, commit, receipt)
    }

    /// System read-back of the input gate for an already presented launch.
    /// The system polls this continuously, so a launch that has not presented
    /// yet or already reached `interactive` is a no-op.
    pub fn record_system_interactive(
        &mut self,
        caller: ControlPeer,
        launch_id: LaunchId,
        gate: InputGateEvidence,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        let Some(record) = self.launches.get(&launch_id) else {
            return Ok(());
        };
        if record.phase != LaunchPhase::Presented {
            return Ok(());
        }
        self.record_interactive(caller, launch_id, gate)
    }

    /// Record the current ordinary input gate for an already presented launch.
    /// The gate snapshot comes from the system input router.
    pub fn record_interactive(
        &mut self,
        caller: ControlPeer,
        launch_id: LaunchId,
        gate: InputGateEvidence,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        let record = self
            .launches
            .get(&launch_id)
            .cloned()
            .ok_or(LaunchError::NotAvailable)?;
        if record.phase != LaunchPhase::Presented {
            return Err(LaunchError::Invalid);
        }
        let Some(window_fact) = record.window_fact.as_ref() else {
            return Err(LaunchError::Invalid);
        };
        if record.endpoint != Some(window_fact.endpoint)
            || record.window != Some(window_fact.window)
            || record.view != Some(window_fact.view)
        {
            return Err(LaunchError::Invalid);
        }
        if !gate.ordinary_input_open || !gate.first_frame_proven || gate.input_route_generation == 0
        {
            return Err(LaunchError::Invalid);
        }
        if gate.domain != Some(record.domain)
            || gate.producer_id.is_none()
            || gate.producer_id != record.producer_id
            || gate.presented_frame_id != record.frame_id
            || record.frame_id.is_none()
            || record.presentation_sequence == 0
            || gate.presentation_sequence != record.presentation_sequence
        {
            return Err(LaunchError::Invalid);
        }
        let host = self
            .supervisor
            .current(record.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if host.generation != record.host_generation
            || record.renderer_generation != Some(host.renderer_generation)
        {
            return Err(LaunchError::StaleGeneration);
        }
        if let Some(endpoint_ref) = record.endpoint {
            match host.endpoints.get_by_ref(endpoint_ref) {
                None => return Err(LaunchError::StaleGeneration),
                Some(endpoint) if endpoint.state == crate::endpoint::EndpointState::Retired => {
                    return Err(LaunchError::StaleGeneration)
                }
                Some(endpoint) if endpoint.state != crate::endpoint::EndpointState::Ready => {
                    return Err(LaunchError::NotReady)
                }
                Some(_) => {}
            }
        }
        if !host.ordinary_input_open {
            return Err(LaunchError::Invalid);
        }
        if let Some(stored) = self.launches.get_mut(&launch_id) {
            stored.phase = LaunchPhase::Interactive;
            stored.interactive = true;
        }
        Ok(())
    }

    /// System-side failure settlement for a launch whose supervisor proof
    /// could not be obtained.
    pub fn fail_launch(
        &mut self,
        caller: ControlPeer,
        launch_id: LaunchId,
        reason: &str,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        let record = self
            .launches
            .get_mut(&launch_id)
            .ok_or(LaunchError::NotAvailable)?;
        if matches!(
            record.phase,
            LaunchPhase::Presented | LaunchPhase::Interactive
        ) {
            return Err(LaunchError::Invalid);
        }
        record.phase = LaunchPhase::Failed;
        record.failure = Some(reason.to_string());
        Ok(())
    }

    /// Mark a launch result as unknown when the system cannot correlate it.
    pub fn mark_unknown(
        &mut self,
        caller: ControlPeer,
        launch_id: LaunchId,
    ) -> Result<(), LaunchError> {
        self.require_supervisor(caller)?;
        let record = self
            .launches
            .get_mut(&launch_id)
            .ok_or(LaunchError::NotAvailable)?;
        if matches!(
            record.phase,
            LaunchPhase::Presented | LaunchPhase::Interactive
        ) {
            return Err(LaunchError::Invalid);
        }
        record.phase = LaunchPhase::Unknown;
        Ok(())
    }

    /// Authorized read-back of one launch. Only the original session instance
    /// (or the system supervisor for audit) may read it.
    pub fn get_launch(
        &mut self,
        caller: ControlPeer,
        query: LaunchQuery,
    ) -> Result<LaunchView, LaunchError> {
        let session_binding = match caller.channel {
            ControlChannel::Session => Some(
                self.require_session(caller, query.session_instance)?
                    .clone(),
            ),
            ControlChannel::Supervisor => {
                self.require_supervisor(caller)?;
                None
            }
            ControlChannel::Host => return Err(LaunchError::NotAuthorized),
        };
        let record = self
            .launches
            .get(&query.launch_id)
            .cloned()
            .ok_or(LaunchError::NotAvailable)?;
        if let Some(binding) = &session_binding {
            if binding.login_instance != query.login_instance
                || binding.login_generation != query.login_generation
                || binding.domain != query.domain
            {
                return Err(LaunchError::NotAvailable);
            }
            if binding.role == SessionRole::SessionLauncher
                && record.session_instance != binding.session_instance
            {
                return Err(LaunchError::NotAvailable);
            }
        }
        if record.login_instance != query.login_instance
            || record.login_generation != query.login_generation
            || record.domain != query.domain
        {
            return Err(LaunchError::NotAvailable);
        }
        let scope = self
            .supervisor
            .scope(record.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        let host = self
            .supervisor
            .current(record.domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if scope.login_instance != record.login_instance
            || scope.login_generation != record.login_generation
            || host.generation != record.host_generation
        {
            return Err(LaunchError::StaleGeneration);
        }
        if let Some(endpoint_ref) = record.endpoint {
            match host.endpoints.get_by_ref(endpoint_ref) {
                None => return Err(LaunchError::StaleGeneration),
                Some(endpoint) if endpoint.state == crate::endpoint::EndpointState::Retired => {
                    return Err(LaunchError::StaleGeneration)
                }
                Some(endpoint) if endpoint.state != crate::endpoint::EndpointState::Ready => {
                    return Err(LaunchError::NotReady)
                }
                Some(_) => {}
            }
        } else {
            for endpoint_ref in &record.allowed_endpoints {
                match host.endpoints.get_by_ref(*endpoint_ref) {
                    None => return Err(LaunchError::StaleGeneration),
                    Some(endpoint) if endpoint.state == crate::endpoint::EndpointState::Retired => {
                        return Err(LaunchError::StaleGeneration)
                    }
                    Some(endpoint) if endpoint.state != crate::endpoint::EndpointState::Ready => {
                        return Err(LaunchError::NotReady)
                    }
                    Some(_) => {}
                }
            }
        }
        let now = self.clock.mono_ns();
        if record.phase == LaunchPhase::Registered {
            let expired = self
                .slots
                .get(&record.slot)
                .is_some_and(|slot| slot.is_expired(now) || slot.consumed);
            if expired {
                if let Some(stored) = self.launches.get_mut(&query.launch_id) {
                    stored.phase = LaunchPhase::Failed;
                    stored.failure = Some("slot_expired".to_string());
                }
            }
        }
        let current = self
            .launches
            .get(&query.launch_id)
            .expect("launch record exists");
        Ok(current.view())
    }

    /// System-supervisor audit read-back. It reports the recorded phase even
    /// after the host or endpoint generation that created it has been
    /// replaced, so tests and operators can distinguish "rejected with no
    /// dispatch" from "dispatched and then hidden by the current-generation
    /// query".
    pub fn audit_launch(
        &self,
        caller: ControlPeer,
        launch_id: LaunchId,
    ) -> Result<LaunchView, LaunchError> {
        self.require_supervisor(caller)?;
        self.launches
            .get(&launch_id)
            .map(LaunchRecord::view)
            .ok_or(LaunchError::NotAvailable)
    }

    /// Settings C-R2 entry. The caller's login and domain are derived from the
    /// supervised Settings session, so requests cannot select another domain.
    pub fn handle_settings_request(
        &mut self,
        caller: ControlPeer,
        request: SettingsRequest,
    ) -> Result<SettingsResponse, HostRenderError> {
        let binding = self
            .require_settings(caller)
            .map_err(HostRenderError::Launch)?
            .clone();
        let scope = self
            .supervisor
            .scope(binding.domain)
            .ok_or(HostRenderError::NotAvailable)?;
        if scope.login_instance != binding.login_instance
            || scope.login_generation != binding.login_generation
            || scope.uid != binding.uid
        {
            return Err(HostRenderError::NotAvailable);
        }
        let host_generation = self
            .supervisor
            .current(binding.domain)
            .map(|host| host.generation)
            .ok_or(HostRenderError::NotAvailable)?;
        let now = self.clock.mono_ns();
        let runtime = self
            .runtimes
            .get_mut(&binding.domain)
            .ok_or(HostRenderError::NotAvailable)?;
        if !runtime.matches_scope(scope) || runtime.host_generation() != host_generation {
            return Err(HostRenderError::NotAvailable);
        }
        runtime.handle_settings(
            request,
            &mut self.package_supervisor,
            &binding.uid.to_string(),
            now,
        )
    }

    /// Supervisor-published capability snapshot for the current login/domain.
    pub fn publish_capability_snapshot(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        request: crate::host_runtime::CapabilitySnapshot,
    ) -> Result<SelectionOutcome, HostRenderError> {
        self.require_supervisor(caller)
            .map_err(HostRenderError::Launch)?;
        let runtime = self
            .runtimes
            .get_mut(&domain)
            .ok_or(HostRenderError::NotAvailable)?;
        runtime.publish_capability_snapshot(
            &request.snapshot,
            request.mode,
            request.output_id,
            request.output_generation,
            request.layout_generation,
            request.visible_size,
        )
    }

    pub fn host_submit_frame(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        descriptor: FrameDescriptor,
        expected_fd_generation: u64,
    ) -> Result<SubmitOutcome, HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        let runtime = self.host_runtime(domain, host_generation)?;
        runtime.submit_frame(descriptor, expected_fd_generation)
    }

    pub fn host_complete_frame(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<Option<FrameDescriptor>, HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        Ok(self.host_runtime(domain, host_generation)?.complete_frame())
    }

    pub fn host_open_frame_reader(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        frame_id: u64,
        reader: ReaderKind,
    ) -> Result<(), HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .open_frame_reader(frame_id, reader)
    }

    pub fn host_signal_frame_acquire(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        frame_id: u64,
    ) -> Result<(), HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .signal_frame_acquire(frame_id)
    }

    pub fn host_read_frame_source(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        frame_id: u64,
        reader: ReaderKind,
    ) -> Result<(), HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .read_frame_source(frame_id, reader)
    }

    pub fn host_settle_frame_reader(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        frame_id: u64,
        reader: ReaderKind,
        outcome: TicketOutcome,
    ) -> Result<(), HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .settle_frame_reader(frame_id, reader, outcome)
    }

    pub fn host_frame_buffer_reusable(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        frame_id: u64,
    ) -> Result<bool, HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .frame_buffer_reusable(frame_id)
    }

    pub fn host_revoke_frames(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<Option<u64>, HostRenderError> {
        self.require_current_host(caller, domain, host_generation)
            .map_err(HostRenderError::Launch)?;
        Ok(self.host_runtime(domain, host_generation)?.revoke_frames())
    }

    pub fn host_record_frame_status(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        query: crate::host_runtime::FrameStatusQuery,
    ) -> Result<FrameStatusReport, HostRenderError> {
        if caller.channel == ControlChannel::Host {
            self.require_current_host(caller, domain, host_generation)
                .map_err(HostRenderError::Launch)?;
        } else {
            self.require_supervisor(caller)
                .map_err(HostRenderError::Launch)?;
            let host = self
                .supervisor
                .current(domain)
                .ok_or(HostRenderError::NotAvailable)?;
            if host.generation != host_generation {
                return Err(HostRenderError::Launch(LaunchError::StaleGeneration));
            }
        }
        let _ = self.host_runtime(domain, host_generation)?;
        Ok(frame_status(
            query.frame_id,
            query.capability_generation,
            query.domain_complete,
            query.receipt.as_ref(),
        ))
    }

    pub fn host_device_lost(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        loss: DeviceLoss,
    ) -> Result<InstanceState, HostRenderError> {
        self.require_supervisor(caller)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .device_lost(loss)
    }

    pub fn host_begin_device_recovery(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<(), HostRenderError> {
        self.require_supervisor(caller)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .begin_device_recovery()
    }

    pub fn host_replay_device_projection(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<(), HostRenderError> {
        self.require_supervisor(caller)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .replay_device_projection()
    }

    pub fn host_complete_device_recovery(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        new_generation: u64,
        stage: LossStage,
    ) -> Result<RecoveryOutcome, HostRenderError> {
        self.require_supervisor(caller)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .complete_device_recovery(new_generation, stage)
    }

    pub fn host_device_late_completion(
        &mut self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
        capability_generation: u64,
    ) -> Result<LateCompletion, HostRenderError> {
        self.require_supervisor(caller)
            .map_err(HostRenderError::Launch)?;
        self.host_runtime(domain, host_generation)?
            .late_completion(capability_generation)
    }

    fn host_runtime(
        &mut self,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<&mut ManagedDomainRuntime, HostRenderError> {
        let runtime = self
            .runtimes
            .get_mut(&domain)
            .ok_or(HostRenderError::NotAvailable)?;
        if runtime.host_generation() != host_generation {
            return Err(HostRenderError::Launch(LaunchError::StaleGeneration));
        }
        Ok(runtime)
    }

    fn require_settings(&self, caller: ControlPeer) -> Result<&SessionBinding, LaunchError> {
        if caller.channel != ControlChannel::Session {
            return Err(LaunchError::Unauthenticated);
        }
        let binding = self
            .sessions
            .values()
            .find(|binding| {
                binding.role == SessionRole::Settings
                    && binding.pid == caller.pid
                    && binding.start_time == caller.start_time
                    && binding.uid == caller.uid
            })
            .ok_or(LaunchError::NotAuthorized)?;
        if !self.probe.in_group(
            binding.pid,
            binding.start_time,
            binding.uid,
            binding.supervisor_instance,
        ) {
            return Err(LaunchError::AuthorityUnavailable);
        }
        Ok(binding)
    }

    fn require_supervisor(&self, caller: ControlPeer) -> Result<(), LaunchError> {
        if caller.channel != ControlChannel::Supervisor {
            return Err(LaunchError::Unauthenticated);
        }
        let Some(bound) = self.supervisor_peer else {
            return Err(LaunchError::Unauthenticated);
        };
        if bound.pid != caller.pid
            || bound.start_time != caller.start_time
            || bound.uid != caller.uid
        {
            return Err(LaunchError::Unauthenticated);
        }
        if !self.peer_alive(bound) {
            return Err(LaunchError::AuthorityUnavailable);
        }
        Ok(())
    }

    fn require_current_host(
        &self,
        caller: ControlPeer,
        domain: u64,
        host_generation: HostGeneration,
    ) -> Result<(), LaunchError> {
        if caller.channel != ControlChannel::Host {
            return Err(LaunchError::Unauthenticated);
        }
        let host = self
            .supervisor
            .current(domain)
            .ok_or(LaunchError::StaleGeneration)?;
        if host.generation != host_generation {
            return Err(LaunchError::StaleGeneration);
        }
        let process = host.process.ok_or(LaunchError::AuthorityUnavailable)?;
        if !self.peer_matches_process(caller, process) {
            return Err(LaunchError::NotAuthorized);
        }
        if !self.probe.in_group(
            process.pid,
            process.start_time,
            process.uid,
            process.supervised_instance,
        ) {
            return Err(LaunchError::AuthorityUnavailable);
        }
        Ok(())
    }

    fn require_session(
        &self,
        caller: ControlPeer,
        session_instance: u64,
    ) -> Result<&SessionBinding, LaunchError> {
        if caller.channel != ControlChannel::Session {
            return Err(LaunchError::Unauthenticated);
        }
        let binding = self
            .sessions
            .get(&session_instance)
            .ok_or(LaunchError::Unauthenticated)?;
        if caller.pid != binding.pid
            || caller.start_time != binding.start_time
            || caller.uid != binding.uid
        {
            return Err(LaunchError::NotAuthorized);
        }
        if !self.probe.in_group(
            binding.pid,
            binding.start_time,
            binding.uid,
            binding.supervisor_instance,
        ) {
            return Err(LaunchError::AuthorityUnavailable);
        }
        Ok(binding)
    }

    fn peer_alive(&self, peer: ControlPeer) -> bool {
        self.probe.alive(peer.pid, peer.start_time, peer.uid)
    }

    fn peer_matches_process(&self, peer: ControlPeer, process: ProcessIdentity) -> bool {
        peer.pid == process.pid && peer.start_time == process.start_time && peer.uid == process.uid
    }

    fn identity_is_reserved(
        &self,
        identity: &ProcessIdentity,
        binding: &SessionBinding,
        host_process: Option<ProcessIdentity>,
    ) -> bool {
        let same_process = |pid: u32, start_time: u64, uid: u32| {
            pid == identity.pid && start_time == identity.start_time && uid == identity.uid
        };
        if same_process(binding.pid, binding.start_time, binding.uid) {
            return true;
        }
        if self.authorized_supervisor.is_some_and(|supervisor| {
            same_process(supervisor.pid, supervisor.start_time, supervisor.uid)
        }) {
            return true;
        }
        if host_process.is_some_and(|host| same_process(host.pid, host.start_time, host.uid)) {
            return true;
        }
        self.sessions
            .values()
            .any(|session| same_process(session.pid, session.start_time, session.uid))
            || self
                .supervisor
                .current_processes()
                .any(|process| same_process(process.pid, process.start_time, process.uid))
    }

    fn identity_already_dispatched(&self, identity: &ProcessIdentity, launch_id: LaunchId) -> bool {
        self.launches.values().any(|record| {
            record.launch_id != launch_id
                && record.process.is_some_and(|process| {
                    process.pid == identity.pid
                        && process.start_time == identity.start_time
                        && process.uid == identity.uid
                })
        })
    }

    fn fail_slot(&mut self, slot: &SlotRecord, reason: &str) {
        if let Some(slot_mut) = self.slots.get_mut(&slot.slot) {
            slot_mut.consumed = true;
        }
        if let Some(record) = self.launches.get_mut(&slot.launch_id) {
            if !matches!(
                record.phase,
                LaunchPhase::Presented | LaunchPhase::Interactive
            ) {
                record.phase = LaunchPhase::Failed;
                record.failure = Some(reason.to_string());
            }
        }
    }

    fn bump_authority(&mut self, domain: u64) {
        let entry = self.domain_authority.entry(domain).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn bump_revision(&mut self, domain: u64) {
        let entry = self.domain_revision.entry(domain).or_insert(0);
        *entry = entry.saturating_add(1);
    }
}

fn check_scope(
    binding: &SessionBinding,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
) -> Result<(), LaunchError> {
    if binding.login_instance == login_instance
        && binding.login_generation == login_generation
        && binding.domain == domain
    {
        Ok(())
    } else {
        Err(LaunchError::NotAvailable)
    }
}

fn map_host_error(error: HostError) -> LaunchError {
    match error {
        HostError::DomainUnavailable => LaunchError::NotAvailable,
        HostError::AlreadyExists | HostError::HostAlreadyRunning => LaunchError::Conflict,
        HostError::NoCurrentHost => LaunchError::NotReady,
        HostError::RecoveryExhausted => LaunchError::RecoveryExhausted,
        HostError::StaleGeneration => LaunchError::StaleGeneration,
        _ => LaunchError::Invalid,
    }
}

fn map_render_error(error: HostRenderError) -> LaunchError {
    match error {
        HostRenderError::Launch(error) => error,
        HostRenderError::NotAuthorized => LaunchError::NotAuthorized,
        HostRenderError::NotAvailable => LaunchError::NotAvailable,
        HostRenderError::InvalidArgument(_) => LaunchError::Invalid,
        _ => LaunchError::Invalid,
    }
}
