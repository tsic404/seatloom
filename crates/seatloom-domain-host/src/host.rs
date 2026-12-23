//! Domain host process boundary and supervision state.
//!
//! A live domain has at most one current approved host. `seatloomd` starts and
//! ends it together with the daemon build, binds it to the login's restricted
//! process domain, and records the resulting host generation. Only the host
//! exiting changes that generation; a renderer restart does not.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::bridge::{BridgeState, X07};
use crate::endpoint::{Endpoint, EndpointSet, EndpointState, Protocol};
use crate::generation::HostGeneration;

/// The only xauthority path a host for this login may publish. Constructing
/// it from the supervisor-verified scope is what proves it belongs to the
/// original login rather than an arbitrary readable file.
pub fn restricted_xauthority_path(scope: &HostScope) -> String {
    format!(
        "/run/user/{}/luwe/login-{}-{}/domain-{}/xauthority",
        scope.uid, scope.login_instance, scope.login_generation, scope.domain
    )
}

/// One initial host instance plus one automatic rebuild per login generation.
/// The quota is deducted before every creation, including the first one.
pub const MAX_HOST_CREATIONS_PER_LOGIN: u64 = 2;

/// Login and domain scope a host instance is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostScope {
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub seat: u64,
    pub uid: u32,
}

/// Real process identity captured by the system supervisor when it creates
/// the process. `supervised_instance` is assigned by the supervisor, never by
/// a session or application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time: u64,
    pub uid: u32,
    pub supervised_instance: u64,
}

/// Where a process identity came from. Only a supervised launch participates
/// in a first-window association; environment, cookies and self-reported PIDs
/// do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessProofSource {
    SupervisedLaunch,
    SelfReported,
}

/// Proof the system presentation path produces for one full frame. Ordinary
/// input is reopened only when the presented frame revision and the host hit
/// geometry revision agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramePresentationProof {
    pub renderer_generation: u64,
    pub frame_revision: u64,
    pub host_hit_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostError {
    #[error("domain has no live login")]
    DomainUnavailable,
    #[error("domain registration conflicts with the existing login scope")]
    AlreadyExists,
    #[error("domain already has a current host")]
    HostAlreadyRunning,
    #[error("domain has no current host")]
    NoCurrentHost,
    #[error("host generation is no longer current")]
    StaleGeneration,
    #[error("automatic host rebuild quota for this login generation is exhausted")]
    RecoveryExhausted,
    #[error("supervised instance generation exhausted")]
    InstanceExhausted,
    #[error("bridge cannot be ready before both protocol endpoints are ready")]
    BridgeWithoutEndpoints,
    #[error("endpoint publication is invalid")]
    InvalidEndpoints,
    #[error("an endpoint reference was reused for a different endpoint instance")]
    EndpointRefReused,
    #[error("frame presentation proof is not current")]
    PresentationNotCurrent,
}

/// Snapshot returned when a renderer is lost. The host generation, protocol
/// epoch and endpoints stay exactly as they were; only ordinary input and
/// candidate rights are withdrawn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendererLoss {
    pub host_generation: HostGeneration,
    pub lost_renderer_generation: u64,
    pub renderer_generation: u64,
    pub protocol_epoch: u64,
    pub endpoints: EndpointSet,
    pub ordinary_input_open: bool,
    pub candidate_rights: bool,
}

/// Snapshot returned when a supervised host starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStart {
    pub host_generation: HostGeneration,
    pub instance_generation: u64,
    pub protocol_epoch: u64,
    pub endpoints: EndpointSet,
}

/// One deducted host creation for a live domain. The system supervisor takes
/// this reservation before spawning the replacement process so a failed launch
/// still consumes the same login-generation quota and cannot loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostReservation {
    pub domain: u64,
    pub scope: HostScope,
    pub host_generation: HostGeneration,
    pub instance_generation: u64,
    pub protocol_epoch: u64,
    /// Renderer generation bound into the replacement host record. It is
    /// taken from the system's current Renderer generation, not from the
    /// host ledger's local counter.
    pub renderer_generation: u64,
}

/// Binding returned to the attached host process over its private channel.
/// The daemon derives it from the ledger; the host never reports its own
/// generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBinding {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub instance_generation: u64,
    pub protocol_epoch: u64,
    pub scope: HostScope,
}

/// Snapshot returned when a host exits or is terminated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLoss {
    /// Real host process the supervisor must terminate, when one was recorded.
    pub process: Option<ProcessIdentity>,
    pub lost_generation: HostGeneration,
    pub protocol_epoch: u64,
    pub retired_endpoints: EndpointSet,
}

#[derive(Debug, Clone)]
pub struct HostRecord {
    pub scope: HostScope,
    pub generation: HostGeneration,
    pub instance_generation: u64,
    pub protocol_epoch: u64,
    pub process: Option<ProcessIdentity>,
    pub endpoints: EndpointSet,
    pub x07: X07,
    pub bridge: crate::bridge::BridgeStatus,
    pub renderer_generation: u64,
    pub ordinary_input_open: bool,
    pub candidate_rights: bool,
}

#[derive(Debug, Clone)]
struct HostDomain {
    scope: HostScope,
    live: bool,
    current: Option<HostRecord>,
    last_generation: Option<HostGeneration>,
    creations: u64,
    connection_epoch: u64,
    seen_endpoints: HashMap<crate::generation::EndpointRef, Endpoint>,
    retired_refs: HashSet<crate::generation::EndpointRef>,
}

/// System-side host supervision state for every registered live domain.
#[derive(Debug, Default)]
pub struct HostSupervisor {
    domains: HashMap<u64, HostDomain>,
    next_instance_generation: u64,
}

impl HostSupervisor {
    pub fn new() -> Self {
        HostSupervisor::default()
    }

    /// Register the login scope of a domain. Re-registering the identical
    /// scope is idempotent; a different scope is a conflict.
    pub fn register_domain(&mut self, scope: HostScope) -> Result<(), HostError> {
        if let Some(existing) = self.domains.get(&scope.domain) {
            if existing.live && existing.scope == scope {
                return Ok(());
            }
            if existing.live {
                return Err(HostError::AlreadyExists);
            }
            // A new login instance for the same domain id starts a fresh
            // rebuild quota and ends the previous generation.
            if !existing.live && existing.scope == scope {
                if let Some(domain) = self.domains.get_mut(&scope.domain) {
                    domain.live = true;
                    return Ok(());
                }
            }
        }
        self.domains.insert(
            scope.domain,
            HostDomain {
                scope,
                live: true,
                current: None,
                last_generation: None,
                creations: 0,
                connection_epoch: self.domains.len() as u64 + 1,
                seen_endpoints: HashMap::new(),
                retired_refs: HashSet::new(),
            },
        );
        Ok(())
    }

    /// Deduct one creation from the live domain's login-generation quota and
    /// allocate the next host generation and protocol epoch. The caller must
    /// complete the reservation with `install_host`; a failed spawn leaves
    /// the quota consumed and the domain in trusted recovery.
    pub fn reserve_host(&mut self, domain: u64) -> Result<HostReservation, HostError> {
        self.reserve_host_with_renderer(domain, 1)
    }

    /// Deduct one login-generation creation and allocate the next host
    /// generation and protocol epoch with the system's current Renderer
    /// generation bound into the reservation.
    pub fn reserve_host_with_renderer(
        &mut self,
        domain: u64,
        renderer_generation: u64,
    ) -> Result<HostReservation, HostError> {
        let next_instance = self
            .next_instance_generation
            .checked_add(1)
            .ok_or(HostError::InstanceExhausted)?;
        let state = self
            .domains
            .get_mut(&domain)
            .filter(|state| state.live)
            .ok_or(HostError::DomainUnavailable)?;
        if state.current.is_some() {
            return Err(HostError::HostAlreadyRunning);
        }
        if state.creations >= MAX_HOST_CREATIONS_PER_LOGIN {
            return Err(HostError::RecoveryExhausted);
        }
        state.creations += 1;
        self.next_instance_generation = next_instance;
        let mut generation = HostGeneration::random();
        while state.last_generation == Some(generation) {
            generation = HostGeneration::random();
        }
        state.last_generation = Some(generation);
        state.connection_epoch = state
            .connection_epoch
            .checked_add(1)
            .ok_or(HostError::InstanceExhausted)?;
        Ok(HostReservation {
            domain,
            scope: state.scope,
            host_generation: generation,
            instance_generation: next_instance,
            protocol_epoch: state.connection_epoch,
            renderer_generation,
        })
    }

    /// Complete a reserved creation with the real process the supervisor
    /// launched (or with no process yet for the state-machine callers).
    pub fn install_host(
        &mut self,
        reservation: HostReservation,
        process: Option<ProcessIdentity>,
    ) -> Result<HostStart, HostError> {
        let state = self
            .domains
            .get_mut(&reservation.domain)
            .filter(|state| state.live)
            .ok_or(HostError::DomainUnavailable)?;
        if state.current.is_some() {
            return Err(HostError::HostAlreadyRunning);
        }
        if state.scope != reservation.scope
            || state.last_generation != Some(reservation.host_generation)
            || state.connection_epoch != reservation.protocol_epoch
        {
            return Err(HostError::StaleGeneration);
        }
        let record = HostRecord {
            scope: state.scope,
            generation: reservation.host_generation,
            instance_generation: reservation.instance_generation,
            protocol_epoch: reservation.protocol_epoch,
            process,
            endpoints: EndpointSet::preparing(),
            bridge: X07::default().evaluate(),
            x07: X07::default(),
            renderer_generation: reservation.renderer_generation,
            ordinary_input_open: false,
            candidate_rights: true,
        };
        state.current = Some(record);
        Ok(HostStart {
            host_generation: reservation.host_generation,
            instance_generation: reservation.instance_generation,
            protocol_epoch: reservation.protocol_epoch,
            endpoints: EndpointSet::preparing(),
        })
    }

    /// Start the supervised host for a live domain without an attached
    /// process. Every creation, including the initial one, deducts the same
    /// login-generation quota before any instance is allocated.
    pub fn start_host(&mut self, domain: u64) -> Result<HostStart, HostError> {
        let reservation = self.reserve_host(domain)?;
        self.install_host(reservation, None)
    }

    /// Attach the real supervised host process to the current generation.
    /// Only a process whose identity the system supervisor proved is accepted.
    pub fn attach_process(
        &mut self,
        domain: u64,
        generation: HostGeneration,
        process: ProcessIdentity,
    ) -> Result<(), HostError> {
        let record = self.current_mut(domain, generation)?;
        record.process = Some(process);
        Ok(())
    }

    /// Publish endpoint and bridge state for the current host generation.
    pub fn publish(
        &mut self,
        domain: u64,
        generation: HostGeneration,
        endpoints: EndpointSet,
        x07: X07,
    ) -> Result<(), HostError> {
        let scope = self.scope(domain).ok_or(HostError::DomainUnavailable)?;
        validate_xauthority_scope(scope, &endpoints)?;
        {
            let state = self
                .domains
                .get(&domain)
                .filter(|state| state.live)
                .ok_or(HostError::DomainUnavailable)?;
            let record = state.current.as_ref().ok_or(HostError::NoCurrentHost)?;
            if record.generation != generation {
                return Err(HostError::StaleGeneration);
            }
            validate_endpoint_transitions(&state.seen_endpoints, &state.retired_refs, &endpoints)?;
        }
        let mut bridge = x07.evaluate();
        if bridge.state == BridgeState::Ready && endpoints.ready_protocols().len() != 2 {
            bridge = crate::bridge::BridgeStatus::unavailable("endpoint_unavailable");
        }
        let state = self.domains.get_mut(&domain).expect("domain checked above");
        let incoming: HashSet<_> = endpoints
            .endpoints()
            .iter()
            .map(|endpoint| endpoint.endpoint)
            .collect();
        let removed: Vec<_> = state
            .seen_endpoints
            .keys()
            .filter(|endpoint| !incoming.contains(endpoint))
            .copied()
            .collect();
        state.retired_refs.extend(removed);
        for endpoint in endpoints.endpoints() {
            if matches!(
                endpoint.state,
                EndpointState::Unavailable | EndpointState::Retired
            ) {
                state.retired_refs.insert(endpoint.endpoint);
            }
            state
                .seen_endpoints
                .insert(endpoint.endpoint, endpoint.clone());
        }
        let record = state.current.as_mut().expect("current host checked above");
        record.endpoints = endpoints;
        record.x07 = x07;
        record.bridge = bridge;
        Ok(())
    }

    /// Withdraw ordinary input and candidate rights for a lost renderer. The
    /// live host generation, protocol epoch and application endpoints are
    /// deliberately left untouched.
    pub fn renderer_lost(
        &mut self,
        domain: u64,
        generation: HostGeneration,
        renderer_generation: u64,
    ) -> Result<RendererLoss, HostError> {
        let record = self.current_mut(domain, generation)?;
        if record.renderer_generation != renderer_generation {
            return Err(HostError::StaleGeneration);
        }
        let lost_renderer_generation = record.renderer_generation;
        record.renderer_generation = record
            .renderer_generation
            .checked_add(1)
            .ok_or(HostError::InstanceExhausted)?;
        record.ordinary_input_open = false;
        record.candidate_rights = false;
        Ok(RendererLoss {
            host_generation: record.generation,
            lost_renderer_generation,
            renderer_generation: record.renderer_generation,
            protocol_epoch: record.protocol_epoch,
            endpoints: record.endpoints.clone(),
            ordinary_input_open: record.ordinary_input_open,
            candidate_rights: record.candidate_rights,
        })
    }

    /// Reopen ordinary input only after the replacement renderer presented a
    /// full frame whose revision matches the host hit geometry.
    pub fn reopen_ordinary_input(
        &mut self,
        domain: u64,
        generation: HostGeneration,
        proof: FramePresentationProof,
    ) -> Result<(), HostError> {
        let record = self.current_mut(domain, generation)?;
        let current = proof.renderer_generation == record.renderer_generation
            && proof.frame_revision != 0
            && proof.frame_revision == proof.host_hit_revision;
        if !current {
            return Err(HostError::PresentationNotCurrent);
        }
        record.candidate_rights = true;
        record.ordinary_input_open = true;
        Ok(())
    }

    /// Host exit: end its protocol connections (new connection epoch), retire
    /// endpoints and clear the current slot. A recovery host receives a new
    /// generation.
    pub fn host_lost(
        &mut self,
        domain: u64,
        lost_generation: HostGeneration,
    ) -> Result<HostLoss, HostError> {
        let state = self
            .domains
            .get_mut(&domain)
            .filter(|state| state.live)
            .ok_or(HostError::DomainUnavailable)?;
        if state
            .current
            .as_ref()
            .is_some_and(|record| record.generation != lost_generation)
        {
            return Err(HostError::StaleGeneration);
        }
        let record = state.current.take().ok_or(HostError::NoCurrentHost)?;
        state
            .retired_refs
            .extend(record.endpoints.endpoints().iter().map(|e| e.endpoint));
        state.connection_epoch = state
            .connection_epoch
            .checked_add(1)
            .ok_or(HostError::InstanceExhausted)?;
        Ok(HostLoss {
            process: record.process,
            lost_generation: record.generation,
            protocol_epoch: state.connection_epoch,
            retired_endpoints: record.endpoints.retire_instances("host_lost"),
        })
    }

    /// Logout or domain teardown: end the live scope and retire the host.
    pub fn retire_domain(
        &mut self,
        domain: u64,
        reason: &str,
    ) -> Result<Option<HostLoss>, HostError> {
        let state = self
            .domains
            .get_mut(&domain)
            .ok_or(HostError::DomainUnavailable)?;
        state.live = false;
        let Some(record) = state.current.take() else {
            return Ok(None);
        };
        state
            .retired_refs
            .extend(record.endpoints.endpoints().iter().map(|e| e.endpoint));
        state.connection_epoch = state.connection_epoch.saturating_add(1);
        Ok(Some(HostLoss {
            process: record.process,
            lost_generation: record.generation,
            protocol_epoch: state.connection_epoch,
            retired_endpoints: record.endpoints.retire_instances(reason),
        }))
    }

    pub fn scope(&self, domain: u64) -> Option<HostScope> {
        self.domains
            .get(&domain)
            .filter(|state| state.live)
            .map(|state| state.scope)
    }

    pub fn current(&self, domain: u64) -> Option<&HostRecord> {
        self.domains
            .get(&domain)
            .filter(|state| state.live)
            .and_then(|state| state.current.as_ref())
    }

    pub fn current_generation(&self, domain: u64) -> Option<HostGeneration> {
        self.current(domain).map(|record| record.generation)
    }

    pub fn current_processes(&self) -> impl Iterator<Item = ProcessIdentity> + '_ {
        self.domains
            .values()
            .filter(|state| state.live)
            .filter_map(|state| state.current.as_ref().and_then(|record| record.process))
    }

    pub fn is_current(&self, domain: u64, generation: HostGeneration) -> bool {
        self.current_generation(domain) == Some(generation)
    }

    /// Find the live domain whose current host is this real process. Used to
    /// settle a host generation when its private control channel reaches EOF
    /// without a `DomainHostLost` request.
    pub fn domain_for_process(
        &self,
        pid: u32,
        start_time: u64,
        uid: u32,
    ) -> Option<(u64, HostGeneration)> {
        self.domains
            .iter()
            .filter(|(_, state)| state.live)
            .find_map(|(domain, state)| {
                let record = state.current.as_ref()?;
                let process = record.process?;
                (process.pid == pid && process.start_time == start_time && process.uid == uid)
                    .then_some((*domain, record.generation))
            })
    }

    /// Protocol connections are admitted only within the current host's
    /// epoch. A host exit advances the epoch, so old connections cannot be
    /// carried over to a replacement host.
    pub fn accepts_connection_epoch(&self, domain: u64, epoch: u64) -> bool {
        self.current(domain)
            .is_some_and(|record| record.protocol_epoch == epoch)
    }

    fn current_mut(
        &mut self,
        domain: u64,
        generation: HostGeneration,
    ) -> Result<&mut HostRecord, HostError> {
        let state = self
            .domains
            .get_mut(&domain)
            .filter(|state| state.live)
            .ok_or(HostError::DomainUnavailable)?;
        let record = state.current.as_mut().ok_or(HostError::NoCurrentHost)?;
        if record.generation != generation {
            return Err(HostError::StaleGeneration);
        }
        Ok(record)
    }
}

fn validate_xauthority_scope(scope: HostScope, endpoints: &EndpointSet) -> Result<(), HostError> {
    let expected = restricted_xauthority_path(&scope);
    let x11 = endpoints
        .get(Protocol::X11)
        .ok_or(HostError::InvalidEndpoints)?;
    if x11.state == EndpointState::Ready
        && x11.xauthority_path.as_deref() != Some(expected.as_str())
    {
        return Err(HostError::InvalidEndpoints);
    }
    Ok(())
}

fn validate_endpoint_transitions(
    seen: &HashMap<crate::generation::EndpointRef, Endpoint>,
    retired: &HashSet<crate::generation::EndpointRef>,
    next: &EndpointSet,
) -> Result<(), HostError> {
    for endpoint in next.endpoints() {
        if retired.contains(&endpoint.endpoint) {
            return Err(HostError::EndpointRefReused);
        }
        let Some(prior) = seen.get(&endpoint.endpoint) else {
            continue;
        };
        if prior.protocol != endpoint.protocol {
            return Err(HostError::EndpointRefReused);
        }
        if prior == endpoint {
            continue;
        }
        let allowed = matches!(
            (prior.state, endpoint.state),
            (EndpointState::Preparing, _)
                | (
                    EndpointState::Ready,
                    EndpointState::Unavailable | EndpointState::Retired
                )
                | (EndpointState::Unavailable, EndpointState::Retired)
        );
        if !allowed {
            return Err(HostError::EndpointRefReused);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{
        BridgeAnnouncement, BridgePrerequisites, BridgeSettings, LibraryCapabilities,
    };
    use crate::endpoint::Endpoint;

    fn scope() -> HostScope {
        HostScope {
            login_instance: 1,
            login_generation: 1,
            domain: 7,
            seat: 1,
            uid: 1000,
        }
    }

    fn ready_endpoints() -> EndpointSet {
        EndpointSet::new(vec![
            Endpoint::ready_wayland("wayland-0").expect("wayland"),
            Endpoint::ready_x11(":1", restricted_xauthority_path(&scope())).expect("x11"),
        ])
        .expect("set")
    }

    fn ready_x07() -> X07 {
        X07 {
            settings: BridgeSettings { enabled: true },
            capabilities: LibraryCapabilities::complete_v2(),
            prerequisites: BridgePrerequisites::all_current(),
            announcement: BridgeAnnouncement::proven(),
        }
    }

    #[test]
    fn at_most_one_current_host_per_domain() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let start = supervisor.start_host(7).expect("start");
        assert!(matches!(
            supervisor.start_host(7),
            Err(HostError::HostAlreadyRunning)
        ));
        supervisor
            .publish(7, start.host_generation, ready_endpoints(), ready_x07())
            .expect("publish");
        let current = supervisor.current(7).expect("current");
        assert_eq!(current.generation, start.host_generation);
        assert_eq!(current.protocol_epoch, start.protocol_epoch);
    }

    #[test]
    fn renderer_loss_keeps_host_generation_and_endpoints() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let start = supervisor.start_host(7).expect("start");
        let published = ready_endpoints();
        supervisor
            .publish(7, start.host_generation, published.clone(), ready_x07())
            .expect("publish");
        let loss = supervisor
            .renderer_lost(7, start.host_generation, 1)
            .expect("renderer loss");
        assert_eq!(loss.host_generation, start.host_generation);
        assert_eq!(loss.protocol_epoch, start.protocol_epoch);
        assert_eq!(loss.endpoints, published);
        assert!(!loss.ordinary_input_open);
        assert!(!loss.candidate_rights);
        assert!(supervisor.is_current(7, start.host_generation));
        let mut proof = FramePresentationProof {
            renderer_generation: 99,
            frame_revision: 4,
            host_hit_revision: 4,
        };
        assert!(matches!(
            supervisor.reopen_ordinary_input(7, start.host_generation, proof),
            Err(HostError::PresentationNotCurrent)
        ));
        proof.renderer_generation = loss.renderer_generation;
        supervisor
            .reopen_ordinary_input(7, start.host_generation, proof)
            .expect("reopen");
        assert!(supervisor.current(7).expect("current").ordinary_input_open);
    }

    #[test]
    fn reservation_binds_the_system_renderer_generation() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let reservation = supervisor
            .reserve_host_with_renderer(7, 9)
            .expect("reservation");
        assert_eq!(reservation.renderer_generation, 9);
        let start = supervisor.install_host(reservation, None).expect("install");
        let current = supervisor.current(7).expect("current");
        assert_eq!(current.generation, start.host_generation);
        assert_eq!(current.renderer_generation, 9);
    }

    #[test]
    fn host_loss_advances_epoch_and_rejects_old_generation() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let start = supervisor.start_host(7).expect("start");
        assert!(supervisor.accepts_connection_epoch(7, start.protocol_epoch));
        let loss = supervisor
            .host_lost(7, start.host_generation)
            .expect("host lost");
        assert_eq!(loss.lost_generation, start.host_generation);
        assert!(!supervisor.accepts_connection_epoch(7, start.protocol_epoch));
        assert!(supervisor.current(7).is_none());
        assert!(matches!(
            supervisor.renderer_lost(7, start.host_generation, 1),
            Err(HostError::NoCurrentHost)
        ));
        let rebuilt = supervisor.start_host(7).expect("recovery");
        assert_ne!(rebuilt.host_generation, start.host_generation);
        assert!(rebuilt.protocol_epoch > loss.protocol_epoch);
        assert!(supervisor.accepts_connection_epoch(7, rebuilt.protocol_epoch));
        assert!(matches!(
            supervisor.publish(7, start.host_generation, ready_endpoints(), ready_x07()),
            Err(HostError::StaleGeneration)
        ));
    }

    #[test]
    fn automatic_rebuild_is_allowed_once_per_login_generation() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let initial = supervisor.start_host(7).expect("initial");
        supervisor
            .host_lost(7, initial.host_generation)
            .expect("lost");
        let rebuilt = supervisor.start_host(7).expect("first rebuild");
        supervisor
            .host_lost(7, rebuilt.host_generation)
            .expect("lost again");
        assert!(matches!(
            supervisor.start_host(7),
            Err(HostError::RecoveryExhausted)
        ));
    }

    #[test]
    fn reentry_keeps_the_same_login_quota_and_a_new_login_generation_resets_it() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let initial = supervisor.start_host(7).expect("initial");
        supervisor
            .host_lost(7, initial.host_generation)
            .expect("lost");
        let rebuilt = supervisor.start_host(7).expect("rebuild");
        supervisor
            .host_lost(7, rebuilt.host_generation)
            .expect("lost again");
        assert!(matches!(
            supervisor.start_host(7),
            Err(HostError::RecoveryExhausted)
        ));
        supervisor.retire_domain(7, "logout").expect("retire");
        supervisor
            .register_domain(scope())
            .expect("re-enter same login");
        assert!(
            matches!(supervisor.start_host(7), Err(HostError::RecoveryExhausted)),
            "re-entering the same login generation must not replenish the quota"
        );
        supervisor.retire_domain(7, "logout").expect("retire");
        let mut next_login = scope();
        next_login.login_instance = 2;
        next_login.login_generation = 2;
        supervisor
            .register_domain(next_login)
            .expect("explicit new login");
        supervisor
            .start_host(7)
            .expect("a new explicit login generation gets a fresh quota");
    }

    #[test]
    fn bridge_downgrades_while_a_protocol_endpoint_is_not_ready() {
        let mut supervisor = HostSupervisor::new();
        supervisor.register_domain(scope()).expect("register");
        let start = supervisor.start_host(7).expect("start");
        supervisor
            .publish(
                7,
                start.host_generation,
                EndpointSet::preparing(),
                ready_x07(),
            )
            .expect("publish");
        let record = supervisor.current(7).expect("current");
        assert_eq!(record.bridge.state, BridgeState::Unavailable);
        assert!(!record.bridge.announces_x07);
    }
}
