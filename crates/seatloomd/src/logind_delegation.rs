//! Daemon-side acceptance of the login delegation request.
//!
//! This listener owns the `/run/seatloom/seatloomd-logind.sock` trusted start
//! entry. It authenticates the connecting process against the manager's
//! current `seatloom-logind.service` generation, validates the version 1
//! record (second hop) in the frozen precedence order, and derives exactly
//! one unique execution instance per accepted attempt. A rejected or
//! malformed request derives zero instances. The response carries only the
//! decision and never a challenge secret or PAM session handle.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::poll::{poll, PollFd, PollFlags, PollTimeout};

use seatloom_logind::diagnostics::Diagnostics;
use seatloom_logind::listener::{
    verify_delegate_listener_until, verify_inherited_listener_fd, DelegateEndpointPolicy,
    ListenerGeneration,
};
use seatloom_logind::trust::{
    peer_credentials, peer_still_current_until, verify_connection_peer_until,
    verify_peer_credentials, PeerPolicy, RecvOutcome, SenderCredentials, SeqPacket, SeqPacketError,
    ServiceManager,
};
use seatloom_logind::wire::{
    encode_response, monotonic_now_ns, parse_request, DelegateDecision, DelegateError, Hop,
    RequestFields, OPERATION_DELEGATE_START, PEER_UNIT, PROXY_UNIT, PURPOSE_LOGIN,
    PURPOSE_REATTACH, PURPOSE_UNLOCK,
};

#[derive(Debug, Clone)]
pub struct DelegationConfig {
    pub uid: u32,
    pub gid: u32,
    pub proxy_executable: Option<String>,
    pub delegate_policy: DelegateEndpointPolicy,
    pub request_read_timeout: Duration,
}

impl DelegationConfig {
    pub fn frozen(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            proxy_executable: None,
            delegate_policy: DelegateEndpointPolicy::frozen(uid, gid),
            request_read_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatState {
    pub seat_ref: String,
    pub device_route_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginGeneration {
    pub login_ref: String,
    pub generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentState {
    pub authority_generation: String,
    pub view_generation: String,
    pub config_generation: String,
    pub pam_service: String,
    pub seats: Vec<SeatState>,
    pub logins: Vec<LoginGeneration>,
}

/// The target an attempt is currently authorized to delegate for. Unlock
/// bindings come from the locked login/challenge; reattach bindings from the
/// login authority before opening the user Session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptBinding {
    pub attempt_ref: String,
    pub seat_ref: String,
    pub purpose: String,
    pub target_login: Option<String>,
    pub target_login_generation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    Unavailable,
    Internal(String),
}

pub trait DelegationHost: Send + Sync {
    fn current_state(&self, seat_ref: &str) -> Result<CurrentState, HostError>;
    fn attempt_binding(&self, attempt_ref: &str) -> Result<Option<AttemptBinding>, HostError>;
    fn seat_busy(&self, seat_ref: &str) -> Result<bool, HostError>;
    /// Derive the unique per-attempt execution instance for an accepted
    /// request. The host starts no PAM work when this is never called.
    fn derive_instance(
        &self,
        request: &RequestFields,
        binding: &AttemptBinding,
        instance_id: &str,
    ) -> Result<(), HostError>;
    fn discard_instance(&self, _instance_id: &str) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedInstance {
    pub instance_id: String,
    pub attempt_ref: String,
    pub seat_ref: String,
    pub purpose: String,
    pub request_id: String,
    pub proxy_invocation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConsumedKey {
    proxy_invocation_id: String,
    request_id: String,
}

pub struct DelegationAcceptor {
    config: DelegationConfig,
    manager: Arc<dyn ServiceManager>,
    host: Arc<dyn DelegationHost>,
    diagnostics: Arc<Diagnostics>,
    ledger: Mutex<DelegationLedger>,
    listener_generation: Mutex<Option<ListenerGeneration>>,
    service_invocation: Mutex<Option<String>>,
}

#[derive(Default)]
struct DelegationLedger {
    consumed: HashSet<ConsumedKey>,
    attempts: HashSet<String>,
    in_progress_seats: HashMap<String, String>,
    unresolved: HashMap<String, String>,
    instances: Vec<DerivedInstance>,
}

impl DelegationAcceptor {
    pub fn new(
        config: DelegationConfig,
        manager: Arc<dyn ServiceManager>,
        host: Arc<dyn DelegationHost>,
        diagnostics: Arc<Diagnostics>,
    ) -> Self {
        Self {
            config,
            manager,
            host,
            diagnostics,
            ledger: Mutex::new(DelegationLedger::default()),
            listener_generation: Mutex::new(None),
            service_invocation: Mutex::new(None),
        }
    }

    fn proxy_policy(&self) -> PeerPolicy {
        PeerPolicy {
            unit: PROXY_UNIT.to_string(),
            uid: self.config.uid,
            gid: self.config.gid,
            executable: self.config.proxy_executable.clone(),
            socket_unit: None,
            socket_path: None,
        }
    }

    pub fn instances(&self) -> Vec<DerivedInstance> {
        self.ledger.lock().expect("ledger").instances.clone()
    }

    /// Release the Seat reservation only when the attempt's authentication
    /// transaction has terminated (success, denial, cancellation or cleanup).
    pub fn finish_attempt(&self, attempt_ref: &str) {
        let mut ledger = self.ledger.lock().expect("delegation ledger");
        ledger.unresolved.remove(attempt_ref);
        ledger.in_progress_seats.remove(attempt_ref);
    }

    /// Remove an accepted attempt that produced no usable receipt and release
    /// its Seat reservation while keeping the consumed attempt reference
    /// tombstoned against reuse.
    pub fn revoke_attempt(&self, attempt_ref: &str) {
        let ids: Vec<String> = {
            let mut ledger = self.ledger.lock().expect("delegation ledger");
            let ids: Vec<String> = ledger
                .instances
                .iter()
                .filter(|instance| instance.attempt_ref == attempt_ref)
                .map(|instance| instance.instance_id.clone())
                .collect();
            ledger
                .instances
                .retain(|instance| instance.attempt_ref != attempt_ref);
            ids
        };
        for id in ids {
            self.host.discard_instance(&id);
        }
        let mut ledger = self.ledger.lock().expect("delegation ledger");
        ledger.unresolved.remove(attempt_ref);
        ledger.in_progress_seats.remove(attempt_ref);
    }

    pub fn prepare_start_listener(&self, listener_fd: RawFd) -> Result<(), String> {
        self.arm_listener(listener_fd).map(|_| ())
    }

    fn arm_listener(&self, listener_fd: RawFd) -> Result<ListenerGeneration, String> {
        let service_invocation = self.verify_own_service()?;
        let verified = verify_inherited_listener_fd(
            listener_fd,
            self.manager.as_ref(),
            &self.config.delegate_policy,
        )?;
        let generation = verified.generation();
        *self
            .listener_generation
            .lock()
            .expect("listener_generation") = Some(generation.clone());
        *self.service_invocation.lock().expect("service_invocation") = Some(service_invocation);
        Ok(generation)
    }

    fn verify_own_service_until(&self, deadline_monotonic_ns: u64) -> Result<String, String> {
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("seatloomd service query deadline passed".to_string());
        }
        let state = self
            .manager
            .unit_state_until(PEER_UNIT, deadline_monotonic_ns)?
            .ok_or_else(|| format!("{PEER_UNIT} is not loaded"))?;
        if !state.is_running_service() || state.main_pid != Some(std::process::id()) {
            return Err(format!(
                "{PEER_UNIT} does not name this process {} as its current MainPID",
                std::process::id()
            ));
        }
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("seatloomd service query deadline passed".to_string());
        }
        state
            .invocation_id
            .ok_or_else(|| format!("{PEER_UNIT} has no InvocationID"))
    }

    fn verify_own_service(&self) -> Result<String, String> {
        self.verify_own_service_until(u64::MAX)
    }

    fn verify_current_listener_until(
        &self,
        deadline_monotonic_ns: u64,
    ) -> Result<ListenerGeneration, String> {
        let service_invocation = self.verify_own_service_until(deadline_monotonic_ns)?;
        let expected_invocation = self
            .service_invocation
            .lock()
            .expect("service_invocation")
            .clone()
            .ok_or_else(|| "delegation acceptor was not armed".to_string())?;
        if service_invocation != expected_invocation {
            return Err("seatloomd service generation changed".to_string());
        }
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("listener verification deadline passed".to_string());
        }
        let verified = verify_delegate_listener_until(
            self.manager.as_ref(),
            &self.config.delegate_policy,
            deadline_monotonic_ns,
        )?;
        if monotonic_now_ns() >= deadline_monotonic_ns {
            return Err("listener verification deadline passed".to_string());
        }
        let current = verified.generation();
        let expected = self
            .listener_generation
            .lock()
            .expect("listener_generation")
            .clone()
            .ok_or_else(|| "delegation listener was not armed".to_string())?;
        if current != expected {
            return Err("delegation listener generation changed".to_string());
        }
        Ok(current)
    }

    fn verify_current_listener(&self) -> Result<ListenerGeneration, String> {
        self.verify_current_listener_until(u64::MAX)
    }

    /// Handle one accepted proxy connection to completion, then close it.
    pub fn handle_connection(self: &Arc<Self>, fd: OwnedFd) {
        let socket = match SeqPacket::new(fd) {
            Ok(socket) => socket,
            Err(reason) => {
                self.diagnostics
                    .record_event("connection_setup_failed", Some(&reason));
                return;
            }
        };
        let read_deadline = monotonic_now_ns().saturating_add(
            self.config
                .request_read_timeout
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64,
        );
        let kernel_credentials = match peer_credentials(socket.raw_fd()) {
            Ok(credentials) => credentials,
            Err(reason) => {
                self.diagnostics
                    .record_event("connection_setup_failed", Some(&reason.to_string()));
                return;
            }
        };
        let bytes = match socket.recv_until(read_deadline, kernel_credentials) {
            Ok(RecvOutcome::Message(bytes)) => bytes,
            Ok(RecvOutcome::Timeout) | Ok(RecvOutcome::Closed) => return,
            Err(err) => {
                self.diagnostics
                    .record_event("record_rejected", Some(&describe_socket_error(&err)));
                return;
            }
        };
        let request = match parse_request(&bytes, Hop::Second) {
            Ok(request) => request,
            Err(err) => {
                // Boundary and format violations close without any reply.
                self.diagnostics.record_event(
                    "record_rejected",
                    Some(&format!("second-hop format: {err}")),
                );
                return;
            }
        };
        let deadline = request.deadline_monotonic_ns;
        // The request deadline governs both pre-verification and the read
        // path. The read happened first, so manager queries cannot consume the
        // request's budget and then open a fresh receive window. A request that
        // already crossed its deadline remains bounded by the original read
        // window so a fast authenticated peer still gets the frozen `expired`
        // answer.
        let verification_deadline = if monotonic_now_ns() < deadline {
            deadline
        } else {
            read_deadline
        };
        if let Err(reason) = self.verify_current_listener_until(verification_deadline) {
            self.diagnostics
                .record_event("listener_rejected", Some(&reason));
            return;
        }
        let policy = self.proxy_policy();
        let peer = match verify_connection_peer_until(
            socket.raw_fd(),
            self.manager.as_ref(),
            &policy,
            verification_deadline,
        ) {
            Ok(peer) => peer,
            Err(reason) => {
                self.diagnostics
                    .record_event("proxy_rejected", Some(&reason));
                return;
            }
        };
        if let Err(reason) =
            peer_still_current_until(&peer, self.manager.as_ref(), &policy, verification_deadline)
        {
            self.diagnostics
                .record_event("proxy_generation_changed", Some(&reason));
            return;
        }
        if let Err(reason) = self.verify_current_listener_until(verification_deadline) {
            self.diagnostics
                .record_event("listener_rejected", Some(&reason));
            return;
        }
        let mut decision = self.evaluate(&request, &peer.invocation_id);
        let mut deadline_expired = false;
        if let Err(reason) = self.verify_current_listener_until(verification_deadline) {
            self.diagnostics
                .record_event("listener_rejected", Some(&reason));
            if matches!(decision, DelegateDecision::Accepted) {
                self.revoke_accepted(&request);
            }
            if monotonic_now_ns() >= request.deadline_monotonic_ns {
                decision = DelegateDecision::Rejected(DelegateError::Expired);
                deadline_expired = true;
            } else {
                return;
            }
        }
        if !deadline_expired {
            if let Err(reason) = peer_still_current_until(
                &peer,
                self.manager.as_ref(),
                &policy,
                verification_deadline,
            ) {
                self.diagnostics
                    .record_event("proxy_generation_changed", Some(&reason));
                if matches!(decision, DelegateDecision::Accepted) {
                    self.revoke_accepted(&request);
                }
                if monotonic_now_ns() >= request.deadline_monotonic_ns {
                    decision = DelegateDecision::Rejected(DelegateError::Expired);
                    deadline_expired = true;
                } else {
                    return;
                }
            }
        }
        if !deadline_expired
            && matches!(decision, DelegateDecision::Accepted)
            && monotonic_now_ns() >= request.deadline_monotonic_ns
        {
            self.revoke_accepted(&request);
            decision = DelegateDecision::Rejected(DelegateError::Expired);
        }
        let error = decision.error().map(DelegateError::as_str);
        self.diagnostics
            .record_request("delegate_decision", &request, error);
        match encode_response(&request, Hop::Second, decision) {
            Ok(response) => {
                let response_deadline = monotonic_now_ns().saturating_add(
                    self.config
                        .request_read_timeout
                        .as_nanos()
                        .min(u128::from(u64::MAX)) as u64,
                );
                let sent = if matches!(decision, DelegateDecision::Accepted) {
                    socket.send_until(&response, request.deadline_monotonic_ns)
                } else {
                    socket.send_until(&response, response_deadline)
                };
                if sent.is_err() && matches!(decision, DelegateDecision::Accepted) {
                    self.revoke_accepted(&request);
                }
            }
            Err(_) if matches!(decision, DelegateDecision::Accepted) => {
                self.revoke_accepted(&request);
            }
            Err(_) => {}
        }
    }

    /// Evaluate one format-valid request from an authenticated current proxy
    /// in the frozen precedence order. The first matching category stops.
    pub fn evaluate(&self, request: &RequestFields, peer_invocation_id: &str) -> DelegateDecision {
        // 1. unauthorized_peer: the verified current proxy declared another
        // generation than the manager reports for it.
        if request.proxy_invocation_id.as_deref() != Some(peer_invocation_id) {
            return rejected(DelegateError::UnauthorizedPeer);
        }
        // 2. expired
        if monotonic_now_ns() >= request.deadline_monotonic_ns {
            return rejected(DelegateError::Expired);
        }
        let state = match self.host.current_state(&request.seat_ref) {
            Ok(state) => state,
            Err(err) => return host_failure(err),
        };
        // 3. stale_generation
        if request.authority_generation != state.authority_generation
            || request.view_generation != state.view_generation
            || request.config_generation != state.config_generation
        {
            return rejected(DelegateError::StaleGeneration);
        }
        let Some(seat) = state
            .seats
            .iter()
            .find(|seat| seat.seat_ref == request.seat_ref)
        else {
            return rejected(DelegateError::StaleGeneration);
        };
        if seat.device_route_generation != request.device_route_generation {
            return rejected(DelegateError::StaleGeneration);
        }
        if let (Some(target), Some(generation)) = (
            request.target_login.as_deref(),
            request.target_login_generation.as_deref(),
        ) {
            // A generation that no current login holds is stale. A current
            // generation paired with a wrong or unbound ref is a request error.
            match state.logins.iter().find(|login| login.login_ref == target) {
                Some(login) => {
                    if login.generation != generation {
                        return rejected(DelegateError::StaleGeneration);
                    }
                }
                None => {
                    if !state
                        .logins
                        .iter()
                        .any(|login| login.generation == generation)
                    {
                        return rejected(DelegateError::StaleGeneration);
                    }
                }
            }
        }
        let binding = match self.host.attempt_binding(&request.attempt_ref) {
            Ok(binding) => binding,
            Err(err) => return host_failure(err),
        };

        // 4. invalid_request
        if request.operation != OPERATION_DELEGATE_START {
            return rejected(DelegateError::InvalidRequest);
        }
        let purpose = request.purpose.as_str();
        if purpose != PURPOSE_LOGIN && purpose != PURPOSE_UNLOCK && purpose != PURPOSE_REATTACH {
            return rejected(DelegateError::InvalidRequest);
        }
        let target_shape_ok = if purpose == PURPOSE_LOGIN {
            request.target_login.is_none() && request.target_login_generation.is_none()
        } else {
            request.target_login.is_some() && request.target_login_generation.is_some()
        };
        if !target_shape_ok {
            return rejected(DelegateError::InvalidRequest);
        }
        let Some(binding) = binding else {
            return rejected(DelegateError::InvalidRequest);
        };
        if binding.seat_ref != request.seat_ref || binding.purpose != request.purpose {
            return rejected(DelegateError::InvalidRequest);
        }
        if purpose == PURPOSE_LOGIN {
            if binding.target_login.is_some() || binding.target_login_generation.is_some() {
                return rejected(DelegateError::InvalidRequest);
            }
        } else if binding.target_login != request.target_login
            || binding.target_login_generation != request.target_login_generation
        {
            return rejected(DelegateError::InvalidRequest);
        }
        if request.pam_service != state.pam_service {
            return rejected(DelegateError::InvalidRequest);
        }
        let proxy_invocation_id = request.proxy_invocation_id.clone().unwrap_or_default();
        let consumed_key = ConsumedKey {
            proxy_invocation_id: proxy_invocation_id.clone(),
            request_id: request.request_id.clone(),
        };
        let mut ledger = self.ledger.lock().expect("delegation ledger");
        if ledger.consumed.contains(&consumed_key) {
            return rejected(DelegateError::InvalidRequest);
        }
        if ledger.attempts.contains(&request.attempt_ref) {
            return rejected(DelegateError::InvalidRequest);
        }

        // 5. busy. The attempt, request and seat reservation share one lock
        // with derivation so concurrent acceptances cannot derive twice.
        if ledger
            .in_progress_seats
            .values()
            .any(|seat| seat == &request.seat_ref)
            || ledger
                .unresolved
                .values()
                .any(|seat| seat == &request.seat_ref)
        {
            return rejected(DelegateError::Busy);
        }
        match self.host.seat_busy(&request.seat_ref) {
            Ok(true) => return rejected(DelegateError::Busy),
            Ok(false) => {}
            Err(err) => return host_failure(err),
        }

        // A slow host must not turn an expired request into an instance.
        if monotonic_now_ns() >= request.deadline_monotonic_ns {
            return rejected(DelegateError::Expired);
        }

        // 6/7. derivation: unavailable or internal, never a fallback.
        let instance_id = unique_instance_id();
        ledger.attempts.insert(request.attempt_ref.clone());
        ledger
            .in_progress_seats
            .insert(request.attempt_ref.clone(), request.seat_ref.clone());
        match self.host.derive_instance(request, &binding, &instance_id) {
            Ok(()) => {}
            Err(err) => {
                ledger.attempts.remove(&request.attempt_ref);
                ledger.in_progress_seats.remove(&request.attempt_ref);
                return host_failure(err);
            }
        }
        if monotonic_now_ns() >= request.deadline_monotonic_ns {
            self.host.discard_instance(&instance_id);
            ledger.in_progress_seats.remove(&request.attempt_ref);
            ledger.consumed.insert(consumed_key);
            return rejected(DelegateError::Expired);
        }
        let current = match self.host.current_state(&request.seat_ref) {
            Ok(current) => current,
            Err(err) => {
                self.host.discard_instance(&instance_id);
                ledger.attempts.remove(&request.attempt_ref);
                ledger.in_progress_seats.remove(&request.attempt_ref);
                return host_failure(err);
            }
        };
        let stale = request.authority_generation != current.authority_generation
            || request.view_generation != current.view_generation
            || request.config_generation != current.config_generation
            || request.pam_service != current.pam_service
            || !current.seats.iter().any(|seat| {
                seat.seat_ref == request.seat_ref
                    && seat.device_route_generation == request.device_route_generation
            });
        let current_binding = match self.host.attempt_binding(&request.attempt_ref) {
            Ok(binding) => binding,
            Err(err) => {
                self.host.discard_instance(&instance_id);
                ledger.attempts.remove(&request.attempt_ref);
                ledger.in_progress_seats.remove(&request.attempt_ref);
                return host_failure(err);
            }
        };
        let binding_current = current_binding.as_ref() == Some(&binding)
            && if purpose == PURPOSE_LOGIN {
                request.target_login.is_none() && request.target_login_generation.is_none()
            } else {
                current.logins.iter().any(|login| {
                    Some(login.login_ref.as_str()) == request.target_login.as_deref()
                        && Some(login.generation.as_str())
                            == request.target_login_generation.as_deref()
                })
            };
        if stale || !binding_current {
            self.host.discard_instance(&instance_id);
            ledger.attempts.remove(&request.attempt_ref);
            ledger.in_progress_seats.remove(&request.attempt_ref);
            ledger.consumed.insert(consumed_key);
            return rejected(if stale {
                DelegateError::StaleGeneration
            } else {
                DelegateError::InvalidRequest
            });
        }
        ledger.in_progress_seats.remove(&request.attempt_ref);
        ledger.consumed.insert(consumed_key);
        let instance = DerivedInstance {
            instance_id,
            attempt_ref: request.attempt_ref.clone(),
            seat_ref: request.seat_ref.clone(),
            purpose: request.purpose.clone(),
            request_id: request.request_id.clone(),
            proxy_invocation_id,
        };
        ledger.instances.push(instance);
        ledger
            .unresolved
            .insert(request.attempt_ref.clone(), request.seat_ref.clone());
        DelegateDecision::Accepted
    }

    fn revoke_accepted(&self, request: &RequestFields) {
        let instance = {
            let mut ledger = self.ledger.lock().expect("delegation ledger");
            let position = ledger.instances.iter().rposition(|instance| {
                instance.attempt_ref == request.attempt_ref
                    && instance.request_id == request.request_id
                    && Some(instance.proxy_invocation_id.as_str())
                        == request.proxy_invocation_id.as_deref()
            });
            position.map(|position| ledger.instances.remove(position))
        };
        if let Some(instance) = instance {
            self.host.discard_instance(&instance.instance_id);
        }
        let mut ledger = self.ledger.lock().expect("delegation ledger");
        {
            ledger.unresolved.remove(&request.attempt_ref);
        }
    }
}

fn rejected(error: DelegateError) -> DelegateDecision {
    DelegateDecision::Rejected(error)
}

fn host_failure(error: HostError) -> DelegateDecision {
    match error {
        HostError::Unavailable => rejected(DelegateError::Unavailable),
        HostError::Internal(_) => rejected(DelegateError::Internal),
    }
}

fn describe_socket_error(error: &SeqPacketError) -> String {
    match error {
        SeqPacketError::Protocol(reason) => reason.clone(),
        SeqPacketError::Closed => "connection closed".to_string(),
        SeqPacketError::Timeout => "timeout".to_string(),
    }
}

/// Accept proxy connections on the listening descriptor delivered by the
/// manager after proving it is the current generation bound to the fixed node.
pub fn serve_start_listener(
    acceptor: Arc<DelegationAcceptor>,
    listener: OwnedFd,
) -> Result<(), String> {
    acceptor.arm_listener(listener.as_raw_fd())?;
    loop {
        acceptor.verify_current_listener()?;
        verify_inherited_listener_fd(
            listener.as_raw_fd(),
            acceptor.manager.as_ref(),
            &acceptor.config.delegate_policy,
        )?;
        let mut fds = [PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(100u16)) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(format!("poll delegation listener: {err}")),
        }
        let raw = match nix::sys::socket::accept4(
            listener.as_raw_fd(),
            nix::sys::socket::SockFlag::SOCK_CLOEXEC,
        ) {
            Ok(raw) => raw,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        // SAFETY: accept4 returned a fresh descriptor.
        let accepted = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        let worker = Arc::clone(&acceptor);
        let _ = std::thread::Builder::new()
            .name("seatloom-logind-delegation".to_string())
            .spawn(move || worker.handle_connection(accepted));
    }
}

/// Verify a proxy peer credential without an already accepted socket.
pub fn verify_sender(
    credentials: SenderCredentials,
    manager: &dyn ServiceManager,
    config: &DelegationConfig,
) -> Result<seatloom_logind::trust::VerifiedPeer, String> {
    let policy = PeerPolicy {
        unit: PROXY_UNIT.to_string(),
        uid: config.uid,
        gid: config.gid,
        executable: config.proxy_executable.clone(),
        socket_unit: None,
        socket_path: None,
    };
    verify_peer_credentials(credentials, manager, &policy)
}

/// Read kernel peer credentials of an accepted descriptor.
pub fn fd_peer_credentials(fd: RawFd) -> std::io::Result<SenderCredentials> {
    peer_credentials(fd)
}

fn unique_instance_id() -> String {
    let mut bytes = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut bytes).is_ok() {
            return hex(&bytes);
        }
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = monotonic_now_ns();
    let pid = u64::from(std::process::id());
    hex(&nanos.to_be_bytes()) + &hex(&pid.to_be_bytes()) + &hex(&counter.to_be_bytes())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
