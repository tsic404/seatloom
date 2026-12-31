//! Formal assembly of the daemon's login authority: the manager-delivered
//! listener, the receiving acceptor, the M-5 client hop, and the unique
//! per-attempt execution instance.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nix::libc;
use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
use seatloom_core::{
    AuthDecision, AuthPermit, AuthPurpose, AuthRequest, AuthStage, Authenticator,
    PendingAuthentication, Secret, UserIdentity,
};
use seatloom_logind::diagnostics::Diagnostics;
use seatloom_logind::listener::{verify_delegate_listener, DelegateEndpointPolicy};
use seatloom_logind::trust::{
    open_process_pidfd, peer_credentials, process_pidfd_alive, process_start_time,
    SenderCredentials, SeqPacket, SeqPacketError, ServiceManager,
};
use seatloom_logind::wire::{
    monotonic_now_ns, RequestFields, OPERATION_DELEGATE_START, PEER_UNIT, PROTOCOL_VERSION,
    PURPOSE_LOGIN, PURPOSE_UNLOCK,
};
use serde::{Deserialize, Serialize};

use crate::logind_delegation::{
    serve_start_listener, AttemptBinding, CurrentState, DelegationAcceptor, DelegationConfig,
    DelegationHost, HostError, LoginGeneration, SeatState,
};
use seatloom_logind::client::{ClientConfig, DelegateClient, DelegateOutcome};

const EXECUTOR_PROTOCOL_VERSION: u32 = 1;
const EXECUTOR_FD: RawFd = 3;
static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorIdentity {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub pam_env: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorAuthRequest {
    pub account: String,
    pub secret_hex: String,
    pub attempt_ref: String,
    pub pam_service: String,
    pub purpose: String,
    pub seat_id: u64,
    pub seat_generation: u32,
    pub challenge_id: u64,
    pub challenge_generation: u32,
    pub deadline_monotonic_ns: u64,
    pub config_generation: String,
    pub attempt_id: u64,
    pub view_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutorBinding {
    pub version: u32,
    pub seat_id: u64,
    pub seat_generation: u32,
    pub view_generation: u64,
    pub attempt_ref: String,
    pub attempt_id: u64,
    pub config_generation: String,
    pub pam_service: String,
    pub purpose: String,
    pub deadline_monotonic_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorResponse {
    pub result: String,
    pub identity: Option<ExecutorIdentity>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ExecutorFrame {
    Verify {
        binding: ExecutorBinding,
    },
    Ready {
        version: u32,
        binding: ExecutorBinding,
    },
    Unavailable {
        binding: Option<ExecutorBinding>,
        error: String,
    },
    Authenticate {
        request: ExecutorAuthRequest,
    },
    GateRequest {
        stage: String,
    },
    GateDecision {
        allowed: bool,
    },
    GateResult {
        code: i32,
    },
    Outcome(ExecutorResponse),
    Close,
    Closed {
        ok: bool,
    },
}

pub struct SpawnedExecutor {
    pub endpoint: SeqPacket,
    pub peer_pid: u32,
    pub peer_uid: u32,
    pub peer_gid: u32,
    pub peer_pidfd: OwnedFd,
    pub peer_start_time: u64,
    pub child: Option<Child>,
}

pub trait ExecutorFactory: Send + Sync {
    fn derive(&self, instance_id: &str, pam_service: &str) -> Result<SpawnedExecutor, HostError>;
}

pub struct ProcessExecutorFactory {
    executable: PathBuf,
    uid: u32,
    gid: u32,
}

impl ProcessExecutorFactory {
    pub fn current(uid: u32, gid: u32) -> Result<Self, String> {
        let executable = std::env::current_exe()
            .map_err(|err| format!("current executable for login executor: {err}"))?;
        Ok(Self {
            executable,
            uid,
            gid,
        })
    }
}

impl ExecutorFactory for ProcessExecutorFactory {
    fn derive(&self, _instance_id: &str, pam_service: &str) -> Result<SpawnedExecutor, HostError> {
        let (parent, child_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|err| HostError::Internal(format!("executor socketpair: {err}")))?;
        let raw_child = child_fd.as_raw_fd();
        let mut command = Command::new(&self.executable);
        command
            .arg("--login-executor")
            .arg("--login-executor-fd")
            .arg(EXECUTOR_FD.to_string())
            .arg("--pam-service")
            .arg(pam_service);
        unsafe {
            command.pre_exec(move || {
                if raw_child != EXECUTOR_FD && libc::dup2(raw_child, EXECUTOR_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(EXECUTOR_FD, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|err| HostError::Internal(format!("spawn login executor: {err}")))?;
        drop(child_fd);
        let peer_pidfd = open_process_pidfd(child.id())
            .map_err(|err| HostError::Internal(format!("executor pidfd: {err}")))?;
        let peer_start_time = process_start_time(child.id())
            .ok_or_else(|| HostError::Internal("executor start time unavailable".to_string()))?;
        let endpoint = SeqPacket::new(parent)
            .map_err(|err| HostError::Internal(format!("executor endpoint: {err}")))?;
        Ok(SpawnedExecutor {
            endpoint,
            peer_pid: child.id(),
            peer_uid: self.uid,
            peer_gid: self.gid,
            peer_pidfd,
            peer_start_time,
            child: Some(child),
        })
    }
}

struct InstanceRecord {
    attempt_ref: String,
    seat_ref: String,
    endpoint: Option<SeqPacket>,
    child: Option<Child>,
    peer_pid: u32,
    peer_uid: u32,
    peer_gid: u32,
    peer_pidfd: Option<OwnedFd>,
    peer_start_time: u64,
}

struct ExecutorPeer {
    pid: u32,
    uid: u32,
    gid: u32,
    pidfd: OwnedFd,
    start_time: u64,
}

impl ExecutorPeer {
    fn credentials(&self) -> SenderCredentials {
        SenderCredentials::from_pid(self.pid, self.uid, self.gid)
    }

    fn is_current(&self) -> bool {
        process_pidfd_alive(&self.pidfd, self.pid)
            && process_start_time(self.pid) == Some(self.start_time)
    }
}

struct ExecutionEndpoint {
    instance_id: String,
    endpoint: SeqPacket,
    peer: ExecutorPeer,
}

struct HostState {
    authority_generation: String,
    view_generation: String,
    config_generation: String,
    pam_service: String,
    seats: HashMap<String, SeatState>,
    logins: HashMap<String, LoginGeneration>,
}

#[derive(Default)]
struct HostInner {
    state: Option<HostState>,
    attempts: HashMap<String, AttemptBinding>,
    instances: HashMap<String, InstanceRecord>,
    attempts_by_ref: HashMap<String, String>,
}

pub struct LoginDelegationHost {
    manager: Arc<dyn ServiceManager>,
    policy: DelegateEndpointPolicy,
    factory: Arc<dyn ExecutorFactory>,
    inner: Mutex<HostInner>,
    state_provider: Mutex<Option<StateProvider>>,
    derive_calls: AtomicU64,
}

pub type StateProvider = Arc<dyn Fn(&str) -> Result<CurrentState, HostError> + Send + Sync>;

impl LoginDelegationHost {
    pub fn new(
        manager: Arc<dyn ServiceManager>,
        policy: DelegateEndpointPolicy,
        factory: Arc<dyn ExecutorFactory>,
    ) -> Self {
        Self {
            manager,
            policy,
            factory,
            inner: Mutex::new(HostInner::default()),
            state_provider: Mutex::new(None),
            derive_calls: AtomicU64::new(0),
        }
    }

    /// Wire the live production authority snapshot. Every request and every
    /// derivation recheck reads this provider instead of a snapshot captured
    /// from request fields or seeded by the first submission.
    pub fn set_state_provider(&self, provider: StateProvider) {
        *self.state_provider.lock().expect("state provider") = Some(provider);
    }

    pub fn derive_calls(&self) -> u64 {
        self.derive_calls.load(Ordering::SeqCst)
    }

    /// Replace the authoritative seat/login/generation snapshot, for example
    /// after a control-plane revocation or seat reassignment. In-flight and
    /// future requests are rechecked against this state before and after
    /// derivation.
    pub fn publish_state(&self, current: CurrentState) {
        let mut seats = HashMap::new();
        for seat in current.seats {
            seats.insert(seat.seat_ref.clone(), seat);
        }
        let mut logins = HashMap::new();
        for login in current.logins {
            logins.insert(login.login_ref.clone(), login);
        }
        let mut inner = self.inner.lock().expect("login delegation host");
        inner.state = Some(HostState {
            authority_generation: current.authority_generation,
            view_generation: current.view_generation,
            config_generation: current.config_generation,
            pam_service: current.pam_service,
            seats,
            logins,
        });
    }

    pub fn authority_available(&self) -> bool {
        verify_delegate_listener(self.manager.as_ref(), &self.policy).is_ok()
            && self
                .manager
                .unit_state(PEER_UNIT)
                .ok()
                .flatten()
                .is_some_and(|state| {
                    state.is_running_service() && state.main_pid == Some(std::process::id())
                })
    }

    fn prepare_request(&self, request: &AuthRequest) -> Result<(RequestFields, String), String> {
        let purpose = match request.purpose {
            AuthPurpose::Login => PURPOSE_LOGIN,
            AuthPurpose::Unlock => PURPOSE_UNLOCK,
        };
        let attempt_ref = format!(
            "seat{}:attempt{}:{}",
            request.seat_id, request.attempt_id, purpose
        );
        if attempt_ref.len() > 256 {
            return Err("delegation attempt reference is too long".to_string());
        }
        let seat_ref = request.seat_id.to_string();
        let authority_generation = request.seat_generation.to_string();
        let device_route_generation = request.seat_generation.to_string();
        let view_generation = request.view_generation.to_string();
        let (target_login, target_login_generation) = if request.purpose == AuthPurpose::Unlock {
            (
                Some(request.account.clone()),
                Some(request.challenge_generation.to_string()),
            )
        } else {
            (None, None)
        };
        // The authority snapshot must exist before an attempt can be bound.
        // It is never seeded from the submission itself: production supplies
        // it through the authoritative state provider and tests/revocation
        // through `publish_state`.
        let _ = self
            .current_state(&seat_ref)
            .map_err(|_| "login authority state is unavailable".to_string())?;
        let mut inner = self.inner.lock().expect("login delegation host");
        let binding = AttemptBinding {
            attempt_ref: attempt_ref.clone(),
            seat_ref: seat_ref.clone(),
            purpose: purpose.to_string(),
            target_login: target_login.clone(),
            target_login_generation: target_login_generation.clone(),
        };
        inner.attempts.insert(attempt_ref.clone(), binding);
        let request_id = format!(
            "delegate-{}-{:x}-{:x}",
            std::process::id(),
            monotonic_now_ns(),
            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        Ok((
            RequestFields {
                version: PROTOCOL_VERSION,
                request_id,
                operation: OPERATION_DELEGATE_START.to_string(),
                authority_generation,
                seat_ref,
                device_route_generation,
                view_generation,
                purpose: purpose.to_string(),
                attempt_ref: attempt_ref.clone(),
                config_generation: request.config_generation.clone(),
                pam_service: request.pam_service.clone(),
                target_login,
                target_login_generation,
                deadline_monotonic_ns: request.deadline_monotonic_ns,
                proxy_invocation_id: None,
            },
            attempt_ref,
        ))
    }

    fn discard_attempt(&self, attempt_ref: &str) {
        let instance_ids: Vec<String> = {
            let mut inner = self.inner.lock().expect("login delegation host");
            inner.attempts.remove(attempt_ref);
            inner
                .attempts_by_ref
                .remove(attempt_ref)
                .into_iter()
                .collect()
        };
        for instance_id in instance_ids {
            self.discard_instance(&instance_id);
        }
    }

    fn take_endpoint(&self, attempt_ref: &str) -> Option<ExecutionEndpoint> {
        let mut inner = self.inner.lock().expect("login delegation host");
        let instance_id = inner.attempts_by_ref.get(attempt_ref).cloned()?;
        let record = inner.instances.get_mut(&instance_id)?;
        let endpoint = record.endpoint.take()?;
        let pidfd = record.peer_pidfd.take()?;
        let peer = ExecutorPeer {
            pid: record.peer_pid,
            uid: record.peer_uid,
            gid: record.peer_gid,
            pidfd,
            start_time: record.peer_start_time,
        };
        Some(ExecutionEndpoint {
            instance_id,
            endpoint,
            peer,
        })
    }

    fn take_instance_child(&self, instance_id: &str) -> Option<Child> {
        let mut inner = self.inner.lock().expect("login delegation host");
        let record = inner.instances.remove(instance_id)?;
        if inner.attempts_by_ref.get(&record.attempt_ref) == Some(&instance_id.to_string()) {
            inner.attempts_by_ref.remove(&record.attempt_ref);
        }
        record.child
    }
}

impl DelegationHost for LoginDelegationHost {
    fn current_state(&self, seat_ref: &str) -> Result<CurrentState, HostError> {
        let provider = self.state_provider.lock().expect("state provider").clone();
        if let Some(provider) = provider {
            return provider(seat_ref);
        }
        let inner = self.inner.lock().expect("login delegation host");
        let state = inner.state.as_ref().ok_or(HostError::Unavailable)?;
        Ok(CurrentState {
            authority_generation: state.authority_generation.clone(),
            view_generation: state.view_generation.clone(),
            config_generation: state.config_generation.clone(),
            pam_service: state.pam_service.clone(),
            seats: state.seats.values().cloned().collect(),
            logins: state.logins.values().cloned().collect(),
        })
    }

    fn attempt_binding(&self, attempt_ref: &str) -> Result<Option<AttemptBinding>, HostError> {
        Ok(self
            .inner
            .lock()
            .expect("login delegation host")
            .attempts
            .get(attempt_ref)
            .cloned())
    }

    fn seat_busy(&self, seat_ref: &str) -> Result<bool, HostError> {
        let _ = seat_ref;
        Ok(false)
    }

    fn derive_instance(
        &self,
        request: &RequestFields,
        _binding: &AttemptBinding,
        instance_id: &str,
    ) -> Result<(), HostError> {
        self.derive_calls.fetch_add(1, Ordering::SeqCst);
        let spawned = self.factory.derive(instance_id, &request.pam_service)?;
        let mut inner = self.inner.lock().expect("login delegation host");
        inner
            .attempts_by_ref
            .insert(request.attempt_ref.clone(), instance_id.to_string());
        inner.instances.insert(
            instance_id.to_string(),
            InstanceRecord {
                attempt_ref: request.attempt_ref.clone(),
                seat_ref: request.seat_ref.clone(),
                endpoint: Some(spawned.endpoint),
                child: spawned.child,
                peer_pid: spawned.peer_pid,
                peer_uid: spawned.peer_uid,
                peer_gid: spawned.peer_gid,
                peer_pidfd: Some(spawned.peer_pidfd),
                peer_start_time: spawned.peer_start_time,
            },
        );
        Ok(())
    }

    fn discard_instance(&self, instance_id: &str) {
        let record = self
            .inner
            .lock()
            .expect("login delegation host")
            .instances
            .remove(instance_id);
        if let Some(mut record) = record {
            if let Some(endpoint) = record.endpoint.take() {
                let creds =
                    SenderCredentials::from_pid(record.peer_pid, record.peer_uid, record.peer_gid);
                let _ =
                    endpoint.send(&serde_json::to_vec(&ExecutorFrame::Close).unwrap_or_default());
                let _ = endpoint.recv(Some(std::time::Duration::from_millis(500)), creds);
            }
            if let Some(mut child) = record.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let mut inner = self.inner.lock().expect("login delegation host");
            if inner.attempts_by_ref.get(&record.attempt_ref) == Some(&instance_id.to_string()) {
                inner.attempts_by_ref.remove(&record.attempt_ref);
            }
            let _ = record.seat_ref;
        }
    }
}

struct DelegationPending {
    host: Arc<LoginDelegationHost>,
    acceptor: Arc<DelegationAcceptor>,
    attempt_ref: String,
    instance_id: String,
    endpoint: Option<SeqPacket>,
    peer: ExecutorPeer,
    request: AuthRequest,
    pam_service: String,
    deadline_monotonic_ns: u64,
    _binding: ExecutorBinding,
    settled: bool,
}

impl Drop for DelegationPending {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let peer_creds = self.peer.credentials();
        if let Some(endpoint) = self.endpoint.take() {
            let child = self.host.take_instance_child(&self.instance_id);
            close_executor_instance(
                endpoint,
                child,
                peer_creds,
                std::time::Duration::from_millis(500),
            );
        } else if let Some(mut child) = self.host.take_instance_child(&self.instance_id) {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.host.discard_instance(&self.instance_id);
        self.acceptor.revoke_attempt(&self.attempt_ref);
    }
}

fn encode_frame(frame: &ExecutorFrame) -> Result<Vec<u8>, String> {
    serde_json::to_vec(frame).map_err(|err| format!("executor frame encode: {err}"))
}

fn close_executor_instance(
    endpoint: SeqPacket,
    child: Option<Child>,
    peer: SenderCredentials,
    wait: std::time::Duration,
) {
    let close = encode_frame(&ExecutorFrame::Close).unwrap_or_default();
    let deadline =
        monotonic_now_ns().saturating_add(wait.as_nanos().min(u128::from(u64::MAX)) as u64);
    let _ = endpoint.send_until(&close, deadline);
    let _ = endpoint.recv_until(deadline, peer);
    if let Some(mut child) = child {
        let wait_until = std::time::Instant::now() + wait;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < wait_until => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
    }
}

impl PendingAuthentication for DelegationPending {
    fn finish(mut self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision {
        self.settled = true;
        let Some(endpoint) = self.endpoint.take() else {
            self.host.discard_instance(&self.instance_id);
            self.acceptor.revoke_attempt(&self.attempt_ref);
            return AuthDecision::Unavailable(
                "execution instance endpoint is unavailable".to_string(),
            );
        };
        let authenticate = ExecutorFrame::Authenticate {
            request: ExecutorAuthRequest {
                account: self.request.account.clone(),
                secret_hex: hex(&self.request.secret.take_bytes()),
                attempt_ref: self.attempt_ref.clone(),
                pam_service: self.pam_service.clone(),
                purpose: match self.request.purpose {
                    AuthPurpose::Login => "login".to_string(),
                    AuthPurpose::Unlock => "unlock".to_string(),
                },
                seat_id: self.request.seat_id,
                seat_generation: self.request.seat_generation,
                challenge_id: self.request.challenge_id,
                challenge_generation: self.request.challenge_generation,
                deadline_monotonic_ns: self.deadline_monotonic_ns,
                config_generation: self.request.config_generation.clone(),
                attempt_id: self.request.attempt_id,
                view_generation: self.request.view_generation,
            },
        };
        let result: Result<ExecutorResponse, String> = (|| {
            if !self.peer.is_current() {
                return Err("execution instance process is no longer current".to_string());
            }
            if monotonic_now_ns() >= self.deadline_monotonic_ns {
                return Err("executor deadline passed".to_string());
            }
            let bytes = encode_frame(&authenticate)?;
            endpoint
                .send_until(&bytes, self.deadline_monotonic_ns)
                .map_err(|err| format!("executor request send: {}", describe_seqpacket(&err)))?;
            loop {
                let message = match endpoint
                    .recv_until(self.deadline_monotonic_ns, self.peer.credentials())
                {
                    Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => bytes,
                    Ok(seatloom_logind::trust::RecvOutcome::Timeout) => {
                        return Err("executor response timed out".to_string())
                    }
                    Ok(seatloom_logind::trust::RecvOutcome::Closed) => {
                        return Err("executor closed before answering".to_string())
                    }
                    Err(err) => {
                        return Err(format!("executor response: {}", describe_seqpacket(&err)))
                    }
                };
                if !self.peer.is_current() {
                    return Err("execution instance process changed".to_string());
                }
                if monotonic_now_ns() >= self.deadline_monotonic_ns {
                    return Err("executor response deadline passed".to_string());
                }
                let frame: ExecutorFrame = serde_json::from_slice(&message)
                    .map_err(|err| format!("executor response format: {err}"))?;
                match frame {
                    ExecutorFrame::GateRequest { stage } => {
                        let stage = match stage.as_str() {
                            "credentials" => AuthStage::Credentials,
                            "session" => AuthStage::Session,
                            _ => return Err("executor requested an unknown gate".to_string()),
                        };
                        let gate_result = permit.permit(stage, &mut || {
                            if !self.peer.is_current()
                                || monotonic_now_ns() >= self.deadline_monotonic_ns
                            {
                                return -1;
                            }
                            let allowed =
                                encode_frame(&ExecutorFrame::GateDecision { allowed: true })
                                    .unwrap_or_default();
                            if endpoint
                                .send_until(&allowed, self.deadline_monotonic_ns)
                                .is_err()
                            {
                                return -1;
                            }
                            match endpoint
                                .recv_until(self.deadline_monotonic_ns, self.peer.credentials())
                            {
                                Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => {
                                    match serde_json::from_slice::<ExecutorFrame>(&bytes) {
                                        Ok(ExecutorFrame::GateResult { code }) => code,
                                        _ => -1,
                                    }
                                }
                                _ => -1,
                            }
                        });
                        let Some(_code) = gate_result else {
                            let denied =
                                encode_frame(&ExecutorFrame::GateDecision { allowed: false })
                                    .unwrap_or_default();
                            let _ = endpoint.send(&denied);
                            return Err("attempt is no longer current".to_string());
                        };
                        if !self.peer.is_current()
                            || monotonic_now_ns() >= self.deadline_monotonic_ns
                        {
                            return Err("attempt deadline or peer changed".to_string());
                        }
                    }
                    ExecutorFrame::Outcome(response) => return Ok(response),
                    _ => return Err("executor sent an unexpected frame".to_string()),
                }
            }
        })();
        let peer_creds = self.peer.credentials();
        match result {
            Ok(response) if response.result == "success" => {
                let Some(identity) = response.identity else {
                    let child = self.host.take_instance_child(&self.instance_id);
                    close_executor_instance(
                        endpoint,
                        child,
                        peer_creds,
                        std::time::Duration::from_millis(500),
                    );
                    self.acceptor.revoke_attempt(&self.attempt_ref);
                    return AuthDecision::Unavailable("executor returned no identity".to_string());
                };
                let identity = UserIdentity {
                    name: identity.name,
                    uid: identity.uid,
                    gid: identity.gid,
                    home: PathBuf::from(identity.home),
                    shell: PathBuf::from(identity.shell),
                    pam_env: identity.pam_env,
                };
                if self.request.purpose == AuthPurpose::Login {
                    if !self.peer.is_current() {
                        let child = self.host.take_instance_child(&self.instance_id);
                        close_executor_instance(
                            endpoint,
                            child,
                            peer_creds,
                            std::time::Duration::from_millis(500),
                        );
                        self.acceptor.revoke_attempt(&self.attempt_ref);
                        return AuthDecision::Unavailable(
                            "execution instance process changed".to_string(),
                        );
                    }
                    let child = self.host.take_instance_child(&self.instance_id);
                    let acceptor = Arc::clone(&self.acceptor);
                    let attempt_ref = self.attempt_ref.clone();
                    // Authentication transaction settlement releases the
                    // Seat reservation while the PAM session lease keeps the
                    // execution instance alive until the session closes.
                    self.acceptor.finish_attempt(&self.attempt_ref);
                    let session = seatloom_core::PamSession::delegated(move || {
                        close_executor_instance(
                            endpoint,
                            child,
                            peer_creds,
                            std::time::Duration::from_secs(2),
                        );
                        acceptor.revoke_attempt(&attempt_ref);
                    });
                    AuthDecision::Success {
                        identity,
                        session: Some(session),
                    }
                } else {
                    let child = self.host.take_instance_child(&self.instance_id);
                    close_executor_instance(
                        endpoint,
                        child,
                        peer_creds,
                        std::time::Duration::from_millis(500),
                    );
                    self.acceptor.revoke_attempt(&self.attempt_ref);
                    AuthDecision::Success {
                        identity,
                        session: None,
                    }
                }
            }
            Ok(response) if response.result == "denied" => {
                let child = self.host.take_instance_child(&self.instance_id);
                close_executor_instance(
                    endpoint,
                    child,
                    peer_creds,
                    std::time::Duration::from_millis(500),
                );
                self.acceptor.revoke_attempt(&self.attempt_ref);
                AuthDecision::Denied
            }
            Ok(response) => {
                let error = response
                    .error
                    .unwrap_or_else(|| "executor unavailable".to_string());
                let child = self.host.take_instance_child(&self.instance_id);
                close_executor_instance(
                    endpoint,
                    child,
                    peer_creds,
                    std::time::Duration::from_millis(500),
                );
                self.acceptor.revoke_attempt(&self.attempt_ref);
                AuthDecision::Unavailable(error)
            }
            Err(error) => {
                let child = self.host.take_instance_child(&self.instance_id);
                close_executor_instance(
                    endpoint,
                    child,
                    peer_creds,
                    std::time::Duration::from_millis(500),
                );
                self.acceptor.revoke_attempt(&self.attempt_ref);
                AuthDecision::Unavailable(error)
            }
        }
    }
}

pub struct DelegationAuthenticator {
    manager: Arc<dyn ServiceManager>,
    client_config: ClientConfig,
    host: Arc<LoginDelegationHost>,
    acceptor: Arc<DelegationAcceptor>,
    diagnostics: Arc<Diagnostics>,
    pam_service: String,
}

impl DelegationAuthenticator {
    pub fn new(
        manager: Arc<dyn ServiceManager>,
        client_config: ClientConfig,
        host: Arc<LoginDelegationHost>,
        acceptor: Arc<DelegationAcceptor>,
        diagnostics: Arc<Diagnostics>,
        pam_service: String,
    ) -> Self {
        Self {
            manager,
            client_config,
            host,
            acceptor,
            diagnostics,
            pam_service,
        }
    }

    fn start_inner(
        &self,
        mut request: AuthRequest,
    ) -> Result<Box<dyn PendingAuthentication>, String> {
        if request.pam_service.is_empty() {
            request.pam_service = self.pam_service.clone();
        }
        if request.pam_service != self.pam_service {
            return Err("requested PAM service is not the configured authority".to_string());
        }
        if !self.host.authority_available() {
            return Err("human login authority is unavailable".to_string());
        }
        let (fields, attempt_ref) = self.host.prepare_request(&request)?;
        let binding = ExecutorBinding {
            version: EXECUTOR_PROTOCOL_VERSION,
            seat_id: request.seat_id,
            seat_generation: request.seat_generation,
            view_generation: request.view_generation,
            attempt_ref: fields.attempt_ref.clone(),
            attempt_id: request.attempt_id,
            config_generation: request.config_generation.clone(),
            pam_service: self.pam_service.clone(),
            purpose: fields.purpose.clone(),
            deadline_monotonic_ns: request.deadline_monotonic_ns,
        };
        let client = DelegateClient::new(self.client_config.clone(), self.manager.as_ref())
            .with_diagnostics(self.diagnostics.as_ref());
        let outcome = client.delegate(&fields);
        if outcome != DelegateOutcome::Accepted {
            self.host.discard_attempt(&attempt_ref);
            self.acceptor.finish_attempt(&attempt_ref);
            let reason = match outcome {
                DelegateOutcome::Rejected(error) => {
                    format!("delegation rejected: {}", error.as_str())
                }
                DelegateOutcome::Expired => "delegation expired".to_string(),
                DelegateOutcome::ProtocolFailure(reason) => {
                    format!("delegation protocol failure: {reason}")
                }
                DelegateOutcome::ConnectionClosed(reason) => {
                    format!("delegation connection closed: {reason}")
                }
                DelegateOutcome::Accepted => unreachable!(),
            };
            return Err(reason);
        }
        let Some(execution) = self.host.take_endpoint(&attempt_ref) else {
            self.host.discard_attempt(&attempt_ref);
            self.acceptor.revoke_attempt(&attempt_ref);
            return Err("accepted attempt derived no execution instance".to_string());
        };
        let ExecutionEndpoint {
            instance_id,
            endpoint,
            peer,
        } = execution;
        let ready: Result<(), String> = (|| {
            if !peer.is_current() {
                return Err("execution instance process is no longer current".to_string());
            }
            if monotonic_now_ns() >= request.deadline_monotonic_ns {
                return Err("executor ready deadline passed".to_string());
            }
            let verify = encode_frame(&ExecutorFrame::Verify {
                binding: binding.clone(),
            })?;
            endpoint
                .send_until(&verify, request.deadline_monotonic_ns)
                .map_err(|err| format!("executor verify send: {}", describe_seqpacket(&err)))?;
            let bytes = match endpoint.recv_until(request.deadline_monotonic_ns, peer.credentials())
            {
                Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => bytes,
                Ok(seatloom_logind::trust::RecvOutcome::Timeout) => {
                    return Err("executor ready timed out".to_string())
                }
                Ok(seatloom_logind::trust::RecvOutcome::Closed) => {
                    return Err("executor closed before ready".to_string())
                }
                Err(err) => return Err(format!("executor ready: {}", describe_seqpacket(&err))),
            };
            if !peer.is_current() {
                return Err("execution instance process changed".to_string());
            }
            if monotonic_now_ns() >= request.deadline_monotonic_ns {
                return Err("executor ready deadline passed".to_string());
            }
            match serde_json::from_slice::<ExecutorFrame>(&bytes)
                .map_err(|err| format!("executor ready format: {err}"))?
            {
                ExecutorFrame::Ready {
                    version,
                    binding: echo,
                } if version == EXECUTOR_PROTOCOL_VERSION && echo == binding => Ok(()),
                ExecutorFrame::Unavailable { error, .. } => Err(error),
                _ => Err("executor ready frame is invalid".to_string()),
            }
        })();
        if let Err(reason) = ready {
            let child = self.host.take_instance_child(&instance_id);
            close_executor_instance(
                endpoint,
                child,
                peer.credentials(),
                std::time::Duration::from_millis(500),
            );
            self.host.discard_attempt(&attempt_ref);
            self.acceptor.revoke_attempt(&attempt_ref);
            return Err(reason);
        }
        let deadline_monotonic_ns = request.deadline_monotonic_ns;
        Ok(Box::new(DelegationPending {
            host: Arc::clone(&self.host),
            acceptor: Arc::clone(&self.acceptor),
            attempt_ref,
            instance_id,
            endpoint: Some(endpoint),
            peer,
            request,
            pam_service: self.pam_service.clone(),
            deadline_monotonic_ns,
            _binding: binding,
            settled: false,
        }))
    }
}

impl Authenticator for DelegationAuthenticator {
    fn start(&self, request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
        self.start_inner(request)
    }

    fn service_name(&self) -> Option<&str> {
        Some(self.pam_service.as_str())
    }

    fn authority_available(&self) -> bool {
        self.host.authority_available()
    }
}

pub type AssembledLoginAuthority = (
    Arc<DelegationAcceptor>,
    Arc<dyn Authenticator>,
    Arc<LoginDelegationHost>,
);

pub fn assemble_login_authority(
    manager: Arc<dyn ServiceManager>,
    listener: OwnedFd,
    delegation_config: DelegationConfig,
    client_config: ClientConfig,
    factory: Arc<dyn ExecutorFactory>,
    diagnostics: Arc<Diagnostics>,
    pam_service: String,
) -> Result<AssembledLoginAuthority, String> {
    let host = Arc::new(LoginDelegationHost::new(
        Arc::clone(&manager),
        delegation_config.delegate_policy.clone(),
        factory,
    ));
    let acceptor = Arc::new(DelegationAcceptor::new(
        delegation_config,
        Arc::clone(&manager),
        Arc::clone(&host) as Arc<dyn DelegationHost>,
        Arc::clone(&diagnostics),
    ));
    acceptor.prepare_start_listener(listener.as_raw_fd())?;
    let serve_acceptor = Arc::clone(&acceptor);
    std::thread::Builder::new()
        .name("seatloom-logind-delegation".to_string())
        .spawn(move || {
            if let Err(reason) = serve_start_listener(serve_acceptor, listener) {
                eprintln!("seatloomd: login delegation listener stopped: {reason}");
            }
        })
        .map_err(|err| format!("start login delegation listener: {err}"))?;
    let authenticator: Arc<dyn Authenticator> = Arc::new(DelegationAuthenticator::new(
        manager,
        client_config,
        Arc::clone(&host),
        Arc::clone(&acceptor),
        diagnostics,
        pam_service,
    ));
    Ok((acceptor, authenticator, host))
}

struct InstancePermit<'a> {
    socket: &'a SeqPacket,
    parent: SenderCredentials,
    deadline_monotonic_ns: u64,
}

impl AuthPermit for InstancePermit<'_> {
    fn permit(&mut self, stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32> {
        let stage_name = match stage {
            AuthStage::Credentials => "credentials",
            AuthStage::Session => "session",
        };
        let request = encode_frame(&ExecutorFrame::GateRequest {
            stage: stage_name.to_string(),
        })
        .ok()?;
        self.socket
            .send_until(&request, self.deadline_monotonic_ns)
            .ok()?;
        let bytes = match self
            .socket
            .recv_until(self.deadline_monotonic_ns, self.parent)
        {
            Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => bytes,
            _ => return None,
        };
        match serde_json::from_slice::<ExecutorFrame>(&bytes).ok()? {
            ExecutorFrame::GateDecision { allowed: true } => {
                let code = effect();
                if let Ok(result) = encode_frame(&ExecutorFrame::GateResult { code }) {
                    let _ = self.socket.send_until(&result, self.deadline_monotonic_ns);
                }
                Some(code)
            }
            _ => None,
        }
    }
}

pub fn run_executor(fd: RawFd, configured_service: &str) -> Result<(), String> {
    if fd < 0 {
        return Err("login executor descriptor is invalid".to_string());
    }
    // SAFETY: the supervisor passed this descriptor to the child process.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let parent = peer_credentials(owned.as_raw_fd())
        .map_err(|err| format!("login executor peer credentials: {err}"))?;
    let socket = SeqPacket::new(owned)?;
    let verify_bytes = match socket.recv(None, parent) {
        Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => bytes,
        Ok(seatloom_logind::trust::RecvOutcome::Timeout) => return Ok(()),
        Ok(seatloom_logind::trust::RecvOutcome::Closed) => return Ok(()),
        Err(err) => {
            return Err(format!(
                "executor verify recv: {}",
                describe_seqpacket(&err)
            ))
        }
    };
    let frame: ExecutorFrame = serde_json::from_slice(&verify_bytes)
        .map_err(|err| format!("executor verify format: {err}"))?;
    let ExecutorFrame::Verify { binding } = frame else {
        return Err("login executor expected a binding verification".to_string());
    };
    let binding_ok = binding.version == EXECUTOR_PROTOCOL_VERSION
        && binding.pam_service == configured_service
        && !binding.attempt_ref.is_empty()
        && !binding.config_generation.is_empty()
        && !binding.purpose.is_empty()
        && binding.deadline_monotonic_ns > monotonic_now_ns();
    let unavailable = |error: String| -> Result<(), String> {
        let frame = ExecutorFrame::Unavailable {
            binding: Some(binding.clone()),
            error: error.clone(),
        };
        let bytes = encode_frame(&frame)?;
        let _ = socket.send_until(&bytes, binding.deadline_monotonic_ns);
        Err(error)
    };
    if !binding_ok {
        return unavailable("login executor binding is invalid or expired".to_string());
    }
    let authenticator = match seatloom_core::PamAuthenticator::new(configured_service) {
        Ok(authenticator) => authenticator,
        Err(reason) => return unavailable(reason),
    };
    let view =
        verify_pam_view(configured_service).and_then(|()| authenticator.verify_runtime_view());
    if let Err(reason) = view {
        return unavailable(reason);
    }
    let ready = encode_frame(&ExecutorFrame::Ready {
        version: EXECUTOR_PROTOCOL_VERSION,
        binding: binding.clone(),
    })?;
    socket
        .send_until(&ready, binding.deadline_monotonic_ns)
        .map_err(|err| format!("executor ready send: {}", describe_seqpacket(&err)))?;
    let bytes = match socket.recv_until(binding.deadline_monotonic_ns, parent) {
        Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => bytes,
        Ok(seatloom_logind::trust::RecvOutcome::Timeout) => return Ok(()),
        Ok(seatloom_logind::trust::RecvOutcome::Closed) => return Ok(()),
        Err(err) => {
            return Err(format!(
                "executor request recv: {}",
                describe_seqpacket(&err)
            ))
        }
    };
    let frame: ExecutorFrame =
        serde_json::from_slice(&bytes).map_err(|err| format!("executor request format: {err}"))?;
    let request = match frame {
        ExecutorFrame::Close => return Ok(()),
        ExecutorFrame::Authenticate { request } => request,
        _ => return Err("login executor received an unexpected frame".to_string()),
    };
    let request_binding_ok = request.pam_service == configured_service
        && request.attempt_ref == binding.attempt_ref
        && request.seat_id == binding.seat_id
        && request.seat_generation == binding.seat_generation
        && request.view_generation == binding.view_generation
        && request.attempt_id == binding.attempt_id
        && request.config_generation == binding.config_generation
        && request.deadline_monotonic_ns == binding.deadline_monotonic_ns
        && request.purpose == binding.purpose;
    if !request_binding_ok {
        let _ = send_executor_response(
            &socket,
            &parent,
            ExecutorResponse {
                result: "unavailable".to_string(),
                identity: None,
                error: Some("login executor request binding mismatch".to_string()),
            },
        );
        return Ok(());
    }
    let request_deadline = request.deadline_monotonic_ns;
    let secret = decode_hex(&request.secret_hex)?;
    let auth_request = AuthRequest {
        account: request.account,
        secret: Secret::from_bytes(secret),
        seat_id: request.seat_id,
        seat_generation: request.seat_generation,
        challenge_id: request.challenge_id,
        challenge_generation: request.challenge_generation,
        purpose: if request.purpose == "unlock" {
            AuthPurpose::Unlock
        } else {
            AuthPurpose::Login
        },
        pam_service: request.pam_service,
        deadline_monotonic_ns: request_deadline,
        config_generation: request.config_generation,
        attempt_id: request.attempt_id,
        view_generation: request.view_generation,
    };
    let pending = match authenticator.start(auth_request) {
        Ok(pending) => pending,
        Err(reason) => {
            send_executor_response(
                &socket,
                &parent,
                ExecutorResponse {
                    result: "unavailable".to_string(),
                    identity: None,
                    error: Some(reason),
                },
            )?;
            return Ok(());
        }
    };
    let mut permit = InstancePermit {
        socket: &socket,
        parent,
        deadline_monotonic_ns: request.deadline_monotonic_ns,
    };
    let decision = pending.finish(&mut permit);
    let keep_session = match decision {
        AuthDecision::Success { identity, session } => {
            send_executor_response(
                &socket,
                &parent,
                ExecutorResponse {
                    result: "success".to_string(),
                    identity: Some(ExecutorIdentity {
                        name: identity.name,
                        uid: identity.uid,
                        gid: identity.gid,
                        home: identity.home.to_string_lossy().into_owned(),
                        shell: identity.shell.to_string_lossy().into_owned(),
                        pam_env: identity.pam_env,
                    }),
                    error: None,
                },
            )?;
            session
        }
        AuthDecision::Denied => {
            send_executor_response(
                &socket,
                &parent,
                ExecutorResponse {
                    result: "denied".to_string(),
                    identity: None,
                    error: None,
                },
            )?;
            None
        }
        AuthDecision::Unavailable(reason) => {
            send_executor_response(
                &socket,
                &parent,
                ExecutorResponse {
                    result: "unavailable".to_string(),
                    identity: None,
                    error: Some(reason),
                },
            )?;
            None
        }
    };
    // Hold the session/endpoint until the parent explicitly closes this
    // instance (or the connection disappears), then close PAM exactly once
    // before acknowledging the close.
    match socket.recv(None, parent) {
        Ok(seatloom_logind::trust::RecvOutcome::Message(bytes)) => {
            if matches!(
                serde_json::from_slice::<ExecutorFrame>(&bytes),
                Ok(ExecutorFrame::Close)
            ) {
                drop(keep_session);
                let ack = encode_frame(&ExecutorFrame::Closed { ok: true })?;
                let _ = socket.send(&ack);
                return Ok(());
            }
            drop(keep_session);
            Err("login executor received an unexpected close frame".to_string())
        }
        _ => {
            drop(keep_session);
            Ok(())
        }
    }
}

fn send_executor_response(
    socket: &SeqPacket,
    parent: &SenderCredentials,
    response: ExecutorResponse,
) -> Result<(), String> {
    let _ = parent;
    let bytes = serde_json::to_vec(&ExecutorFrame::Outcome(response))
        .map_err(|err| format!("executor response encode: {err}"))?;
    socket
        .send(&bytes)
        .map_err(|err| format!("executor response send: {}", describe_seqpacket(&err)))
}

fn describe_seqpacket(error: &SeqPacketError) -> String {
    match error {
        SeqPacketError::Protocol(reason) => reason.clone(),
        SeqPacketError::Closed => "connection closed".to_string(),
        SeqPacketError::Timeout => "timeout".to_string(),
    }
}

fn verify_pam_view(service: &str) -> Result<(), String> {
    verify_pam_view_at(Path::new("/etc/pam.d"), service)
}

fn verify_pam_view_at(root: &Path, service: &str) -> Result<(), String> {
    let modules = [
        PathBuf::from("/lib/x86_64-linux-gnu/security"),
        PathBuf::from("/usr/lib/x86_64-linux-gnu/security"),
        PathBuf::from("/lib/security"),
        PathBuf::from("/usr/lib/security"),
        PathBuf::from("/lib64/security"),
    ];
    verify_pam_view_with_modules(root, service, &modules)
}

fn verify_pam_view_with_modules(
    root: &Path,
    service: &str,
    modules: &[PathBuf],
) -> Result<(), String> {
    if service.is_empty()
        || service.contains('/')
        || service.contains(char::is_whitespace)
        || service.contains('\0')
    {
        return Err("invalid PAM service name".to_string());
    }
    let mut stack = Vec::new();
    let mut stages = HashSet::new();
    verify_pam_service_file(root, service, 0, &mut stack, &mut stages, modules)?;
    for required in ["auth", "account", "session"] {
        if !stages.contains(required) {
            return Err(format!(
                "PAM service {service} has no usable {required} stage"
            ));
        }
    }
    Ok(())
}

fn pam_stage_name(token: &str) -> Option<&'static str> {
    match token.strip_prefix('-').unwrap_or(token) {
        "auth" => Some("auth"),
        "account" => Some("account"),
        "password" => Some("password"),
        "session" => Some("session"),
        _ => None,
    }
}

fn verify_pam_service_file(
    root: &Path,
    service: &str,
    depth: usize,
    stack: &mut Vec<String>,
    stages: &mut HashSet<&'static str>,
    modules: &[PathBuf],
) -> Result<(), String> {
    if service.is_empty()
        || service.contains('/')
        || service.contains(char::is_whitespace)
        || service.contains('\0')
    {
        return Err("invalid PAM include name".to_string());
    }
    if depth > 16 || stack.iter().any(|entry| entry == service) {
        return Err("PAM include cycle or depth exceeded".to_string());
    }
    stack.push(service.to_string());
    let path = root.join(service);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(err) => {
            stack.pop();
            return Err(format!("PAM service {}: {err}", path.display()));
        }
    };
    if !metadata.file_type().is_file() || metadata.mode() & 0o022 != 0 {
        stack.pop();
        return Err(format!(
            "PAM service {} is not a protected regular file",
            path.display()
        ));
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            stack.pop();
            return Err(format!("read PAM service {}: {err}", path.display()));
        }
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && fields[0] == "@include" {
            if let Err(err) =
                verify_pam_service_file(root, fields[1], depth + 1, stack, stages, modules)
            {
                stack.pop();
                return Err(err);
            }
            continue;
        }
        if fields.len() < 3 {
            stack.pop();
            return Err(format!(
                "PAM service {} has an invalid line",
                path.display()
            ));
        }
        let Some(stage) = pam_stage_name(fields[0]) else {
            stack.pop();
            return Err(format!(
                "PAM service {} has an invalid stage",
                path.display()
            ));
        };
        if matches!(fields[1], "include" | "substack") {
            if let Err(err) =
                verify_pam_service_file(root, fields[2], depth + 1, stack, stages, modules)
            {
                stack.pop();
                return Err(err);
            }
            continue;
        }
        let control = fields[1];
        let control_ok = matches!(
            control,
            "required" | "requisite" | "sufficient" | "optional"
        ) || (control.starts_with('[') && control.ends_with(']'));
        if !control_ok {
            stack.pop();
            return Err(format!(
                "PAM service {} has an invalid control",
                path.display()
            ));
        }
        if let Err(err) = verify_pam_module(fields[2], modules) {
            stack.pop();
            return Err(err);
        }
        stages.insert(stage);
    }
    stack.pop();
    Ok(())
}

fn verify_pam_module(module: &str, modules: &[PathBuf]) -> Result<(), String> {
    let candidates: Vec<PathBuf> = if module.starts_with('/') {
        vec![PathBuf::from(module)]
    } else if module.contains('/') || module.is_empty() {
        return Err(format!("PAM module {module} is not available"));
    } else {
        modules
            .iter()
            .map(|directory| directory.join(module))
            .collect()
    };
    for candidate in candidates {
        let Ok(metadata) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !metadata.file_type().is_file() || metadata.mode() & 0o022 != 0 {
            continue;
        }
        let Ok(c_path) = std::ffi::CString::new(candidate.as_os_str().as_encoded_bytes()) else {
            continue;
        };
        // SAFETY: `c_path` is a valid NUL-terminated path and the handle is
        // closed immediately after proving the module can be loaded.
        let handle = unsafe {
            nix::libc::dlopen(c_path.as_ptr(), nix::libc::RTLD_NOW | nix::libc::RTLD_LOCAL)
        };
        if !handle.is_null() {
            // SAFETY: `handle` was returned by `dlopen` above.
            unsafe {
                nix::libc::dlclose(handle);
            }
            return Ok(());
        }
    }
    Err(format!("PAM module {module} is not available"))
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("secret encoding is invalid".to_string());
    }
    let bytes = text.as_bytes();
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "secret encoding is invalid".to_string())?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "secret encoding is invalid".to_string())?;
        output.push(((high << 4) | low) as u8);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::verify_pam_view_with_modules;

    const HOST_SHARED_OBJECT_CANDIDATES: [&str; 8] = [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/lib/x86_64-linux-gnu/libm.so.6",
        "/usr/lib/x86_64-linux-gnu/libm.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/usr/lib/aarch64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libdl.so.2",
    ];

    fn install_fixture_module(dir: &std::path::Path) -> std::path::PathBuf {
        let modules = dir.join("modules");
        std::fs::create_dir_all(&modules).expect("modules dir");
        let source = HOST_SHARED_OBJECT_CANDIDATES
            .iter()
            .find(|candidate| std::path::Path::new(candidate).is_file())
            .expect("a host shared object to load as the fixture PAM module");
        std::fs::copy(source, modules.join("pam_permit.so")).expect("copy fixture module");
        modules
    }

    fn write_service(root: &std::path::Path, name: &str, text: &str) {
        std::fs::write(root.join(name), text).expect("write pam service");
    }

    #[test]
    fn pam_view_follows_includes_and_rejects_missing_or_cyclic_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let modules = install_fixture_module(root);
        let module_set = [modules.clone()];
        let valid_stages =
            "auth required pam_permit.so\naccount required pam_permit.so\nsession required pam_permit.so\n";
        write_service(
            root,
            "seatloom",
            "# comment\n@include common-base\nauth include common-auth\naccount include common-account\nsession include common-session\n",
        );
        write_service(root, "common-base", "# base\n");
        write_service(root, "common-auth", "auth required pam_permit.so\n");
        write_service(root, "common-account", "account required pam_permit.so\n");
        write_service(root, "common-session", "session required pam_permit.so\n");
        verify_pam_view_with_modules(root, "seatloom", &module_set)
            .expect("include and substack traversal");

        // The same file included under two PAM types is a valid shared include,
        // not a cycle.
        write_service(
            root,
            "shared",
            "auth required pam_permit.so\nsession required pam_permit.so\n",
        );
        write_service(
            root,
            "shared-service",
            "auth include shared\naccount required pam_permit.so\nsession include shared\n",
        );
        verify_pam_view_with_modules(root, "shared-service", &module_set)
            .expect("shared include across types");

        // Missing required stages are rejected even when every listed line is
        // valid.
        write_service(root, "incomplete", "auth required pam_permit.so\n");
        let error = verify_pam_view_with_modules(root, "incomplete", &module_set)
            .expect_err("missing stages");
        assert!(error.contains("account"), "unexpected error: {error}");

        // A module file that exists but cannot be loaded by the dynamic
        // loader is not ready.
        std::fs::write(modules.join("pam_broken.so"), b"not an elf").expect("broken module");
        write_service(
            root,
            "broken-module",
            "auth required pam_broken.so\naccount required pam_permit.so\nsession required pam_permit.so\n",
        );
        let error = verify_pam_view_with_modules(root, "broken-module", &module_set)
            .expect_err("unloadable module");
        assert!(error.contains("pam_broken.so"), "unexpected error: {error}");

        // An absolute module path is validated too.
        write_service(
            root,
            "absolute-missing",
            "auth required /nonexistent/pam_missing.so\naccount required pam_permit.so\nsession required pam_permit.so\n",
        );
        assert!(verify_pam_view_with_modules(root, "absolute-missing", &module_set).is_err());

        write_service(
            root,
            "seatloom",
            &format!("auth include absent-file\n{valid_stages}"),
        );
        let error = verify_pam_view_with_modules(root, "seatloom", &module_set)
            .expect_err("missing include");
        assert!(error.contains("absent-file"), "unexpected error: {error}");

        write_service(
            root,
            "seatloom",
            &format!("auth include loop-a\n{valid_stages}"),
        );
        write_service(root, "loop-a", "auth include loop-b\n");
        write_service(root, "loop-b", "auth include loop-a\n");
        let error =
            verify_pam_view_with_modules(root, "seatloom", &module_set).expect_err("include cycle");
        assert!(
            error.contains("cycle") || error.contains("depth"),
            "unexpected error: {error}"
        );

        write_service(
            root,
            "seatloom",
            &format!("auth required pam_absent_module.so\n{valid_stages}"),
        );
        let error = verify_pam_view_with_modules(root, "seatloom", &module_set)
            .expect_err("missing module");
        assert!(
            error.contains("pam_absent_module.so"),
            "unexpected error: {error}"
        );

        write_service(
            root,
            "seatloom",
            &format!("auth include ../seatloom\n{valid_stages}"),
        );
        assert!(verify_pam_view_with_modules(root, "seatloom", &module_set).is_err());
        assert!(verify_pam_view_with_modules(root, "../seatloom", &module_set).is_err());
    }
}
