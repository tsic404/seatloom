//! The single machine-wide login delegation proxy.
//!
//! The proxy authenticates M-5 on the socket-activated endpoint, proves its
//! own current unit generation to the daemon, forwards one unexpired request
//! with its manager-verified `proxy_invocation_id`, and forwards the daemon's
//! decision back verbatim. It never invents a decision, never retries and
//! never holds challenge secrets or PAM handles.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::diagnostics::Diagnostics;
use crate::listener::{verify_delegate_listener_until, DelegateEndpointPolicy, ListenerGeneration};
use crate::trust::{
    peer_credentials, peer_still_current_until, verify_connection_peer_until,
    verify_peer_credentials_until, verify_socket_endpoint, verify_socket_generation, PeerPolicy,
    RecvOutcome, SenderCredentials, SeqPacket, SeqPacketError, ServiceManager, VerifiedPeer,
};
use crate::wire::{
    encode_request, encode_response, monotonic_now_ns, parse_request, parse_response,
    DelegateDecision, DelegateError, Hop, RequestFields, DELEGATE_SOCKET_PATH, PEER_UNIT,
    PROXY_SOCKET_PATH, PROXY_SOCKET_UNIT, PROXY_UNIT,
};

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub uid: u32,
    pub gid: u32,
    pub delegate_socket: PathBuf,
    pub socket_unit: String,
    pub socket_path: PathBuf,
    pub peer_executable: Option<String>,
    pub delegate_policy: DelegateEndpointPolicy,
    pub request_read_timeout: Duration,
}

impl ProxyConfig {
    pub fn frozen(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            delegate_socket: PathBuf::from(DELEGATE_SOCKET_PATH),
            socket_unit: PROXY_SOCKET_UNIT.to_string(),
            socket_path: PathBuf::from(PROXY_SOCKET_PATH),
            peer_executable: None,
            delegate_policy: DelegateEndpointPolicy::frozen(uid, gid),
            request_read_timeout: Duration::from_secs(5),
        }
    }
}

pub struct Proxy {
    config: ProxyConfig,
    manager: Arc<dyn ServiceManager>,
    diagnostics: Arc<Diagnostics>,
}

impl Proxy {
    pub fn new(
        config: ProxyConfig,
        manager: Arc<dyn ServiceManager>,
        diagnostics: Arc<Diagnostics>,
    ) -> Self {
        Self {
            config,
            manager,
            diagnostics,
        }
    }

    fn peer_policy(&self) -> PeerPolicy {
        PeerPolicy {
            unit: PEER_UNIT.to_string(),
            uid: self.config.uid,
            gid: self.config.gid,
            executable: self.config.peer_executable.clone(),
            socket_unit: None,
            socket_path: None,
        }
    }

    /// Verify the socket-activated listening generation at startup.
    pub fn verify_listen_generation(&self) -> Result<(), String> {
        verify_socket_endpoint(
            &self.config.socket_path,
            Some(self.config.uid),
            Some(self.config.gid),
        )?;
        verify_socket_generation(
            self.manager.as_ref(),
            &self.config.socket_unit,
            &self.config.socket_path.to_string_lossy(),
            PROXY_UNIT,
        )?;
        Ok(())
    }

    fn own_invocation_id(&self, deadline: u64) -> Result<String, String> {
        let pid = std::process::id();
        let state = self
            .manager
            .unit_state_until(PROXY_UNIT, deadline)?
            .ok_or_else(|| format!("{PROXY_UNIT} is not loaded"))?;
        if !state.is_running_service() || state.main_pid != Some(pid) {
            return Err(format!(
                "{PROXY_UNIT} does not name this process {pid} as its current MainPID"
            ));
        }
        crate::trust::verify_socket_generation_until(
            self.manager.as_ref(),
            &self.config.socket_unit,
            &self.config.socket_path.to_string_lossy(),
            PROXY_UNIT,
            deadline,
        )?;
        state
            .invocation_id
            .ok_or_else(|| format!("{PROXY_UNIT} has no InvocationID"))
    }

    fn daemon_policy(&self) -> PeerPolicy {
        PeerPolicy {
            unit: PEER_UNIT.to_string(),
            uid: self.config.uid,
            gid: self.config.gid,
            executable: None,
            socket_unit: None,
            socket_path: None,
        }
    }

    /// Handle one accepted M-5 connection to completion, then close it.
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
                let reason = describe_socket_error(&err);
                self.diagnostics
                    .record_event("record_rejected", Some(&reason));
                return;
            }
        };
        let request = match parse_request(&bytes, Hop::First) {
            Ok(request) => request,
            Err(err) => {
                // Malformed or size-violating records close without a reply.
                self.diagnostics
                    .record_event("record_rejected", Some(&format!("first-hop format: {err}")));
                return;
            }
        };
        let deadline = request.deadline_monotonic_ns;
        // The request deadline must govern the whole receiving path. Once the
        // first-hop record is read, all remaining pre-verification and identity
        // queries share this absolute budget; an already-expired request is
        // limited by the same read window so a fast peer can still receive the
        // frozen `expired` decision, without opening a second full window.
        let verification_deadline = if monotonic_now_ns() < deadline {
            deadline
        } else {
            read_deadline
        };
        let peer = match verify_connection_peer_until(
            socket.raw_fd(),
            self.manager.as_ref(),
            &self.peer_policy(),
            verification_deadline,
        ) {
            Ok(peer) => peer,
            Err(reason) => {
                self.diagnostics
                    .record_event("peer_rejected", Some(&reason));
                return;
            }
        };
        if let Err(reason) = peer_still_current_until(
            &peer,
            self.manager.as_ref(),
            &self.peer_policy(),
            verification_deadline,
        ) {
            self.diagnostics
                .record_event("peer_generation_changed", Some(&reason));
            return;
        }
        let invocation_id = match self.own_invocation_id(verification_deadline) {
            Ok(invocation_id) => invocation_id,
            Err(reason) => {
                self.diagnostics
                    .record_event("proxy_identity_unavailable", Some(&reason));
                return;
            }
        };
        if monotonic_now_ns() >= deadline {
            self.reply(
                &socket,
                &request,
                DelegateDecision::Rejected(DelegateError::Expired),
            );
            return;
        }
        let second_hop = request.with_proxy_invocation(invocation_id);
        match self.forward(&second_hop, deadline) {
            ForwardOutcome::Decision(decision) => {
                if monotonic_now_ns() >= deadline {
                    self.reply(
                        &socket,
                        &request,
                        DelegateDecision::Rejected(DelegateError::Expired),
                    );
                    return;
                }
                if let Err(reason) = self.reply_still_authorized(&peer, deadline) {
                    self.diagnostics
                        .record_event("reply_suppressed", Some(&reason));
                    return;
                }
                if monotonic_now_ns() >= deadline {
                    self.reply(
                        &socket,
                        &request,
                        DelegateDecision::Rejected(DelegateError::Expired),
                    );
                    return;
                }
                self.reply(&socket, &request, decision);
            }
            ForwardOutcome::ProtocolFailure(reason) => {
                let reason = if monotonic_now_ns() >= deadline {
                    "deadline passed while reading the daemon response".to_string()
                } else {
                    reason
                };
                self.diagnostics.record_request(
                    "response_protocol_failure",
                    &request,
                    Some(if monotonic_now_ns() >= deadline {
                        DelegateError::Expired.as_str()
                    } else {
                        DelegateError::Internal.as_str()
                    }),
                );
                self.reply(
                    &socket,
                    &request,
                    if monotonic_now_ns() >= deadline {
                        DelegateDecision::Rejected(DelegateError::Expired)
                    } else {
                        let _ = reason;
                        DelegateDecision::Rejected(DelegateError::Internal)
                    },
                );
            }
            ForwardOutcome::Closed | ForwardOutcome::Timeout => {
                self.diagnostics
                    .record_request("forward_without_reply", &request, None);
            }
        }
    }

    fn reply(&self, socket: &SeqPacket, request: &RequestFields, decision: DelegateDecision) {
        let error = decision.error().map(DelegateError::as_str);
        self.diagnostics.record_request("reply", request, error);
        if let Ok(bytes) = encode_response(request, Hop::First, decision) {
            let budget = self
                .config
                .request_read_timeout
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64;
            let bound = monotonic_now_ns().saturating_add(budget);
            let _ = socket.send_until(&bytes, bound);
        }
    }

    fn reply_still_authorized(&self, m5_peer: &VerifiedPeer, deadline: u64) -> Result<(), String> {
        peer_still_current_until(
            m5_peer,
            self.manager.as_ref(),
            &self.peer_policy(),
            deadline,
        )?;
        self.own_invocation_id(deadline)?;
        Ok(())
    }

    fn current_daemon_peer(&self, deadline: u64) -> Result<VerifiedPeer, String> {
        let state = self
            .manager
            .unit_state_until(PEER_UNIT, deadline)?
            .ok_or_else(|| format!("{PEER_UNIT} is not loaded"))?;
        if !state.is_running_service() {
            return Err(format!("{PEER_UNIT} is not active/running"));
        }
        let pid = state
            .main_pid
            .ok_or_else(|| format!("{PEER_UNIT} has no MainPID"))?;
        verify_peer_credentials_until(
            SenderCredentials::from_pid(pid, self.config.uid, self.config.gid),
            self.manager.as_ref(),
            &self.daemon_policy(),
            deadline,
        )
    }

    fn forward(&self, second_hop: &RequestFields, deadline: u64) -> ForwardOutcome {
        let encoded = match encode_request(second_hop, Hop::Second) {
            Ok(encoded) => encoded,
            Err(err) => {
                return ForwardOutcome::ProtocolFailure(format!("second-hop encode: {err}"))
            }
        };
        let listener = match verify_delegate_listener_until(
            self.manager.as_ref(),
            &self.config.delegate_policy,
            deadline,
        ) {
            Ok(listener) => listener,
            Err(reason) => {
                self.diagnostics
                    .record_event("daemon_listener_rejected", Some(&reason));
                return ForwardOutcome::Closed;
            }
        };
        let listener_generation = listener.generation();
        if monotonic_now_ns() >= deadline {
            return ForwardOutcome::Timeout;
        }
        let daemon_policy = self.daemon_policy();
        let daemon = match self.current_daemon_peer(deadline) {
            Ok(daemon) => daemon,
            Err(reason) => {
                self.diagnostics
                    .record_event("daemon_rejected", Some(&reason));
                return ForwardOutcome::Closed;
            }
        };
        if let Err(reason) = listener_generation_still_current(
            self.manager.as_ref(),
            &self.config.delegate_policy,
            &listener_generation,
            deadline,
        ) {
            self.diagnostics
                .record_event("daemon_listener_changed", Some(&reason));
            return ForwardOutcome::Closed;
        }
        if monotonic_now_ns() >= deadline {
            return ForwardOutcome::Timeout;
        }
        let socket = match listener.connect_until(deadline) {
            Ok(socket) => socket,
            Err(reason) => {
                self.diagnostics
                    .record_event("daemon_unavailable", Some(&reason));
                return ForwardOutcome::Decision(DelegateDecision::Rejected(
                    DelegateError::Unavailable,
                ));
            }
        };
        if let Err(reason) = listener_generation_still_current(
            self.manager.as_ref(),
            &self.config.delegate_policy,
            &listener_generation,
            deadline,
        ) {
            self.diagnostics
                .record_event("daemon_listener_changed", Some(&reason));
            return ForwardOutcome::Closed;
        }
        if monotonic_now_ns() >= deadline {
            return ForwardOutcome::Timeout;
        }
        if let Err(reason) = socket.send_until(&encoded, deadline) {
            return match reason {
                SeqPacketError::Timeout => ForwardOutcome::Timeout,
                SeqPacketError::Protocol(reason) => {
                    self.diagnostics
                        .record_event("daemon_send_failed", Some(&reason));
                    ForwardOutcome::Closed
                }
                _ => ForwardOutcome::Closed,
            };
        }
        if monotonic_now_ns() >= deadline {
            return ForwardOutcome::Timeout;
        }
        let expected = SenderCredentials {
            pid: daemon.pid,
            uid: daemon.uid,
            gid: daemon.gid,
        };
        match socket.recv_until(deadline, expected) {
            Ok(RecvOutcome::Message(bytes)) => {
                if monotonic_now_ns() >= deadline {
                    return ForwardOutcome::Timeout;
                }
                if let Err(reason) = listener_generation_still_current(
                    self.manager.as_ref(),
                    &self.config.delegate_policy,
                    &listener_generation,
                    deadline,
                ) {
                    self.diagnostics
                        .record_event("daemon_listener_changed", Some(&reason));
                    return ForwardOutcome::Closed;
                }
                if let Err(reason) = peer_still_current_until(
                    &daemon,
                    self.manager.as_ref(),
                    &daemon_policy,
                    deadline,
                ) {
                    self.diagnostics
                        .record_event("daemon_generation_changed", Some(&reason));
                    return ForwardOutcome::Closed;
                }
                if monotonic_now_ns() >= deadline {
                    return ForwardOutcome::Timeout;
                }
                match parse_response(&bytes, Hop::Second, second_hop) {
                    Ok(response) => ForwardOutcome::Decision(response.decision),
                    Err(err) => {
                        ForwardOutcome::ProtocolFailure(format!("second-hop response: {err}"))
                    }
                }
            }
            Ok(RecvOutcome::Timeout) => ForwardOutcome::Timeout,
            Ok(RecvOutcome::Closed) => ForwardOutcome::Closed,
            Err(err) => {
                let reason = describe_socket_error(&err);
                self.diagnostics
                    .record_event("daemon_record_rejected", Some(&reason));
                ForwardOutcome::Closed
            }
        }
    }
}

enum ForwardOutcome {
    Decision(DelegateDecision),
    ProtocolFailure(String),
    Timeout,
    Closed,
}

fn listener_generation_still_current(
    manager: &dyn ServiceManager,
    policy: &DelegateEndpointPolicy,
    expected: &ListenerGeneration,
    deadline: u64,
) -> Result<(), String> {
    let current = verify_delegate_listener_until(manager, policy, deadline)?;
    if &current.generation() != expected {
        return Err("delegate listener generation changed".to_string());
    }
    Ok(())
}

fn describe_socket_error(error: &SeqPacketError) -> String {
    match error {
        SeqPacketError::Protocol(reason) => reason.clone(),
        SeqPacketError::Closed => "connection closed".to_string(),
        SeqPacketError::Timeout => "timeout".to_string(),
    }
}

/// Accept M-5 connections on the socket-activated listening descriptor.
pub fn serve_listener(proxy: Arc<Proxy>, listener: OwnedFd) {
    loop {
        let raw = match accept_fd(listener.as_raw_fd()) {
            Ok(raw) => raw,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        };
        // SAFETY: accept returned a fresh descriptor.
        let accepted = unsafe { OwnedFd::from_raw_fd(raw) };
        let worker = Arc::clone(&proxy);
        let _ = std::thread::Builder::new()
            .name("seatloom-logind-conn".to_string())
            .spawn(move || worker.handle_connection(accepted));
    }
}

fn accept_fd(listener: RawFd) -> Result<RawFd, nix::errno::Errno> {
    nix::sys::socket::accept4(listener, nix::sys::socket::SockFlag::SOCK_CLOEXEC)
}

/// Duplicate a socket-activated descriptor (LISTEN_FDS at fd 3) into an owned
/// handle after confirming it is the fixed `SOCK_SEQPACKET` listener.
pub fn systemd_listen_fd() -> Result<OwnedFd, String> {
    let listen_pid = std::env::var("LISTEN_PID").unwrap_or_default();
    if listen_pid != std::process::id().to_string() {
        return Err("LISTEN_PID does not name this process".to_string());
    }
    let listen_fds = std::env::var("LISTEN_FDS").unwrap_or_default();
    if listen_fds != "1" {
        return Err("expected exactly one socket-activated listener".to_string());
    }
    // SAFETY: fd 3 is owned by systemd socket activation in this process.
    let fd = unsafe { OwnedFd::from_raw_fd(3) };
    let kind = nix::sys::socket::getsockopt(&fd, nix::sys::socket::sockopt::SockType)
        .map_err(|err| format!("socket type: {err}"))?;
    if kind != nix::sys::socket::SockType::SeqPacket {
        return Err("activated listener is not SOCK_SEQPACKET".to_string());
    }
    Ok(fd)
}
