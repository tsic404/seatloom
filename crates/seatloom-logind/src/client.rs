//! M-5 side of the delegation wire.
//!
//! The client proves the proxy's current unit generation, sends exactly one
//! request, checks the reply's per-message kernel credentials against the
//! verified live proxy process, and fails locally without retrying on any
//! timeout or protocol defect.

use crate::diagnostics::Diagnostics;
use crate::trust::{
    open_verified_socket_node, path_object_matches_node, peer_still_current_until,
    resolve_current_unit_peer, verify_socket_generation_until, RecvOutcome, SenderCredentials,
    SeqPacket, SeqPacketError, ServiceManager,
};
use crate::wire::{
    encode_request, monotonic_now_ns, parse_response, DelegateError, Hop, RequestFields,
    PROXY_EXECUTABLE, PROXY_SOCKET_PATH, PROXY_SOCKET_UNIT, PROXY_UNIT,
};
use std::os::fd::AsRawFd;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub uid: u32,
    pub gid: u32,
    pub socket_path: PathBuf,
    pub socket_unit: String,
    pub proxy_executable: Option<String>,
}

impl ClientConfig {
    pub fn frozen(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            socket_path: PathBuf::from(PROXY_SOCKET_PATH),
            socket_unit: PROXY_SOCKET_UNIT.to_string(),
            proxy_executable: Some(PROXY_EXECUTABLE.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegateOutcome {
    Accepted,
    Rejected(DelegateError),
    /// The original monotonic deadline passed before a complete response
    /// arrived; any later receipt is ignored.
    Expired,
    /// A malformed, misbound or otherwise invalid response was received. This
    /// is the local `internal` failure path and is never retried.
    ProtocolFailure(String),
    /// The connection closed or the proxy peer proof failed; treated as a
    /// rejection by the caller.
    ConnectionClosed(String),
}

impl DelegateOutcome {
    pub fn is_accepted(&self) -> bool {
        matches!(self, DelegateOutcome::Accepted)
    }

    pub fn error_code(&self) -> Option<&'static str> {
        match self {
            DelegateOutcome::Accepted => None,
            DelegateOutcome::Rejected(error) => Some(error.as_str()),
            DelegateOutcome::Expired => Some(DelegateError::Expired.as_str()),
            DelegateOutcome::ProtocolFailure(_) => Some(DelegateError::Internal.as_str()),
            DelegateOutcome::ConnectionClosed(_) => None,
        }
    }
}

pub struct DelegateClient<'a> {
    config: ClientConfig,
    manager: &'a dyn ServiceManager,
    diagnostics: Option<&'a Diagnostics>,
}

impl<'a> DelegateClient<'a> {
    pub fn new(config: ClientConfig, manager: &'a dyn ServiceManager) -> Self {
        Self {
            config,
            manager,
            diagnostics: None,
        }
    }

    pub fn with_diagnostics(mut self, diagnostics: &'a Diagnostics) -> Self {
        self.diagnostics = Some(diagnostics);
        self
    }

    fn proxy_policy(&self) -> crate::trust::PeerPolicy {
        crate::trust::PeerPolicy {
            unit: PROXY_UNIT.to_string(),
            uid: self.config.uid,
            gid: self.config.gid,
            executable: self.config.proxy_executable.clone(),
            socket_unit: Some(self.config.socket_unit.clone()),
            socket_path: Some(self.config.socket_path.to_string_lossy().into_owned()),
        }
    }

    pub fn delegate(&self, request: &RequestFields) -> DelegateOutcome {
        let outcome = self.delegate_inner(request);
        if let Some(diagnostics) = self.diagnostics {
            diagnostics.record_request("delegate_outcome", request, outcome.error_code());
        }
        outcome
    }

    fn delegate_inner(&self, request: &RequestFields) -> DelegateOutcome {
        if request.proxy_invocation_id.is_some() {
            return DelegateOutcome::ProtocolFailure(
                "first-hop request must not carry proxy_invocation_id".to_string(),
            );
        }
        let encoded = match encode_request(request, Hop::First) {
            Ok(encoded) => encoded,
            Err(err) => return DelegateOutcome::ProtocolFailure(format!("request encode: {err}")),
        };
        let now = monotonic_now_ns();
        if now >= request.deadline_monotonic_ns {
            return DelegateOutcome::Expired;
        }
        let deadline = request.deadline_monotonic_ns;
        let socket_path = self.config.socket_path.to_string_lossy().into_owned();
        // Bind the connection to the activation generation that exists before
        // connect: a socket-unit generation change between connect and the
        // first proof query must never be compared against the new generation.
        let activation = match verify_socket_generation_until(
            self.manager,
            &self.config.socket_unit,
            &socket_path,
            PROXY_UNIT,
            deadline,
        ) {
            Ok(state) => state,
            Err(reason) => {
                return if monotonic_now_ns() >= deadline {
                    DelegateOutcome::Expired
                } else {
                    DelegateOutcome::ConnectionClosed(reason)
                }
            }
        };
        let activation_invocation = match activation.invocation_id.filter(|value| !value.is_empty())
        {
            Some(invocation) => invocation,
            None => {
                return DelegateOutcome::ConnectionClosed(
                    "socket unit has no InvocationID".to_string(),
                )
            }
        };
        let node_fd = match open_verified_socket_node(
            &self.config.socket_path,
            Some(self.config.uid),
            Some(self.config.gid),
        ) {
            Ok(node) => node,
            Err(reason) => return DelegateOutcome::ConnectionClosed(reason),
        };
        let socket = match SeqPacket::connect_path_object_until(&node_fd, deadline) {
            Ok(socket) => socket,
            Err(reason) => {
                return if monotonic_now_ns() >= deadline {
                    DelegateOutcome::Expired
                } else {
                    DelegateOutcome::ConnectionClosed(reason)
                }
            }
        };
        if monotonic_now_ns() >= request.deadline_monotonic_ns {
            return DelegateOutcome::Expired;
        }
        let current_activation = match verify_socket_generation_until(
            self.manager,
            &self.config.socket_unit,
            &socket_path,
            PROXY_UNIT,
            deadline,
        ) {
            Ok(state) => state,
            Err(reason) => return closed_or_expired(deadline, reason),
        };
        if current_activation.invocation_id.as_deref() != Some(activation_invocation.as_str()) {
            return DelegateOutcome::ConnectionClosed(
                "socket activation generation changed across connection".to_string(),
            );
        }
        if let Err(reason) = path_object_matches_node(&self.config.socket_path, node_fd.as_raw_fd())
        {
            return DelegateOutcome::ConnectionClosed(reason);
        }
        let policy = self.proxy_policy();
        // Socket activation makes the connection's SO_PEERCRED name PID 1 or
        // another listener creator, never the proxy that will answer. Pin the
        // manager-reported live proxy process and check every reply's
        // SCM_CREDENTIALS against that fixed process instead.
        let proxy = match resolve_current_unit_peer(self.manager, &policy, deadline) {
            Ok(peer) => peer,
            Err(reason) => {
                return if monotonic_now_ns() >= request.deadline_monotonic_ns {
                    DelegateOutcome::Expired
                } else {
                    DelegateOutcome::ConnectionClosed(reason)
                }
            }
        };
        if proxy.socket_invocation_id.as_deref() != Some(activation_invocation.as_str()) {
            return DelegateOutcome::ConnectionClosed(
                "proxy activation generation differs from the connection generation".to_string(),
            );
        }
        if monotonic_now_ns() >= deadline {
            return DelegateOutcome::Expired;
        }
        if let Err(reason) = peer_still_current_until(&proxy, self.manager, &policy, deadline) {
            return closed_or_expired(deadline, reason);
        }
        if let Err(reason) = path_object_matches_node(&self.config.socket_path, node_fd.as_raw_fd())
        {
            return DelegateOutcome::ConnectionClosed(reason);
        }
        match socket.send_until(&encoded, request.deadline_monotonic_ns) {
            Ok(()) => {}
            Err(SeqPacketError::Timeout) => return DelegateOutcome::Expired,
            Err(err) => return DelegateOutcome::ConnectionClosed(describe(&err)),
        }
        if monotonic_now_ns() >= request.deadline_monotonic_ns {
            return DelegateOutcome::Expired;
        }
        let expected = SenderCredentials {
            pid: proxy.pid,
            uid: proxy.uid,
            gid: proxy.gid,
        };
        match socket.recv_until(request.deadline_monotonic_ns, expected) {
            Ok(RecvOutcome::Message(bytes)) => {
                if monotonic_now_ns() >= request.deadline_monotonic_ns {
                    return DelegateOutcome::Expired;
                }
                if let Err(reason) =
                    peer_still_current_until(&proxy, self.manager, &policy, deadline)
                {
                    return closed_or_expired(deadline, reason);
                }
                if monotonic_now_ns() >= request.deadline_monotonic_ns {
                    return DelegateOutcome::Expired;
                }
                match parse_response(&bytes, Hop::First, request) {
                    Ok(response) => {
                        if monotonic_now_ns() >= request.deadline_monotonic_ns {
                            return DelegateOutcome::Expired;
                        }
                        match response.decision {
                            crate::wire::DelegateDecision::Accepted => DelegateOutcome::Accepted,
                            crate::wire::DelegateDecision::Rejected(error) => {
                                DelegateOutcome::Rejected(error)
                            }
                        }
                    }
                    Err(err) => DelegateOutcome::ProtocolFailure(format!("response: {err}")),
                }
            }
            Ok(RecvOutcome::Timeout) => DelegateOutcome::Expired,
            Ok(RecvOutcome::Closed) => {
                DelegateOutcome::ConnectionClosed("proxy closed the connection".to_string())
            }
            Err(err) => closed_or_expired(request.deadline_monotonic_ns, describe(&err)),
        }
    }
}

fn closed_or_expired(deadline_monotonic_ns: u64, reason: String) -> DelegateOutcome {
    if monotonic_now_ns() >= deadline_monotonic_ns {
        DelegateOutcome::Expired
    } else {
        DelegateOutcome::ConnectionClosed(reason)
    }
}

fn describe(error: &SeqPacketError) -> String {
    match error {
        SeqPacketError::Protocol(reason) => reason.clone(),
        SeqPacketError::Closed => "connection closed".to_string(),
        SeqPacketError::Timeout => "timeout".to_string(),
    }
}
