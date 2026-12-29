//! C-71-B1 human-login authority proof and PAM execution instance.
//!
//! Every accepted managed submission spawns one supervised execution instance
//! from the same protected binary and non-root service UID. The parent and
//! instance communicate over one private `AF_UNIX` `SOCK_SEQPACKET` pair with
//! no listening address; both sides check the kernel-provided sender
//! credentials on every record and bind the peer with a pidfd. The instance is
//! the only `ready` issuer and the only PAM executor for that attempt.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::socket::{
    recvmsg, sendmsg, setsockopt, socketpair, AddressFamily, ControlMessageOwned, MsgFlags,
    SockFlag, SockType, UnixCredentials,
};
use seatloom_core::authority::VerifiedPamView;
use seatloom_core::login_session::{
    PendingSession, ProcessSessionLauncher, SessionError, SessionLaunch, SessionLauncher,
    VerifiedSessionEntry,
};
use seatloom_core::{
    AuthDecision, AuthPermit, AuthPurpose, AuthRequest, AuthStage, Authenticator, AuthorityBinding,
    AuthorityProofOutcome, PamAuthenticator, PamPending, PendingAuthentication, Secret,
    UserIdentity, PAM_SESSION_RESTORE_FAILED,
};
use serde::{Deserialize, Serialize};

use crate::anchor::{pidfd_is_alive, pidfd_open, pidfd_process, pidfd_signal};
use crate::deployment::DeploymentConfig;

const PAM_SUCCESS: i32 = 0;
const PAM_IGNORE: i32 = 25;
const PAM_ABORT: i32 = 26;
const PAM_AUTH_ERR: i32 = 7;
const PAM_CRED_INSUFFICIENT: i32 = 8;
const PAM_USER_UNKNOWN: i32 = 10;
const PAM_MAXTRIES: i32 = 11;
const PAM_PERM_DENIED: i32 = 6;
const PAM_ACCT_EXPIRED: i32 = 13;
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_SECRET_BYTES: usize = 4096;

fn monotonic_now_ns() -> u64 {
    let mut value = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `value` is a valid timespec for CLOCK_MONOTONIC.
    let result = unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut value) };
    if result != 0 {
        return 0;
    }
    (value.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(value.tv_nsec as u64)
}

/// Convert one acceptance `Instant` into the same-machine `CLOCK_MONOTONIC`
/// nanosecond value that is echoed on every proof/PAM message.
pub(crate) fn monotonic_ns_at(deadline: Instant) -> u64 {
    let now = Instant::now();
    let remaining = deadline.saturating_duration_since(now);
    monotonic_now_ns().saturating_add(remaining.as_nanos().min(u64::MAX as u128) as u64)
}

pub(crate) enum RecvOutcome {
    Message(Vec<u8>),
    Timeout,
    Disconnected,
}

/// Private connected `SOCK_SEQPACKET` endpoint whose peer is bound by
/// per-message kernel credentials and a pidfd.
pub(crate) struct VerifiedSeqPacket {
    fd: OwnedFd,
    expected_uid: u32,
    peer: Mutex<Option<Peer>>,
}

struct Peer {
    pid: u32,
    pidfd: OwnedFd,
}

impl VerifiedSeqPacket {
    pub(crate) fn new(
        fd: OwnedFd,
        expected_uid: u32,
        expected_pid: Option<u32>,
    ) -> io::Result<Self> {
        setsockopt(&fd, nix::sys::socket::sockopt::PassCred, &true)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let peer = match expected_pid {
            Some(pid) => {
                let pidfd = pidfd_open(pid)?;
                if !pidfd_is_alive(pidfd.as_raw_fd()) || pidfd_process(pidfd.as_raw_fd())? != pid {
                    return Err(io::Error::other("authority peer identity is not alive"));
                }
                Some(Peer { pid, pidfd })
            }
            None => None,
        };
        Ok(VerifiedSeqPacket {
            fd,
            expected_uid,
            peer: Mutex::new(peer),
        })
    }

    fn peer_alive(&self) -> bool {
        let Ok(guard) = self.peer.lock() else {
            return false;
        };
        let Some(peer) = guard.as_ref() else {
            return false;
        };
        let raw = peer.pidfd.as_raw_fd();
        pidfd_is_alive(raw) && pidfd_process(raw).ok() == Some(peer.pid)
    }

    fn poll_flags(&self, timeout: PollTimeout) -> io::Result<Option<PollFlags>> {
        let mut fds = [PollFd::new(self.fd.as_fd(), PollFlags::POLLIN)];
        let ready = loop {
            match poll(&mut fds, timeout) {
                Ok(ready) => break ready,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(io::Error::other(err.to_string())),
            }
        };
        if ready <= 0 {
            return Ok(None);
        }
        Ok(fds[0].revents())
    }

    fn connection_closed(&self) -> bool {
        match self.poll_flags(PollTimeout::ZERO) {
            Ok(Some(flags)) => {
                flags.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL)
            }
            _ => false,
        }
    }

    fn bind_or_check_sender(&self, sender: &UnixCredentials) -> io::Result<()> {
        if sender.uid() != self.expected_uid {
            return Err(io::Error::other(
                "authority message came from an unexpected UID",
            ));
        }
        let pid = u32::try_from(sender.pid())
            .map_err(|_| io::Error::other("authority sender pid is invalid"))?;
        let mut guard = self
            .peer
            .lock()
            .map_err(|_| io::Error::other("authority peer lock poisoned"))?;
        match guard.as_ref() {
            Some(peer) => {
                if peer.pid != pid {
                    return Err(io::Error::other(
                        "authority message came from a different process",
                    ));
                }
                let raw = peer.pidfd.as_raw_fd();
                if !pidfd_is_alive(raw) || pidfd_process(raw)? != pid {
                    return Err(io::Error::other("authority peer is no longer alive"));
                }
            }
            None => {
                let pidfd = pidfd_open(pid)?;
                if !pidfd_is_alive(pidfd.as_raw_fd()) || pidfd_process(pidfd.as_raw_fd())? != pid {
                    return Err(io::Error::other("authority peer identity is not alive"));
                }
                *guard = Some(Peer { pid, pidfd });
            }
        }
        Ok(())
    }

    pub(crate) fn send(&self, body: &[u8]) -> io::Result<()> {
        if body.len() > MAX_MESSAGE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "authority message exceeds the size limit",
            ));
        }
        if !self.peer_alive() {
            return Err(io::Error::other("authority peer is not alive"));
        }
        let iov = [io::IoSlice::new(body)];
        let sent = loop {
            match sendmsg::<()>(self.fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None) {
                Ok(sent) => break sent,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(io::Error::other(err.to_string())),
            }
        };
        if sent != body.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "authority message was truncated",
            ));
        }
        Ok(())
    }

    pub(crate) fn recv(&self, timeout: Option<Duration>) -> io::Result<RecvOutcome> {
        let timeout = match timeout {
            Some(duration) => {
                PollTimeout::try_from(duration).unwrap_or(PollTimeout::from(60_000u16))
            }
            None => PollTimeout::NONE,
        };
        let Some(flags) = self.poll_flags(timeout)? else {
            return Ok(RecvOutcome::Timeout);
        };
        if flags.contains(PollFlags::POLLNVAL) {
            return Ok(RecvOutcome::Disconnected);
        }
        if !flags.contains(PollFlags::POLLIN) {
            if flags.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
                return Ok(RecvOutcome::Disconnected);
            }
            return Ok(RecvOutcome::Timeout);
        }
        let mut buffer = vec![0u8; MAX_MESSAGE_BYTES];
        let mut cmsg_buffer = nix::cmsg_space!(nix::libc::ucred);
        let mut iov = [io::IoSliceMut::new(&mut buffer)];
        let (received, truncated, sender) = {
            let message = loop {
                match recvmsg::<()>(
                    self.fd.as_raw_fd(),
                    &mut iov,
                    Some(&mut cmsg_buffer),
                    MsgFlags::MSG_CMSG_CLOEXEC,
                ) {
                    Ok(message) => break message,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(err) => return Err(io::Error::other(err.to_string())),
                }
            };
            let mut sender = None;
            for cmsg in message
                .cmsgs()
                .map_err(|err| io::Error::other(err.to_string()))?
            {
                if let ControlMessageOwned::ScmCredentials(credentials) = cmsg {
                    sender = Some(credentials);
                }
            }
            (
                message.bytes,
                message.flags.contains(MsgFlags::MSG_TRUNC),
                sender,
            )
        };
        if received == 0 {
            return Ok(RecvOutcome::Disconnected);
        }
        if truncated {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "authority message truncation",
            ));
        }
        let Some(sender) = sender else {
            return Err(io::Error::other(
                "authority message lacked kernel sender credentials",
            ));
        };
        self.bind_or_check_sender(&sender)?;
        let body = buffer[..received].to_vec();
        Ok(RecvOutcome::Message(body))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum InstanceRequest {
    Probe {
        binding: AuthorityBinding,
    },
    PamStart {
        binding: AuthorityBinding,
        account: String,
        secret: Vec<u8>,
        purpose: AuthPurpose,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login_ticket: Option<String>,
    },
    PamAuthenticate {
        binding: AuthorityBinding,
    },
    PamEstablishCred {
        binding: AuthorityBinding,
    },
    PamOpenSession {
        binding: AuthorityBinding,
    },
    PamDeleteCred {
        binding: AuthorityBinding,
    },
    PamEnd {
        binding: AuthorityBinding,
        status: i32,
    },
    PamCloseSession {
        token: u64,
    },
    Shutdown,
}

impl InstanceRequest {
    fn zeroize(&mut self) {
        if let InstanceRequest::PamStart { secret, .. } = self {
            secret.fill(0);
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum InstanceResponse {
    Proof {
        binding: AuthorityBinding,
        result: AuthorityProofResult,
    },
    PamStarted,
    AuthOutcome {
        outcome: AuthWireOutcome,
    },
    Stage {
        status: i32,
        pam_env: Vec<(String, String)>,
        session_token: Option<u64>,
    },
    Closed {
        close_session: i32,
        setcred: i32,
        end: i32,
    },
    Ended {
        status: i32,
    },
    Error {
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AuthorityProofResult {
    Ready,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum AuthWireOutcome {
    Success {
        identity: UserIdentity,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login_ticket: Option<String>,
    },
    Denied,
    Unavailable {
        reason: String,
    },
}

fn decode_request(body: &[u8]) -> Result<InstanceRequest, String> {
    serde_json::from_slice(body).map_err(|err| format!("decode authority request: {err}"))
}

fn decode_response(body: &[u8]) -> Result<InstanceResponse, String> {
    serde_json::from_slice(body).map_err(|err| format!("decode authority response: {err}"))
}

fn send_response(connection: &VerifiedSeqPacket, response: &InstanceResponse) -> io::Result<()> {
    let bytes = serde_json::to_vec(response).map_err(|err| io::Error::other(err.to_string()))?;
    connection.send(&bytes)
}

fn transaction_binding_matches(
    ready: &Option<AuthorityBinding>,
    binding: &AuthorityBinding,
    consumed: bool,
    session_open: bool,
    pending: bool,
) -> bool {
    ready.as_ref() == Some(binding)
        && consumed
        && pending
        && !session_open
        && monotonic_now_ns() < binding.deadline_monotonic_ns
}

fn pam_transaction(
    pending: &mut Option<Box<dyn PendingAuthentication>>,
) -> Option<&mut PamPending> {
    pending
        .as_mut()
        .and_then(|transaction| transaction.pam_pending())
}

/// A privilege-restore failure can leave the execution instance holding euid
/// 0; the loop must stop serving after that response instead of accepting
/// another request.
fn pam_open_session_break_after_response(status: i32) -> bool {
    status == PAM_SESSION_RESTORE_FAILED
}

/// Entry point for the supervised PAM execution instance. It loads the
/// protected config once, verifies its own service UID against the config,
/// binds the private connection peer and serves probe/PAM requests. It never
/// probes before receiving a submission-bound request.
pub fn run_authority_instance(fd: RawFd, deployment_config_path: &Path) -> Result<(), String> {
    let config = DeploymentConfig::load(deployment_config_path).map_err(|err| err.to_string())?;
    if nix::unistd::Uid::effective().as_raw() != config.service_uid {
        return Err(format!(
            "authority instance must run as deployment service UID {}",
            config.service_uid
        ));
    }
    // Keep the runtime view and its private channel out of reach of other
    // processes with the same service UID: make the instance non-dumpable so
    // its `/proc` descriptors are not readable or writable by peers.
    // SAFETY: PR_SET_DUMPABLE takes an integer flag.
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(format!(
            "authority instance cannot become non-dumpable: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the parent handed this descriptor to this freshly spawned
    // process as its private connection endpoint.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let connection = VerifiedSeqPacket::new(fd, config.service_uid, None)
        .map_err(|err| format!("authority connection: {err}"))?;
    let mut ready: Option<AuthorityBinding> = None;
    let mut ready_view: Option<VerifiedPamView> = None;
    let mut consumed = false;
    let mut pending: Option<Box<dyn PendingAuthentication>> = None;
    // Opaque login fact issued by the account authority for this attempt. It
    // is recorded on PAM start and only returned with a successful outcome, so
    // the login authority can consume it only after PAM authenticated.
    let mut login_ticket: Option<String> = None;
    let mut session_open = false;
    let mut session_token: Option<u64> = None;
    loop {
        let mut body = match connection
            .recv(None)
            .map_err(|err| format!("authority receive: {err}"))?
        {
            RecvOutcome::Message(body) => body,
            RecvOutcome::Timeout => continue,
            RecvOutcome::Disconnected => break,
        };
        let mut request = match decode_request(&body) {
            Ok(request) => request,
            Err(err) => {
                body.fill(0);
                let _ = send_response(&connection, &InstanceResponse::Error { message: err });
                break;
            }
        };
        body.fill(0);
        let (response, break_after_response) = match &mut request {
            InstanceRequest::Probe { binding } => {
                let now = monotonic_now_ns();
                let bound = binding.config_generation == config.generation
                    && binding.pam_service == config.user_pam_service
                    && binding.deadline_monotonic_ns > now
                    && pending.is_none()
                    && !session_open;
                // Verification also proves the declared library exposes the
                // required PAM start and dispatch entries; readiness is never
                // published from a file digest alone.
                let verified = bound
                    .then(|| {
                        config
                            .user_pam_runtime_view
                            .verify_and_open(config.service_uid, &config.user_pam_service)
                    })
                    .and_then(Result::ok);
                let ok = verified.is_some();
                login_ticket = None;
                if ok {
                    ready = Some(binding.clone());
                    ready_view = verified;
                    consumed = false;
                } else {
                    ready = None;
                    ready_view = None;
                }
                (
                    InstanceResponse::Proof {
                        binding: binding.clone(),
                        result: if ok {
                            AuthorityProofResult::Ready
                        } else {
                            AuthorityProofResult::Unavailable
                        },
                    },
                    false,
                )
            }
            InstanceRequest::PamStart {
                binding,
                account,
                secret,
                purpose,
                login_ticket: requested_ticket,
            } => {
                let failure = if account.is_empty() || account.len() > 256 || account.contains('\0')
                {
                    Some("invalid account".to_string())
                } else if secret.len() > MAX_SECRET_BYTES {
                    Some("secret exceeds the channel limit".to_string())
                } else if ready.as_ref() != Some(binding)
                    || consumed
                    || monotonic_now_ns() >= binding.deadline_monotonic_ns
                    || pending.is_some()
                    || session_open
                {
                    Some("authority proof is not ready for this attempt".to_string())
                } else if binding.config_generation != config.generation
                    || binding.pam_service != config.user_pam_service
                {
                    Some("authority binding does not match the current config".to_string())
                } else {
                    None
                };
                (
                    match failure {
                        Some(message) => {
                            secret.fill(0);
                            InstanceResponse::Error { message }
                        }
                        None => {
                            if config
                                .user_pam_runtime_view
                                .verify_files(config.service_uid, &config.user_pam_service)
                                .is_err()
                            {
                                secret.fill(0);
                                InstanceResponse::Error {
                                    message: "PAM runtime view is no longer intact".to_string(),
                                }
                            } else if ready_view.is_none() {
                                secret.fill(0);
                                InstanceResponse::Error {
                                    message: "PAM runtime library was not retained".to_string(),
                                }
                            } else {
                                let view = ready_view.as_ref().expect("retained PAM view");
                                let library = view.library();
                                match PamAuthenticator::from_loaded_library(
                                    library,
                                    &config.user_pam_service,
                                    view.policy_view(),
                                ) {
                                    Err(err) => {
                                        secret.fill(0);
                                        InstanceResponse::Error { message: err }
                                    }
                                    Ok(auth) => {
                                        let secret = Secret::from_bytes(std::mem::take(secret));
                                        let request = AuthRequest {
                                            account: account.clone(),
                                            secret,
                                            seat_id: binding.seat_id,
                                            seat_generation: binding.seat_generation,
                                            challenge_id: 0,
                                            challenge_generation: 0,
                                            purpose: *purpose,
                                            pam_service: config.user_pam_service.clone(),
                                            view_generation: binding.view_generation,
                                            attempt_id: binding.attempt_id,
                                            config_generation: binding.config_generation.clone(),
                                        };
                                        match auth.start(request) {
                                            Ok(started) => {
                                                pending = Some(started);
                                                consumed = true;
                                                login_ticket = requested_ticket.clone();
                                                InstanceResponse::PamStarted
                                            }
                                            Err(err) => InstanceResponse::Error { message: err },
                                        }
                                    }
                                }
                            }
                        }
                    },
                    false,
                )
            }
            InstanceRequest::PamAuthenticate { binding } => (
                if !transaction_binding_matches(
                    &ready,
                    binding,
                    consumed,
                    session_open,
                    pending.is_some(),
                ) {
                    InstanceResponse::Error {
                        message: "PAM transaction is not current for this binding".to_string(),
                    }
                } else {
                    match pam_transaction(&mut pending) {
                        Some(transaction) => match transaction.authenticate() {
                            AuthDecision::Success { identity, .. } => {
                                InstanceResponse::AuthOutcome {
                                    outcome: AuthWireOutcome::Success {
                                        identity,
                                        login_ticket: login_ticket.clone(),
                                    },
                                }
                            }
                            AuthDecision::Denied => {
                                pending = None;
                                ready = None;
                                ready_view = None;
                                consumed = false;
                                login_ticket = None;
                                InstanceResponse::AuthOutcome {
                                    outcome: AuthWireOutcome::Denied,
                                }
                            }
                            AuthDecision::Unavailable(reason) => {
                                pending = None;
                                ready = None;
                                ready_view = None;
                                consumed = false;
                                login_ticket = None;
                                InstanceResponse::AuthOutcome {
                                    outcome: AuthWireOutcome::Unavailable { reason },
                                }
                            }
                        },
                        None => InstanceResponse::Error {
                            message: "PAM transaction is not open".to_string(),
                        },
                    }
                },
                false,
            ),
            InstanceRequest::PamEstablishCred { binding } => (
                if !transaction_binding_matches(
                    &ready,
                    binding,
                    consumed,
                    session_open,
                    pending.is_some(),
                ) {
                    InstanceResponse::Error {
                        message: "PAM transaction is not current for this binding".to_string(),
                    }
                } else {
                    let status = pam_transaction(&mut pending)
                        .map(|transaction| transaction.establish_cred())
                        .unwrap_or(PAM_ABORT);
                    InstanceResponse::Stage {
                        status,
                        pam_env: Vec::new(),
                        session_token: None,
                    }
                },
                false,
            ),
            InstanceRequest::PamOpenSession { binding } => {
                let (response, break_after_response) = if !transaction_binding_matches(
                    &ready,
                    binding,
                    consumed,
                    session_open,
                    pending.is_some(),
                ) {
                    (
                        InstanceResponse::Error {
                            message: "PAM transaction is not current for this binding".to_string(),
                        },
                        false,
                    )
                } else {
                    let status = pam_transaction(&mut pending)
                        .map(|transaction| transaction.open_session())
                        .unwrap_or(PAM_ABORT);
                    let (pam_env, token) = if status == PAM_SUCCESS || status == PAM_IGNORE {
                        session_open = true;
                        session_token = Some(1);
                        let env = pam_transaction(&mut pending)
                            .map(|transaction| transaction.read_environment())
                            .unwrap_or_default();
                        (env, session_token)
                    } else {
                        (Vec::new(), None)
                    };
                    (
                        InstanceResponse::Stage {
                            status,
                            pam_env,
                            session_token: token,
                        },
                        pam_open_session_break_after_response(status),
                    )
                };
                (response, break_after_response)
            }
            InstanceRequest::PamDeleteCred { binding } => (
                if !transaction_binding_matches(
                    &ready,
                    binding,
                    consumed,
                    session_open,
                    pending.is_some(),
                ) {
                    InstanceResponse::Error {
                        message: "PAM transaction is not current for this binding".to_string(),
                    }
                } else {
                    let status = pam_transaction(&mut pending)
                        .map(|transaction| transaction.delete_cred())
                        .unwrap_or(PAM_ABORT);
                    InstanceResponse::Stage {
                        status,
                        pam_env: Vec::new(),
                        session_token: None,
                    }
                },
                false,
            ),
            InstanceRequest::PamEnd { binding, status } => (
                if ready.as_ref() != Some(binding) {
                    InstanceResponse::Error {
                        message: "PAM transaction is not current for this binding".to_string(),
                    }
                } else {
                    let ended = pam_transaction(&mut pending)
                        .map(|transaction| transaction.end_with(*status))
                        .unwrap_or(PAM_SUCCESS);
                    pending = None;
                    ready = None;
                    ready_view = None;
                    consumed = false;
                    login_ticket = None;
                    session_open = false;
                    session_token = None;
                    InstanceResponse::Ended { status: ended }
                },
                false,
            ),
            InstanceRequest::PamCloseSession { token } => {
                if !session_open || session_token != Some(*token) {
                    (
                        InstanceResponse::Error {
                            message: "PAM session token is not open on this instance".to_string(),
                        },
                        false,
                    )
                } else {
                    let response = match pam_transaction(&mut pending) {
                        Some(transaction) => {
                            let close_session = transaction.close_session();
                            let setcred = transaction.delete_cred();
                            let end = transaction.end_with(PAM_SUCCESS);
                            InstanceResponse::Closed {
                                close_session,
                                setcred,
                                end,
                            }
                        }
                        None => InstanceResponse::Error {
                            message: "PAM session is no longer held".to_string(),
                        },
                    };
                    pending = None;
                    session_open = false;
                    session_token = None;
                    ready = None;
                    ready_view = None;
                    consumed = false;
                    login_ticket = None;
                    (response, true)
                }
            }
            InstanceRequest::Shutdown => {
                if let Some(mut transaction) = pending.take() {
                    if let Some(pam) = transaction.pam_pending() {
                        let _ = pam.end_with(PAM_ABORT);
                    }
                }
                break;
            }
        };
        if send_response(&connection, &response).is_err() || break_after_response {
            request.zeroize();
            break;
        }
        request.zeroize();
    }
    if let Some(mut transaction) = pending.take() {
        if let Some(pam) = transaction.pam_pending() {
            let _ = pam.end_with(PAM_ABORT);
        }
    }
    Ok(())
}

/// One supervised authority execution instance and its private connection.
struct ProofTransport {
    connection: Mutex<VerifiedSeqPacket>,
    child: Mutex<Option<Child>>,
}

impl ProofTransport {
    fn alive(&self) -> bool {
        let Ok(connection) = self.connection.lock() else {
            return false;
        };
        connection.peer_alive() && !connection.connection_closed()
    }

    fn receive(
        &self,
        deadline_ns: u64,
        blocking: bool,
    ) -> Result<Option<InstanceResponse>, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "authority connection lock poisoned".to_string())?;
        loop {
            let wait = if blocking {
                let now = monotonic_now_ns();
                if now >= deadline_ns {
                    return Err("authority acceptance deadline reached".to_string());
                }
                Some(Duration::from_millis(
                    ((deadline_ns - now) / 1_000_000).clamp(1, 50),
                ))
            } else {
                Some(Duration::ZERO)
            };
            match connection
                .recv(wait)
                .map_err(|err| format!("authority receive failed: {err}"))?
            {
                RecvOutcome::Message(mut reply) => {
                    let response = decode_response(&reply);
                    reply.fill(0);
                    return response.map(Some);
                }
                RecvOutcome::Timeout => {
                    if !blocking || monotonic_now_ns() >= deadline_ns {
                        return Ok(None);
                    }
                }
                RecvOutcome::Disconnected => {
                    return Err("authority execution instance disconnected".to_string());
                }
            }
        }
    }

    fn exchange(
        &self,
        request: &mut InstanceRequest,
        deadline_ns: u64,
        blocking: bool,
    ) -> Result<Option<InstanceResponse>, String> {
        let mut body = serde_json::to_vec(request)
            .map_err(|err| format!("encode authority request: {err}"))?;
        {
            let connection = self
                .connection
                .lock()
                .map_err(|_| "authority connection lock poisoned".to_string())?;
            let sent = connection.send(&body);
            body.fill(0);
            request.zeroize();
            sent.map_err(|err| format!("authority send failed: {err}"))?;
        }
        self.receive(deadline_ns, blocking)
    }

    fn retire(&self, kill_first: bool) {
        if kill_first {
            if let Ok(connection) = self.connection.lock() {
                if connection.peer_alive() {
                    let raw = connection
                        .peer
                        .lock()
                        .ok()
                        .and_then(|guard| guard.as_ref().map(|peer| peer.pidfd.as_raw_fd()));
                    if let Some(raw) = raw {
                        let _ = pidfd_signal(raw, nix::sys::signal::Signal::SIGKILL);
                    }
                }
            }
        }
        if let Ok(mut child) = self.child.lock() {
            if let Some(mut child) = child.take() {
                if kill_first {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }
}

impl Drop for ProofTransport {
    fn drop(&mut self) {
        self.retire(true);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProofStatus {
    Probing,
    Ready,
    Active,
    SessionOpen { token: u64, invalidated: bool },
    Failed,
}

struct ProofEntry {
    binding: AuthorityBinding,
    transport: Arc<ProofTransport>,
    status: ProofStatus,
}

/// Command used to spawn one supervised execution instance. Production uses
/// the same executable with the protected deployment config; tests may point
/// at a helper entry of the test binary.
#[derive(Clone)]
pub struct AuthorityExecutable {
    program: PathBuf,
    fixed_args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
    pass_cli: bool,
}

impl AuthorityExecutable {
    pub fn current_binary() -> Result<Self, String> {
        let program = std::env::current_exe()
            .map_err(|err| format!("current seatloomd executable unavailable: {err}"))?;
        Ok(Self::for_binary(program))
    }

    /// Bind the formal `seatloomd` binary at `program` so the authority
    /// execution instance is spawned through the production CLI entry.
    pub fn for_binary(program: impl Into<PathBuf>) -> Self {
        AuthorityExecutable {
            program: program.into(),
            fixed_args: Vec::new(),
            env: Vec::new(),
            pass_cli: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn helper(
        program: PathBuf,
        fixed_args: Vec<OsString>,
        env: Vec<(OsString, OsString)>,
    ) -> Self {
        AuthorityExecutable {
            program,
            fixed_args,
            env,
            pass_cli: false,
        }
    }
}

struct AuthorityState {
    config_path: PathBuf,
    executable: AuthorityExecutable,
    service_uid: u32,
    pam_service: String,
    account_authority: crate::account_authority::AccountAuthorityClient,
    proofs: Mutex<HashMap<u64, ProofEntry>>,
    secret_deliveries: AtomicUsize,
    pam_starts: AtomicUsize,
    proof_attempts: AtomicUsize,
}

/// Parent-side supervisor and PAM proxy for C-71-B1. One proof is created
/// only when M-5 sends a submission-bound probe after a manual submission.
#[derive(Clone)]
pub struct ManagedAuthorityAuthenticator {
    inner: Arc<AuthorityState>,
}

impl ManagedAuthorityAuthenticator {
    pub fn new(
        config_path: PathBuf,
        executable: AuthorityExecutable,
        config: &DeploymentConfig,
    ) -> Self {
        ManagedAuthorityAuthenticator {
            inner: Arc::new(AuthorityState {
                account_authority: crate::account_authority::AccountAuthorityClient::new(
                    config_path
                        .parent()
                        .unwrap_or_else(|| Path::new("/etc/seatloom"))
                        .join(crate::account_authority::ACCOUNT_DECLARATION_FILE),
                ),
                config_path,
                executable,
                service_uid: config.service_uid,
                pam_service: config.user_pam_service.clone(),
                proofs: Mutex::new(HashMap::new()),
                secret_deliveries: AtomicUsize::new(0),
                pam_starts: AtomicUsize::new(0),
                proof_attempts: AtomicUsize::new(0),
            }),
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.inner.config_path
    }

    /// Open one login attempt with the trusted account-fact endpoint and
    /// receive an opaque single-use ticket bound to it. The ticket creates
    /// nothing; the endpoint consumes it only after the supervised PAM
    /// instance reported authentication success for the same attempt.
    fn begin_login_ticket(&self, attempt_id: u64, account: &str) -> Option<String> {
        match self
            .inner
            .account_authority
            .begin_login(attempt_id, account)
        {
            Ok(Some(ticket)) => Some(ticket),
            Ok(None) => {
                eprintln!("seatloomd: account authority refused a login ticket");
                None
            }
            Err(err) => {
                eprintln!("seatloomd: account authority login ticket unavailable: {err}");
                None
            }
        }
    }

    /// Consume the authority-issued login ticket for the attempt PAM
    /// authenticated and receive the opaque account reference. The login
    /// authority is the only component allowed to create account identity;
    /// failure leaves the login intact without any history fact.
    fn confirm_login_ticket(
        &self,
        attempt_id: u64,
        login_ticket: &str,
    ) -> Option<seatloom_core::auth::LoginAccountFact> {
        let resolved = match self
            .inner
            .account_authority
            .confirm_login(attempt_id, login_ticket)
        {
            Ok(resolved) => resolved,
            Err(err) => {
                eprintln!("seatloomd: account authority login confirmation unavailable: {err}");
                return None;
            }
        };
        let Some((account_ref, display_name, authority_generation)) = resolved else {
            eprintln!("seatloomd: account authority refused login confirmation");
            return None;
        };
        Some(seatloom_core::auth::LoginAccountFact {
            account_ref,
            display_name,
            authority_generation,
        })
    }

    fn cancel_login_ticket(&self, login_ticket: &str) {
        if let Err(err) = self.inner.account_authority.cancel_login(login_ticket) {
            eprintln!("seatloomd: account authority login ticket cancellation failed: {err}");
        }
    }

    /// Number of PAM starts the proven execution instance acknowledged.
    /// Exposed for same-version evidence that a rejected submission performs
    /// zero PAM starts.
    pub fn pam_starts(&self) -> usize {
        self.inner.pam_starts.load(Ordering::SeqCst)
    }

    /// Number of secrets handed to a proven execution instance over the
    /// private channel. A rejected submission must keep this at zero.
    pub fn secret_deliveries(&self) -> usize {
        self.inner.secret_deliveries.load(Ordering::SeqCst)
    }

    /// Number of submission-bound authority proof requests dispatched. Used
    /// as same-version evidence that a rejected formal submission actually
    /// consulted the live authority instead of a local shortcut.
    pub fn proof_attempts(&self) -> usize {
        self.inner.proof_attempts.load(Ordering::SeqCst)
    }

    fn config_matches(&self, binding: &AuthorityBinding) -> bool {
        let Ok(config) = DeploymentConfig::load(&self.inner.config_path) else {
            return false;
        };
        config.generation == binding.config_generation
            && config.user_pam_service == binding.pam_service
            && config.service_uid == self.inner.service_uid
    }

    /// Re-prove that the current config is still the generation this proof was
    /// established for and that the declared immutable runtime view still
    /// matches. Used before challenge issuance and before any secret is
    /// handed to the execution instance.
    fn runtime_view_matches(&self, binding: &AuthorityBinding) -> bool {
        let Ok(config) = DeploymentConfig::load(&self.inner.config_path) else {
            return false;
        };
        config.generation == binding.config_generation
            && config.user_pam_service == binding.pam_service
            && config.service_uid == self.inner.service_uid
            && config
                .user_pam_runtime_view
                .verify_files(config.service_uid, &config.user_pam_service)
                .is_ok()
    }

    fn spawn_transport(&self) -> Result<Arc<ProofTransport>, String> {
        let (parent_end, child_end) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|err| format!("authority socketpair: {err}"))?;
        let child_raw = child_end.as_raw_fd();
        let mut command = Command::new(&self.inner.executable.program);
        command.args(&self.inner.executable.fixed_args);
        if self.inner.executable.pass_cli {
            command
                .arg("--authority-instance")
                .arg("3")
                .arg("--deployment-config")
                .arg(&self.inner.config_path);
        }
        command.env_clear();
        for (key, value) in &self.inner.executable.env {
            command.env(key, value);
        }
        command.stdin(Stdio::null());
        command.stdout(Stdio::null());
        command.stderr(Stdio::inherit());
        // SAFETY: the pre-exec closure only calls async-signal-safe libc
        // descriptor operations.
        unsafe {
            command.pre_exec(move || {
                if nix::libc::dup2(child_raw, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if child_raw != 3 {
                    nix::libc::close(child_raw);
                }
                let flags = nix::libc::fcntl(3, nix::libc::F_GETFD);
                if flags < 0
                    || nix::libc::fcntl(3, nix::libc::F_SETFD, flags & !nix::libc::FD_CLOEXEC) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|err| format!("spawn authority execution instance: {err}"))?;
        drop(child_end);
        let child_pid = child.id();
        let connection =
            match VerifiedSeqPacket::new(parent_end, self.inner.service_uid, Some(child_pid)) {
                Ok(connection) => connection,
                Err(err) => {
                    let mut child = child;
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("authority peer binding: {err}"));
                }
            };
        Ok(Arc::new(ProofTransport {
            connection: Mutex::new(connection),
            child: Mutex::new(Some(child)),
        }))
    }

    fn retire_entry(&self, attempt_id: u64, transport: &Arc<ProofTransport>, kill: bool) {
        let remove = {
            let Ok(mut proofs) = self.inner.proofs.lock() else {
                transport.retire(kill);
                return;
            };
            proofs
                .get(&attempt_id)
                .is_some_and(|entry| Arc::ptr_eq(&entry.transport, transport))
                && proofs.remove(&attempt_id).is_some()
        };
        let _ = remove;
        transport.retire(kill);
    }

    fn fail_entry(&self, attempt_id: u64, transport: &Arc<ProofTransport>) {
        let keep_for_close = {
            let Ok(mut proofs) = self.inner.proofs.lock() else {
                transport.retire(true);
                return;
            };
            match proofs.get_mut(&attempt_id) {
                Some(entry) if Arc::ptr_eq(&entry.transport, transport) => match entry.status {
                    ProofStatus::SessionOpen { token, .. } => {
                        entry.status = ProofStatus::SessionOpen {
                            token,
                            invalidated: true,
                        };
                        true
                    }
                    _ => {
                        proofs.remove(&attempt_id);
                        false
                    }
                },
                _ => false,
            }
        };
        if !keep_for_close {
            transport.retire(true);
        }
    }

    fn bind_match(entry_binding: &AuthorityBinding, request: &AuthRequest) -> bool {
        entry_binding.seat_id == request.seat_id
            && entry_binding.seat_generation == request.seat_generation
            && entry_binding.view_generation == request.view_generation
            && entry_binding.attempt_id == request.attempt_id
            && entry_binding.config_generation == request.config_generation
            && entry_binding.pam_service == request.pam_service
    }

    fn mark_session_open(&self, attempt_id: u64, binding: &AuthorityBinding, token: u64) -> bool {
        let Ok(mut proofs) = self.inner.proofs.lock() else {
            return false;
        };
        let Some(entry) = proofs.get_mut(&attempt_id) else {
            return false;
        };
        if entry.binding != *binding || entry.status != ProofStatus::Active {
            return false;
        }
        entry.status = ProofStatus::SessionOpen {
            token,
            invalidated: false,
        };
        true
    }
}

impl Authenticator for ManagedAuthorityAuthenticator {
    fn start(&self, request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
        let (binding, transport) = {
            let mut proofs = self
                .inner
                .proofs
                .lock()
                .map_err(|_| "authority proofs lock poisoned".to_string())?;
            let Some(entry) = proofs.get_mut(&request.attempt_id) else {
                return Err("no live authority proof for this attempt".to_string());
            };
            if entry.status != ProofStatus::Ready
                || !Self::bind_match(&entry.binding, &request)
                || monotonic_now_ns() >= entry.binding.deadline_monotonic_ns
                || !entry.transport.alive()
            {
                return Err("authority proof is not ready for this attempt".to_string());
            }
            if !self.config_matches(&entry.binding) {
                return Err("authority config generation is no longer current".to_string());
            }
            let binding = entry.binding.clone();
            entry.status = ProofStatus::Active;
            let transport = entry.transport.clone();
            (binding, transport)
        };
        if !self.runtime_view_matches(&binding) {
            self.fail_entry(request.attempt_id, &transport);
            return Err("PAM runtime view is no longer intact".to_string());
        }
        let purpose = request.purpose;
        let account = request.account.clone();
        let login_ticket = if purpose == AuthPurpose::Login {
            self.begin_login_ticket(request.attempt_id, &account)
        } else {
            None
        };
        let secret = request.secret.into_bytes();
        let mut message = InstanceRequest::PamStart {
            binding: binding.clone(),
            account,
            secret,
            purpose,
            login_ticket: login_ticket.clone(),
        };
        self.inner.secret_deliveries.fetch_add(1, Ordering::SeqCst);
        match transport.exchange(&mut message, binding.deadline_monotonic_ns, true) {
            Ok(Some(InstanceResponse::PamStarted)) => {
                self.inner.pam_starts.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(RemotePending {
                    authenticator: self.clone(),
                    transport,
                    binding,
                    attempt_id: request.attempt_id,
                    purpose,
                    login_ticket,
                }))
            }
            Ok(Some(InstanceResponse::Error { message })) => {
                if let Some(ticket) = login_ticket.as_deref() {
                    self.cancel_login_ticket(ticket);
                }
                self.fail_entry(request.attempt_id, &transport);
                Err(message)
            }
            Ok(Some(_)) => {
                if let Some(ticket) = login_ticket.as_deref() {
                    self.cancel_login_ticket(ticket);
                }
                self.fail_entry(request.attempt_id, &transport);
                Err("authority protocol returned an unexpected PAM start reply".to_string())
            }
            Ok(None) => {
                if let Some(ticket) = login_ticket.as_deref() {
                    self.cancel_login_ticket(ticket);
                }
                self.fail_entry(request.attempt_id, &transport);
                Err("authority instance did not answer PAM start in time".to_string())
            }
            Err(err) => {
                if let Some(ticket) = login_ticket.as_deref() {
                    self.cancel_login_ticket(ticket);
                }
                self.fail_entry(request.attempt_id, &transport);
                Err(err)
            }
        }
    }

    fn service_name(&self) -> Option<&str> {
        Some(&self.inner.pam_service)
    }

    fn authority_available(&self) -> bool {
        false
    }

    fn prove_authority(&self, binding: &AuthorityBinding) -> AuthorityProofOutcome {
        self.inner.proof_attempts.fetch_add(1, Ordering::SeqCst);
        if !self.config_matches(binding) {
            return AuthorityProofOutcome::Unavailable(
                "authority binding does not match the current protected config".to_string(),
            );
        }
        if monotonic_now_ns() >= binding.deadline_monotonic_ns {
            return AuthorityProofOutcome::Unavailable("acceptance deadline passed".to_string());
        }
        let mut proofs = match self.inner.proofs.lock() {
            Ok(proofs) => proofs,
            Err(_) => {
                return AuthorityProofOutcome::Unavailable(
                    "authority proofs lock poisoned".to_string(),
                )
            }
        };
        if let Some(entry) = proofs.get_mut(&binding.attempt_id) {
            if entry.binding != *binding {
                entry.status = ProofStatus::Failed;
                let transport = entry.transport.clone();
                proofs.remove(&binding.attempt_id);
                drop(proofs);
                transport.retire(true);
                return AuthorityProofOutcome::Unavailable(
                    "authority binding changed for the same attempt".to_string(),
                );
            }
            return match entry.status {
                ProofStatus::Failed => {
                    AuthorityProofOutcome::Unavailable("authority proof already failed".to_string())
                }
                ProofStatus::Ready | ProofStatus::Active | ProofStatus::SessionOpen { .. } => {
                    if entry.transport.alive()
                        && monotonic_now_ns() < entry.binding.deadline_monotonic_ns
                    {
                        AuthorityProofOutcome::Ready
                    } else {
                        let transport = entry.transport.clone();
                        entry.status = ProofStatus::Failed;
                        proofs.remove(&binding.attempt_id);
                        drop(proofs);
                        transport.retire(true);
                        AuthorityProofOutcome::Unavailable(
                            "authority execution instance is no longer live".to_string(),
                        )
                    }
                }
                ProofStatus::Probing => {
                    let transport = entry.transport.clone();
                    let deadline = entry.binding.deadline_monotonic_ns;
                    drop(proofs);
                    match transport.receive(deadline, false) {
                        Ok(Some(InstanceResponse::Proof {
                            binding: reply,
                            result,
                        })) if reply == *binding => {
                            if result == AuthorityProofResult::Ready
                                && transport.alive()
                                && monotonic_now_ns() < deadline
                            {
                                if let Ok(mut proofs) = self.inner.proofs.lock() {
                                    if let Some(entry) = proofs.get_mut(&binding.attempt_id) {
                                        entry.status = ProofStatus::Ready;
                                        return AuthorityProofOutcome::Ready;
                                    }
                                }
                            }
                            self.fail_entry(binding.attempt_id, &transport);
                            AuthorityProofOutcome::Unavailable(
                                "execution instance returned unavailable".to_string(),
                            )
                        }
                        Ok(Some(InstanceResponse::Proof { .. })) => {
                            self.fail_entry(binding.attempt_id, &transport);
                            AuthorityProofOutcome::Unavailable(
                                "authority proof binding did not match".to_string(),
                            )
                        }
                        Ok(Some(_)) => {
                            self.fail_entry(binding.attempt_id, &transport);
                            AuthorityProofOutcome::Unavailable(
                                "authority protocol returned an unexpected probe reply".to_string(),
                            )
                        }
                        Ok(None) => {
                            if monotonic_now_ns() >= deadline {
                                self.fail_entry(binding.attempt_id, &transport);
                                AuthorityProofOutcome::Unavailable(
                                    "authority probe produced no answer before the deadline"
                                        .to_string(),
                                )
                            } else {
                                AuthorityProofOutcome::Pending
                            }
                        }
                        Err(err) => {
                            self.fail_entry(binding.attempt_id, &transport);
                            AuthorityProofOutcome::Unavailable(err)
                        }
                    }
                }
            };
        }
        drop(proofs);
        let transport = match self.spawn_transport() {
            Ok(transport) => transport,
            Err(err) => return AuthorityProofOutcome::Unavailable(err),
        };
        let mut probe = InstanceRequest::Probe {
            binding: binding.clone(),
        };
        match transport.exchange(&mut probe, binding.deadline_monotonic_ns, false) {
            Ok(Some(InstanceResponse::Proof {
                binding: reply,
                result,
            })) if reply == *binding => {
                if result == AuthorityProofResult::Ready
                    && transport.alive()
                    && monotonic_now_ns() < binding.deadline_monotonic_ns
                {
                    if let Ok(mut proofs) = self.inner.proofs.lock() {
                        proofs.insert(
                            binding.attempt_id,
                            ProofEntry {
                                binding: binding.clone(),
                                transport,
                                status: ProofStatus::Ready,
                            },
                        );
                        return AuthorityProofOutcome::Ready;
                    }
                    transport.retire(true);
                    return AuthorityProofOutcome::Unavailable(
                        "authority proofs lock poisoned".to_string(),
                    );
                }
                transport.retire(true);
                AuthorityProofOutcome::Unavailable(
                    "execution instance returned unavailable".to_string(),
                )
            }
            Ok(Some(InstanceResponse::Proof { .. })) => {
                transport.retire(true);
                AuthorityProofOutcome::Unavailable(
                    "authority proof binding did not match".to_string(),
                )
            }
            Ok(Some(_)) => {
                transport.retire(true);
                AuthorityProofOutcome::Unavailable(
                    "authority protocol returned an unexpected probe reply".to_string(),
                )
            }
            Ok(None) => {
                if let Ok(mut proofs) = self.inner.proofs.lock() {
                    proofs.insert(
                        binding.attempt_id,
                        ProofEntry {
                            binding: binding.clone(),
                            transport,
                            status: ProofStatus::Probing,
                        },
                    );
                    return AuthorityProofOutcome::Pending;
                }
                transport.retire(true);
                AuthorityProofOutcome::Unavailable("authority proofs lock poisoned".to_string())
            }
            Err(err) => {
                transport.retire(true);
                AuthorityProofOutcome::Unavailable(err)
            }
        }
    }

    fn verify_authority(&self, binding: &AuthorityBinding) -> bool {
        let proofs = match self.inner.proofs.lock() {
            Ok(proofs) => proofs,
            Err(_) => return false,
        };
        let Some(entry) = proofs.get(&binding.attempt_id) else {
            return false;
        };
        if entry.binding != *binding {
            return false;
        }
        let live_status = match entry.status {
            ProofStatus::Ready | ProofStatus::Active => true,
            ProofStatus::SessionOpen { invalidated, .. } => !invalidated,
            ProofStatus::Probing | ProofStatus::Failed => false,
        };
        if !live_status
            || monotonic_now_ns() >= entry.binding.deadline_monotonic_ns
            || !entry.transport.alive()
        {
            return false;
        }
        let transport = entry.transport.clone();
        drop(proofs);
        if self.runtime_view_matches(binding) {
            return true;
        }
        self.fail_entry(binding.attempt_id, &transport);
        false
    }

    fn invalidate_authority(&self, attempt_id: u64) {
        let (transport, kill) = {
            let Ok(mut proofs) = self.inner.proofs.lock() else {
                return;
            };
            let Some(entry) = proofs.get_mut(&attempt_id) else {
                return;
            };
            match entry.status {
                ProofStatus::SessionOpen { token, .. } => {
                    entry.status = ProofStatus::SessionOpen {
                        token,
                        invalidated: true,
                    };
                    return;
                }
                _ => {
                    let transport = entry.transport.clone();
                    entry.status = ProofStatus::Failed;
                    proofs.remove(&attempt_id);
                    (transport, true)
                }
            }
        };
        transport.retire(kill);
    }
}

impl ManagedAuthorityAuthenticator {
    fn retire_after_close(&self, attempt_id: u64, transport: &Arc<ProofTransport>, closed: bool) {
        let removed = self.inner.proofs.lock().ok().and_then(|mut proofs| {
            proofs
                .get(&attempt_id)
                .filter(|entry| Arc::ptr_eq(&entry.transport, transport))
                .map(|_| ())
                .and_then(|_| proofs.remove(&attempt_id))
        });
        if removed.is_none() && !closed {
            transport.retire(true);
            return;
        }
        transport.retire(!closed);
    }
}

struct RemotePending {
    authenticator: ManagedAuthorityAuthenticator,
    transport: Arc<ProofTransport>,
    binding: AuthorityBinding,
    attempt_id: u64,
    purpose: AuthPurpose,
    login_ticket: Option<String>,
}

impl RemotePending {
    fn cancel_login_ticket(&self) {
        if let Some(ticket) = self.login_ticket.as_deref() {
            self.authenticator.cancel_login_ticket(ticket);
        }
    }

    fn exchange(&self, mut request: InstanceRequest) -> Result<InstanceResponse, String> {
        self.transport
            .exchange(&mut request, self.binding.deadline_monotonic_ns, true)?
            .ok_or_else(|| "authority instance did not answer before the deadline".to_string())
    }

    fn end(&self, status: i32) -> Option<i32> {
        match self.exchange(InstanceRequest::PamEnd {
            binding: self.binding.clone(),
            status,
        }) {
            Ok(InstanceResponse::Ended { status }) => Some(status),
            _ => None,
        }
    }
}

fn classify_pam_status(status: i32) -> AuthDecision {
    match status {
        PAM_AUTH_ERR
        | PAM_USER_UNKNOWN
        | PAM_MAXTRIES
        | PAM_ACCT_EXPIRED
        | PAM_PERM_DENIED
        | PAM_CRED_INSUFFICIENT => AuthDecision::Denied,
        _ => AuthDecision::Unavailable(format!("pam status {status}")),
    }
}

impl PendingAuthentication for RemotePending {
    fn finish(self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision {
        let (identity, returned_ticket) = match self.exchange(InstanceRequest::PamAuthenticate {
            binding: self.binding.clone(),
        }) {
            Ok(InstanceResponse::AuthOutcome { outcome }) => match outcome {
                AuthWireOutcome::Success {
                    identity,
                    login_ticket,
                } => (identity, login_ticket),
                AuthWireOutcome::Denied => {
                    self.cancel_login_ticket();
                    self.authenticator
                        .fail_entry(self.attempt_id, &self.transport);
                    return AuthDecision::Denied;
                }
                AuthWireOutcome::Unavailable { reason } => {
                    self.cancel_login_ticket();
                    self.authenticator
                        .fail_entry(self.attempt_id, &self.transport);
                    return AuthDecision::Unavailable(reason);
                }
            },
            Ok(_) => {
                self.cancel_login_ticket();
                let _ = self.end(PAM_ABORT);
                self.authenticator
                    .fail_entry(self.attempt_id, &self.transport);
                return AuthDecision::Unavailable(
                    "authority protocol returned an unexpected authentication reply".to_string(),
                );
            }
            Err(err) => {
                self.cancel_login_ticket();
                self.authenticator
                    .fail_entry(self.attempt_id, &self.transport);
                return AuthDecision::Unavailable(err);
            }
        };
        if self.purpose == AuthPurpose::Unlock {
            let mut ended = None;
            let allowed = permit
                .permit(AuthStage::Session, &mut || {
                    ended = self.end(PAM_SUCCESS);
                    if ended.is_some() {
                        0
                    } else {
                        -1
                    }
                })
                .is_some();
            if !allowed {
                self.cancel_login_ticket();
                let _ = self.end(PAM_ABORT);
                self.authenticator
                    .retire_entry(self.attempt_id, &self.transport, true);
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
            if ended.is_none() {
                self.cancel_login_ticket();
                self.authenticator
                    .retire_entry(self.attempt_id, &self.transport, true);
                return AuthDecision::Unavailable(
                    "authority instance ended before the unlock completed".to_string(),
                );
            }
            self.authenticator
                .retire_entry(self.attempt_id, &self.transport, false);
            return AuthDecision::Success {
                identity,
                session: None,
            };
        }
        let mut setcred = -1;
        let permitted = permit.permit(AuthStage::Credentials, &mut || match self.exchange(
            InstanceRequest::PamEstablishCred {
                binding: self.binding.clone(),
            },
        ) {
            Ok(InstanceResponse::Stage { status, .. }) => {
                setcred = status;
                status
            }
            _ => {
                setcred = -1;
                -1
            }
        });
        let setcred = match permitted {
            Some(status) => status,
            None => {
                self.cancel_login_ticket();
                let _ = self.end(PAM_ABORT);
                self.authenticator
                    .retire_entry(self.attempt_id, &self.transport, true);
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
        };
        if setcred != PAM_SUCCESS && setcred != PAM_IGNORE {
            self.cancel_login_ticket();
            let _ = self.end(setcred);
            self.authenticator
                .retire_entry(self.attempt_id, &self.transport, true);
            return classify_pam_status(setcred);
        }
        let mut opened = -1;
        let mut pam_env = Vec::new();
        let mut token = None;
        let permitted = permit.permit(AuthStage::Session, &mut || match self.exchange(
            InstanceRequest::PamOpenSession {
                binding: self.binding.clone(),
            },
        ) {
            Ok(InstanceResponse::Stage {
                status,
                pam_env: env,
                session_token,
            }) => {
                opened = status;
                pam_env = env;
                token = session_token;
                status
            }
            _ => {
                opened = -1;
                -1
            }
        });
        let opened = match permitted {
            Some(status) => status,
            None => {
                self.cancel_login_ticket();
                let _ = self.exchange(InstanceRequest::PamDeleteCred {
                    binding: self.binding.clone(),
                });
                let _ = self.end(PAM_ABORT);
                self.authenticator
                    .retire_entry(self.attempt_id, &self.transport, true);
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
        };
        if opened != PAM_SUCCESS && opened != PAM_IGNORE {
            self.cancel_login_ticket();
            let _ = self.exchange(InstanceRequest::PamDeleteCred {
                binding: self.binding.clone(),
            });
            let _ = self.end(opened);
            self.authenticator
                .retire_entry(self.attempt_id, &self.transport, true);
            return classify_pam_status(opened);
        }
        let Some(token) = token else {
            self.cancel_login_ticket();
            let _ = self.exchange(InstanceRequest::PamDeleteCred {
                binding: self.binding.clone(),
            });
            let _ = self.end(PAM_ABORT);
            self.authenticator
                .retire_entry(self.attempt_id, &self.transport, true);
            return AuthDecision::Unavailable(
                "authority instance did not return the opened session token".to_string(),
            );
        };
        if !self
            .authenticator
            .mark_session_open(self.attempt_id, &self.binding, token)
        {
            self.cancel_login_ticket();
            let _ = self.exchange(InstanceRequest::PamCloseSession { token });
            self.authenticator
                .retire_entry(self.attempt_id, &self.transport, true);
            return AuthDecision::Unavailable(
                "authority proof was no longer current when the session opened".to_string(),
            );
        }
        let authenticator = self.authenticator.clone();
        let transport = self.transport.clone();
        let attempt_id = self.attempt_id;
        let close = move || {
            let mut request = InstanceRequest::PamCloseSession { token };
            let closed = matches!(
                transport.exchange(&mut request, u64::MAX, true),
                Ok(Some(InstanceResponse::Closed { .. }))
            );
            authenticator.retire_after_close(attempt_id, &transport, closed);
        };
        // The authority-issued login ticket is consumed only when the
        // supervised PAM instance returned it with this attempt's successful
        // authentication outcome.
        let account_fact = match (self.login_ticket.as_deref(), returned_ticket.as_deref()) {
            (Some(expected), Some(returned)) if expected == returned => self
                .authenticator
                .confirm_login_ticket(self.attempt_id, returned),
            (Some(_), _) => {
                self.cancel_login_ticket();
                None
            }
            (None, _) => None,
        };
        AuthDecision::Success {
            identity: UserIdentity {
                pam_env,
                account_fact,
                ..identity
            },
            session: Some(seatloom_core::PamSession::remote(Box::new(close))),
        }
    }
}

/// The one fixed session entry accepted for a submission attempt. The
/// accepted descriptor is retained from acceptance until the launcher takes
/// it, so replacing the configured path afterwards cannot change the executed
/// file.
#[derive(Clone, Default)]
pub struct SessionEntryGate {
    accepted: Arc<Mutex<Option<AcceptedSessionEntry>>>,
}

struct AcceptedSessionEntry {
    attempt_id: u64,
    generation: String,
    path: PathBuf,
    entry: VerifiedSessionEntry,
}

impl SessionEntryGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind the first verified entry for an attempt. Re-checks after
    /// acceptance keep the same object and reject a replacement instead of
    /// accepting a new file under the same attempt.
    pub fn bind_attempt(
        &self,
        attempt_id: u64,
        generation: &str,
        path: &Path,
        entry: VerifiedSessionEntry,
    ) -> Result<(), String> {
        let mut guard = self.accepted.lock().expect("session entry gate");
        if let Some(accepted) = guard.as_ref() {
            if accepted.attempt_id == attempt_id {
                if accepted.generation == generation
                    && accepted.path == path
                    && accepted.entry.same_object(&entry)
                {
                    return Ok(());
                }
                *guard = None;
                return Err("fixed session entry changed after acceptance".to_string());
            }
        }
        *guard = Some(AcceptedSessionEntry {
            attempt_id,
            generation: generation.to_string(),
            path: path.to_path_buf(),
            entry,
        });
        Ok(())
    }

    pub fn clear(&self) {
        *self.accepted.lock().expect("session entry gate") = None;
    }

    fn take_for(&self, generation: &str, path: &Path) -> Result<VerifiedSessionEntry, String> {
        let mut guard = self.accepted.lock().expect("session entry gate");
        let Some(accepted) = guard.as_ref() else {
            return Err("no verified session entry was accepted for this launch".to_string());
        };
        if accepted.generation != generation || accepted.path != path {
            return Err("accepted session entry does not match this launch".to_string());
        }
        Ok(guard.take().expect("accepted session entry").entry)
    }
}

/// Production launcher for the managed path. The accepted protected config
/// is re-read at the launch boundary, and the entry executed is the exact
/// descriptor accepted for this attempt rather than a re-opened path.
pub struct ManagedSessionLauncher {
    config_path: PathBuf,
    args: Vec<String>,
    entry_gate: Option<SessionEntryGate>,
    #[cfg(test)]
    after_verify: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl ManagedSessionLauncher {
    pub fn new(config_path: PathBuf, args: Vec<String>) -> Self {
        ManagedSessionLauncher {
            config_path,
            args,
            entry_gate: None,
            #[cfg(test)]
            after_verify: Mutex::new(None),
        }
    }

    pub fn with_entry_gate(
        config_path: PathBuf,
        args: Vec<String>,
        entry_gate: SessionEntryGate,
    ) -> Self {
        ManagedSessionLauncher {
            config_path,
            args,
            entry_gate: Some(entry_gate),
            #[cfg(test)]
            after_verify: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_after_verify_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.after_verify.lock().expect("after verify hook") = Some(Arc::new(hook));
    }
}

impl SessionLauncher for ManagedSessionLauncher {
    fn spawn(&self, request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError> {
        let config = DeploymentConfig::load(&self.config_path).map_err(|err| {
            SessionError::Unavailable(format!("protected deployment config unavailable: {err}"))
        })?;
        if config.generation != request.config_generation
            || config.user_session_entry.to_string_lossy() != request.fixed_entry
        {
            return Err(SessionError::Unavailable(
                "protected session entry changed after acceptance".to_string(),
            ));
        }
        let entry = match &self.entry_gate {
            Some(gate) => gate
                .take_for(&config.generation, &config.user_session_entry)
                .map_err(SessionError::Unavailable)?,
            None => VerifiedSessionEntry::open(&config.user_session_entry, config.service_uid)
                .map_err(|err| SessionError::Unavailable(err.to_string()))?,
        };
        #[cfg(test)]
        if let Some(hook) = self.after_verify.lock().expect("after verify hook").clone() {
            hook();
        }
        let launcher = ProcessSessionLauncher::from_verified_entry(entry, self.args.clone());
        launcher.spawn(request)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use seatloom_core::{PamRuntimeView, RuntimeViewFile};
    use sha2::{Digest, Sha256};

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    pub(crate) fn shared_library() -> Option<PathBuf> {
        [
            "/usr/lib/libpam.so.0",
            "/lib/x86_64-linux-gnu/libpam.so.0",
            "/usr/lib/x86_64-linux-gnu/libpam.so.0",
            "/lib64/libpam.so.0",
            "/usr/lib64/libpam.so.0",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
    }

    /// Build a protected deployment with a real shared-library object for
    /// the declared PAM library, immutable policy/module files and an
    /// executable fixed session entry.
    pub(crate) fn formal_deployment(
        dir: &Path,
    ) -> Option<(DeploymentConfig, PathBuf, PathBuf, PathBuf)> {
        let library = shared_library()?;
        let library_bytes = std::fs::read(&library).expect("library bytes");
        let module = dir.join("pam_fixture.so");
        std::fs::write(&module, b"fixture module").expect("module");
        let policy = dir.join("seatloom");
        let policy_text = format!(
            "auth required {}\naccount required {}\n",
            module.display(),
            module.display()
        );
        std::fs::write(&policy, &policy_text).expect("policy");
        let entry = dir.join("luwe-session");
        std::fs::write(&entry, b"#!/bin/sh\nexit 0\n").expect("entry");
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("entry mode");
        let service_uid = nix::unistd::Uid::effective().as_raw();
        let view = PamRuntimeView {
            library: RuntimeViewFile::new(&library, digest(&library_bytes)),
            service_policy: RuntimeViewFile::new(&policy, digest(policy_text.as_bytes())),
            included_policies: Vec::new(),
            modules: vec![RuntimeViewFile::new(&module, digest(b"fixture module"))],
        };
        let value = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
            "anchor_entry": "session-bootstrap",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "user_session_entry": entry.to_string_lossy(),
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": service_uid,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": serde_json::to_value(&view).expect("view"),
        "greeter_pam_runtime_view": {
            "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0".repeat(64)},
            "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1".repeat(64)},
            "included_policies": [],
            "modules": [{"path": "/usr/lib/security/pam_systemd.so", "sha256": "2".repeat(64)}]
        },
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
            "systemd_version_min": 255,
            "logind_version_min": 255,
            "session_start_timeout_ms": 5000,
            "login_accept_timeout_ms": 3000,
            "take_control_timeout_ms": 1000,
            "avatar_authority": "org.freedesktop.Accounts",
            "avatar_formats": ["png"],
            "avatar_max_bytes": 262144,
            "avatar_max_pixels": 512,
            "release_tier": "managed",
            "seats": [
                {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"}
            ]
        });
        let config = DeploymentConfig::parse(&value.to_string()).expect("deployment config");
        let config_path = dir.join("deployment.json");
        std::fs::write(&config_path, value.to_string()).expect("write config");
        std::fs::set_permissions(
            &config_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o400),
        )
        .expect("mode");
        Some((config, config_path, entry, module))
    }

    pub(crate) fn helper_executable(config_path: &Path) -> AuthorityExecutable {
        AuthorityExecutable::helper(
            std::env::current_exe().expect("test executable"),
            vec![
                "--exact".into(),
                "authority::tests::authority_instance_helper".into(),
                "--ignored".into(),
            ],
            vec![
                ("SEATLOOM_AUTHORITY_INSTANCE_FD".into(), "3".into()),
                (
                    "SEATLOOM_AUTHORITY_CONFIG".into(),
                    config_path.as_os_str().to_os_string(),
                ),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::helper_executable;
    use super::*;
    use seatloom_core::{PamRuntimeView, RuntimeViewFile};
    use sha2::{Digest, Sha256};

    #[test]
    #[ignore]
    fn authority_instance_helper() {
        let Ok(fd) = std::env::var("SEATLOOM_AUTHORITY_INSTANCE_FD") else {
            return;
        };
        let Ok(config) = std::env::var("SEATLOOM_AUTHORITY_CONFIG") else {
            return;
        };
        let fd: RawFd = fd.parse().expect("fd");
        let result = run_authority_instance(fd, Path::new(&config));
        assert!(result.is_ok(), "authority helper failed: {result:?}");
    }

    fn digest_bytes(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn test_runtime_view(dir: &Path, service: &str) -> Option<PamRuntimeView> {
        let library = super::test_support::shared_library()?;
        let library_bytes = std::fs::read(&library).expect("library bytes");
        let module = dir.join("pam_fixture.so");
        std::fs::write(&module, b"fixture module").expect("module");
        let policy = dir.join(service);
        let policy_text = format!(
            "auth required {}\naccount required {}\n",
            module.display(),
            module.display()
        );
        std::fs::write(&policy, &policy_text).expect("policy");
        Some(PamRuntimeView {
            library: RuntimeViewFile::new(&library, digest_bytes(&library_bytes)),
            service_policy: RuntimeViewFile::new(&policy, digest_bytes(policy_text.as_bytes())),
            included_policies: Vec::new(),
            modules: vec![RuntimeViewFile::new(
                &module,
                digest_bytes(b"fixture module"),
            )],
        })
    }

    fn deployment_json(_dir: &Path, view: PamRuntimeView) -> serde_json::Value {
        let service_uid = nix::unistd::Uid::effective().as_raw();
        serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
            "anchor_entry": "session-bootstrap",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "user_session_entry": "/usr/libexec/luwe-session",
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": service_uid,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": serde_json::to_value(&view).expect("view json"),
        "greeter_pam_runtime_view": {
            "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0".repeat(64)},
            "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1".repeat(64)},
            "included_policies": [],
            "modules": [{"path": "/usr/lib/security/pam_systemd.so", "sha256": "2".repeat(64)}]
        },
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
            "systemd_version_min": 255,
            "logind_version_min": 255,
            "session_start_timeout_ms": 5000,
            "login_accept_timeout_ms": 1500,
            "take_control_timeout_ms": 1000,
            "avatar_authority": "org.freedesktop.Accounts",
            "avatar_formats": ["png"],
            "avatar_max_bytes": 262144,
            "avatar_max_pixels": 512,
            "release_tier": "managed",
            "seats": [
                {"logical_seat": "left", "system_seat": "seat0", "card": "/dev/dri/card0"}
            ]
        })
    }

    fn write_deployment(dir: &Path, view: PamRuntimeView) -> (DeploymentConfig, PathBuf) {
        let value = deployment_json(dir, view);
        let config = DeploymentConfig::parse(&value.to_string()).expect("deployment config");
        let path = dir.join("deployment.json");
        std::fs::write(&path, value.to_string()).expect("write config");
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o400))
            .expect("mode");
        (config, path)
    }

    fn make_binding(deadline_ns: u64) -> AuthorityBinding {
        AuthorityBinding {
            seat_id: 1,
            seat_generation: 1,
            view_generation: 1,
            attempt_id: 7,
            config_generation: "gen-1".to_string(),
            pam_service: "seatloom".to_string(),
            deadline_monotonic_ns: deadline_ns,
        }
    }

    fn prove_until_resolved(
        authenticator: &ManagedAuthorityAuthenticator,
        binding: &AuthorityBinding,
    ) -> AuthorityProofOutcome {
        loop {
            match authenticator.prove_authority(binding) {
                AuthorityProofOutcome::Pending => std::thread::sleep(Duration::from_millis(5)),
                outcome => return outcome,
            }
        }
    }

    #[test]
    fn probe_requires_a_live_supervised_instance_after_submission() {
        let dir = tempfile::tempdir().expect("dir");
        let Some(view) = test_runtime_view(dir.path(), "seatloom") else {
            return;
        };
        let (config, config_path) = write_deployment(dir.path(), view);
        let authenticator = ManagedAuthorityAuthenticator::new(
            config_path.clone(),
            helper_executable(&config_path),
            &config,
        );
        let binding = make_binding(monotonic_now_ns() + 5_000_000_000);
        assert_eq!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Ready
        );
        assert!(authenticator.verify_authority(&binding));
        // Wrong binding on the same attempt is a protocol failure and kills
        // the execution instance, never a second signature.
        let mut changed = binding.clone();
        changed.view_generation = 2;
        assert!(matches!(
            authenticator.prove_authority(&changed),
            AuthorityProofOutcome::Unavailable(_)
        ));
        assert!(!authenticator.verify_authority(&binding));
    }

    #[test]
    fn authority_instance_hides_descriptors_from_same_uid_peers() {
        let dir = tempfile::tempdir().expect("dir");
        let Some(view) = test_runtime_view(dir.path(), "seatloom") else {
            return;
        };
        let (config, config_path) = write_deployment(dir.path(), view);
        let authenticator = ManagedAuthorityAuthenticator::new(
            config_path.clone(),
            helper_executable(&config_path),
            &config,
        );
        let binding = make_binding(monotonic_now_ns() + 5_000_000_000);
        assert_eq!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Ready
        );
        let child_pid = {
            let proofs = authenticator.inner.proofs.lock().expect("proofs");
            let entry = proofs.get(&binding.attempt_id).expect("proof");
            let child = entry.transport.child.lock().expect("child");
            child.as_ref().expect("child process").id()
        };
        let fd_dir = format!("/proc/{child_pid}/fd");
        assert!(
            std::fs::read_dir(&fd_dir).is_err(),
            "a same-UID peer must not enumerate the authority instance descriptors"
        );
        assert!(
            std::fs::File::open(format!("{fd_dir}/3")).is_err(),
            "a same-UID peer must not read the authority instance descriptors"
        );
        authenticator.invalidate_authority(binding.attempt_id);
    }

    #[test]
    fn removed_runtime_view_fact_makes_the_same_probe_refuse() {
        let dir = tempfile::tempdir().expect("dir");
        let Some(view) = test_runtime_view(dir.path(), "seatloom") else {
            return;
        };
        let (config, config_path) = write_deployment(dir.path(), view.clone());
        let authenticator = ManagedAuthorityAuthenticator::new(
            config_path.clone(),
            helper_executable(&config_path),
            &config,
        );
        // Remove the declared module so the live execution instance cannot
        // verify the immutable runtime view.
        std::fs::remove_file(dir.path().join("pam_fixture.so")).expect("remove module");
        let binding = make_binding(monotonic_now_ns() + 5_000_000_000);
        assert!(matches!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Unavailable(_)
        ));
        assert_eq!(authenticator.pam_starts(), 0);
        assert_eq!(authenticator.secret_deliveries(), 0);
    }

    #[test]
    fn ready_proof_is_invalidated_by_peer_exit_cancel_and_config_change() {
        let dir = tempfile::tempdir().expect("dir");
        let Some((config, config_path, _entry, _module)) =
            super::test_support::formal_deployment(dir.path())
        else {
            return;
        };
        let authenticator = ManagedAuthorityAuthenticator::new(
            config_path.clone(),
            helper_executable(&config_path),
            &config,
        );
        let binding = make_binding(monotonic_now_ns() + 5_000_000_000);
        assert_eq!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Ready
        );
        let transport = {
            let proofs = authenticator.inner.proofs.lock().expect("proofs");
            proofs
                .get(&binding.attempt_id)
                .expect("proof")
                .transport
                .clone()
        };
        // Peer exit invalidates the proof before any PAM start.
        transport.retire(true);
        assert!(!authenticator.verify_authority(&binding));
        assert_eq!(authenticator.pam_starts(), 0);

        // Cancel removes a fresh ready proof and refuses start with zero PAM.
        assert!(matches!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Unavailable(_)
        ));
        let second_binding = make_binding(monotonic_now_ns() + 5_000_000_000);
        let mut second = second_binding.clone();
        second.attempt_id = 8;
        assert_eq!(
            prove_until_resolved(&authenticator, &second),
            AuthorityProofOutcome::Ready
        );
        assert!(authenticator.verify_authority(&second));
        authenticator.invalidate_authority(second.attempt_id);
        assert!(!authenticator.verify_authority(&second));
        assert_eq!(authenticator.pam_starts(), 0);

        // A config generation change invalidates an otherwise live proof.
        assert_eq!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Ready
        );
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&config_path).expect("config"))
                .expect("json");
        value["generation"] = serde_json::json!("gen-2");
        std::fs::set_permissions(
            &config_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .expect("mode");
        std::fs::write(&config_path, value.to_string()).expect("rewrite config");
        std::fs::set_permissions(
            &config_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o400),
        )
        .expect("mode");
        assert!(!authenticator.verify_authority(&binding));
    }

    fn auth_request(binding: &AuthorityBinding, view_generation: u64) -> AuthRequest {
        AuthRequest {
            account: "alice".to_string(),
            secret: Secret::from_bytes(b"hunter2".to_vec()),
            seat_id: binding.seat_id,
            seat_generation: binding.seat_generation,
            challenge_id: 1,
            challenge_generation: 1,
            purpose: AuthPurpose::Login,
            pam_service: binding.pam_service.clone(),
            view_generation,
            attempt_id: binding.attempt_id,
            config_generation: binding.config_generation.clone(),
        }
    }

    #[test]
    fn start_refuses_a_mismatched_or_dead_proof_and_dispatches_once() {
        let dir = tempfile::tempdir().expect("dir");
        let Some((config, config_path, _entry, _module)) =
            super::test_support::formal_deployment(dir.path())
        else {
            return;
        };
        let authenticator = ManagedAuthorityAuthenticator::new(
            config_path.clone(),
            helper_executable(&config_path),
            &config,
        );
        let binding = make_binding(monotonic_now_ns() + 5_000_000_000);
        assert_eq!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Ready
        );
        // A different View generation must not reuse this attempt's proof.
        let mismatched = auth_request(&binding, binding.view_generation + 1);
        assert!(authenticator.start(mismatched).is_err());
        assert_eq!(authenticator.pam_starts(), 0);
        assert_eq!(authenticator.secret_deliveries(), 0);

        // Losing the peer before the secret arrives refuses PAM start.
        let transport = {
            let proofs = authenticator.inner.proofs.lock().expect("proofs");
            proofs
                .get(&binding.attempt_id)
                .expect("proof")
                .transport
                .clone()
        };
        transport.retire(true);
        assert!(authenticator
            .start(auth_request(&binding, binding.view_generation))
            .is_err());
        assert_eq!(authenticator.pam_starts(), 0);
        assert_eq!(authenticator.secret_deliveries(), 0);
        authenticator.invalidate_authority(binding.attempt_id);

        // A fresh live proof dispatches exactly one PAM start to the same
        // execution instance.
        assert_eq!(
            prove_until_resolved(&authenticator, &binding),
            AuthorityProofOutcome::Ready
        );
        assert!(authenticator
            .start(auth_request(&binding, binding.view_generation))
            .is_ok());
        assert_eq!(authenticator.pam_starts(), 1);
        assert_eq!(authenticator.secret_deliveries(), 1);
        authenticator.invalidate_authority(binding.attempt_id);
    }

    fn verified_session_script(marker: &Path, value: &str) -> String {
        format!(
            "#!/bin/sh\nsleep 30 & child=$!\nprintf '%s\\n' \"$child\" >&3\n\
             printf '%s' '{value}' > '{}'\nread -r credential <&3\n\
             kill \"$child\" 2>/dev/null\n[ \"$credential\" = one-time ]\n",
            marker.display()
        )
    }

    #[test]
    fn pam_open_session_fail_stop_after_privilege_restore_failure() {
        // A privilege-restore failure can leave the execution instance holding
        // euid 0; the PamOpenSession response must then end the loop so the
        // instance does not serve another request.
        assert!(pam_open_session_break_after_response(
            PAM_SESSION_RESTORE_FAILED
        ));
        assert!(!pam_open_session_break_after_response(PAM_SUCCESS));
        assert!(!pam_open_session_break_after_response(PAM_IGNORE));
        assert!(!pam_open_session_break_after_response(4));
        assert!(!pam_open_session_break_after_response(PAM_ABORT));
    }

    #[test]
    fn managed_session_launcher_executes_the_verified_descriptor_after_path_replacement() {
        let dir = tempfile::tempdir().expect("dir");
        let Some((_config, config_path, entry, _module)) =
            test_support::formal_deployment(dir.path())
        else {
            return;
        };
        let verified_marker = dir.path().join("verified.marker");
        let replaced_marker = dir.path().join("replaced.marker");
        std::fs::write(
            &entry,
            verified_session_script(&verified_marker, "verified"),
        )
        .expect("verified entry");
        std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("entry mode");
        let replacement = dir.path().join("replacement.sh");
        std::fs::write(
            &replacement,
            verified_session_script(&replaced_marker, "replaced"),
        )
        .expect("replacement entry");
        std::fs::set_permissions(
            &replacement,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("replacement mode");
        let launcher = ManagedSessionLauncher::new(config_path, Vec::new());
        let entry_for_hook = entry.clone();
        launcher.set_after_verify_hook(move || {
            std::fs::rename(&replacement, &entry_for_hook).expect("atomic replacement");
        });
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        let request = SessionLaunch {
            identity: UserIdentity {
                name: "tester".to_string(),
                uid,
                gid,
                home: std::env::temp_dir(),
                shell: PathBuf::from("/bin/sh"),
                pam_env: Vec::new(),
                account_fact: None,
            },
            seat_id: 1,
            seat_generation: 1,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            pam_service: "seatloom".to_string(),
            session_instance: 1,
            session_control_socket: None,
            config_generation: "gen-1".to_string(),
            fixed_entry: entry.to_string_lossy().into_owned(),
        };
        let mut session = launcher
            .spawn(&request)
            .expect("spawn")
            .finish(&mut |_, _| Ok(b"one-time\n".to_vec()))
            .expect("finish");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match session.try_wait().expect("wait session") {
                Some(status) => {
                    assert!(status.success(), "session status {status:?}");
                    break;
                }
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                None => panic!("session did not exit"),
            }
        }
        assert!(
            verified_marker.exists(),
            "the verified descriptor must be the file executed"
        );
        assert!(
            !replaced_marker.exists(),
            "a replacement at the configured path must not run"
        );
    }
}
