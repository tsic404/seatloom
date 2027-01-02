//! Shell entry served by the domain host.
//!
//! The entry socket only carries the restricted Shell consumer surface
//! (context, bind, projection and shell intents). Every message is checked
//! against the kernel credentials of its real sender and against an explicit
//! `check_input_role` authority. Same-UID alone never admits a request, and
//! the host never signs trusted interaction or lock state itself.

use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::socket::{
    recvmsg, setsockopt, sockopt, ControlMessageOwned, MsgFlags, UnixCredentials,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::domain::{
    ConsumerContext, ConsumerRole, ControlError, ProjectionCursor, ScopeRange,
    ShellIntentAcceptance, ShellRequest,
};
use crate::generation::HostGeneration;
use crate::host::{HostScope, ProcessIdentity};
use crate::runtime::{DomainHostRuntime, ProtocolFocus};
use crate::wire::{peer_process, process_identity_current};

/// Bounded request frame, output queue and per-round work keep one entry peer
/// from starving protocol servicing or growing host memory without limit.
pub const MAX_ENTRY_FRAME_BYTES: usize = 65_536;
pub const MAX_ENTRY_REQUESTS_PER_ROUND: usize = 16;
pub const MAX_ENTRY_REQUESTS_PER_CONNECTION_PER_ROUND: usize = 4;
pub const MAX_ENTRY_CONNECTIONS: usize = 32;
pub const MAX_ENTRY_OUTPUT_BYTES: usize = 128 * 1024;
pub const MAX_ENTRY_WRITE_BYTES_PER_ROUND: usize = 16 * 1024;
pub const ENTRY_INTENT_CONFIRM_TIMEOUT: Duration = Duration::from_millis(750);

pub fn host_entry_socket_path(wayland_socket: &Path) -> PathBuf {
    PathBuf::from(format!("{}.entry", wayland_socket.display()))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostEntryRequest {
    Context,
    Bind,
    Project,
    Subscribe { cursor: Option<ProjectionCursor> },
    Intent { request: ShellRequest },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HostEntryResponse {
    pub ok: bool,
    pub result: Option<Value>,
    pub error: Option<String>,
}

impl HostEntryResponse {
    fn ok(result: Value) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    fn error(error: impl ToString) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(error.to_string()),
        }
    }
}

/// Result of authenticating the current real peer against the supervised
/// Shell role for this login, host generation and attachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellRoleCheck {
    Verified { role_instance: u64 },
    Unauthenticated,
    NotAuthorized,
}

/// Verification seam for `check_input_role`. The formal implementation belongs
/// to the system input-authority surface outside this branch; until it exists
/// production wiring stays fail-closed.
pub trait ShellRoleAuthority {
    fn check_shell_role(
        &self,
        process: &ProcessIdentity,
        scope: &HostScope,
        host_generation: HostGeneration,
    ) -> ShellRoleCheck;
}

/// Production authority while `check_input_role` is not available: no peer is
/// proven to be the supervised Shell, so no entry request takes effect.
pub struct UnavailableShellRoleAuthority;

impl ShellRoleAuthority for UnavailableShellRoleAuthority {
    fn check_shell_role(
        &self,
        _process: &ProcessIdentity,
        _scope: &HostScope,
        _host_generation: HostGeneration,
    ) -> ShellRoleCheck {
        ShellRoleCheck::Unauthenticated
    }
}

/// Result of checking the current protocol focus against each endpoint's
/// terminal confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolFocusConfirmation {
    pub focus: ProtocolFocus,
    pub wayland_confirmed: bool,
    pub x11_confirmed: bool,
    pub failed: bool,
}

pub enum EntryOutcome {
    Reply(HostEntryResponse),
    PendingIntent {
        context: ConsumerContext,
        request: ShellRequest,
        expected_focus: ProtocolFocus,
    },
}

#[derive(Clone, Debug)]
pub struct EntrySession {
    connection: u64,
    role_instance: Option<u64>,
    context: Option<ConsumerContext>,
}

impl EntrySession {
    pub fn new(connection: u64, role_instance: Option<u64>, _scope: &HostScope) -> Self {
        Self {
            connection,
            role_instance,
            context: None,
        }
    }

    pub fn role_instance(&self) -> Option<u64> {
        self.role_instance
    }

    pub fn connection(&self) -> u64 {
        self.connection
    }

    /// Bind the connection to the first verified role instance. A replaced
    /// role instance on the same peer no longer matches this connection.
    fn verify_role_instance(&mut self, role_instance: u64) -> bool {
        match self.role_instance {
            Some(existing) => existing == role_instance,
            None => {
                self.role_instance = Some(role_instance);
                true
            }
        }
    }

    fn require_context(&self) -> Result<ConsumerContext, ControlError> {
        self.context.ok_or(ControlError::NotAuthorized)
    }

    pub fn handle_entry_request(
        &mut self,
        runtime: &mut DomainHostRuntime,
        request: HostEntryRequest,
    ) -> EntryOutcome {
        match request {
            HostEntryRequest::Context => match runtime.issue_consumer_context(
                ConsumerRole::Shell,
                self.connection,
                ScopeRange::domain_wide(),
            ) {
                Ok(context) => {
                    self.context = Some(context);
                    EntryOutcome::Reply(match serde_json::to_value(context) {
                        Ok(value) => HostEntryResponse::ok(value),
                        Err(error) => HostEntryResponse::error(error),
                    })
                }
                Err(error) => EntryOutcome::Reply(HostEntryResponse::error(error)),
            },
            HostEntryRequest::Bind => EntryOutcome::Reply(
                match self
                    .require_context()
                    .and_then(|context| runtime.bind_consumer(&context))
                {
                    Ok(()) => HostEntryResponse::ok(json!({})),
                    Err(error) => HostEntryResponse::error(error),
                },
            ),
            HostEntryRequest::Project => EntryOutcome::Reply(
                match self
                    .require_context()
                    .and_then(|context| runtime.project_windows(&context))
                {
                    Ok(snapshot) => match serde_json::to_value(snapshot) {
                        Ok(value) => HostEntryResponse::ok(value),
                        Err(error) => HostEntryResponse::error(error),
                    },
                    Err(error) => HostEntryResponse::error(error),
                },
            ),
            HostEntryRequest::Subscribe { cursor } => EntryOutcome::Reply(
                match self
                    .require_context()
                    .and_then(|context| runtime.subscribe_projection(&context, cursor))
                {
                    Ok(update) => match serde_json::to_value(update) {
                        Ok(value) => HostEntryResponse::ok(value),
                        Err(error) => HostEntryResponse::error(error),
                    },
                    Err(error) => HostEntryResponse::error(error),
                },
            ),
            HostEntryRequest::Intent { request } => {
                let context = match self.require_context() {
                    Ok(context) => context,
                    Err(error) => return EntryOutcome::Reply(HostEntryResponse::error(error)),
                };
                match runtime.submit_shell_intent_entry(&context, &request) {
                    Ok(ShellIntentAcceptance::Pending(_)) => EntryOutcome::PendingIntent {
                        context,
                        request,
                        expected_focus: runtime.desired_protocol_focus(),
                    },
                    Ok(ShellIntentAcceptance::Settled(receipt)) => {
                        EntryOutcome::Reply(match serde_json::to_value(receipt) {
                            Ok(value) => HostEntryResponse::ok(value),
                            Err(error) => HostEntryResponse::error(error),
                        })
                    }
                    Err(error) => EntryOutcome::Reply(HostEntryResponse::error(error)),
                }
            }
        }
    }
}

struct PendingIntent {
    context: ConsumerContext,
    request: ShellRequest,
    expected_focus: ProtocolFocus,
    deadline: Instant,
}

struct EntryConnection {
    stream: UnixStream,
    peer: ProcessIdentity,
    session: EntrySession,
    input: Vec<u8>,
    output: Vec<u8>,
    pending: Option<PendingIntent>,
    close_after_flush: bool,
    round_write_bytes: usize,
}

pub struct EntryServer {
    connections: Vec<EntryConnection>,
    next_connection: u64,
}

impl Default for EntryServer {
    fn default() -> Self {
        Self::new()
    }
}

impl EntryServer {
    pub fn new() -> Self {
        Self {
            connections: Vec::new(),
            next_connection: 1,
        }
    }

    pub fn poll(
        &mut self,
        listener: &UnixListener,
        runtime: &mut DomainHostRuntime,
        authority: &dyn ShellRoleAuthority,
        scope: &HostScope,
        host_generation: HostGeneration,
    ) -> io::Result<()> {
        for connection in &mut self.connections {
            connection.round_write_bytes = 0;
        }
        let mut accepted = 0;
        loop {
            if accepted >= MAX_ENTRY_CONNECTIONS {
                break;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted += 1;
                    if self.connections.len() >= MAX_ENTRY_CONNECTIONS {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    let Some(peer) = peer_process(&stream) else {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    };
                    if peer.uid != scope.uid || !process_identity_current(&peer) {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    if setsockopt(&stream, sockopt::PassCred, &true).is_err()
                        || stream.set_nonblocking(true).is_err()
                    {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    let connection_id = self.next_connection;
                    self.next_connection = self.next_connection.wrapping_add(1).max(1);
                    self.connections.push(EntryConnection {
                        stream,
                        peer,
                        session: EntrySession::new(connection_id, None, scope),
                        input: Vec::new(),
                        output: Vec::new(),
                        pending: None,
                        close_after_flush: false,
                        round_write_bytes: 0,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }

        let dead: Vec<usize> = self
            .connections
            .iter()
            .enumerate()
            .filter(|(_, connection)| !process_identity_current(&connection.peer))
            .map(|(index, _)| index)
            .collect();
        for index in dead.into_iter().rev() {
            self.remove_connection(index, runtime);
        }

        let mut budget = MAX_ENTRY_REQUESTS_PER_ROUND;
        let mut index = 0;
        while index < self.connections.len() {
            if self.connections[index].pending.is_some() {
                if self.flush_connection(index, runtime) {
                    index += 1;
                }
                continue;
            }

            let mut dropped = false;
            let mut read_total = 0usize;
            while read_total < MAX_ENTRY_FRAME_BYTES
                && self.connections[index].input.len() <= MAX_ENTRY_FRAME_BYTES
            {
                match receive_entry_chunk(&self.connections[index].stream) {
                    Ok(None) => {
                        dropped = true;
                        break;
                    }
                    Ok(Some((chunk, credentials))) => {
                        let Some(credentials) = credentials else {
                            dropped = true;
                            break;
                        };
                        let peer = self.connections[index].peer;
                        if !credentials_match(&peer, &credentials) {
                            dropped = true;
                            break;
                        }
                        read_total += chunk.len();
                        self.connections[index].input.extend_from_slice(&chunk);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        dropped = true;
                        break;
                    }
                }
            }
            if dropped {
                self.remove_connection(index, runtime);
                continue;
            }
            if self.connections[index].input.len() > MAX_ENTRY_FRAME_BYTES * 2 {
                self.remove_connection(index, runtime);
                continue;
            }

            let mut request_count = 0;
            while request_count < MAX_ENTRY_REQUESTS_PER_CONNECTION_PER_ROUND && budget > 0 {
                let newline = self.connections[index]
                    .input
                    .iter()
                    .position(|byte| *byte == b'\n');
                let Some(position) = newline else {
                    if self.connections[index].input.len() > MAX_ENTRY_FRAME_BYTES {
                        self.remove_connection(index, runtime);
                        dropped = true;
                    }
                    break;
                };
                if position > MAX_ENTRY_FRAME_BYTES {
                    self.remove_connection(index, runtime);
                    dropped = true;
                    break;
                }
                budget -= 1;
                request_count += 1;
                let line: Vec<u8> = self.connections[index].input.drain(..=position).collect();
                let text = String::from_utf8_lossy(&line);
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let peer = self.connections[index].peer;
                let role_check = authority.check_shell_role(&peer, scope, host_generation);
                let verified = match role_check {
                    ShellRoleCheck::Verified { role_instance } => self.connections[index]
                        .session
                        .verify_role_instance(role_instance),
                    ShellRoleCheck::Unauthenticated | ShellRoleCheck::NotAuthorized => false,
                };
                if !verified {
                    let message = match role_check {
                        ShellRoleCheck::Unauthenticated => "unauthenticated",
                        _ => "not_authorized",
                    };
                    self.deny_connection(index, runtime, message);
                    dropped = true;
                    break;
                }

                let request = match serde_json::from_str::<HostEntryRequest>(trimmed) {
                    Ok(request) => request,
                    Err(error) => {
                        if !queue_response(
                            &mut self.connections[index],
                            &HostEntryResponse::error(error),
                        ) {
                            self.remove_connection(index, runtime);
                            dropped = true;
                            break;
                        }
                        continue;
                    }
                };
                let outcome = self.connections[index]
                    .session
                    .handle_entry_request(runtime, request);
                match outcome {
                    EntryOutcome::Reply(response) => {
                        if !queue_response(&mut self.connections[index], &response) {
                            self.remove_connection(index, runtime);
                            dropped = true;
                            break;
                        }
                    }
                    EntryOutcome::PendingIntent {
                        context,
                        request,
                        expected_focus,
                    } => {
                        self.connections[index].pending = Some(PendingIntent {
                            context,
                            request,
                            expected_focus,
                            deadline: Instant::now() + ENTRY_INTENT_CONFIRM_TIMEOUT,
                        });
                        break;
                    }
                }
                if self.connections[index].pending.is_some() {
                    break;
                }
            }
            if dropped {
                continue;
            }
            if !self.flush_connection(index, runtime) {
                continue;
            }
            index += 1;
        }

        let mut index = 0;
        while index < self.connections.len() {
            if self.flush_connection(index, runtime) {
                index += 1;
            }
        }
        Ok(())
    }

    pub fn settle(
        &mut self,
        runtime: &mut DomainHostRuntime,
        confirmation: ProtocolFocusConfirmation,
    ) {
        let now = Instant::now();
        let mut index = 0;
        while index < self.connections.len() {
            let decision = self.connections[index]
                .pending
                .as_ref()
                .and_then(|pending| {
                    decide_pending(pending.expected_focus, pending.deadline, confirmation, now)
                });
            if let Some(confirmed) = decision {
                let pending = self.connections[index]
                    .pending
                    .take()
                    .expect("pending intent exists");
                let response = match runtime.settle_shell_intent(
                    &pending.context,
                    &pending.request,
                    confirmed,
                ) {
                    Ok(receipt) => {
                        HostEntryResponse::ok(serde_json::to_value(receipt).unwrap_or(Value::Null))
                    }
                    Err(error) => HostEntryResponse::error(error),
                };
                if !queue_response(&mut self.connections[index], &response) {
                    self.remove_connection(index, runtime);
                    continue;
                }
            }
            if self.flush_connection(index, runtime) {
                index += 1;
            }
        }
    }

    fn deny_connection(&mut self, index: usize, runtime: &mut DomainHostRuntime, message: &str) {
        let queued = queue_response(
            &mut self.connections[index],
            &HostEntryResponse::error(message),
        );
        self.connections[index].close_after_flush = true;
        let alive = if queued {
            self.flush_connection(index, runtime)
        } else {
            self.remove_connection(index, runtime);
            false
        };
        if alive {
            self.remove_connection(index, runtime);
        }
    }

    fn remove_connection(&mut self, index: usize, runtime: &mut DomainHostRuntime) {
        let connection = self.connections.remove(index);
        let connection_id = connection.session.connection();
        if let Some(pending) = connection.pending {
            let _ = runtime.settle_shell_intent(&pending.context, &pending.request, false);
        }
        runtime.unbind_consumer(connection_id);
    }

    fn flush_connection(&mut self, index: usize, runtime: &mut DomainHostRuntime) -> bool {
        let remaining = MAX_ENTRY_WRITE_BYTES_PER_ROUND
            .saturating_sub(self.connections[index].round_write_bytes);
        let mut written = 0usize;
        while written < remaining && !self.connections[index].output.is_empty() {
            let limit = self.connections[index]
                .output
                .len()
                .min(remaining - written);
            let result = {
                let connection = &mut self.connections[index];
                connection.stream.write(&connection.output[..limit])
            };
            match result {
                Ok(0) => {
                    self.remove_connection(index, runtime);
                    return false;
                }
                Ok(count) => {
                    written += count;
                    self.connections[index].round_write_bytes = self.connections[index]
                        .round_write_bytes
                        .saturating_add(count);
                    self.connections[index].output.drain(..count);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.remove_connection(index, runtime);
                    return false;
                }
            }
        }
        if self.connections[index].close_after_flush && self.connections[index].output.is_empty() {
            self.remove_connection(index, runtime);
            return false;
        }
        true
    }

    pub fn close_all(&mut self) {
        self.connections.clear();
    }
}

fn queue_response(connection: &mut EntryConnection, response: &HostEntryResponse) -> bool {
    let Ok(payload) = serde_json::to_string(response) else {
        return true;
    };
    if connection.output.len() + payload.len() + 1 > MAX_ENTRY_OUTPUT_BYTES {
        return false;
    }
    connection.output.extend_from_slice(payload.as_bytes());
    connection.output.push(b'\n');
    true
}

fn receive_entry_chunk(
    stream: &UnixStream,
) -> io::Result<Option<(Vec<u8>, Option<UnixCredentials>)>> {
    let mut buffer = [0u8; 4096];
    let mut cmsg_buf = Vec::with_capacity(nix::sys::socket::cmsg_space::<UnixCredentials>());
    let (count, credentials) = {
        let mut iov = [std::io::IoSliceMut::new(&mut buffer)];
        let message = recvmsg::<()>(
            stream.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_DONTWAIT,
        )
        .map_err(|error| match error {
            Errno::EAGAIN => io::Error::from(io::ErrorKind::WouldBlock),
            Errno::EINTR => io::Error::from(io::ErrorKind::Interrupted),
            other => io::Error::from_raw_os_error(other as i32),
        })?;
        let mut credentials = None;
        for cmsg in message
            .cmsgs()
            .map_err(|error| io::Error::from_raw_os_error(error as i32))?
        {
            if let ControlMessageOwned::ScmCredentials(value) = cmsg {
                credentials = Some(value);
            }
        }
        (message.bytes, credentials)
    };
    if count == 0 {
        return Ok(None);
    }
    Ok(Some((buffer[..count].to_vec(), credentials)))
}

fn credentials_match(peer: &ProcessIdentity, credentials: &UnixCredentials) -> bool {
    credentials.pid() as u32 == peer.pid
        && credentials.uid() == peer.uid
        && process_identity_current(peer)
}

fn decide_pending(
    expected_focus: ProtocolFocus,
    deadline: Instant,
    confirmation: ProtocolFocusConfirmation,
    now: Instant,
) -> Option<bool> {
    if now >= deadline || confirmation.failed || expected_focus != confirmation.focus {
        Some(false)
    } else if confirmation.wayland_confirmed && confirmation.x11_confirmed {
        Some(true)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        Authority, IntentId, IntentReceipt, IntentStatus, RejectReason, ShellIntent,
    };
    use crate::generation::{EndpointRef, HostGeneration, LaunchId};
    use crate::geometry::Rect;
    use crate::host::{HostScope, ProcessIdentity};
    use crate::wire::WaylandWindowObservation;
    use std::io::{BufRead, Read};

    fn scope() -> HostScope {
        HostScope {
            login_instance: 1,
            login_generation: 1,
            domain: 11,
            seat: 1,
            uid: 1000,
        }
    }

    fn runtime_with_window() -> (
        DomainHostRuntime,
        HostScope,
        crate::domain::WindowId,
        ProcessIdentity,
    ) {
        let scope = scope();
        let mut runtime = DomainHostRuntime::new(
            11,
            HostGeneration::from_bytes([5; 16]).unwrap(),
            &scope,
            Rect::new(0, 0, 1024, 768),
        )
        .unwrap();
        let observation = WaylandWindowObservation {
            launch_id: LaunchId::from_bytes([1; 16]).unwrap(),
            endpoint: EndpointRef::from_bytes([2; 16]).unwrap(),
            owner: ProcessIdentity {
                pid: 100,
                start_time: 1,
                uid: 1000,
                supervised_instance: 1,
            },
            window: 7,
            view: 1,
            revision: 1,
            width: 80,
            height: 60,
            content_revision: 1,
            content_digest: 7,
        };
        let window = runtime.apply_wayland_observation(&observation).unwrap();
        (runtime, scope, window, observation.owner)
    }

    fn activation_request(
        runtime: &DomainHostRuntime,
        window: crate::domain::WindowId,
    ) -> ShellRequest {
        let token = runtime.desktop().interaction_token(1).unwrap();
        ShellRequest {
            id: IntentId(1),
            expected_scene_revision: runtime.desktop().scene_revision(),
            interaction: token,
            intent: ShellIntent::ActivateWindow { window },
        }
    }

    #[test]
    fn dispatch_failure_or_readback_mismatch_never_confirms_pending_intent() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(1);
        let expected = ProtocolFocus {
            wayland_window: Some(1),
            x11_window: Some(2),
        };
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: expected,
                    wayland_confirmed: true,
                    x11_confirmed: true,
                    failed: true,
                },
                now,
            ),
            Some(false)
        );
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: expected,
                    wayland_confirmed: true,
                    x11_confirmed: false,
                    failed: false,
                },
                now,
            ),
            None
        );
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: expected,
                    wayland_confirmed: true,
                    x11_confirmed: true,
                    failed: false,
                },
                now,
            ),
            Some(true)
        );
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: ProtocolFocus::default(),
                    wayland_confirmed: true,
                    x11_confirmed: true,
                    failed: false,
                },
                now,
            ),
            Some(false)
        );
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: expected,
                    wayland_confirmed: false,
                    x11_confirmed: true,
                    failed: false,
                },
                deadline,
            ),
            Some(false)
        );
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: expected,
                    wayland_confirmed: true,
                    x11_confirmed: true,
                    failed: false,
                },
                deadline,
            ),
            Some(false),
            "dual confirmation at the deadline must still settle as unconfirmed"
        );
        assert_eq!(
            decide_pending(
                expected,
                deadline,
                ProtocolFocusConfirmation {
                    focus: expected,
                    wayland_confirmed: true,
                    x11_confirmed: true,
                    failed: false,
                },
                deadline - Duration::from_millis(1),
            ),
            Some(true),
            "dual confirmation before the deadline must still succeed"
        );
    }

    #[test]
    fn failed_confirmation_reports_effect_unconfirmed_and_replay_stays_rejected() {
        let (mut runtime, scope, window, peer) = runtime_with_window();
        let request = activation_request(&runtime, window);
        runtime.install_verified_interaction_for_test(request.interaction);
        let mut shell = EntrySession::new(9, Some(1), &scope);
        assert!(matches!(
            shell.handle_entry_request(&mut runtime, HostEntryRequest::Context),
            EntryOutcome::Reply(ref response) if response.ok
        ));
        assert!(matches!(
            shell.handle_entry_request(&mut runtime, HostEntryRequest::Bind),
            EntryOutcome::Reply(ref response) if response.ok
        ));
        let context = shell.require_context().unwrap();
        let (pending_context, pending_request, expected_focus) = match shell.handle_entry_request(
            &mut runtime,
            HostEntryRequest::Intent {
                request: request.clone(),
            },
        ) {
            EntryOutcome::PendingIntent {
                context,
                request,
                expected_focus,
            } => (context, request, expected_focus),
            _ => panic!("applied intent must wait for protocol confirmation"),
        };
        let (client, server) = UnixStream::pair().unwrap();
        let mut entry_server = EntryServer::new();
        entry_server.connections.push(EntryConnection {
            stream: server,
            peer,
            session: shell,
            input: Vec::new(),
            output: Vec::new(),
            pending: Some(PendingIntent {
                context: pending_context,
                request: pending_request,
                expected_focus,
                deadline: Instant::now() + Duration::from_secs(1),
            }),
            close_after_flush: false,
            round_write_bytes: 0,
        });
        entry_server.settle(
            &mut runtime,
            ProtocolFocusConfirmation {
                focus: expected_focus,
                wayland_confirmed: true,
                x11_confirmed: true,
                failed: true,
            },
        );
        let mut reader = std::io::BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response: HostEntryResponse = serde_json::from_str(line.trim()).unwrap();
        assert!(response.ok, "settled intent must still return a receipt");
        let receipt: IntentReceipt = serde_json::from_value(response.result.unwrap()).unwrap();
        assert_eq!(
            receipt.status,
            IntentStatus::Rejected(RejectReason::EffectUnconfirmed)
        );
        let replay = runtime
            .submit_shell_intent_entry(&context, &request)
            .unwrap();
        match replay {
            ShellIntentAcceptance::Settled(replayed) => {
                assert_eq!(replayed, receipt);
            }
            _ => panic!("settled receipt replay must not re-enter pending"),
        }
    }

    #[test]
    fn late_dual_confirmation_is_rejected_once_and_replay_cannot_rewrite_receipt() {
        let (mut runtime, scope, window, peer) = runtime_with_window();
        let request = activation_request(&runtime, window);
        runtime.install_verified_interaction_for_test(request.interaction);
        let mut shell = EntrySession::new(9, Some(1), &scope);
        let _ = shell.handle_entry_request(&mut runtime, HostEntryRequest::Context);
        let _ = shell.handle_entry_request(&mut runtime, HostEntryRequest::Bind);
        let context = shell.require_context().unwrap();
        let (pending_context, pending_request, expected_focus) = match shell.handle_entry_request(
            &mut runtime,
            HostEntryRequest::Intent {
                request: request.clone(),
            },
        ) {
            EntryOutcome::PendingIntent {
                context,
                request,
                expected_focus,
            } => (context, request, expected_focus),
            _ => panic!("applied intent must wait for protocol confirmation"),
        };
        let (client, server) = UnixStream::pair().unwrap();
        let mut entry_server = EntryServer::new();
        entry_server.connections.push(EntryConnection {
            stream: server,
            peer,
            session: shell,
            input: Vec::new(),
            output: Vec::new(),
            pending: Some(PendingIntent {
                context: pending_context,
                request: pending_request,
                expected_focus,
                deadline: Instant::now() - Duration::from_millis(1),
            }),
            close_after_flush: false,
            round_write_bytes: 0,
        });
        let late_confirmation = ProtocolFocusConfirmation {
            focus: expected_focus,
            wayland_confirmed: true,
            x11_confirmed: true,
            failed: false,
        };
        entry_server.settle(&mut runtime, late_confirmation);
        let mut reader = std::io::BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response: HostEntryResponse = serde_json::from_str(line.trim()).unwrap();
        let receipt: IntentReceipt = serde_json::from_value(response.result.unwrap()).unwrap();
        assert_eq!(
            receipt.status,
            IntentStatus::Rejected(RejectReason::EffectUnconfirmed)
        );

        entry_server.settle(&mut runtime, late_confirmation);
        let replay = runtime
            .submit_shell_intent_entry(&context, &request)
            .unwrap();
        match replay {
            ShellIntentAcceptance::Settled(replayed) => assert_eq!(replayed, receipt),
            _ => panic!("late confirmation must not re-enter pending"),
        }
    }

    #[test]
    fn successful_replay_returns_original_receipt_after_focus_changes() {
        let (mut runtime, scope, window, peer) = runtime_with_window();
        let request = activation_request(&runtime, window);
        runtime.install_verified_interaction_for_test(request.interaction);
        let mut shell = EntrySession::new(9, Some(1), &scope);
        let _ = shell.handle_entry_request(&mut runtime, HostEntryRequest::Context);
        let _ = shell.handle_entry_request(&mut runtime, HostEntryRequest::Bind);
        let context = shell.require_context().unwrap();
        let (pending_context, pending_request, expected_focus) = match shell.handle_entry_request(
            &mut runtime,
            HostEntryRequest::Intent {
                request: request.clone(),
            },
        ) {
            EntryOutcome::PendingIntent {
                context,
                request,
                expected_focus,
            } => (context, request, expected_focus),
            _ => panic!("applied intent must wait for protocol confirmation"),
        };
        let (client, server) = UnixStream::pair().unwrap();
        let mut entry_server = EntryServer::new();
        entry_server.connections.push(EntryConnection {
            stream: server,
            peer,
            session: shell,
            input: Vec::new(),
            output: Vec::new(),
            pending: Some(PendingIntent {
                context: pending_context,
                request: pending_request,
                expected_focus,
                deadline: Instant::now() + Duration::from_secs(1),
            }),
            close_after_flush: false,
            round_write_bytes: 0,
        });
        entry_server.settle(
            &mut runtime,
            ProtocolFocusConfirmation {
                focus: expected_focus,
                wayland_confirmed: true,
                x11_confirmed: true,
                failed: false,
            },
        );
        let mut reader = std::io::BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let response: HostEntryResponse = serde_json::from_str(line.trim()).unwrap();
        let receipt: IntentReceipt = serde_json::from_value(response.result.unwrap()).unwrap();
        assert_eq!(receipt.status, IntentStatus::Applied);

        runtime
            .desktop_mut()
            .set_keyboard_focus(None, Authority::TrustedHost)
            .unwrap();
        assert_eq!(runtime.desktop().keyboard_focus(), None);
        let replay = runtime
            .submit_shell_intent_entry(&context, &request)
            .unwrap();
        match replay {
            ShellIntentAcceptance::Settled(replayed) => assert_eq!(replayed, receipt),
            _ => panic!("settled receipt replay must not re-enter pending"),
        }
        assert_eq!(runtime.desktop().keyboard_focus(), None);
    }

    #[test]
    fn entry_intent_without_verified_interaction_has_no_execution_qualification() {
        let (mut runtime, scope, window, _peer) = runtime_with_window();
        let request = activation_request(&runtime, window);
        let mut shell = EntrySession::new(9, Some(1), &scope);
        let _ = shell.handle_entry_request(&mut runtime, HostEntryRequest::Context);
        let _ = shell.handle_entry_request(&mut runtime, HostEntryRequest::Bind);
        let response = match shell.handle_entry_request(
            &mut runtime,
            HostEntryRequest::Intent {
                request: request.clone(),
            },
        ) {
            EntryOutcome::Reply(response) => response,
            _ => panic!("unverified entry intent must be rejected, never pending"),
        };
        assert!(!response.ok);
        assert_eq!(runtime.desktop().keyboard_focus(), None);
        assert!(runtime
            .submit_shell_intent_entry(&shell.require_context().unwrap(), &request,)
            .is_err());
    }

    #[test]
    fn replaced_role_instance_is_denied_on_existing_connection() {
        let scope = scope();
        let mut session = EntrySession::new(3, None, &scope);
        assert!(session.verify_role_instance(4));
        assert_eq!(session.role_instance(), Some(4));
        assert!(session.verify_role_instance(4));
        assert!(!session.verify_role_instance(5));
        assert_eq!(session.role_instance(), Some(4));
    }

    fn drain_nonblocking(stream: &UnixStream) -> Vec<u8> {
        let mut collected = Vec::new();
        let mut buffer = [0u8; 4096];
        let mut reader = stream;
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => collected.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => panic!("entry test read failed: {error}"),
            }
        }
        collected
    }

    #[test]
    fn poll_and_settle_share_one_per_connection_write_budget() {
        let (mut runtime, scope, _window, _window_owner) = runtime_with_window();
        let listener_path = std::env::temp_dir().join(format!(
            "seatloom-entry-budget-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = UnixListener::bind(&listener_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let (slow_client, slow_server) = UnixStream::pair().unwrap();
        slow_client.set_nonblocking(true).unwrap();
        slow_server.set_nonblocking(true).unwrap();
        let (other_client, other_server) = UnixStream::pair().unwrap();
        other_client.set_nonblocking(true).unwrap();
        other_server.set_nonblocking(true).unwrap();
        let peer = peer_process(&slow_server).expect("entry connection peer identity");

        let slow_output = MAX_ENTRY_WRITE_BYTES_PER_ROUND * 3 + 128;
        let other_output = vec![b'o'; 512];
        let mut entry_server = EntryServer::new();
        entry_server.connections.push(EntryConnection {
            stream: slow_server,
            peer,
            session: EntrySession::new(1, Some(1), &scope),
            input: Vec::new(),
            output: vec![b's'; slow_output],
            pending: None,
            close_after_flush: false,
            round_write_bytes: 0,
        });
        entry_server.connections.push(EntryConnection {
            stream: other_server,
            peer,
            session: EntrySession::new(2, Some(1), &scope),
            input: Vec::new(),
            output: other_output.clone(),
            pending: None,
            close_after_flush: false,
            round_write_bytes: 0,
        });

        entry_server
            .poll(
                &listener,
                &mut runtime,
                &UnavailableShellRoleAuthority,
                &scope,
                HostGeneration::from_bytes([5; 16]).unwrap(),
            )
            .unwrap();
        entry_server.settle(
            &mut runtime,
            ProtocolFocusConfirmation {
                focus: ProtocolFocus::default(),
                wayland_confirmed: false,
                x11_confirmed: false,
                failed: false,
            },
        );

        let slow_written = drain_nonblocking(&slow_client);
        let other_written = drain_nonblocking(&other_client);
        assert!(
            slow_written.len() <= MAX_ENTRY_WRITE_BYTES_PER_ROUND,
            "poll plus settle wrote {} bytes to one connection, over the {} byte budget",
            slow_written.len(),
            MAX_ENTRY_WRITE_BYTES_PER_ROUND
        );
        assert!(!slow_written.is_empty());
        assert_eq!(
            entry_server.connections[0].output.len(),
            slow_output - slow_written.len(),
            "unwritten bytes must stay queued"
        );
        assert!(!entry_server.connections[0].output.is_empty());
        assert_eq!(other_written, other_output);
        assert!(entry_server.connections[1].output.is_empty());

        drop(listener);
        let _ = std::fs::remove_file(&listener_path);
    }

    #[test]
    fn output_queue_is_bounded_and_writes_are_budgeted_per_round() {
        let (mut runtime, scope, _window, peer) = runtime_with_window();
        let (client, server) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut entry_server = EntryServer::new();
        entry_server.connections.push(EntryConnection {
            stream: server,
            peer,
            session: EntrySession::new(1, Some(1), &scope),
            input: Vec::new(),
            output: vec![b'a'; MAX_ENTRY_WRITE_BYTES_PER_ROUND + 64],
            pending: None,
            close_after_flush: false,
            round_write_bytes: 0,
        });
        assert!(entry_server.flush_connection(0, &mut runtime));
        assert_eq!(entry_server.connections[0].output.len(), 64);
        let mut connection = entry_server.connections.pop().unwrap();
        connection.output = vec![b'x'; MAX_ENTRY_OUTPUT_BYTES];
        assert!(!queue_response(
            &mut connection,
            &HostEntryResponse::ok(Value::Null)
        ));
        drop(client);
    }

    #[test]
    fn per_message_credentials_must_match_the_live_peer_principal() {
        let (local, _remote) = UnixStream::pair().unwrap();
        let peer = peer_process(&local).expect("socket peer identity");
        let gid = nix::unistd::getgid().as_raw();
        let credentials = |pid, uid, gid| UnixCredentials::from(nix::libc::ucred { pid, uid, gid });
        let matching = credentials(peer.pid as i32, peer.uid, gid);
        assert!(credentials_match(&peer, &matching));
        let other_pid = credentials(peer.pid.saturating_add(1) as i32, peer.uid, gid);
        assert!(!credentials_match(&peer, &other_pid));
        let other_uid = credentials(peer.pid as i32, peer.uid.saturating_add(1), gid);
        assert!(!credentials_match(&peer, &other_uid));
        let stale = ProcessIdentity {
            start_time: peer.start_time.saturating_add(1),
            ..peer
        };
        assert!(!credentials_match(&stale, &matching));
    }
}
