//! Delegation protocol and trust tests for the login proxy and daemon entry.

use std::collections::{HashMap, HashSet};
use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, Instant};

use nix::sys::socket::{
    recvmsg, sendmsg, socket, socketpair, AddressFamily, ControlMessage, ControlMessageOwned,
    MsgFlags, SockFlag, SockType, UnixAddr,
};
use nix::unistd::{getegid, geteuid};
use seatloom_core::{
    AuthDecision, AuthPermit, AuthPurpose, AuthRequest, AuthStage, Authenticator, Secret,
};
use seatloom_logind::client::{ClientConfig, DelegateClient, DelegateOutcome};
use seatloom_logind::diagnostics::Diagnostics;
use seatloom_logind::listener::{
    encode_listener_proof, publish_listener_proof, publish_listener_proof_with_manager,
    reclaim_listener_endpoint, verify_delegate_listener, verify_inherited_listener_fd,
    DelegateEndpointPolicy,
};
use seatloom_logind::proxy::{serve_listener, Proxy, ProxyConfig};
use seatloom_logind::trust::{
    peer_still_current, verify_peer_credentials, verify_runtime_directory, verify_socket_endpoint,
    verify_socket_generation, PeerPolicy, RecvOutcome, SenderCredentials, SeqPacket,
    ServiceManager, UnitState,
};
use seatloom_logind::wire::{
    encode_request, encode_response, monotonic_now_ns, parse_request, parse_response,
    DelegateDecision, DelegateError, Hop, RequestFields, DELEGATE_SOCKET_UNIT, MAX_STRING_BYTES,
    PEER_UNIT, PROXY_UNIT, PURPOSE_LOGIN, PURPOSE_REATTACH, PURPOSE_UNLOCK,
};
use seatloomd::login_authority::{
    assemble_login_authority, DelegationAuthenticator, ExecutorFactory, ExecutorFrame,
    ExecutorIdentity, ExecutorResponse, LoginDelegationHost, SpawnedExecutor,
};
use seatloomd::logind_delegation::{
    serve_start_listener, AttemptBinding, CurrentState, DelegationAcceptor, DelegationConfig,
    DelegationHost, HostError, LoginGeneration, SeatState,
};

struct FakeManager {
    units: Mutex<HashMap<String, UnitState>>,
    proxy_gate: Mutex<Option<ProxyQueryGate>>,
    delay: Mutex<Option<Duration>>,
    swap_socket_on_proxy_query: Mutex<Option<String>>,
}

type GateSignal = Arc<(Mutex<bool>, std::sync::Condvar)>;

struct ProxyQueryGate {
    entered: GateSignal,
    released: GateSignal,
}

impl FakeManager {
    fn new(uid: u32, gid: u32, pid: u32, proxy_socket: &Path, delegate_socket: &Path) -> Self {
        let mut units = HashMap::new();
        units.insert(
            PEER_UNIT.to_string(),
            UnitState {
                unit: PEER_UNIT.to_string(),
                load_state: "loaded".to_string(),
                active_state: "active".to_string(),
                sub_state: "running".to_string(),
                invocation_id: Some("inv-m5-1".to_string()),
                main_pid: Some(pid),
                fragment_path: Some("/usr/lib/systemd/system/seatloomd.service".to_string()),
                listen: Vec::new(),
                triggers: Vec::new(),
            },
        );
        units.insert(
            PROXY_UNIT.to_string(),
            UnitState {
                unit: PROXY_UNIT.to_string(),
                load_state: "loaded".to_string(),
                active_state: "active".to_string(),
                sub_state: "running".to_string(),
                invocation_id: Some("inv-proxy-1".to_string()),
                main_pid: Some(pid),
                fragment_path: Some("/usr/lib/systemd/system/seatloom-logind.service".to_string()),
                listen: Vec::new(),
                triggers: Vec::new(),
            },
        );
        units.insert(
            DELEGATE_SOCKET_UNIT.to_string(),
            UnitState {
                unit: DELEGATE_SOCKET_UNIT.to_string(),
                load_state: "loaded".to_string(),
                active_state: "active".to_string(),
                sub_state: "listening".to_string(),
                invocation_id: Some("inv-delegate-socket-1".to_string()),
                main_pid: None,
                fragment_path: Some("/usr/lib/systemd/system/seatloomd-logind.socket".to_string()),
                listen: vec![delegate_socket.to_string_lossy().into_owned()],
                triggers: vec![PEER_UNIT.to_string()],
            },
        );
        units.insert(
            seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            UnitState {
                unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
                load_state: "loaded".to_string(),
                active_state: "active".to_string(),
                sub_state: "listening".to_string(),
                invocation_id: Some("inv-socket-1".to_string()),
                main_pid: None,
                fragment_path: Some("/usr/lib/systemd/system/seatloom-logind.socket".to_string()),
                listen: vec![proxy_socket.to_string_lossy().into_owned()],
                triggers: vec![PROXY_UNIT.to_string()],
            },
        );
        let _ = (uid, gid);
        Self {
            units: Mutex::new(units),
            proxy_gate: Mutex::new(None),
            delay: Mutex::new(None),
            swap_socket_on_proxy_query: Mutex::new(None),
        }
    }

    fn update(&self, unit: &str, edit: impl FnOnce(&mut UnitState)) {
        let mut units = self.units.lock().expect("units");
        if let Some(state) = units.get_mut(unit) {
            edit(state);
        }
    }

    /// Block the next proxy-unit query after the caller releases the gate.
    fn arm_proxy_query_gate(&self) -> (GateSignal, GateSignal) {
        let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        *self.proxy_gate.lock().expect("gate") = Some(ProxyQueryGate {
            entered: entered.clone(),
            released: released.clone(),
        });
        (entered, released)
    }

    fn delay_next_query(&self, delay: Duration) {
        *self.delay.lock().expect("delay") = Some(delay);
    }

    fn swap_socket_generation_on_proxy_query(&self, invocation: &str) {
        *self.swap_socket_on_proxy_query.lock().expect("swap") = Some(invocation.to_string());
    }
}

impl ServiceManager for FakeManager {
    fn unit_state(&self, unit: &str) -> Result<Option<UnitState>, String> {
        let delay = self.delay.lock().expect("delay").take();
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        let state = self.units.lock().expect("units").get(unit).cloned();
        if unit == PROXY_UNIT {
            if let Some(invocation) = self.swap_socket_on_proxy_query.lock().expect("swap").take() {
                self.update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |state| {
                    state.invocation_id = Some(invocation);
                });
            }
            let gate = self.proxy_gate.lock().expect("gate").take();
            if let Some(gate) = gate {
                let (entered_lock, entered_cv) = &*gate.entered;
                *entered_lock.lock().expect("entered") = true;
                entered_cv.notify_all();
                let (released_lock, released_cv) = &*gate.released;
                let mut released = released_lock.lock().expect("released");
                while !*released {
                    released = released_cv.wait(released).expect("gate wait");
                }
            }
        }
        Ok(state)
    }
}

struct HostState {
    current: CurrentState,
    current_error: Option<HostError>,
    bindings: HashMap<String, AttemptBinding>,
    binding_error: Option<HostError>,
    busy: HashSet<String>,
    busy_error: Option<HostError>,
    derive_error: Option<HostError>,
    derive_calls: usize,
    discarded: usize,
    derived_ids: Vec<String>,
}

struct FakeHost {
    state: Mutex<HostState>,
    derive_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    discard_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl FakeHost {
    fn with_state(current: CurrentState) -> Arc<Self> {
        let mut bindings = HashMap::new();
        bindings.insert(
            "attempt-login".to_string(),
            AttemptBinding {
                attempt_ref: "attempt-login".to_string(),
                seat_ref: "seat-a".to_string(),
                purpose: PURPOSE_LOGIN.to_string(),
                target_login: None,
                target_login_generation: None,
            },
        );
        bindings.insert(
            "attempt-unlock".to_string(),
            AttemptBinding {
                attempt_ref: "attempt-unlock".to_string(),
                seat_ref: "seat-a".to_string(),
                purpose: PURPOSE_UNLOCK.to_string(),
                target_login: Some("login-user-a".to_string()),
                target_login_generation: Some("login-gen-1".to_string()),
            },
        );
        bindings.insert(
            "attempt-reattach".to_string(),
            AttemptBinding {
                attempt_ref: "attempt-reattach".to_string(),
                seat_ref: "seat-a".to_string(),
                purpose: PURPOSE_REATTACH.to_string(),
                target_login: Some("login-user-a".to_string()),
                target_login_generation: Some("login-gen-1".to_string()),
            },
        );
        bindings.insert(
            "attempt-login-2".to_string(),
            AttemptBinding {
                attempt_ref: "attempt-login-2".to_string(),
                seat_ref: "seat-a".to_string(),
                purpose: PURPOSE_LOGIN.to_string(),
                target_login: None,
                target_login_generation: None,
            },
        );
        bindings.insert(
            "attempt-login-3".to_string(),
            AttemptBinding {
                attempt_ref: "attempt-login-3".to_string(),
                seat_ref: "seat-a".to_string(),
                purpose: PURPOSE_LOGIN.to_string(),
                target_login: None,
                target_login_generation: None,
            },
        );
        Arc::new(Self {
            state: Mutex::new(HostState {
                current,
                current_error: None,
                bindings,
                binding_error: None,
                busy: HashSet::new(),
                busy_error: None,
                derive_error: None,
                derive_calls: 0,
                discarded: 0,
                derived_ids: Vec::new(),
            }),
            derive_hook: Mutex::new(None),
            discard_hook: Mutex::new(None),
        })
    }

    fn set_derive_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.derive_hook.lock().expect("hook") = Some(Box::new(hook));
    }

    fn set_discard_hook(&self, hook: impl FnOnce() + Send + 'static) {
        *self.discard_hook.lock().expect("discard hook") = Some(Box::new(hook));
    }

    fn derive_calls(&self) -> usize {
        self.state.lock().expect("host").derive_calls
    }

    fn set_derive_error(&self, error: Option<HostError>) {
        self.state.lock().expect("host").derive_error = error;
    }

    fn set_busy(&self, seat: &str, busy: bool) {
        let mut state = self.state.lock().expect("host");
        if busy {
            state.busy.insert(seat.to_string());
        } else {
            state.busy.remove(seat);
        }
    }

    fn set_current_error(&self, error: Option<HostError>) {
        self.state.lock().expect("host").current_error = error;
    }
}

impl DelegationHost for FakeHost {
    fn current_state(&self, _seat_ref: &str) -> Result<CurrentState, HostError> {
        let state = self.state.lock().expect("host");
        if let Some(error) = &state.current_error {
            return Err(error.clone());
        }
        Ok(state.current.clone())
    }

    fn attempt_binding(&self, attempt_ref: &str) -> Result<Option<AttemptBinding>, HostError> {
        let state = self.state.lock().expect("host");
        if let Some(error) = &state.binding_error {
            return Err(error.clone());
        }
        Ok(state.bindings.get(attempt_ref).cloned())
    }

    fn seat_busy(&self, seat_ref: &str) -> Result<bool, HostError> {
        let state = self.state.lock().expect("host");
        if let Some(error) = &state.busy_error {
            return Err(error.clone());
        }
        Ok(state.busy.contains(seat_ref))
    }

    fn derive_instance(
        &self,
        _request: &RequestFields,
        _binding: &AttemptBinding,
        instance_id: &str,
    ) -> Result<(), HostError> {
        let mut state = self.state.lock().expect("host");
        state.derive_calls += 1;
        if let Some(error) = &state.derive_error {
            return Err(error.clone());
        }
        state.derived_ids.push(instance_id.to_string());
        let hook = self.derive_hook.lock().expect("hook").take();
        drop(state);
        if let Some(hook) = hook {
            hook();
        }
        Ok(())
    }

    fn discard_instance(&self, _instance_id: &str) {
        self.state.lock().expect("host").discarded += 1;
        let hook = self.discard_hook.lock().expect("discard hook").take();
        if let Some(hook) = hook {
            hook();
        }
    }
}

fn current_state() -> CurrentState {
    CurrentState {
        authority_generation: "auth-gen-1".to_string(),
        view_generation: "view-gen-1".to_string(),
        config_generation: "cfg-gen-1".to_string(),
        pam_service: "seatloom".to_string(),
        seats: vec![SeatState {
            seat_ref: "seat-a".to_string(),
            device_route_generation: "route-gen-1".to_string(),
        }],
        logins: vec![LoginGeneration {
            login_ref: "login-user-a".to_string(),
            generation: "login-gen-1".to_string(),
        }],
    }
}

fn formal_current_state() -> CurrentState {
    formal_current_state_with_seats(&[1, 2], "1")
}

fn formal_current_state_with_seats(seats: &[u64], authority_generation: &str) -> CurrentState {
    CurrentState {
        authority_generation: authority_generation.to_string(),
        view_generation: "1".to_string(),
        config_generation: "cfg-gen-1".to_string(),
        pam_service: "seatloom".to_string(),
        seats: seats
            .iter()
            .map(|seat| SeatState {
                seat_ref: seat.to_string(),
                device_route_generation: "1".to_string(),
            })
            .collect(),
        logins: vec![LoginGeneration {
            login_ref: "alice".to_string(),
            generation: "1".to_string(),
        }],
    }
}

fn uid() -> u32 {
    geteuid().as_raw()
}

fn gid() -> u32 {
    getegid().as_raw()
}

fn own_credentials() -> SenderCredentials {
    SenderCredentials::from_pid(std::process::id(), uid(), gid())
}

fn bind_test_listener(path: &Path, mode: u32) -> OwnedFd {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .expect("socket");
    let address = UnixAddr::new(path).expect("address");
    nix::sys::socket::bind(fd.as_raw_fd(), &address).expect("bind");
    nix::sys::socket::listen(&fd, nix::sys::socket::Backlog::new(16).expect("backlog"))
        .expect("listen");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    fd
}

struct Harness {
    dir: tempfile::TempDir,
    proxy_path: PathBuf,
    delegate_path: PathBuf,
    policy: DelegateEndpointPolicy,
    manager: Arc<FakeManager>,
    host: Arc<FakeHost>,
    acceptor: Arc<DelegationAcceptor>,
    acceptor_diag: Arc<Diagnostics>,
    proxy_diag: Arc<Diagnostics>,
    client_diag: Arc<Diagnostics>,
    delegate_spare: Mutex<Option<OwnedFd>>,
    acceptor_service: Mutex<Option<std::thread::JoinHandle<Result<(), String>>>>,
}

impl Harness {
    fn new() -> Self {
        Self::with_state(current_state())
    }

    fn with_state(state: CurrentState) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod runtime dir");
        let proxy_path = dir.path().join("seatloom-logind.sock");
        let delegate_path = dir.path().join("seatloomd-logind.sock");
        let manager = Arc::new(FakeManager::new(
            uid(),
            gid(),
            std::process::id(),
            &proxy_path,
            &delegate_path,
        ));
        let proof_path = dir.path().join("seatloomd-logind.listener");
        let policy = DelegateEndpointPolicy::for_runtime(
            dir.path().to_path_buf(),
            delegate_path.clone(),
            proof_path,
            uid(),
            gid(),
        );
        let proxy_listener = bind_test_listener(&proxy_path, 0o600);
        let delegate_listener = bind_test_listener(&delegate_path, 0o660);
        let delegate_spare = unsafe {
            OwnedFd::from_raw_fd(
                nix::unistd::dup(delegate_listener.as_raw_fd()).expect("duplicate listener"),
            )
        };
        publish_listener_proof(
            &policy,
            "inv-delegate-socket-1",
            Some(delegate_listener.as_raw_fd()),
        )
        .expect("delegate listener proof");

        let host = FakeHost::with_state(state);
        let acceptor_diag = Arc::new(Diagnostics::recording());
        let acceptor = Arc::new(DelegationAcceptor::new(
            DelegationConfig {
                uid: uid(),
                gid: gid(),
                proxy_executable: None,
                delegate_policy: policy.clone(),
                request_read_timeout: Duration::from_secs(2),
            },
            manager.clone() as Arc<dyn ServiceManager>,
            host.clone(),
            acceptor_diag.clone(),
        ));
        acceptor
            .prepare_start_listener(delegate_listener.as_raw_fd())
            .expect("arm delegate listener");
        let acceptor_thread = acceptor.clone();
        let acceptor_service =
            std::thread::spawn(move || serve_start_listener(acceptor_thread, delegate_listener));

        let proxy_diag = Arc::new(Diagnostics::recording());
        let proxy = Arc::new(Proxy::new(
            ProxyConfig {
                uid: uid(),
                gid: gid(),
                delegate_socket: delegate_path.clone(),
                socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
                socket_path: proxy_path.clone(),
                peer_executable: None,
                delegate_policy: policy.clone(),
                request_read_timeout: Duration::from_secs(2),
            },
            manager.clone() as Arc<dyn ServiceManager>,
            proxy_diag.clone(),
        ));
        proxy.verify_listen_generation().expect("listen generation");
        let proxy_thread = proxy.clone();
        std::thread::spawn(move || serve_listener(proxy_thread, proxy_listener));

        Self {
            dir,
            proxy_path,
            delegate_path,
            policy,
            manager,
            host,
            acceptor,
            acceptor_diag,
            proxy_diag,
            client_diag: Arc::new(Diagnostics::recording()),
            delegate_spare: Mutex::new(Some(delegate_spare)),
            acceptor_service: Mutex::new(Some(acceptor_service)),
        }
    }

    fn rearm_acceptor(&self) -> Arc<DelegationAcceptor> {
        let listener = self
            .delegate_spare
            .lock()
            .expect("spare listener")
            .take()
            .expect("spare listener");
        let acceptor = Arc::new(DelegationAcceptor::new(
            DelegationConfig {
                uid: uid(),
                gid: gid(),
                proxy_executable: None,
                delegate_policy: self.policy.clone(),
                request_read_timeout: Duration::from_secs(2),
            },
            self.manager.clone() as Arc<dyn ServiceManager>,
            self.host.clone(),
            self.acceptor_diag.clone(),
        ));
        acceptor
            .prepare_start_listener(listener.as_raw_fd())
            .expect("arm recovered listener");
        let thread_acceptor = acceptor.clone();
        std::thread::spawn(move || serve_start_listener(thread_acceptor, listener));
        acceptor
    }

    fn client_config(&self, path: &Path) -> ClientConfig {
        ClientConfig {
            uid: uid(),
            gid: gid(),
            socket_path: path.to_path_buf(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            proxy_executable: None,
        }
    }

    fn delegate(&self, request: &RequestFields) -> DelegateOutcome {
        let client =
            DelegateClient::new(self.client_config(&self.proxy_path), self.manager.as_ref())
                .with_diagnostics(&self.client_diag);
        client.delegate(request)
    }

    fn delegate_to(
        &self,
        path: &Path,
        request: &RequestFields,
        diag: &Diagnostics,
    ) -> DelegateOutcome {
        let client = DelegateClient::new(self.client_config(path), self.manager.as_ref())
            .with_diagnostics(diag);
        client.delegate(request)
    }
}

fn login_request(deadline_monotonic_ns: u64) -> RequestFields {
    RequestFields {
        version: 1,
        request_id: "req-1".to_string(),
        operation: "delegate_start".to_string(),
        authority_generation: "auth-gen-1".to_string(),
        seat_ref: "seat-a".to_string(),
        device_route_generation: "route-gen-1".to_string(),
        view_generation: "view-gen-1".to_string(),
        purpose: PURPOSE_LOGIN.to_string(),
        attempt_ref: "attempt-login".to_string(),
        config_generation: "cfg-gen-1".to_string(),
        pam_service: "seatloom".to_string(),
        target_login: None,
        target_login_generation: None,
        deadline_monotonic_ns,
        proxy_invocation_id: None,
    }
}

fn live_login_request() -> RequestFields {
    login_request(monotonic_now_ns() + 5_000_000_000)
}

fn unlock_request(deadline_monotonic_ns: u64) -> RequestFields {
    RequestFields {
        request_id: "req-unlock".to_string(),
        purpose: PURPOSE_UNLOCK.to_string(),
        attempt_ref: "attempt-unlock".to_string(),
        target_login: Some("login-user-a".to_string()),
        target_login_generation: Some("login-gen-1".to_string()),
        ..login_request(deadline_monotonic_ns)
    }
}

fn reattach_request(deadline_monotonic_ns: u64) -> RequestFields {
    RequestFields {
        request_id: "req-reattach".to_string(),
        purpose: PURPOSE_REATTACH.to_string(),
        attempt_ref: "attempt-reattach".to_string(),
        target_login: Some("login-user-a".to_string()),
        target_login_generation: Some("login-gen-1".to_string()),
        ..login_request(deadline_monotonic_ns)
    }
}

fn raw_send(path: &Path, bytes: &[u8]) -> Option<Vec<u8>> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .expect("socket");
    let address = UnixAddr::new(path).expect("address");
    nix::sys::socket::connect(fd.as_raw_fd(), &address).expect("connect");
    let sock = SeqPacket::new(fd).expect("seqpacket");
    let iov = [IoSlice::new(bytes)];
    // A receiver that refuses the peer closes before reading; the send then
    // fails with EPIPE/ECONNRESET and the expected result is the same as a
    // closed connection without a reply.
    if let Err(err) = sendmsg::<()>(sock.raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None) {
        match err {
            nix::errno::Errno::EPIPE
            | nix::errno::Errno::ECONNRESET
            | nix::errno::Errno::ENOTCONN => return None,
            other => panic!("send: {other}"),
        }
    }
    match sock.recv(Some(Duration::from_millis(500)), own_credentials()) {
        Ok(RecvOutcome::Message(message)) => Some(message),
        _ => None,
    }
}

fn raw_send_request(path: &Path, request: &RequestFields, hop: Hop) -> Option<Vec<u8>> {
    let bytes = encode_request(request, hop).expect("encode");
    raw_send(path, &bytes)
}

fn send_fd_with_byte(control: RawFd, fd: RawFd) {
    let byte = [1u8];
    let iov = [IoSlice::new(&byte)];
    let cmsg = [ControlMessage::ScmRights(&[fd])];
    sendmsg::<()>(control, &iov, &cmsg, MsgFlags::empty(), None).expect("send fd");
}

fn recv_fd(control: RawFd) -> OwnedFd {
    let mut byte = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut byte)];
    let mut cmsg_buffer = nix::cmsg_space!([RawFd; 1]);
    let message = recvmsg::<()>(
        control,
        &mut iov,
        Some(&mut cmsg_buffer),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )
    .expect("recv fd");
    for cmsg in message.cmsgs().expect("cmsgs") {
        if let ControlMessageOwned::ScmRights(fds) = cmsg {
            return unsafe { OwnedFd::from_raw_fd(fds[0]) };
        }
    }
    panic!("no descriptor passed");
}

struct ChildListener {
    child: Child,
    control: OwnedFd,
}

impl Drop for ChildListener {
    fn drop(&mut self) {
        let byte = [1u8];
        let iov = [IoSlice::new(&byte)];
        let _ = sendmsg::<()>(self.control.as_raw_fd(), &iov, &[], MsgFlags::empty(), None);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn child_command(path: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .arg("--exact")
        .arg("child_listener_creator_entry")
        .arg("--test-threads=1")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .env("SEATLOOM_TEST_LISTENER_PATH", path);
    command
}

fn spawn_listener_creator(path: &Path) -> (ChildListener, OwnedFd) {
    let (parent, child_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .expect("control socketpair");
    let raw_child = child_end.as_raw_fd();
    let mut command = child_command(path);
    unsafe {
        command.pre_exec(move || {
            if raw_child != 3 && nix::libc::dup2(raw_child, 3) < 0 {
                return Err(io::Error::last_os_error());
            }
            if nix::libc::fcntl(3, nix::libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().expect("spawn listener creator");
    drop(child_end);
    let listener = recv_fd(parent.as_raw_fd());
    (
        ChildListener {
            child,
            control: parent,
        },
        listener,
    )
}

fn spawn_reply_child(path: &Path) -> Child {
    let mut command = child_command(path);
    command
        .env("SEATLOOM_TEST_REPLY_CHILD", "1")
        .env("SEATLOOM_TEST_CLIENT_PID", std::process::id().to_string());
    let mut child = command.spawn().expect("spawn reply child");
    for _ in 0..200 {
        if std::fs::symlink_metadata(path).is_ok() {
            return child;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("reply child did not bind {}", path.display());
}

#[test]
fn child_listener_creator_entry() {
    let Ok(path) = std::env::var("SEATLOOM_TEST_LISTENER_PATH") else {
        return;
    };
    let path = PathBuf::from(path);
    let listener = bind_test_listener(&path, 0o600);
    if std::env::var("SEATLOOM_TEST_REPLY_CHILD").is_ok() {
        let client_pid = std::env::var("SEATLOOM_TEST_CLIENT_PID")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(std::process::id);
        loop {
            let raw = match nix::sys::socket::accept4(listener.as_raw_fd(), SockFlag::SOCK_CLOEXEC)
            {
                Ok(raw) => raw,
                Err(_) => std::process::exit(0),
            };
            let accepted = unsafe { OwnedFd::from_raw_fd(raw) };
            let socket = SeqPacket::new(accepted).expect("seqpacket");
            let Ok(RecvOutcome::Message(bytes)) = socket.recv(
                Some(Duration::from_secs(2)),
                SenderCredentials::from_pid(client_pid, uid(), gid()),
            ) else {
                continue;
            };
            let Ok(request) = parse_request(&bytes, Hop::First) else {
                continue;
            };
            let response = encode_response(&request, Hop::First, DelegateDecision::Accepted)
                .expect("encode response");
            let _ = socket.send(&response);
        }
    }
    let control = unsafe { OwnedFd::from_raw_fd(3) };
    send_fd_with_byte(control.as_raw_fd(), listener.as_raw_fd());
    let mut byte = [0u8; 1];
    let _ = recvmsg::<()>(
        control.as_raw_fd(),
        &mut [IoSliceMut::new(&mut byte)],
        None,
        MsgFlags::empty(),
    );
    std::process::exit(0);
}

#[test]
fn first_hop_proves_manager_reported_replier_not_activation_listener_creator() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let manager = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    let (child_guard, listener) = spawn_listener_creator(&proxy_path);
    let listener_creator = child_guard.child.id();

    // Prove the connection's client-side SO_PEERCRED names the listener
    // creator, not the process that will actually answer the request.
    {
        let probe = socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .expect("probe socket");
        let address = UnixAddr::new(&proxy_path).expect("probe address");
        nix::sys::socket::connect(probe.as_raw_fd(), &address).expect("probe connect");
        let observed = seatloom_logind::trust::peer_credentials(probe.as_raw_fd())
            .expect("probe peer credentials");
        assert_eq!(observed.pid, listener_creator);
        assert_ne!(observed.pid, std::process::id());
    }

    let requests = Arc::new(AtomicUsize::new(0));
    let server_requests = Arc::clone(&requests);
    std::thread::spawn(move || {
        let listener = listener;
        loop {
            let raw = match nix::sys::socket::accept4(listener.as_raw_fd(), SockFlag::SOCK_CLOEXEC)
            {
                Ok(raw) => raw,
                Err(_) => return,
            };
            let accepted = unsafe { OwnedFd::from_raw_fd(raw) };
            let socket = SeqPacket::new(accepted).expect("seqpacket");
            if let Ok(RecvOutcome::Message(bytes)) =
                socket.recv(Some(Duration::from_millis(200)), own_credentials())
            {
                if let Ok(request) = parse_request(&bytes, Hop::First) {
                    server_requests.fetch_add(1, Ordering::SeqCst);
                    let response =
                        encode_response(&request, Hop::First, DelegateDecision::Accepted)
                            .expect("encode response");
                    let _ = socket.send(&response);
                }
            }
        }
    });

    let config = ClientConfig {
        uid: uid(),
        gid: gid(),
        socket_path: proxy_path.clone(),
        socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
        proxy_executable: None,
    };
    let client = DelegateClient::new(config.clone(), manager.as_ref());
    let outcome = client.delegate(&live_login_request());
    assert_eq!(outcome, DelegateOutcome::Accepted, "outcome: {outcome:?}");
    assert_eq!(requests.load(Ordering::SeqCst), 1);

    // Reporting the listener creator as the proxy fails when the real
    // replier is the manager-reported process with different credentials.
    manager.update(PROXY_UNIT, |state| {
        state.main_pid = Some(listener_creator);
    });
    let outcome = client.delegate(&live_login_request());
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "listener-only proof must not pass: {outcome:?}"
    );
    manager.update(PROXY_UNIT, |state| {
        state.main_pid = Some(std::process::id());
    });

    // A replier with different credentials than the manager-reported proxy
    // is rejected even while the listener is alive and its path is valid.
    let reply_path = dir.path().join("reply-child.sock");
    let mut reply_child = spawn_reply_child(&reply_path);
    manager.update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |state| {
        state.listen = vec![reply_path.to_string_lossy().into_owned()];
    });
    let reply_client = DelegateClient::new(
        ClientConfig {
            socket_path: reply_path.clone(),
            ..config
        },
        manager.as_ref(),
    );
    let outcome = reply_client.delegate(&live_login_request());
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "wrong replier must not pass: {outcome:?}"
    );
    let _ = reply_child.kill();
    let _ = reply_child.wait();
    drop(child_guard);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}

#[test]
fn installed_entry_symlink_proves_actual_executable_and_rejects_wrong_binary() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
        .expect("chmod install dir");
    let manager = FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        Path::new("/nonexistent/proxy.sock"),
        Path::new("/nonexistent/delegate.sock"),
    );
    let actual = std::env::current_exe().expect("current exe");
    let entry = dir.path().join("seatloom-logind");
    std::os::unix::fs::symlink(&actual, &entry).expect("install symlink");
    let policy = PeerPolicy {
        unit: PROXY_UNIT.to_string(),
        uid: uid(),
        gid: gid(),
        executable: Some(entry.to_string_lossy().into_owned()),
        socket_unit: None,
        socket_path: None,
    };
    verify_peer_credentials(own_credentials(), &manager, &policy)
        .expect("installed symlink to the actual executable must pass");

    let wrong_entry = dir.path().join("wrong-proxy");
    let wrong_target = if Path::new("/usr/bin/dash").exists() {
        "/usr/bin/dash"
    } else {
        "/bin/sh"
    };
    std::os::unix::fs::symlink(wrong_target, &wrong_entry).expect("wrong symlink");
    let wrong_policy = PeerPolicy {
        executable: Some(wrong_entry.to_string_lossy().into_owned()),
        ..policy.clone()
    };
    let error = verify_peer_credentials(own_credentials(), &manager, &wrong_policy)
        .expect_err("wrong executable must be rejected");
    assert!(
        error.contains("does not match installed entry"),
        "unexpected error: {error}"
    );
}

#[test]
fn first_hop_pins_socket_activation_generation_until_reply_is_consumed() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let manager = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    let listener = bind_test_listener(&proxy_path, 0o600);
    let (seen_tx, seen_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let served = Arc::new(AtomicUsize::new(0));
    let served_thread = Arc::clone(&served);
    let server = std::thread::spawn(move || {
        for index in 0..2 {
            let raw = nix::sys::socket::accept4(listener.as_raw_fd(), SockFlag::SOCK_CLOEXEC)
                .expect("accept");
            let accepted = unsafe { OwnedFd::from_raw_fd(raw) };
            let socket = SeqPacket::new(accepted).expect("seqpacket");
            let bytes = match socket.recv(Some(Duration::from_secs(2)), own_credentials()) {
                Ok(RecvOutcome::Message(bytes)) => bytes,
                other => panic!("server recv failed: {other:?}"),
            };
            let request = parse_request(&bytes, Hop::First).expect("first hop request");
            if index == 0 {
                seen_tx.send(()).expect("request seen");
                go_rx.recv_timeout(Duration::from_secs(2)).expect("go");
            }
            let response = encode_response(&request, Hop::First, DelegateDecision::Accepted)
                .expect("encode response");
            socket.send(&response).expect("send response");
            served_thread.fetch_add(1, Ordering::SeqCst);
        }
    });
    let config = ClientConfig {
        uid: uid(),
        gid: gid(),
        socket_path: proxy_path.clone(),
        socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
        proxy_executable: None,
    };
    let client = DelegateClient::new(config, manager.as_ref());
    let request = live_login_request();
    let outcome = std::thread::scope(|scope| {
        let handle = scope.spawn(|| client.delegate(&request));
        seen_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("proxy received first request");
        manager.update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |state| {
            state.invocation_id = Some("inv-socket-2".to_string());
        });
        go_tx.send(()).expect("release reply");
        handle.join().expect("client thread")
    });
    match outcome {
        DelegateOutcome::ConnectionClosed(reason) => assert!(
            reason.contains("socket activation generation changed"),
            "unexpected close reason: {reason}"
        ),
        other => panic!("reply after socket generation change must not be accepted: {other:?}"),
    }
    assert_eq!(served.load(Ordering::SeqCst), 1);

    // A new submission on the new socket generation passes while the replier
    // process and its service InvocationID are unchanged.
    let mut second = live_login_request();
    second.request_id = "req-socket-gen-2".to_string();
    second.attempt_ref = "attempt-login-2".to_string();
    assert_eq!(client.delegate(&second), DelegateOutcome::Accepted);
    server.join().expect("server thread");
    assert_eq!(served.load(Ordering::SeqCst), 2);
}

#[test]
fn first_hop_pins_activation_generation_before_the_connection_exists() {
    let harness = Harness::new();
    // The generation switches while the client resolves the proxy process,
    // after the connection has been established but before any request is
    // sent. The old connection was established under the previous activation
    // generation and must not be rebound to the new one.
    harness
        .manager
        .swap_socket_generation_on_proxy_query("inv-socket-2");
    let request = live_login_request();
    let outcome = harness.delegate(&request);
    match outcome {
        DelegateOutcome::ConnectionClosed(reason) => assert!(
            reason.contains("proxy activation generation differs from the connection generation")
                || reason.contains("socket activation generation changed"),
            "unexpected close reason: {reason}"
        ),
        other => panic!("crossed activation generation must close: {other:?}"),
    }
    assert_eq!(harness.host.derive_calls(), 0);

    let mut second = live_login_request();
    second.request_id = "req-socket-gen-new".to_string();
    second.attempt_ref = "attempt-login-2".to_string();
    assert_eq!(harness.delegate(&second), DelegateOutcome::Accepted);
    assert_eq!(harness.host.derive_calls(), 1);
}

fn replace_deadline_token(json: &str, token: &str) -> String {
    let key = r#""deadline_monotonic_ns":"#;
    let start = json.find(key).expect("deadline key") + key.len();
    let rest = &json[start..];
    let end = rest.find([',', '}']).expect("deadline end");
    format!("{}{}{}", &json[..start], token, &rest[end..])
}

fn expected_error(decision: DelegateDecision) -> Option<&'static str> {
    decision.error().map(DelegateError::as_str)
}

fn rejected_code(code: &str) -> DelegateDecision {
    DelegateDecision::Rejected(DelegateError::parse(code).expect("known error code"))
}

#[test]
fn accepted_login_derives_one_unique_instance_and_no_secret_crosses_the_wire() {
    let harness = Harness::new();
    let request = live_login_request();
    let outcome = harness.delegate(&request);
    assert_eq!(outcome, DelegateOutcome::Accepted, "outcome: {outcome:?}");
    let instances = harness.acceptor.instances();
    assert_eq!(instances.len(), 1);
    assert_eq!(instances[0].attempt_ref, "attempt-login");
    assert_eq!(instances[0].purpose, PURPOSE_LOGIN);
    assert_eq!(instances[0].proxy_invocation_id, "inv-proxy-1");
    assert_eq!(harness.host.derive_calls(), 1);
    assert!(!instances[0].instance_id.is_empty());

    // Reusing the same attempt with another request id is rejected.
    let mut second = live_login_request();
    second.request_id = "req-2".to_string();
    second.attempt_ref = "attempt-login".to_string();
    assert_eq!(
        harness.delegate(&second),
        DelegateOutcome::Rejected(DelegateError::InvalidRequest)
    );
    assert_eq!(harness.acceptor.instances().len(), 1);
    assert_eq!(harness.host.derive_calls(), 1);

    // A different attempt on the same unresolved Seat is busy until finish.
    let mut busy = live_login_request();
    busy.request_id = "req-busy-seat".to_string();
    busy.attempt_ref = "attempt-login-2".to_string();
    assert_eq!(
        harness.delegate(&busy),
        DelegateOutcome::Rejected(DelegateError::Busy)
    );
    harness.acceptor.finish_attempt("attempt-login");

    // Only a genuinely different authorized attempt derives another instance.
    let mut second = live_login_request();
    second.request_id = "req-2".to_string();
    second.attempt_ref = "attempt-login-2".to_string();
    assert_eq!(harness.delegate(&second), DelegateOutcome::Accepted);
    let instances = harness.acceptor.instances();
    assert_eq!(instances.len(), 2);
    assert_ne!(instances[0].instance_id, instances[1].instance_id);
    harness.acceptor.finish_attempt("attempt-login-2");

    // Wire response carries only the decision and echoed bindings.
    let mut request = live_login_request();
    request.request_id = "req-wire".to_string();
    request.attempt_ref = "attempt-login-3".to_string();
    let response = raw_send_request(&harness.proxy_path, &request, Hop::First).expect("reply");
    let text = String::from_utf8(response.clone()).expect("utf8");
    assert!(
        !text.contains("proxy_invocation_id"),
        "first hop leaked: {text}"
    );
    assert!(!text.contains("challenge"));
    assert!(!text.contains("secret"));
    assert!(!text.contains("handle"));
    assert!(!text.contains("proof"));
    let parsed = parse_response(&response, Hop::First, &request).expect("parse response");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);
}

#[test]
fn unlock_and_reattach_accept_only_current_authorized_targets() {
    let harness = Harness::new();
    let outcome = harness.delegate(&unlock_request(monotonic_now_ns() + 5_000_000_000));
    assert_eq!(outcome, DelegateOutcome::Accepted);
    harness.acceptor.finish_attempt("attempt-unlock");
    let outcome = harness.delegate(&reattach_request(monotonic_now_ns() + 5_000_000_000));
    assert_eq!(outcome, DelegateOutcome::Accepted);
    harness.acceptor.finish_attempt("attempt-reattach");
    assert_eq!(harness.acceptor.instances().len(), 2);

    let mut wrong_ref = unlock_request(monotonic_now_ns() + 5_000_000_000);
    wrong_ref.request_id = "req-wrong-ref".to_string();
    wrong_ref.target_login = Some("login-user-b".to_string());
    assert_eq!(
        outcome_of(&harness, &wrong_ref),
        DelegateOutcome::Rejected(DelegateError::InvalidRequest)
    );

    let mut stale_gen = unlock_request(monotonic_now_ns() + 5_000_000_000);
    stale_gen.request_id = "req-stale-gen".to_string();
    stale_gen.target_login_generation = Some("login-gen-0".to_string());
    assert_eq!(
        outcome_of(&harness, &stale_gen),
        DelegateOutcome::Rejected(DelegateError::StaleGeneration)
    );

    let mut login_with_target = live_login_request();
    login_with_target.request_id = "req-bad-shape".to_string();
    login_with_target.target_login = Some("login-user-a".to_string());
    login_with_target.target_login_generation = Some("login-gen-1".to_string());
    assert_eq!(
        outcome_of(&harness, &login_with_target),
        DelegateOutcome::Rejected(DelegateError::InvalidRequest)
    );
    assert_eq!(harness.host.derive_calls(), 2);
}

fn outcome_of(harness: &Harness, request: &RequestFields) -> DelegateOutcome {
    let fresh = Harness::with_state(current_state());
    let _ = fresh;
    harness.delegate(request)
}

#[test]
fn malformed_first_hop_records_close_without_reply() {
    let harness = Harness::new();
    let base = live_login_request();
    let valid = encode_request(&base, Hop::First).expect("encode");
    let valid_text = String::from_utf8(valid.clone()).expect("utf8");
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    cases.push(("duplicate_key", {
        let mut text = valid_text.clone();
        text.pop().expect("brace");
        text.push_str(r#","version":1}"#);
        text.into_bytes()
    }));
    cases.push(("unknown_version", {
        valid_text
            .replace(r#""version":1"#, r#""version":2"#)
            .into_bytes()
    }));
    cases.push(("missing_field", {
        let value: serde_json::Value = serde_json::from_str(&valid_text).expect("json");
        let mut object = value.as_object().cloned().expect("object");
        object.remove("view_generation");
        serde_json::to_vec(&object).expect("serde")
    }));
    cases.push(("extra_field", {
        let value: serde_json::Value = serde_json::from_str(&valid_text).expect("json");
        let mut object = value.as_object().cloned().expect("object");
        object.insert("extra".to_string(), serde_json::Value::Bool(true));
        serde_json::to_vec(&object).expect("serde")
    }));
    cases.push(("wrong_type", {
        valid_text
            .replace(r#""version":1"#, r#""version":"1""#)
            .into_bytes()
    }));
    cases.push(("invalid_utf8", {
        let mut bytes = valid.clone();
        let idx = bytes.windows(4).position(|w| w == b"req-").expect("req");
        bytes[idx + 3] = 0xff;
        bytes
    }));
    cases.push(("too_large", vec![b'{'; 20_000]));
    cases.push(("truncated_record", valid[..valid.len() / 2].to_vec()));
    cases.push(("trailing_bytes", {
        let mut bytes = valid.clone();
        bytes.extend_from_slice(b" tail");
        bytes
    }));
    for (name, bytes) in cases {
        let reply = raw_send(&harness.proxy_path, &bytes);
        assert!(
            reply.is_none(),
            "case {name} must close without a reply: {reply:?}"
        );
    }
    assert_eq!(harness.host.derive_calls(), 0);

    // The second hop receiver applies the same format boundary.
    for (name, bytes) in [
        ("second_truncated", valid[..valid.len() / 2].to_vec()),
        ("second_too_large", vec![b'{'; 20_000]),
    ] {
        let reply = raw_send(&harness.delegate_path, &bytes);
        assert!(
            reply.is_none(),
            "second-hop case {name} must close without a reply"
        );
    }
    assert_eq!(harness.host.derive_calls(), 0);
}

#[test]
fn deadline_boundary_tokens_follow_the_frozen_rules() {
    let harness = Harness::new();
    let request = login_request(0);
    assert_eq!(harness.delegate(&request), DelegateOutcome::Expired);
    assert_eq!(harness.delegate(&request).error_code(), Some("expired"));
    let zero_second = request.with_proxy_invocation("inv-proxy-1");
    let reply = raw_send_request(&harness.delegate_path, &zero_second, Hop::Second).expect("reply");
    let parsed = parse_response(&reply, Hop::Second, &zero_second).expect("parse");
    assert_eq!(
        parsed.decision,
        DelegateDecision::Rejected(DelegateError::Expired)
    );

    let max_request = login_request(u64::MAX);
    let second = max_request.with_proxy_invocation("inv-proxy-1");
    let reply = raw_send_request(&harness.delegate_path, &second, Hop::Second).expect("reply");
    let parsed = parse_response(&reply, Hop::Second, &second).expect("parse");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);
    assert_eq!(harness.acceptor.instances().len(), 1);

    let valid = live_login_request();
    let text = String::from_utf8(encode_request(&valid, Hop::First).expect("encode")).unwrap();
    for token in ["18446744073709551616", "1e3", "1.0", r#""123""#] {
        let mutated = replace_deadline_token(&text, token);
        assert!(
            raw_send(&harness.proxy_path, mutated.as_bytes()).is_none(),
            "deadline token {token} must close without reply"
        );
    }
}

#[test]
fn string_field_boundaries_256_bytes_accepted_257_and_empty_close() {
    let mut state = current_state();
    let long_service = "s".repeat(MAX_STRING_BYTES);
    state.pam_service = long_service.clone();
    let harness = Harness::with_state(state);
    let long_attempt = "a".repeat(MAX_STRING_BYTES);
    let mut host_state = harness.host.state.lock().expect("host");
    host_state.bindings.insert(
        long_attempt.clone(),
        AttemptBinding {
            attempt_ref: long_attempt.clone(),
            seat_ref: "seat-a".to_string(),
            purpose: PURPOSE_LOGIN.to_string(),
            target_login: None,
            target_login_generation: None,
        },
    );
    drop(host_state);

    let mut boundary = live_login_request();
    boundary.request_id = "r".repeat(MAX_STRING_BYTES);
    boundary.attempt_ref = long_attempt.clone();
    boundary.pam_service = long_service.clone();
    let second = boundary.with_proxy_invocation("inv-proxy-1");
    let reply = raw_send_request(&harness.delegate_path, &second, Hop::Second).expect("reply");
    let parsed = parse_response(&reply, Hop::Second, &second).expect("parse");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);

    for (name, mutated) in [
        ("empty_request_id", {
            let mut r = boundary.clone();
            r.request_id = String::new();
            r
        }),
        ("257_attempt_ref", {
            let mut r = boundary.clone();
            r.attempt_ref = format!("{long_attempt}x");
            r.request_id = "req-other".to_string();
            r
        }),
        ("257_pam_service", {
            let mut r = boundary.clone();
            r.pam_service = format!("{long_service}x");
            r.request_id = "req-other-2".to_string();
            r
        }),
    ] {
        let second = mutated.with_proxy_invocation("inv-proxy-1");
        let reply = raw_send_request(&harness.delegate_path, &second, Hop::Second);
        assert!(reply.is_none(), "case {name} must close without a reply");
    }
    assert_eq!(harness.acceptor.instances().len(), 1);
}

#[test]
fn rejected_requests_derive_zero_pam_instances() {
    let harness = Harness::new();
    let mut request = live_login_request();
    request.authority_generation = "auth-gen-old".to_string();
    let second = request.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        harness.acceptor.evaluate(&second, "inv-proxy-1"),
        DelegateDecision::Rejected(DelegateError::StaleGeneration)
    );
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());
}

#[test]
fn semantic_rejections_and_combination_precedence() {
    let harness = Harness::new();
    // Baseline valid second-hop request builder.
    let base = live_login_request();
    let eval = |mutate: &dyn Fn(&mut RequestFields), peer: &str| {
        let mut request = base.clone();
        mutate(&mut request);
        let second = request.with_proxy_invocation(peer);
        harness.acceptor.evaluate(&second, peer)
    };

    assert_eq!(
        expected_error(eval(
            &|r| r.authority_generation = "auth-old".into(),
            "inv-proxy-1"
        )),
        Some("stale_generation")
    );
    assert_eq!(
        expected_error(eval(
            &|r| r.view_generation = "view-old".into(),
            "inv-proxy-1"
        )),
        Some("stale_generation")
    );
    assert_eq!(
        expected_error(eval(
            &|r| r.config_generation = "cfg-old".into(),
            "inv-proxy-1"
        )),
        Some("stale_generation")
    );
    assert_eq!(
        expected_error(eval(&|r| r.seat_ref = "seat-unknown".into(), "inv-proxy-1")),
        Some("stale_generation")
    );
    assert_eq!(
        expected_error(eval(
            &|r| r.device_route_generation = "route-old".into(),
            "inv-proxy-1"
        )),
        Some("stale_generation")
    );
    assert_eq!(
        expected_error(eval(
            &|r| r.operation = "delegate_other".into(),
            "inv-proxy-1"
        )),
        Some("invalid_request")
    );
    assert_eq!(
        expected_error(eval(
            &|r| r.purpose = "unknown-purpose".into(),
            "inv-proxy-1"
        )),
        Some("invalid_request")
    );
    assert_eq!(
        expected_error(eval(
            &|r| {
                r.target_login = Some("login-user-a".into());
            },
            "inv-proxy-1"
        )),
        Some("invalid_request")
    );
    assert_eq!(
        expected_error(eval(&|r| r.pam_service = "other-pam".into(), "inv-proxy-1")),
        Some("invalid_request")
    );
    assert_eq!(
        expected_error(eval(
            &|r| r.attempt_ref = "attempt-unknown".into(),
            "inv-proxy-1"
        )),
        Some("invalid_request")
    );

    // expired + stale authority -> expired
    assert_eq!(
        expected_error(eval(
            &|r| {
                r.authority_generation = "auth-old".into();
                r.deadline_monotonic_ns = monotonic_now_ns() - 1;
            },
            "inv-proxy-1"
        )),
        Some("expired")
    );
    // target generation stale + bad PAM service -> stale_generation
    let mut unlock_stale = unlock_request(monotonic_now_ns() + 5_000_000_000);
    unlock_stale.target_login_generation = Some("login-gen-old".into());
    unlock_stale.pam_service = "bad-pam".into();
    assert_eq!(
        expected_error(harness.acceptor.evaluate(
            &unlock_stale.with_proxy_invocation("inv-proxy-1"),
            "inv-proxy-1"
        )),
        Some("stale_generation")
    );
    // wrong target ref with current generation -> invalid_request
    let mut unlock_other = unlock_request(monotonic_now_ns() + 5_000_000_000);
    unlock_other.target_login = Some("login-user-b".into());
    assert_eq!(
        expected_error(harness.acceptor.evaluate(
            &unlock_other.with_proxy_invocation("inv-proxy-1"),
            "inv-proxy-1"
        )),
        Some("invalid_request")
    );
    // unauthorized_peer beats expired
    assert_eq!(
        expected_error(eval(
            &|r| {
                r.deadline_monotonic_ns = monotonic_now_ns() - 1;
            },
            "inv-proxy-1"
        )),
        Some("expired")
    );
    let mut wrong_peer_req = live_login_request();
    wrong_peer_req.deadline_monotonic_ns = monotonic_now_ns() - 1;
    wrong_peer_req = wrong_peer_req.with_proxy_invocation("inv-proxy-old");
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&wrong_peer_req, "inv-proxy-1")),
        Some("unauthorized_peer")
    );

    // request_id replay + busy -> invalid_request; then busy alone; then unavailable
    let mut replay = live_login_request();
    replay.request_id = "req-replay".to_string();
    let second = replay.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        harness.acceptor.evaluate(&second, "inv-proxy-1"),
        DelegateDecision::Accepted
    );
    harness.host.set_busy("seat-a", true);
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&second, "inv-proxy-1")),
        Some("invalid_request")
    );
    // new request id while busy -> busy
    let mut busy_req = live_login_request();
    busy_req.request_id = "req-busy".to_string();
    busy_req.attempt_ref = "attempt-login-2".to_string();
    let second = busy_req.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&second, "inv-proxy-1")),
        Some("busy")
    );
    // busy + invalid pam -> invalid_request
    let mut busy_bad_pam = busy_req.clone();
    busy_bad_pam.request_id = "req-busy-bad-pam".to_string();
    busy_bad_pam.pam_service = "other".to_string();
    let second = busy_bad_pam.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&second, "inv-proxy-1")),
        Some("invalid_request")
    );
    harness.host.set_busy("seat-a", false);
    harness.acceptor.finish_attempt("attempt-login");

    // unavailable and internal come from host categories, never fabricated
    harness.host.set_derive_error(Some(HostError::Unavailable));
    let mut unavailable = live_login_request();
    unavailable.request_id = "req-unavailable".to_string();
    unavailable.attempt_ref = "attempt-login-2".to_string();
    let second = unavailable.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&second, "inv-proxy-1")),
        Some("unavailable")
    );
    harness
        .host
        .set_derive_error(Some(HostError::Internal("boom".into())));
    let mut internal = live_login_request();
    internal.request_id = "req-internal".to_string();
    internal.attempt_ref = "attempt-login-2".to_string();
    let second = internal.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&second, "inv-proxy-1")),
        Some("internal")
    );
    harness.host.set_derive_error(None);
    harness.host.set_current_error(Some(HostError::Unavailable));
    let second = base.clone().with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        expected_error(harness.acceptor.evaluate(&second, "inv-proxy-1")),
        Some("unavailable")
    );
    harness.host.set_current_error(None);

    // request_id is consumed per proxy generation: a new generation accepts it.
    let mut new_gen = base.clone();
    new_gen.request_id = "req-other".to_string();
    let _ = new_gen;
    let post_restart = live_login_request();
    let mut post_restart_req = post_restart.clone();
    post_restart_req.request_id = "req-replay".to_string();
    post_restart_req.attempt_ref = "attempt-login-3".to_string();
    let second = post_restart_req.with_proxy_invocation("inv-proxy-2");
    assert_eq!(
        harness.acceptor.evaluate(&second, "inv-proxy-2"),
        DelegateDecision::Accepted
    );
}

#[test]
fn duplicate_request_id_within_one_proxy_generation_is_invalid() {
    let harness = Harness::new();
    let request = live_login_request();
    assert_eq!(harness.delegate(&request), DelegateOutcome::Accepted);
    assert_eq!(
        harness.delegate(&request),
        DelegateOutcome::Rejected(DelegateError::InvalidRequest)
    );
    assert_eq!(harness.host.derive_calls(), 1);
}

#[test]
fn peer_identity_requires_current_unit_generation_live_process_and_socket() {
    let harness = Harness::new();
    let policy = PeerPolicy {
        unit: PROXY_UNIT.to_string(),
        uid: uid(),
        gid: gid(),
        executable: None,
        socket_unit: Some(seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string()),
        socket_path: Some(harness.proxy_path.to_string_lossy().into_owned()),
    };
    let peer = verify_peer_credentials(own_credentials(), harness.manager.as_ref(), &policy)
        .expect("current proxy peer verifies");
    assert_eq!(peer.invocation_id, "inv-proxy-1");

    // Wrong UID / GID.
    assert!(verify_peer_credentials(
        SenderCredentials::from_pid(std::process::id(), uid() + 1, gid()),
        harness.manager.as_ref(),
        &policy
    )
    .is_err());

    // Unit generation change invalidates the pinned peer.
    harness
        .manager
        .update(PROXY_UNIT, |s| s.invocation_id = Some("inv-proxy-2".into()));
    assert!(peer_still_current(&peer, harness.manager.as_ref(), &policy).is_err());
    harness
        .manager
        .update(PROXY_UNIT, |s| s.invocation_id = Some("inv-proxy-1".into()));

    // InvocationID missing.
    harness
        .manager
        .update(PROXY_UNIT, |s| s.invocation_id = None);
    assert!(verify_peer_credentials(own_credentials(), harness.manager.as_ref(), &policy).is_err());
    harness
        .manager
        .update(PROXY_UNIT, |s| s.invocation_id = Some("inv-proxy-1".into()));

    // Wrong unit MainPID (same-UID non-M-5 caller).
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let child_pid = child.id();
    harness
        .manager
        .update(PROXY_UNIT, |s| s.main_pid = Some(child_pid));
    assert!(verify_peer_credentials(own_credentials(), harness.manager.as_ref(), &policy).is_err());
    harness
        .manager
        .update(PROXY_UNIT, |s| s.main_pid = Some(std::process::id()));

    // Wrong socket listen generation.
    harness
        .manager
        .update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |s| {
            s.listen = vec!["/run/seatloom/other.sock".into()]
        });
    assert!(verify_socket_generation(
        harness.manager.as_ref(),
        seatloom_logind::wire::PROXY_SOCKET_UNIT,
        &harness.proxy_path.to_string_lossy(),
        PROXY_UNIT
    )
    .is_err());
    harness
        .manager
        .update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |s| {
            s.listen = vec![harness.proxy_path.to_string_lossy().into_owned()]
        });

    // Dead pidfd.
    child.kill().expect("kill");
    let _ = child.wait();
    assert!(verify_peer_credentials(
        SenderCredentials::from_pid(child_pid, uid(), gid()),
        harness.manager.as_ref(),
        &policy
    )
    .is_err());
}

#[test]
fn unauthenticated_second_hop_closes_without_identity_error_response() {
    let harness = Harness::new();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    harness
        .manager
        .update(PROXY_UNIT, |s| s.main_pid = Some(child.id()));
    let request = live_login_request().with_proxy_invocation("inv-proxy-1");
    let reply = raw_send_request(&harness.delegate_path, &request, Hop::Second);
    assert!(
        reply.is_none(),
        "unauthenticated peer must close without reply"
    );
    assert!(harness.acceptor.instances().is_empty());
    assert_eq!(harness.host.derive_calls(), 0);

    // Restore, connect as verified current proxy but declare a stale generation.
    harness
        .manager
        .update(PROXY_UNIT, |s| s.main_pid = Some(std::process::id()));
    let wrong = live_login_request().with_proxy_invocation("inv-proxy-old");
    let reply = raw_send_request(&harness.delegate_path, &wrong, Hop::Second).expect("reply");
    let parsed = parse_response(&reply, Hop::Second, &wrong).expect("parse");
    assert_eq!(parsed.decision, rejected_code("unauthorized_peer"));
    assert_eq!(harness.host.derive_calls(), 0);
    child.kill().expect("kill");
    let _ = child.wait();
}

#[test]
fn same_uid_non_m5_caller_is_rejected_by_proxy() {
    let harness = Harness::new();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    // seatloomd.service MainPID is another live same-UID process.
    harness
        .manager
        .update(PEER_UNIT, |s| s.main_pid = Some(child.id()));
    let request = live_login_request();
    let reply = raw_send_request(&harness.proxy_path, &request, Hop::First);
    assert!(reply.is_none(), "proxy must reject same-UID non-M-5 caller");
    assert_eq!(harness.host.derive_calls(), 0);

    let client = DelegateClient::new(
        harness.client_config(&harness.proxy_path),
        harness.manager.as_ref(),
    );
    let outcome = client.delegate(&request);
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "{outcome:?}"
    );
    child.kill().expect("kill");
    let _ = child.wait();
}

#[test]
fn proxy_restart_new_invocation_invalidates_old_generation() {
    let harness = Harness::new();
    let policy = PeerPolicy {
        unit: PROXY_UNIT.to_string(),
        uid: uid(),
        gid: gid(),
        executable: None,
        socket_unit: Some(seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string()),
        socket_path: Some(harness.proxy_path.to_string_lossy().into_owned()),
    };
    let old_peer = verify_peer_credentials(own_credentials(), harness.manager.as_ref(), &policy)
        .expect("old generation");
    harness
        .manager
        .update(PROXY_UNIT, |s| s.invocation_id = Some("inv-proxy-2".into()));
    assert!(peer_still_current(&old_peer, harness.manager.as_ref(), &policy).is_err());

    // Request carrying the old InvocationID is refused as unauthorized_peer.
    let mut stale = live_login_request();
    stale.request_id = "req-new-generation".into();
    let second = stale.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        harness.acceptor.evaluate(&second, "inv-proxy-2"),
        DelegateDecision::Rejected(DelegateError::UnauthorizedPeer)
    );
    // The current generation accepts a fresh request and derives a new instance.
    let second = stale.with_proxy_invocation("inv-proxy-2");
    assert_eq!(
        harness.acceptor.evaluate(&second, "inv-proxy-2"),
        DelegateDecision::Accepted
    );
    assert_eq!(harness.acceptor.instances().len(), 1);
}

#[test]
fn second_hop_echoes_proxy_invocation_and_first_hop_strips_it() {
    let harness = Harness::new();
    let mut request = live_login_request();
    request.request_id = "req-second-hop".to_string();
    let second = request.with_proxy_invocation("inv-proxy-1");
    let reply = raw_send_request(&harness.delegate_path, &second, Hop::Second).expect("reply");
    let text = String::from_utf8(reply.clone()).expect("utf8");
    assert!(text.contains(r#""proxy_invocation_id":"inv-proxy-1""#));
    let parsed = parse_response(&reply, Hop::Second, &second).expect("parse second");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);
    harness.acceptor.finish_attempt("attempt-login");

    let mut first_request = live_login_request();
    first_request.request_id = "req-first-hop".to_string();
    first_request.attempt_ref = "attempt-login-2".to_string();
    let reply = raw_send_request(&harness.proxy_path, &first_request, Hop::First).expect("reply");
    let text = String::from_utf8(reply.clone()).expect("utf8");
    assert!(!text.contains("proxy_invocation_id"));
    let parsed = parse_response(&reply, Hop::First, &first_request).expect("parse first");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);
}

#[test]
fn first_hop_request_with_proxy_invocation_is_rejected_locally() {
    let harness = Harness::new();
    let request = live_login_request().with_proxy_invocation("inv-proxy-1");
    let client = DelegateClient::new(
        harness.client_config(&harness.proxy_path),
        harness.manager.as_ref(),
    );
    let outcome = client.delegate(&request);
    assert!(
        matches!(outcome, DelegateOutcome::ProtocolFailure(_)),
        "{outcome:?}"
    );
    assert_eq!(outcome.error_code(), Some("internal"));
    assert_eq!(harness.host.derive_calls(), 0);
}

struct FakeProxy {
    path: PathBuf,
    requests: Arc<AtomicUsize>,
}

fn fake_proxy(
    harness: &Harness,
    name: &str,
    responder: impl Fn(&RequestFields) -> (Duration, Vec<u8>) + Send + 'static,
) -> FakeProxy {
    let path = harness.dir.path().join(name);
    let listener = bind_test_listener(&path, 0o600);
    harness
        .manager
        .update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |s| {
            s.listen = vec![path.to_string_lossy().into_owned()]
        });
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    std::thread::spawn(move || {
        let raw = nix::sys::socket::accept4(listener.as_raw_fd(), SockFlag::SOCK_CLOEXEC)
            .expect("accept");
        let accepted = unsafe { OwnedFd::from_raw_fd(raw) };
        let socket = SeqPacket::new(accepted).expect("seqpacket");
        let peer = SenderCredentials::from_pid(std::process::id(), uid(), gid());
        if let Ok(RecvOutcome::Message(bytes)) = socket.recv(Some(Duration::from_secs(2)), peer) {
            if let Ok(request) = parse_request(&bytes, Hop::First) {
                counter.fetch_add(1, Ordering::SeqCst);
                let (delay, response) = responder(&request);
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                if !response.is_empty() {
                    let _ = socket.send(&response);
                }
            }
        }
    });
    FakeProxy { path, requests }
}

#[test]
fn malformed_or_misbound_responses_fail_local_internal_without_retry() {
    let harness = Harness::new();

    type Mutator = Box<dyn Fn(&RequestFields) -> Vec<u8> + Send + Sync>;
    let cases: Vec<(&str, Mutator)> = vec![
        (
            "missing_field",
            Box::new(|req| {
                let text = String::from_utf8(
                    encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap(),
                )
                .unwrap();
                let value: serde_json::Value = serde_json::from_str(&text).unwrap();
                let mut object = value.as_object().cloned().unwrap();
                object.remove("view_generation");
                serde_json::to_vec(&object).unwrap()
            }),
        ),
        (
            "wrong_binding",
            Box::new(|req| {
                let text = String::from_utf8(
                    encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap(),
                )
                .unwrap();
                text.replace(
                    r#""view_generation":"view-gen-1""#,
                    r#""view_generation":"view-gen-x""#,
                )
                .into_bytes()
            }),
        ),
        (
            "trailing_bytes",
            Box::new(|req| {
                let mut bytes =
                    encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap();
                bytes.extend_from_slice(b" trailing");
                bytes
            }),
        ),
        (
            "unknown_result",
            Box::new(|req| {
                String::from_utf8(
                    encode_response(req, Hop::First, rejected_code("internal")).unwrap(),
                )
                .unwrap()
                .replace(
                    r#""result":"rejected","error":"internal""#,
                    r#""result":"maybe""#,
                )
                .into_bytes()
            }),
        ),
        (
            "unknown_error",
            Box::new(|req| {
                String::from_utf8(
                    encode_response(req, Hop::First, rejected_code("internal")).unwrap(),
                )
                .unwrap()
                .replace(r#""error":"internal""#, r#""error":"mystery""#)
                .into_bytes()
            }),
        ),
        (
            "accepted_with_error",
            Box::new(|req| {
                let text = String::from_utf8(
                    encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap(),
                )
                .unwrap();
                text.replace(
                    r#""result":"accepted""#,
                    r#""result":"accepted","error":"busy""#,
                )
                .into_bytes()
            }),
        ),
    ];
    for (name, mutate) in cases {
        let request = live_login_request();
        let fake = fake_proxy(&harness, &format!("{name}.sock"), move |req| {
            (Duration::ZERO, mutate(req))
        });
        let diag = Diagnostics::recording();
        let outcome = harness.delegate_to(&fake.path, &request, &diag);
        assert!(
            matches!(outcome, DelegateOutcome::ProtocolFailure(_)),
            "case {name}: {outcome:?}"
        );
        assert_eq!(outcome.error_code(), Some("internal"), "case {name}");
        assert_eq!(
            fake.requests.load(Ordering::SeqCst),
            1,
            "case {name} must not retry"
        );
    }
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());
}

#[test]
fn withheld_reply_past_deadline_is_locally_expired_and_late_ready_ignored() {
    let harness = Harness::new();
    let request = login_request(monotonic_now_ns() + 250_000_000);
    let fake = fake_proxy(&harness, "late.sock", |req| {
        let response = encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap();
        (Duration::from_millis(600), response)
    });
    let diag = Diagnostics::recording();
    let started = Instant::now();
    let outcome = harness.delegate_to(&fake.path, &request, &diag);
    let elapsed = started.elapsed();
    assert_eq!(outcome, DelegateOutcome::Expired);
    assert!(
        elapsed < Duration::from_millis(550),
        "must expire at the original deadline: {elapsed:?}"
    );
    assert_eq!(
        fake.requests.load(Ordering::SeqCst),
        1,
        "no reconnect or retry"
    );
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(
        fake.requests.load(Ordering::SeqCst),
        1,
        "late reply must not trigger another request"
    );
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());
}

#[test]
fn timely_rejection_is_not_retried_and_zero_instances_derived() {
    let harness = Harness::new();
    let request = live_login_request();
    let fake = fake_proxy(&harness, "busy.sock", |req| {
        (
            Duration::ZERO,
            encode_response(req, Hop::First, rejected_code("busy")).unwrap(),
        )
    });
    let outcome = harness.delegate_to(&fake.path, &request, &Diagnostics::recording());
    assert_eq!(outcome, DelegateOutcome::Rejected(DelegateError::Busy));
    assert_eq!(fake.requests.load(Ordering::SeqCst), 1);
    assert_eq!(harness.host.derive_calls(), 0);
}

#[test]
fn diagnostics_redact_target_login_generation_and_message_body() {
    let harness = Harness::new();
    let target_login = "secret-target-login";
    let target_gen = "secret-target-gen";
    let body_marker = "secret-body-marker";

    // Rejection with a valid unlock shape carrying non-empty target fields.
    let mut unlock = unlock_request(monotonic_now_ns() + 5_000_000_000);
    unlock.request_id = "req-redact-reject".into();
    unlock.target_login = Some(target_login.into());
    unlock.target_login_generation = Some(target_gen.into());
    let reject_diag = Diagnostics::recording();
    let outcome = harness.delegate_to(&harness.proxy_path, &unlock, &reject_diag);
    assert_eq!(
        outcome,
        DelegateOutcome::Rejected(DelegateError::StaleGeneration)
    );

    // Timeout with a valid unlock shape.
    let mut timeout_unlock = unlock_request(monotonic_now_ns() + 200_000_000);
    timeout_unlock.request_id = "req-redact-timeout".into();
    timeout_unlock.target_login = Some(target_login.into());
    timeout_unlock.target_login_generation = Some(target_gen.into());
    let late = fake_proxy(&harness, "redact-late.sock", |req| {
        (
            Duration::from_millis(600),
            encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap(),
        )
    });
    let timeout_diag = Diagnostics::recording();
    let outcome = harness.delegate_to(&late.path, &timeout_unlock, &timeout_diag);
    assert_eq!(outcome, DelegateOutcome::Expired);

    // Protocol error with a valid unlock shape.
    let mut protocol_unlock = unlock_request(monotonic_now_ns() + 5_000_000_000);
    protocol_unlock.request_id = "req-redact-protocol".into();
    protocol_unlock.target_login = Some(target_login.into());
    protocol_unlock.target_login_generation = Some(target_gen.into());
    let garbage = fake_proxy(&harness, "redact-garbage.sock", move |req| {
        let mut response = encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap();
        response.extend_from_slice(body_marker.as_bytes());
        (Duration::ZERO, response)
    });
    let protocol_diag = Diagnostics::recording();
    let outcome = harness.delegate_to(&garbage.path, &protocol_unlock, &protocol_diag);
    assert!(
        matches!(outcome, DelegateOutcome::ProtocolFailure(_)),
        "{outcome:?}"
    );

    let mut all_records = harness.acceptor_diag.records();
    all_records.extend(harness.proxy_diag.records());
    all_records.extend(reject_diag.records());
    all_records.extend(timeout_diag.records());
    all_records.extend(protocol_diag.records());
    assert!(!all_records.is_empty());
    let serialized = serde_json::to_string(&all_records).expect("serialize");
    for forbidden in [target_login, target_gen, body_marker, "req-unlock"] {
        assert!(
            !serialized.contains(forbidden),
            "diagnostics must not contain {forbidden:?}: {serialized}"
        );
    }
    assert!(serialized.contains(r#""request_id":"req-redact-reject""#));
    assert!(serialized.contains(r#""error":"stale_generation""#));
    assert!(all_records.iter().any(|record| record.monotonic_ns > 0));
    assert!(all_records
        .iter()
        .any(|record| record.authority_generation.is_some()));
}

#[test]
fn socket_endpoint_and_listen_generation_must_match_before_serving() {
    let harness = Harness::new();
    // Mode other than 0600 is refused.
    std::fs::set_permissions(&harness.proxy_path, std::fs::Permissions::from_mode(0o660))
        .expect("chmod");
    assert!(verify_socket_endpoint(&harness.proxy_path, Some(uid()), Some(gid())).is_err());
    std::fs::set_permissions(&harness.proxy_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod");
    verify_socket_endpoint(&harness.proxy_path, Some(uid()), Some(gid())).expect("valid mode");

    // A non-root runtime directory is not accepted as the frozen runtime dir.
    assert!(verify_runtime_directory(harness.dir.path()).is_err());

    // Socket unit must be listening and trigger the proxy service.
    harness
        .manager
        .update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |s| {
            s.triggers = vec!["other.service".into()]
        });
    assert!(verify_socket_generation(
        harness.manager.as_ref(),
        seatloom_logind::wire::PROXY_SOCKET_UNIT,
        &harness.proxy_path.to_string_lossy(),
        PROXY_UNIT
    )
    .is_err());
    harness
        .manager
        .update(seatloom_logind::wire::PROXY_SOCKET_UNIT, |s| {
            s.active_state = "inactive".into();
            s.sub_state = "dead".into();
        });
    assert!(verify_socket_generation(
        harness.manager.as_ref(),
        seatloom_logind::wire::PROXY_SOCKET_UNIT,
        &harness.proxy_path.to_string_lossy(),
        PROXY_UNIT
    )
    .is_err());
}

#[test]
fn socket_unit_generation_replacement_rejects_before_any_instance_is_derived() {
    let harness = Harness::new();
    harness.manager.update(DELEGATE_SOCKET_UNIT, |s| {
        s.invocation_id = Some("inv-delegate-socket-2".into())
    });
    assert!(verify_delegate_listener(harness.manager.as_ref(), &harness.policy).is_err());
    let outcome = harness.delegate(&live_login_request());
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());
}

#[test]
fn listener_identity_replacement_rejects_before_any_instance_is_derived() {
    let harness = Harness::new();
    // The diagnostic-only publish path still binds the proof to the kernel
    // listener found at the just-bound node.
    publish_listener_proof_with_manager(
        &harness.policy,
        "inv-delegate-socket-1",
        None,
        std::process::id(),
    )
    .expect("diagnostic-only publish");
    let verified =
        verify_delegate_listener(harness.manager.as_ref(), &harness.policy).expect("verified");
    let original = verified.proof().clone();

    // A different listening socket cannot be published as this node's proof.
    let other_path = harness.dir.path().join("other-listener.sock");
    let other = bind_test_listener(&other_path, 0o660);
    assert!(verify_inherited_listener_fd(
        other.as_raw_fd(),
        harness.manager.as_ref(),
        &harness.policy
    )
    .is_err());
    assert!(publish_listener_proof(
        &harness.policy,
        "inv-delegate-socket-1",
        Some(other.as_raw_fd()),
    )
    .is_err());

    // Replacing only the listener identity in the proof is rejected.
    let mut replaced = original;
    replaced.socket_cookie ^= 0xffff;
    let bytes = encode_listener_proof(&replaced).expect("encode");
    let proof_fd = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&harness.policy.proof_path)
        .expect("open proof");
    use std::io::Write;
    let mut proof_file = proof_fd;
    proof_file.write_all(bytes.as_bytes()).expect("write proof");
    proof_file.sync_all().expect("sync proof");
    assert!(verify_delegate_listener(harness.manager.as_ref(), &harness.policy).is_err());

    let outcome = harness.delegate(&live_login_request());
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());
}

#[test]
fn path_object_replacement_rejects_before_any_instance_is_derived() {
    use std::os::unix::fs::MetadataExt;

    let harness = Harness::new();
    let old_node = std::fs::symlink_metadata(&harness.delegate_path).expect("old node");
    std::fs::remove_file(&harness.delegate_path).expect("remove old node");
    // A fresh socket at the same path with the same owner and mode is still a
    // different path object than the proof describes.
    let replacement = bind_test_listener(&harness.delegate_path, 0o660);
    let new_node = std::fs::symlink_metadata(&harness.delegate_path).expect("new node");
    assert_eq!(new_node.uid(), uid());
    assert_eq!(new_node.gid(), gid());
    assert_eq!(new_node.permissions().mode() & 0o777, 0o660);
    assert_ne!(
        (old_node.dev(), old_node.ino()),
        (new_node.dev(), new_node.ino())
    );
    assert!(verify_delegate_listener(harness.manager.as_ref(), &harness.policy).is_err());
    let outcome = harness.delegate(&live_login_request());
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "{outcome:?}"
    );
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());

    // Replacing the path with a symlink to another socket is refused too.
    std::fs::remove_file(&harness.delegate_path).expect("remove replacement");
    std::os::unix::fs::symlink(&harness.proxy_path, &harness.delegate_path).expect("symlink");
    assert!(verify_delegate_listener(harness.manager.as_ref(), &harness.policy).is_err());
    let outcome = harness.delegate(&live_login_request());
    assert!(
        matches!(outcome, DelegateOutcome::ConnectionClosed(_)),
        "{outcome:?}"
    );
    drop(replacement);
    assert_eq!(harness.host.derive_calls(), 0);
    assert!(harness.acceptor.instances().is_empty());
}

#[test]
fn live_connection_is_rejected_after_seatloomd_service_generation_changes() {
    let send_second_hop = |socket: &SeqPacket, request: &RequestFields| {
        let bytes = encode_request(request, Hop::Second).expect("encode");
        let iov = [IoSlice::new(&bytes)];
        let send_result = sendmsg::<()>(socket.raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None);
        if let Err(err) = send_result {
            assert!(
                matches!(
                    err,
                    nix::errno::Errno::EPIPE
                        | nix::errno::Errno::ECONNRESET
                        | nix::errno::Errno::ENOTCONN
                ),
                "send: {err}"
            );
        }
    };
    let connect_delegate = |harness: &Harness| {
        let fd = socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .expect("socket");
        let address = UnixAddr::new(&harness.delegate_path).expect("address");
        nix::sys::socket::connect(fd.as_raw_fd(), &address).expect("connect");
        SeqPacket::new(fd).expect("seqpacket")
    };

    // Same input and same connection path without a generation switch passes.
    let control = Harness::new();
    let socket = connect_delegate(&control);
    let accepted_request = live_login_request().with_proxy_invocation("inv-proxy-1");
    send_second_hop(&socket, &accepted_request);
    let reply = match socket.recv(Some(Duration::from_millis(500)), own_credentials()) {
        Ok(RecvOutcome::Message(message)) => message,
        other => panic!("same generation must accept a valid bound attempt: {other:?}"),
    };
    let parsed = parse_response(&reply, Hop::Second, &accepted_request).expect("response");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);
    assert_eq!(control.host.derive_calls(), 1);
    assert_eq!(control.acceptor.instances().len(), 1);

    // A valid attempt on a connection that was already open when the daemon
    // generation changes closes without a reply and derives nothing. The gate
    // proves the handler received the request, verified the old generation,
    // and paused on its first post-receive peer query before the switch.
    let switched = Harness::new();
    let socket = connect_delegate(&switched);
    let (entered, released) = switched.manager.arm_proxy_query_gate();
    let old_request = live_login_request().with_proxy_invocation("inv-proxy-1");
    send_second_hop(&socket, &old_request);
    {
        let (lock, cv) = &*entered;
        let mut entered_flag = lock.lock().expect("entered flag");
        let deadline = Instant::now() + Duration::from_secs(2);
        while !*entered_flag {
            let now = Instant::now();
            assert!(now < deadline, "handler did not reach post-receive query");
            let (guard, _) = cv
                .wait_timeout(entered_flag, deadline - now)
                .expect("wait for handler gate");
            entered_flag = guard;
        }
    }
    switched
        .manager
        .update(PEER_UNIT, |s| s.invocation_id = Some("inv-m5-2".into()));
    {
        let (lock, cv) = &*released;
        *lock.lock().expect("released flag") = true;
        cv.notify_all();
    }
    match socket.recv(Some(Duration::from_millis(500)), own_credentials()) {
        Ok(RecvOutcome::Closed) => {}
        Ok(RecvOutcome::Timeout) => panic!("old connection timed out instead of closing"),
        Ok(RecvOutcome::Message(_)) => panic!("old connection received a reply"),
        Err(err) => panic!("old connection failed with protocol error instead of closing: {err:?}"),
    }
    assert_eq!(switched.host.derive_calls(), 0);
    assert!(switched.acceptor.instances().is_empty());
    let stopped = switched
        .acceptor_service
        .lock()
        .expect("acceptor service")
        .take()
        .expect("acceptor service")
        .join()
        .expect("join old acceptor");
    assert!(
        stopped.is_err(),
        "old acceptor must stop after seatloomd generation change"
    );

    // After recovery only a new submission is accepted on a genuinely new
    // seatloomd generation, reusing the same socket unit listener and proof.
    switched
        .manager
        .update(PEER_UNIT, |s| s.invocation_id = Some("inv-m5-3".into()));
    let recovered_acceptor = switched.rearm_acceptor();
    let recovered = connect_delegate(&switched);
    let mut new_request = live_login_request().with_proxy_invocation("inv-proxy-1");
    new_request.request_id = "req-recovered".to_string();
    new_request.attempt_ref = "attempt-login-2".to_string();
    send_second_hop(&recovered, &new_request);
    let reply = match recovered.recv(Some(Duration::from_millis(500)), own_credentials()) {
        Ok(RecvOutcome::Message(message)) => message,
        other => panic!("recovered generation must accept a new submission: {other:?}"),
    };
    let parsed = parse_response(&reply, Hop::Second, &new_request).expect("response");
    assert_eq!(parsed.decision, DelegateDecision::Accepted);
    assert_eq!(switched.host.derive_calls(), 1);
    assert_eq!(switched.acceptor.instances().len(), 0);
    assert_eq!(recovered_acceptor.instances().len(), 1);
}

#[test]
fn concurrent_same_attempt_or_request_derives_at_most_one_instance() {
    let harness = Harness::new();
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for index in 0..threads {
        let acceptor = Arc::clone(&harness.acceptor);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut request = live_login_request().with_proxy_invocation("inv-proxy-1");
            request.request_id = format!("req-concurrent-{index}");
            request.attempt_ref = "attempt-login-2".to_string();
            barrier.wait();
            acceptor.evaluate(&request, "inv-proxy-1")
        }));
    }
    let decisions: Vec<DelegateDecision> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread"))
        .collect();
    assert_eq!(
        decisions
            .iter()
            .filter(|decision| **decision == DelegateDecision::Accepted)
            .count(),
        1
    );
    assert_eq!(
        decisions
            .iter()
            .filter(
                |decision| **decision == DelegateDecision::Rejected(DelegateError::InvalidRequest)
            )
            .count(),
        threads - 1
    );
    assert_eq!(harness.host.derive_calls(), 1);
    assert_eq!(harness.acceptor.instances().len(), 1);

    let duplicate = Harness::new();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let acceptor = Arc::clone(&duplicate.acceptor);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut request = live_login_request().with_proxy_invocation("inv-proxy-1");
            request.request_id = "req-duplicate-concurrent".to_string();
            request.attempt_ref = "attempt-login-2".to_string();
            barrier.wait();
            acceptor.evaluate(&request, "inv-proxy-1")
        }));
    }
    let decisions: Vec<DelegateDecision> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread"))
        .collect();
    assert_eq!(
        decisions
            .iter()
            .filter(|decision| **decision == DelegateDecision::Accepted)
            .count(),
        1
    );
    assert_eq!(duplicate.host.derive_calls(), 1);
    assert_eq!(duplicate.acceptor.instances().len(), 1);

    // A different attempt on the same Seat is busy until the first finishes.
    let mut next = live_login_request().with_proxy_invocation("inv-proxy-1");
    next.request_id = "req-new-attempt".to_string();
    next.attempt_ref = "attempt-login-3".to_string();
    assert_eq!(
        duplicate.acceptor.evaluate(&next, "inv-proxy-1"),
        DelegateDecision::Rejected(DelegateError::Busy)
    );
    duplicate.acceptor.finish_attempt("attempt-login-2");
    assert_eq!(
        duplicate.acceptor.evaluate(&next, "inv-proxy-1"),
        DelegateDecision::Accepted
    );
    assert_eq!(duplicate.host.derive_calls(), 2);
    assert_eq!(duplicate.acceptor.instances().len(), 2);
}

struct DelayingManager {
    inner: Arc<FakeManager>,
    delay: Mutex<Option<Duration>>,
}

impl ServiceManager for DelayingManager {
    fn unit_state(&self, unit: &str) -> Result<Option<UnitState>, String> {
        let delay = self.delay.lock().expect("delay").take();
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
        self.inner.unit_state(unit)
    }
}

#[test]
fn absolute_deadline_covers_pre_operations_and_post_receive_processing() {
    let harness = Harness::new();
    let delaying = Arc::new(DelayingManager {
        inner: Arc::clone(&harness.manager),
        delay: Mutex::new(Some(Duration::from_millis(400))),
    });
    let pre_op = fake_proxy(&harness, "pre-op.sock", |req| {
        (
            Duration::ZERO,
            encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap(),
        )
    });
    let request = login_request(monotonic_now_ns() + 200_000_000);
    let client = DelegateClient::new(
        ClientConfig {
            uid: uid(),
            gid: gid(),
            socket_path: pre_op.path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            proxy_executable: None,
        },
        delaying.as_ref(),
    );
    let started = Instant::now();
    assert_eq!(client.delegate(&request), DelegateOutcome::Expired);
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert_eq!(pre_op.requests.load(Ordering::SeqCst), 0);

    let harness = Harness::new();
    let delaying = Arc::new(DelayingManager {
        inner: Arc::clone(&harness.manager),
        delay: Mutex::new(None),
    });
    let closure_delay = Arc::clone(&delaying);
    let post = fake_proxy(&harness, "post-recv.sock", move |req| {
        *closure_delay.delay.lock().expect("delay") = Some(Duration::from_millis(300));
        (
            Duration::ZERO,
            encode_response(req, Hop::First, DelegateDecision::Accepted).unwrap(),
        )
    });
    let request = login_request(monotonic_now_ns() + 250_000_000);
    let client = DelegateClient::new(
        ClientConfig {
            uid: uid(),
            gid: gid(),
            socket_path: post.path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            proxy_executable: None,
        },
        delaying.as_ref(),
    );
    let started = Instant::now();
    assert_eq!(client.delegate(&request), DelegateOutcome::Expired);
    assert!(started.elapsed() >= Duration::from_millis(250));
    assert_eq!(post.requests.load(Ordering::SeqCst), 1);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(post.requests.load(Ordering::SeqCst), 1);
    assert_eq!(harness.host.derive_calls(), 0);
}

#[derive(Default)]
struct ExecutorStats {
    calls: AtomicUsize,
    authenticates: AtomicUsize,
    session_opens: AtomicUsize,
    session_closes: AtomicUsize,
    gates: Mutex<Vec<String>>,
}

struct SmokingExecutorFactory {
    stats: Arc<ExecutorStats>,
    corrupt_ready_binding: bool,
}

impl ExecutorFactory for SmokingExecutorFactory {
    fn derive(&self, _instance_id: &str, _pam_service: &str) -> Result<SpawnedExecutor, HostError> {
        self.stats.calls.fetch_add(1, Ordering::SeqCst);
        let stats = Arc::clone(&self.stats);
        let corrupt_ready_binding = self.corrupt_ready_binding;
        let (parent, child) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|err| HostError::Internal(err.to_string()))?;
        std::thread::spawn(move || {
            let socket = SeqPacket::new(child).expect("executor child socket");
            let expected = SenderCredentials::from_pid(std::process::id(), uid(), gid());
            let Ok(RecvOutcome::Message(bytes)) =
                socket.recv(Some(Duration::from_secs(2)), expected)
            else {
                return;
            };
            let Ok(ExecutorFrame::Verify { binding }) =
                serde_json::from_slice::<ExecutorFrame>(&bytes)
            else {
                return;
            };
            let mut echo = binding.clone();
            if corrupt_ready_binding {
                echo.attempt_ref.push_str("-wrong");
            }
            let ready = serde_json::to_vec(&ExecutorFrame::Ready {
                version: 1,
                binding: echo,
            })
            .expect("ready");
            if socket.send(&ready).is_err() {
                return;
            }
            let Ok(RecvOutcome::Message(bytes)) =
                socket.recv(Some(Duration::from_secs(2)), expected)
            else {
                return;
            };
            let Ok(ExecutorFrame::Authenticate { request }) =
                serde_json::from_slice::<ExecutorFrame>(&bytes)
            else {
                return;
            };
            stats.authenticates.fetch_add(1, Ordering::SeqCst);
            let gate =
                |stage: &str, opens: bool, tracked: &ExecutorStats, socket: &SeqPacket| -> bool {
                    tracked.gates.lock().expect("gates").push(stage.to_string());
                    let request = serde_json::to_vec(&ExecutorFrame::GateRequest {
                        stage: stage.to_string(),
                    })
                    .expect("gate request");
                    if socket.send(&request).is_err() {
                        return false;
                    }
                    let Ok(RecvOutcome::Message(bytes)) =
                        socket.recv(Some(Duration::from_secs(2)), expected)
                    else {
                        return false;
                    };
                    match serde_json::from_slice::<ExecutorFrame>(&bytes) {
                        Ok(ExecutorFrame::GateDecision { allowed: true }) => {
                            if opens {
                                tracked.session_opens.fetch_add(1, Ordering::SeqCst);
                            }
                            let result = serde_json::to_vec(&ExecutorFrame::GateResult { code: 0 })
                                .expect("gate result");
                            socket.send(&result).is_ok()
                        }
                        _ => false,
                    }
                };
            let unlock = request.purpose == "unlock";
            let mut opened = false;
            let allowed = if unlock {
                gate("session", false, &stats, &socket)
            } else {
                gate("credentials", false, &stats, &socket) && {
                    opened = gate("session", true, &stats, &socket);
                    opened
                }
            };
            if !allowed {
                let response = ExecutorFrame::Outcome(ExecutorResponse {
                    result: "unavailable".to_string(),
                    identity: None,
                    error: Some("attempt is no longer current".to_string()),
                });
                let _ = socket.send(&serde_json::to_vec(&response).expect("outcome"));
            } else {
                let response = ExecutorFrame::Outcome(ExecutorResponse {
                    result: "success".to_string(),
                    identity: Some(ExecutorIdentity {
                        name: "alice".to_string(),
                        uid: 1000,
                        gid: 1000,
                        home: "/home/alice".to_string(),
                        shell: "/bin/sh".to_string(),
                        pam_env: Vec::new(),
                    }),
                    error: None,
                });
                let _ = socket.send(&serde_json::to_vec(&response).expect("outcome"));
            }
            loop {
                match socket.recv(Some(Duration::from_secs(2)), expected) {
                    Ok(RecvOutcome::Message(bytes)) => {
                        if matches!(
                            serde_json::from_slice::<ExecutorFrame>(&bytes),
                            Ok(ExecutorFrame::Close)
                        ) {
                            if opened {
                                stats.session_closes.fetch_add(1, Ordering::SeqCst);
                            }
                            let ack = serde_json::to_vec(&ExecutorFrame::Closed { ok: true })
                                .expect("closed");
                            let _ = socket.send(&ack);
                            return;
                        }
                    }
                    _ => {
                        if opened {
                            stats.session_closes.fetch_add(1, Ordering::SeqCst);
                        }
                        return;
                    }
                }
            }
        });
        Ok(SpawnedExecutor {
            endpoint: SeqPacket::new(parent).expect("executor parent socket"),
            peer_pid: std::process::id(),
            peer_uid: uid(),
            peer_gid: gid(),
            peer_pidfd: seatloom_logind::trust::open_process_pidfd(std::process::id())
                .expect("executor pidfd"),
            peer_start_time: seatloom_logind::trust::process_start_time(std::process::id())
                .expect("executor start time"),
            child: None,
        })
    }
}

struct AllowAll;

impl AuthPermit for AllowAll {
    fn permit(&mut self, _stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32> {
        Some(effect())
    }
}

struct DenySessionPermit;

impl AuthPermit for DenySessionPermit {
    fn permit(&mut self, stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32> {
        match stage {
            AuthStage::Credentials => Some(effect()),
            AuthStage::Session => None,
        }
    }
}

fn login_auth_request(attempt_id: u64) -> AuthRequest {
    AuthRequest {
        account: "alice".to_string(),
        secret: Secret::from_bytes(b"correct horse".to_vec()),
        seat_id: 1,
        seat_generation: 1,
        challenge_id: 1,
        challenge_generation: 1,
        purpose: AuthPurpose::Login,
        pam_service: "seatloom".to_string(),
        deadline_monotonic_ns: monotonic_now_ns() + 5_000_000_000,
        config_generation: "cfg-gen-1".to_string(),
        attempt_id,
        view_generation: 1,
    }
}

struct FormalFixture {
    _dir: tempfile::TempDir,
    _manager: Arc<FakeManager>,
    acceptor: Arc<DelegationAcceptor>,
    auth: Arc<dyn Authenticator>,
    host: Arc<LoginDelegationHost>,
}

fn formal_setup(factory: Arc<dyn ExecutorFactory>) -> FormalFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let manager = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    manager.update(DELEGATE_SOCKET_UNIT, |state| {
        state.sub_state = "running".to_string();
    });
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        delegate_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let proxy_listener = bind_test_listener(&proxy_path, 0o600);
    let delegate_listener = bind_test_listener(&delegate_path, 0o660);
    publish_listener_proof(
        &policy,
        "inv-delegate-socket-1",
        Some(delegate_listener.as_raw_fd()),
    )
    .expect("listener proof");
    let proxy = Arc::new(Proxy::new(
        ProxyConfig {
            uid: uid(),
            gid: gid(),
            delegate_socket: delegate_path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            socket_path: proxy_path.clone(),
            peer_executable: None,
            delegate_policy: policy.clone(),
            request_read_timeout: Duration::from_secs(2),
        },
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        Arc::new(Diagnostics::recording()),
    ));
    proxy.verify_listen_generation().expect("listen generation");
    let proxy_thread = Arc::clone(&proxy);
    std::thread::spawn(move || serve_listener(proxy_thread, proxy_listener));
    let config = DelegationConfig {
        uid: uid(),
        gid: gid(),
        proxy_executable: None,
        delegate_policy: policy.clone(),
        request_read_timeout: Duration::from_secs(2),
    };
    let client_config = ClientConfig {
        uid: uid(),
        gid: gid(),
        socket_path: proxy_path.clone(),
        socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
        proxy_executable: None,
    };
    let (acceptor, auth, host) = assemble_login_authority(
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        delegate_listener,
        config,
        client_config,
        factory,
        Arc::new(Diagnostics::recording()),
        "seatloom".to_string(),
    )
    .expect("formal assembly");
    FormalFixture {
        _dir: dir,
        _manager: manager,
        acceptor,
        auth,
        host,
    }
}

#[test]
fn formal_assembly_uses_authoritative_provider_updates_instead_of_first_request_seeding() {
    let stats = Arc::new(ExecutorStats::default());
    let factory = Arc::new(SmokingExecutorFactory {
        stats: Arc::clone(&stats),
        corrupt_ready_binding: false,
    });
    let fixture = formal_setup(factory);
    let auth = fixture.auth;
    let host = fixture.host;

    // No authority snapshot exists yet: the first submission must not seed
    // generations or seats from its own fields.
    let error = auth
        .start(login_auth_request(1))
        .err()
        .expect("unpublished authority state must reject");
    assert!(error.contains("unavailable"), "unexpected error: {error}");
    assert_eq!(host.derive_calls(), 0);
    assert_eq!(stats.calls.load(Ordering::SeqCst), 0);

    let state = Arc::new(Mutex::new(formal_current_state()));
    let provider_state = Arc::clone(&state);
    host.set_state_provider(Arc::new(move |seat_ref| {
        if seat_ref != "1" {
            return Err(HostError::Unavailable);
        }
        Ok(provider_state.lock().expect("authority state").clone())
    }));
    let pending = auth
        .start(login_auth_request(1))
        .expect("current authority submission");
    match pending.finish(&mut AllowAll) {
        AuthDecision::Success { session, .. } => drop(session),
        _ => panic!("current submission must succeed"),
    }
    assert_eq!(host.derive_calls(), 1);

    // A normal generation advance published through the provider rejects the
    // old generation without deriving another instance.
    {
        let mut current = state.lock().expect("authority state");
        current.authority_generation = "2".to_string();
        current.view_generation = "2".to_string();
        current.config_generation = "cfg-gen-2".to_string();
        current.seats = vec![SeatState {
            seat_ref: "1".to_string(),
            device_route_generation: "2".to_string(),
        }];
    }
    let stale = match auth.start(login_auth_request(2)) {
        Err(reason) => reason,
        Ok(_) => panic!("old generation must be rejected before derivation"),
    };
    assert!(stale.contains("stale_generation"), "{stale}");
    assert_eq!(host.derive_calls(), 1);

    let mut current_request = login_auth_request(3);
    current_request.seat_generation = 2;
    current_request.view_generation = 2;
    current_request.config_generation = "cfg-gen-2".to_string();
    let pending = auth
        .start(current_request)
        .expect("new generation submission");
    match pending.finish(&mut AllowAll) {
        AuthDecision::Success { session, .. } => drop(session),
        _ => panic!("new generation must succeed"),
    }
    assert_eq!(host.derive_calls(), 2);
}

struct ChildExecutorFactory {
    child_pids: Arc<Mutex<Vec<u32>>>,
}

impl ExecutorFactory for ChildExecutorFactory {
    fn derive(&self, _instance_id: &str, _pam_service: &str) -> Result<SpawnedExecutor, HostError> {
        let child = Command::new("sleep")
            .arg("30")
            .spawn()
            .map_err(|err| HostError::Internal(err.to_string()))?;
        self.child_pids.lock().expect("child pids").push(child.id());
        let (parent, child_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|err| HostError::Internal(err.to_string()))?;
        std::thread::spawn(move || {
            let socket = SeqPacket::new(child_fd).expect("executor child socket");
            let expected = SenderCredentials::from_pid(std::process::id(), uid(), gid());
            let Ok(RecvOutcome::Message(bytes)) =
                socket.recv(Some(Duration::from_secs(2)), expected)
            else {
                return;
            };
            let Ok(ExecutorFrame::Verify { binding }) =
                serde_json::from_slice::<ExecutorFrame>(&bytes)
            else {
                return;
            };
            let ready = serde_json::to_vec(&ExecutorFrame::Ready {
                version: 1,
                binding,
            })
            .expect("ready");
            if socket.send(&ready).is_err() {
                return;
            }
            loop {
                match socket.recv(Some(Duration::from_secs(5)), expected) {
                    Ok(RecvOutcome::Message(bytes)) => {
                        if matches!(
                            serde_json::from_slice::<ExecutorFrame>(&bytes),
                            Ok(ExecutorFrame::Close)
                        ) {
                            let ack = serde_json::to_vec(&ExecutorFrame::Closed { ok: true })
                                .expect("closed");
                            let _ = socket.send(&ack);
                            return;
                        }
                    }
                    _ => return,
                }
            }
        });
        Ok(SpawnedExecutor {
            endpoint: SeqPacket::new(parent).expect("executor parent socket"),
            peer_pid: std::process::id(),
            peer_uid: uid(),
            peer_gid: gid(),
            peer_pidfd: seatloom_logind::trust::open_process_pidfd(std::process::id())
                .expect("executor pidfd"),
            peer_start_time: seatloom_logind::trust::process_start_time(std::process::id())
                .expect("executor start time"),
            child: Some(child),
        })
    }
}

fn wait_until_process_gone(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while Path::new(&format!("/proc/{pid}")).exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "executor child {pid} must be reaped"
    );
}

#[test]
fn dropping_a_ready_login_pending_reaps_child_and_releases_the_seat_placeholder() {
    let pids = Arc::new(Mutex::new(Vec::new()));
    let factory = Arc::new(ChildExecutorFactory {
        child_pids: Arc::clone(&pids),
    });
    let fixture = formal_setup(factory);
    fixture.host.publish_state(formal_current_state());
    let pending = fixture.auth.start(login_auth_request(1)).expect("ready");
    assert_eq!(fixture.acceptor.instances().len(), 1);
    let first_pid = *pids.lock().expect("pids").first().expect("first child");
    assert!(Path::new(&format!("/proc/{first_pid}")).exists());

    drop(pending);
    wait_until_process_gone(first_pid);
    assert_eq!(fixture.acceptor.instances().len(), 0);

    // The Seat placeholder is released by cancellation as well: a new valid
    // attempt on the same Seat is accepted after the dropped one cleans up.
    let pending = fixture
        .auth
        .start(login_auth_request(2))
        .expect("seat released after cancelled ready");
    assert_eq!(fixture.acceptor.instances().len(), 1);
    let second_pid = pids.lock().expect("pids")[1];
    drop(pending);
    wait_until_process_gone(second_pid);
    assert_eq!(fixture.acceptor.instances().len(), 0);
}

#[test]
fn formal_login_assembly_derives_once_and_fails_closed_when_proof_is_lost() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let manager = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    manager.update(DELEGATE_SOCKET_UNIT, |state| {
        state.sub_state = "running".to_string();
    });
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        delegate_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let proxy_listener = bind_test_listener(&proxy_path, 0o600);
    let delegate_listener = bind_test_listener(&delegate_path, 0o660);
    publish_listener_proof(
        &policy,
        "inv-delegate-socket-1",
        Some(delegate_listener.as_raw_fd()),
    )
    .expect("listener proof");
    let proxy = Arc::new(Proxy::new(
        ProxyConfig {
            uid: uid(),
            gid: gid(),
            delegate_socket: delegate_path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            socket_path: proxy_path.clone(),
            peer_executable: None,
            delegate_policy: policy.clone(),
            request_read_timeout: Duration::from_secs(2),
        },
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        Arc::new(Diagnostics::recording()),
    ));
    proxy.verify_listen_generation().expect("listen generation");
    let proxy_thread = Arc::clone(&proxy);
    std::thread::spawn(move || serve_listener(proxy_thread, proxy_listener));
    let stats = Arc::new(ExecutorStats::default());
    let factory = Arc::new(SmokingExecutorFactory {
        stats: Arc::clone(&stats),
        corrupt_ready_binding: false,
    });
    let config = DelegationConfig {
        uid: uid(),
        gid: gid(),
        proxy_executable: None,
        delegate_policy: policy.clone(),
        request_read_timeout: Duration::from_secs(2),
    };
    let client_config = ClientConfig {
        uid: uid(),
        gid: gid(),
        socket_path: proxy_path.clone(),
        socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
        proxy_executable: None,
    };
    let (acceptor, auth, host) = assemble_login_authority(
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        delegate_listener,
        config,
        client_config,
        factory,
        Arc::new(Diagnostics::recording()),
        "seatloom".to_string(),
    )
    .expect("formal assembly");
    host.publish_state(formal_current_state());
    assert!(auth.authority_available());
    let pending = auth.start(login_auth_request(1)).expect("login start");
    let decision = pending.finish(&mut AllowAll);
    match decision {
        AuthDecision::Success { identity, session } => {
            assert_eq!(identity.name, "alice");
            assert_eq!(stats.session_opens.load(Ordering::SeqCst), 1);
            assert!(session.is_some());
            assert_eq!(acceptor.instances().len(), 1);
            drop(session);
        }
        AuthDecision::Denied => panic!("unexpected denied decision"),
        AuthDecision::Unavailable(reason) => panic!("unexpected unavailable decision: {reason}"),
    }
    for _ in 0..200 {
        if stats.session_closes.load(Ordering::SeqCst) == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(stats.session_closes.load(Ordering::SeqCst), 1);
    assert_eq!(stats.calls.load(Ordering::SeqCst), 1);
    assert_eq!(acceptor.instances().len(), 0);

    // Session open is gated: a withdrawn Session stage never opens PAM.
    let pending = auth
        .start(login_auth_request(2))
        .expect("second login start");
    match pending.finish(&mut DenySessionPermit) {
        AuthDecision::Unavailable(_) => {}
        _ => panic!("denied session gate must fail closed"),
    }
    assert_eq!(stats.session_opens.load(Ordering::SeqCst), 1);
    assert_eq!(stats.session_closes.load(Ordering::SeqCst), 1);
    assert_eq!(acceptor.instances().len(), 0);

    // Unlock gates but never opens a user session.
    let mut unlock = login_auth_request(3);
    unlock.purpose = AuthPurpose::Unlock;
    let pending = auth.start(unlock).expect("unlock start");
    match pending.finish(&mut AllowAll) {
        AuthDecision::Success { session, .. } => assert!(session.is_none()),
        _ => panic!("unlock must succeed without a session"),
    }
    assert_eq!(stats.session_opens.load(Ordering::SeqCst), 1);
    assert_eq!(stats.session_closes.load(Ordering::SeqCst), 1);
    assert_eq!(stats.calls.load(Ordering::SeqCst), 3);
    assert_eq!(acceptor.instances().len(), 0);

    // Losing the listener proof makes the authority unavailable before any
    // attempt is prepared or derived, with no in-process PAM fallback.
    std::fs::remove_file(&policy.proof_path).expect("remove proof");
    assert!(!auth.authority_available());
    let started = auth.start(login_auth_request(2));
    assert!(started.is_err());
    assert_eq!(stats.calls.load(Ordering::SeqCst), 3);
    assert_eq!(acceptor.instances().len(), 0);
}

#[test]
fn executor_ready_must_echo_the_attempt_binding_before_any_secret_is_sent() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let manager = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        delegate_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let proxy_listener = bind_test_listener(&proxy_path, 0o600);
    let delegate_listener = bind_test_listener(&delegate_path, 0o660);
    publish_listener_proof(
        &policy,
        "inv-delegate-socket-1",
        Some(delegate_listener.as_raw_fd()),
    )
    .expect("listener proof");
    let proxy = Arc::new(Proxy::new(
        ProxyConfig {
            uid: uid(),
            gid: gid(),
            delegate_socket: delegate_path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            socket_path: proxy_path.clone(),
            peer_executable: None,
            delegate_policy: policy.clone(),
            request_read_timeout: Duration::from_secs(2),
        },
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        Arc::new(Diagnostics::recording()),
    ));
    proxy.verify_listen_generation().expect("listen generation");
    let proxy_thread = Arc::clone(&proxy);
    std::thread::spawn(move || serve_listener(proxy_thread, proxy_listener));
    let stats = Arc::new(ExecutorStats::default());
    let factory = Arc::new(SmokingExecutorFactory {
        stats: Arc::clone(&stats),
        corrupt_ready_binding: true,
    });
    let (acceptor, auth, host) = assemble_login_authority(
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        delegate_listener,
        DelegationConfig {
            uid: uid(),
            gid: gid(),
            proxy_executable: None,
            delegate_policy: policy.clone(),
            request_read_timeout: Duration::from_secs(2),
        },
        ClientConfig {
            uid: uid(),
            gid: gid(),
            socket_path: proxy_path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            proxy_executable: None,
        },
        factory,
        Arc::new(Diagnostics::recording()),
        "seatloom".to_string(),
    )
    .expect("formal assembly");
    host.publish_state(formal_current_state());
    assert!(auth.authority_available());
    let error = auth
        .start(login_auth_request(1))
        .err()
        .expect("corrupt ready echo must fail start");
    assert!(
        error.contains("executor ready") || error.contains("binding"),
        "unexpected error: {error}"
    );
    assert_eq!(stats.calls.load(Ordering::SeqCst), 1);
    assert_eq!(stats.authenticates.load(Ordering::SeqCst), 0);
    assert_eq!(stats.session_opens.load(Ordering::SeqCst), 0);
    assert_eq!(acceptor.instances().len(), 0);
}

#[test]
fn login_host_keeps_each_seat_and_publishes_authoritative_revocation() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let manager = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        delegate_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let proxy_listener = bind_test_listener(&proxy_path, 0o600);
    let delegate_listener = bind_test_listener(&delegate_path, 0o660);
    publish_listener_proof(
        &policy,
        "inv-delegate-socket-1",
        Some(delegate_listener.as_raw_fd()),
    )
    .expect("listener proof");
    let proxy = Arc::new(Proxy::new(
        ProxyConfig {
            uid: uid(),
            gid: gid(),
            delegate_socket: delegate_path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            socket_path: proxy_path.clone(),
            peer_executable: None,
            delegate_policy: policy.clone(),
            request_read_timeout: Duration::from_secs(2),
        },
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        Arc::new(Diagnostics::recording()),
    ));
    proxy.verify_listen_generation().expect("listen generation");
    let proxy_thread = Arc::clone(&proxy);
    std::thread::spawn(move || serve_listener(proxy_thread, proxy_listener));
    let stats = Arc::new(ExecutorStats::default());
    let factory = Arc::new(SmokingExecutorFactory {
        stats: Arc::clone(&stats),
        corrupt_ready_binding: false,
    });
    let host = Arc::new(LoginDelegationHost::new(
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        policy.clone(),
        factory,
    ));
    let config = DelegationConfig {
        uid: uid(),
        gid: gid(),
        proxy_executable: None,
        delegate_policy: policy.clone(),
        request_read_timeout: Duration::from_secs(2),
    };
    let acceptor = Arc::new(DelegationAcceptor::new(
        config,
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        Arc::clone(&host) as Arc<dyn DelegationHost>,
        Arc::new(Diagnostics::recording()),
    ));
    acceptor
        .prepare_start_listener(delegate_listener.as_raw_fd())
        .expect("arm delegate listener");
    let serve_acceptor = Arc::clone(&acceptor);
    std::thread::spawn(move || serve_start_listener(serve_acceptor, delegate_listener));
    let auth = DelegationAuthenticator::new(
        Arc::clone(&manager) as Arc<dyn ServiceManager>,
        ClientConfig {
            uid: uid(),
            gid: gid(),
            socket_path: proxy_path.clone(),
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            proxy_executable: None,
        },
        Arc::clone(&host),
        Arc::clone(&acceptor),
        Arc::new(Diagnostics::recording()),
        "seatloom".to_string(),
    );

    host.publish_state(formal_current_state());

    let mut seat1 = login_auth_request(1);
    seat1.seat_id = 1;
    let session1 = match auth
        .start(seat1)
        .expect("seat 1 start")
        .finish(&mut AllowAll)
    {
        AuthDecision::Success { session, .. } => session.expect("seat 1 session"),
        _ => panic!("seat 1 first login failed"),
    };
    let mut seat2 = login_auth_request(2);
    seat2.seat_id = 2;
    let session2 = match auth
        .start(seat2)
        .expect("seat 2 start")
        .finish(&mut AllowAll)
    {
        AuthDecision::Success { session, .. } => session.expect("seat 2 session"),
        _ => panic!("seat 2 first login failed"),
    };
    let state = host.current_state("1").expect("authoritative state");
    assert_eq!(state.seats.len(), 2);
    assert_eq!(host.derive_calls(), 2);
    assert_eq!(acceptor.instances().len(), 2);

    // A live PAM session lease is not an unresolved authentication
    // transaction: the same Seat can unlock while the login session is held.
    let mut unlock = login_auth_request(3);
    unlock.seat_id = 1;
    unlock.purpose = AuthPurpose::Unlock;
    match auth
        .start(unlock)
        .expect("same-seat unlock with live session lease")
        .finish(&mut AllowAll)
    {
        AuthDecision::Success { session, .. } => assert!(session.is_none()),
        _ => panic!("unlock with live session lease failed"),
    }
    assert_eq!(host.derive_calls(), 3);

    // A genuinely unresolved authentication transaction still excludes the
    // Seat until it is settled or dropped.
    let pending = auth
        .start(login_auth_request(4))
        .expect("pending authentication starts");
    assert_eq!(host.derive_calls(), 4);
    let error = auth
        .start({
            let mut busy = login_auth_request(5);
            busy.seat_id = 1;
            busy
        })
        .err()
        .expect("an unresolved authentication rejects another attempt");
    assert!(error.contains("busy"), "unexpected busy error: {error}");
    assert_eq!(host.derive_calls(), 4);
    drop(pending);
    let mut same_seat_again = login_auth_request(6);
    same_seat_again.seat_id = 1;
    let session3 = match auth
        .start(same_seat_again)
        .expect("dropped attempt releases the Seat")
        .finish(&mut AllowAll)
    {
        AuthDecision::Success { session, .. } => session.expect("session"),
        _ => panic!("login after dropped attempt failed"),
    };
    assert_eq!(host.derive_calls(), 5);

    host.publish_state(CurrentState {
        authority_generation: "auth-gen-2".to_string(),
        view_generation: state.view_generation.clone(),
        config_generation: state.config_generation.clone(),
        pam_service: state.pam_service.clone(),
        seats: state.seats.clone(),
        logins: Vec::<LoginGeneration>::new(),
    });
    let error = auth
        .start({
            let mut revoked = login_auth_request(7);
            revoked.seat_id = 2;
            revoked
        })
        .err()
        .expect("stale authority generation must be rejected");
    assert!(
        error.contains("stale_generation"),
        "unexpected stale error: {error}"
    );
    assert_eq!(host.derive_calls(), 5);
    drop(session1);
    drop(session2);
    drop(session3);
    for _ in 0..200 {
        if acceptor.instances().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(acceptor.instances().is_empty());
}

#[test]
fn listener_state_running_is_live_and_inactive_is_rejected() {
    let harness = Harness::new();
    harness.manager.update(DELEGATE_SOCKET_UNIT, |state| {
        state.sub_state = "running".to_string();
    });
    assert!(verify_delegate_listener(harness.manager.as_ref(), &harness.policy).is_ok());
    harness.manager.update(DELEGATE_SOCKET_UNIT, |state| {
        state.active_state = "inactive".to_string();
        state.sub_state = "dead".to_string();
    });
    assert!(verify_delegate_listener(harness.manager.as_ref(), &harness.policy).is_err());
}

#[test]
fn listener_reclaim_preserves_unknown_replacement_and_no_fd_publish_requires_manager_holder() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let socket_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        socket_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let listener = bind_test_listener(&socket_path, 0o660);
    publish_listener_proof(&policy, "inv-delegate-socket-1", Some(listener.as_raw_fd()))
        .expect("proof");
    assert!(reclaim_listener_endpoint(&policy, "inv-other-generation").is_err());
    assert!(socket_path.exists());
    assert!(proof_path.exists());
    reclaim_listener_endpoint(&policy, "inv-delegate-socket-1").expect("reclaim");
    assert!(!socket_path.exists());
    assert!(!proof_path.exists());
    drop(listener);

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let socket_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        socket_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let original = bind_test_listener(&socket_path, 0o660);
    publish_listener_proof(&policy, "inv-delegate-socket-1", Some(original.as_raw_fd()))
        .expect("proof");
    std::fs::remove_file(&socket_path).expect("unlink original node");
    let replacement = bind_test_listener(&socket_path, 0o660);
    let replacement_meta = std::fs::symlink_metadata(&socket_path).expect("replacement node");
    assert!(reclaim_listener_endpoint(&policy, "inv-delegate-socket-1").is_err());
    let after = std::fs::symlink_metadata(&socket_path).expect("replacement preserved");
    assert_eq!(
        (after.dev(), after.ino()),
        (replacement_meta.dev(), replacement_meta.ino())
    );
    assert!(proof_path.exists());
    drop(replacement);
    drop(original);

    // No-fd publication needs an independently checkable manager holder; an
    // unrelated live process that holds no listener cannot publish.
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let socket_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        socket_path.clone(),
        proof_path.clone(),
        uid(),
        gid(),
    );
    let listener = bind_test_listener(&socket_path, 0o660);
    publish_listener_proof_with_manager(&policy, "inv-delegate-socket-1", None, std::process::id())
        .expect("manager that holds the matching listener publishes without an fd");
    let other_path = dir.path().join("other-listener.sock");
    let mut other_holder = spawn_reply_child(&other_path);
    let error = publish_listener_proof_with_manager(
        &policy,
        "inv-delegate-socket-1",
        None,
        other_holder.id(),
    )
    .expect_err("a manager holding a different listener must not publish");
    assert!(
        error.contains("does not hold"),
        "unexpected holder error: {error}"
    );
    let _ = other_holder.kill();
    let _ = other_holder.wait();
    let mut unrelated = Command::new("sleep")
        .arg("5")
        .spawn()
        .expect("spawn unrelated process");
    assert!(publish_listener_proof_with_manager(
        &policy,
        "inv-delegate-socket-1",
        None,
        unrelated.id()
    )
    .is_err());
    let _ = unrelated.kill();
    let _ = unrelated.wait();
    drop(listener);
}

#[test]
fn second_hop_final_recheck_after_deadline_revokes_the_derived_instance() {
    let harness = Harness::new();
    let manager = harness.manager.clone();
    harness
        .host
        .set_derive_hook(move || manager.delay_next_query(Duration::from_millis(400)));
    let mut request = login_request(monotonic_now_ns() + 300_000_000);
    request.request_id = "req-post-accept-deadline".to_string();
    let second = request.with_proxy_invocation("inv-proxy-1");
    let bytes = encode_request(&second, Hop::Second).expect("encode second hop");
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .expect("socket");
    let address = UnixAddr::new(&harness.delegate_path).expect("address");
    nix::sys::socket::connect(fd.as_raw_fd(), &address).expect("connect");
    let sock = SeqPacket::new(fd).expect("seqpacket");
    sock.send(&bytes).expect("send");
    let reply = match sock
        .recv(Some(Duration::from_secs(2)), own_credentials())
        .expect("recv")
    {
        RecvOutcome::Message(message) => message,
        other => panic!("expected a rejected reply, got {other:?}"),
    };
    let parsed = parse_response(&reply, Hop::Second, &second).expect("parse response");
    assert_eq!(
        parsed.decision,
        DelegateDecision::Rejected(DelegateError::Expired)
    );
    assert_eq!(harness.host.derive_calls(), 1);
    assert!(harness.acceptor.instances().is_empty());
    assert!(harness.host.state.lock().expect("host").discarded >= 1);
}

#[test]
fn second_hop_send_failure_after_acceptance_revokes_the_derived_instance() {
    let harness = Harness::new();
    let (client_end, server_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");
    let mut request = live_login_request();
    request.request_id = "req-send-failure".to_string();
    let second = request.with_proxy_invocation("inv-proxy-1");
    let bytes = encode_request(&second, Hop::Second).expect("encode second hop");
    let client = SeqPacket::new(client_end).expect("client seqpacket");
    client.send(&bytes).expect("send");
    let client_slot = Arc::new(Mutex::new(Some(client)));
    let hook_slot = client_slot.clone();
    harness.host.set_derive_hook(move || {
        drop(hook_slot.lock().expect("client slot").take());
    });
    let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered_hook = Arc::clone(&entered);
    let released_hook = Arc::clone(&released);
    harness.host.set_discard_hook(move || {
        let (lock, cv) = &*entered_hook;
        *lock.lock().expect("entered") = true;
        cv.notify_all();
        let (lock, cv) = &*released_hook;
        let mut flag = lock.lock().expect("released");
        while !*flag {
            flag = cv.wait(flag).expect("release discard");
        }
    });
    let acceptor = harness.acceptor.clone();
    let handler = std::thread::spawn(move || acceptor.handle_connection(server_end));
    let (lock, cv) = &*entered;
    let mut entered_flag = lock.lock().expect("entered flag");
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !*entered_flag {
        let now = Instant::now();
        assert!(now < wait_deadline, "revocation did not enter cleanup");
        let (guard, _) = cv
            .wait_timeout(entered_flag, wait_deadline - now)
            .expect("wait for cleanup gate");
        entered_flag = guard;
    }
    let mut next = live_login_request();
    next.request_id = "req-after-revocation".to_string();
    next.attempt_ref = "attempt-login-2".to_string();
    let next = next.with_proxy_invocation("inv-proxy-1");
    assert_eq!(
        harness.acceptor.evaluate(&next, "inv-proxy-1"),
        DelegateDecision::Rejected(DelegateError::Busy),
        "Seat placeholder must remain held until instance cleanup finishes"
    );
    {
        let (lock, cv) = &*released;
        *lock.lock().expect("released flag") = true;
        cv.notify_all();
    }
    handler.join().expect("handler thread");
    assert_eq!(harness.host.derive_calls(), 1);
    assert!(harness.acceptor.instances().is_empty());
    assert!(harness.host.state.lock().expect("host").discarded >= 1);
    assert_eq!(
        harness.acceptor.evaluate(&next, "inv-proxy-1"),
        DelegateDecision::Accepted,
        "new submission succeeds only after cleanup releases the Seat placeholder"
    );
}

struct DeadlineAwareSlowManager {
    inner: Arc<FakeManager>,
    target_unit: &'static str,
    delay: Mutex<Option<Duration>>,
}

impl DeadlineAwareSlowManager {
    fn new(inner: Arc<FakeManager>, target_unit: &'static str) -> Self {
        Self {
            inner,
            target_unit,
            delay: Mutex::new(None),
        }
    }

    fn arm(&self, delay: Duration) {
        *self.delay.lock().expect("delay") = Some(delay);
    }
}

impl ServiceManager for DeadlineAwareSlowManager {
    fn unit_state(&self, unit: &str) -> Result<Option<UnitState>, String> {
        let delay = *self.delay.lock().expect("delay");
        if unit == self.target_unit {
            if let Some(delay) = delay {
                std::thread::sleep(delay);
            }
        }
        self.inner.unit_state(unit)
    }

    fn unit_state_until(
        &self,
        unit: &str,
        deadline_monotonic_ns: u64,
    ) -> Result<Option<UnitState>, String> {
        let delay = *self.delay.lock().expect("delay");
        if unit == self.target_unit {
            if let Some(delay) = delay {
                let now = monotonic_now_ns();
                if now >= deadline_monotonic_ns {
                    return Err("system manager query deadline passed".to_string());
                }
                let remaining = Duration::from_nanos(deadline_monotonic_ns - now);
                std::thread::sleep(delay.min(remaining));
                if monotonic_now_ns() >= deadline_monotonic_ns {
                    return Err("system manager query deadline passed".to_string());
                }
            }
        }
        self.inner.unit_state_until(unit, deadline_monotonic_ns)
    }
}

fn expect_slow_query_deadline_close(
    outcome: Result<RecvOutcome, seatloom_logind::trust::SeqPacketError>,
    elapsed: Duration,
    label: &str,
) {
    assert!(
        matches!(outcome, Ok(RecvOutcome::Closed)),
        "{label}: slow manager query crossing the request deadline must close without a reply: {outcome:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(200),
        "{label}: manager query delay was not exercised: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1200),
        "{label}: handler waited a fresh receive window after the deadline: {elapsed:?}"
    );
}

#[test]
fn acceptor_preverification_and_receive_share_the_request_deadline() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let inner = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    let manager = Arc::new(DeadlineAwareSlowManager::new(Arc::clone(&inner), PEER_UNIT));
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        delegate_path.clone(),
        proof_path,
        uid(),
        gid(),
    );
    let listener = bind_test_listener(&delegate_path, 0o660);
    publish_listener_proof(&policy, "inv-delegate-socket-1", Some(listener.as_raw_fd()))
        .expect("listener proof");
    let host = FakeHost::with_state(current_state());
    let acceptor = Arc::new(DelegationAcceptor::new(
        DelegationConfig {
            uid: uid(),
            gid: gid(),
            proxy_executable: None,
            delegate_policy: policy,
            request_read_timeout: Duration::from_secs(3),
        },
        manager.clone() as Arc<dyn ServiceManager>,
        host.clone(),
        Arc::new(Diagnostics::recording()),
    ));
    acceptor
        .prepare_start_listener(listener.as_raw_fd())
        .expect("arm acceptor");
    manager.arm(Duration::from_millis(1500));

    let (client_end, server_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");
    let client = SeqPacket::new(client_end).expect("client seqpacket");
    let mut request = login_request(monotonic_now_ns() + 300_000_000);
    request.request_id = "req-slow-second-hop".to_string();
    let second = request.with_proxy_invocation("inv-proxy-1");
    let bytes = encode_request(&second, Hop::Second).expect("encode second hop");
    client.send(&bytes).expect("send second hop");
    let worker = acceptor.clone();
    let handler = std::thread::spawn(move || worker.handle_connection(server_end));
    let started = Instant::now();
    let outcome = client.recv(Some(Duration::from_secs(2)), own_credentials());
    let elapsed = started.elapsed();
    handler.join().expect("handler thread");
    expect_slow_query_deadline_close(outcome, elapsed, "second hop");
    assert_eq!(host.derive_calls(), 0);
    assert!(acceptor.instances().is_empty());
}

#[test]
fn first_hop_receive_and_peer_verification_share_the_request_deadline() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod runtime dir");
    let proxy_path = dir.path().join("seatloom-logind.sock");
    let delegate_path = dir.path().join("seatloomd-logind.sock");
    let proof_path = dir.path().join("seatloomd-logind.listener");
    let inner = Arc::new(FakeManager::new(
        uid(),
        gid(),
        std::process::id(),
        &proxy_path,
        &delegate_path,
    ));
    let manager = Arc::new(DeadlineAwareSlowManager::new(Arc::clone(&inner), PEER_UNIT));
    let policy = DelegateEndpointPolicy::for_runtime(
        dir.path().to_path_buf(),
        delegate_path.clone(),
        proof_path,
        uid(),
        gid(),
    );
    let proxy = Arc::new(Proxy::new(
        ProxyConfig {
            uid: uid(),
            gid: gid(),
            delegate_socket: delegate_path,
            socket_unit: seatloom_logind::wire::PROXY_SOCKET_UNIT.to_string(),
            socket_path: proxy_path,
            peer_executable: None,
            delegate_policy: policy,
            request_read_timeout: Duration::from_secs(3),
        },
        manager.clone() as Arc<dyn ServiceManager>,
        Arc::new(Diagnostics::recording()),
    ));
    manager.arm(Duration::from_millis(1500));

    let (client_end, server_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");
    let client = SeqPacket::new(client_end).expect("client seqpacket");
    let mut request = login_request(monotonic_now_ns() + 300_000_000);
    request.request_id = "req-slow-first-hop".to_string();
    let bytes = encode_request(&request, Hop::First).expect("encode first hop");
    client.send(&bytes).expect("send first hop");
    let worker = proxy.clone();
    let handler = std::thread::spawn(move || worker.handle_connection(server_end));
    let started = Instant::now();
    let outcome = client.recv(Some(Duration::from_secs(2)), own_credentials());
    let elapsed = started.elapsed();
    handler.join().expect("handler thread");
    expect_slow_query_deadline_close(outcome, elapsed, "first hop");
}
