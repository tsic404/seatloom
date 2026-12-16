use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::sys::socket::{
    accept, bind, getsockopt, listen, recvmsg, sendmsg, shutdown, socket, sockopt, AddressFamily,
    Backlog, ControlMessageOwned, MsgFlags, Shutdown, SockFlag, SockType, UnixAddr,
};
use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    BackendError, ControlError, DeviceEvent, DeviceInputDelivery, Engine, EngineConfig,
    HeadlessBackend, Inbound, InputKind, InputPayload, InputSource, IssueRequest, LoginGrant,
    PeerIdentity, RouteDecision, SeatConfig, SystemClock, WireMessage,
};
use seatloom_protocol::{
    encode_record, parse_record, Message, ProtocolError, Reason, WireError, HEADER_LEN, MAX_FDS,
    MAX_PAYLOAD,
};

use crate::control::{self, ControlRequest, ControlResponse, TrustedInputEvent};
use crate::proc::{process_start_time, ProcVerifier};

/// Daemon endpoints and the authorized account. Only `authority_uid` may issue
/// login grants and credentials on the control socket.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub producer_socket: PathBuf,
    pub control_socket: PathBuf,
    pub seat: SeatConfig,
    pub authority_uid: u32,
}

enum WriterCommand {
    Messages(Vec<WireMessage>),
    Close,
}

type Writers = Arc<Mutex<HashMap<u64, Sender<WriterCommand>>>>;
type TrustedInputQueue = Arc<Mutex<Vec<TrustedInputEvent>>>;
const MAX_TRUSTED_INPUT: usize = 64;

/// Route device input through the engine and deliver it to the recipient the
/// route chose: the active producer connection or the trusted-challenge queue.
#[derive(Clone)]
pub struct DeviceInputSink {
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    trusted: TrustedInputQueue,
}

impl DeviceInputSink {
    /// Publish the effective input state and deliver any capability-change
    /// events the engine produced for already-connected producers.
    pub fn set_input_enabled(&self, enabled: bool) -> bool {
        let mut engine = self.engine.lock().expect("engine lock");
        let deliveries = engine.set_input_enabled(enabled);
        // Enqueue before releasing the engine lock: every event id is allocated
        // under this lock, so holding it across the send is what keeps the
        // per-connection order equal to the id order. A larger id that jumps
        // ahead would make the client discard the smaller change event.
        let writers = self.writers.lock().expect("writers lock");
        for delivery in deliveries {
            if let Some(sender) = writers.get(&delivery.connection) {
                let _ = sender.send(WriterCommand::Messages(delivery.events));
            }
        }
        enabled
    }

    /// Route one libinput event. Every queued delivery is consumed so the
    /// engine's per-recipient queues cannot accumulate across polls.
    pub fn deliver(&self, seat_id: u64, event: &DeviceEvent) -> Option<RouteDecision> {
        let mut engine = self.engine.lock().expect("engine lock");
        let decision = engine.route_device_event(seat_id, event);
        let deliveries = engine.take_device_input_deliveries();
        for delivery in deliveries {
            match delivery {
                DeviceInputDelivery::Producer { producer_id, .. } => {
                    let queued = engine.take_producer_input(producer_id);
                    let Some(connection) = engine.producer_connection(producer_id) else {
                        continue;
                    };
                    let generation = engine.connection_generation(connection);
                    let can_send = engine.connection_input_capability(connection);
                    let mut messages = Vec::new();
                    for queued in queued {
                        let DeviceInputDelivery::Producer {
                            device_id,
                            kind,
                            payload,
                            ..
                        } = queued
                        else {
                            continue;
                        };
                        if !can_send {
                            continue;
                        }
                        let Some(event_id) = engine.allocate_event_id(connection) else {
                            continue;
                        };
                        messages.push(WireMessage {
                            message: input_message(event_id, device_id, kind, payload),
                            request_id: 0,
                            generation,
                        });
                    }
                    if messages.is_empty() {
                        continue;
                    }
                    if let Some(sender) =
                        self.writers.lock().expect("writers lock").get(&connection)
                    {
                        let _ = sender.send(WriterCommand::Messages(messages));
                    }
                }
                DeviceInputDelivery::TrustedChallenge { .. } => {
                    let queued = engine.take_trusted_input();
                    let mut trusted = self.trusted.lock().expect("trusted input lock");
                    for queued in queued {
                        if let DeviceInputDelivery::TrustedChallenge {
                            challenge_id,
                            challenge_generation,
                            device_id,
                            kind,
                            payload,
                        } = queued
                        {
                            let (wire_kind, code, pressed, x, y, contact_id, phase) =
                                input_fields(kind, payload);
                            trusted.push(TrustedInputEvent {
                                challenge_id,
                                challenge_generation,
                                device_id,
                                kind: wire_kind,
                                code,
                                pressed,
                                x,
                                y,
                                contact_id,
                                phase,
                            });
                            if trusted.len() > MAX_TRUSTED_INPUT {
                                let overflow = trusted.len() - MAX_TRUSTED_INPUT;
                                trusted.drain(0..overflow);
                            }
                        }
                    }
                }
            }
        }
        decision
    }
}

/// Turn a routed device payload into the producer protocol message.
fn input_message(
    event_id: u64,
    device_id: u64,
    kind: InputKind,
    payload: Option<InputPayload>,
) -> Message {
    let (kind, code, pressed, x, y, contact_id, phase) = input_fields(kind, payload);
    let kind = match kind.as_str() {
        "button" => seatloom_protocol::InputEventKind::Button,
        "motion" => seatloom_protocol::InputEventKind::Motion,
        "motion_absolute" => seatloom_protocol::InputEventKind::MotionAbsolute,
        "touch" => seatloom_protocol::InputEventKind::Touch,
        _ => seatloom_protocol::InputEventKind::Key,
    };
    let phase = match phase.as_str() {
        "down" => seatloom_protocol::TouchPhase::Down,
        "motion" => seatloom_protocol::TouchPhase::Motion,
        "up" => seatloom_protocol::TouchPhase::Up,
        "cancel" => seatloom_protocol::TouchPhase::Cancel,
        _ => seatloom_protocol::TouchPhase::None,
    };
    Message::InputEvent(seatloom_protocol::InputEvent {
        event_id,
        device_id,
        kind,
        code,
        pressed,
        x,
        y,
        contact_id,
        phase,
    })
}

fn touch_phase_label(phase: seatloom_core::TouchPhase) -> &'static str {
    match phase {
        seatloom_core::TouchPhase::Down => "down",
        seatloom_core::TouchPhase::Motion => "motion",
        seatloom_core::TouchPhase::Up => "up",
        seatloom_core::TouchPhase::Cancel => "cancel",
    }
}

/// Wire fields for one payload. `code` carries a key or button code and
/// `x`/`y` either motion deltas or absolute coordinates.
fn input_fields(
    kind: InputKind,
    payload: Option<InputPayload>,
) -> (String, u32, bool, i32, i32, u32, String) {
    let coordinate = |value: f64| {
        value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
    };
    match payload {
        Some(InputPayload::Key { code, pressed }) => (
            "key".to_string(),
            code,
            pressed,
            0,
            0,
            0,
            "none".to_string(),
        ),
        Some(InputPayload::Button { button, pressed }) => (
            "button".to_string(),
            button,
            pressed,
            0,
            0,
            0,
            "none".to_string(),
        ),
        Some(InputPayload::Motion { dx, dy }) => (
            "motion".to_string(),
            0,
            false,
            coordinate(dx),
            coordinate(dy),
            0,
            "none".to_string(),
        ),
        Some(InputPayload::MotionAbsolute { x, y }) => (
            "motion_absolute".to_string(),
            0,
            false,
            coordinate(x),
            coordinate(y),
            0,
            "none".to_string(),
        ),
        Some(InputPayload::Touch {
            contact_id,
            phase,
            x,
            y,
        }) => (
            "touch".to_string(),
            0,
            false,
            coordinate(x),
            coordinate(y),
            contact_id,
            touch_phase_label(phase).to_string(),
        ),
        None => match kind {
            InputKind::Keyboard => ("key".to_string(), 0, false, 0, 0, 0, "none".to_string()),
            InputKind::Pointer => ("motion".to_string(), 0, false, 0, 0, 0, "none".to_string()),
            InputKind::Touch => ("touch".to_string(), 0, false, 0, 0, 0, "none".to_string()),
            InputKind::Other => ("key".to_string(), 0, false, 0, 0, 0, "none".to_string()),
        },
    }
}

/// A running daemon. Dropping the handle stops the accept loops and unlinks
/// both sockets.
pub struct DaemonHandle {
    config: DaemonConfig,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    sockets: Arc<Mutex<HashMap<u64, OwnedFd>>>,
    stopped: AtomicBool,
    trusted_inputs: TrustedInputQueue,
}

impl DaemonHandle {
    pub fn engine(&self) -> Arc<Mutex<Engine>> {
        self.engine.clone()
    }

    pub fn producer_path(&self) -> &Path {
        &self.config.producer_socket
    }

    pub fn control_path(&self) -> &Path {
        &self.config.control_socket
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Cloneable input delivery handle for the daemon's input worker.
    pub fn device_input(&self) -> DeviceInputSink {
        DeviceInputSink {
            engine: self.engine.clone(),
            writers: self.writers.clone(),
            trusted: self.trusted_inputs.clone(),
        }
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown.store(true, Ordering::SeqCst);
        for fd in self.sockets.lock().expect("sockets").values() {
            let _ = shutdown(fd.as_raw_fd(), Shutdown::Both);
        }
        let mut threads = self.threads.lock().expect("thread list");
        for handle in threads.drain(..) {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.config.producer_socket);
        let _ = std::fs::remove_file(&self.config.control_socket);
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start the daemon. The producer endpoint speaks the record protocol on
/// `SOCK_SEQPACKET`; the control endpoint speaks length-prefixed JSON on
/// `SOCK_STREAM` and is restricted to the configured authority UID.
pub fn start(config: DaemonConfig) -> io::Result<DaemonHandle> {
    let clock = Arc::new(SystemClock);
    start_with_backend(config, Box::new(HeadlessBackend::new(clock)))
}

/// Start the daemon with an explicit output backend. Tests use this to drive
/// queued presentation and ticket settlement deterministically.
pub fn start_with_backend(
    config: DaemonConfig,
    backend: Box<dyn seatloom_core::PresentationBackend>,
) -> io::Result<DaemonHandle> {
    let clock = Arc::new(SystemClock);
    let engine_config = EngineConfig::new(config.seat.clone());
    let engine = Engine::new(
        engine_config,
        clock,
        Arc::new(ProcVerifier),
        CredentialSigner::random(1),
        backend,
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let engine = Arc::new(Mutex::new(engine));
    let writers: Writers = Arc::new(Mutex::new(HashMap::new()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let trusted_inputs: TrustedInputQueue = Arc::new(Mutex::new(Vec::new()));

    let producer_listener = bind_seqpacket(&config.producer_socket)?;
    let control_listener = bind_stream(&config.control_socket)?;

    let producer_engine = engine.clone();
    let producer_writers = writers.clone();
    let sockets = Arc::new(Mutex::new(HashMap::new()));
    let sockets_for_accept = Arc::clone(&sockets);
    let producer_shutdown = shutdown.clone();
    let producer_thread = thread::Builder::new()
        .name("seatloomd-producer-accept".to_string())
        .spawn(move || {
            accept_producers(
                producer_listener,
                producer_engine,
                producer_writers,
                sockets_for_accept,
                producer_shutdown,
            )
        })?;

    let control_engine = engine.clone();
    let control_writers = writers.clone();
    let control_trusted = trusted_inputs.clone();
    let control_shutdown = shutdown.clone();
    let authority_uid = config.authority_uid;
    let control_thread = thread::Builder::new()
        .name("seatloomd-control-accept".to_string())
        .spawn(move || {
            accept_control(
                control_listener,
                authority_uid,
                control_engine,
                control_writers,
                control_trusted,
                control_shutdown,
            )
        })?;

    Ok(DaemonHandle {
        config,
        engine,
        writers,
        shutdown,
        threads: Mutex::new(vec![producer_thread, control_thread]),
        sockets,
        stopped: AtomicBool::new(false),
        trusted_inputs,
    })
}

fn errno_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

fn bind_seqpacket(path: &Path) -> io::Result<OwnedFd> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(errno_io)?;
    let address = UnixAddr::new(path).map_err(errno_io)?;
    bind(fd.as_raw_fd(), &address).map_err(errno_io)?;
    listen(&fd, Backlog::new(64).map_err(errno_io)?).map_err(errno_io)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    nix::fcntl::fcntl(
        fd.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
    )
    .map_err(errno_io)?;
    Ok(fd)
}

fn bind_stream(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    listener.set_nonblocking(true)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

fn accept_producers(
    listener: OwnedFd,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    sockets: Arc<Mutex<HashMap<u64, OwnedFd>>>,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match accept(listener.as_raw_fd()) {
            Ok(raw) => {
                // SAFETY: accept returned a new descriptor owned by us.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                spawn_producer_connection(
                    fd,
                    engine.clone(),
                    writers.clone(),
                    Some(sockets.clone()),
                );
            }
            Err(nix::errno::Errno::EAGAIN) => thread::sleep(Duration::from_millis(20)),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
}

fn spawn_producer_connection(
    fd: OwnedFd,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    sockets: Option<Arc<Mutex<HashMap<u64, OwnedFd>>>>,
) {
    let credentials = match getsockopt(&fd, sockopt::PeerCredentials) {
        Ok(credentials) => credentials,
        Err(_) => return,
    };
    let pid = credentials.pid() as u32;
    let uid = credentials.uid() as u32;
    let gid = credentials.gid() as u32;
    let start_time = process_start_time(pid);
    let connection = engine
        .lock()
        .expect("engine lock")
        .open_connection(PeerIdentity {
            pid,
            uid,
            gid,
            start_time,
        });
    let writer_fd = match fd.try_clone() {
        Ok(writer_fd) => writer_fd,
        Err(_) => return,
    };
    let (sender, receiver) = mpsc::channel();
    writers
        .lock()
        .expect("writers lock")
        .insert(connection, sender.clone());
    if let Some(sockets) = sockets {
        sockets
            .lock()
            .expect("sockets lock")
            .insert(connection, writer_fd.try_clone().expect("clone socket"));
    }
    let writer_thread = thread::Builder::new()
        .name(format!("seatloomd-producer-writer-{connection}"))
        .spawn(move || writer_loop(writer_fd, receiver));
    if writer_thread.is_err() {
        writers.lock().expect("writers lock").remove(&connection);
        return;
    }
    let reader_engine = engine.clone();
    let reader_writers = writers.clone();
    let reader_sender = sender;
    let reader_thread = thread::Builder::new()
        .name(format!("seatloomd-producer-reader-{connection}"))
        .spawn(move || {
            reader_loop(fd, connection, reader_engine.clone(), reader_sender);
            reader_engine
                .lock()
                .expect("engine lock")
                .disconnect(connection);
            reader_writers
                .lock()
                .expect("writers lock")
                .remove(&connection);
        });
    if reader_thread.is_err() {
        writers.lock().expect("writers lock").remove(&connection);
    }
}

fn writer_loop(fd: OwnedFd, receiver: mpsc::Receiver<WriterCommand>) {
    while let Ok(command) = receiver.recv() {
        match command {
            WriterCommand::Messages(messages) => {
                for message in messages {
                    if send_packet(&fd, &message).is_err() {
                        break;
                    }
                }
            }
            WriterCommand::Close => break,
        }
    }
    let _ = shutdown(fd.as_raw_fd(), Shutdown::Both);
}

fn reader_loop(
    fd: OwnedFd,
    connection: u64,
    engine: Arc<Mutex<Engine>>,
    sender: Sender<WriterCommand>,
) {
    loop {
        let packet = match recv_packet(&fd) {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(_) => break,
        };
        let (bytes, fds) = packet;
        let (header, payload) = match parse_record(&bytes, fds.len()) {
            Ok(parsed) => parsed,
            Err(err) => {
                let _ = sender.send(WriterCommand::Messages(vec![wire_error(&err)]));
                let _ = sender.send(WriterCommand::Close);
                return;
            }
        };
        let message = match Message::decode_payload(header.kind, payload) {
            Ok(message) => message,
            Err(err) => {
                let _ = sender.send(WriterCommand::Messages(vec![wire_error(&err)]));
                let _ = sender.send(WriterCommand::Close);
                return;
            }
        };
        // Hold the engine lock across the send: event ids are allocated under
        // it, so this is what keeps enqueue order equal to id order and stops a
        // finer-grained change event from being discarded as out of order.
        let mut guard = engine.lock().expect("engine lock");
        let outcome = guard.handle(
            connection,
            Inbound {
                message,
                request_id: header.request_id,
                generation: header.generation,
                fds,
            },
        );
        let sent = sender.send(WriterCommand::Messages(outcome.out)).is_ok();
        drop(guard);
        if !sent {
            return;
        }
        if outcome.close {
            let _ = sender.send(WriterCommand::Close);
            return;
        }
    }
}

fn wire_error(err: &WireError) -> WireMessage {
    let reason = match err {
        WireError::UnsupportedMajor(_) => Reason::Unsupported,
        _ => Reason::Invalid,
    };
    WireMessage {
        message: Message::Error(ProtocolError {
            reason,
            detail: Some(err.code().to_string()),
            request_complete: false,
        }),
        request_id: 0,
        generation: 0,
    }
}

fn send_packet(fd: &OwnedFd, message: &WireMessage) -> io::Result<()> {
    let bytes = encode_record(&message.message, message.request_id, message.generation, 0)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.code()))?;
    let iov = [std::io::IoSlice::new(&bytes)];
    let sent =
        sendmsg::<()>(fd.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None).map_err(errno_io)?;
    if sent != bytes.len() {
        return Err(io::Error::new(io::ErrorKind::WriteZero, "short send"));
    }
    Ok(())
}

fn recv_packet(fd: &OwnedFd) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    let mut buf = vec![0u8; HEADER_LEN + MAX_PAYLOAD];
    let mut cmsg_buf = Vec::with_capacity(nix::sys::socket::cmsg_space::<RawFd>() * MAX_FDS);
    let (bytes_received, truncated, fds) = {
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let msg = recvmsg::<()>(
            fd.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC,
        )
        .map_err(errno_io)?;
        let mut fds = Vec::new();
        for cmsg in msg.cmsgs().map_err(errno_io)? {
            if let ControlMessageOwned::ScmRights(list) = cmsg {
                for raw in list {
                    // SAFETY: SCM_RIGHTS descriptors are owned by this process.
                    fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
        (msg.bytes, msg.flags.contains(MsgFlags::MSG_TRUNC), fds)
    };
    if bytes_received == 0 {
        return Ok(None);
    }
    if truncated {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record exceeds the protocol limit",
        ));
    }
    Ok(Some((buf[..bytes_received].to_vec(), fds)))
}

fn accept_control(
    listener: std::os::unix::net::UnixListener,
    authority_uid: u32,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    trusted: TrustedInputQueue,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let engine = engine.clone();
                let writers = writers.clone();
                let trusted = trusted.clone();
                let _ = thread::Builder::new()
                    .name("seatloomd-control-connection".to_string())
                    .spawn(move || {
                        control_connection(stream, authority_uid, engine, writers, trusted)
                    });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

fn control_connection(
    mut stream: std::os::unix::net::UnixStream,
    authority_uid: u32,
    engine: Arc<Mutex<Engine>>,
    writers: Writers,
    trusted: TrustedInputQueue,
) {
    let authorized = getsockopt(&stream, sockopt::PeerCredentials)
        .map(|credentials| credentials.uid() == authority_uid)
        .unwrap_or(false);
    if !authorized {
        let _ = control::write_response(
            &mut stream,
            &ControlResponse::Err {
                error: "unauthorized".to_string(),
            },
        );
        return;
    }
    loop {
        let request = match control::read_request(&mut stream) {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(_) => {
                let _ = control::write_response(
                    &mut stream,
                    &ControlResponse::Err {
                        error: "invalid request".to_string(),
                    },
                );
                return;
            }
        };
        let response = handle_control_request(request, &engine, &writers, &trusted);
        if control::write_response(&mut stream, &response).is_err() {
            return;
        }
    }
}

fn handle_control_request(
    request: ControlRequest,
    engine: &Arc<Mutex<Engine>>,
    writers: &Writers,
    trusted: &TrustedInputQueue,
) -> ControlResponse {
    match request {
        ControlRequest::GrantLogin {
            login_instance,
            login_generation,
            domain,
            seat,
            uid,
            authorized_outputs,
        } => match engine.lock().expect("engine lock").grant_login(LoginGrant {
            login_instance,
            login_generation,
            domain,
            seat,
            uid,
            authorized_outputs,
        }) {
            Ok(()) => ControlResponse::Ok { credential: None },
            Err(err) => control_error(err),
        },
        ControlRequest::IssueCredential {
            login_instance,
            login_generation,
            process_pid,
            process_start_time,
            role,
            purpose,
            domain,
            seat,
        } => {
            match engine
                .lock()
                .expect("engine lock")
                .issue_credential(IssueRequest {
                    login_instance,
                    login_generation,
                    process_pid,
                    process_start_time,
                    role,
                    purpose,
                    domain,
                    seat,
                }) {
                Ok(credential) => ControlResponse::Ok {
                    credential: Some(credential),
                },
                Err(err) => control_error(err),
            }
        }
        ControlRequest::SeatStatus => {
            let engine = engine.lock().expect("engine lock");
            let quarantined_outputs = engine
                .output_ids()
                .into_iter()
                .filter(|output_id| engine.is_output_quarantined(*output_id))
                .collect();
            ControlResponse::Seat {
                state: engine.system().state().label().to_string(),
                input_sealed: engine.system().is_normal_input_sealed(),
                quarantined_outputs,
                trace_events: engine.trace().events().len(),
            }
        }
        ControlRequest::SeatLock {
            trusted_coverage_proven,
            stop_scan_proven,
        } => {
            let step = engine.lock().expect("engine lock").system_mut().lock(
                seatloom_core::TransitionProof::complete(trusted_coverage_proven, stop_scan_proven),
            );
            step_response(step)
        }
        ControlRequest::SeatUnlock { challenge_current } => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .unlock_authenticated(challenge_current);
            step_response(step)
        }
        ControlRequest::SeatLogout {
            trusted_coverage_proven,
            stop_scan_proven,
        } => {
            let step = engine.lock().expect("engine lock").system_mut().logout(
                seatloom_core::TransitionProof::complete(trusted_coverage_proven, stop_scan_proven),
            );
            step_response(step)
        }
        ControlRequest::SeatVtYield {
            trusted_coverage_proven,
            stop_scan_proven,
        } => {
            let step = engine.lock().expect("engine lock").system_mut().vt_yield(
                seatloom_core::TransitionProof::complete(trusted_coverage_proven, stop_scan_proven),
            );
            step_response(step)
        }
        ControlRequest::SeatVtResume {
            device_reprobed,
            new_device_generation,
            target,
        } => {
            let target = match target.as_str() {
                "greeter" => seatloom_core::ResumeTarget::Greeter,
                "locked" => seatloom_core::ResumeTarget::Locked,
                "recovering" => seatloom_core::ResumeTarget::Recovering,
                _ => {
                    return ControlResponse::Err {
                        error: "invalid".to_string(),
                    }
                }
            };
            let step = engine.lock().expect("engine lock").vt_resume(
                seatloom_core::DeviceResumeProof {
                    device_reprobed,
                    new_device_generation,
                },
                target,
            );
            step_response(step)
        }
        ControlRequest::SeatHotplug { layout_generation } => {
            let step = engine
                .lock()
                .expect("engine lock")
                .hotplug(layout_generation);
            step_response(step)
        }
        ControlRequest::SeatGpuReset => {
            let step = engine.lock().expect("engine lock").gpu_reset();
            step_response(step)
        }
        ControlRequest::SeatCompositorLost => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .compositor_disconnected();
            step_response(step)
        }
        ControlRequest::SeatControlPlaneLost { safe_state_proven } => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .control_plane_lost(safe_state_proven);
            step_response(step)
        }
        ControlRequest::SeatControlPlaneRestored => {
            let step = engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .control_plane_restored();
            step_response(step)
        }
        ControlRequest::TrustedLayerShow {
            output_id,
            kind,
            visible_order,
            opaque,
            covers_output,
        } => {
            let kind = match kind.as_str() {
                "safety_base" => seatloom_core::TrustedLayerKind::SafetyBase,
                "greeter" => seatloom_core::TrustedLayerKind::Greeter,
                "lock_screen" => seatloom_core::TrustedLayerKind::LockScreen,
                "recovery" => seatloom_core::TrustedLayerKind::Recovery,
                "blocking_message" => seatloom_core::TrustedLayerKind::BlockingMessage,
                "system_console" => seatloom_core::TrustedLayerKind::SystemConsole,
                "trusted_status_bar" => seatloom_core::TrustedLayerKind::TrustedStatusBar,
                "non_blocking_message" => seatloom_core::TrustedLayerKind::NonBlockingMessage,
                _ => {
                    return ControlResponse::Err {
                        error: "invalid".to_string(),
                    }
                }
            };
            let mut engine = engine.lock().expect("engine lock");
            match engine.show_trusted_layer(output_id, kind, visible_order, opaque, covers_output) {
                Ok(layer) => ControlResponse::Layer {
                    layer_id: layer.layer_id,
                },
                Err(err) => ControlResponse::Err {
                    error: err.to_string(),
                },
            }
        }
        ControlRequest::TrustedLayerHide {
            output_id,
            layer_id,
        } => match engine
            .lock()
            .expect("engine lock")
            .system_mut()
            .hide_trusted_layer(output_id, layer_id)
        {
            Some(_) => ControlResponse::Ok { credential: None },
            None => ControlResponse::Err {
                error: "unavailable".to_string(),
            },
        },
        ControlRequest::QuarantineOutput { output_id, reason } => {
            let reason = match reason.as_str() {
                "stop_scan_unproven" => seatloom_core::QuarantineReason::StopScanUnproven,
                "device_reset" => seatloom_core::QuarantineReason::DeviceReset,
                "unknown_commit_outcome" => seatloom_core::QuarantineReason::UnknownCommitOutcome,
                _ => seatloom_core::QuarantineReason::TrustedCoverageUnproven,
            };
            engine
                .lock()
                .expect("engine lock")
                .quarantine_output(output_id, reason);
            ControlResponse::Ok { credential: None }
        }
        ControlRequest::ReprobeOutput {
            output_id,
            generation,
        } => {
            if engine
                .lock()
                .expect("engine lock")
                .reprobe_output(output_id, generation)
            {
                ControlResponse::Ok { credential: None }
            } else {
                ControlResponse::Err {
                    error: "invalid".to_string(),
                }
            }
        }
        ControlRequest::InputRoute {
            device_id,
            device_generation,
            seat_id,
            seat_generation,
            route_generation,
            authorization_generation,
            trust,
            kind,
            challenge_id,
            challenge_generation,
        } => {
            let trust = match trust.as_str() {
                "trusted" => seatloom_core::InputTrust::Trusted,
                "ordinary" => seatloom_core::InputTrust::Ordinary,
                _ => {
                    return ControlResponse::Err {
                        error: "invalid".to_string(),
                    }
                }
            };
            let kind = match kind.as_str() {
                "pointer" => seatloom_core::InputKind::Pointer,
                "keyboard" => seatloom_core::InputKind::Keyboard,
                "touch" => seatloom_core::InputKind::Touch,
                _ => seatloom_core::InputKind::Other,
            };
            let event = seatloom_core::InputEvent {
                device_id,
                device_generation,
                seat_id,
                seat_generation,
                route_generation,
                authorization_generation,
                trust,
                kind,
                challenge_id,
                challenge_generation,
            };
            match engine
                .lock()
                .expect("engine lock")
                .system_mut()
                .route_input(&event)
            {
                seatloom_core::RouteDecision::Routed(target) => ControlResponse::Route {
                    routed: true,
                    target: Some(match target {
                        seatloom_core::RouteTarget::DomainProducer {
                            domain,
                            producer_id,
                            ..
                        } => format!("domain:{domain}:producer:{producer_id}"),
                        seatloom_core::RouteTarget::TrustedChallenge { challenge_id, .. } => {
                            format!("trusted:{challenge_id}")
                        }
                    }),
                    drop_reason: None,
                },
                seatloom_core::RouteDecision::Dropped(reason) => ControlResponse::Route {
                    routed: false,
                    target: None,
                    drop_reason: Some(format!("{reason:?}")),
                },
            }
        }
        ControlRequest::TraceDump => {
            let engine = engine.lock().expect("engine lock");
            ControlResponse::Trace {
                json: engine.trace_json(),
            }
        }
        ControlRequest::EnableTier { tier } => {
            let decision = engine.lock().expect("engine lock").request_tier(&tier);
            ControlResponse::Tier {
                wire: decision.wire,
                announced: decision.announced,
                spec_status: decision.status,
                evidence: decision.evidence,
                clause: decision.clause.to_string(),
                unlift: decision.unlift.to_string(),
                reason: decision.reason.map(|reason| reason.to_string()),
            }
        }
        ControlRequest::SupportInfo => {
            let engine = engine.lock().expect("engine lock");
            ControlResponse::Support {
                json: crate::support_info::runtime_report(&engine),
            }
        }
        ControlRequest::RevokeDomain { domain, reason } => {
            let reason = Reason::from_name(&reason).unwrap_or(Reason::Unavailable);
            let mut guard = engine.lock().expect("engine lock");
            match guard.revoke_domain(domain, reason) {
                Ok(deliveries) => {
                    // Same ordering rule as the input sink: send while the
                    // engine lock is still held, because event ids are
                    // allocated under it.
                    for delivery in deliveries {
                        if let Some(sender) = writers
                            .lock()
                            .expect("writers lock")
                            .get(&delivery.connection)
                        {
                            let _ = sender.send(WriterCommand::Messages(delivery.events));
                        }
                    }
                    drop(guard);
                    ControlResponse::Ok { credential: None }
                }
                Err(err) => control_error(err),
            }
        }
        ControlRequest::InputStatus => ControlResponse::Input {
            enabled: engine.lock().expect("engine lock").input_enabled(),
        },
        ControlRequest::TrustedInputPoll => {
            let current = engine.lock().expect("engine lock").trusted_challenge();
            let mut events = std::mem::take(&mut *trusted.lock().expect("trusted input lock"));
            events
                .retain(|event| current == Some((event.challenge_id, event.challenge_generation)));
            ControlResponse::TrustedInput { events }
        }
    }
}

fn step_response(step: seatloom_core::LifecycleStep) -> ControlResponse {
    ControlResponse::Seat {
        state: step.state.label().to_string(),
        input_sealed: step.seal_normal_input,
        quarantined_outputs: Vec::new(),
        trace_events: 0,
    }
}

fn control_error(error: ControlError) -> ControlResponse {
    ControlResponse::Err {
        error: match error {
            ControlError::Unavailable => "unavailable".to_string(),
            ControlError::AlreadyExists => "already_exists".to_string(),
            ControlError::Invalid => "invalid".to_string(),
        },
    }
}

/// UID a daemon should authorize on its control plane by default.
pub fn default_authority_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// Whether device input could be attached at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputStartup {
    /// libinput opened and the input worker can run.
    Enabled,
    /// Input was not requested or the automatic path degraded.
    Disabled,
    /// The operator explicitly required libinput and it is unavailable.
    Fatal,
}

/// Resolve the startup policy so `--input auto` degradation is an explicit,
/// observable state rather than a line of log output.
pub fn input_startup_policy(requested: &str, available: bool) -> InputStartup {
    if requested == "none" {
        InputStartup::Disabled
    } else if available {
        InputStartup::Enabled
    } else if requested == "libinput" {
        InputStartup::Fatal
    } else {
        InputStartup::Disabled
    }
}

/// Resolve the startup state from the devices libinput actually opened. The
/// daemon and its tests share this decision so a loaded context with no usable
/// device cannot be published as enabled input.
pub fn input_startup_for_devices(requested: &str, devices: usize) -> InputStartup {
    input_startup_policy(requested, devices > 0)
}

/// One polling step of the daemon input worker: deliver the events, then
/// publish the device count libinput currently holds. Tests drive this same
/// function with a scripted `InputSource`, so removing the publication or
/// treating a count of zero as available fails them.
pub fn pump_input(
    source: &mut dyn InputSource,
    sink: &DeviceInputSink,
    seat_id: u64,
    timeout: Duration,
) -> Result<usize, BackendError> {
    let events = match source.poll(timeout) {
        Ok(events) => events,
        Err(err) => {
            // A poll failure must not skip state publication: a device that
            // disappeared may be exactly why the poll failed.
            sink.set_input_enabled(source.device_count() > 0);
            return Err(err);
        }
    };
    for event in &events {
        let _ = sink.deliver(seat_id, event);
    }
    let devices = source.device_count();
    sink.set_input_enabled(devices > 0);
    Ok(devices)
}

/// Publish the input state on both observable surfaces: the ready file the
/// service manager waits on and the control-plane status.
pub fn apply_input_startup(
    handle: &DaemonHandle,
    startup: InputStartup,
    ready_file: Option<&Path>,
) -> io::Result<()> {
    let enabled = startup == InputStartup::Enabled;
    handle.device_input().set_input_enabled(enabled);
    if let Some(path) = ready_file {
        let state = if enabled { "enabled" } else { "disabled" };
        std::fs::write(path, format!("ready\ninput={state}\n"))?;
    }
    Ok(())
}
