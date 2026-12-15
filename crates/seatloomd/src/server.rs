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
    ControlError, Engine, EngineConfig, HeadlessBackend, Inbound, IssueRequest, LoginGrant,
    PeerIdentity, SeatConfig, SystemClock, WireMessage,
};
use seatloom_protocol::{
    encode_record, parse_record, Message, ProtocolError, Reason, WireError, HEADER_LEN, MAX_FDS,
    MAX_PAYLOAD,
};

use crate::control::{self, ControlRequest, ControlResponse};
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

/// A running daemon. Dropping the handle stops the accept loops and unlinks
/// both sockets.
pub struct DaemonHandle {
    config: DaemonConfig,
    engine: Arc<Mutex<Engine>>,
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    sockets: Arc<Mutex<HashMap<u64, OwnedFd>>>,
    stopped: AtomicBool,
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
                control_shutdown,
            )
        })?;

    let _ = writers;
    Ok(DaemonHandle {
        config,
        engine,
        shutdown,
        threads: Mutex::new(vec![producer_thread, control_thread]),
        sockets,
        stopped: AtomicBool::new(false),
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
        let outcome = engine.lock().expect("engine lock").handle(
            connection,
            Inbound {
                message,
                request_id: header.request_id,
                generation: header.generation,
                fds,
            },
        );
        if sender.send(WriterCommand::Messages(outcome.out)).is_err() {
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
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let engine = engine.clone();
                let writers = writers.clone();
                let _ = thread::Builder::new()
                    .name("seatloomd-control-connection".to_string())
                    .spawn(move || control_connection(stream, authority_uid, engine, writers));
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
        let response = handle_control_request(request, &engine, &writers);
        if control::write_response(&mut stream, &response).is_err() {
            return;
        }
    }
}

fn handle_control_request(
    request: ControlRequest,
    engine: &Arc<Mutex<Engine>>,
    writers: &Writers,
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
        ControlRequest::RevokeDomain { domain, reason } => {
            let reason = Reason::from_name(&reason).unwrap_or(Reason::Unavailable);
            match engine
                .lock()
                .expect("engine lock")
                .revoke_domain(domain, reason)
            {
                Ok(deliveries) => {
                    for delivery in deliveries {
                        if let Some(sender) = writers
                            .lock()
                            .expect("writers lock")
                            .get(&delivery.connection)
                        {
                            let _ = sender.send(WriterCommand::Messages(delivery.events));
                        }
                    }
                    ControlResponse::Ok { credential: None }
                }
                Err(err) => control_error(err),
            }
        }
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
