//! Restricted managed-domain host executable.
//!
//! The host creates the domain's real Wayland and X11 listeners and a real
//! in-process `libxserver` ABI v2 instance, proves both protocols and the
//! private host-channel identity before publishing endpoints, observes
//! channel/domain retirement, and settles the original host generation and
//! its own sockets before exit.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use nix::errno::Errno;
use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};
use nix::sys::socket::{recv, MsgFlags};
use seatloom_domain_host::{
    match_confirmed_launch, parse_display_number, peer_process, prepare_restricted_xauthority,
    probe_wayland_listener, read_x11_query_extension_reply, read_x11_setup_reply,
    read_xauthority_cookie, x11_query_extension_request, x11_setup_request, x11_socket_path,
    BridgeAnnouncement, BridgeEffect, BridgeError, BridgePrerequisites, BridgeSettings,
    DomainHostRuntime, Endpoint, EndpointReport, HostAppAccess, HostBinding, HostBridge, HostClock,
    HostGeneration, HostWindowFact, LaunchId, Protocol, Rect, SystemHostClock, TargetSink,
    TransferId, WaylandEndpoint, X11OriginAttributor, X11SetupReply, XserverInstance, X07,
};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::host_render::{HostWindowStateReportWire, WindowStateWire};

static TERMINATE: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    TERMINATE.store(true, Ordering::SeqCst);
}

#[derive(Debug, Parser)]
#[command(
    name = "seatloom-domain-host",
    about = "Restricted Seatloom managed-domain host"
)]
struct Args {
    #[arg(long)]
    domain: u64,
    /// Protected host channel owned by seatloomd.
    #[arg(long)]
    host_control_socket: PathBuf,
    /// Real Wayland listener path for this domain.
    #[arg(long)]
    wayland_socket: PathBuf,
    /// DISPLAY value published for the X11 endpoint. The matching listener is
    /// `/tmp/.X11-unix/X<N>`, the path Xlib resolves for a local display.
    #[arg(long, default_value = ":1")]
    x11_display: String,
    #[arg(long, default_value_t = 1024)]
    width: u32,
    #[arg(long, default_value_t = 768)]
    height: u32,
    /// File holding the X11 authentication cookie bytes.
    #[arg(long)]
    cookie_file: Option<PathBuf>,
    /// Enable X07 admission for this host. The bridge still reports
    /// unavailable until every current binding is actually proven.
    #[arg(long)]
    x07: bool,
    /// How long to wait for the supervisor to attach this process.
    #[arg(long, default_value_t = 10_000)]
    attach_timeout_ms: u64,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("seatloom-domain-host: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let args = Args::parse();
    if args.domain == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "domain must be non-zero",
        ));
    }
    install_signal_handlers()?;
    let display_number = parse_display_number(&args.x11_display)?;
    let x11_socket = x11_socket_path(Path::new("/tmp/.X11-unix"), display_number);
    let cookie = read_cookie(args.cookie_file.as_deref())?;

    let mut sockets = SocketGuard::default();
    let timeout = Duration::from_millis(args.attach_timeout_ms);
    let mut control = connect_control(&args.host_control_socket, timeout)?;
    let binding = await_binding(&mut control, args.domain, timeout)?;
    if binding.scope.domain != args.domain {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "host binding does not match the requested domain",
        ));
    }
    // Listeners open only after this process has been installed as the
    // current host: a revoked or sealed generation must never leave an
    // accepted-authentication listener in place.
    let wayland_listener = bind_listener(&args.wayland_socket, 0o600)?;
    sockets.track(args.wayland_socket.clone());
    let x11_listener = bind_listener(&x11_socket, 0o600)?;
    sockets.track(x11_socket.clone());

    let xauthority_path = prepare_restricted_xauthority(&binding.scope, display_number, &cookie)?;
    sockets.track(PathBuf::from(&xauthority_path));

    // The domain's real in-process libxserver instance. Its creation result
    // supplies the capability mask; the requested mask is never echoed back.
    let (mut xserver, capabilities) = XserverInstance::create(args.width, args.height, &cookie)
        .map_err(|error| {
            io::Error::other(format!("libxserver instance creation failed: {error}"))
        })?;

    // Endpoint references exist before any protocol peer is admitted so every
    // observed window fact is bound to the same generation that is published.
    let wayland_address = args.wayland_socket.to_string_lossy().into_owned();
    let wayland_endpoint = Endpoint::ready_wayland(wayland_address).map_err(endpoint_error)?;
    let x11_endpoint = Endpoint::ready_x11(args.x11_display.clone(), xauthority_path.clone())
        .map_err(endpoint_error)?;
    let wayland_ref = wayland_endpoint.endpoint;
    let x11_ref = x11_endpoint.endpoint;
    let endpoints = vec![wayland_endpoint, x11_endpoint];
    let mut x11_origin = X11OriginAttributor::new(args.domain, binding.host_generation, x11_ref);

    // Prove real Wayland protocol handling through the published socket path.
    let mut wayland = WaylandEndpoint::new();
    wayland.set_endpoint_ref(wayland_ref);
    let _wayland_probe_client =
        probe_wayland_listener(&wayland_listener, &args.wayland_socket, &mut wayland)?;

    // Prove real X11 authentication through the published DISPLAY socket and
    // the exact Xauthority record this host is about to expose.
    let (x11_probe_client, xwire_ready) = probe_x11_listener(
        &x11_listener,
        &x11_socket,
        &mut xserver,
        &xauthority_path,
        display_number,
    )?;

    // Production prerequisites that are not wired in this branch stay false
    // so X07 remains `unavailable`; they are never filled from test fixtures.
    let mut prerequisites = BridgePrerequisites {
        x11_client_authenticated: true,
        xwire_register_subscribe: xwire_ready,
        wayland_commit_cancel_ready: wayland.probe_commit_seen(),
        seat_authorization_current: false,
        revocation_notification: false,
        xim_source: false,
        settings_source: false,
        file_grant_entry: false,
    };
    let mut x07 = X07 {
        settings: BridgeSettings { enabled: args.x07 },
        capabilities,
        prerequisites,
        announcement: BridgeAnnouncement {
            library_v2_instance_created: true,
            host_bridge_barrier_proven: false,
        },
    };
    publish_endpoints(
        &mut control,
        EndpointReport {
            domain: args.domain,
            host_generation: binding.host_generation,
            endpoints: endpoints.clone(),
            x07,
        },
    )?;

    let clock = SystemHostClock;
    let mut bridge = HostBridge::new(binding.instance_generation)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut domain_runtime = DomainHostRuntime::new(
        args.domain,
        binding.host_generation,
        &binding.scope,
        Rect::new(0, 0, args.width as i32, args.height as i32),
    )
    .map_err(|error| io::Error::other(format!("domain host model failed: {error}")))?;
    let mut loop_error: Option<io::Error> = None;
    let mut last_prerequisites = prerequisites;
    let mut reported_windows: HashMap<LaunchId, ReportedWindowState> = HashMap::new();

    'serve: while !TERMINATE.load(Ordering::SeqCst) {
        if control_retired(&control) {
            break;
        }
        let access = match fetch_app_access(&mut control, args.domain, binding.host_generation) {
            Ok(Some(access)) => access,
            Ok(None) => break,
            // The daemon closed this private channel (retirement, revocation
            // or replacement). That is the expected retirement path, not a
            // host failure, even if it lands mid-request.
            Err(error) if control_channel_closed(&error) => break,
            Err(error) => {
                loop_error = Some(error);
                break;
            }
        };
        if let Err(error) = wayland.admit_apps(&wayland_listener, &access) {
            loop_error = Some(error);
            break;
        }
        if let Err(error) = wayland.service() {
            loop_error = Some(error);
            break;
        }
        if let Err(error) = domain_runtime.retain_access(&access) {
            loop_error = Some(io::Error::other(format!(
                "domain host access reconciliation failed: {error}"
            )));
            break;
        }
        for removal in wayland.take_window_removals() {
            if let Err(error) = domain_runtime.apply_wayland_removal(&removal) {
                loop_error = Some(io::Error::other(format!(
                    "domain host Wayland retirement failed: {error}"
                )));
                break;
            }
        }
        if loop_error.is_some() {
            break;
        }
        for observation in wayland.take_window_facts() {
            let window_id = match domain_runtime.apply_wayland_observation(&observation) {
                Ok(window_id) => window_id,
                Err(error) => {
                    loop_error = Some(io::Error::other(format!(
                        "domain host Wayland model update failed: {error}"
                    )));
                    break;
                }
            };
            let fact = HostWindowFact {
                domain: args.domain,
                host_generation: binding.host_generation,
                launch_id: observation.launch_id,
                endpoint: observation.endpoint,
                protocol: Protocol::Wayland,
                owner: observation.owner,
                window: observation.window,
                view: observation.view,
                revision: observation.revision,
                width: observation.width,
                height: observation.height,
                content_revision: observation.content_revision,
                content_digest: observation.content_digest,
            };
            if let Err(error) = report_window_fact(&mut control, fact) {
                if control_channel_closed(&error) {
                    break 'serve;
                }
                loop_error = Some(error);
                break;
            }
            reported_windows
                .entry(observation.launch_id)
                .or_insert(ReportedWindowState {
                    window: observation.window,
                    view: observation.view,
                    window_id,
                    sent: None,
                });
            if let Err(error) = sync_window_states(
                &mut control,
                args.domain,
                binding.host_generation,
                &domain_runtime,
                &mut reported_windows,
            ) {
                if control_channel_closed(&error) {
                    break 'serve;
                }
                loop_error = Some(error);
                break;
            }
        }
        if loop_error.is_some() {
            break;
        }
        if let Err(error) = accept_x11(
            &x11_listener,
            &mut xserver,
            &mut x11_origin,
            capabilities.origin_attribution_v2,
            &access,
            x11_ref,
        ) {
            loop_error = Some(error);
            break;
        }
        if let Err(error) = xserver.dispatch(64) {
            loop_error = Some(io::Error::other(error.to_string()));
            break;
        }
        let observations = if capabilities.origin_attribution_v2 {
            match x11_origin.synchronize(&mut xserver, &access) {
                Ok(observations) => observations,
                Err(error) => {
                    loop_error = Some(io::Error::other(error.to_string()));
                    break;
                }
            }
        } else {
            Vec::new()
        };
        for removal in x11_origin.take_window_removals() {
            if let Err(error) = domain_runtime.apply_x11_removal(&removal) {
                loop_error = Some(io::Error::other(format!(
                    "domain host X11 retirement failed: {error}"
                )));
                break;
            }
        }
        if loop_error.is_some() {
            break;
        }
        for observation in observations {
            let window_id = match domain_runtime.apply_x11_observation(&observation) {
                Ok(window_id) => window_id,
                Err(error) => {
                    loop_error = Some(io::Error::other(format!(
                        "domain host X11 model update failed: {error}"
                    )));
                    break;
                }
            };
            let fact = HostWindowFact {
                domain: args.domain,
                host_generation: binding.host_generation,
                launch_id: observation.launch_id,
                endpoint: observation.endpoint,
                protocol: Protocol::X11,
                owner: observation.owner,
                window: observation.window,
                view: observation.view,
                revision: observation.revision,
                width: observation.width,
                height: observation.height,
                content_revision: observation.content_revision,
                content_digest: observation.content_digest,
            };
            let result = report_window_fact(&mut control, fact);
            let presented = result.is_ok();
            if let Some(token) = observation.lease_token {
                if let Err(error) = xserver.settle_lease(token, presented) {
                    loop_error = Some(io::Error::other(error.to_string()));
                    break;
                }
            }
            if let Err(error) = result {
                if control_channel_closed(&error) {
                    break 'serve;
                }
                loop_error = Some(error);
                break;
            }
            reported_windows
                .entry(observation.launch_id)
                .or_insert(ReportedWindowState {
                    window: observation.window,
                    view: observation.view,
                    window_id,
                    sent: None,
                });
            if let Err(error) = sync_window_states(
                &mut control,
                args.domain,
                binding.host_generation,
                &domain_runtime,
                &mut reported_windows,
            ) {
                if control_channel_closed(&error) {
                    break 'serve;
                }
                loop_error = Some(error);
                break;
            }
        }
        if loop_error.is_some() {
            break;
        }
        if let Err(error) = sync_window_states(
            &mut control,
            args.domain,
            binding.host_generation,
            &domain_runtime,
            &mut reported_windows,
        ) {
            if control_channel_closed(&error) {
                break 'serve;
            }
            loop_error = Some(error);
            break;
        }
        prerequisites.wayland_commit_cancel_ready = wayland.probe_commit_seen();
        if prerequisites != last_prerequisites {
            x07.prerequisites = prerequisites;
            if let Err(error) = publish_endpoints(
                &mut control,
                EndpointReport {
                    domain: args.domain,
                    host_generation: binding.host_generation,
                    endpoints: endpoints.clone(),
                    x07,
                },
            ) {
                if control_channel_closed(&error) {
                    break 'serve;
                }
                loop_error = Some(error);
                break;
            }
            last_prerequisites = prerequisites;
        }
        bridge.tick(clock.mono_ns());
        let mut sink = HostTargetSink;
        if let Err(error) = bridge.deliver_next(clock.mono_ns(), &mut sink) {
            if !matches!(error, BridgeError::TargetUnavailable) {
                loop_error = Some(io::Error::other(error.to_string()));
                break;
            }
        }
        for effect in bridge.drain_effects() {
            notify_effect(effect);
        }
        thread::sleep(Duration::from_millis(10));
    }

    // Settle the original generation first, then revoke local bridge tasks,
    // close protocol connections and unlink only what this host created.
    settle_host_lost(&mut control, args.domain, binding.host_generation);
    bridge.revoke(
        binding.scope.login_instance,
        binding.scope.seat,
        binding.scope.domain,
        clock.mono_ns(),
    );
    for effect in bridge.drain_effects() {
        notify_effect(effect);
    }
    wayland.close_all();
    drop(x11_probe_client);
    drop(_wayland_probe_client);
    drop(x11_listener);
    drop(wayland_listener);
    drop(xserver);
    drop(sockets);

    if let Some(error) = loop_error {
        return Err(error);
    }
    Ok(())
}

#[derive(Default)]
struct SocketGuard {
    paths: Vec<PathBuf>,
}

impl SocketGuard {
    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

struct HostTargetSink;

impl TargetSink for HostTargetSink {
    fn write(&mut self, _id: TransferId, _data: &[u8]) -> Result<(), BridgeError> {
        Err(BridgeError::TargetUnavailable)
    }
}

fn endpoint_error(error: seatloom_domain_host::EndpointError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

fn install_signal_handlers() -> io::Result<()> {
    unsafe {
        for signal in [Signal::SIGTERM, Signal::SIGINT] {
            sigaction(
                signal,
                &SigAction::new(
                    SigHandler::Handler(on_signal),
                    SaFlags::empty(),
                    SigSet::empty(),
                ),
            )
            .map_err(|error| io::Error::from_raw_os_error(error as i32))?;
        }
    }
    Ok(())
}

fn read_cookie(path: Option<&Path>) -> io::Result<Vec<u8>> {
    if let Some(path) = path {
        let mut cookie = fs::read(path)?;
        cookie.retain(|byte| !byte.is_ascii_whitespace());
        if cookie.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cookie file is empty",
            ));
        }
        return Ok(cookie);
    }
    let mut cookie = vec![0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut cookie)?;
    Ok(cookie)
}

fn bind_listener(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn connect_control(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err(error);
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn await_binding(
    control: &mut UnixStream,
    domain: u64,
    timeout: Duration,
) -> io::Result<HostBinding> {
    let deadline = Instant::now() + timeout;
    loop {
        write_request(control, &ControlRequest::GetHostBinding { domain })?;
        let response = read_response(control)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "host channel closed before binding",
            )
        })?;
        match response {
            ControlResponse::Host { json } => {
                return serde_json::from_str(&json)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
            }
            ControlResponse::Err { error }
                if error == "not_ready" || error == "authority_unavailable" =>
            {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("host binding unavailable: {error}"),
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("host binding refused: {other:?}"),
                ))
            }
        }
    }
}

fn publish_endpoints(control: &mut UnixStream, report: EndpointReport) -> io::Result<()> {
    write_request(
        control,
        &ControlRequest::PublishDomainEndpoints {
            domain: report.domain,
            host_generation: report.host_generation,
            endpoints: report.endpoints,
            x07: report.x07,
        },
    )?;
    match read_response(control)? {
        Some(ControlResponse::Ok { .. }) => Ok(()),
        other => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("endpoint publication refused: {other:?}"),
        )),
    }
}

fn settle_host_lost(
    control: &mut UnixStream,
    domain: u64,
    lost_generation: seatloom_domain_host::HostGeneration,
) {
    if write_request(
        control,
        &ControlRequest::DomainHostLost {
            domain,
            lost_generation,
        },
    )
    .is_ok()
    {
        let _ = read_response(control);
    }
}

fn control_retired(control: &UnixStream) -> bool {
    let mut byte = [0u8; 1];
    match recv(
        control.as_raw_fd(),
        &mut byte,
        MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
    ) {
        Ok(0) => true,
        Ok(_) => false,
        Err(Errno::EAGAIN) => false,
        Err(_) => true,
    }
}

fn control_channel_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

fn probe_x11_listener(
    listener: &UnixListener,
    socket: &Path,
    xserver: &mut XserverInstance,
    xauthority_path: &str,
    display_number: u32,
) -> io::Result<(UnixStream, bool)> {
    let cookie = read_xauthority_cookie(Path::new(xauthority_path), display_number)?;
    let mut client = UnixStream::connect(socket)?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let self_pid = std::process::id();
    let (server, _) = loop {
        match listener.accept() {
            Ok((accepted_stream, _)) => {
                let self_peer =
                    peer_process(&accepted_stream).is_some_and(|peer| peer.pid == self_pid);
                if !self_peer {
                    let _ = accepted_stream.shutdown(Shutdown::Both);
                    continue;
                }
                break (accepted_stream, ());
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "X11 self-probe was not accepted",
                    ));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    };
    server.set_nonblocking(true)?;
    let fd = server.into_raw_fd();
    if let Err(error) = xserver.adopt_client(fd) {
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        return Err(io::Error::other(format!(
            "libxserver self-probe adoption failed: {error}"
        )));
    }

    client.write_all(&x11_setup_request(&cookie))?;
    xserver
        .dispatch(64)
        .map_err(|error| io::Error::other(error.to_string()))?;
    match read_x11_setup_reply(&mut client)? {
        X11SetupReply::Success { .. } => {}
        X11SetupReply::Failed { reason } => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("X11 self-probe setup refused: {reason}"),
            ));
        }
    }

    let xfixes = query_x11_extension(&mut client, xserver, "XFIXES")?;
    let damage = query_x11_extension(&mut client, xserver, "DAMAGE")?;
    Ok((client, xfixes && damage))
}

fn query_x11_extension(
    client: &mut UnixStream,
    xserver: &mut XserverInstance,
    name: &str,
) -> io::Result<bool> {
    client.write_all(&x11_query_extension_request(name))?;
    xserver
        .dispatch(64)
        .map_err(|error| io::Error::other(error.to_string()))?;
    read_x11_query_extension_reply(client)
}

fn accept_x11(
    listener: &UnixListener,
    xserver: &mut XserverInstance,
    attributor: &mut X11OriginAttributor,
    origin_attribution: bool,
    access: &HostAppAccess,
    endpoint: seatloom_domain_host::EndpointRef,
) -> io::Result<()> {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // An application peer is admitted only when its kernel
                // identity is the supervisor-confirmed launch for this
                // endpoint generation; same UID alone is never enough.
                let Some(launch) = match_confirmed_launch(access, endpoint, Protocol::X11, &stream)
                else {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                let launch_id = launch.launch_id;
                let process = launch.process;
                stream.set_nonblocking(true)?;
                let fd = stream.into_raw_fd();
                if origin_attribution {
                    match xserver.adopt_application_ref(fd) {
                        Ok(reference) => {
                            // The launch was proven by the kernel peer above;
                            // this reference is bound to that launch only.
                            let _ = attributor.pair(launch_id, process, endpoint, reference);
                        }
                        Err(_) => drop(unsafe { OwnedFd::from_raw_fd(fd) }),
                    }
                } else if xserver.adopt_client(fd).is_err() {
                    drop(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn fetch_app_access(
    control: &mut UnixStream,
    domain: u64,
    host_generation: seatloom_domain_host::HostGeneration,
) -> io::Result<Option<HostAppAccess>> {
    write_request(
        control,
        &ControlRequest::GetHostAppAccess {
            domain,
            host_generation,
        },
    )?;
    match read_response(control)? {
        None => Ok(None),
        Some(ControlResponse::Host { json }) => serde_json::from_str(&json)
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string())),
        Some(ControlResponse::Err { .. }) => Ok(Some(HostAppAccess {
            domain,
            host_generation,
            endpoints: Vec::new(),
            launches: Vec::new(),
        })),
        Some(other) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("host app access refused: {other:?}"),
        )),
    }
}

fn report_window_fact(control: &mut UnixStream, fact: HostWindowFact) -> io::Result<()> {
    write_request(control, &ControlRequest::ReportWindowFact { fact })?;
    match read_response(control)? {
        Some(ControlResponse::Ok { .. }) => Ok(()),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "host channel closed before answering a window fact",
        )),
        other => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("window fact refused: {other:?}"),
        )),
    }
}

struct ReportedWindowState {
    window: u64,
    view: u64,
    window_id: seatloom_domain_host::domain::WindowId,
    sent: Option<WindowStateWire>,
}

/// The Host binds a launch to its first window fact; later facts for other
/// windows are ignored there, so state is reported only for the first window
/// this host process recorded for each launch, and only when it changes.
fn sync_window_states(
    control: &mut UnixStream,
    domain: u64,
    host_generation: HostGeneration,
    runtime: &DomainHostRuntime,
    windows: &mut HashMap<LaunchId, ReportedWindowState>,
) -> io::Result<()> {
    for (launch_id, reported) in windows.iter_mut() {
        let Some(snapshot) = runtime.desktop().window(reported.window_id) else {
            continue;
        };
        let state = WindowStateWire {
            maximized: snapshot.presentation.maximized,
            tiled: false,
            fullscreen: snapshot.presentation.fullscreen,
            focused: snapshot.keyboard_focus,
        };
        if reported.sent.as_ref() == Some(&state) {
            continue;
        }
        let report = HostWindowStateReportWire {
            domain,
            host_generation,
            launch_id: *launch_id,
            window: reported.window,
            view: reported.view,
            state,
        };
        write_request(control, &ControlRequest::ReportHostWindowState { report })?;
        match read_response(control)? {
            Some(ControlResponse::Ok { .. }) => reported.sent = Some(state),
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "host channel closed before answering a window state",
                ))
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("window state refused: {other:?}"),
                ))
            }
        }
    }
    Ok(())
}

fn notify_effect(effect: BridgeEffect) {
    match effect {
        BridgeEffect::Settled { id, result } => {
            eprintln!(
                "bridge settled {:?}: completed={} bytes={}",
                id, result.completed, result.delivered_bytes
            );
        }
    }
}
