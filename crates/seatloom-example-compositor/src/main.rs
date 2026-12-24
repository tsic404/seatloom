//! Reference client compositor for Seatloom.
//!
//! Default mode is the supervisor: it grants a login, starts this binary again
//! in compositor mode and delivers the one-time credential over the child's
//! stdin (standing in for the session manager's protected launch delivery).
//! Compositor mode drives the announced SDK surface and prints one evidence
//! line per observed transition.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use clap::Parser;
use seatloom_example_compositor::capability::{
    BUFFER_CAPABILITY, GRAPH_CAPABILITY, INPUT_CAPABILITY, SCENE_CAPABILITY, SHADER_CAPABILITY,
};
use seatloom_example_compositor::{
    Admission, BackendLabel, CompositorSession, PresentationEvidence, Refusal, SessionError,
    StoragePattern, Tier,
};
use seatloom_sdk::{ConnectOptions, EventKind, EventMode};
use seatloomd::control::{read_response, write_request_with_seat, ControlRequest, ControlResponse};
use seatloomd::proc::process_start_time;

const MAX_CREDENTIAL_LEN: usize = 4096;

#[derive(Debug, Parser)]
#[command(
    name = "seatloom-example-compositor",
    version,
    about = "Reference client compositor for the Seatloom compositor SDK"
)]
struct Args {
    /// Control-plane socket path.
    #[arg(long, default_value = "/run/seatloom/control.sock")]
    control_socket: PathBuf,

    /// Producer protocol endpoint path.
    #[arg(long, default_value = "/run/seatloom/producer.sock")]
    producer_socket: PathBuf,

    /// Login instance used by the supervisor.
    #[arg(long, default_value_t = 1)]
    login: u64,

    /// Domain id used by the supervisor.
    #[arg(long, default_value_t = 1)]
    domain: u64,

    /// Seat id used by the supervisor.
    #[arg(long, default_value_t = 1)]
    seat: u64,

    /// Seat generation the control request is bound to.
    #[arg(long, default_value_t = 1)]
    seat_generation: u32,

    /// Output alias to present on. Repeatable; the default is every authorized
    /// output.
    #[arg(long = "output")]
    outputs: Vec<String>,

    /// Frames to submit per output.
    #[arg(long, default_value_t = 1)]
    frames: u32,

    /// Submission tier to request. Only `buffer` is announced.
    #[arg(long, default_value = "buffer")]
    tier: String,

    /// Allow a preferred tier to fall back to the announced Buffer path
    /// instead of refusing it. Without this flag a non-Buffer tier is required
    /// and refused when it is not announced.
    #[arg(long)]
    fallback: bool,

    /// Requested refresh rate in Hz. Refused while the output advertises no
    /// measured interval.
    #[arg(long)]
    refresh_hz: Option<u32>,

    /// Presentation backend this run was started against. The producer
    /// protocol never exposes backend internals, so the operator declares it.
    #[arg(long, default_value = "stand-in")]
    backend: String,

    /// Seconds to wait for one settlement event.
    #[arg(long, default_value_t = 10)]
    event_timeout_secs: u64,

    /// Run as the supervised compositor child instead of the supervisor.
    #[arg(long, hide = true)]
    compositor: bool,
}

fn main() {
    let args = Args::parse();
    let outcome = if args.compositor {
        run_compositor(&args).map_err(|err| err.to_string())
    } else {
        run_supervisor(&args)
    };
    match outcome {
        Ok(()) => {}
        Err(err) => {
            eprintln!("seatloom-example-compositor: {err}");
            std::process::exit(1);
        }
    }
}

fn run_supervisor(args: &Args) -> Result<(), String> {
    println!("supervisor: granting login instance {}", args.login);
    connect_control(
        &args.control_socket,
        args.seat,
        args.seat_generation,
        ControlRequest::GrantLogin {
            login_instance: args.login,
            login_generation: 1,
            domain: args.domain,
            seat: args.seat,
            uid: seatloomd::server::default_authority_uid(),
            authorized_outputs: None,
        },
    )?;

    let mut command =
        std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .arg("--compositor")
        .arg("--control-socket")
        .arg(&args.control_socket)
        .arg("--producer-socket")
        .arg(&args.producer_socket)
        .arg("--tier")
        .arg(&args.tier)
        .arg("--frames")
        .arg(args.frames.to_string())
        .arg("--backend")
        .arg(&args.backend)
        .arg("--event-timeout-secs")
        .arg(args.event_timeout_secs.to_string())
        .args(
            args.outputs
                .iter()
                .flat_map(|alias| ["--output".to_string(), alias.clone()]),
        );
    if args.fallback {
        command.arg("--fallback");
    }
    if let Some(hz) = args.refresh_hz {
        command.arg("--refresh-hz").arg(hz.to_string());
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("spawn compositor: {err}"))?;
    let pid = child.id();
    let Some(start_time) = process_start_time(pid) else {
        return Err("cannot read compositor process start time".to_string());
    };
    println!("supervisor: requesting credential for process {pid}");
    let credential = issue_credential(
        &args.control_socket,
        CredentialRequest {
            login: args.login,
            domain: args.domain,
            seat: args.seat,
            seat_generation: args.seat_generation,
            pid,
            start_time,
        },
    )?;
    if credential.len() > MAX_CREDENTIAL_LEN {
        return Err("credential exceeds the protocol length limit".to_string());
    }
    let mut stdin = child.stdin.take().ok_or("child stdin unavailable")?;
    stdin
        .write_all(&credential)
        .map_err(|err| format!("deliver credential: {err}"))?;
    drop(stdin);
    println!("supervisor: credential delivered");
    let status = child
        .wait()
        .map_err(|err| format!("wait for compositor: {err}"))?;
    if !status.success() {
        return Err(format!("compositor exited with {status}"));
    }
    Ok(())
}

struct CredentialRequest {
    login: u64,
    domain: u64,
    seat: u64,
    seat_generation: u32,
    pid: u32,
    start_time: u64,
}

/// Issue a credential for the supervised process. A previous producer's
/// connection can still be reaped for a moment after it exited, so issuance is
/// retried briefly while the control plane reports `unavailable`; every other
/// answer is final.
fn issue_credential(socket: &PathBuf, request: CredentialRequest) -> Result<Vec<u8>, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let outcome = connect_control(
            socket,
            request.seat,
            request.seat_generation,
            ControlRequest::IssueCredential {
                login_instance: request.login,
                login_generation: 1,
                process_pid: request.pid,
                process_start_time: request.start_time,
                role: 1,
                purpose: 1,
                domain: request.domain,
                seat: request.seat,
            },
        );
        match outcome {
            Ok(credential) => return Ok(credential),
            Err(err) if err.contains("unavailable") && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err),
        }
    }
}

fn connect_control(
    socket: &PathBuf,
    seat_id: u64,
    seat_generation: u32,
    request: ControlRequest,
) -> Result<Vec<u8>, String> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|err| format!("connect control socket: {err}"))?;
    write_request_with_seat(&mut stream, seat_id, seat_generation, &request)
        .map_err(|err| format!("send request: {err}"))?;
    match read_response(&mut stream).map_err(|err| format!("read response: {err}"))? {
        Some(ControlResponse::Ok { credential }) => Ok(credential.unwrap_or_default()),
        Some(ControlResponse::Err { error }) => Err(format!("control plane: {error}")),
        Some(_) => Err("unexpected control response".to_string()),
        None => Err("control connection closed before a response".to_string()),
    }
}

fn read_credential() -> Result<Vec<u8>, SessionError> {
    let mut credential = Vec::new();
    std::io::stdin().read_to_end(&mut credential)?;
    if credential.is_empty() || credential.len() > MAX_CREDENTIAL_LEN {
        return Err(SessionError::Refused(Refusal::NotAnnounced));
    }
    Ok(credential)
}

fn parse_tier(text: &str) -> Option<Tier> {
    match text {
        "buffer" => Some(Tier::Buffer),
        "scene" => Some(Tier::Scene),
        "graph" => Some(Tier::Graph),
        "shader" => Some(Tier::Shader),
        "x11-dri3" => Some(Tier::X11Dri3),
        "x11-glx" => Some(Tier::X11Glx),
        "guest-export" => Some(Tier::GuestWindowExport),
        "second-seat" => Some(Tier::SecondSeat),
        "cross-gpu" => Some(Tier::CrossGpuZeroCopy),
        _ => None,
    }
}

fn run_compositor(args: &Args) -> Result<(), SessionError> {
    let backend = BackendLabel::parse(&args.backend)
        .ok_or(SessionError::Refused(Refusal::NotRepresentable))?;
    let evidence = PresentationEvidence::new(backend);
    let tier = parse_tier(&args.tier).ok_or(SessionError::Refused(Refusal::NotAnnounced))?;
    let credential = read_credential()?;
    let mut options = ConnectOptions::new(&args.producer_socket, credential);
    options.required_capabilities = vec![BUFFER_CAPABILITY.to_string()];
    options.optional_capabilities = vec![
        INPUT_CAPABILITY.to_string(),
        SCENE_CAPABILITY.to_string(),
        GRAPH_CAPABILITY.to_string(),
        SHADER_CAPABILITY.to_string(),
    ];
    options.event_mode = EventMode::Queue;
    options.request_timeout = Duration::from_secs(args.event_timeout_secs);
    let mut session = CompositorSession::open(options)?;
    let active = session.producer();
    println!(
        "compositor: activated producer={} domain={} seat={} version=1.{} connection_generation={} \
authorization_generation={}",
        active.producer_id,
        active.domain_id,
        active.seat_id,
        session.version().1,
        active.connection_generation,
        active.authorization_generation
    );
    println!(
        "compositor: negotiated capabilities={:?}",
        session.negotiated()
    );

    session.announce()?;
    for index in 0..session.outputs().len() {
        let snapshot = &session.outputs()[index];
        let announced = snapshot.announced(session.negotiated());
        println!(
            "compositor: output {} id={} {}x{} generation={} capability={} modes={:?} \
refresh={}",
            snapshot.view.alias,
            snapshot.view.output_id,
            snapshot.view.width,
            snapshot.view.height,
            snapshot.view.output_generation,
            snapshot.capabilities.capability_generation,
            announced.announced_modes(),
            match announced.refresh() {
                seatloom_example_compositor::Refresh::Unmeasured => "unmeasured".to_string(),
                seatloom_example_compositor::Refresh::Measured { min_mhz, max_mhz } =>
                    format!("{min_mhz}..{max_mhz}mHz"),
            }
        );
    }

    let selected: Vec<usize> = if args.outputs.is_empty() {
        (0..session.outputs().len()).collect()
    } else {
        session
            .outputs()
            .iter()
            .enumerate()
            .filter(|(_, snapshot)| args.outputs.contains(&snapshot.view.alias))
            .map(|(index, _)| index)
            .collect()
    };
    if selected.is_empty() {
        return Err(SessionError::UnknownOutput);
    }

    let first = selected[0];
    for candidate in [
        Tier::Scene,
        Tier::Graph,
        Tier::Shader,
        Tier::X11Dri3,
        Tier::X11Glx,
        Tier::GuestWindowExport,
        Tier::CrossGpuZeroCopy,
        Tier::SecondSeat,
    ] {
        match session.admit(first, candidate, false) {
            Admission::Admitted => {
                println!("compositor: tier={} decision=admitted", candidate.label())
            }
            Admission::FallbackToBuffer(refusal) => println!(
                "compositor: tier={} decision=fallback_to_buffer reason={}",
                candidate.label(),
                refusal.code()
            ),
            Admission::Refused(refusal) => println!(
                "compositor: tier={} decision=refused reason={}",
                candidate.label(),
                refusal.code()
            ),
        }
    }

    if let Some(hz) = args.refresh_hz {
        for index in &selected {
            let alias = session.outputs()[*index].view.alias.clone();
            match session.plan_present_time(*index, Some(hz)) {
                Ok(_) => println!("compositor: refresh accepted output={alias} hz={hz}"),
                Err(refusal) => println!(
                    "compositor: refresh refused output={alias} hz={hz} reason={}",
                    refusal.code()
                ),
            }
        }
    }

    if tier != Tier::Buffer && !args.fallback {
        match session.admit(first, tier, true) {
            Admission::Admitted => {}
            Admission::FallbackToBuffer(refusal) | Admission::Refused(refusal) => {
                println!(
                    "compositor: tier={} required=true decision=refused reason={}",
                    tier.label(),
                    refusal.code()
                );
                return Err(SessionError::Refused(refusal));
            }
        }
    }

    // Zero frames means no submit at all; every selected output is attempted
    // only when the caller asked for at least one frame.
    if args.frames == 0 {
        session.close()?;
        println!("compositor: ok");
        return Ok(());
    }

    let pattern = StoragePattern::default();
    for index in selected {
        let alias = session.outputs()[index].view.alias.clone();
        let attempt = session.submit_tier(index, tier, &pattern)?;
        if let Some(reason) = attempt.fallback_reason() {
            println!(
                "compositor: tier={} fallback=buffer reason={} output={} request={}",
                tier.label(),
                reason.code(),
                alias,
                attempt.request()
            );
        }
        let frame = attempt.frame();
        println!(
            "compositor: imported buffer={} output={} descriptor={}x{} {} modifier={} bytes={}",
            frame.buffer.id,
            alias,
            frame.descriptor.width,
            frame.descriptor.height,
            frame.descriptor.fourcc,
            frame.descriptor.modifier,
            frame.storage_len()
        );
        for submitted in 0..args.frames {
            // A measured interval only gates the refresh claim; a present
            // time needs the target clock, which the protocol does not
            // carry, so the frame is submitted without one.
            let request = if submitted == 0 {
                attempt.request()
            } else {
                session.submit(frame, None)?
            };
            println!("compositor: submitted request={request} output={alias}");
            let events = session.pump(Duration::from_secs(args.event_timeout_secs))?;
            let settlement =
                session
                    .settlement(request)
                    .ok_or(SessionError::RequestsUnsettled {
                        requests: session.unsettled(),
                    })?;
            println!(
                "compositor: settled request={} events={} tickets={} complete={} usable={}",
                request,
                describe_events(&events, request),
                settlement.tickets.len(),
                settlement.completed,
                settlement.reusable()
            );
            if settlement.presented() {
                println!(
                    "compositor: presented request={request} evidence={}",
                    evidence.describe()
                );
            }
            if let Some(seatloom_example_compositor::Terminal::Rejected { reason }) =
                settlement.terminal
            {
                println!(
                    "compositor: rejected request={} reason={}",
                    request,
                    reason.name()
                );
            }
        }
        let release = session.release(frame)?;
        session.pump(Duration::from_secs(args.event_timeout_secs))?;
        println!(
            "compositor: retired buffer={} request={release}",
            frame.buffer.id
        );
    }
    session.close()?;
    println!("compositor: ok");
    Ok(())
}

fn describe_events(events: &[seatloom_sdk::Event], request: u64) -> String {
    let mut names: Vec<&str> = Vec::new();
    for event in events.iter().filter(|event| event.request_id == request) {
        names.push(match &event.kind {
            EventKind::Accepted { .. } => "accepted",
            EventKind::Presented { .. } => "presented",
            EventKind::Discarded { .. } => "discarded",
            EventKind::BufferReusable { .. } => "buffer_reusable",
            EventKind::BufferRetired { .. } => "buffer_retired",
            EventKind::BufferDestroyed { .. } => "buffer_destroyed",
            EventKind::OutputsChanged { .. } => "outputs_changed",
            EventKind::CapabilitiesChanged { .. } => "capabilities_changed",
            EventKind::Revoked { .. } => "revoked",
            EventKind::Input { .. } => "input",
            EventKind::Error { .. } => "error",
        });
    }
    names.join(",")
}
