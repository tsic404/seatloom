//! A minimal third-party Buffer-only producer for Seatloom.
//!
//! Default mode is the supervisor: it grants a login, starts this binary again
//! in producer mode, and delivers the one-time credential to the child over its
//! protected stdin channel (standing in for the service manager's protected
//! launch delivery). The producer mode connects with the SDK, imports one
//! full-frame buffer, submits it, and walks the presented/reusable events
//! before retiring and disconnecting.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use clap::Parser;
use nix::unistd::{pipe, write};
use seatloom_protocol::{BufferDescriptor, PlaneDesc, Rect, SubmitBuffer};
use seatloom_sdk::{BufferHandle, Client, ConnectOptions, Event, EventKind, SdkError};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::proc::process_start_time;

const MAX_CREDENTIAL_LEN: usize = 4096;
const FOURCC_XR24: u32 = 0x3432_5258;
const DEFAULT_WIDTH: u32 = 1920;
const DEFAULT_HEIGHT: u32 = 1080;

#[derive(Debug, Parser)]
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

    /// Output alias to present.
    #[arg(long, default_value = "primary")]
    output: String,

    /// Frame width in pixels.
    #[arg(long, default_value_t = DEFAULT_WIDTH)]
    width: u32,

    /// Frame height in pixels.
    #[arg(long, default_value_t = DEFAULT_HEIGHT)]
    height: u32,

    /// Run as the supervised producer child instead of the supervisor.
    #[arg(long)]
    producer: bool,

    /// Seconds to wait for a single event before failing.
    #[arg(long, default_value_t = 10)]
    event_timeout_secs: u64,
}

fn main() {
    let args = Args::parse();
    let code = if args.producer {
        run_producer(&args)
            .map(|()| 0)
            .map_err(|err| err.to_string())
    } else {
        run_supervisor(&args)
    };
    match code {
        Ok(0) => std::process::exit(0),
        Ok(nonzero) => {
            eprintln!("seatloom-example-producer: child exited with {nonzero}");
            std::process::exit(nonzero);
        }
        Err(err) => {
            eprintln!("seatloom-example-producer: {err}");
            std::process::exit(1);
        }
    }
}

fn run_supervisor(args: &Args) -> Result<i32, String> {
    println!("supervisor: granting login instance {}", args.login);
    connect_control(
        &args.control_socket,
        ControlRequest::GrantLogin {
            login_instance: args.login,
            login_generation: 1,
            domain: args.domain,
            seat: args.seat,
            uid: seatloomd::server::default_authority_uid(),
            authorized_outputs: None,
        },
    )?;

    println!("supervisor: starting supervised producer");
    let mut child = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .arg("--producer")
        .arg("--control-socket")
        .arg(&args.control_socket)
        .arg("--producer-socket")
        .arg(&args.producer_socket)
        .arg("--output")
        .arg(&args.output)
        .arg("--width")
        .arg(args.width.to_string())
        .arg("--height")
        .arg(args.height.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("spawn producer: {err}"))?;
    let pid = child.id() as u32;
    let Some(start_time) = process_start_time(pid) else {
        return Err("cannot read producer process start time".to_string());
    };
    println!("supervisor: requesting credential for process {pid}");
    let credential = connect_control(
        &args.control_socket,
        ControlRequest::IssueCredential {
            login_instance: args.login,
            login_generation: 1,
            process_pid: pid,
            process_start_time: start_time,
            role: 1,
            purpose: 1,
            domain: args.domain,
            seat: args.seat,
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
    child
        .wait()
        .map_err(|err| format!("wait for producer: {err}"))?
        .code()
        .ok_or_else(|| "producer terminated by signal".to_string())
}

fn connect_control(socket: &PathBuf, request: ControlRequest) -> Result<Vec<u8>, String> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket)
        .map_err(|err| format!("connect control socket: {err}"))?;
    write_request(&mut stream, &request).map_err(|err| format!("send request: {err}"))?;
    match read_response(&mut stream).map_err(|err| format!("read response: {err}"))? {
        Some(ControlResponse::Ok { credential }) => Ok(credential.unwrap_or_default()),
        Some(ControlResponse::Err { error }) => Err(format!("control plane: {error}")),
        None => Err("control connection closed before a response".to_string()),
    }
}

fn read_credential_from_stdin() -> Result<Vec<u8>, SdkError> {
    let mut credential = Vec::new();
    std::io::stdin()
        .read_to_end(&mut credential)
        .map_err(SdkError::Io)?;
    if credential.len() > MAX_CREDENTIAL_LEN {
        return Err(SdkError::Protocol("credential too large".to_string()));
    }
    Ok(credential)
}

fn run_producer(args: &Args) -> Result<(), SdkError> {
    let credential = read_credential_from_stdin()?;
    if credential.is_empty() {
        return Err(SdkError::Unavailable);
    }
    let options = ConnectOptions::new(&args.producer_socket, credential);
    let client = Client::connect(options)?;
    let active = client.producer();
    println!(
        "producer: activated producer_id={} domain={} seat={} version=1.{}",
        active.producer_id,
        active.domain_id,
        active.seat_id,
        client.version().1
    );

    let outputs = client.outputs()?;
    let output = outputs
        .outputs
        .iter()
        .find(|output| output.alias == args.output)
        .ok_or(SdkError::Unavailable)?;
    println!(
        "producer: output {} id={} {}x{}",
        output.alias, output.output_id, output.width, output.height
    );
    let capabilities = client.capabilities(output.output_id, output.output_generation)?;
    println!(
        "producer: capability generation {}",
        capabilities.capability_generation
    );

    let stride = args.width.checked_mul(4).ok_or(SdkError::Invalid)?;
    let file = tempfile::tempfile().map_err(SdkError::Io)?;
    let size = (stride as u64) * (args.height as u64);
    file.set_len(size).map_err(SdkError::Io)?;
    let descriptor = BufferDescriptor {
        width: args.width,
        height: args.height,
        fourcc: FOURCC_XR24,
        modifier: 0,
        planes: vec![PlaneDesc {
            fd_slot: 0,
            offset: 0,
            stride,
        }],
        sync_type: 1,
    };
    let buffer: BufferHandle = client.register_buffer(&descriptor, &[file.as_fd()])?;
    println!(
        "producer: imported buffer_id={} generation={}",
        buffer.id, buffer.generation
    );

    let (fence_read, fence_write) =
        pipe().map_err(|err| SdkError::Io(io::Error::from_raw_os_error(err as i32)))?;
    write(fence_write.as_fd(), b"ready")
        .map_err(|err| SdkError::Io(io::Error::from_raw_os_error(err as i32)))?;
    drop(fence_write);
    let fence_read: OwnedFd = fence_read;

    let submission = SubmitBuffer {
        frame_id: 1,
        output_id: output.output_id,
        output_generation: output.output_generation,
        capability_generation: capabilities.capability_generation,
        buffer_id: buffer.id,
        buffer_generation: buffer.generation,
        content_revision: 1,
        damage: vec![Rect {
            x: 0,
            y: 0,
            width: args.width as i32,
            height: args.height as i32,
        }],
        desired_present_time_ns: None,
        acquire_fence_slot: 0,
    };
    let request = client.submit(submission, fence_read.as_fd())?;
    println!("producer: submitted frame 1 as request {request}");
    drain_submit_events(&client, request, args.event_timeout_secs)?;

    let release = client.release_buffer(&buffer)?;
    println!("producer: requested buffer retire as request {release}");
    let mut destroyed = false;
    while client.request_pending(release) {
        let event = wait_event(&client, args.event_timeout_secs)?;
        if event.request_id == release && matches!(event.kind, EventKind::BufferDestroyed { .. }) {
            destroyed = true;
        }
    }
    if !destroyed {
        return Err(SdkError::Unavailable);
    }
    println!("producer: buffer destroyed");

    client.disconnect()?;
    println!("producer: ok");
    Ok(())
}

fn wait_event(client: &Client, timeout_secs: u64) -> Result<Event, SdkError> {
    client.next_event(Some(Duration::from_secs(timeout_secs)))
}

fn drain_submit_events(client: &Client, request: u64, timeout_secs: u64) -> Result<bool, SdkError> {
    let mut presented = false;
    let mut reusable = false;
    while client.request_pending(request) {
        let event = wait_event(client, timeout_secs)?;
        if event.request_id != request {
            continue;
        }
        match event.kind {
            EventKind::Accepted {
                frame_id,
                snapshot_id,
                ..
            } => {
                println!("producer: accepted frame={frame_id} snapshot={snapshot_id}");
            }
            EventKind::Presented {
                output_frame_id, ..
            } => {
                println!("producer: presented frame=1 output_frame={output_frame_id}");
                presented = true;
            }
            EventKind::BufferReusable {
                ticket_id,
                request_complete,
                ..
            } => {
                println!("producer: reusable buffer buffer_ticket={ticket_id} complete={request_complete}");
                reusable = true;
            }
            other => return Err(SdkError::Protocol(format!("unexpected event {other:?}"))),
        }
    }
    if !presented || !reusable {
        return Err(SdkError::Unavailable);
    }
    Ok(true)
}
