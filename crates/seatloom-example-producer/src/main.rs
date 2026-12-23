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
use seatloomd::control::{read_response, write_request_with_seat, ControlRequest, ControlResponse};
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

    /// Seat generation the control request is bound to.
    #[arg(long, default_value_t = 1)]
    seat_generation: u32,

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

    /// Number of frames to submit: 1 for the smoke flow, 2 to settle the
    /// first frame's scanout ticket with a second flip. The last frame stays
    /// scanning until the output is stopped.
    #[arg(long, default_value_t = 1)]
    frames: u32,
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
        .arg("--frames")
        .arg(args.frames.to_string())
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
        args.seat,
        args.seat_generation,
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
    let buffer2 = if args.frames > 1 {
        let second = client.register_buffer(&descriptor, &[file.as_fd()])?;
        println!(
            "producer: imported second buffer_id={} generation={}",
            second.id, second.generation
        );
        Some(second)
    } else {
        None
    };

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
        color_space: output.color_spaces.first().cloned(),
        transfer_function: output.transfer_functions.first().cloned(),
        transform: Some(output.transform),
        host_generation: None,
        launch_id: None,
        window: None,
        view: None,
        host_hit_revision: None,
    };
    let request = client.submit(submission.clone(), fence_read.as_fd())?;
    println!("producer: submitted frame 1 as request {request}");
    if args.frames <= 1 {
        match drain_submit_events(
            || client.next_event(Some(Duration::from_secs(args.event_timeout_secs))),
            request,
        )? {
            SingleFrameOutcome::Complete => {}
            SingleFrameOutcome::UnconfirmedReuse => {
                eprintln!("{UNCONFIRMED_REUSE_HINT}");
                return Err(SdkError::Unavailable);
            }
        }
    } else {
        if args.frames > 2 {
            return Err(SdkError::Invalid);
        }
        let mut first_presented = false;
        let mut first_reusable = false;
        while client.request_pending(request) {
            let event = wait_event(&client, args.event_timeout_secs)?;
            if event.request_id != request {
                continue;
            }
            match event.kind {
                EventKind::Accepted {
                    frame_id,
                    snapshot_id,
                    ..
                } => println!("producer: accepted frame={frame_id} snapshot={snapshot_id}"),
                EventKind::Presented {
                    output_frame_id, ..
                } => {
                    println!("producer: presented frame=1 output_frame={output_frame_id}");
                    first_presented = true;
                    break;
                }
                EventKind::BufferReusable {
                    ticket_id,
                    request_complete,
                    ..
                } => {
                    println!(
                        "producer: reusable buffer buffer_ticket={ticket_id} complete={request_complete}"
                    );
                    first_reusable = true;
                    break;
                }
                other => return Err(SdkError::Protocol(format!("unexpected event {other:?}"))),
            }
        }
        if !first_presented {
            return Err(SdkError::Unavailable);
        }
        let second_buffer = buffer2.ok_or(SdkError::Unavailable)?;
        let second = SubmitBuffer {
            frame_id: 2,
            buffer_id: second_buffer.id,
            buffer_generation: second_buffer.generation,
            content_revision: 2,
            ..submission
        };
        let (fence_read, fence_write) =
            pipe().map_err(|err| SdkError::Io(io::Error::from_raw_os_error(err as i32)))?;
        write(fence_write.as_fd(), b"ready")
            .map_err(|err| SdkError::Io(io::Error::from_raw_os_error(err as i32)))?;
        drop(fence_write);
        let request2 = client.submit(second, fence_read.as_fd())?;
        println!("producer: submitted frame 2 as request {request2}");
        while client.request_pending(request) || client.request_pending(request2) {
            let event = wait_event(&client, args.event_timeout_secs)?;
            match event.kind {
                EventKind::Accepted {
                    frame_id,
                    snapshot_id,
                    ..
                } => println!("producer: accepted frame={frame_id} snapshot={snapshot_id}"),
                EventKind::Presented {
                    frame_id,
                    output_frame_id,
                    ..
                } => {
                    println!("producer: presented frame={frame_id} output_frame={output_frame_id}")
                }
                EventKind::BufferReusable {
                    ticket_id,
                    request_complete,
                    ..
                } => {
                    println!(
                        "producer: reusable buffer buffer_ticket={ticket_id} complete={request_complete}"
                    );
                    if event.request_id == request {
                        first_reusable = true;
                        break;
                    }
                }
                other => return Err(SdkError::Protocol(format!("unexpected event {other:?}"))),
            }
        }
        if !first_reusable {
            return Err(SdkError::Unavailable);
        }
        // The second frame keeps scanning out until the output is stopped;
        // this run proves the first frame's read ticket settled.
        println!("producer: first frame read ticket settled");
        return Ok(());
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleFrameOutcome {
    /// Presented and the buffer was reported reusable within this run.
    Complete,
    /// Presented, but no completed (`request_complete=true`) BufferReusable
    /// receipt arrived before the event timeout.
    UnconfirmedReuse,
}

const UNCONFIRMED_REUSE_HINT: &str = "producer: frame 1 is presented but no completed \
BufferReusable receipt (request_complete=true) was received; reuse is not confirmed. A later flip \
is one condition under which its read ticket may settle; stopping scanout is a separate \
reader-control action and does not itself deliver a reusable receipt.";

fn drain_submit_events(
    mut next: impl FnMut() -> Result<Event, SdkError>,
    request: u64,
) -> Result<SingleFrameOutcome, SdkError> {
    let mut presented = false;
    loop {
        let event = match next() {
            Ok(event) => event,
            Err(SdkError::Timeout) if presented => {
                return Ok(SingleFrameOutcome::UnconfirmedReuse);
            }
            Err(err) => return Err(err),
        };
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
                println!(
                    "producer: reusable buffer buffer_ticket={ticket_id} complete={request_complete}"
                );
                // `Complete` needs both halves of the evidence: this request
                // was presented, and the receipt says its request finished.
                if presented && request_complete {
                    return Ok(SingleFrameOutcome::Complete);
                }
            }
            EventKind::Discarded {
                frame_id, reason, ..
            } => {
                eprintln!("producer: discarded frame={frame_id} reason={reason:?}");
                return Err(SdkError::Unavailable);
            }
            other => return Err(SdkError::Protocol(format!("unexpected event {other:?}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_protocol::ReuseReason;
    use std::collections::VecDeque;

    fn event(request_id: u64, kind: EventKind) -> Event {
        Event {
            event_id: 1,
            request_id,
            kind,
        }
    }

    fn accepted() -> EventKind {
        EventKind::Accepted {
            frame_id: 1,
            snapshot_id: 1,
            request_complete: false,
        }
    }

    fn presented() -> EventKind {
        EventKind::Presented {
            frame_id: 1,
            snapshot_id: 1,
            output_id: 1,
            output_generation: 1,
            output_frame_id: 1,
            monotonic_time_ns: 1,
            request_complete: false,
        }
    }

    fn reusable(complete: bool) -> EventKind {
        EventKind::BufferReusable {
            frame_id: 1,
            snapshot_id: 1,
            buffer_id: 1,
            buffer_generation: 1,
            ticket_id: 1,
            reason: ReuseReason::AllReadersReleased,
            request_complete: complete,
        }
    }

    fn assert_unconfirmed_hint_is_accurate() {
        assert!(
            !UNCONFIRMED_REUSE_HINT.contains("reusable buffer"),
            "the hint must not claim a reusable buffer: {UNCONFIRMED_REUSE_HINT}"
        );
        assert!(
            UNCONFIRMED_REUSE_HINT.contains("no completed BufferReusable receipt"),
            "the hint must state the missing completed receipt: {UNCONFIRMED_REUSE_HINT}"
        );
        assert!(
            !UNCONFIRMED_REUSE_HINT.contains("no BufferReusable was received"),
            "the hint must not claim no reusable receipt arrived at all: {UNCONFIRMED_REUSE_HINT}"
        );
    }

    #[test]
    fn presented_without_reusable_reports_unconfirmed_reuse_not_reusable() {
        let mut script = VecDeque::from(vec![
            Ok(event(6, accepted())),
            Ok(event(6, presented())),
            Err(SdkError::Timeout),
        ]);
        let outcome = drain_submit_events(|| script.pop_front().expect("scripted event"), 6)
            .expect("outcome");
        assert_eq!(outcome, SingleFrameOutcome::UnconfirmedReuse);
        assert_unconfirmed_hint_is_accurate();
    }

    #[test]
    fn presented_then_reusable_completes() {
        let mut script = VecDeque::from(vec![
            Ok(event(6, accepted())),
            Ok(event(6, presented())),
            Ok(event(6, reusable(true))),
        ]);
        let outcome = drain_submit_events(|| script.pop_front().expect("scripted event"), 6)
            .expect("outcome");
        assert_eq!(outcome, SingleFrameOutcome::Complete);
    }

    #[test]
    fn reusable_without_presented_does_not_complete() {
        let mut script = VecDeque::from(vec![
            Ok(event(6, accepted())),
            Ok(event(6, reusable(true))),
            Err(SdkError::Timeout),
        ]);
        let outcome = drain_submit_events(|| script.pop_front().expect("scripted event"), 6);
        assert!(
            matches!(outcome, Err(SdkError::Timeout)),
            "a reusable receipt without presented must not complete: {outcome:?}"
        );
    }

    #[test]
    fn incomplete_reusable_does_not_complete() {
        let mut script = VecDeque::from(vec![
            Ok(event(6, accepted())),
            Ok(event(6, presented())),
            Ok(event(6, reusable(false))),
            Err(SdkError::Timeout),
        ]);
        let outcome = drain_submit_events(|| script.pop_front().expect("scripted event"), 6)
            .expect("outcome");
        assert_eq!(outcome, SingleFrameOutcome::UnconfirmedReuse);
        assert_unconfirmed_hint_is_accurate();
    }
}
