use std::path::PathBuf;

use clap::Parser;
use seatloom_core::{OutputConfig, SeatConfig};
use seatloomd::{start, DaemonConfig};

#[derive(Debug, Parser)]
#[command(
    name = "seatloomd",
    version,
    about = "Seatloom system compositor daemon"
)]
struct Args {
    /// Producer protocol endpoint path.
    #[arg(long, default_value = "/run/seatloom/producer.sock")]
    producer_socket: PathBuf,

    /// Control-plane endpoint path.
    #[arg(long, default_value = "/run/seatloom/control.sock")]
    control_socket: PathBuf,

    /// UID allowed to call the control plane.
    #[arg(long, default_value_t = seatloomd::server::default_authority_uid())]
    authority_uid: u32,

    /// Seat id.
    #[arg(long, default_value_t = 1)]
    seat_id: u64,

    /// Output as `alias=WIDTHxHEIGHT`, repeatable.
    #[arg(long, value_delimiter = ',', default_value = "primary=1920x1080")]
    output: Vec<String>,

    /// Optional file written with `ready` once both endpoints are listening.
    #[arg(long)]
    ready_file: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();
    let mut outputs = Vec::new();
    for spec in &args.output {
        let (alias, geometry) = spec
            .split_once('=')
            .unwrap_or_else(|| panic!("output {spec} must be alias=WIDTHxHEIGHT"));
        let (width, height) = geometry
            .split_once('x')
            .unwrap_or_else(|| panic!("output {spec} geometry must be WIDTHxHEIGHT"));
        let width: u32 = width
            .parse()
            .unwrap_or_else(|err| panic!("output {spec} width is invalid: {err}"));
        let height: u32 = height
            .parse()
            .unwrap_or_else(|err| panic!("output {spec} height is invalid: {err}"));
        outputs.push(OutputConfig::standard(alias, width, height));
    }
    let config = DaemonConfig {
        producer_socket: args.producer_socket,
        control_socket: args.control_socket,
        seat: SeatConfig {
            seat_id: args.seat_id,
            outputs,
        },
        authority_uid: args.authority_uid,
    };
    let handle = match start(config) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("seatloomd: {err}");
            std::process::exit(1);
        }
    };
    if let Some(ready_file) = &args.ready_file {
        if std::fs::write(ready_file, "ready\n").is_err() {
            eprintln!("seatloomd: cannot write ready file");
            std::process::exit(1);
        }
    }
    println!(
        "seatloomd: listening producer={} control={}",
        handle.producer_path().display(),
        handle.control_path().display()
    );
    std::thread::Builder::new()
        .name("seatloomd-signal".to_string())
        .spawn(|| {
            for sig in [nix::libc::SIGTERM, nix::libc::SIGINT] {
                // SAFETY: a simple signal handler that only stores a boolean is
                // async-signal-safe.
                unsafe {
                    let _ = nix::libc::signal(
                        sig,
                        stop_handler as *const () as nix::libc::sighandler_t,
                    );
                }
            }
            while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })
        .expect("spawn signal thread");
    while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    handle.stop();
}

/// Async-signal-safe stop flag used by the signal handler.
static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// SAFETY: the handler only writes an atomic boolean and performs no other
/// work.
extern "C" fn stop_handler(_signal: nix::libc::c_int) {
    STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
}
