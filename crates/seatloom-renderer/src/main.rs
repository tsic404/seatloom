//! Entry point for the managed render Worker and the software compositor
//! helper. All protocol logic lives in the library so the Worker loop can be
//! tested through the same admission boundary the daemon talks to.

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        None => seatloom_renderer::worker::run_worker(&args),
        Some("worker") => seatloom_renderer::worker::run_worker(&args[1..]),
        Some("software") => seatloom_renderer::worker::software_command(&args[1..]),
        Some("-h") | Some("--help") => seatloom_renderer::worker::usage(),
        Some(other) => {
            eprintln!("seatloom-renderer: unknown command {other}");
            seatloom_renderer::worker::usage()
        }
    }
}
