//! Managed render Worker. It reads one probe request on stdin, proves the
//! capabilities it can actually execute, then executes bounded frame tasks
//! bound to that probe generation until the supervisor seals it.

mod hardware;
mod software;

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::io::{BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;

#[derive(Debug, Deserialize)]
struct WorkerRequest {
    gpu: u64,
    gpu_generation: u64,
    worker_generation: u64,
    topology_generation: u64,
    device_identity: String,
    render_node: Option<String>,
    render_node_dev: u64,
    outputs: Vec<u64>,
}

#[derive(Debug, Serialize)]
struct WorkerResponse {
    gpu_generation: u64,
    worker_generation: u64,
    proofs: Vec<software::ApiProof>,
    software: Option<software::ApiProof>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskRequest {
    task_id: u64,
    gpu_generation: u64,
    worker_generation: u64,
    width: u32,
    height: u32,
    sync_type: u16,
    input: String,
    output: String,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskResponse {
    task_id: u64,
    gpu_generation: u64,
    worker_generation: u64,
    api: String,
    fence_proven: bool,
    sync_type: u16,
    input_bytes: u64,
    input_checksum: u64,
    output_bytes: u64,
    output_checksum: u64,
    width: u32,
    height: u32,
}

fn usage() -> ! {
    eprintln!(
        "usage: seatloom-renderer [worker [--no-hardware-probe] | software [--output FILE] [--width N] [--height N]]"
    );
    std::process::exit(2)
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.first().map(String::as_str) {
        None => worker(&args),
        Some("worker") => worker(&args[1..]),
        Some("software") => software_command(&args[1..]),
        Some("-h") | Some("--help") => usage(),
        Some(other) => {
            eprintln!("seatloom-renderer: unknown command {other}");
            usage()
        }
    }
}

fn worker(args: &[String]) {
    let hardware_probe = !args.iter().any(|arg| arg == "--no-hardware-probe");
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err() || line.is_empty() {
        eprintln!("seatloom-renderer: probe request is missing");
        std::process::exit(2);
    }
    let request: WorkerRequest = match serde_json::from_str(&line) {
        Ok(request) => request,
        Err(err) => {
            eprintln!("seatloom-renderer: invalid probe request: {err}");
            std::process::exit(2);
        }
    };
    let software = software::probe();
    let (mut proofs, reasons) = if hardware_probe {
        hardware::probe(request.render_node.as_deref())
    } else {
        (Vec::new(), vec!["hardware probe disabled".to_string()])
    };
    for reason in &reasons {
        eprintln!("seatloom-renderer: {reason}");
    }
    proofs.retain(|proof| proof.fence_proven);
    let response = WorkerResponse {
        gpu_generation: request.gpu_generation,
        worker_generation: request.worker_generation,
        proofs,
        software: Some(software),
    };
    let encoded = serde_json::to_string(&response).expect("probe response serializes");
    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{encoded}").is_err() || stdout.flush().is_err() {
        eprintln!("seatloom-renderer: could not write probe response");
        std::process::exit(2);
    }
    let _ = (
        request.gpu,
        request.topology_generation,
        request.device_identity,
        request.render_node_dev,
        request.outputs,
    );
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    while let Some(Ok(line)) = lines.next() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<TaskRequest>(line) {
            Ok(task) => run_task(&task, request.gpu_generation, request.worker_generation),
            Err(err) => serde_json::json!({
                "task_id": 0,
                "error": format!("invalid task request: {err}"),
            }),
        };
        let encoded = serde_json::to_string(&response).expect("task response serializes");
        let mut stdout = std::io::stdout().lock();
        if writeln!(stdout, "{encoded}").is_err() || stdout.flush().is_err() {
            std::process::exit(2);
        }
    }
}

fn run_task(task: &TaskRequest, gpu_generation: u64, worker_generation: u64) -> serde_json::Value {
    if task.gpu_generation != gpu_generation || task.worker_generation != worker_generation {
        return serde_json::json!({
            "task_id": task.task_id,
            "error": "task generation does not match this Worker",
        });
    }
    if !software::SYNC_TYPES.contains(&task.sync_type) {
        return serde_json::json!({
            "task_id": task.task_id,
            "error": format!("task sync type {} is not verified", task.sync_type),
        });
    }
    let expected = task.width as usize * task.height as usize * 4;
    if expected == 0 || expected > software::MAX_FRAME_BYTES {
        return serde_json::json!({
            "task_id": task.task_id,
            "error": "task frame size is out of bounds",
        });
    }
    let mut input = Vec::with_capacity(expected);
    let read = std::fs::File::open(&task.input)
        .and_then(|file| file.take((expected as u64) + 1).read_to_end(&mut input));
    if let Err(err) = read {
        return serde_json::json!({
            "task_id": task.task_id,
            "error": format!("cannot read task input: {err}"),
        });
    }
    if input.len() != expected {
        return serde_json::json!({
            "task_id": task.task_id,
            "error": format!("task input has {} bytes, expected {expected}", input.len()),
        });
    }
    let input_checksum = software::fnv1a(&input);
    let frame = match software::compose_from_input(&input, task.width, task.height) {
        Ok(frame) => frame,
        Err(err) => {
            return serde_json::json!({
                "task_id": task.task_id,
                "error": err,
            })
        }
    };
    let write = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&task.output)
        .and_then(|mut file| file.write_all(&frame.pixels));
    if let Err(err) = write {
        return serde_json::json!({
            "task_id": task.task_id,
            "error": format!("cannot write task product: {err}"),
        });
    }
    serde_json::to_value(TaskResponse {
        task_id: task.task_id,
        gpu_generation: task.gpu_generation,
        worker_generation: task.worker_generation,
        api: "software".to_string(),
        fence_proven: true,
        sync_type: task.sync_type,
        input_bytes: input.len() as u64,
        input_checksum,
        output_bytes: frame.pixels.len() as u64,
        output_checksum: frame.checksum,
        width: frame.width,
        height: frame.height,
    })
    .expect("task response serializes")
}

fn software_command(args: &[String]) {
    let mut output = None;
    let mut width = 320u32;
    let mut height = 240u32;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--output" if index + 1 < args.len() => {
                output = Some(args[index + 1].clone());
                index += 2;
            }
            "--width" if index + 1 < args.len() => {
                width = args[index + 1].parse().unwrap_or_else(|_| usage());
                index += 2;
            }
            "--height" if index + 1 < args.len() => {
                height = args[index + 1].parse().unwrap_or_else(|_| usage());
                index += 2;
            }
            other => {
                eprintln!("seatloom-renderer: unknown software option {other}");
                usage();
            }
        }
    }
    let frame = match software::compose(width, height) {
        Ok(frame) => frame,
        Err(err) => {
            eprintln!("seatloom-renderer: {err}");
            std::process::exit(1);
        }
    };
    if let Some(path) = &output {
        if let Err(err) = std::fs::write(path, &frame.pixels) {
            eprintln!("seatloom-renderer: cannot write {path}: {err}");
            std::process::exit(1);
        }
    }
    let summary = serde_json::json!({
        "api": "software",
        "width": frame.width,
        "height": frame.height,
        "bytes": frame.pixels.len(),
        "checksum": frame.checksum,
        "fence_proven": true,
        "formats": software::formats(),
        "sync_types": software::SYNC_TYPES,
        "output": output,
        "sample_rgba": frame.sample_rgba,
    });
    println!("{summary}");
}
