//! Product support entry for Seatloom.
//!
//! The tool answers three questions with the same table the daemon gates on:
//! what this build announces, what it keeps closed (and the condition that
//! would lift it), and what a running deployment currently has effective. An
//! explicit `--tier` attempt is refused for every closed tier, so an operator
//! sees the refusal and the unlift condition instead of a silent fallback.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use seatloom_core::{SupportTier, SUPPORT_SCHEMA_VERSION};
use seatloomd::control::{
    read_response, write_request, write_request_with_seat, ControlRequest, ControlResponse,
};
use seatloomd::support_info;

#[derive(Debug, Parser)]
#[command(
    name = "seatloom-support",
    about = "Report the Seatloom support matrix and capability-tier decisions"
)]
struct Args {
    /// Control socket of a running seatloomd. Without it the static matrix of
    /// this build is printed.
    #[arg(long)]
    control_socket: Option<PathBuf>,

    /// Attempt to enable one capability tier. A closed tier is refused.
    #[arg(long)]
    tier: Option<String>,

    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,

    /// Ask the display manager's control plane to lock the current Seat.
    /// The caller must be the configured control authority.
    #[arg(long)]
    lock: bool,

    /// Ask the display manager's control plane to log out the current Seat.
    #[arg(long)]
    logout: bool,

    /// Print the current Seat state from the control plane.
    #[arg(long)]
    status: bool,

    /// Print the restricted diagnostic trace (removal records included).
    #[arg(long)]
    trace: bool,

    /// Opaque Seat id for --status/--lock/--logout.
    #[arg(long)]
    seat: Option<u64>,

    /// Seat generation for --status/--lock/--logout, or the current service
    /// generation for --ready-file readback.
    #[arg(long)]
    seat_generation: Option<u32>,

    /// Read and validate the protected managed ready file.
    #[arg(long)]
    ready_file: Option<PathBuf>,

    /// Expected service generation of the ready file readback.
    #[arg(long)]
    service_generation: Option<u64>,

    /// Expected file owner UID of the ready file readback.
    #[arg(long)]
    expected_owner_uid: Option<u32>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.trace {
        let Some(path) = args.control_socket.as_deref() else {
            eprintln!("seatloom-support: --trace needs --control-socket");
            return ExitCode::from(2);
        };
        return remote_trace(path, args.seat, args.seat_generation);
    }
    if let Some(path) = args.ready_file.as_deref() {
        let (Some(service_generation), Some(expected_owner_uid)) =
            (args.service_generation, args.expected_owner_uid)
        else {
            eprintln!(
                "seatloom-support: --ready-file needs --service-generation and --expected-owner-uid"
            );
            return ExitCode::from(2);
        };
        return ready_readback(path, expected_owner_uid, service_generation, args.json);
    }
    if args.lock || args.logout || args.status {
        let Some(path) = args.control_socket.as_deref() else {
            eprintln!("seatloom-support: --lock/--logout/--status need --control-socket");
            return ExitCode::from(2);
        };
        let (Some(seat), Some(seat_generation)) = (args.seat, args.seat_generation) else {
            eprintln!(
                "seatloom-support: --lock/--logout/--status need --seat and --seat-generation"
            );
            return ExitCode::from(2);
        };
        let request = if args.lock {
            ControlRequest::DisplayLock
        } else if args.logout {
            ControlRequest::DisplayLogout
        } else {
            ControlRequest::SeatStatus
        };
        return remote_seat(path, seat, seat_generation, request, args.json);
    }
    match (args.control_socket.as_deref(), args.tier.as_deref()) {
        (Some(path), Some(tier)) => remote_tier(path, tier, args.json),
        (Some(path), None) => remote_report(path, args.json),
        (None, Some(tier)) => local_tier(tier, args.json),
        (None, None) => {
            let value = serde_json::json!({
                "schema": SUPPORT_SCHEMA_VERSION,
                "package": seatloomd::package::identity_json(),
                "announced": seatloom_core::support::announced_wires(false),
                "tiers": support_info::tier_rows(false),
            });
            if args.json {
                println!("{value}");
            } else {
                print_announced(&value);
                print_tiers();
            }
            ExitCode::SUCCESS
        }
    }
}

fn ready_readback(
    path: &Path,
    expected_owner_uid: u32,
    service_generation: u64,
    json: bool,
) -> ExitCode {
    match seatloomd::ready::read_ready_file(path, expected_owner_uid, service_generation) {
        Ok(state) => {
            if json {
                let value = serde_json::json!({
                    "schema_version": state.schema_version,
                    "service_generation": state.service_generation,
                    "input": match state.input {
                        seatloomd::ready::ReadyInput::Enabled => "enabled",
                        seatloomd::ready::ReadyInput::Disabled => "disabled",
                    },
                    "greeter": match state.greeter {
                        seatloomd::ready::ReadyGreeter::Available => "available",
                        seatloomd::ready::ReadyGreeter::Unavailable => "unavailable",
                    },
                    "seats": state.seats,
                    "managed_sessions": state.managed_sessions,
                });
                println!("{value}");
            } else {
                println!(
                    "ready service-generation={} seats={} managed-sessions={}",
                    state.service_generation,
                    state.seats.join(","),
                    state.managed_sessions
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}

fn print_announced(value: &serde_json::Value) {
    let package = &value["package"];
    println!(
        "package: {} {} commit={} target={}",
        package["name"].as_str().unwrap_or("unknown"),
        package["version"].as_str().unwrap_or("unknown"),
        package["commit"].as_str().unwrap_or("unknown"),
        package["target"].as_str().unwrap_or("unknown"),
    );
    print_announced_block(value);
}

fn print_announced_block(value: &serde_json::Value) {
    let announced = value["announced"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    println!("announced: {announced}");
}

fn print_tiers() {
    println!("tiers:");
    for tier in support_info::tier_rows(false) {
        print_tier(&tier);
    }
}

fn print_tier(tier: &SupportTier) {
    let state = if tier.announced {
        "announced"
    } else {
        "closed"
    };
    println!(
        "  {:<22} {:<9} {:<7} {}",
        tier.wire,
        tier.status.label(),
        state,
        if tier.announced {
            tier.note.to_string()
        } else {
            format!("unlift: {}", tier.unlift)
        }
    );
}

fn local_tier(tier: &str, json: bool) -> ExitCode {
    let decision = seatloom_core::TierDecision::from_request(tier, false);
    if json {
        println!(
            "{}",
            serde_json::to_string(&decision).expect("decision serializes")
        );
    } else {
        println!(
            "{}: {} status={} evidence={} reason={}",
            decision.wire,
            if decision.announced {
                "announced"
            } else {
                "refused"
            },
            decision.status,
            decision.evidence,
            decision.reason.unwrap_or("none"),
        );
        if !decision.announced {
            println!("unlift: {}", decision.unlift);
        }
    }
    if decision.announced {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn remote_tier(path: &Path, tier: &str, json: bool) -> ExitCode {
    let mut stream = match UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("seatloom-support: {path:?}: {err}");
            return ExitCode::from(2);
        }
    };
    let request = ControlRequest::EnableTier {
        tier: tier.to_string(),
    };
    if let Err(err) = write_request(&mut stream, &request) {
        eprintln!("seatloom-support: {err}");
        return ExitCode::from(2);
    }
    let response = match read_response(&mut stream) {
        Ok(Some(response)) => response,
        Ok(None) => {
            eprintln!("seatloom-support: daemon closed the control channel");
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("seatloom-support: {err}");
            return ExitCode::from(2);
        }
    };
    match response {
        ControlResponse::Tier {
            wire,
            announced,
            spec_status,
            evidence,
            clause,
            unlift,
            reason,
        } => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "wire": wire,
                        "announced": announced,
                        "status": spec_status,
                        "evidence": evidence,
                        "clause": clause,
                        "unlift": unlift,
                        "reason": reason,
                    })
                );
            } else {
                println!(
                    "{wire}: {} status={spec_status} evidence={evidence} reason={}",
                    if announced { "announced" } else { "refused" },
                    reason.unwrap_or_else(|| "none".to_string()),
                );
                if !announced {
                    println!("unlift: {unlift}");
                }
            }
            if announced {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        ControlResponse::Err { error } => {
            eprintln!("seatloom-support: {error}");
            ExitCode::from(2)
        }
        other => {
            eprintln!("seatloom-support: unexpected response {other:?}");
            ExitCode::from(2)
        }
    }
}

fn remote_trace(path: &Path, seat: Option<u64>, seat_generation: Option<u32>) -> ExitCode {
    let target = match (seat, seat_generation) {
        (Some(seat), Some(generation)) => Some((seat, generation)),
        (None, None) => None,
        _ => {
            eprintln!(
                "seatloom-support: --trace takes both --seat and --seat-generation, or neither"
            );
            return ExitCode::from(2);
        }
    };
    let mut stream = match UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("seatloom-support: {path:?}: {err}");
            return ExitCode::from(2);
        }
    };
    let mut cursor: Option<String> = None;
    let mut pages = Vec::new();
    loop {
        let request = ControlRequest::TraceDump {
            cursor: cursor.clone(),
        };
        let written = match target {
            Some((seat, generation)) => {
                write_request_with_seat(&mut stream, seat, generation, &request)
            }
            None => write_request(&mut stream, &request),
        };
        if let Err(err) = written {
            eprintln!("seatloom-support: {err}");
            return ExitCode::from(2);
        }
        match read_response(&mut stream) {
            Ok(Some(ControlResponse::Trace { json })) => {
                let page: serde_json::Value = match serde_json::from_str(&json) {
                    Ok(page) => page,
                    Err(err) => {
                        eprintln!("seatloom-support: invalid trace diagnostic: {err}");
                        return ExitCode::from(2);
                    }
                };
                let next = page
                    .get("next_cursor")
                    .and_then(|cursor| cursor.as_str())
                    .map(str::to_string);
                pages.push(page);
                match next {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
            Ok(Some(ControlResponse::Err { error })) => {
                eprintln!("seatloom-support: {error}");
                return ExitCode::from(2);
            }
            Ok(Some(other)) => {
                eprintln!("seatloom-support: unexpected response {other:?}");
                return ExitCode::from(2);
            }
            Ok(None) => {
                eprintln!("seatloom-support: daemon closed the control channel");
                return ExitCode::from(2);
            }
            Err(err) => {
                eprintln!("seatloom-support: {err}");
                return ExitCode::from(2);
            }
        }
    }
    let text = if pages.len() == 1 {
        pages[0].to_string()
    } else {
        merge_trace_pages(pages)
    };
    println!("{text}");
    ExitCode::SUCCESS
}

/// Join paged diagnostics back into one document so a caller sees the same
/// shape whether the daemon needed one control frame or several.
fn merge_trace_pages(pages: Vec<serde_json::Value>) -> String {
    let mut merged: Option<serde_json::Map<String, serde_json::Value>> = None;
    for page in pages {
        let serde_json::Value::Object(object) = page else {
            return page.to_string();
        };
        let Some(target) = merged.as_mut() else {
            let mut first = object;
            first.remove("next_cursor");
            merged = Some(first);
            continue;
        };
        for (key, value) in object {
            match key.as_str() {
                "next_cursor" => {}
                "trace" | "removals" => {
                    if let (Some(existing), Some(items)) = (
                        target.get_mut(&key).and_then(|value| value.as_array_mut()),
                        value.as_array(),
                    ) {
                        existing.extend(items.iter().cloned());
                    }
                }
                "seats" => merge_diagnostic_seats(target, &value),
                _ => {}
            }
        }
    }
    merged
        .map(serde_json::Value::Object)
        .unwrap_or_default()
        .to_string()
}

fn merge_diagnostic_seats(
    target: &mut serde_json::Map<String, serde_json::Value>,
    value: &serde_json::Value,
) {
    let Some(incoming) = value.as_array() else {
        return;
    };
    let Some(seats) = target
        .get_mut("seats")
        .and_then(|seats| seats.as_array_mut())
    else {
        return;
    };
    for seat in incoming {
        let key = (
            seat.get("seat_id").and_then(|value| value.as_u64()),
            seat.get("seat_generation").and_then(|value| value.as_u64()),
        );
        let existing = seats.iter_mut().find(|candidate| {
            (
                candidate.get("seat_id").and_then(|value| value.as_u64()),
                candidate
                    .get("seat_generation")
                    .and_then(|value| value.as_u64()),
            ) == key
        });
        match existing {
            Some(existing) => {
                if let (Some(into), Some(items)) = (
                    existing
                        .get_mut("trace")
                        .and_then(|value| value.as_array_mut()),
                    seat.get("trace").and_then(|value| value.as_array()),
                ) {
                    into.extend(items.iter().cloned());
                }
            }
            None => seats.push(seat.clone()),
        }
    }
}

fn remote_report(path: &Path, json: bool) -> ExitCode {
    let mut stream = match UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("seatloom-support: {path:?}: {err}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = write_request(&mut stream, &ControlRequest::SupportInfo) {
        eprintln!("seatloom-support: {err}");
        return ExitCode::from(2);
    }
    let response = match read_response(&mut stream) {
        Ok(Some(response)) => response,
        Ok(None) => {
            eprintln!("seatloom-support: daemon closed the control channel");
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("seatloom-support: {err}");
            return ExitCode::from(2);
        }
    };
    let ControlResponse::Support { json: body } = response else {
        eprintln!("seatloom-support: unexpected response");
        return ExitCode::from(2);
    };
    if json {
        println!("{body}");
        return ExitCode::SUCCESS;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) else {
        println!("{body}");
        return ExitCode::SUCCESS;
    };
    print_announced(&value);
    println!(
        "seat: {} device_generation={} input_sealed={}",
        value["seat"]["state"].as_str().unwrap_or("unknown"),
        value["seat"]["device_generation"],
        value["seat"]["input_sealed"],
    );
    if let Some(outputs) = value["outputs"].as_array() {
        for output in outputs {
            println!(
                "output {}: {}x{} modes={} refresh={}..{} announced={}",
                output["alias"].as_str().unwrap_or("unknown"),
                output["width"],
                output["height"],
                output["modes"],
                output["refresh_min_mhz"],
                output["refresh_max_mhz"],
                output["refresh_announced"],
            );
        }
    }
    if let Some(refused) = value["refused"].as_array() {
        for entry in refused {
            println!(
                "refused {}: {}",
                entry["wire"].as_str().unwrap_or("unknown"),
                entry["count"]
            );
        }
    }
    if let Some(tiers) = value["tiers"].as_array() {
        for tier in tiers {
            println!(
                "  {:<22} {:<9} {:<7} {}",
                tier["wire"].as_str().unwrap_or("unknown"),
                tier["status"].as_str().unwrap_or("unknown"),
                if tier["announced"].as_bool().unwrap_or(false) {
                    "announced"
                } else {
                    "closed"
                },
                tier["unlift"].as_str().unwrap_or("")
            );
        }
    }
    ExitCode::SUCCESS
}

fn remote_seat(
    path: &Path,
    seat_id: u64,
    seat_generation: u32,
    request: ControlRequest,
    json: bool,
) -> ExitCode {
    let mut stream = match UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("seatloom-support: {path:?}: {err}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = write_request_with_seat(&mut stream, seat_id, seat_generation, &request) {
        eprintln!("seatloom-support: {err}");
        return ExitCode::from(2);
    }
    match read_response(&mut stream) {
        Ok(Some(ControlResponse::Seat {
            state,
            input_sealed,
            quarantined_outputs,
            trace_events,
            ..
        })) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "state": state,
                        "input_sealed": input_sealed,
                        "quarantined_outputs": quarantined_outputs,
                        "trace_events": trace_events,
                    })
                );
            } else {
                println!(
                    "seat: {state} input_sealed={input_sealed} quarantined={quarantined_outputs:?} trace_events={trace_events}"
                );
            }
            ExitCode::SUCCESS
        }
        Ok(Some(ControlResponse::Ok { .. })) => {
            if json {
                println!("{{\"ok\":true}}");
            } else {
                println!("ok");
            }
            ExitCode::SUCCESS
        }
        Ok(Some(ControlResponse::Err { error })) => {
            eprintln!("seatloom-support: {error}");
            ExitCode::from(2)
        }
        Ok(Some(other)) => {
            eprintln!("seatloom-support: unexpected response {other:?}");
            ExitCode::from(2)
        }
        Ok(None) => {
            eprintln!("seatloom-support: daemon closed the control channel");
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("seatloom-support: {err}");
            ExitCode::from(2)
        }
    }
}
