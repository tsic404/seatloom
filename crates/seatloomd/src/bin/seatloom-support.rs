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
use seatloomd::install_config::{
    migrate_deployment_config, render_pam_policy, verify_deployment_config,
    write_initial_deployment, DeploymentInitOptions, DeploymentSeatInit,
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

    /// Opaque Seat id for --status/--lock/--logout.
    #[arg(long)]
    seat: Option<u64>,

    /// Seat generation for --status/--lock/--logout.
    #[arg(long)]
    seat_generation: Option<u32>,

    /// One-shot request reference for --clear-account-history.
    #[arg(long, value_name = "REQUEST_REF")]
    clear_account_history: Option<String>,

    /// Explicit logical Seat reference for --clear-account-history.
    #[arg(long, value_name = "LOGICAL_SEAT_REF")]
    clear_account_history_seat: Option<String>,

    /// Requested binding generation for --clear-account-history.
    #[arg(long, value_name = "BINDING_GENERATION")]
    clear_account_history_binding_generation: Option<u64>,

    /// Write a protected initial deployment config from installed binaries and
    /// the PAM stacks in --pam-dir.
    #[arg(long)]
    write_deployment_config: Option<PathBuf>,

    /// Verify an existing protected deployment config and its PAM runtime view.
    #[arg(long)]
    verify_deployment_config: Option<PathBuf>,

    /// Add a release-declared VT association to an existing protected config.
    #[arg(long)]
    migrate_deployment_config: Option<PathBuf>,

    /// Print one protected deployment value after verification.
    #[arg(long)]
    print_deployment_field: Option<String>,

    /// Prove an empty initial state for configured Seats with no final trusted
    /// record and write the one-use rescue proof consumed by the next start.
    #[arg(long)]
    rescue_empty_seat: bool,

    /// Logical or system Seat name for --rescue-empty-seat (repeatable).
    #[arg(long = "rescue-seat", value_name = "NAME")]
    rescue_seat: Vec<String>,

    /// Protected deployment config for --rescue-empty-seat.
    #[arg(long)]
    deployment_config: Option<PathBuf>,

    /// Render a packaged PAM stack to an installed policy with verified
    /// absolute module paths.
    #[arg(long)]
    render_pam_policy: Option<PathBuf>,

    /// Source packaged PAM stack for --render-pam-policy.
    #[arg(long)]
    pam_policy_source: Option<PathBuf>,

    /// Allow replacing an existing invalid deployment config.
    #[arg(long)]
    overwrite_deployment_config: bool,

    /// Deployment generation label for a generated config.
    #[arg(long, default_value = "initial")]
    generation: String,

    /// Installed seatloomd binary used as the fixed session-anchor anchor.
    #[arg(long, default_value = "/usr/local/bin/seatloomd")]
    anchor_executable: PathBuf,

    /// Installed managed LUWE domain host executable.
    #[arg(long, default_value = "/usr/local/bin/seatloom-domain-host")]
    domain_host_executable: PathBuf,

    /// Inclusive managed domain X11 display-number range lower bound.
    #[arg(long, default_value_t = 100)]
    domain_host_display_min: u32,

    /// Inclusive managed domain X11 display-number range upper bound.
    #[arg(long, default_value_t = 999)]
    domain_host_display_max: u32,

    /// Managed domain host attach proof timeout in milliseconds.
    #[arg(long, default_value_t = 5000)]
    domain_host_attach_timeout_ms: u64,

    /// Managed domain host supervised stop proof timeout in milliseconds.
    #[arg(long, default_value_t = 2000)]
    domain_host_stop_timeout_ms: u64,

    /// Fixed human-login session entry (required with --write-deployment-config).
    #[arg(long)]
    session_command: Option<PathBuf>,

    /// Per-seat static unit template pattern.
    #[arg(long, default_value = "seatloom-session-anchor@%i.service")]
    seat_unit_template: String,

    /// Dedicated non-root service account.
    #[arg(long, default_value = "seatloom")]
    service_account: String,

    /// Numeric service UID; resolved from --service-account when omitted.
    #[arg(long)]
    service_uid: Option<u32>,

    /// Device-session greeter PAM service name.
    #[arg(long, default_value = "seatloom-greeter")]
    greeter_pam_service: String,

    /// Human-login PAM service name.
    #[arg(long, default_value = "seatloom")]
    user_pam_service: String,

    /// Directory containing the installed PAM stacks for --write-deployment-config.
    #[arg(long, default_value = "/etc/pam.d")]
    pam_dir: PathBuf,

    /// Protected anchor channel path.
    #[arg(long, default_value = "/run/seatloom/runtime/anchor.sock")]
    channel_path: PathBuf,

    /// Deployment seat as LOGICAL=SYSTEM=CARD[@VT] (repeatable). At least one
    /// explicit seat is required when generating a deployment config.
    #[arg(long = "deployment-seat", value_name = "LOGICAL=SYSTEM=CARD[@VT]")]
    deployment_seat: Vec<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.rescue_empty_seat {
        let Some(path) = args.deployment_config.as_deref() else {
            eprintln!("seatloom-support: --rescue-empty-seat requires --deployment-config");
            return ExitCode::from(2);
        };
        return match seatloomd::rescue::run_rescue_empty_seat(path, &args.rescue_seat, None, None) {
            Ok(outcome) => {
                if args.json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "deployment_config": path.display().to_string(),
                            "proofs": outcome.proofs,
                        })
                    );
                } else {
                    for proof in &outcome.proofs {
                        println!(
                            "rescue proof read back: {} {}",
                            proof.unit_instance, proof.readback
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("seatloom-support: rescue empty seat failed: {err}");
                ExitCode::from(1)
            }
        };
    }
    if let Some(path) = args.verify_deployment_config.as_deref() {
        return match verify_deployment_config(path) {
            Ok(config) => {
                println!(
                    "deployment config ok: {} generation={} seats={}",
                    path.display(),
                    config.generation,
                    config.seats.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("seatloom-support: {err}");
                ExitCode::from(1)
            }
        };
    }
    if let Some(path) = args.migrate_deployment_config.as_deref() {
        let seats = if args.deployment_seat.is_empty() {
            Vec::new()
        } else {
            match parse_deployment_seats(&args.deployment_seat) {
                Ok(seats) => seats,
                Err(err) => {
                    eprintln!("seatloom-support: {err}");
                    return ExitCode::from(2);
                }
            }
        };
        return match migrate_deployment_config(path, &seats) {
            Ok(outcome) => {
                println!(
                    "deployment config {}: {} generation={} seats={}",
                    if outcome.migrated {
                        "migrated"
                    } else {
                        "preserved"
                    },
                    outcome.path.display(),
                    outcome.generation,
                    outcome.seats
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("seatloom-support: {err}");
                ExitCode::from(1)
            }
        };
    }
    if let Some(field) = args.print_deployment_field.as_deref() {
        let Some(path) = args.deployment_config.as_deref() else {
            eprintln!("seatloom-support: --print-deployment-field requires --deployment-config");
            return ExitCode::from(2);
        };
        return match verify_deployment_config(path).and_then(|config| match field {
            "user_session_entry" => Ok(config.user_session_entry.display().to_string()),
            "service_account" => Ok(config.service_account),
            "service_uid" => Ok(config.service_uid.to_string()),
            "seat_unit_template" => Ok(config.seat_unit_template),
            "channel_path" => Ok(config.channel_path.display().to_string()),
            "generation" => Ok(config.generation),
            "greeter_pam_service" => Ok(config.greeter_pam_service),
            "user_pam_service" => Ok(config.user_pam_service),
            other => Err(format!("unknown deployment field {other:?}")),
        }) {
            Ok(value) => {
                println!("{value}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("seatloom-support: {err}");
                ExitCode::from(1)
            }
        };
    }
    if let Some(output) = args.render_pam_policy.as_deref() {
        let Some(source) = args.pam_policy_source.as_deref() else {
            eprintln!("seatloom-support: --render-pam-policy requires --pam-policy-source");
            return ExitCode::from(2);
        };
        return match render_pam_policy(source, output, &args.pam_dir) {
            Ok(()) => {
                println!("PAM policy written: {}", output.display());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("seatloom-support: {err}");
                ExitCode::from(1)
            }
        };
    }
    if let Some(path) = args.write_deployment_config.as_deref() {
        return write_deployment_config(path, &args);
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

    if args.clear_account_history.is_some() {
        let Some(path) = args.control_socket.as_deref() else {
            eprintln!("seatloom-support: --clear-account-history needs --control-socket");
            return ExitCode::from(2);
        };
        let (Some(request_ref), Some(logical_seat_ref), Some(binding_generation)) = (
            args.clear_account_history.clone(),
            args.clear_account_history_seat.clone(),
            args.clear_account_history_binding_generation,
        ) else {
            eprintln!(
                "seatloom-support: --clear-account-history needs --clear-account-history-seat and --clear-account-history-binding-generation"
            );
            return ExitCode::from(2);
        };
        if binding_generation == 0
            || logical_seat_ref.trim().is_empty()
            || request_ref.trim().is_empty()
        {
            eprintln!(
                "seatloom-support: --clear-account-history needs non-empty request_ref, logical_seat_ref and a binding generation"
            );
            return ExitCode::from(2);
        }
        return remote_clear_account_history(
            path,
            request_ref,
            logical_seat_ref,
            binding_generation,
            args.json,
        );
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

fn write_deployment_config(path: &Path, args: &Args) -> ExitCode {
    let Some(session_command) = args.session_command.as_deref() else {
        eprintln!(
            "seatloom-support: --write-deployment-config requires --session-command pointing to the deployment session supervisor"
        );
        return ExitCode::from(2);
    };
    let seats = match parse_deployment_seats(&args.deployment_seat) {
        Ok(seats) => seats,
        Err(err) => {
            eprintln!("seatloom-support: {err}");
            return ExitCode::from(2);
        }
    };
    let options = DeploymentInitOptions {
        path: path.to_path_buf(),
        overwrite: args.overwrite_deployment_config,
        generation: args.generation.clone(),
        anchor_executable: args.anchor_executable.clone(),
        user_session_entry: session_command.to_path_buf(),
        domain_host_executable: args.domain_host_executable.clone(),
        domain_host_display_min: args.domain_host_display_min,
        domain_host_display_max: args.domain_host_display_max,
        domain_host_attach_timeout_ms: args.domain_host_attach_timeout_ms,
        domain_host_stop_timeout_ms: args.domain_host_stop_timeout_ms,
        seat_unit_template: args.seat_unit_template.clone(),
        service_account: args.service_account.clone(),
        service_uid: args.service_uid,
        greeter_pam_service: args.greeter_pam_service.clone(),
        user_pam_service: args.user_pam_service.clone(),
        pam_dir: args.pam_dir.clone(),
        channel_path: args.channel_path.clone(),
        seats,
    };
    match write_initial_deployment(&options) {
        Ok(outcome) => {
            println!(
                "deployment config {}: {} generation={} seats={}",
                if outcome.created {
                    "written"
                } else if outcome.migrated {
                    "migrated"
                } else {
                    "preserved"
                },
                outcome.path.display(),
                outcome.generation,
                outcome.seats
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("seatloom-support: {err}");
            ExitCode::from(1)
        }
    }
}

fn parse_deployment_seats(specs: &[String]) -> Result<Vec<DeploymentSeatInit>, String> {
    if specs.is_empty() {
        return Err(
            "--deployment-seat LOGICAL=SYSTEM=CARD[@VT] is required; no seat or card is guessed"
                .to_string(),
        );
    }
    let mut seats = Vec::with_capacity(specs.len());
    for spec in specs {
        let parts: Vec<&str> = spec.split('=').collect();
        if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
            return Err(format!(
                "deployment seat {spec:?} must be LOGICAL=SYSTEM=CARD[@VT]"
            ));
        }
        let (card, vt) = match parts[2].rsplit_once('@') {
            Some((card, vt_text)) => {
                if card.is_empty() || vt_text.is_empty() {
                    return Err(format!(
                        "deployment seat {spec:?} must be LOGICAL=SYSTEM=CARD[@VT]"
                    ));
                }
                let vt = vt_text
                    .parse::<u32>()
                    .map_err(|_| format!("deployment seat {spec:?} VT must be between 1 and 63"))?;
                if !(1..=63).contains(&vt) {
                    return Err(format!(
                        "deployment seat {spec:?} VT must be between 1 and 63"
                    ));
                }
                (card, Some(vt))
            }
            None => (parts[2], None),
        };
        seats.push(DeploymentSeatInit {
            logical_seat: parts[0].to_string(),
            system_seat: parts[1].to_string(),
            card: PathBuf::from(card),
            vt,
        });
    }
    Ok(seats)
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

fn remote_clear_account_history(
    path: &Path,
    request_ref: String,
    logical_seat_ref: String,
    binding_generation: u64,
    json: bool,
) -> ExitCode {
    use seatloomd::account_history::ClearHistoryResult;

    let admin_socket = match path.parent() {
        Some(parent) => parent.join(seatloomd::account_authority::ACCOUNT_ADMIN_SOCKET),
        None => {
            eprintln!("seatloom-support: control socket has no parent directory");
            return ExitCode::from(2);
        }
    };
    let authorization_context = match seatloomd::account_authority::authorize_clear_account_history(
        &admin_socket,
        &request_ref,
        &logical_seat_ref,
        binding_generation,
    ) {
        Ok(context) => context,
        Err(err) => {
            eprintln!("seatloom-support: account authority: {err}");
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
    let request = ControlRequest::ClearAccountHistory {
        request_ref,
        logical_seat_ref,
        binding_generation,
        authorization_context: Some(authorization_context),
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
    let ControlResponse::ClearAccountHistory {
        result,
        request_ref,
        logical_seat_ref,
        binding_generation,
    } = response
    else {
        eprintln!("seatloom-support: unexpected response");
        return ExitCode::from(2);
    };
    if json {
        println!(
            "{}",
            serde_json::json!({
                "result": result.label(),
                "request_ref": request_ref,
                "logical_seat_ref": logical_seat_ref,
                "binding_generation": binding_generation,
            })
        );
    } else {
        println!(
            "clear-account-history: {} request_ref={request_ref} logical_seat_ref={logical_seat_ref} binding_generation={binding_generation}",
            result.label()
        );
    }
    match result {
        ClearHistoryResult::Completed => ExitCode::SUCCESS,
        _ => ExitCode::from(1),
    }
}
