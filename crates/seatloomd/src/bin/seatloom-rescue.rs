//! Independent rescue confirmation entry (C-R6-E).
//!
//! The release maintainer runs this entry from the supervised rescue service to
//! deliver one signed RescueConfirmation over the protected local channel. It
//! only performs the request/receipt exchange: authentication, freshness,
//! one-shot consumption and reconciliation stay in seatloomd.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use seatloomd::deployment::DeploymentConfig;
use seatloomd::rescue::{
    deliver_rescue_confirmation, RescueConfirmation, RescueDelivery, RescueObservation,
    RescueReceipt,
};

fn issue_confirmation(
    config: &DeploymentConfig,
    confirmation_path: &std::path::Path,
    observation_path: &std::path::Path,
) -> Result<RescueConfirmation, String> {
    let body = std::fs::read(confirmation_path)
        .map_err(|err| format!("confirmation {}: {err}", confirmation_path.display()))?;
    let mut confirmation =
        RescueConfirmation::from_json_slice(&body).map_err(|err| format!("confirmation: {err}"))?;
    let observation_body = std::fs::read(observation_path)
        .map_err(|err| format!("observation {}: {err}", observation_path.display()))?;
    let observation = RescueObservation::from_json_slice(&observation_body)
        .map_err(|err| format!("observation: {err}"))?;
    confirmation
        .issue_from_observation(
            &observation,
            &config.rescue_observation_key,
            &config.rescue_evidence_key,
        )
        .map_err(|err| format!("issuance: {err}"))?;
    Ok(confirmation)
}

#[derive(Debug, Parser)]
#[command(
    name = "seatloom-rescue",
    about = "Deliver one signed rescue confirmation over the protected local channel"
)]
struct Args {
    /// Protected deployment config declaring the rescue signer and channel.
    #[arg(long)]
    deployment_config: PathBuf,

    /// RescueConfirmation fields for the old scan; this entry signs the
    /// evidence digest with the protected deployment issuance key.
    #[arg(long)]
    confirmation: PathBuf,

    /// Signed readback observation produced by the trusted local observer.
    /// Presented evidence is refused unless this observation names the same
    /// old scan and verifies under the deployment observation key.
    #[arg(long)]
    observation: PathBuf,

    /// Print the receipt as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let config = match DeploymentConfig::load(&args.deployment_config) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("seatloom-rescue: deployment config: {err}");
            return ExitCode::from(2);
        }
    };
    let confirmation = match issue_confirmation(&config, &args.confirmation, &args.observation) {
        Ok(confirmation) => confirmation,
        Err(err) => {
            eprintln!("seatloom-rescue: {err}");
            return ExitCode::from(2);
        }
    };
    let delivery = match deliver_rescue_confirmation(&config.rescue_channel_path, &confirmation) {
        Ok(delivery) => delivery,
        Err(err) => {
            eprintln!(
                "seatloom-rescue: protected rescue channel {}: {err}",
                config.rescue_channel_path.display()
            );
            return ExitCode::from(2);
        }
    };
    if args.json {
        println!("{}", delivery.to_json_value());
    } else {
        match &delivery {
            RescueDelivery::Receipt(RescueReceipt::Consumed(receipt)) => {
                println!(
                    "consumed reconciliation_state={:?} outcome={:?}",
                    receipt.reconciliation_state, receipt.outcome
                );
            }
            RescueDelivery::Receipt(RescueReceipt::Rejected(receipt)) => {
                println!("rejected reason_code={}", receipt.reason_code.as_str());
            }
            RescueDelivery::DisconnectedUnconsumed => {
                println!("disconnected_unconsumed");
            }
        }
    }
    match delivery {
        RescueDelivery::Receipt(RescueReceipt::Consumed(_)) => ExitCode::SUCCESS,
        RescueDelivery::Receipt(RescueReceipt::Rejected(_)) => ExitCode::from(1),
        RescueDelivery::DisconnectedUnconsumed => ExitCode::from(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloomd::rescue::{RescueObservation, RescueOutcome};

    fn sample_confirmation_body() -> String {
        let scan_ref = "scan-v1:boot=boot-1;seat=seat-a;unit=seatloom-session-anchor@seat-a.service;invocation=inv-1;generation=7;probe=3";
        let control_ref = "control-v1:boot=boot-1;seat=seat-a;unit=seatloom-session-anchor@seat-a.service;invocation=inv-1;generation=7;probe=3;client=:1.99;bus=bus-1";
        serde_json::json!({
            "boot_id": "boot-1",
            "unit_instance": "seatloom-session-anchor@seat-a.service",
            "invocation_id": "inv-1",
            "service_generation": 7,
            "seat_probe_generation": 3,
            "outcome": "safe_replacement",
            "readback": "safe replacement frame verified",
            "schema_version": 1,
            "system_seat": "seat-a",
            "affected_scan_refs": [scan_ref],
            "affected_control_refs": [control_ref],
            "evidence_digest": "sha256:pending",
            "issued_at_monotonic_ns": 1_000_000_000u64,
            "signer": "luwe-rescue"
        })
        .to_string()
    }

    fn signed_observation(observer_key: &[u8; 32]) -> RescueObservation {
        let mut observation = RescueObservation {
            schema_version: 1,
            observer: "luwe-readback-observer".to_string(),
            scan_ref: "scan-v1:boot=boot-1;seat=seat-a;unit=seatloom-session-anchor@seat-a.service;invocation=inv-1;generation=7;probe=3".to_string(),
            control_ref: "control-v1:boot=boot-1;seat=seat-a;unit=seatloom-session-anchor@seat-a.service;invocation=inv-1;generation=7;probe=3;client=:1.99;bus=bus-1".to_string(),
            outcome: RescueOutcome::SafeReplacement,
            readback: "safe replacement frame verified".to_string(),
            observed_at_monotonic_ns: 999_999_999,
            observation_digest: "pending".to_string(),
        };
        observation
            .sign_with_key(observer_key)
            .expect("sign observation");
        observation
    }

    #[test]
    fn entry_rejects_wrong_observation_source_and_issues_matching_observation() {
        let config = DeploymentConfig::parse(include_str!(
            "../../../../packaging/deployment.json.example"
        ))
        .expect("deployment fixture");
        let dir = tempfile::tempdir().expect("temp dir");
        let confirmation_path = dir.path().join("confirmation.json");
        let observation_path = dir.path().join("observation.json");
        std::fs::write(&confirmation_path, sample_confirmation_body()).expect("write confirmation");

        std::fs::write(
            &observation_path,
            signed_observation(&[7u8; 32]).to_json_string(),
        )
        .expect("write foreign observation");
        let error = issue_confirmation(&config, &confirmation_path, &observation_path)
            .expect_err("foreign observation source must be refused by the entry");
        assert!(error.contains("observer key"), "unexpected error: {error}");

        let trusted = signed_observation(&config.rescue_observation_key);
        std::fs::write(&observation_path, trusted.to_json_string())
            .expect("write trusted observation");
        let issued = issue_confirmation(&config, &confirmation_path, &observation_path)
            .expect("matching trusted observation issues");
        assert!(issued.matches_old_scan_binding_with_key(
            &trusted.scan_ref,
            &trusted.control_ref,
            &config.rescue_evidence_key
        ));
    }
}
