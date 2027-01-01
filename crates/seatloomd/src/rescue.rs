//! C-R6-E independent rescue confirmation and one-shot consumption.
//!
//! The confirmation is only issued by the release-declared maintainer-owned
//! rescue entry. `seatloomd` authenticates the peer, checks the confirmation
//! binding and first-delivery freshness, writes an irreversible in-memory
//! `seen` marker before consumption, consumes once, and returns a synchronous
//! structured receipt on the same protected Unix channel. Restarting the
//! daemon discards the markers, and a new service generation invalidates old
//! confirmations.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

use crate::anchor::{PeerCredentials, TrustedStartupRecord};

pub const RESCUE_SCHEMA_VERSION: u16 = 1;
pub const MAX_RESCUE_REPLAY_WINDOW_MS: u64 = 5000;
const MAX_RESCUE_FRAME: usize = 16 * 1024;
const RESCUE_CHANNEL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RescueOutcome {
    Stopped,
    SafeReplacement,
}

impl RescueOutcome {
    fn as_str(self) -> &'static str {
        match self {
            RescueOutcome::Stopped => "stopped",
            RescueOutcome::SafeReplacement => "safe_replacement",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "stopped" => Some(RescueOutcome::Stopped),
            "safe_replacement" => Some(RescueOutcome::SafeReplacement),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct RescueConfirmation {
    pub boot_id: String,
    pub unit_instance: String,
    pub invocation_id: Option<String>,
    pub service_generation: u64,
    pub seat_probe_generation: u64,
    pub outcome: RescueOutcome,
    pub readback: String,
    pub schema_version: u16,
    pub system_seat: String,
    pub affected_scan_refs: Vec<String>,
    pub affected_control_refs: Vec<String>,
    pub evidence_digest: String,
    pub issued_at_monotonic_ns: u64,
    pub signer: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueFieldError(pub String);

impl std::fmt::Display for RescueFieldError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl std::error::Error for RescueFieldError {}

impl<'de> Deserialize<'de> for RescueConfirmation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        confirmation_from_value(&value).map_err(serde::de::Error::custom)
    }
}

impl RescueConfirmation {
    pub fn from_json_slice(body: &[u8]) -> Result<Self, RescueFieldError> {
        let confirmation: RescueConfirmation = serde_json::from_slice(body)
            .map_err(|err| RescueFieldError(format!("confirmation JSON: {err}")))?;
        confirmation.validate()?;
        Ok(confirmation)
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("rescue confirmation serializes")
    }

    /// Enforce the fixed field constraints: every non-null string is
    /// non-empty, arrays are present and hold non-empty strings, the outcome
    /// can never be `unproven`, and `schema_version` is supported.
    pub fn validate(&self) -> Result<(), RescueFieldError> {
        if self.schema_version != RESCUE_SCHEMA_VERSION {
            return Err(RescueFieldError(format!(
                "schema_version {} is not supported",
                self.schema_version
            )));
        }
        for (field, value) in [
            ("boot_id", &self.boot_id),
            ("unit_instance", &self.unit_instance),
            ("outcome", &self.outcome.as_str().to_string()),
            ("readback", &self.readback),
            ("system_seat", &self.system_seat),
            ("evidence_digest", &self.evidence_digest),
            ("signer", &self.signer),
        ] {
            if value.trim().is_empty() {
                return Err(RescueFieldError(format!("{field} must not be empty")));
            }
        }
        if let Some(invocation_id) = &self.invocation_id {
            if invocation_id.trim().is_empty() {
                return Err(RescueFieldError(
                    "invocation_id must be null or a non-empty string".to_string(),
                ));
            }
        }
        for (field, entries) in [
            ("affected_scan_refs", &self.affected_scan_refs),
            ("affected_control_refs", &self.affected_control_refs),
        ] {
            for entry in entries {
                if entry.trim().is_empty() {
                    return Err(RescueFieldError(format!(
                        "{field} entries must not be empty"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Bind the confirmation to this exact old scan record. The old-scan
    /// identity (unit, invocation, old service generation, probe generation,
    /// seat, and recorded control client) produces the only accepted scan and
    /// control refs, and the digest covers those refs plus the signer's
    /// readback and the current consuming service generation. This prevents
    /// an unrelated confirmation for the same target from settling the scan.
    pub fn matches_old_scan(&self, record: &TrustedStartupRecord) -> bool {
        self.matches_old_scan_with_key(record, &[0u8; 32])
    }

    pub fn matches_old_scan_with_key(
        &self,
        record: &TrustedStartupRecord,
        evidence_key: &[u8; 32],
    ) -> bool {
        self.validate().is_ok()
            && self.boot_id == record.boot_id
            && self.unit_instance == record.unit_instance
            && record.invocation_id == self.invocation_id
            && self.seat_probe_generation == record.seat_probe_generation
            && self.system_seat == record.system_seat
            && !self.readback.trim().is_empty()
            && self.matches_old_scan_binding_with_key(
                &expected_scan_ref(record),
                &expected_control_ref(record),
                evidence_key,
            )
    }

    /// Verify the canonical old-scan references and evidence digest without
    /// needing the full record, so the gate can reject unrelated evidence
    /// before it marks a confirmation seen or starts reconciliation.
    pub fn matches_old_scan_binding(&self, scan_ref: &str, control_ref: &str) -> bool {
        self.matches_old_scan_binding_with_key(scan_ref, control_ref, &[0u8; 32])
    }

    pub fn matches_old_scan_binding_with_key(
        &self,
        scan_ref: &str,
        control_ref: &str,
        evidence_key: &[u8; 32],
    ) -> bool {
        self.matches_old_scan_refs(scan_ref, control_ref)
            && self.evidence_digest
                == evidence_digest_for_binding(evidence_key, scan_ref, control_ref, self)
    }

    pub fn matches_old_scan_refs(&self, scan_ref: &str, control_ref: &str) -> bool {
        self.validate().is_ok()
            && self.affected_scan_refs == vec![scan_ref]
            && self.affected_control_refs == vec![control_ref]
            && !self.readback.trim().is_empty()
    }

    pub fn verify_issuance_with_key(
        &self,
        scan_ref: &str,
        control_ref: &str,
        evidence_key: &[u8; 32],
    ) -> bool {
        self.matches_old_scan_refs(scan_ref, control_ref)
            && self.evidence_digest
                == evidence_digest_for_binding(evidence_key, scan_ref, control_ref, self)
    }

    /// Populate the canonical old-scan refs and digest for an operator-issued
    /// confirmation. The daemon always recomputes both instead of trusting
    /// the submitted digest.
    pub fn bind_old_scan_evidence(
        &mut self,
        record: &TrustedStartupRecord,
    ) -> Result<(), RescueFieldError> {
        self.bind_old_scan_evidence_with_key(record, &[0u8; 32])
    }

    pub fn bind_old_scan_evidence_with_key(
        &mut self,
        record: &TrustedStartupRecord,
        evidence_key: &[u8; 32],
    ) -> Result<(), RescueFieldError> {
        let scan_ref = expected_scan_ref(record);
        let control_ref = expected_control_ref(record);
        self.affected_scan_refs = vec![scan_ref.clone()];
        self.affected_control_refs = vec![control_ref.clone()];
        self.evidence_digest =
            evidence_digest_for_binding(evidence_key, &scan_ref, &control_ref, self);
        self.validate()
    }

    /// Trusted issuance boundary for the release-declared rescue entry. The
    /// entry must compute the HMAC with the protected issuance key; daemon
    /// verification therefore proves the readback and refs were issued by
    /// that boundary instead of merely being a self-consistent form.
    fn issue_with_key(&mut self, evidence_key: &[u8; 32]) -> Result<(), RescueFieldError> {
        self.validate()?;
        if self.affected_scan_refs.len() != 1 || self.affected_control_refs.len() != 1 {
            return Err(RescueFieldError(
                "issued confirmation requires exactly one scan and control ref".to_string(),
            ));
        }
        let scan_ref = self.affected_scan_refs[0].clone();
        let control_ref = self.affected_control_refs[0].clone();
        if !scan_ref.starts_with("scan-v1:") || !control_ref.starts_with("control-v1:") {
            return Err(RescueFieldError(
                "issued confirmation requires canonical scan-v1 and control-v1 refs".to_string(),
            ));
        }
        self.evidence_digest =
            evidence_digest_for_binding(evidence_key, &scan_ref, &control_ref, self);
        Ok(())
    }

    #[cfg(test)]
    fn verify_issued_with_key(&self, evidence_key: &[u8; 32]) -> bool {
        if self.affected_scan_refs.len() != 1 || self.affected_control_refs.len() != 1 {
            return false;
        }
        let scan_ref = &self.affected_scan_refs[0];
        let control_ref = &self.affected_control_refs[0];
        scan_ref.starts_with("scan-v1:")
            && control_ref.starts_with("control-v1:")
            && self.matches_old_scan_binding_with_key(scan_ref, control_ref, evidence_key)
    }

    /// Actual issuance boundary used by `seatloom-rescue`: verify that the
    /// readback came from the deployment-declared trusted observer and refers
    /// to this exact old scan before issuing the confirmation digest. An
    /// unrelated-source or cross-scan observation never produces a
    /// confirmation that the daemon gate can accept.
    pub fn issue_from_observation(
        &mut self,
        observation: &RescueObservation,
        observation_key: &[u8; 32],
        evidence_key: &[u8; 32],
    ) -> Result<(), RescueFieldError> {
        self.validate()?;
        observation.verify_for_confirmation(self, observation_key)?;
        self.issue_with_key(evidence_key)
    }
}

const OBSERVATION_KEYS: &[&str] = &[
    "schema_version",
    "observer",
    "scan_ref",
    "control_ref",
    "outcome",
    "readback",
    "observed_at_monotonic_ns",
    "observation_digest",
];

/// Signed readback observation produced by the trusted local observer. The
/// rescue entry verifies this before signing a `RescueConfirmation`, so the
/// confirmation's evidence implies both trust in the observation source and
/// linkage to the old scan refs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RescueObservation {
    pub schema_version: u16,
    pub observer: String,
    pub scan_ref: String,
    pub control_ref: String,
    pub outcome: RescueOutcome,
    pub readback: String,
    pub observed_at_monotonic_ns: u64,
    pub observation_digest: String,
}

impl<'de> Deserialize<'de> for RescueObservation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        observation_from_value(&value).map_err(serde::de::Error::custom)
    }
}

impl RescueObservation {
    pub fn from_json_slice(body: &[u8]) -> Result<Self, RescueFieldError> {
        let observation: RescueObservation = serde_json::from_slice(body)
            .map_err(|err| RescueFieldError(format!("observation JSON: {err}")))?;
        observation.validate()?;
        Ok(observation)
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("rescue observation serializes")
    }

    pub fn validate(&self) -> Result<(), RescueFieldError> {
        if self.schema_version != RESCUE_SCHEMA_VERSION {
            return Err(RescueFieldError(format!(
                "observation schema_version {} is not supported",
                self.schema_version
            )));
        }
        for (field, value) in [
            ("observer", &self.observer),
            ("readback", &self.readback),
            ("observation_digest", &self.observation_digest),
        ] {
            if value.trim().is_empty() {
                return Err(RescueFieldError(format!("{field} must not be empty")));
            }
        }
        let scan = parse_scan_ref(&self.scan_ref)
            .ok_or_else(|| RescueFieldError("observation scan_ref is not canonical".to_string()))?;
        let control = parse_control_ref(&self.control_ref).ok_or_else(|| {
            RescueFieldError("observation control_ref is not canonical".to_string())
        })?;
        if control.scan != scan {
            return Err(RescueFieldError(
                "observation scan_ref and control_ref identify different old scans".to_string(),
            ));
        }
        Ok(())
    }

    /// Trusted observer signing step; the observer key is not the rescue
    /// entry's evidence key.
    pub fn sign_with_key(&mut self, observation_key: &[u8; 32]) -> Result<(), RescueFieldError> {
        self.validate()?;
        self.observation_digest = observation_digest_for_binding(observation_key, self);
        Ok(())
    }

    fn verify_for_confirmation(
        &self,
        confirmation: &RescueConfirmation,
        observation_key: &[u8; 32],
    ) -> Result<(), RescueFieldError> {
        self.validate()?;
        if self.observation_digest != observation_digest_for_binding(observation_key, self) {
            return Err(RescueFieldError(
                "observation was not signed by the deployment-declared observer key".to_string(),
            ));
        }
        if confirmation.affected_scan_refs != vec![self.scan_ref.clone()]
            || confirmation.affected_control_refs != vec![self.control_ref.clone()]
            || confirmation.outcome != self.outcome
            || confirmation.readback != self.readback
        {
            return Err(RescueFieldError(
                "observation readback does not refer to this old scan".to_string(),
            ));
        }
        let scan = parse_scan_ref(&self.scan_ref)
            .ok_or_else(|| RescueFieldError("observation scan_ref is not canonical".to_string()))?;
        if confirmation.boot_id != scan.boot_id
            || confirmation.system_seat != scan.system_seat
            || confirmation.unit_instance != scan.unit_instance
            || confirmation.invocation_id.as_deref().unwrap_or("none") != scan.invocation
            || confirmation.seat_probe_generation != scan.probe_generation
        {
            return Err(RescueFieldError(
                "observation identity does not match the confirmation target".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedScanRef {
    boot_id: String,
    system_seat: String,
    unit_instance: String,
    invocation: String,
    service_generation: u64,
    probe_generation: u64,
}

struct ObservedControlRef {
    scan: ObservedScanRef,
}

fn canonical_u64_field(text: &str) -> Option<u64> {
    let value = text.parse::<u64>().ok()?;
    (value.to_string() == text).then_some(value)
}

fn parse_scan_ref(scan_ref: &str) -> Option<ObservedScanRef> {
    let fields: Vec<&str> = scan_ref.strip_prefix("scan-v1:")?.split(';').collect();
    if fields.len() != 6 {
        return None;
    }
    let field = |index: usize, name: &str| -> Option<String> {
        let value = fields[index].strip_prefix(name)?.strip_prefix('=')?;
        (!value.is_empty() && !value.contains('=')).then(|| value.to_string())
    };
    Some(ObservedScanRef {
        boot_id: field(0, "boot")?,
        system_seat: field(1, "seat")?,
        unit_instance: field(2, "unit")?,
        invocation: field(3, "invocation")?,
        service_generation: canonical_u64_field(&field(4, "generation")?)?,
        probe_generation: canonical_u64_field(&field(5, "probe")?)?,
    })
}

fn parse_control_ref(control_ref: &str) -> Option<ObservedControlRef> {
    let rest = control_ref.strip_prefix("control-v1:")?;
    let fields: Vec<&str> = rest.split(';').collect();
    if fields.len() != 8 {
        return None;
    }
    let field = |index: usize, name: &str| -> Option<String> {
        let value = fields[index].strip_prefix(name)?.strip_prefix('=')?;
        (!value.is_empty() && !value.contains('=')).then(|| value.to_string())
    };
    let scan = ObservedScanRef {
        boot_id: field(0, "boot")?,
        system_seat: field(1, "seat")?,
        unit_instance: field(2, "unit")?,
        invocation: field(3, "invocation")?,
        service_generation: canonical_u64_field(&field(4, "generation")?)?,
        probe_generation: canonical_u64_field(&field(5, "probe")?)?,
    };
    let _client = field(6, "client")?;
    let _bus_id = field(7, "bus")?;
    Some(ObservedControlRef { scan })
}

fn observation_digest_for_binding(
    observation_key: &[u8; 32],
    observation: &RescueObservation,
) -> String {
    let mut hasher = <Hmac<Sha256> as Mac>::new_from_slice(observation_key)
        .expect("HMAC accepts any key length");
    digest_field(&mut hasher, "domain", "seatloom-rescue-observation-v1");
    digest_field(&mut hasher, "observer", &observation.observer);
    digest_field(&mut hasher, "scan_ref", &observation.scan_ref);
    digest_field(&mut hasher, "control_ref", &observation.control_ref);
    digest_field(&mut hasher, "outcome", observation.outcome.as_str());
    digest_field(&mut hasher, "readback", &observation.readback);
    digest_field(
        &mut hasher,
        "schema_version",
        &observation.schema_version.to_string(),
    );
    digest_field(
        &mut hasher,
        "observed_at",
        &observation.observed_at_monotonic_ns.to_string(),
    );
    let digest = hasher.finalize().into_bytes();
    let mut hex = String::with_capacity(12 + digest.len() * 2);
    hex.push_str("hmac-sha256:");
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn observation_from_value(value: &serde_json::Value) -> Result<RescueObservation, String> {
    let Some(object) = value.as_object() else {
        return Err("observation must be a JSON object".to_string());
    };
    for key in object.keys() {
        if !OBSERVATION_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown observation field {key:?}"));
        }
    }
    for key in OBSERVATION_KEYS {
        if !object.contains_key(*key) {
            return Err(format!("missing observation field {key:?}"));
        }
    }
    let string_field = |key: &str| -> Result<String, String> {
        let value = object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("{key} must be a string"))?;
        if value.trim().is_empty() {
            return Err(format!("{key} must not be empty"));
        }
        Ok(value.to_string())
    };
    let number_field = |key: &str| -> Result<u64, String> {
        object
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("{key} must be an unsigned integer"))
    };
    let outcome_text = string_field("outcome")?;
    let outcome = RescueOutcome::parse(&outcome_text)
        .ok_or_else(|| format!("outcome {outcome_text:?} is not stopped or safe_replacement"))?;
    let schema_version = u16::try_from(number_field("schema_version")?)
        .map_err(|_| "schema_version is outside the uint16 range".to_string())?;
    let observation = RescueObservation {
        schema_version,
        observer: string_field("observer")?,
        scan_ref: string_field("scan_ref")?,
        control_ref: string_field("control_ref")?,
        outcome,
        readback: string_field("readback")?,
        observed_at_monotonic_ns: number_field("observed_at_monotonic_ns")?,
        observation_digest: string_field("observation_digest")?,
    };
    observation.validate().map_err(|err| err.to_string())?;
    Ok(observation)
}

/// Canonical reference for the old scan obligation owned by this record. It
/// includes the old service generation and InvocationID so a later daemon
/// generation cannot mistake another scan for the retained one.
pub fn expected_scan_ref(record: &TrustedStartupRecord) -> String {
    format!(
        "scan-v1:boot={};seat={};unit={};invocation={};generation={};probe={}",
        record.boot_id,
        record.system_seat,
        record.unit_instance,
        record.invocation_id.as_deref().unwrap_or("none"),
        record.service_generation,
        record.seat_probe_generation,
    )
}

/// Canonical reference for the control obligation recorded on this old
/// startup record, including the control client unique name and bus ID.
pub fn expected_control_ref(record: &TrustedStartupRecord) -> String {
    format!(
        "control-v1:boot={};seat={};unit={};invocation={};generation={};probe={};client={};bus={}",
        record.boot_id,
        record.system_seat,
        record.unit_instance,
        record.invocation_id.as_deref().unwrap_or("none"),
        record.service_generation,
        record.seat_probe_generation,
        record
            .control_client_unique_name
            .as_deref()
            .unwrap_or("none"),
        record.control_bus_id.as_deref().unwrap_or("none"),
    )
}

fn digest_field(hasher: &mut HmacSha256, label: &str, value: &str) {
    hasher.update(&(label.len() as u64).to_le_bytes());
    hasher.update(label.as_bytes());
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn evidence_digest_for_binding(
    evidence_key: &[u8; 32],
    scan_ref: &str,
    control_ref: &str,
    confirmation: &RescueConfirmation,
) -> String {
    let mut hasher =
        <Hmac<Sha256> as Mac>::new_from_slice(evidence_key).expect("HMAC accepts any key length");
    digest_field(&mut hasher, "domain", "seatloom-rescue-evidence-v1");
    digest_field(&mut hasher, "scan_ref", scan_ref);
    digest_field(&mut hasher, "control_ref", control_ref);
    digest_field(
        &mut hasher,
        "current_generation",
        &confirmation.service_generation.to_string(),
    );
    digest_field(&mut hasher, "outcome", confirmation.outcome.as_str());
    digest_field(&mut hasher, "readback", &confirmation.readback);
    digest_field(
        &mut hasher,
        "schema_version",
        &confirmation.schema_version.to_string(),
    );
    digest_field(&mut hasher, "signer", &confirmation.signer);
    digest_field(
        &mut hasher,
        "issued_at",
        &confirmation.issued_at_monotonic_ns.to_string(),
    );
    for (index, entry) in confirmation.affected_scan_refs.iter().enumerate() {
        digest_field(&mut hasher, &format!("scan_ref[{index}]"), entry);
    }
    for (index, entry) in confirmation.affected_control_refs.iter().enumerate() {
        digest_field(&mut hasher, &format!("control_ref[{index}]"), entry);
    }
    let digest = hasher.finalize().into_bytes();
    let mut hex = String::with_capacity(12 + digest.len() * 2);
    hex.push_str("hmac-sha256:");
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn required_keys() -> &'static [&'static str] {
    &[
        "boot_id",
        "unit_instance",
        "invocation_id",
        "service_generation",
        "seat_probe_generation",
        "outcome",
        "readback",
        "schema_version",
        "system_seat",
        "affected_scan_refs",
        "affected_control_refs",
        "evidence_digest",
        "issued_at_monotonic_ns",
        "signer",
    ]
}

fn confirmation_from_value(value: &serde_json::Value) -> Result<RescueConfirmation, String> {
    let Some(object) = value.as_object() else {
        return Err("confirmation must be a JSON object".to_string());
    };
    for key in object.keys() {
        if !required_keys().contains(&key.as_str()) {
            return Err(format!("unknown confirmation field {key:?}"));
        }
    }
    for key in required_keys() {
        if !object.contains_key(*key) {
            return Err(format!("missing confirmation field {key:?}"));
        }
    }
    let string_field = |key: &str| -> Result<String, String> {
        let value = object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("{key} must be a string"))?;
        if value.trim().is_empty() {
            return Err(format!("{key} must not be empty"));
        }
        Ok(value.to_string())
    };
    let number_field = |key: &str| -> Result<u64, String> {
        object
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("{key} must be an unsigned integer"))
    };
    let string_array_field = |key: &str| -> Result<Vec<String>, String> {
        let array = object
            .get(key)
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| format!("{key} must be a JSON array"))?;
        let mut entries = Vec::with_capacity(array.len());
        for entry in array {
            let text = entry
                .as_str()
                .ok_or_else(|| format!("{key} entries must be strings"))?;
            if text.trim().is_empty() {
                return Err(format!("{key} entries must not be empty"));
            }
            entries.push(text.to_string());
        }
        Ok(entries)
    };
    let invocation_id = match object.get("invocation_id") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        Some(serde_json::Value::String(_)) => {
            return Err("invocation_id must be null or a non-empty string".to_string());
        }
        _ => return Err("invocation_id must be null or a string".to_string()),
    };
    let outcome_text = string_field("outcome")?;
    let outcome = RescueOutcome::parse(&outcome_text)
        .ok_or_else(|| format!("outcome {outcome_text:?} is not stopped or safe_replacement"))?;
    let schema_version = u16::try_from(number_field("schema_version")?)
        .map_err(|_| "schema_version is outside the uint16 range".to_string())?;
    let confirmation = RescueConfirmation {
        boot_id: string_field("boot_id")?,
        unit_instance: string_field("unit_instance")?,
        invocation_id,
        service_generation: number_field("service_generation")?,
        seat_probe_generation: number_field("seat_probe_generation")?,
        outcome,
        readback: string_field("readback")?,
        schema_version,
        system_seat: string_field("system_seat")?,
        affected_scan_refs: string_array_field("affected_scan_refs")?,
        affected_control_refs: string_array_field("affected_control_refs")?,
        evidence_digest: string_field("evidence_digest")?,
        issued_at_monotonic_ns: number_field("issued_at_monotonic_ns")?,
        signer: string_field("signer")?,
    };
    confirmation.validate().map_err(|err| err.to_string())?;
    Ok(confirmation)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RescueReasonCode {
    Replay,
    WindowExpired,
    Unauthorized,
    GenerationMismatch,
    InvalidRequest,
}

impl RescueReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RescueReasonCode::Replay => "replay",
            RescueReasonCode::WindowExpired => "window_expired",
            RescueReasonCode::Unauthorized => "unauthorized",
            RescueReasonCode::GenerationMismatch => "generation_mismatch",
            RescueReasonCode::InvalidRequest => "invalid_request",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RescueReconciliationState {
    Released,
    Quarantined,
}

impl RescueReconciliationState {
    fn as_str(self) -> &'static str {
        match self {
            RescueReconciliationState::Released => "released",
            RescueReconciliationState::Quarantined => "quarantined",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueConsumedReceipt {
    pub schema_version: u16,
    pub boot_id: String,
    pub system_seat: String,
    pub unit_instance: String,
    pub invocation_id: Option<String>,
    pub service_generation: u64,
    pub seat_probe_generation: u64,
    pub outcome: RescueOutcome,
    pub reconciliation_state: RescueReconciliationState,
    pub consumed_at_monotonic_ns: u64,
}

impl Serialize for RescueConsumedReceipt {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(11))?;
        map.serialize_entry("schema_version", &self.schema_version)?;
        map.serialize_entry("status", "consumed")?;
        map.serialize_entry("boot_id", &self.boot_id)?;
        map.serialize_entry("system_seat", &self.system_seat)?;
        map.serialize_entry("unit_instance", &self.unit_instance)?;
        map.serialize_entry("invocation_id", &self.invocation_id)?;
        map.serialize_entry("service_generation", &self.service_generation)?;
        map.serialize_entry("seat_probe_generation", &self.seat_probe_generation)?;
        map.serialize_entry("outcome", self.outcome.as_str())?;
        map.serialize_entry("reconciliation_state", self.reconciliation_state.as_str())?;
        map.serialize_entry("consumed_at_monotonic_ns", &self.consumed_at_monotonic_ns)?;
        map.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueRejectedReceipt {
    pub schema_version: u16,
    pub reason_code: RescueReasonCode,
    pub detail: Option<String>,
}

impl Serialize for RescueRejectedReceipt {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(4))?;
        map.serialize_entry("schema_version", &self.schema_version)?;
        map.serialize_entry("status", "rejected")?;
        map.serialize_entry("reason_code", self.reason_code.as_str())?;
        map.serialize_entry("detail", &self.detail)?;
        map.end()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RescueReceipt {
    Consumed(RescueConsumedReceipt),
    Rejected(RescueRejectedReceipt),
}

impl RescueReceipt {
    pub fn to_json_string(&self) -> String {
        match self {
            RescueReceipt::Consumed(receipt) => {
                serde_json::to_string(receipt).expect("consumed receipt serializes")
            }
            RescueReceipt::Rejected(receipt) => {
                serde_json::to_string(receipt).expect("rejected receipt serializes")
            }
        }
    }

    pub fn from_json_slice(body: &[u8]) -> Result<Self, RescueFieldError> {
        let value: serde_json::Value = serde_json::from_slice(body)
            .map_err(|err| RescueFieldError(format!("receipt JSON: {err}")))?;
        let object = value
            .as_object()
            .ok_or_else(|| RescueFieldError("receipt must be a JSON object".to_string()))?;
        let status = object
            .get("status")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| RescueFieldError("receipt status is missing".to_string()))?;
        let schema_version = object
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u16::try_from(value).ok())
            .ok_or_else(|| RescueFieldError("receipt schema_version is invalid".to_string()))?;
        match status {
            "consumed" => {
                let string_field = |key: &str| -> Result<String, RescueFieldError> {
                    object
                        .get(key)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| RescueFieldError(format!("receipt {key} is missing")))
                };
                let number_field = |key: &str| -> Result<u64, RescueFieldError> {
                    object
                        .get(key)
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| RescueFieldError(format!("receipt {key} is invalid")))
                };
                let invocation_id = match object.get("invocation_id") {
                    Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(text)) => Some(text.clone()),
                    _ => {
                        return Err(RescueFieldError(
                            "receipt invocation_id is invalid".to_string(),
                        ))
                    }
                };
                let outcome = object
                    .get("outcome")
                    .and_then(serde_json::Value::as_str)
                    .and_then(RescueOutcome::parse)
                    .ok_or_else(|| RescueFieldError("receipt outcome is invalid".to_string()))?;
                let reconciliation_state = match object
                    .get("reconciliation_state")
                    .and_then(serde_json::Value::as_str)
                {
                    Some("released") => RescueReconciliationState::Released,
                    Some("quarantined") => RescueReconciliationState::Quarantined,
                    _ => {
                        return Err(RescueFieldError(
                            "receipt reconciliation_state is invalid".to_string(),
                        ))
                    }
                };
                Ok(RescueReceipt::Consumed(RescueConsumedReceipt {
                    schema_version,
                    boot_id: string_field("boot_id")?,
                    system_seat: string_field("system_seat")?,
                    unit_instance: string_field("unit_instance")?,
                    invocation_id,
                    service_generation: number_field("service_generation")?,
                    seat_probe_generation: number_field("seat_probe_generation")?,
                    outcome,
                    reconciliation_state,
                    consumed_at_monotonic_ns: number_field("consumed_at_monotonic_ns")?,
                }))
            }
            "rejected" => {
                let reason_code = match object
                    .get("reason_code")
                    .and_then(serde_json::Value::as_str)
                {
                    Some("replay") => RescueReasonCode::Replay,
                    Some("window_expired") => RescueReasonCode::WindowExpired,
                    Some("unauthorized") => RescueReasonCode::Unauthorized,
                    Some("generation_mismatch") => RescueReasonCode::GenerationMismatch,
                    Some("invalid_request") => RescueReasonCode::InvalidRequest,
                    _ => {
                        return Err(RescueFieldError(
                            "receipt reason_code is invalid".to_string(),
                        ))
                    }
                };
                let detail = match object.get("detail") {
                    Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(text)) => Some(text.clone()),
                    _ => return Err(RescueFieldError("receipt detail is invalid".to_string())),
                };
                Ok(RescueReceipt::Rejected(RescueRejectedReceipt {
                    schema_version,
                    reason_code,
                    detail,
                }))
            }
            _ => Err(RescueFieldError("receipt status is invalid".to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RescueTarget {
    pub boot_id: String,
    pub system_seat: String,
    pub unit_instance: String,
    pub invocation_id: Option<String>,
    pub service_generation: u64,
    pub seat_probe_generation: u64,
    pub expected_scan_ref: String,
    pub expected_control_ref: String,
    pub evidence_key: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescueConsumeOutcome {
    Released,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RescueGateOutcome {
    Consumed(RescueConsumedReceipt),
    Rejected(RescueRejectedReceipt),
    DisconnectedUnconsumed,
}

impl RescueGateOutcome {
    pub fn receipt(&self) -> Option<RescueReceipt> {
        match self {
            RescueGateOutcome::Consumed(receipt) => Some(RescueReceipt::Consumed(receipt.clone())),
            RescueGateOutcome::Rejected(receipt) => Some(RescueReceipt::Rejected(receipt.clone())),
            RescueGateOutcome::DisconnectedUnconsumed => None,
        }
    }

    fn rejected(reason_code: RescueReasonCode) -> Self {
        RescueGateOutcome::Rejected(RescueRejectedReceipt {
            schema_version: RESCUE_SCHEMA_VERSION,
            reason_code,
            detail: None,
        })
    }
}

/// Authentication and old-scan target authority for the rescue channel.
pub trait RescueAuthority: Send + Sync {
    fn authenticate_peer(&self, peer: &PeerCredentials) -> bool;
    fn declared_signer(&self) -> &str;
    fn target(&self, unit_instance: &str) -> Option<RescueTarget>;
    fn consume(
        &self,
        confirmation: &RescueConfirmation,
        target: &RescueTarget,
    ) -> RescueConsumeOutcome;
}

/// Protected in-memory gate. `seen` holds confirmations that passed the first
/// freshness window and were authenticated-seen or consumed; it is never
/// written to disk, so a daemon restart clears it.
pub struct RescueGate {
    window_ms: u64,
    seen: HashSet<RescueConfirmation>,
}

impl RescueGate {
    pub fn new(window_ms: u64) -> Result<Self, RescueFieldError> {
        if window_ms == 0 || window_ms > MAX_RESCUE_REPLAY_WINDOW_MS {
            return Err(RescueFieldError(format!(
                "rescue replay window {window_ms}ms must be within 1..={MAX_RESCUE_REPLAY_WINDOW_MS}ms"
            )));
        }
        Ok(RescueGate {
            window_ms,
            seen: HashSet::new(),
        })
    }

    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    pub fn is_seen(&self, confirmation: &RescueConfirmation) -> bool {
        self.seen.contains(confirmation)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &mut self,
        confirmation: &RescueConfirmation,
        authenticated_at_monotonic_ns: u64,
        peer_authenticated: bool,
        declared_signer: &str,
        target: Option<&RescueTarget>,
        still_connected: &dyn Fn() -> bool,
        consume: &mut dyn FnMut(&RescueConfirmation, &RescueTarget) -> RescueConsumeOutcome,
    ) -> RescueGateOutcome {
        // signer/peer authentication comes first.
        if !peer_authenticated || confirmation.signer != declared_signer {
            return RescueGateOutcome::rejected(RescueReasonCode::Unauthorized);
        }
        // Field and enum constraints.
        if confirmation.validate().is_err() {
            return RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest);
        }
        // Replay check precedes target lookup so a confirmation that already
        // passed freshness never regains eligibility, even after the consumed
        // record has been released and removed.
        if self.seen.contains(confirmation) {
            return RescueGateOutcome::rejected(RescueReasonCode::Replay);
        }
        // Generation binding: current service generation, seat probe
        // generation, unit instance and InvocationID (including recorded-as
        // none) must match the old scan record.
        let Some(target) = target else {
            return RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch);
        };
        if confirmation.unit_instance != target.unit_instance
            || confirmation.service_generation != target.service_generation
            || confirmation.seat_probe_generation != target.seat_probe_generation
            || confirmation.invocation_id != target.invocation_id
        {
            return RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch);
        }
        // SystemSeat and boot binding.
        if confirmation.system_seat != target.system_seat {
            return RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest);
        }
        if confirmation.boot_id != target.boot_id {
            return RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch);
        }
        // Evidence must bind this exact retained old scan before the
        // confirmation can become seen or consume anything.
        if !confirmation
            .matches_old_scan_refs(&target.expected_scan_ref, &target.expected_control_ref)
        {
            return RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest);
        }
        if !confirmation.verify_issuance_with_key(
            &target.expected_scan_ref,
            &target.expected_control_ref,
            &target.evidence_key,
        ) {
            return RescueGateOutcome::rejected(RescueReasonCode::Unauthorized);
        }
        // First-delivery freshness against seatloomd-recorded arrival time.
        let delta =
            authenticated_at_monotonic_ns as i128 - confirmation.issued_at_monotonic_ns as i128;
        if delta < 0 {
            return RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest);
        }
        if delta > (self.window_ms as i128) * 1_000_000 {
            return RescueGateOutcome::rejected(RescueReasonCode::WindowExpired);
        }
        // Freshness passed: write the irreversible seen marker before trying
        // to consume.
        if !self.seen.insert(confirmation.clone()) {
            return RescueGateOutcome::rejected(RescueReasonCode::Replay);
        }
        if !still_connected() {
            return RescueGateOutcome::DisconnectedUnconsumed;
        }
        let reconciliation_state = match consume(confirmation, target) {
            RescueConsumeOutcome::Released => RescueReconciliationState::Released,
            RescueConsumeOutcome::Quarantined => RescueReconciliationState::Quarantined,
        };
        RescueGateOutcome::Consumed(RescueConsumedReceipt {
            schema_version: RESCUE_SCHEMA_VERSION,
            boot_id: confirmation.boot_id.clone(),
            system_seat: confirmation.system_seat.clone(),
            unit_instance: confirmation.unit_instance.clone(),
            invocation_id: confirmation.invocation_id.clone(),
            service_generation: confirmation.service_generation,
            seat_probe_generation: confirmation.seat_probe_generation,
            outcome: confirmation.outcome,
            reconciliation_state,
            consumed_at_monotonic_ns: authenticated_at_monotonic_ns,
        })
    }
}

/// Entry-side local delivery result. `DisconnectedUnconsumed` is a transport
/// result recorded by the rescue entry; it is never a consumption, success or
/// `status="rejected"` receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RescueDelivery {
    Receipt(RescueReceipt),
    DisconnectedUnconsumed,
}

impl RescueDelivery {
    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            RescueDelivery::Receipt(receipt) => {
                serde_json::from_str(&receipt.to_json_string()).expect("receipt JSON")
            }
            RescueDelivery::DisconnectedUnconsumed => {
                serde_json::json!({ "local_transport_result": "disconnected_unconsumed" })
            }
        }
    }
}

pub fn deliver_rescue_confirmation(
    channel: &Path,
    confirmation: &RescueConfirmation,
) -> io::Result<RescueDelivery> {
    let mut stream = UnixStream::connect(channel)?;
    let _ = stream.set_read_timeout(Some(RESCUE_CHANNEL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RESCUE_CHANNEL_TIMEOUT));
    if write_frame(&mut stream, confirmation.to_json_string().as_bytes()).is_err() {
        return Ok(RescueDelivery::DisconnectedUnconsumed);
    }
    let response = match read_frame(&mut stream) {
        Ok(Some(body)) => body,
        Ok(None) => return Ok(RescueDelivery::DisconnectedUnconsumed),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
            ) =>
        {
            return Ok(RescueDelivery::DisconnectedUnconsumed);
        }
        Err(err) => return Err(err),
    };
    let receipt = RescueReceipt::from_json_slice(&response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    Ok(RescueDelivery::Receipt(receipt))
}

/// Handle one one-shot rescue request on an accepted protected Unix stream.
pub fn serve_rescue_connection(
    stream: &mut UnixStream,
    gate: &std::sync::Mutex<RescueGate>,
    authority: &dyn RescueAuthority,
    clock: &(dyn Fn() -> u64 + Send + Sync),
) -> io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(RESCUE_CHANNEL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RESCUE_CHANNEL_TIMEOUT));
    let peer = crate::anchor::peer_credentials(stream)?;
    let peer_authenticated = authority.authenticate_peer(&peer);
    let body = match read_frame(stream) {
        Ok(Some(body)) => body,
        Ok(None) => return Ok(()),
        Err(_) => return Ok(()),
    };
    if !peer_authenticated {
        let receipt = RescueReceipt::Rejected(RescueRejectedReceipt {
            schema_version: RESCUE_SCHEMA_VERSION,
            reason_code: RescueReasonCode::Unauthorized,
            detail: None,
        });
        let _ = write_frame(stream, receipt.to_json_string().as_bytes());
        return Ok(());
    }
    let confirmation = match RescueConfirmation::from_json_slice(&body) {
        Ok(confirmation) => confirmation,
        Err(_) => {
            let receipt = RescueReceipt::Rejected(RescueRejectedReceipt {
                schema_version: RESCUE_SCHEMA_VERSION,
                reason_code: RescueReasonCode::InvalidRequest,
                detail: None,
            });
            let _ = write_frame(stream, receipt.to_json_string().as_bytes());
            return Ok(());
        }
    };
    let target = authority.target(&confirmation.unit_instance);
    let authenticated_at = clock();
    let fd = stream.as_raw_fd();
    let still_connected = || !peer_disconnected(fd);
    let mut consume = |confirmation: &RescueConfirmation,
                       target: &RescueTarget|
     -> RescueConsumeOutcome { authority.consume(confirmation, target) };
    let outcome = {
        let mut gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        gate.evaluate(
            &confirmation,
            authenticated_at,
            peer_authenticated,
            authority.declared_signer(),
            target.as_ref(),
            &still_connected,
            &mut consume,
        )
    };
    if let Some(receipt) = outcome.receipt() {
        let _ = write_frame(stream, receipt.to_json_string().as_bytes());
    }
    Ok(())
}

pub struct RescueChannel {
    path: PathBuf,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl RescueChannel {
    pub fn bind(
        path: &Path,
        mode: u32,
        gate: Arc<std::sync::Mutex<RescueGate>>,
        authority: Arc<dyn RescueAuthority>,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> io::Result<Self> {
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if !metadata.file_type().is_socket()
                || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to replace a non-socket or foreign rescue channel path",
                ));
            }
            std::fs::remove_file(path)?;
        }
        let listener = std::os::unix::net::UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        listener.set_nonblocking(true)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = shutdown.clone();
        let channel_path = path.to_path_buf();
        let thread = std::thread::Builder::new()
            .name("seatloom-rescue-channel".to_string())
            .spawn(move || {
                while !worker_shutdown.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let gate = gate.clone();
                            let authority = authority.clone();
                            let clock = clock.clone();
                            let _ = std::thread::Builder::new()
                                .name("seatloom-rescue-connection".to_string())
                                .spawn(move || {
                                    let _ = serve_rescue_connection(
                                        &mut stream,
                                        gate.as_ref(),
                                        authority.as_ref(),
                                        clock.as_ref(),
                                    );
                                });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(RescueChannel {
            path: channel_path,
            shutdown,
            thread: Some(thread),
        })
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for RescueChannel {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

pub fn peer_disconnected(fd: RawFd) -> bool {
    let mut pollfd = nix::libc::pollfd {
        fd,
        events: nix::libc::POLLRDHUP | nix::libc::POLLHUP | nix::libc::POLLERR,
        revents: 0,
    };
    // SAFETY: poll reads and writes only the provided pollfd.
    let ready = unsafe { nix::libc::poll(&mut pollfd, 1, 0) };
    if ready < 0 {
        return true;
    }
    ready > 0
        && (pollfd.revents & (nix::libc::POLLRDHUP | nix::libc::POLLHUP | nix::libc::POLLERR)) != 0
}

fn write_frame(stream: &mut UnixStream, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_RESCUE_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rescue frame too large",
        ));
    }
    let length = (body.len() as u32).to_le_bytes();
    stream.write_all(&length)?;
    stream.write_all(body)?;
    stream.flush()
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Option<Vec<u8>>> {
    let mut length_bytes = [0u8; 4];
    match stream.read_exact(&mut length_bytes) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let length = u32::from_le_bytes(length_bytes) as usize;
    if length > MAX_RESCUE_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "rescue frame too large",
        ));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    Ok(Some(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::StartupStage;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Mutex;

    fn sample_confirmation() -> RescueConfirmation {
        let mut confirmation = RescueConfirmation {
            boot_id: "boot-1".to_string(),
            unit_instance: "seatloom-session-anchor@seat-a.service".to_string(),
            invocation_id: Some("inv-1".to_string()),
            service_generation: 7,
            seat_probe_generation: 3,
            outcome: RescueOutcome::SafeReplacement,
            readback: "safe replacement frame verified".to_string(),
            schema_version: 1,
            system_seat: "seat-a".to_string(),
            affected_scan_refs: vec!["scan-1".to_string()],
            affected_control_refs: vec!["control-1".to_string()],
            evidence_digest: "sha256:evidence-1".to_string(),
            issued_at_monotonic_ns: 1_000_000_000,
            signer: "rescue-maintainer".to_string(),
        };
        confirmation
            .bind_old_scan_evidence(&sample_record())
            .expect("bind sample rescue evidence");
        confirmation
    }

    fn sample_target() -> RescueTarget {
        let record = sample_record();
        RescueTarget {
            boot_id: "boot-1".to_string(),
            system_seat: "seat-a".to_string(),
            unit_instance: "seatloom-session-anchor@seat-a.service".to_string(),
            invocation_id: Some("inv-1".to_string()),
            service_generation: 7,
            seat_probe_generation: 3,
            expected_scan_ref: expected_scan_ref(&record),
            expected_control_ref: expected_control_ref(&record),
            evidence_key: [0u8; 32],
        }
    }

    fn sample_record() -> TrustedStartupRecord {
        TrustedStartupRecord {
            version: 1,
            boot_id: "boot-1".to_string(),
            stage: StartupStage::ControlPending,
            service_generation: 7,
            seat_probe_generation: 3,
            logical_seat_id: 1,
            system_seat: "seat-a".to_string(),
            expected_uid: 984,
            unit_instance: "seatloom-session-anchor@seat-a.service".to_string(),
            template_unit: "seatloom-session-anchor@.service".to_string(),
            prior_unit_active: false,
            prior_job_pending: false,
            invocation_id: Some("inv-1".to_string()),
            bootstrap_pid: Some(100),
            bootstrap_start_time: Some(10),
            anchor_pid: Some(101),
            anchor_start_time: Some(11),
            bus_id: Some("bus-1".to_string()),
            logind_owner: Some(":1.1".to_string()),
            bootstrap_invocation_verified: true,
            pam_allowed: true,
            session_id: Some("c1".to_string()),
            session_path: Some("/org/freedesktop/login1/session/c1".to_string()),
            session_user: Some(984),
            session_seat: Some("seat-a".to_string()),
            session_class: Some("greeter".to_string()),
            session_leader: Some(101),
            session_scope: Some("session-c1.scope".to_string()),
            session_timestamp_monotonic: Some(1),
            control_client_unique_name: Some(":1.99".to_string()),
            control_bus_id: Some("bus-1".to_string()),
            take_control_pending: true,
        }
    }

    fn sample_observation(
        confirmation: &RescueConfirmation,
        record: &TrustedStartupRecord,
        observer_key: &[u8; 32],
    ) -> RescueObservation {
        let mut observation = RescueObservation {
            schema_version: RESCUE_SCHEMA_VERSION,
            observer: "luwe-readback-observer".to_string(),
            scan_ref: expected_scan_ref(record),
            control_ref: expected_control_ref(record),
            outcome: confirmation.outcome,
            readback: confirmation.readback.clone(),
            observed_at_monotonic_ns: confirmation.issued_at_monotonic_ns.saturating_sub(1),
            observation_digest: "pending".to_string(),
        };
        observation
            .sign_with_key(observer_key)
            .expect("sign observation");
        observation
    }

    #[derive(Clone)]
    struct FakeAuthority {
        signer: String,
        target: Option<RescueTarget>,
        consumed: Arc<AtomicUsize>,
        release: bool,
    }

    impl RescueAuthority for FakeAuthority {
        fn authenticate_peer(&self, _peer: &PeerCredentials) -> bool {
            true
        }

        fn declared_signer(&self) -> &str {
            &self.signer
        }

        fn target(&self, unit_instance: &str) -> Option<RescueTarget> {
            self.target
                .clone()
                .filter(|target| target.unit_instance == unit_instance)
        }

        fn consume(
            &self,
            _confirmation: &RescueConfirmation,
            _target: &RescueTarget,
        ) -> RescueConsumeOutcome {
            self.consumed.fetch_add(1, AtomicOrdering::SeqCst);
            if self.release {
                RescueConsumeOutcome::Released
            } else {
                RescueConsumeOutcome::Quarantined
            }
        }
    }

    fn evaluate_with(
        gate: &mut RescueGate,
        confirmation: &RescueConfirmation,
        authenticated_at: u64,
        peer_authenticated: bool,
        signer: &str,
        target: Option<&RescueTarget>,
        consume: &mut dyn FnMut(&RescueConfirmation, &RescueTarget) -> RescueConsumeOutcome,
    ) -> RescueGateOutcome {
        gate.evaluate(
            confirmation,
            authenticated_at,
            peer_authenticated,
            signer,
            target,
            &|| true,
            consume,
        )
    }

    #[test]
    fn confirmation_serializes_fixed_core_and_outer_fields_with_strict_constraints() {
        let confirmation = sample_confirmation();
        let value: serde_json::Value =
            serde_json::from_str(&confirmation.to_json_string()).expect("json");
        let object = value.as_object().expect("object");
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        let mut expected = vec![
            "boot_id",
            "unit_instance",
            "invocation_id",
            "service_generation",
            "seat_probe_generation",
            "outcome",
            "readback",
            "schema_version",
            "system_seat",
            "affected_scan_refs",
            "affected_control_refs",
            "evidence_digest",
            "issued_at_monotonic_ns",
            "signer",
        ];
        expected.sort_unstable();
        assert_eq!(keys, expected);
        assert_eq!(
            object.get("outcome").and_then(serde_json::Value::as_str),
            Some("safe_replacement")
        );
        assert!(object
            .get("affected_scan_refs")
            .is_some_and(|v| v.is_array()));
        assert!(object
            .get("affected_control_refs")
            .is_some_and(|v| v.is_array()));
        let round_trip =
            RescueConfirmation::from_json_slice(confirmation.to_json_string().as_bytes())
                .expect("round trip");
        assert_eq!(round_trip, confirmation);
        // invocation_id may be null.
        let mut null_invocation = confirmation.clone();
        null_invocation.invocation_id = None;
        assert!(
            RescueConfirmation::from_json_slice(null_invocation.to_json_string().as_bytes())
                .is_ok()
        );
        // Missing each required field is rejected.
        for key in required_keys() {
            let mut mangled = value.clone();
            mangled.as_object_mut().expect("object").remove(*key);
            assert!(
                RescueConfirmation::from_json_slice(mangled.to_string().as_bytes()).is_err(),
                "missing {key} must be rejected"
            );
        }
        // Unknown field, unproven outcome, null arrays, empty strings and
        // unsupported schema versions are rejected.
        let mut extra = value.clone();
        extra["extra"] = serde_json::json!(true);
        assert!(RescueConfirmation::from_json_slice(extra.to_string().as_bytes()).is_err());
        let mut unproven = value.clone();
        unproven["outcome"] = serde_json::json!("unproven");
        assert!(RescueConfirmation::from_json_slice(unproven.to_string().as_bytes()).is_err());
        for key in ["affected_scan_refs", "affected_control_refs"] {
            let mut null_array = value.clone();
            null_array[key] = serde_json::Value::Null;
            assert!(
                RescueConfirmation::from_json_slice(null_array.to_string().as_bytes()).is_err()
            );
        }
        for key in [
            "boot_id",
            "unit_instance",
            "readback",
            "system_seat",
            "evidence_digest",
            "signer",
        ] {
            let mut empty = value.clone();
            empty[key] = serde_json::json!("");
            assert!(
                RescueConfirmation::from_json_slice(empty.to_string().as_bytes()).is_err(),
                "empty {key} must be rejected"
            );
        }
        let mut empty_ref = value.clone();
        empty_ref["affected_scan_refs"] = serde_json::json!([""]);
        assert!(RescueConfirmation::from_json_slice(empty_ref.to_string().as_bytes()).is_err());
        let mut unsupported = value.clone();
        unsupported["schema_version"] = serde_json::json!(2);
        assert!(RescueConfirmation::from_json_slice(unsupported.to_string().as_bytes()).is_err());
        let mut empty_invocation = value;
        empty_invocation["invocation_id"] = serde_json::json!("");
        assert!(
            RescueConfirmation::from_json_slice(empty_invocation.to_string().as_bytes()).is_err()
        );
        // Matching the old scan record requires all bound fields.
        let record = sample_record();
        assert!(confirmation.matches_old_scan(&record));
        let mut mismatch = confirmation.clone();
        mismatch.system_seat = "seat-b".to_string();
        assert!(!mismatch.matches_old_scan(&record));
        let mut invocation_none = confirmation;
        invocation_none.invocation_id = None;
        assert!(!invocation_none.matches_old_scan(&record));
    }

    #[test]
    fn evidence_for_another_scan_of_the_same_target_is_not_accepted() {
        let record = sample_record();
        let confirmation = sample_confirmation();
        assert!(confirmation.matches_old_scan(&record));

        let mut unrelated_scan = confirmation.clone();
        unrelated_scan.affected_scan_refs = vec!["scan-v1:boot=other".to_string()];
        unrelated_scan.evidence_digest = "sha256:unrelated".to_string();
        assert!(!unrelated_scan.matches_old_scan(&record));

        let mut unrelated_control = confirmation.clone();
        unrelated_control.affected_control_refs = vec!["control-v1:other".to_string()];
        assert!(!unrelated_control.matches_old_scan(&record));

        let mut forged_digest = confirmation.clone();
        forged_digest.readback = "readback from another old scan".to_string();
        assert!(!forged_digest.matches_old_scan(&record));

        // The binding covers the old record's service generation, so a
        // confirmation bound to a different old scan identity is rejected
        // even when the target unit and invocation are identical.
        let mut older_record = record.clone();
        older_record.service_generation = record.service_generation - 1;
        assert!(!confirmation.matches_old_scan(&older_record));

        // A later current service generation may still link the same old
        // scan, but only when its evidence is re-bound to that generation.
        let mut current_generation = confirmation.clone();
        current_generation.service_generation = 8;
        assert!(!current_generation.matches_old_scan(&record));
        current_generation
            .bind_old_scan_evidence(&record)
            .expect("re-bind");
        assert!(current_generation.matches_old_scan(&record));
    }

    #[test]
    fn gate_rejects_unrelated_scan_evidence_without_seen_or_consume() {
        let mut gate = RescueGate::new(5000).expect("gate");
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Released
            }
        };
        let mut unrelated = sample_confirmation();
        unrelated.affected_scan_refs = vec!["scan-v1:boot=other".to_string()];
        unrelated.evidence_digest = "sha256:unrelated".to_string();
        let rejected = evaluate_with(
            &mut gate,
            &unrelated,
            unrelated.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            rejected,
            RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest)
        );
        assert!(!gate.is_seen(&unrelated));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);

        let linked = sample_confirmation();
        let accepted = evaluate_with(
            &mut gate,
            &linked,
            linked.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert!(matches!(accepted, RescueGateOutcome::Consumed(_)));
        assert!(gate.is_seen(&linked));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn gate_rejects_readback_not_issued_by_the_declared_evidence_key() {
        let mut gate = RescueGate::new(5000).expect("gate");
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Quarantined
            }
        };
        // Same target and correct canonical refs, but the readback was
        // signed by another evidence source/key rather than the declared
        // issuance boundary.
        let mut unrelated = sample_confirmation();
        unrelated.readback = "readback for a different scan observation".to_string();
        unrelated.evidence_digest = evidence_digest_for_binding(
            &[1u8; 32],
            &target.expected_scan_ref,
            &target.expected_control_ref,
            &unrelated,
        );
        let rejected = evaluate_with(
            &mut gate,
            &unrelated,
            unrelated.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            rejected,
            RescueGateOutcome::rejected(RescueReasonCode::Unauthorized)
        );
        assert!(!gate.is_seen(&unrelated));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);

        // A confirmation actually issued with the target key is consumed once
        // and still leaves the reconciliation classified as quarantined when
        // other obligations are absent; the rescue proof alone only settles
        // the old scan obligation.
        let observation_key = [8u8; 32];
        let mut trusted = sample_confirmation();
        trusted.readback = "trusted readback for this old scan".to_string();
        trusted.evidence_digest = "sha256:unissued".to_string();
        let observation = sample_observation(&trusted, &sample_record(), &observation_key);
        trusted
            .issue_from_observation(&observation, &observation_key, &target.evidence_key)
            .expect("issue through observed boundary");
        assert!(trusted.verify_issued_with_key(&target.evidence_key));
        let accepted = evaluate_with(
            &mut gate,
            &trusted,
            trusted.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert!(
            matches!(
                accepted,
                RescueGateOutcome::Consumed(ref receipt)
                    if receipt.reconciliation_state
                        == RescueReconciliationState::Quarantined
            ),
            "trusted rescue proof must only settle the scan obligation"
        );
        assert!(gate.is_seen(&trusted));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn issuance_boundary_rejects_unrelated_observation_material_before_gate_effect() {
        let record = sample_record();
        let target = sample_target();
        let observer_key = [8u8; 32];
        let mut gate = RescueGate::new(5000).expect("gate");
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Quarantined
            }
        };

        // Same target and canonical refs, but the supposed observer used
        // another source key. The real entry boundary must not produce an
        // issuable digest, and bypassing it leaves the gate unmarked and the
        // old scan unconsumed.
        let mut confirmation = sample_confirmation();
        confirmation.evidence_digest = "sha256:unissued".to_string();
        let wrong_source = sample_observation(&confirmation, &record, &[7u8; 32]);
        assert!(confirmation
            .issue_from_observation(&wrong_source, &observer_key, &target.evidence_key)
            .is_err());
        assert_eq!(confirmation.evidence_digest, "sha256:unissued");
        let rejected = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            rejected,
            RescueGateOutcome::rejected(RescueReasonCode::Unauthorized)
        );
        assert!(!gate.is_seen(&confirmation));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);

        // An observation from another old scan, even from the trusted
        // observer, cannot be attached to this confirmation.
        let mut other_record = record.clone();
        other_record.service_generation += 1;
        let cross_scan = sample_observation(&confirmation, &other_record, &observer_key);
        assert!(confirmation
            .issue_from_observation(&cross_scan, &observer_key, &target.evidence_key)
            .is_err());
        assert!(!gate.is_seen(&confirmation));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);

        // Correct observer source and matching old scan produce the only
        // accepted confirmation, which settles only that old scan.
        let observation = sample_observation(&confirmation, &record, &observer_key);
        confirmation
            .issue_from_observation(&observation, &observer_key, &target.evidence_key)
            .expect("issue from matching observed scan");
        assert!(confirmation.matches_old_scan_with_key(&record, &target.evidence_key));
        assert!(!confirmation.matches_old_scan_with_key(&other_record, &target.evidence_key));
        let accepted = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert!(matches!(accepted, RescueGateOutcome::Consumed(_)));
        assert!(gate.is_seen(&confirmation));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn observation_serialization_requires_exact_fields_and_canonical_old_scan() {
        let confirmation = sample_confirmation();
        let observation_key = [8u8; 32];
        let observation = sample_observation(&confirmation, &sample_record(), &observation_key);
        let value: serde_json::Value =
            serde_json::from_str(&observation.to_json_string()).expect("observation JSON value");
        assert_eq!(
            RescueObservation::from_json_slice(observation.to_json_string().as_bytes())
                .expect("parse observation"),
            observation
        );
        let mut extra = value.clone();
        extra["extra"] = serde_json::json!(true);
        assert!(RescueObservation::from_json_slice(extra.to_string().as_bytes()).is_err());
        let mut missing = value.clone();
        missing.as_object_mut().expect("object").remove("scan_ref");
        assert!(RescueObservation::from_json_slice(missing.to_string().as_bytes()).is_err());
        let mut noncanonical = value.clone();
        noncanonical["scan_ref"] = serde_json::json!("scan-v1:boot=other");
        assert!(RescueObservation::from_json_slice(noncanonical.to_string().as_bytes()).is_err());
    }

    #[test]
    fn gate_consumes_once_and_rejects_replay() {
        let mut gate = RescueGate::new(5000).expect("gate");
        let confirmation = sample_confirmation();
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_confirmation: &RescueConfirmation,
                  _target: &RescueTarget|
                  -> RescueConsumeOutcome {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Released
            }
        };
        let first = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 2_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        let RescueGateOutcome::Consumed(receipt) = first else {
            panic!("expected consumed, got {first:?}");
        };
        assert_eq!(receipt.schema_version, 1);
        assert_eq!(receipt.boot_id, "boot-1");
        assert_eq!(receipt.system_seat, "seat-a");
        assert_eq!(
            receipt.unit_instance,
            "seatloom-session-anchor@seat-a.service"
        );
        assert_eq!(receipt.invocation_id.as_deref(), Some("inv-1"));
        assert_eq!(receipt.service_generation, 7);
        assert_eq!(receipt.seat_probe_generation, 3);
        assert_eq!(receipt.outcome, RescueOutcome::SafeReplacement);
        assert_eq!(
            receipt.reconciliation_state,
            RescueReconciliationState::Released
        );
        assert_eq!(
            receipt.consumed_at_monotonic_ns,
            confirmation.issued_at_monotonic_ns + 2_000_000
        );
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
        // Serialized consumed receipt carries the fixed status and fields.
        let receipt_value = serde_json::to_value(&receipt).expect("receipt value");
        assert_eq!(receipt_value["status"], "consumed");
        assert_eq!(receipt_value["reconciliation_state"], "released");
        let second = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 3_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            second,
            RescueGateOutcome::rejected(RescueReasonCode::Replay)
        );
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
        // A quarantined consume result is reported on the receipt without
        // asserting resources are ready.
        let mut gate = RescueGate::new(5000).expect("gate");
        let second_confirmation = sample_confirmation();
        let mut quarantining =
            |_: &RescueConfirmation, _: &RescueTarget| RescueConsumeOutcome::Quarantined;
        let quarantined = evaluate_with(
            &mut gate,
            &second_confirmation,
            second_confirmation.issued_at_monotonic_ns,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut quarantining,
        );
        let RescueGateOutcome::Consumed(receipt) = quarantined else {
            panic!("expected quarantined consumption");
        };
        assert_eq!(
            receipt.reconciliation_state,
            RescueReconciliationState::Quarantined
        );
    }

    #[test]
    fn disconnect_after_seen_before_consume_is_only_disconnected_unconsumed_and_resubmit_replays() {
        let mut gate = RescueGate::new(5000).expect("gate");
        let confirmation = sample_confirmation();
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Released
            }
        };
        let outcome = gate.evaluate(
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &|| false,
            &mut consume,
        );
        assert_eq!(outcome, RescueGateOutcome::DisconnectedUnconsumed);
        assert!(outcome.receipt().is_none());
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);
        assert!(gate.is_seen(&confirmation));
        // Re-delivered on a new channel, the same confirmation has no new
        // consumption eligibility and is rejected with replay.
        let resubmitted = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_500_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            resubmitted,
            RescueGateOutcome::rejected(RescueReasonCode::Replay)
        );
        // The same holds after the record was released and removed: replay is
        // decided from the protected markers, not from a live target record.
        let resubmitted_without_record = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_500_000,
            true,
            "rescue-maintainer",
            None,
            &mut consume,
        );
        assert_eq!(
            resubmitted_without_record,
            RescueGateOutcome::rejected(RescueReasonCode::Replay)
        );
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);
    }

    #[test]
    fn future_timestamp_is_invalid_request_without_writing_seen() {
        let mut gate = RescueGate::new(5000).expect("gate");
        let confirmation = sample_confirmation();
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Released
            }
        };
        let outcome = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns - 1,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            outcome,
            RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest)
        );
        assert!(!gate.is_seen(&confirmation));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 0);
        // Not seen, so a later authenticated delivery inside the window can
        // still proceed once.
        let accepted = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert!(matches!(accepted, RescueGateOutcome::Consumed(_)));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn window_expired_never_writes_seen_and_resubmit_stays_window_expired() {
        assert!(RescueGate::new(0).is_err());
        assert!(RescueGate::new(5001).is_err());
        let mut gate = RescueGate::new(5000).expect("gate");
        let confirmation = sample_confirmation();
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Released
            }
        };
        let edge_ok = evaluate_with(
            &mut RescueGate::new(5000).expect("gate"),
            &confirmation,
            confirmation.issued_at_monotonic_ns + 5_000_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert!(matches!(edge_ok, RescueGateOutcome::Consumed(_)));
        let consumed_before = consumed.load(AtomicOrdering::SeqCst);
        let expired = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 5_000_000_000 + 1,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            expired,
            RescueGateOutcome::rejected(RescueReasonCode::WindowExpired)
        );
        assert!(!gate.is_seen(&confirmation));
        let resubmitted = evaluate_with(
            &mut gate,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 6_000_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert_eq!(
            resubmitted,
            RescueGateOutcome::rejected(RescueReasonCode::WindowExpired)
        );
        assert!(!gate.is_seen(&confirmation));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), consumed_before);
    }

    #[test]
    fn gate_rejects_signature_auth_failures_bindings_and_missing_fields() {
        let target = sample_target();
        let confirmation = sample_confirmation();
        let mut consume = |_: &RescueConfirmation, _: &RescueTarget| RescueConsumeOutcome::Released;
        let mut evaluate = |gate: &mut RescueGate,
                            confirmation: &RescueConfirmation,
                            peer_ok: bool,
                            signer: &str,
                            target: Option<&RescueTarget>| {
            evaluate_with(
                gate,
                confirmation,
                confirmation.issued_at_monotonic_ns + 1,
                peer_ok,
                signer,
                target,
                &mut consume,
            )
        };
        // Peer authentication failure.
        let mut gate = RescueGate::new(5000).expect("gate");
        assert_eq!(
            evaluate(
                &mut gate,
                &confirmation,
                false,
                "rescue-maintainer",
                Some(&target)
            ),
            RescueGateOutcome::rejected(RescueReasonCode::Unauthorized)
        );
        // Declared signer mismatch.
        assert_eq!(
            evaluate(
                &mut gate,
                &confirmation,
                true,
                "other-signer",
                Some(&target)
            ),
            RescueGateOutcome::rejected(RescueReasonCode::Unauthorized)
        );
        // Cross-boot, cross-generation, cross-seat and absent target.
        for (name, mutated) in [
            ("boot", {
                let mut c = confirmation.clone();
                c.boot_id = "boot-other".to_string();
                c
            }),
            ("generation", {
                let mut c = confirmation.clone();
                c.service_generation += 1;
                c
            }),
            ("probe generation", {
                let mut c = confirmation.clone();
                c.seat_probe_generation += 1;
                c
            }),
            ("invocation", {
                let mut c = confirmation.clone();
                c.invocation_id = None;
                c
            }),
            ("unit instance", {
                let mut c = confirmation.clone();
                c.unit_instance = "seatloom-session-anchor@seat-b.service".to_string();
                c
            }),
        ] {
            assert_eq!(
                evaluate(
                    &mut gate,
                    &mutated,
                    true,
                    "rescue-maintainer",
                    Some(&target)
                ),
                RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch),
                "{name}"
            );
        }
        assert_eq!(
            evaluate(&mut gate, &confirmation, true, "rescue-maintainer", None),
            RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch)
        );
        let mut wrong_seat = confirmation.clone();
        wrong_seat.system_seat = "seat-b".to_string();
        assert_eq!(
            evaluate(
                &mut gate,
                &wrong_seat,
                true,
                "rescue-maintainer",
                Some(&target)
            ),
            RescueGateOutcome::rejected(RescueReasonCode::InvalidRequest)
        );
        // Missing fields fail parsing as invalid_request.
        let value: serde_json::Value =
            serde_json::from_str(&confirmation.to_json_string()).expect("json");
        for key in required_keys() {
            let mut mangled = value.clone();
            mangled.as_object_mut().expect("object").remove(*key);
            let error = RescueConfirmation::from_json_slice(mangled.to_string().as_bytes())
                .expect_err("missing field");
            assert!(error.to_string().contains("missing"), "{key}: {error}");
        }
        assert!(!gate.is_seen(&confirmation));
    }

    #[test]
    fn restart_clears_markers_and_invalidates_old_confirmations() {
        let mut first = RescueGate::new(5000).expect("gate");
        let confirmation = sample_confirmation();
        let target = sample_target();
        let consumed = Arc::new(AtomicUsize::new(0));
        let mut consume = {
            let consumed = consumed.clone();
            move |_: &RescueConfirmation, _: &RescueTarget| {
                consumed.fetch_add(1, AtomicOrdering::SeqCst);
                RescueConsumeOutcome::Released
            }
        };
        let first_outcome = evaluate_with(
            &mut first,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_000_000,
            true,
            "rescue-maintainer",
            Some(&target),
            &mut consume,
        );
        assert!(matches!(first_outcome, RescueGateOutcome::Consumed(_)));
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
        // Restart: fresh gate has no seen markers. The old confirmation is
        // bound to the old service generation/record, so it no longer matches
        // the new generation's target and is rejected.
        let mut restarted = RescueGate::new(5000).expect("restarted gate");
        let new_target = RescueTarget {
            service_generation: target.service_generation + 1,
            ..target.clone()
        };
        let old_again = evaluate_with(
            &mut restarted,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_500_000,
            true,
            "rescue-maintainer",
            Some(&new_target),
            &mut consume,
        );
        assert_eq!(
            old_again,
            RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch)
        );
        // And with the consumed record already released, there is no target
        // at all after restart.
        let released = evaluate_with(
            &mut restarted,
            &confirmation,
            confirmation.issued_at_monotonic_ns + 1_500_000,
            true,
            "rescue-maintainer",
            None,
            &mut consume,
        );
        assert_eq!(
            released,
            RescueGateOutcome::rejected(RescueReasonCode::GenerationMismatch)
        );
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn receipt_json_round_trips_consumed_and_rejected() {
        let consumed = RescueReceipt::Consumed(RescueConsumedReceipt {
            schema_version: 1,
            boot_id: "boot-1".to_string(),
            system_seat: "seat-a".to_string(),
            unit_instance: "unit@a.service".to_string(),
            invocation_id: None,
            service_generation: 9,
            seat_probe_generation: 2,
            outcome: RescueOutcome::Stopped,
            reconciliation_state: RescueReconciliationState::Quarantined,
            consumed_at_monotonic_ns: 123,
        });
        let parsed =
            RescueReceipt::from_json_slice(consumed.to_json_string().as_bytes()).expect("parse");
        assert_eq!(parsed, consumed);
        let value: serde_json::Value =
            serde_json::from_str(&consumed.to_json_string()).expect("json");
        assert_eq!(value["status"], "consumed");
        assert_eq!(value["reconciliation_state"], "quarantined");
        let rejected = RescueReceipt::Rejected(RescueRejectedReceipt {
            schema_version: 1,
            reason_code: RescueReasonCode::WindowExpired,
            detail: None,
        });
        let parsed =
            RescueReceipt::from_json_slice(rejected.to_json_string().as_bytes()).expect("parse");
        assert_eq!(parsed, rejected);
        let value: serde_json::Value =
            serde_json::from_str(&rejected.to_json_string()).expect("json");
        assert_eq!(value["status"], "rejected");
        assert_eq!(value["reason_code"], "window_expired");
        assert!(value["detail"].is_null());
    }

    #[test]
    fn protected_channel_consumes_once_and_records_replay_and_unauthorized() {
        let dir = tempfile::tempdir().expect("tempdir");
        let channel_path = dir.path().join("rescue.sock");
        let consumed = Arc::new(AtomicUsize::new(0));
        let authority = Arc::new(FakeAuthority {
            signer: "rescue-maintainer".to_string(),
            target: Some(sample_target()),
            consumed: consumed.clone(),
            release: true,
        });
        let gate = Arc::new(Mutex::new(RescueGate::new(5000).expect("gate")));
        let base_ns = 1_000_000_000u64;
        let clock = Arc::new(move || base_ns + 1_000_000);
        let mut channel = RescueChannel::bind(
            &channel_path,
            0o600,
            gate,
            authority as Arc<dyn RescueAuthority>,
            clock as Arc<dyn Fn() -> u64 + Send + Sync>,
        )
        .expect("bind channel");
        let confirmation = sample_confirmation();
        let delivery = deliver_rescue_confirmation(&channel_path, &confirmation)
            .expect("deliver confirmation");
        let RescueDelivery::Receipt(RescueReceipt::Consumed(receipt)) = delivery else {
            panic!("expected consumed receipt, got {delivery:?}");
        };
        assert_eq!(
            receipt.reconciliation_state,
            RescueReconciliationState::Released
        );
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
        // Replay on a new connection returns a synchronous rejected receipt.
        let replay =
            deliver_rescue_confirmation(&channel_path, &confirmation).expect("deliver replay");
        assert_eq!(
            replay,
            RescueDelivery::Receipt(RescueReceipt::Rejected(RescueRejectedReceipt {
                schema_version: 1,
                reason_code: RescueReasonCode::Replay,
                detail: None,
            }))
        );
        assert_eq!(consumed.load(AtomicOrdering::SeqCst), 1);
        // Wrong signer field on the package is unauthorized.
        let mut wrong_signer = confirmation.clone();
        wrong_signer.signer = "someone-else".to_string();
        let unauthorized = deliver_rescue_confirmation(&channel_path, &wrong_signer)
            .expect("deliver unauthorized");
        assert_eq!(
            unauthorized,
            RescueDelivery::Receipt(RescueReceipt::Rejected(RescueRejectedReceipt {
                schema_version: 1,
                reason_code: RescueReasonCode::Unauthorized,
                detail: None,
            }))
        );
        channel.stop();
        assert!(!channel_path.exists());
    }

    #[test]
    fn entry_client_records_disconnected_unconsumed_when_channel_closes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let channel_path = dir.path().join("rescue.sock");
        let listener = std::os::unix::net::UnixListener::bind(&channel_path).expect("listener");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut length = [0u8; 4];
            let _ = stream.read_exact(&mut length);
            let size = u32::from_le_bytes(length) as usize;
            let mut body = vec![0u8; size];
            let _ = stream.read_exact(&mut body);
            // Close the connection without a synchronous receipt.
        });
        let delivery =
            deliver_rescue_confirmation(&channel_path, &sample_confirmation()).expect("deliver");
        assert_eq!(delivery, RescueDelivery::DisconnectedUnconsumed);
        assert_eq!(
            delivery.to_json_value(),
            serde_json::json!({ "local_transport_result": "disconnected_unconsumed" })
        );
        server.join().expect("server");
    }
}
