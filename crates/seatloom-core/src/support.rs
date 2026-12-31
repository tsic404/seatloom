//! Support information entry: what this build announces, what it refuses, and
//! why a refused tier is still closed.
//!
//! The report is the product surface an operator or user checks against a
//! deployment: it lists the announced capability tiers, every closed tier with
//! its specification status and unlift condition, the current per-output
//! presentation paths and refresh announcement, and the refusal counters the
//! engine recorded for this process. It never carries pixels, paths,
//! credentials or device identifiers.

use serde::{Deserialize, Serialize};

use crate::capability::{self, Evidence, SpecStatus, TierSpec};

pub const SUPPORT_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct SupportReport {
    pub schema: u16,
    pub backend: &'static str,
    pub announced: Vec<&'static str>,
    pub tiers: Vec<SupportTier>,
    pub refused: Vec<RefusedCapability>,
    pub seat: SupportSeat,
    pub outputs: Vec<SupportOutput>,
}

/// Which frozen tiers are effective on this running deployment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TierAvailability {
    pub input_enabled: bool,
    pub render_available: bool,
}

impl TierAvailability {
    pub const fn new(input_enabled: bool, render_available: bool) -> Self {
        Self {
            input_enabled,
            render_available,
        }
    }

    pub fn is_effective(self, tier: capability::Tier) -> bool {
        match tier {
            capability::Tier::Input => self.input_enabled,
            capability::Tier::Render => self.render_available,
            _ => true,
        }
    }

    fn unlift(self, spec: &'static TierSpec) -> &'static str {
        match spec.tier {
            capability::Tier::Input if !self.input_enabled => INPUT_UNLIFT,
            capability::Tier::Render if !self.render_available => RENDER_UNLIFT,
            _ => spec.unlift,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportTier {
    pub wire: &'static str,
    pub status: SpecStatus,
    pub evidence: Evidence,
    pub announced: bool,
    pub clause: &'static str,
    pub note: &'static str,
    pub unlift: &'static str,
}

impl SupportTier {
    /// Build one detail row with the same effective-announcement state the
    /// top-level set uses. `status`/`evidence` keep their table meaning, so
    /// "frozen and proven but not effective" stays visible.
    pub fn from_spec(spec: &'static TierSpec, availability: TierAvailability) -> Self {
        SupportTier {
            wire: spec.wire,
            status: spec.status,
            evidence: spec.evidence,
            announced: spec.announced() && availability.is_effective(spec.tier),
            clause: spec.clause,
            note: spec.note,
            unlift: availability.unlift(spec),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedCapability {
    pub wire: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportSeat {
    pub seat_id: u64,
    pub state: String,
    pub device_generation: u32,
    pub input_sealed: bool,
    pub quarantined_outputs: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportOutput {
    pub alias: String,
    pub output_id: u64,
    pub generation: u32,
    pub capability_generation: u32,
    pub width: u32,
    pub height: u32,
    pub refresh_min_mhz: u32,
    pub refresh_max_mhz: u32,
    /// False while no refresh tier has physical evidence.
    pub refresh_announced: bool,
    pub modes: Vec<String>,
    pub direct_scanout: bool,
    pub plane_composition: bool,
    pub full_system_composition: bool,
}

/// Strict wire form of the runtime support report. C-111 fixes the complete
/// envelope, so the reader rejects old or partial reports instead of printing
/// them as a successful current snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSupportReport {
    pub schema: u16,
    pub backend: String,
    pub announced: Vec<String>,
    pub tiers: Vec<RuntimeSupportTier>,
    pub refused: Vec<RuntimeRefusedCapability>,
    pub seat: RuntimeSupportSeat,
    pub outputs: Vec<RuntimeSupportOutput>,
    pub capability_snapshot: CapabilitySnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSupportTier {
    pub wire: String,
    pub status: String,
    pub evidence: String,
    pub announced: bool,
    pub clause: String,
    pub note: String,
    pub unlift: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRefusedCapability {
    pub wire: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSupportSeat {
    pub seat_id: u64,
    pub state: String,
    pub device_generation: u32,
    pub input_sealed: bool,
    pub quarantined_outputs: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSupportOutput {
    pub alias: String,
    pub output_id: u64,
    pub generation: u32,
    pub capability_generation: u32,
    pub width: u32,
    pub height: u32,
    pub refresh_min_mhz: u32,
    pub refresh_max_mhz: u32,
    pub refresh_announced: bool,
    pub modes: Vec<String>,
    pub direct_scanout: bool,
    pub plane_composition: bool,
    pub full_system_composition: bool,
}

impl RuntimeSupportReport {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != SUPPORT_SCHEMA_VERSION {
            return Err("support report schema is not supported".to_string());
        }
        for tier in &self.tiers {
            if !matches!(
                tier.status.as_str(),
                "frozen" | "draft" | "candidate" | "unverified"
            ) {
                return Err("support report tier status is outside the closed set".to_string());
            }
            if !matches!(tier.evidence.as_str(), "proven" | "pending") {
                return Err("support report tier evidence is outside the closed set".to_string());
            }
        }
        let sentinel = self.seat.state == "empty";
        if sentinel {
            if self.seat.seat_id != 0
                || self.seat.device_generation != 0
                || !self.seat.input_sealed
                || !self.seat.quarantined_outputs.is_empty()
            {
                return Err("support report zero-seat sentinel is malformed".to_string());
            }
            if self.capability_snapshot.seat_count != 0 {
                return Err("zero-seat sentinel requires an empty capability snapshot".to_string());
            }
        } else {
            if !SEAT_STATES.contains(&self.seat.state.as_str()) {
                return Err("support report seat state is outside the closed set".to_string());
            }
            if self.capability_snapshot.seat_count == 0 {
                return Err("zero-seat report must use the empty sentinel".to_string());
            }
        }
        self.capability_snapshot.validate()?;
        if self
            .capability_snapshot
            .errors
            .iter()
            .any(|error| error.code == "snapshot_incomplete")
        {
            return Err("capability snapshot is incomplete".to_string());
        }
        Ok(())
    }
}

/// C-111 fixes which snapshot scalars may be null. Serde maps both an explicit
/// `null` and a missing key to `Option::None`, so the reader must verify the
/// fixed nullable keys are present before deserializing the success report.
pub fn require_fixed_nullable_keys(value: &serde_json::Value) -> Result<(), String> {
    fn require(
        object: &serde_json::Map<String, serde_json::Value>,
        key: &str,
        path: &str,
    ) -> Result<(), String> {
        if object.contains_key(key) {
            Ok(())
        } else {
            Err(format!("missing fixed nullable key {path}.{key}"))
        }
    }

    let Some(snapshot) = value
        .get("capability_snapshot")
        .and_then(|snapshot| snapshot.as_object())
    else {
        return Ok(());
    };
    if let Some(seats) = snapshot.get("seats").and_then(|seats| seats.as_array()) {
        for (index, seat) in seats.iter().enumerate() {
            if let Some(seat) = seat.as_object() {
                require(
                    seat,
                    "current_generation",
                    &format!("capability_snapshot.seats[{index}]"),
                )?;
            }
        }
    }
    if let Some(backends) = snapshot
        .get("backends")
        .and_then(|backends| backends.as_array())
    {
        for (index, backend) in backends.iter().enumerate() {
            let Some(backend) = backend.as_object() else {
                continue;
            };
            let path = format!("capability_snapshot.backends[{index}]");
            for key in [
                "gpu_generation",
                "topology_generation",
                "worker_generation",
                "driver_version",
            ] {
                require(backend, key, &path)?;
            }
            if let Some(proof) = backend.get("proof").and_then(|proof| proof.as_object()) {
                require(proof, "failure_stage", &format!("{path}.proof"))?;
            }
            if let Some(profiles) = backend
                .get("render_worker_profiles")
                .and_then(|profiles| profiles.as_object())
            {
                for key in ["selected", "source"] {
                    require(profiles, key, &format!("{path}.render_worker_profiles"))?;
                }
            }
        }
    }
    if let Some(errors) = snapshot.get("errors").and_then(|errors| errors.as_array()) {
        for (index, error) in errors.iter().enumerate() {
            if let Some(error) = error.as_object() {
                for key in ["backend_id", "detail"] {
                    require(error, key, &format!("capability_snapshot.errors[{index}]"))?;
                }
            }
        }
    }
    Ok(())
}

/// Tiers this deployment actually announces.
///
/// A frozen and proven table row is necessary but not sufficient: `input.v1`
/// is only announced while input routing is effective. A deployment that
/// opened no input device must not claim it, so the static table and the
/// running engine answer the same question with the same state.
pub fn announced_wires(availability: TierAvailability) -> Vec<&'static str> {
    capability::announced()
        .filter(|spec| availability.is_effective(spec.tier))
        .map(|spec| spec.wire)
        .collect()
}

pub fn all_tiers(availability: TierAvailability) -> Vec<SupportTier> {
    capability::TIERS
        .iter()
        .map(|spec| SupportTier::from_spec(spec, availability))
        .collect()
}

/// The condition that makes `input.v1` effective on this deployment.
pub const INPUT_UNLIFT: &str = "effective input routing: at least one input device opened";

/// The condition that makes `render.v1` effective on this deployment.
pub const RENDER_UNLIFT: &str =
    "managed render path: a verified render Worker proof connected to the seat";

/// Tier decision for an explicit runtime enable request.
#[derive(Debug, Clone, Serialize)]
pub struct TierDecision {
    pub wire: String,
    pub announced: bool,
    pub status: String,
    pub evidence: String,
    pub clause: &'static str,
    pub unlift: &'static str,
    /// Stable refusal reason; `None` when the tier is announced.
    pub reason: Option<&'static str>,
}

impl TierDecision {
    /// Evaluate an explicit request against the effective state, not just the
    /// static table: a frozen-and-proven tier that is not effective on this
    /// deployment is refused instead of reported as enabled.
    pub fn from_request(wire: &str, availability: TierAvailability) -> TierDecision {
        if let Some(spec) = capability::spec(wire) {
            if spec.announced() && !availability.is_effective(spec.tier) {
                return TierDecision {
                    wire: spec.wire.to_string(),
                    announced: false,
                    status: spec.status.label().to_string(),
                    evidence: spec.evidence.label().to_string(),
                    clause: spec.clause,
                    unlift: availability.unlift(spec),
                    reason: Some("not_effective"),
                };
            }
        }
        match capability::gate(wire) {
            capability::GateDecision::Announced => {
                let spec = capability::spec(wire).expect("announced tiers are in the table");
                TierDecision {
                    wire: spec.wire.to_string(),
                    announced: true,
                    status: spec.status.label().to_string(),
                    evidence: spec.evidence.label().to_string(),
                    clause: spec.clause,
                    unlift: spec.unlift,
                    reason: None,
                }
            }
            capability::GateDecision::Refused(spec) => TierDecision {
                wire: spec.wire.to_string(),
                announced: false,
                status: spec.status.label().to_string(),
                evidence: spec.evidence.label().to_string(),
                clause: spec.clause,
                unlift: spec.unlift,
                reason: Some("not_announced"),
            },
            capability::GateDecision::Unknown => TierDecision {
                wire: wire.to_string(),
                announced: false,
                status: "unknown".to_string(),
                evidence: "unknown".to_string(),
                clause: "",
                unlift: "request a tier named in the support matrix",
                reason: Some("unknown"),
            },
        }
    }
}

pub const CAPABILITY_SNAPSHOT_SCHEMA_VERSION: u16 = 1;

pub const SEAT_STATES: [&str; 10] = [
    "checking",
    "greeter",
    "authenticating",
    "preparing",
    "desktop",
    "retiring",
    "locked",
    "recovering",
    "paused",
    "quarantined",
];

pub const BACKEND_APIS: [&str; 4] = ["vulkan", "gl", "gles", "software"];
pub const COLOR_CONVERSIONS: [&str; 4] = ["srgb", "display-p3", "bt2020", "scrgb"];
pub const PROOF_EFFECTS: [&str; 3] = [
    "window.rounded-corners",
    "window.shadow",
    "window.backdrop-blur",
];
pub const FAILURE_STAGES: [&str; 10] = [
    "fence", "acquire", "release", "formats", "sync", "size", "effects", "worker", "topology",
    "device",
];

/// The current managed capability projection returned by
/// `GetCapabilitySnapshot` and embedded in the runtime support report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySnapshot {
    pub schema_version: u16,
    pub capability_revision: u64,
    pub generated_at_monotonic_ns: u64,
    pub seat_count: u64,
    pub managed_sessions: u64,
    pub seats: Vec<SeatSnapshot>,
    pub backends: Vec<BackendSnapshot>,
    pub errors: Vec<SnapshotError>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatSnapshot {
    pub system_seat: String,
    pub state: String,
    pub seat_generation: u64,
    pub managed_session_count: u64,
    pub current_generation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendSnapshot {
    pub backend_id: String,
    pub kind: String,
    pub domain_ownership: String,
    pub domain_count: u64,
    pub generation: u64,
    pub gpu_generation: Option<u64>,
    pub topology_generation: Option<u64>,
    pub worker_generation: Option<u64>,
    pub api: String,
    pub driver_version: Option<String>,
    pub formats: Vec<BackendFormat>,
    pub sync_types: Vec<u16>,
    pub color_conversion: Vec<String>,
    pub outputs: Vec<BackendOutput>,
    pub resource_limits: BackendResourceLimits,
    pub proof: BackendProof,
    pub render_worker_profiles: RenderWorkerProfiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendFormat {
    pub fourcc: u32,
    pub modifier: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendOutput {
    pub system_seat: String,
    pub output_id: u64,
    pub generation: u64,
    pub reachable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendResourceLimits {
    pub max_width: u32,
    pub max_height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendProof {
    pub fence_proven: bool,
    pub acquire_proven: bool,
    pub release_proven: bool,
    pub effects: Vec<String>,
    pub status: String,
    pub failure_stage: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenderWorkerProfiles {
    pub count: u64,
    pub selected: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotError {
    pub code: String,
    pub stage: String,
    pub backend_id: Option<String>,
    pub detail: Option<String>,
}

/// Unified failure object used when the snapshot authority cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportError {
    pub code: String,
    pub stage: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportErrorEnvelope {
    pub schema_version: u16,
    pub error: SupportError,
}

pub fn authority_unavailable_error(stage: &str) -> SupportErrorEnvelope {
    SupportErrorEnvelope {
        schema_version: SUPPORT_SCHEMA_VERSION,
        error: SupportError {
            code: "authority_unavailable".to_string(),
            stage: stage.to_string(),
            detail: None,
        },
    }
}

pub fn authority_unavailable_json(stage: &str) -> String {
    serde_json::to_string(&authority_unavailable_error(stage)).expect("authority error serializes")
}

impl CapabilitySnapshot {
    /// Check every closed value set and the error-row invariants before the
    /// snapshot leaves the daemon. Invalid evidence is never reported as a
    /// verified current backend.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != CAPABILITY_SNAPSHOT_SCHEMA_VERSION {
            return Err("capability snapshot schema_version is not supported".to_string());
        }
        if self.seat_count != self.seats.len() as u64 {
            return Err("capability snapshot seat_count does not match seats".to_string());
        }
        let seats_total: u64 = self
            .seats
            .iter()
            .map(|seat| seat.managed_session_count)
            .sum();
        if self.managed_sessions != seats_total {
            return Err("capability snapshot managed_sessions does not match seats".to_string());
        }
        for seat in &self.seats {
            if !SEAT_STATES.contains(&seat.state.as_str()) {
                return Err("seat snapshot state is outside the closed set".to_string());
            }
            if seat.system_seat.is_empty() {
                return Err("seat snapshot system_seat must not be empty".to_string());
            }
            if let Some(generation) = &seat.current_generation {
                if generation.is_empty() {
                    return Err("seat current_generation must not be empty".to_string());
                }
            }
        }
        for backend in &self.backends {
            validate_backend(backend)?;
        }

        let mut expected: Vec<(String, String, String, Option<String>)> = Vec::new();
        for backend in &self.backends {
            match backend.proof.status.as_str() {
                "verified" => {
                    if backend.proof.failure_stage.is_some() {
                        return Err("verified backend must not carry failure_stage".to_string());
                    }
                }
                "unknown" => {
                    let stage = backend
                        .proof
                        .failure_stage
                        .clone()
                        .ok_or_else(|| "unknown backend requires failure_stage".to_string())?;
                    if !FAILURE_STAGES.contains(&stage.as_str()) {
                        return Err(
                            "unknown backend failure_stage is outside the closed set".to_string()
                        );
                    }
                    expected.push((
                        "backend_unverified".to_string(),
                        stage,
                        backend.backend_id.clone(),
                        backend.proof.failure_stage.clone(),
                    ));
                }
                "unsupported" => {
                    let stage =
                        backend.proof.failure_stage.clone().ok_or_else(|| {
                            "unsupported backend requires failure_stage".to_string()
                        })?;
                    if !FAILURE_STAGES.contains(&stage.as_str()) {
                        return Err(
                            "unsupported backend failure_stage is outside the closed set"
                                .to_string(),
                        );
                    }
                    expected.push((
                        "backend_unsupported".to_string(),
                        stage,
                        backend.backend_id.clone(),
                        backend.proof.failure_stage.clone(),
                    ));
                }
                _ => return Err("backend proof.status is outside the closed set".to_string()),
            }
        }

        let mut seen_backend_errors: Vec<(String, String, String)> = Vec::new();
        let mut snapshot_incomplete = false;
        for error in &self.errors {
            if error.code.is_empty() || error.stage.is_empty() {
                return Err("snapshot error code and stage must not be empty".to_string());
            }
            if let Some(detail) = &error.detail {
                validate_redacted_text(detail)?;
            }
            match &error.backend_id {
                None => {
                    if error.code != "snapshot_incomplete" || error.stage != "snapshot" {
                        return Err(
                            "snapshot-level error must be snapshot_incomplete at stage snapshot"
                                .to_string(),
                        );
                    }
                    snapshot_incomplete = true;
                }
                Some(backend_id) => {
                    if backend_id.is_empty() {
                        return Err("backend error backend_id must not be empty".to_string());
                    }
                    seen_backend_errors.push((
                        error.code.clone(),
                        error.stage.clone(),
                        backend_id.clone(),
                    ));
                }
            }
        }
        for (code, stage, backend_id, _) in &expected {
            if !seen_backend_errors
                .iter()
                .any(|seen| seen == &(code.clone(), stage.clone(), backend_id.clone()))
            {
                return Err(
                    "non-verified backend must have a matching snapshot error row".to_string(),
                );
            }
        }
        for seen in &seen_backend_errors {
            if !expected.iter().any(|(code, stage, backend_id, _)| {
                seen == &(code.clone(), stage.clone(), backend_id.clone())
            }) {
                return Err(
                    "snapshot error row does not match a current non-verified backend".to_string(),
                );
            }
        }
        if expected.is_empty() && !snapshot_incomplete && !self.errors.is_empty() {
            return Err("all verified snapshot must have no errors".to_string());
        }
        Ok(())
    }
}

fn validate_backend(backend: &BackendSnapshot) -> Result<(), String> {
    if backend.backend_id.is_empty() {
        return Err("backend_id must not be empty".to_string());
    }
    if !matches!(backend.kind.as_str(), "gpu" | "software") {
        return Err("backend kind is outside the closed set".to_string());
    }
    if !matches!(backend.domain_ownership.as_str(), "system" | "per_domain") {
        return Err("backend domain_ownership is outside the closed set".to_string());
    }
    if backend.kind == "software" && backend.domain_ownership != "per_domain" {
        return Err("software backend must declare per_domain ownership".to_string());
    }
    if backend.kind == "software" && backend.domain_count != 1 {
        return Err("software backend must describe one current Domain instance".to_string());
    }
    if !BACKEND_APIS.contains(&backend.api.as_str()) {
        return Err("backend api is outside the closed set".to_string());
    }
    if backend.kind == "software" && backend.api != "software" {
        return Err("software backend must report the software api".to_string());
    }
    if backend.sync_types.iter().any(|sync| *sync != 1) {
        return Err("backend sync_types is outside the closed set {1}".to_string());
    }
    if backend
        .color_conversion
        .iter()
        .any(|value| !COLOR_CONVERSIONS.contains(&value.as_str()))
    {
        return Err("backend color_conversion is outside the closed set".to_string());
    }
    if backend
        .proof
        .effects
        .iter()
        .any(|value| !PROOF_EFFECTS.contains(&value.as_str()))
    {
        return Err("backend proof.effects is outside the closed set".to_string());
    }
    if let Some(driver) = &backend.driver_version {
        validate_redacted_text(driver)?;
    }
    if backend.proof.status == "verified"
        && (!backend.proof.fence_proven
            || !backend.proof.acquire_proven
            || !backend.proof.release_proven
            || backend.formats.is_empty()
            || backend.sync_types.is_empty()
            || backend.resource_limits.max_width == 0
            || backend.resource_limits.max_height == 0)
    {
        return Err("verified backend must carry complete proof evidence".to_string());
    }
    if backend.kind == "gpu" {
        if backend.render_worker_profiles.selected.is_some() {
            return Err("GPU profile selection must be null".to_string());
        }
        match backend.render_worker_profiles.source.as_deref() {
            Some("package-profile") => {
                if backend.render_worker_profiles.count == 0 {
                    return Err(
                        "package-profile source requires a non-zero GPU profile count".to_string(),
                    );
                }
            }
            Some(_) => return Err("GPU profile source is outside the closed set".to_string()),
            None => {
                if backend.render_worker_profiles.count != 0 {
                    return Err(
                        "GPU profile count requires package-profile as its source".to_string()
                    );
                }
            }
        }
    } else {
        if let Some(selected) = &backend.render_worker_profiles.selected {
            if selected.is_empty() {
                return Err("software selected profile id must not be empty".to_string());
            }
        }
        if let Some(source) = backend.render_worker_profiles.source.as_deref() {
            if !matches!(source, "package-profile" | "runtime-probe") {
                return Err("software profile source is outside the closed set".to_string());
            }
        }
    }
    Ok(())
}

fn validate_redacted_text(value: &str) -> Result<(), String> {
    let lowered = value.to_ascii_lowercase();
    if value.is_empty()
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || lowered.contains("domain")
        || lowered.contains("credential")
    {
        return Err("snapshot text must be redacted and non-empty".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backend(kind: &str) -> BackendSnapshot {
        BackendSnapshot {
            backend_id: format!("backend-{kind}-1"),
            kind: kind.to_string(),
            domain_ownership: if kind == "software" {
                "per_domain".to_string()
            } else {
                "system".to_string()
            },
            domain_count: 1,
            generation: 1,
            gpu_generation: None,
            topology_generation: None,
            worker_generation: Some(1),
            api: if kind == "software" {
                "software".to_string()
            } else {
                "vulkan".to_string()
            },
            driver_version: None,
            formats: vec![BackendFormat {
                fourcc: 0x3432_5258,
                modifier: 0,
            }],
            sync_types: vec![1],
            color_conversion: vec!["srgb".to_string()],
            outputs: vec![BackendOutput {
                system_seat: "seat0".to_string(),
                output_id: 1,
                generation: 1,
                reachable: true,
            }],
            resource_limits: BackendResourceLimits {
                max_width: 4096,
                max_height: 4096,
            },
            proof: BackendProof {
                fence_proven: true,
                acquire_proven: true,
                release_proven: true,
                effects: vec!["window.shadow".to_string()],
                status: "verified".to_string(),
                failure_stage: None,
            },
            render_worker_profiles: RenderWorkerProfiles {
                count: 1,
                selected: if kind == "software" {
                    Some("software-profile-1".to_string())
                } else {
                    None
                },
                source: Some("package-profile".to_string()),
            },
        }
    }

    fn snapshot(backends: Vec<BackendSnapshot>) -> CapabilitySnapshot {
        CapabilitySnapshot {
            schema_version: CAPABILITY_SNAPSHOT_SCHEMA_VERSION,
            capability_revision: 1,
            generated_at_monotonic_ns: 10,
            seat_count: 1,
            managed_sessions: 0,
            seats: vec![SeatSnapshot {
                system_seat: "seat0".to_string(),
                state: "checking".to_string(),
                seat_generation: 1,
                managed_session_count: 0,
                current_generation: None,
            }],
            backends,
            errors: Vec::new(),
        }
    }

    #[test]
    fn verified_and_zero_seat_snapshots_validate() {
        assert!(snapshot(vec![backend("gpu"), backend("software")])
            .validate()
            .is_ok());

        let zero = CapabilitySnapshot {
            schema_version: CAPABILITY_SNAPSHOT_SCHEMA_VERSION,
            capability_revision: 1,
            generated_at_monotonic_ns: 10,
            seat_count: 0,
            managed_sessions: 0,
            seats: Vec::new(),
            backends: Vec::new(),
            errors: Vec::new(),
        };
        assert!(zero.validate().is_ok());
    }

    #[test]
    fn closed_sets_reject_values_outside_the_closed_set() {
        let mut bad_state = snapshot(Vec::new());
        bad_state.seats[0].state = "not_ready".to_string();
        assert!(bad_state.validate().is_err());

        let mut bad_api = backend("gpu");
        bad_api.api = "metal".to_string();
        assert!(snapshot(vec![bad_api]).validate().is_err());

        let mut bad_sync = backend("gpu");
        bad_sync.sync_types = vec![2];
        assert!(snapshot(vec![bad_sync]).validate().is_err());

        let mut bad_color = backend("gpu");
        bad_color.color_conversion = vec!["p3".to_string()];
        assert!(snapshot(vec![bad_color]).validate().is_err());

        let mut bad_effect = backend("gpu");
        bad_effect.proof.effects = vec!["blur".to_string()];
        assert!(snapshot(vec![bad_effect]).validate().is_err());

        let mut gpu_selected = backend("gpu");
        gpu_selected.render_worker_profiles.selected = Some("picked".to_string());
        assert!(snapshot(vec![gpu_selected]).validate().is_err());

        let mut software_source = backend("software");
        software_source.render_worker_profiles.source = Some("probe".to_string());
        assert!(snapshot(vec![software_source]).validate().is_err());

        let mut software_count = backend("software");
        software_count.domain_count = 2;
        assert!(snapshot(vec![software_count]).validate().is_err());

        let mut unproven_fence = backend("gpu");
        unproven_fence.proof.acquire_proven = false;
        assert!(snapshot(vec![unproven_fence]).validate().is_err());

        let mut empty_formats = backend("software");
        empty_formats.formats.clear();
        assert!(snapshot(vec![empty_formats]).validate().is_err());

        let mut leaked_driver = backend("gpu");
        leaked_driver.driver_version = Some("/dev/dri/card0".to_string());
        assert!(snapshot(vec![leaked_driver]).validate().is_err());

        let mut leaked_domain = backend("gpu");
        leaked_domain.driver_version = Some("Domain 720004".to_string());
        assert!(snapshot(vec![leaked_domain]).validate().is_err());
    }

    #[test]
    fn unverified_backends_require_exactly_matching_error_rows() {
        let mut unknown = backend("gpu");
        unknown.proof.status = "unknown".to_string();
        unknown.proof.failure_stage = Some("fence".to_string());
        let mut damaged = snapshot(vec![unknown]);
        assert!(damaged.validate().is_err());

        damaged.errors.push(SnapshotError {
            code: "backend_unverified".to_string(),
            stage: "fence".to_string(),
            backend_id: Some("backend-gpu-1".to_string()),
            detail: None,
        });
        assert!(damaged.validate().is_ok());

        damaged.errors.push(SnapshotError {
            code: "backend_unverified".to_string(),
            stage: "fence".to_string(),
            backend_id: Some("backend-gpu-1".to_string()),
            detail: Some("raw /dev/dri/card0".to_string()),
        });
        assert!(damaged.validate().is_err());

        damaged.errors.pop();
        damaged.errors.push(SnapshotError {
            code: "backend_unverified".to_string(),
            stage: "acquire".to_string(),
            backend_id: Some("backend-gpu-1".to_string()),
            detail: None,
        });
        assert!(damaged.validate().is_err());

        let mut with_error = snapshot(vec![backend("gpu")]);
        assert!(with_error.validate().is_ok());
        with_error.errors.push(SnapshotError {
            code: "backend_unverified".to_string(),
            stage: "fence".to_string(),
            backend_id: Some("backend-gpu-1".to_string()),
            detail: None,
        });
        assert!(with_error.validate().is_err());

        let mut unsupported = backend("gpu");
        unsupported.proof.status = "unsupported".to_string();
        unsupported.proof.failure_stage = Some("worker".to_string());
        let mut unsupported_snapshot = snapshot(vec![unsupported]);
        assert!(unsupported_snapshot.validate().is_err());
        unsupported_snapshot.errors.push(SnapshotError {
            code: "backend_unsupported".to_string(),
            stage: "worker".to_string(),
            backend_id: Some("backend-gpu-1".to_string()),
            detail: None,
        });
        assert!(unsupported_snapshot.validate().is_ok());
        unsupported_snapshot.errors[0].code = "backend_unverified".to_string();
        assert!(unsupported_snapshot.validate().is_err());
    }

    #[test]
    fn fixed_nullable_wire_keys_must_be_present_even_when_null() {
        let value = serde_json::json!({
            "capability_snapshot": {
                "seats": [{"current_generation": null}],
                "backends": [{
                    "gpu_generation": null,
                    "topology_generation": null,
                    "worker_generation": null,
                    "driver_version": null,
                    "proof": {"failure_stage": null},
                    "render_worker_profiles": {"selected": null, "source": null}
                }],
                "errors": [{"backend_id": null, "detail": null}]
            }
        });
        assert!(require_fixed_nullable_keys(&value).is_ok());

        let nullable_paths = [
            "/capability_snapshot/seats/0/current_generation",
            "/capability_snapshot/backends/0/gpu_generation",
            "/capability_snapshot/backends/0/topology_generation",
            "/capability_snapshot/backends/0/worker_generation",
            "/capability_snapshot/backends/0/driver_version",
            "/capability_snapshot/backends/0/proof/failure_stage",
            "/capability_snapshot/backends/0/render_worker_profiles/selected",
            "/capability_snapshot/backends/0/render_worker_profiles/source",
            "/capability_snapshot/errors/0/backend_id",
            "/capability_snapshot/errors/0/detail",
        ];
        for path in nullable_paths {
            let mut missing = value.clone();
            let (parent, key) = path.rsplit_once('/').expect("nullable path");
            missing
                .pointer_mut(parent)
                .and_then(|parent| parent.as_object_mut())
                .expect("nullable parent")
                .remove(key)
                .expect("nullable key present");
            let error = require_fixed_nullable_keys(&missing).expect_err("missing key rejected");
            assert!(error.contains(key), "{error:?} does not name {key:?}");
        }
    }
}
