//! Support information entry: what this build announces, what it refuses, and
//! why a refused tier is still closed.
//!
//! The report is the product surface an operator or user checks against a
//! deployment: it lists the announced capability tiers, every closed tier with
//! its specification status and unlift condition, the current per-output
//! presentation paths and refresh announcement, and the refusal counters the
//! engine recorded for this process. It never carries pixels, paths,
//! credentials or device identifiers.

use serde::Serialize;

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
    pub fn from_spec(spec: &'static TierSpec, input_enabled: bool) -> Self {
        SupportTier {
            wire: spec.wire,
            status: spec.status,
            evidence: spec.evidence,
            announced: spec.announced() && (spec.tier != capability::Tier::Input || input_enabled),
            clause: spec.clause,
            note: spec.note,
            unlift: match (spec.tier, input_enabled) {
                (capability::Tier::Input, false) => INPUT_UNLIFT,
                _ => spec.unlift,
            },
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

/// Tiers this deployment actually announces.
///
/// A frozen and proven table row is necessary but not sufficient: `input.v1`
/// is only announced while input routing is effective. A deployment that
/// opened no input device must not claim it, so the static table and the
/// running engine answer the same question with the same state.
pub fn announced_wires(input_enabled: bool) -> Vec<&'static str> {
    capability::announced()
        .filter(|spec| spec.tier != capability::Tier::Input || input_enabled)
        .map(|spec| spec.wire)
        .collect()
}

pub fn all_tiers(input_enabled: bool) -> Vec<SupportTier> {
    capability::TIERS
        .iter()
        .map(|spec| SupportTier::from_spec(spec, input_enabled))
        .collect()
}

/// The condition that makes `input.v1` effective on this deployment.
pub const INPUT_UNLIFT: &str = "effective input routing: at least one input device opened";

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
    pub fn from_request(wire: &str, input_enabled: bool) -> TierDecision {
        if let Some(spec) = capability::spec(wire) {
            if spec.tier == capability::Tier::Input && !input_enabled {
                return TierDecision {
                    wire: spec.wire.to_string(),
                    announced: false,
                    status: spec.status.label().to_string(),
                    evidence: spec.evidence.label().to_string(),
                    clause: spec.clause,
                    unlift: INPUT_UNLIFT,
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
