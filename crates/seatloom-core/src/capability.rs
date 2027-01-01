//! Capability tiers, their specification status and their evidentiary state.
//!
//! The merged design separates three things that must never be merged into one
//! promise: a frozen clause, a draft/candidate clause, and a clause that is
//! frozen but still lacks the physical evidence the tier needs. Only a tier
//! that is frozen *and* proven is announced; every other tier stays closed and
//! is refused with the condition that would lift it. The table here is the
//! single source of truth for that decision, for the refusal detail on the
//! wire, and for the support information entry.

use serde::Serialize;

/// A capability tier a producer or operator can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Buffer,
    Input,
    Render,
    Effect,
    Scene,
    Graph,
    Shader,
    Dri3,
    Glx,
    CrossGpu,
    GuestWindowExport,
    Refresh60,
    Refresh120,
    Refresh144,
    Refresh240,
    MultiSeat,
}

/// Where the tier stands in the merged design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecStatus {
    /// Frozen and merged; implementing the clause is a commitment.
    Frozen,
    /// Draft wire/semantics; prototype and review only.
    Draft,
    /// Candidate semantics; not announced until frozen and proven.
    Candidate,
    /// No specification yet for this device or topology combination.
    Unverified,
}

impl SpecStatus {
    pub fn label(self) -> &'static str {
        match self {
            SpecStatus::Frozen => "frozen",
            SpecStatus::Draft => "draft",
            SpecStatus::Candidate => "candidate",
            SpecStatus::Unverified => "unverified",
        }
    }
}

/// Whether the tier has the evidence its own clause requires. A frozen clause
/// still needs this before it may be announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// Proven by the merged verification evidence for this build.
    Proven,
    /// Pending; the tier stays closed until the recorded condition is met.
    Pending,
}

impl Evidence {
    pub fn label(self) -> &'static str {
        match self {
            Evidence::Proven => "proven",
            Evidence::Pending => "pending",
        }
    }
}

/// One row of the capability table.
#[derive(Debug, PartialEq, Eq)]
pub struct TierSpec {
    pub tier: Tier,
    /// Stable identifier used by the protocol and the support entry.
    pub wire: &'static str,
    pub status: SpecStatus,
    pub evidence: Evidence,
    /// Design clause (or clause range) this tier comes from.
    pub clause: &'static str,
    /// Why the tier is closed today.
    pub note: &'static str,
    /// Condition that would allow announcing the tier.
    pub unlift: &'static str,
}

impl TierSpec {
    pub fn announced(&self) -> bool {
        self.status == SpecStatus::Frozen && self.evidence == Evidence::Proven
    }
}

pub const TIERS: &[TierSpec] = &[
    TierSpec {
        tier: Tier::Buffer,
        wire: "buffer.v1",
        status: SpecStatus::Frozen,
        evidence: Evidence::Proven,
        clause: "C-90, C-91, C-100",
        note: "the baseline public presentation capability",
        unlift: "none; announced",
    },
    TierSpec {
        tier: Tier::Input,
        wire: "input.v1",
        status: SpecStatus::Frozen,
        evidence: Evidence::Proven,
        clause: "C-85-C-89",
        note: "authorized input routing to the active domain",
        unlift: "none; announced",
    },
    TierSpec {
        tier: Tier::Render,
        wire: "render.v1",
        status: SpecStatus::Frozen,
        evidence: Evidence::Proven,
        clause: "C-R10-B, C-PD3-PD6",
        note: "managed render control plane with the proven software fallback; hardware GL/GLES/Vulkan stay closed",
        unlift: "none; announced",
    },
    TierSpec {
        tier: Tier::Effect,
        wire: "effect.v1",
        status: SpecStatus::Frozen,
        evidence: Evidence::Pending,
        clause: "C-R10-E, M-R3-EFX, C-R10-P1-P6",
        note: "effect catalog and Settings entry are wired; no same-version deployment proof of built-in effect execution or package distribution",
        unlift: "pass same-version D/U effect evidence (built-in effect execution and package registration on a managed deployment) with Settings read-back",
    },
    TierSpec {
        tier: Tier::Scene,
        wire: "scene.v1",
        status: SpecStatus::Candidate,
        evidence: Evidence::Pending,
        clause: "C-101-C-106",
        note: "scene layer list and incremental snapshots are candidate semantics",
        unlift: "freeze C-101-C-106 and pass the per-tier AC/TC-231/232 contract and hardware evidence for the announced tier",
    },
    TierSpec {
        tier: Tier::Graph,
        wire: "graph.v1",
        status: SpecStatus::Candidate,
        evidence: Evidence::Pending,
        clause: "C-101-C-106",
        note: "bounded render graph execution is candidate semantics",
        unlift: "freeze the C-101-C-106 graph rules and pass AC/TC-233/234 (authorization, budget, fallback) on the announced device combination",
    },
    TierSpec {
        tier: Tier::Shader,
        wire: "shader.v1",
        status: SpecStatus::Candidate,
        evidence: Evidence::Pending,
        clause: "C-104",
        note: "restricted shader compilation and execution is candidate semantics",
        unlift: "freeze C-104 and pass AC/TC-234 isolated compile, revocation and budget evidence on the announced backend",
    },
    TierSpec {
        tier: Tier::Dri3,
        wire: "dri3",
        status: SpecStatus::Candidate,
        evidence: Evidence::Pending,
        clause: "end-to-end baseline DRI3/GLX rows",
        note: "no fd permission, modifier, sync or revocation rule is frozen for DRI3",
        unlift: "define DRM fd permission, modifiers, sync and revocation for DRI3 and pass AC/TC-236 on the announced device combination",
    },
    TierSpec {
        tier: Tier::Glx,
        wire: "glx",
        status: SpecStatus::Candidate,
        evidence: Evidence::Pending,
        clause: "end-to-end baseline DRI3/GLX rows",
        note: "the X11 adapter profile does not announce GL",
        unlift: "define the GLX integration profile with libxserver and pass AC/TC-236 on the announced device combination",
    },
    TierSpec {
        tier: Tier::CrossGpu,
        wire: "cross-gpu",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "C-105, C-106",
        note: "no imported or copied cross-device path is proven",
        unlift: "pass cross-device import/copy evidence with per-reader sync on the announced device pair, or keep rejecting the tier",
    },
    TierSpec {
        tier: Tier::GuestWindowExport,
        wire: "guest-window-export",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "end-to-end baseline VM/remote rows",
        note: "only a whole guest desktop as one surface is defined",
        unlift: "guest supplies explicit per-window surfaces, metadata and completion feedback, with input, clipboard and file transfer authorized separately",
    },
    TierSpec {
        tier: Tier::Refresh60,
        wire: "refresh.60",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "C-65-C-70, C-99",
        note: "no physical flip/vblank evidence was collected for any refresh tier",
        unlift: "collect physical flip/vblank and reader-ticket evidence for one real GPU/display/KMS combination at 60 Hz",
    },
    TierSpec {
        tier: Tier::Refresh120,
        wire: "refresh.120",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "C-65-C-70, C-99",
        note: "60 Hz results do not lift a higher refresh tier",
        unlift: "collect the same evidence at the native refresh rate of a real 120 Hz display chain; interpolated or simulated frames do not count",
    },
    TierSpec {
        tier: Tier::Refresh144,
        wire: "refresh.144",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "C-65-C-70, C-99",
        note: "60 Hz results do not lift a higher refresh tier",
        unlift: "collect the same evidence at the native refresh rate of a real 144 Hz display chain; interpolated or simulated frames do not count",
    },
    TierSpec {
        tier: Tier::Refresh240,
        wire: "refresh.240",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "C-65-C-70, C-99",
        note: "60 Hz results do not lift a higher refresh tier",
        unlift: "collect the same evidence at the native refresh rate of a real 240 Hz display chain, with readable flip/vblank timestamps",
    },
    TierSpec {
        tier: Tier::MultiSeat,
        wire: "multi-seat",
        status: SpecStatus::Unverified,
        evidence: Evidence::Pending,
        clause: "end-to-end baseline lifecycle table",
        note: "no independent two-Seat hardware run exists",
        unlift: "run two independent Seats with separate devices and outputs and record reset/hotplug isolation evidence",
    },
];

/// The only presentation mode a frozen, proven tier defines.
pub const BUFFER_MODE: &str = "buffer";

pub fn spec(wire: &str) -> Option<&'static TierSpec> {
    TIERS.iter().find(|spec| spec.wire == wire)
}

pub fn tier_spec(tier: Tier) -> &'static TierSpec {
    TIERS
        .iter()
        .find(|spec| spec.tier == tier)
        .expect("every tier has a table row")
}

/// Tiers that may be announced to a producer or an operator.
pub fn announced() -> impl Iterator<Item = &'static TierSpec> {
    TIERS.iter().filter(|spec| spec.announced())
}

pub fn is_announced(wire: &str) -> bool {
    spec(wire).is_some_and(TierSpec::announced)
}

/// Outcome of a request for one tier. `Refused` carries the row so callers can
/// report the status and unlift condition instead of a bare error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Announced,
    Refused(&'static TierSpec),
    Unknown,
}

pub fn gate(wire: &str) -> GateDecision {
    match spec(wire) {
        Some(spec) if spec.announced() => GateDecision::Announced,
        Some(spec) => GateDecision::Refused(spec),
        None => GateDecision::Unknown,
    }
}

/// Presentation modes the engine may advertise. A mode that is not listed here
/// cannot be configured, so a candidate tier cannot leak into `CAPABILITIES`.
pub fn announced_modes() -> &'static [&'static str] {
    &[BUFFER_MODE]
}

pub fn mode_announced(mode: &str) -> bool {
    announced_modes().contains(&mode)
}

/// Refresh tier for a millhertz range, if the table knows the rate at all.
pub fn refresh_tier(mhz: u32) -> Option<Tier> {
    match mhz {
        60_000 => Some(Tier::Refresh60),
        120_000 => Some(Tier::Refresh120),
        144_000 => Some(Tier::Refresh144),
        240_000 => Some(Tier::Refresh240),
        _ => None,
    }
}

/// Whether a refresh range may be advertised. A rate without a proven tier is
/// never announced, and an unknown rate is never guessed.
pub fn refresh_announced(mhz: u32) -> bool {
    refresh_tier(mhz).is_some_and(|tier| tier_spec(tier).evidence == Evidence::Proven)
}

/// Stable detail for a refused tier; carries no device, path or credential.
pub fn refusal_detail(spec: &TierSpec) -> String {
    format!(
        "{} is {} and not announced; request an announced tier from the support matrix",
        spec.wire,
        spec.status.label()
    )
}
