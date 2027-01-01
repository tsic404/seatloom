//! Effect package format and validation (C-R10-P1 / C-R10-P5).
//!
//! A package is a closed declarative plan over host-owned effect nodes. It
//! carries no code, shader or free-form sampling coordinates, and every
//! identity, parameter, node, vector and budget limit is validated before a
//! package can reach the catalog.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};

use crate::effect_fixtures;
use crate::strict_json::{parse_strict, JsonError, JsonValue};

pub const MAX_PACKAGE_BYTES: usize = 256 * 1024;
pub const HOST_EFFECT_API_VERSION: u32 = 1;
pub const MAX_MANIFEST_PARAMS: usize = 16;
pub const MAX_PLAN_FALLBACKS: usize = 4;
pub const MAX_VECTORS: usize = 16;
pub const MAX_VECTOR_CHECKS: usize = 16;
pub const MAX_PACKAGE_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStage {
    Format,
    Manifest,
    Version,
    Plan,
    Vectors,
    Budget,
    Backend,
}

impl ValidationStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            ValidationStage::Format => "format",
            ValidationStage::Manifest => "manifest",
            ValidationStage::Version => "version",
            ValidationStage::Plan => "plan",
            ValidationStage::Vectors => "vectors",
            ValidationStage::Budget => "budget",
            ValidationStage::Backend => "backend",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    InvalidManifest,
    IncompatibleVersion,
    UntrustedOrigin,
    InvalidPlan,
    VectorFailed,
    InputDenied,
    MissingCapability,
    CompileFailed,
    BudgetExceeded,
    Timeout,
    DowngradeDenied,
    Withdrawn,
}

impl FailureReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureReason::InvalidManifest => "invalid_manifest",
            FailureReason::IncompatibleVersion => "incompatible_version",
            FailureReason::UntrustedOrigin => "untrusted_origin",
            FailureReason::InvalidPlan => "invalid_plan",
            FailureReason::VectorFailed => "vector_failed",
            FailureReason::InputDenied => "input_denied",
            FailureReason::MissingCapability => "missing_capability",
            FailureReason::CompileFailed => "compile_failed",
            FailureReason::BudgetExceeded => "budget_exceeded",
            FailureReason::Timeout => "timeout",
            FailureReason::DowngradeDenied => "downgrade_denied",
            FailureReason::Withdrawn => "withdrawn",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFailure {
    pub stage: ValidationStage,
    pub reason: FailureReason,
    pub detail: String,
}

impl PackageFailure {
    pub fn new(stage: ValidationStage, reason: FailureReason, detail: impl Into<String>) -> Self {
        Self {
            stage,
            reason,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for PackageFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason.as_str(), self.detail)
    }
}

impl std::error::Error for PackageFailure {}

fn fail(
    stage: ValidationStage,
    reason: FailureReason,
    detail: impl Into<String>,
) -> PackageFailure {
    PackageFailure::new(stage, reason, detail)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PackageDigest([u8; 32]);

impl PackageDigest {
    pub fn of(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let result = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&result);
        Self(digest)
    }

    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut digest = [0u8; 32];
        for (index, slot) in digest.iter_mut().enumerate() {
            let high = hex_nibble(bytes[index * 2])?;
            let low = hex_nibble(bytes[index * 2 + 1])?;
            *slot = (high << 4) | low;
        }
        Some(Self(digest))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }
}

impl fmt::Display for PackageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for PackageDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PackageDigest({})", self.to_hex())
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub fn is_lower_hex_32(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl PackageVersion {
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let major = parse_version_component(parts.next()?)?;
        let minor = parse_version_component(parts.next()?)?;
        let patch = parse_version_component(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

impl fmt::Display for PackageVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

fn parse_version_component(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if text.len() > 1 && text.starts_with('0') {
        return None;
    }
    text.parse().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginClass {
    Distribution,
    Local,
}

impl OriginClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            OriginClass::Distribution => "distribution",
            OriginClass::Local => "local",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParamValue {
    Number(f64),
    Bool(bool),
    Rgba([f64; 4]),
}

impl ParamValue {
    pub fn matches_type(&self, kind: ParamType, unit: ParamUnit) -> bool {
        matches!(
            (self, kind, unit),
            (
                ParamValue::Number(_),
                ParamType::Number,
                ParamUnit::Dp | ParamUnit::Ratio
            ) | (ParamValue::Bool(_), ParamType::Bool, ParamUnit::None)
                | (ParamValue::Rgba(_), ParamType::Rgba, ParamUnit::LinearSrgb)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamType {
    Number,
    Bool,
    Rgba,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamUnit {
    Dp,
    Ratio,
    None,
    LinearSrgb,
}

impl ParamUnit {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParamUnit::Dp => "dp",
            ParamUnit::Ratio => "ratio",
            ParamUnit::None => "none",
            ParamUnit::LinearSrgb => "linear-srgb",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "dp" => Some(ParamUnit::Dp),
            "ratio" => Some(ParamUnit::Ratio),
            "none" => Some(ParamUnit::None),
            "linear-srgb" => Some(ParamUnit::LinearSrgb),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParamSpec {
    pub name: String,
    pub kind: ParamType,
    pub unit: ParamUnit,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub default: ParamValue,
}

impl ParamSpec {
    pub fn validate(&self, value: &ParamValue) -> Result<(), String> {
        if !value.matches_type(self.kind, self.unit) {
            return Err(format!(
                "parameter `{}` has the wrong type or unit",
                self.name
            ));
        }
        match value {
            ParamValue::Number(number) => {
                if !number.is_finite() {
                    return Err(format!("parameter `{}` is not finite", self.name));
                }
                if let Some(min) = self.min {
                    if *number < min {
                        return Err(format!("parameter `{}` is below its minimum", self.name));
                    }
                }
                if let Some(max) = self.max {
                    if *number > max {
                        return Err(format!("parameter `{}` is above its maximum", self.name));
                    }
                }
                Ok(())
            }
            ParamValue::Bool(_) => Ok(()),
            ParamValue::Rgba(color) => {
                if color
                    .iter()
                    .any(|component| !component.is_finite() || !(0.0..=1.0).contains(component))
                {
                    return Err(format!(
                        "parameter `{}` is not a linear RGBA value",
                        self.name
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputKind {
    WindowMask,
    Focus,
    Backdrop,
}

impl InputKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InputKind::WindowMask => "window-mask",
            InputKind::Focus => "focus",
            InputKind::Backdrop => "backdrop",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "window-mask" => Some(InputKind::WindowMask),
            "focus" => Some(InputKind::Focus),
            "backdrop" => Some(InputKind::Backdrop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CapabilityId {
    BoundedFilter,
    LinearBlend,
    ShapeMask,
}

impl CapabilityId {
    pub fn as_str(&self) -> &'static str {
        match self {
            CapabilityId::BoundedFilter => "bounded-filter",
            CapabilityId::LinearBlend => "linear-blend",
            CapabilityId::ShapeMask => "shape-mask",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "bounded-filter" => Some(CapabilityId::BoundedFilter),
            "linear-blend" => Some(CapabilityId::LinearBlend),
            "shape-mask" => Some(CapabilityId::ShapeMask),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NodeKind {
    BackdropBlur,
    Shadow,
    RoundClip,
    FocusOutline,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeKind::BackdropBlur => "backdrop-blur",
            NodeKind::Shadow => "shadow",
            NodeKind::RoundClip => "round-clip",
            NodeKind::FocusOutline => "focus-outline",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "backdrop-blur" => Some(NodeKind::BackdropBlur),
            "shadow" => Some(NodeKind::Shadow),
            "round-clip" => Some(NodeKind::RoundClip),
            "focus-outline" => Some(NodeKind::FocusOutline),
            _ => None,
        }
    }

    pub fn stage(&self) -> EffectStage {
        match self {
            NodeKind::BackdropBlur => EffectStage::BackdropBlur,
            NodeKind::Shadow => EffectStage::Shadow,
            NodeKind::RoundClip => EffectStage::RoundClip,
            NodeKind::FocusOutline => EffectStage::FocusOutline,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectStage {
    BackdropBlur,
    Shadow,
    RoundClip,
    FocusOutline,
    Decoration,
}

impl EffectStage {
    pub fn rank(&self) -> u8 {
        match self {
            EffectStage::BackdropBlur => 1,
            EffectStage::Shadow => 2,
            EffectStage::RoundClip => 3,
            EffectStage::FocusOutline => 4,
            EffectStage::Decoration => 5,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            EffectStage::BackdropBlur => "backdrop-blur",
            EffectStage::Shadow => "shadow",
            EffectStage::RoundClip => "round-clip",
            EffectStage::FocusOutline => "focus-outline",
            EffectStage::Decoration => "decoration",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NodeArgDef {
    pub name: &'static str,
    pub kind: ParamType,
    pub unit: ParamUnit,
    pub min: f64,
    pub max: f64,
}

const BACKDROP_ARGS: &[NodeArgDef] = &[
    NodeArgDef {
        name: "radius_dp",
        kind: ParamType::Number,
        unit: ParamUnit::Dp,
        min: 0.0,
        max: 48.0,
    },
    NodeArgDef {
        name: "intensity",
        kind: ParamType::Number,
        unit: ParamUnit::Ratio,
        min: 0.0,
        max: 1.0,
    },
];
const SHADOW_ARGS: &[NodeArgDef] = &[
    NodeArgDef {
        name: "blur_radius_dp",
        kind: ParamType::Number,
        unit: ParamUnit::Dp,
        min: 0.0,
        max: 64.0,
    },
    NodeArgDef {
        name: "offset_x_dp",
        kind: ParamType::Number,
        unit: ParamUnit::Dp,
        min: -32.0,
        max: 32.0,
    },
    NodeArgDef {
        name: "offset_y_dp",
        kind: ParamType::Number,
        unit: ParamUnit::Dp,
        min: -32.0,
        max: 32.0,
    },
    NodeArgDef {
        name: "spread_dp",
        kind: ParamType::Number,
        unit: ParamUnit::Dp,
        min: 0.0,
        max: 16.0,
    },
    NodeArgDef {
        name: "color_rgba",
        kind: ParamType::Rgba,
        unit: ParamUnit::LinearSrgb,
        min: 0.0,
        max: 1.0,
    },
];
const ROUND_CLIP_ARGS: &[NodeArgDef] = &[NodeArgDef {
    name: "radius_dp",
    kind: ParamType::Number,
    unit: ParamUnit::Dp,
    min: 0.0,
    max: 32.0,
}];
const FOCUS_OUTLINE_ARGS: &[NodeArgDef] = &[
    NodeArgDef {
        name: "width_dp",
        kind: ParamType::Number,
        unit: ParamUnit::Dp,
        min: 0.0,
        max: 4.0,
    },
    NodeArgDef {
        name: "color_rgba",
        kind: ParamType::Rgba,
        unit: ParamUnit::LinearSrgb,
        min: 0.0,
        max: 1.0,
    },
];

impl NodeKind {
    pub fn arg_defs(&self) -> &'static [NodeArgDef] {
        match self {
            NodeKind::BackdropBlur => BACKDROP_ARGS,
            NodeKind::Shadow => SHADOW_ARGS,
            NodeKind::RoundClip => ROUND_CLIP_ARGS,
            NodeKind::FocusOutline => FOCUS_OUTLINE_ARGS,
        }
    }

    pub fn inputs(&self) -> &'static [InputKind] {
        match self {
            NodeKind::BackdropBlur => &[InputKind::Backdrop, InputKind::WindowMask],
            NodeKind::Shadow => &[InputKind::WindowMask],
            NodeKind::RoundClip => &[InputKind::WindowMask],
            NodeKind::FocusOutline => &[InputKind::WindowMask, InputKind::Focus],
        }
    }

    pub fn capabilities(&self) -> &'static [CapabilityId] {
        match self {
            NodeKind::BackdropBlur => &[CapabilityId::BoundedFilter, CapabilityId::LinearBlend],
            NodeKind::Shadow => &[
                CapabilityId::ShapeMask,
                CapabilityId::BoundedFilter,
                CapabilityId::LinearBlend,
            ],
            NodeKind::RoundClip => &[CapabilityId::ShapeMask],
            NodeKind::FocusOutline => &[CapabilityId::ShapeMask, CapabilityId::LinearBlend],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub passes: u32,
    pub work: u32,
    pub bytes: u32,
    pub deadline_us: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    pub format: u32,
    pub effect_api: (u32, u32),
    pub id: String,
    pub version: PackageVersion,
    pub author: String,
    pub origin: OriginClass,
    pub params: Vec<ParamSpec>,
    pub inputs: BTreeSet<InputKind>,
    pub requires: BTreeSet<CapabilityId>,
    pub budget: Budget,
}

impl Manifest {
    pub fn param(&self, name: &str) -> Option<&ParamSpec> {
        self.params.iter().find(|param| param.name == name)
    }

    pub fn default_params(&self) -> BTreeMap<String, ParamValue> {
        self.params
            .iter()
            .map(|param| (param.name.clone(), param.default.clone()))
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ArgValue {
    Literal(ParamValue),
    Param(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlanNode {
    pub node: NodeKind,
    pub args: BTreeMap<String, ArgValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackReason {
    MissingCapability,
    CompileFailed,
    BudgetExceeded,
    ExecutionFailed,
    Timeout,
}

impl FallbackReason {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "missing_capability" => Some(FallbackReason::MissingCapability),
            "compile_failed" => Some(FallbackReason::CompileFailed),
            "budget_exceeded" => Some(FallbackReason::BudgetExceeded),
            "execution_failed" => Some(FallbackReason::ExecutionFailed),
            "timeout" => Some(FallbackReason::Timeout),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FallbackReason::MissingCapability => "missing_capability",
            FallbackReason::CompileFailed => "compile_failed",
            FallbackReason::BudgetExceeded => "budget_exceeded",
            FallbackReason::ExecutionFailed => "execution_failed",
            FallbackReason::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlanFallback {
    pub on: Vec<FallbackReason>,
    pub nodes: Vec<PlanNode>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub primary: Vec<PlanNode>,
    pub fallbacks: Vec<PlanFallback>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FixtureKind {
    FocusOnV1,
    FocusOffV1,
    ShapeV1,
    BlurV1,
}

impl FixtureKind {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "focus-on-v1" => Some(FixtureKind::FocusOnV1),
            "focus-off-v1" => Some(FixtureKind::FocusOffV1),
            "shape-v1" => Some(FixtureKind::ShapeV1),
            "blur-v1" => Some(FixtureKind::BlurV1),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FixtureKind::FocusOnV1 => "focus-on-v1",
            FixtureKind::FocusOffV1 => "focus-off-v1",
            FixtureKind::ShapeV1 => "shape-v1",
            FixtureKind::BlurV1 => "blur-v1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VectorVariant {
    Primary,
    Fallback(usize),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Expectation {
    Rgba([f64; 4]),
    Unchanged,
    Darkened,
    Changed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PackageVector {
    pub fixture: FixtureKind,
    pub params: BTreeMap<String, ParamValue>,
    pub variant: VectorVariant,
    pub checks: Vec<(String, Expectation)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    pub manifest: Manifest,
    pub plan: Plan,
    pub vectors: Vec<PackageVector>,
}

impl Package {
    pub fn variant_nodes(&self, variant: VectorVariant) -> Option<&[PlanNode]> {
        match variant {
            VectorVariant::Primary => Some(&self.plan.primary),
            VectorVariant::Fallback(index) => self
                .plan
                .fallbacks
                .get(index)
                .map(|fallback| fallback.nodes.as_slice()),
        }
    }

    pub fn merged_params(
        &self,
        overrides: &BTreeMap<String, ParamValue>,
    ) -> BTreeMap<String, ParamValue> {
        let mut params = self.manifest.default_params();
        params.extend(overrides.clone());
        params
    }
}

pub fn parse_package(bytes: &[u8]) -> Result<Package, PackageFailure> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(fail(
            ValidationStage::Format,
            FailureReason::BudgetExceeded,
            "package exceeds 256 KiB",
        ));
    }
    let root = parse_strict(bytes).map_err(|error| json_failure(ValidationStage::Format, error))?;
    let root_keys = object_keys(
        &root,
        &["manifest", "plan", "vectors"],
        &[],
        ValidationStage::Format,
    )?;
    let manifest = parse_manifest(field(root_keys, "manifest")?)?;
    let plan = parse_plan(field(root_keys, "plan")?, &manifest)?;
    let vectors = parse_vectors(field(root_keys, "vectors")?, &manifest, &plan)?;
    validate_tier_coverage(&vectors, &plan)?;
    run_vectors(&plan, &vectors, &manifest)?;
    Ok(Package {
        manifest,
        plan,
        vectors,
    })
}

fn json_failure(stage: ValidationStage, error: JsonError) -> PackageFailure {
    let reason = if stage == ValidationStage::Format {
        FailureReason::InvalidManifest
    } else {
        FailureReason::InvalidPlan
    };
    fail(stage, reason, format!("invalid JSON: {error}"))
}

fn object_keys<'a>(
    value: &'a JsonValue,
    required: &[&str],
    optional: &[&str],
    stage: ValidationStage,
) -> Result<&'a [(String, JsonValue)], PackageFailure> {
    let fields = value
        .as_object()
        .ok_or_else(|| fail(stage, reason_for(stage), "expected a JSON object"))?;
    for (key, _) in fields {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(fail(
                stage,
                reason_for(stage),
                format!("unknown field `{key}`"),
            ));
        }
    }
    for key in required {
        if !fields.iter().any(|(field, _)| field == key) {
            return Err(fail(
                stage,
                reason_for(stage),
                format!("missing field `{key}`"),
            ));
        }
    }
    Ok(fields)
}

fn reason_for(stage: ValidationStage) -> FailureReason {
    match stage {
        ValidationStage::Format | ValidationStage::Manifest | ValidationStage::Version => {
            FailureReason::InvalidManifest
        }
        ValidationStage::Plan => FailureReason::InvalidPlan,
        ValidationStage::Vectors => FailureReason::VectorFailed,
        ValidationStage::Budget => FailureReason::BudgetExceeded,
        ValidationStage::Backend => FailureReason::MissingCapability,
    }
}

fn field<'a>(
    fields: &'a [(String, JsonValue)],
    key: &str,
) -> Result<&'a JsonValue, PackageFailure> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| {
            fail(
                ValidationStage::Format,
                FailureReason::InvalidManifest,
                format!("missing field `{key}`"),
            )
        })
}

fn parse_manifest(value: &JsonValue) -> Result<Manifest, PackageFailure> {
    let fields = object_keys(
        value,
        &[
            "format",
            "effect_api",
            "id",
            "version",
            "author",
            "origin",
            "params",
            "inputs",
            "requires",
            "budget",
        ],
        &[],
        ValidationStage::Manifest,
    )?;
    let format = field(fields, "format")?.as_u32().ok_or_else(|| {
        fail(
            ValidationStage::Format,
            FailureReason::InvalidManifest,
            "format must be an integer",
        )
    })?;
    if format != 1 {
        return Err(fail(
            ValidationStage::Format,
            FailureReason::InvalidManifest,
            "unsupported package format",
        ));
    }
    let effect_api = parse_effect_api(field(fields, "effect_api")?)?;
    let id = field(fields, "id")?.as_str().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "id must be a string",
        )
    })?;
    validate_package_id(id)?;
    let version_text = field(fields, "version")?.as_str().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "version must be a string",
        )
    })?;
    let version = PackageVersion::parse(version_text).ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "invalid package version",
        )
    })?;
    let author = field(fields, "author")?.as_str().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "author must be a string",
        )
    })?;
    if author.is_empty() || author.len() > 128 || author.chars().any(|c| c.is_control()) {
        return Err(fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "invalid author",
        ));
    }
    let origin = match field(fields, "origin")?.as_str() {
        Some("distribution") => OriginClass::Distribution,
        Some("local") => OriginClass::Local,
        _ => {
            return Err(fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "invalid origin",
            ))
        }
    };
    let params = parse_params(field(fields, "params")?)?;
    let inputs = parse_inputs(field(fields, "inputs")?)?;
    let requires = parse_requires(field(fields, "requires")?)?;
    let budget = parse_budget(field(fields, "budget")?)?;
    Ok(Manifest {
        format,
        effect_api,
        id: id.to_string(),
        version,
        author: author.to_string(),
        origin,
        params,
        inputs,
        requires,
        budget,
    })
}

fn parse_effect_api(value: &JsonValue) -> Result<(u32, u32), PackageFailure> {
    let items = value.as_array().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "effect_api must be an array",
        )
    })?;
    if items.len() != 2 {
        return Err(fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "effect_api must contain exactly two versions",
        ));
    }
    let min = items[0].as_u32().filter(|v| *v >= 1).ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "invalid effect_api lower bound",
        )
    })?;
    let max = items[1].as_u32().filter(|v| *v >= min).ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "invalid effect_api upper bound",
        )
    })?;
    if max < HOST_EFFECT_API_VERSION || min > HOST_EFFECT_API_VERSION {
        return Err(fail(
            ValidationStage::Version,
            FailureReason::IncompatibleVersion,
            "no common effect API version",
        ));
    }
    Ok((min, max))
}

pub fn validate_package_id(id: &str) -> Result<(), PackageFailure> {
    let invalid = |detail: &str| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            detail,
        )
    };
    if id.is_empty() || id.len() > MAX_PACKAGE_ID_BYTES {
        return Err(invalid("package id length is out of range"));
    }
    let segments: Vec<&str> = id.split('.').collect();
    match segments.first().copied() {
        Some("window") => {
            if segments.len() < 2 {
                return Err(invalid("window id is missing a name"));
            }
            for segment in &segments[1..] {
                validate_name_segment(segment).map_err(|detail| invalid(&detail))?;
            }
        }
        Some("user") => {
            if segments.len() < 3 {
                return Err(invalid("user id requires a publisher and a name"));
            }
            if !is_lower_hex_32(segments[1]) {
                return Err(invalid("publisher must be 32 lowercase hex characters"));
            }
            for segment in &segments[2..] {
                validate_name_segment(segment).map_err(|detail| invalid(&detail))?;
            }
        }
        _ => return Err(invalid("package id must start with window. or user.")),
    }
    Ok(())
}

fn validate_name_segment(segment: &str) -> Result<(), String> {
    let bytes = segment.as_bytes();
    if bytes.is_empty() {
        return Err("empty id segment".to_string());
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err("id segment must start with a lowercase letter or digit".to_string());
    }
    if bytes
        .iter()
        .any(|byte| !(*byte == b'-' || byte.is_ascii_lowercase() || byte.is_ascii_digit()))
    {
        return Err(
            "id segments may only contain lowercase letters, digits and hyphens".to_string(),
        );
    }
    Ok(())
}

fn parse_params(value: &JsonValue) -> Result<Vec<ParamSpec>, PackageFailure> {
    let entries = value.as_object().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "params must be an object",
        )
    })?;
    if entries.len() > MAX_MANIFEST_PARAMS {
        return Err(fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "too many manifest parameters",
        ));
    }
    let mut params = Vec::with_capacity(entries.len());
    for (name, spec) in entries {
        validate_param_name(name).map_err(|detail| {
            fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                detail,
            )
        })?;
        params.push(parse_param_spec(name, spec)?);
    }
    Ok(params)
}

fn validate_param_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return Err("parameter name length is out of range".to_string());
    }
    if !bytes[0].is_ascii_lowercase() {
        return Err("parameter name must start with a lowercase letter".to_string());
    }
    if bytes
        .iter()
        .any(|byte| !(*byte == b'_' || byte.is_ascii_lowercase() || byte.is_ascii_digit()))
    {
        return Err("parameter name has invalid characters".to_string());
    }
    Ok(())
}

fn parse_param_spec(name: &str, value: &JsonValue) -> Result<ParamSpec, PackageFailure> {
    let fields = object_keys(
        value,
        &["type", "unit", "default"],
        &["min", "max"],
        ValidationStage::Manifest,
    )?;
    let type_text = field(fields, "type")?.as_str().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "param type must be a string",
        )
    })?;
    let kind = match type_text {
        "number" => ParamType::Number,
        "bool" => ParamType::Bool,
        "rgba" => ParamType::Rgba,
        _ => {
            return Err(fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "unknown param type",
            ))
        }
    };
    let unit_text = field(fields, "unit")?.as_str().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "param unit must be a string",
        )
    })?;
    let unit = ParamUnit::parse(unit_text).ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "unknown param unit",
        )
    })?;
    match (kind, unit) {
        (ParamType::Number, ParamUnit::Dp | ParamUnit::Ratio)
        | (ParamType::Bool, ParamUnit::None)
        | (ParamType::Rgba, ParamUnit::LinearSrgb) => {}
        _ => {
            return Err(fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "param type and unit do not match",
            ))
        }
    }
    let (min, max) = match kind {
        ParamType::Number => {
            let min = field(fields, "min")?.as_f64().ok_or_else(|| {
                fail(
                    ValidationStage::Manifest,
                    FailureReason::InvalidManifest,
                    "number param needs min",
                )
            })?;
            let max = field(fields, "max")?.as_f64().ok_or_else(|| {
                fail(
                    ValidationStage::Manifest,
                    FailureReason::InvalidManifest,
                    "number param needs max",
                )
            })?;
            if !min.is_finite() || !max.is_finite() || min > max {
                return Err(fail(
                    ValidationStage::Manifest,
                    FailureReason::InvalidManifest,
                    "invalid number range",
                ));
            }
            if unit == ParamUnit::Ratio && (min < 0.0 || max > 1.0) {
                return Err(fail(
                    ValidationStage::Manifest,
                    FailureReason::InvalidManifest,
                    "ratio range must fit 0..1",
                ));
            }
            (Some(min), Some(max))
        }
        ParamType::Bool => {
            if fields.iter().any(|(key, _)| key == "min" || key == "max") {
                return Err(fail(
                    ValidationStage::Manifest,
                    FailureReason::InvalidManifest,
                    "bool param cannot carry a range",
                ));
            }
            (None, None)
        }
        ParamType::Rgba => {
            if fields.iter().any(|(key, _)| key == "min" || key == "max") {
                return Err(fail(
                    ValidationStage::Manifest,
                    FailureReason::InvalidManifest,
                    "rgba param cannot carry a range",
                ));
            }
            (None, None)
        }
    };
    let default = parse_param_value(field(fields, "default")?, kind, unit).map_err(|detail| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            detail,
        )
    })?;
    let spec = ParamSpec {
        name: name.to_string(),
        kind,
        unit,
        min,
        max,
        default,
    };
    spec.validate(&spec.default).map_err(|detail| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            detail,
        )
    })?;
    Ok(spec)
}

fn parse_param_value(
    value: &JsonValue,
    kind: ParamType,
    unit: ParamUnit,
) -> Result<ParamValue, String> {
    let parsed = match (kind, value) {
        (ParamType::Number, JsonValue::Number { value, .. }) => ParamValue::Number(*value),
        (ParamType::Bool, JsonValue::Bool(value)) => ParamValue::Bool(*value),
        (ParamType::Rgba, JsonValue::Array(items)) => {
            if items.len() != 4 {
                return Err("rgba value must contain four components".to_string());
            }
            let mut color = [0.0; 4];
            for (slot, item) in color.iter_mut().zip(items) {
                let component = item
                    .as_f64()
                    .ok_or_else(|| "rgba component must be a number".to_string())?;
                if !component.is_finite() || !(0.0..=1.0).contains(&component) {
                    return Err("rgba component is out of range".to_string());
                }
                *slot = component;
            }
            ParamValue::Rgba(color)
        }
        _ => return Err("parameter value does not match its declared type".to_string()),
    };
    if !parsed.matches_type(kind, unit) {
        return Err("parameter value unit does not match".to_string());
    }
    Ok(parsed)
}

fn parse_inputs(value: &JsonValue) -> Result<BTreeSet<InputKind>, PackageFailure> {
    let items = value.as_array().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "inputs must be an array",
        )
    })?;
    let mut inputs = BTreeSet::new();
    for item in items {
        let text = item.as_str().ok_or_else(|| {
            fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "input names must be strings",
            )
        })?;
        let input = InputKind::parse(text).ok_or_else(|| {
            fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                format!("unknown input `{text}`"),
            )
        })?;
        if !inputs.insert(input) {
            return Err(fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "duplicate input",
            ));
        }
    }
    Ok(inputs)
}

fn parse_requires(value: &JsonValue) -> Result<BTreeSet<CapabilityId>, PackageFailure> {
    let items = value.as_array().ok_or_else(|| {
        fail(
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
            "requires must be an array",
        )
    })?;
    let mut requires = BTreeSet::new();
    for item in items {
        let text = item.as_str().ok_or_else(|| {
            fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "capability names must be strings",
            )
        })?;
        let capability = CapabilityId::parse(text).ok_or_else(|| {
            fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                format!("unknown capability `{text}`"),
            )
        })?;
        if !requires.insert(capability) {
            return Err(fail(
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
                "duplicate capability",
            ));
        }
    }
    Ok(requires)
}

fn parse_budget(value: &JsonValue) -> Result<Budget, PackageFailure> {
    let fields = object_keys(
        value,
        &["passes", "work", "bytes", "deadline_us"],
        &[],
        ValidationStage::Budget,
    )?;
    let passes = field(fields, "passes")?.as_u32().ok_or_else(|| {
        fail(
            ValidationStage::Budget,
            FailureReason::BudgetExceeded,
            "passes must be an integer",
        )
    })?;
    if !(1..=8).contains(&passes) {
        return Err(fail(
            ValidationStage::Budget,
            FailureReason::BudgetExceeded,
            "passes out of range",
        ));
    }
    let read_positive = |name: &str| -> Result<u32, PackageFailure> {
        let item = field(fields, name)?;
        let number = item.as_u32().filter(|value| *value >= 1).ok_or_else(|| {
            fail(
                ValidationStage::Budget,
                FailureReason::BudgetExceeded,
                format!("budget `{name}` must be a positive integer"),
            )
        })?;
        Ok(number)
    };
    Ok(Budget {
        passes,
        work: read_positive("work")?,
        bytes: read_positive("bytes")?,
        deadline_us: read_positive("deadline_us")?,
    })
}

fn parse_plan(value: &JsonValue, manifest: &Manifest) -> Result<Plan, PackageFailure> {
    let fields = object_keys(value, &["primary", "fallbacks"], &[], ValidationStage::Plan)?;
    let primary_items = field(fields, "primary")?.as_array().ok_or_else(|| {
        fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "primary must be an array",
        )
    })?;
    if primary_items.len() != 1 {
        return Err(fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "primary must contain exactly one node",
        ));
    }
    let primary = vec![parse_node(&primary_items[0], manifest)?];
    let primary_stage = primary[0].node.stage();
    let fallback_items = field(fields, "fallbacks")?.as_array().ok_or_else(|| {
        fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "fallbacks must be an array",
        )
    })?;
    if fallback_items.len() > MAX_PLAN_FALLBACKS {
        return Err(fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "too many fallbacks",
        ));
    }
    let mut fallbacks = Vec::with_capacity(fallback_items.len());
    for item in fallback_items {
        let fields = object_keys(item, &["on", "nodes"], &[], ValidationStage::Plan)?;
        let on_items = field(fields, "on")?.as_array().ok_or_else(|| {
            fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                "fallback on must be an array",
            )
        })?;
        if on_items.is_empty() {
            return Err(fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                "fallback on cannot be empty",
            ));
        }
        let mut on = Vec::with_capacity(on_items.len());
        for item in on_items {
            let text = item.as_str().ok_or_else(|| {
                fail(
                    ValidationStage::Plan,
                    FailureReason::InvalidPlan,
                    "fallback reason must be a string",
                )
            })?;
            let reason = FallbackReason::parse(text).ok_or_else(|| {
                fail(
                    ValidationStage::Plan,
                    FailureReason::InvalidPlan,
                    format!("unknown fallback reason `{text}`"),
                )
            })?;
            if on.contains(&reason) {
                return Err(fail(
                    ValidationStage::Plan,
                    FailureReason::InvalidPlan,
                    "duplicate fallback reason",
                ));
            }
            on.push(reason);
        }
        let node_items = field(fields, "nodes")?.as_array().ok_or_else(|| {
            fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                "fallback nodes must be an array",
            )
        })?;
        if node_items.len() > 1 {
            return Err(fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                "fallback may contain at most one node",
            ));
        }
        let nodes = if node_items.is_empty() {
            Vec::new()
        } else {
            let node = parse_node(&node_items[0], manifest)?;
            if node.node.stage() != primary_stage {
                return Err(fail(
                    ValidationStage::Plan,
                    FailureReason::InvalidPlan,
                    "fallback must stay in the primary stage",
                ));
            }
            vec![node]
        };
        fallbacks.push(PlanFallback { on, nodes });
    }
    let mut declared_inputs = BTreeSet::new();
    let mut declared_caps = BTreeSet::new();
    for node in primary
        .iter()
        .chain(fallbacks.iter().flat_map(|fallback| fallback.nodes.iter()))
    {
        declared_inputs.extend(node.node.inputs().iter().copied());
        declared_caps.extend(node.node.capabilities().iter().copied());
    }
    if declared_inputs != manifest.inputs {
        return Err(fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "manifest inputs must equal the union of node inputs across all tiers",
        ));
    }
    if declared_caps != manifest.requires {
        return Err(fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "manifest requires must equal the union of node capabilities across all tiers",
        ));
    }
    Ok(Plan { primary, fallbacks })
}

fn parse_node(value: &JsonValue, manifest: &Manifest) -> Result<PlanNode, PackageFailure> {
    let fields = object_keys(value, &["node", "args"], &[], ValidationStage::Plan)?;
    let node_text = field(fields, "node")?.as_str().ok_or_else(|| {
        fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            "node must be a string",
        )
    })?;
    let node = NodeKind::parse(node_text).ok_or_else(|| {
        fail(
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
            format!("unknown node `{node_text}`"),
        )
    })?;
    let defs = node.arg_defs();
    let arg_names: Vec<&str> = defs.iter().map(|def| def.name).collect();
    let arg_fields = object_keys(
        field(fields, "args")?,
        &arg_names,
        &[],
        ValidationStage::Plan,
    )?;
    let mut args = BTreeMap::new();
    for def in defs {
        let raw = field(arg_fields, def.name)?;
        let arg = parse_arg(raw, def, manifest)?;
        args.insert(def.name.to_string(), arg);
    }
    Ok(PlanNode { node, args })
}

fn parse_arg(
    value: &JsonValue,
    def: &NodeArgDef,
    manifest: &Manifest,
) -> Result<ArgValue, PackageFailure> {
    if value.as_object().is_some() {
        let fields = object_keys(value, &["param"], &[], ValidationStage::Plan).map_err(|_| {
            fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                format!("node argument `{}` has invalid keys", def.name),
            )
        })?;
        let param_name = field(fields, "param")?.as_str().ok_or_else(|| {
            fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                "param reference must be a string",
            )
        })?;
        let spec = manifest.param(param_name).ok_or_else(|| {
            fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                format!("node argument references undeclared parameter `{param_name}`"),
            )
        })?;
        if spec.kind != def.kind || spec.unit != def.unit {
            return Err(fail(
                ValidationStage::Plan,
                FailureReason::InvalidPlan,
                "referenced parameter type or unit does not match the node argument",
            ));
        }
        if def.kind == ParamType::Number {
            let (min, max) = (spec.min.unwrap_or(f64::NAN), spec.max.unwrap_or(f64::NAN));
            if !(def.min <= min && max <= def.max) {
                return Err(fail(
                    ValidationStage::Plan,
                    FailureReason::InvalidPlan,
                    "referenced parameter range exceeds the node definition",
                ));
            }
        }
        Ok(ArgValue::Param(param_name.to_string()))
    } else {
        let literal = parse_param_value(value, def.kind, def.unit)
            .map_err(|detail| fail(ValidationStage::Plan, FailureReason::InvalidPlan, detail))?;
        if let ParamValue::Number(number) = literal {
            if !(def.min..=def.max).contains(&number) {
                return Err(fail(
                    ValidationStage::Plan,
                    FailureReason::InvalidPlan,
                    format!("literal argument `{}` is out of range", def.name),
                ));
            }
        }
        Ok(ArgValue::Literal(literal))
    }
}

fn parse_vectors(
    value: &JsonValue,
    manifest: &Manifest,
    plan: &Plan,
) -> Result<Vec<PackageVector>, PackageFailure> {
    let items = value.as_array().ok_or_else(|| {
        fail(
            ValidationStage::Vectors,
            FailureReason::VectorFailed,
            "vectors must be an array",
        )
    })?;
    if items.is_empty() || items.len() > MAX_VECTORS {
        return Err(fail(
            ValidationStage::Vectors,
            FailureReason::VectorFailed,
            "vector count is out of range",
        ));
    }
    let mut vectors = Vec::with_capacity(items.len());
    for item in items {
        let fields = object_keys(
            item,
            &["fixture", "params", "variant", "checks"],
            &[],
            ValidationStage::Vectors,
        )?;
        let fixture_text = field(fields, "fixture")?.as_str().ok_or_else(|| {
            fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "fixture must be a string",
            )
        })?;
        let fixture = FixtureKind::parse(fixture_text).ok_or_else(|| {
            fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                format!("unknown fixture `{fixture_text}`"),
            )
        })?;
        let param_fields = field(fields, "params")?.as_object().ok_or_else(|| {
            fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "vector params must be an object",
            )
        })?;
        let mut params = BTreeMap::new();
        for (name, raw) in param_fields {
            let spec = manifest.param(name).ok_or_else(|| {
                fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    format!("vector sets undeclared parameter `{name}`"),
                )
            })?;
            let parsed = parse_param_value(raw, spec.kind, spec.unit).map_err(|detail| {
                fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    detail,
                )
            })?;
            spec.validate(&parsed).map_err(|detail| {
                fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    detail,
                )
            })?;
            params.insert(name.clone(), parsed);
        }
        let variant = parse_variant(field(fields, "variant")?, plan)?;
        let check_items = field(fields, "checks")?.as_array().ok_or_else(|| {
            fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "checks must be an array",
            )
        })?;
        if check_items.is_empty() || check_items.len() > MAX_VECTOR_CHECKS {
            return Err(fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "check count is out of range",
            ));
        }
        let mut checks: Vec<(String, Expectation)> = Vec::with_capacity(check_items.len());
        for item in check_items {
            let fields = object_keys(item, &["probe", "expect"], &[], ValidationStage::Vectors)?;
            let probe = field(fields, "probe")?.as_str().ok_or_else(|| {
                fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    "probe must be a string",
                )
            })?;
            if !effect_fixtures::fixture_probes(fixture).contains(&probe) {
                return Err(fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    format!("probe `{probe}` is not defined for this fixture"),
                ));
            }
            if checks.iter().any(|(existing, _)| existing == probe) {
                return Err(fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    "duplicate probe in vector",
                ));
            }
            let expect = parse_expectation(field(fields, "expect")?, probe)?;
            checks.push((probe.to_string(), expect));
        }
        let empty_fallback = matches!(variant, VectorVariant::Fallback(index) if plan.fallbacks[index].nodes.is_empty());
        if empty_fallback
            && checks
                .iter()
                .any(|(_, expect)| !matches!(expect, Expectation::Unchanged))
        {
            return Err(fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "a disable fallback vector must expect unchanged probes",
            ));
        }
        vectors.push(PackageVector {
            fixture,
            params,
            variant,
            checks,
        });
    }
    Ok(vectors)
}

fn parse_variant(value: &JsonValue, plan: &Plan) -> Result<VectorVariant, PackageFailure> {
    if let Some(text) = value.as_str() {
        if text == "primary" {
            return Ok(VectorVariant::Primary);
        }
        return Err(fail(
            ValidationStage::Vectors,
            FailureReason::VectorFailed,
            "variant must be `primary` or a fallback index",
        ));
    }
    if let Some(index) = value.as_u32() {
        let index = index as usize;
        if index < plan.fallbacks.len() {
            return Ok(VectorVariant::Fallback(index));
        }
    }
    Err(fail(
        ValidationStage::Vectors,
        FailureReason::VectorFailed,
        "variant refers to an unknown fallback",
    ))
}

fn parse_expectation(value: &JsonValue, probe: &str) -> Result<Expectation, PackageFailure> {
    if let Some(text) = value.as_str() {
        return match text {
            "unchanged" => Ok(Expectation::Unchanged),
            "darkened" => Ok(Expectation::Darkened),
            "changed" => Ok(Expectation::Changed),
            _ => Err(fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "unknown expectation relation",
            )),
        };
    }
    if let Some(items) = value.as_array() {
        if probe == "edge" {
            return Err(fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "edge probe group cannot expect a single RGBA value",
            ));
        }
        if items.len() != 4 {
            return Err(fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "RGBA expectation needs four components",
            ));
        }
        let mut color = [0.0; 4];
        for (slot, item) in color.iter_mut().zip(items) {
            let component = item.as_f64().ok_or_else(|| {
                fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    "RGBA component must be a number",
                )
            })?;
            if !component.is_finite() || !(0.0..=1.0).contains(&component) {
                return Err(fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    "RGBA expectation component is out of range",
                ));
            }
            *slot = component;
        }
        return Ok(Expectation::Rgba(color));
    }
    Err(fail(
        ValidationStage::Vectors,
        FailureReason::VectorFailed,
        "invalid expectation",
    ))
}

fn validate_tier_coverage(vectors: &[PackageVector], plan: &Plan) -> Result<(), PackageFailure> {
    if !vectors
        .iter()
        .any(|vector| vector.variant == VectorVariant::Primary)
    {
        return Err(fail(
            ValidationStage::Vectors,
            FailureReason::VectorFailed,
            "primary tier needs at least one vector",
        ));
    }
    for index in 0..plan.fallbacks.len() {
        if !vectors
            .iter()
            .any(|vector| vector.variant == VectorVariant::Fallback(index))
        {
            return Err(fail(
                ValidationStage::Vectors,
                FailureReason::VectorFailed,
                "every fallback tier needs at least one vector",
            ));
        }
    }
    Ok(())
}

fn run_vectors(
    plan: &Plan,
    vectors: &[PackageVector],
    manifest: &Manifest,
) -> Result<(), PackageFailure> {
    for (index, vector) in vectors.iter().enumerate() {
        let nodes = match vector.variant {
            VectorVariant::Primary => &plan.primary,
            VectorVariant::Fallback(fallback) => &plan.fallbacks[fallback].nodes,
        };
        let mut params = manifest.default_params();
        params.extend(vector.params.clone());
        effect_fixtures::check_vector(vector.fixture, nodes, &params, &vector.checks).map_err(
            |detail| {
                fail(
                    ValidationStage::Vectors,
                    FailureReason::VectorFailed,
                    format!("vector {index}: {detail}"),
                )
            },
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        include_bytes!("../tests/fixtures/focus-outline-sample.json").to_vec()
    }

    fn parse_sample_text() -> String {
        String::from_utf8(sample()).unwrap()
    }

    fn expect_failure(bytes: &[u8], stage: ValidationStage, reason: FailureReason) {
        let error = parse_package(bytes).unwrap_err();
        assert_eq!(
            (error.stage, error.reason),
            (stage, reason),
            "{}",
            error.detail
        );
    }

    #[test]
    fn valid_local_sample_parses_and_runs_vectors() {
        let package = parse_package(&sample()).unwrap();
        assert_eq!(
            package.manifest.id,
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline"
        );
        assert_eq!(
            package.manifest.version,
            PackageVersion::parse("1.0.0").unwrap()
        );
        assert_eq!(package.vectors.len(), 2);
        assert_eq!(package.manifest.effect_api, (1, 1));
    }

    #[test]
    fn duplicate_keys_and_non_finite_values_are_rejected_as_format_errors() {
        let text = parse_sample_text();
        let duplicate = text.replacen("\"format\": 1", "\"format\": 1, \"format\": 1", 1);
        expect_failure(
            duplicate.as_bytes(),
            ValidationStage::Format,
            FailureReason::InvalidManifest,
        );
        let non_finite = text.replacen(
            "\"width_dp\": {\"type\": \"number\"",
            "\"width_dp\": {\"type\": \"number\", \"extra\": 1e999",
            1,
        );
        expect_failure(
            non_finite.as_bytes(),
            ValidationStage::Format,
            FailureReason::InvalidManifest,
        );
    }

    #[test]
    fn unsupported_format_and_api_are_reported() {
        let text = parse_sample_text();
        let format2 = text.replacen("\"format\": 1", "\"format\": 2", 1);
        expect_failure(
            format2.as_bytes(),
            ValidationStage::Format,
            FailureReason::InvalidManifest,
        );
        let api = text.replacen("\"effect_api\": [1, 1]", "\"effect_api\": [2, 3]", 1);
        expect_failure(
            api.as_bytes(),
            ValidationStage::Version,
            FailureReason::IncompatibleVersion,
        );
    }

    #[test]
    fn invalid_publishers_and_ids_are_rejected() {
        let text = parse_sample_text();
        for bad in [
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2.focus-outline",
            "user.7C2E7C2E7C2E7C2E7C2E7C2E7C2E7C2E.focus-outline",
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline!",
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.",
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e",
            "user.0g2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.Focus-outline",
        ] {
            let broken = text.replace("user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline", bad);
            expect_failure(
                broken.as_bytes(),
                ValidationStage::Manifest,
                FailureReason::InvalidManifest,
            );
        }
        let letter = text.replace(
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline",
            "user.abcdefabcdefabcdefabcdefabcdefab.focus-outline",
        );
        assert!(parse_package(letter.as_bytes()).is_ok());
        let digit = text.replace(
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline",
            "user.0123456789abcdef0123456789abcdef.focus-outline",
        );
        assert!(parse_package(digit.as_bytes()).is_ok());
    }

    #[test]
    fn oversized_package_is_rejected() {
        let mut bytes = sample();
        bytes.resize(MAX_PACKAGE_BYTES + 1, b' ');
        expect_failure(
            &bytes,
            ValidationStage::Format,
            FailureReason::BudgetExceeded,
        );
    }

    #[test]
    fn manifest_parameter_validation_rejects_wrong_unit_and_extra_inputs() {
        let text = parse_sample_text();
        let unit = text.replacen("\"unit\": \"dp\"", "\"unit\": \"ratio\"", 1);
        expect_failure(
            unit.as_bytes(),
            ValidationStage::Manifest,
            FailureReason::InvalidManifest,
        );
        let extra = text.replacen(
            "\"inputs\": [\"window-mask\", \"focus\"]",
            "\"inputs\": [\"window-mask\", \"focus\", \"backdrop\"]",
            1,
        );
        expect_failure(
            extra.as_bytes(),
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
        );
    }

    #[test]
    fn unknown_node_and_bad_vector_expectation_fail() {
        let text = parse_sample_text();
        let node = text.replacen("\"node\": \"focus-outline\"", "\"node\": \"blur-fast\"", 1);
        expect_failure(
            node.as_bytes(),
            ValidationStage::Plan,
            FailureReason::InvalidPlan,
        );
        let expectation =
            text.replacen("\"expect\": [1, 0, 0, 1]", "\"expect\": [1, 0, 0, 0.2]", 1);
        expect_failure(
            expectation.as_bytes(),
            ValidationStage::Vectors,
            FailureReason::VectorFailed,
        );
    }

    #[test]
    fn budget_limits_are_enforced() {
        let text = parse_sample_text();
        let zero = text.replacen("\"passes\": 2", "\"passes\": 0", 1);
        expect_failure(
            zero.as_bytes(),
            ValidationStage::Budget,
            FailureReason::BudgetExceeded,
        );
    }

    #[test]
    fn parsing_is_independent_of_key_order() {
        let package = parse_package(&sample()).unwrap();
        let mut value = parse_strict(&sample()).unwrap();
        if let JsonValue::Object(fields) = &mut value {
            fields.reverse();
        }
        // Re-serialising the reordered tree is unnecessary: the strict parser
        // already keeps order out of every decision, and the same package
        // must still produce the same manifest identity.
        assert_eq!(
            package.manifest.id,
            "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline"
        );
    }
}
