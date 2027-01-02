//! Effect catalog, built-in effect semantics and per-item receipts (C-R10-E / C-R10-P5).
//!
//! The catalog only describes effects the host may request. Membership or a
//! validation receipt never grants pixel access: every frame still checks the
//! current domain target, authorization, budget, rule revision and capability
//! generation before any pixel is produced.

use std::collections::{BTreeMap, BTreeSet};

use crate::effect_package::{
    ArgValue, Budget, CapabilityId, EffectStage, FallbackReason, InputKind, NodeKind, Package,
    PackageDigest, PackageVersion, ParamSpec, ParamType, ParamUnit, ParamValue, Plan, PlanFallback,
    PlanNode,
};
use crate::generation::HostGeneration;
use crate::render_projection::BackendFamily;

pub const BUILTIN_VERSION: PackageVersion = PackageVersion {
    major: 1,
    minor: 0,
    patch: 0,
};

pub const ROUNDED_CORNERS_ID: &str = "window.rounded-corners";
pub const SHADOW_ID: &str = "window.shadow";
pub const BACKDROP_BLUR_ID: &str = "window.backdrop-blur";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogOrigin {
    Builtin,
    ApprovedTest,
    Distribution {
        publisher: String,
        digest: PackageDigest,
    },
    Local {
        publisher: String,
        digest: PackageDigest,
    },
}

impl CatalogOrigin {
    pub fn is_builtin(&self) -> bool {
        matches!(self, CatalogOrigin::Builtin)
    }

    pub fn is_ordinary_installable(&self) -> bool {
        matches!(
            self,
            CatalogOrigin::Builtin
                | CatalogOrigin::Distribution { .. }
                | CatalogOrigin::Local { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EffectDefinition {
    pub id: String,
    pub version: PackageVersion,
    pub origin: CatalogOrigin,
    pub effect_api: (u32, u32),
    pub params: Vec<ParamSpec>,
    pub inputs: BTreeSet<InputKind>,
    pub capabilities: BTreeSet<CapabilityId>,
    pub stage: EffectStage,
    pub cost_limit: Budget,
    pub plan: Plan,
    pub enabled_by_default: bool,
}

impl EffectDefinition {
    pub fn param(&self, name: &str) -> Option<&ParamSpec> {
        self.params.iter().find(|param| param.name == name)
    }

    pub fn default_params(&self) -> BTreeMap<String, ParamValue> {
        self.params
            .iter()
            .map(|param| (param.name.clone(), param.default.clone()))
            .collect()
    }

    pub fn compatible_with(&self, host_api: (u32, u32)) -> bool {
        self.effect_api.0 == host_api.0 && self.effect_api.1 <= host_api.1
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogError {
    DuplicateEntry(String),
    InvalidId(String),
    IncompatibleVersion(u32, u32),
    UnknownParameter(String),
    InvalidParameter(String),
    UnknownCapability(String),
    UnknownInput(String),
    MissingRequiredNode(String),
    InvalidPlan(String),
    BudgetExceeded,
    OriginNotInstallable(String),
    OriginMismatch,
}

pub struct EffectCatalog {
    capability_generation: u64,
    revision: u64,
    entries: BTreeMap<(String, PackageVersion), EffectDefinition>,
}

impl Default for EffectCatalog {
    fn default() -> Self {
        Self::new()
    }
}

impl EffectCatalog {
    pub fn new() -> Self {
        let mut catalog = Self {
            capability_generation: 1,
            revision: 1,
            entries: BTreeMap::new(),
        };
        catalog
            .register_definition(builtin_rounded_corners())
            .expect("built-in rounded corners is valid");
        catalog
            .register_definition(builtin_shadow())
            .expect("built-in shadow is valid");
        catalog
            .register_definition(builtin_backdrop_blur())
            .expect("built-in backdrop blur is valid");
        catalog
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn capability_generation(&self) -> u64 {
        self.capability_generation
    }

    pub fn lookup(&self, id: &str, version: PackageVersion) -> Option<&EffectDefinition> {
        self.entries.get(&(id.to_string(), version))
    }

    pub fn visible_entries(&self) -> Vec<&EffectDefinition> {
        self.entries
            .values()
            .filter(|entry| entry.origin.is_ordinary_installable())
            .collect()
    }

    pub fn register_definition(
        &mut self,
        definition: EffectDefinition,
    ) -> Result<(), CatalogError> {
        validate_definition(&definition)?;
        let key = (definition.id.clone(), definition.version);
        if self.entries.contains_key(&key) {
            return Err(CatalogError::DuplicateEntry(definition.id));
        }
        self.entries.insert(key, definition);
        self.revision += 1;
        Ok(())
    }

    /// Approved test definitions are kept out of the ordinary user-installable
    /// catalog; only their identity is visible to the host's test path.
    pub fn register_test_definition(
        &mut self,
        mut definition: EffectDefinition,
    ) -> Result<(), CatalogError> {
        if !definition.id.starts_with("user.") {
            return Err(CatalogError::InvalidId(definition.id));
        }
        definition.origin = CatalogOrigin::ApprovedTest;
        self.register_definition(definition)
    }

    pub fn register_package(
        &mut self,
        package: &Package,
        origin: CatalogOrigin,
        digest: PackageDigest,
    ) -> Result<(), CatalogError> {
        let expected_class = match &origin {
            CatalogOrigin::Distribution { .. } => crate::effect_package::OriginClass::Distribution,
            CatalogOrigin::Local { .. } => crate::effect_package::OriginClass::Local,
            _ => {
                return Err(CatalogError::OriginNotInstallable(
                    package.manifest.id.clone(),
                ))
            }
        };
        if package.manifest.origin != expected_class {
            return Err(CatalogError::OriginMismatch);
        }
        let origin = match origin {
            CatalogOrigin::Distribution { publisher, .. } => {
                CatalogOrigin::Distribution { publisher, digest }
            }
            CatalogOrigin::Local { publisher, .. } => CatalogOrigin::Local { publisher, digest },
            _ => unreachable!("checked above"),
        };
        let capabilities: BTreeSet<CapabilityId> = package
            .plan
            .primary
            .iter()
            .flat_map(|node| node.node.capabilities().iter().copied())
            .collect();
        let stage = package
            .plan
            .primary
            .first()
            .map(|node| node.node.stage())
            .ok_or_else(|| CatalogError::InvalidPlan("empty primary tier".to_string()))?;
        let definition = EffectDefinition {
            id: package.manifest.id.clone(),
            version: package.manifest.version,
            origin,
            effect_api: package.manifest.effect_api,
            params: package.manifest.params.clone(),
            inputs: package.manifest.inputs.clone(),
            capabilities,
            stage,
            cost_limit: package.manifest.budget,
            plan: package.plan.clone(),
            enabled_by_default: false,
        };
        self.register_definition(definition)
    }

    /// Publish a new capability generation: earlier receipts are invalidated and
    /// retained intents are recomputed against this catalog revision.
    pub fn set_capability_generation(&mut self, generation: u64) -> u64 {
        self.capability_generation = generation;
        self.revision += 1;
        self.revision
    }

    pub fn withdraw(&mut self, id: &str, version: PackageVersion) -> Option<EffectDefinition> {
        let removed = self.entries.remove(&(id.to_string(), version));
        if removed.is_some() {
            self.revision += 1;
        }
        removed
    }
}

fn number_param(name: &str, unit: ParamUnit, min: f64, max: f64, default: f64) -> ParamSpec {
    ParamSpec {
        name: name.to_string(),
        kind: ParamType::Number,
        unit,
        min: Some(min),
        max: Some(max),
        default: ParamValue::Number(default),
    }
}

fn rgba_param(name: &str, default: [f64; 4]) -> ParamSpec {
    ParamSpec {
        name: name.to_string(),
        kind: ParamType::Rgba,
        unit: ParamUnit::LinearSrgb,
        min: None,
        max: None,
        default: ParamValue::Rgba(default),
    }
}

fn node_plan(node: NodeKind, params: &[&str]) -> Plan {
    let arg_defs = node.arg_defs();
    let args = params
        .iter()
        .map(|name| {
            assert!(
                arg_defs.iter().any(|def| def.name == *name),
                "built-in node argument must exist"
            );
            ((*name).to_string(), ArgValue::Param((*name).to_string()))
        })
        .collect();
    Plan {
        primary: vec![PlanNode { node, args }],
        fallbacks: Vec::new(),
    }
}

fn builtin_budget() -> Budget {
    Budget {
        passes: 2,
        work: 200_000,
        bytes: 8 * 1024 * 1024,
        deadline_us: 4_000,
    }
}

pub fn builtin_rounded_corners() -> EffectDefinition {
    EffectDefinition {
        id: ROUNDED_CORNERS_ID.to_string(),
        version: BUILTIN_VERSION,
        origin: CatalogOrigin::Builtin,
        effect_api: (1, 1),
        params: vec![number_param("radius_dp", ParamUnit::Dp, 0.0, 32.0, 0.0)],
        inputs: [InputKind::WindowMask].into_iter().collect(),
        capabilities: [CapabilityId::ShapeMask].into_iter().collect(),
        stage: EffectStage::RoundClip,
        cost_limit: builtin_budget(),
        plan: node_plan(NodeKind::RoundClip, &["radius_dp"]),
        enabled_by_default: true,
    }
}

pub fn builtin_shadow() -> EffectDefinition {
    EffectDefinition {
        id: SHADOW_ID.to_string(),
        version: BUILTIN_VERSION,
        origin: CatalogOrigin::Builtin,
        effect_api: (1, 1),
        params: vec![
            number_param("blur_radius_dp", ParamUnit::Dp, 0.0, 64.0, 0.0),
            number_param("offset_x_dp", ParamUnit::Dp, -32.0, 32.0, 0.0),
            number_param("offset_y_dp", ParamUnit::Dp, -32.0, 32.0, 0.0),
            number_param("spread_dp", ParamUnit::Dp, 0.0, 16.0, 0.0),
            rgba_param("color_rgba", [0.0, 0.0, 0.0, 0.0]),
        ],
        inputs: [InputKind::WindowMask].into_iter().collect(),
        capabilities: [
            CapabilityId::ShapeMask,
            CapabilityId::BoundedFilter,
            CapabilityId::LinearBlend,
        ]
        .into_iter()
        .collect(),
        stage: EffectStage::Shadow,
        cost_limit: builtin_budget(),
        plan: node_plan(
            NodeKind::Shadow,
            &[
                "blur_radius_dp",
                "offset_x_dp",
                "offset_y_dp",
                "spread_dp",
                "color_rgba",
            ],
        ),
        // Shadows are opt-in: default parameters draw nothing.
        enabled_by_default: false,
    }
}

pub fn builtin_backdrop_blur() -> EffectDefinition {
    EffectDefinition {
        id: BACKDROP_BLUR_ID.to_string(),
        version: BUILTIN_VERSION,
        origin: CatalogOrigin::Builtin,
        effect_api: (1, 1),
        params: vec![
            number_param("radius_dp", ParamUnit::Dp, 0.0, 48.0, 0.0),
            number_param("intensity", ParamUnit::Ratio, 0.0, 1.0, 0.0),
        ],
        inputs: [InputKind::Backdrop, InputKind::WindowMask]
            .into_iter()
            .collect(),
        capabilities: [CapabilityId::BoundedFilter, CapabilityId::LinearBlend]
            .into_iter()
            .collect(),
        stage: EffectStage::BackdropBlur,
        cost_limit: builtin_budget(),
        plan: node_plan(NodeKind::BackdropBlur, &["radius_dp", "intensity"]),
        enabled_by_default: false,
    }
}

pub fn validated_definition(
    mut definition: EffectDefinition,
) -> Result<EffectDefinition, CatalogError> {
    validate_definition(&definition)?;
    definition.params.shrink_to_fit();
    Ok(definition)
}

pub fn validate_definition(definition: &EffectDefinition) -> Result<(), CatalogError> {
    if definition.id.is_empty()
        || definition.id.len() > 128
        || definition.id.contains(char::is_whitespace)
    {
        return Err(CatalogError::InvalidId(definition.id.clone()));
    }
    if definition.effect_api.0 != 1 || definition.effect_api.1 == 0 {
        return Err(CatalogError::IncompatibleVersion(
            definition.effect_api.0,
            definition.effect_api.1,
        ));
    }
    if definition.params.len() > 16 {
        return Err(CatalogError::InvalidParameter(
            "too many parameters".to_string(),
        ));
    }
    let mut names = BTreeSet::new();
    for param in &definition.params {
        if !names.insert(param.name.clone()) {
            return Err(CatalogError::InvalidParameter(format!(
                "duplicate parameter `{}`",
                param.name
            )));
        }
        param
            .validate(&param.default)
            .map_err(CatalogError::InvalidParameter)?;
    }
    if definition.cost_limit.passes == 0 || definition.cost_limit.deadline_us == 0 {
        return Err(CatalogError::BudgetExceeded);
    }
    validate_node_list(definition, &definition.plan.primary)?;
    for (index, fallback) in definition.plan.fallbacks.iter().enumerate() {
        validate_fallback(definition, fallback, index)?;
    }
    Ok(())
}

fn validate_fallback(
    definition: &EffectDefinition,
    fallback: &PlanFallback,
    index: usize,
) -> Result<(), CatalogError> {
    if fallback.on.is_empty() {
        return Err(CatalogError::InvalidPlan(format!(
            "fallback {index} has no trigger reason"
        )));
    }
    if fallback.nodes.len() > 1 {
        return Err(CatalogError::InvalidPlan(format!(
            "fallback {index} has more than one node"
        )));
    }
    for node in &fallback.nodes {
        validate_node(definition, node)?;
    }
    Ok(())
}

fn validate_node_list(
    definition: &EffectDefinition,
    nodes: &[PlanNode],
) -> Result<(), CatalogError> {
    if nodes.len() != 1 {
        return Err(CatalogError::InvalidPlan(
            "primary tier must contain exactly one node".to_string(),
        ));
    }
    for node in nodes {
        validate_node(definition, node)?;
    }
    Ok(())
}

fn validate_node(definition: &EffectDefinition, node: &PlanNode) -> Result<(), CatalogError> {
    let args = node.node.arg_defs();
    if node.args.len() != args.len() {
        return Err(CatalogError::InvalidPlan(format!(
            "node `{}` has wrong argument count",
            node.node.as_str()
        )));
    }
    for arg in args {
        let Some(value) = node.args.get(arg.name) else {
            return Err(CatalogError::InvalidPlan(format!(
                "node `{}` is missing `{}`",
                node.node.as_str(),
                arg.name
            )));
        };
        let resolved = match value {
            ArgValue::Param(name) => definition.param(name).ok_or_else(|| {
                CatalogError::UnknownParameter(format!(
                    "node `{}` references unknown parameter `{}`",
                    node.node.as_str(),
                    name
                ))
            })?,
            ArgValue::Literal(_) => continue,
        };
        if resolved.kind != arg.kind || resolved.unit != arg.unit {
            return Err(CatalogError::InvalidParameter(format!(
                "parameter `{}` does not match node `{}` argument `{}`",
                resolved.name,
                node.node.as_str(),
                arg.name
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowState {
    pub maximized: bool,
    pub tiled: bool,
    pub fullscreen: bool,
    pub focused: bool,
}

impl WindowState {
    pub fn is_maximized_like(&self) -> bool {
        self.maximized || self.tiled || self.fullscreen
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectReason {
    MissingCapability,
    CompileFailed,
    BudgetExceeded,
    Timeout,
    ExecutionFailed,
    InputDenied,
    DeviceLost,
    WindowState,
    Unfocused,
    PolicyOverride,
    IncompatibleVersion,
    Withdrawn,
    RecoveryUnproven,
    InvalidParameter,
}

impl EffectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            EffectReason::MissingCapability => "missing_capability",
            EffectReason::CompileFailed => "compile_failed",
            EffectReason::BudgetExceeded => "budget_exceeded",
            EffectReason::Timeout => "timeout",
            EffectReason::ExecutionFailed => "execution_failed",
            EffectReason::InputDenied => "input_denied",
            EffectReason::DeviceLost => "device_lost",
            EffectReason::WindowState => "window_state",
            EffectReason::Unfocused => "unfocused",
            EffectReason::PolicyOverride => "policy_override",
            EffectReason::IncompatibleVersion => "incompatible_version",
            EffectReason::Withdrawn => "withdrawn",
            EffectReason::RecoveryUnproven => "recovery_unproven",
            EffectReason::InvalidParameter => "invalid_argument",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectState {
    Pending,
    Applied,
    Degraded,
    Rejected,
}

impl EffectState {
    pub fn as_str(&self) -> &'static str {
        match self {
            EffectState::Pending => "pending",
            EffectState::Applied => "applied",
            EffectState::Degraded => "degraded",
            EffectState::Rejected => "rejected",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EffectEvaluation {
    pub state: EffectState,
    pub actual: BTreeMap<String, ParamValue>,
    pub off: bool,
    pub reason: Option<EffectReason>,
}

/// Resolve requested parameters against a definition, applying defaults and
/// rejecting unknown, missing or out-of-range values.
pub fn resolve_parameters(
    definition: &EffectDefinition,
    requested: &BTreeMap<String, ParamValue>,
) -> Result<BTreeMap<String, ParamValue>, CatalogError> {
    for name in requested.keys() {
        if definition.param(name).is_none() {
            return Err(CatalogError::UnknownParameter(name.clone()));
        }
    }
    let mut resolved = BTreeMap::new();
    for spec in &definition.params {
        let value = requested.get(&spec.name).unwrap_or(&spec.default);
        spec.validate(value)
            .map_err(CatalogError::InvalidParameter)?;
        resolved.insert(spec.name.clone(), value.clone());
    }
    Ok(resolved)
}

pub fn dp_to_physical(radius_dp: f64, scale: f64) -> f64 {
    radius_dp * scale
}

/// Apply window-state constraints and declared per-backend degradation for a
/// validated request. `requested` must already be resolved against defaults.
pub fn evaluate_builtin(
    id: &str,
    requested: &BTreeMap<String, ParamValue>,
    window: &WindowState,
    allow_backdrop_when_maximized: bool,
) -> EffectEvaluation {
    match id {
        ROUNDED_CORNERS_ID => {
            let mut actual = requested.clone();
            let radius = number(requested, "radius_dp");
            if window.is_maximized_like() && radius > 0.0 {
                actual.insert("radius_dp".to_string(), ParamValue::Number(0.0));
                EffectEvaluation {
                    state: EffectState::Degraded,
                    actual,
                    off: true,
                    reason: Some(EffectReason::WindowState),
                }
            } else {
                let off = radius == 0.0;
                EffectEvaluation {
                    state: EffectState::Applied,
                    actual,
                    off,
                    reason: None,
                }
            }
        }
        SHADOW_ID => {
            let active = number(requested, "blur_radius_dp") > 0.0
                || number(requested, "spread_dp") > 0.0
                || number(requested, "offset_x_dp") != 0.0
                || number(requested, "offset_y_dp") != 0.0
                || rgba_alpha(requested, "color_rgba") > 0.0;
            if window.is_maximized_like() && active {
                EffectEvaluation {
                    state: EffectState::Degraded,
                    actual: off_params(requested),
                    off: true,
                    reason: Some(EffectReason::WindowState),
                }
            } else {
                EffectEvaluation {
                    state: EffectState::Applied,
                    actual: requested.clone(),
                    off: !active,
                    reason: None,
                }
            }
        }
        BACKDROP_BLUR_ID => {
            let active =
                number(requested, "radius_dp") > 0.0 && number(requested, "intensity") > 0.0;
            if window.is_maximized_like() && !allow_backdrop_when_maximized && active {
                EffectEvaluation {
                    state: EffectState::Degraded,
                    actual: off_params(requested),
                    off: true,
                    reason: Some(EffectReason::WindowState),
                }
            } else {
                EffectEvaluation {
                    state: EffectState::Applied,
                    actual: requested.clone(),
                    off: !active,
                    reason: None,
                }
            }
        }
        _ => EffectEvaluation {
            state: EffectState::Applied,
            actual: requested.clone(),
            off: false,
            reason: None,
        },
    }
}

fn number(params: &BTreeMap<String, ParamValue>, name: &str) -> f64 {
    match params.get(name) {
        Some(ParamValue::Number(value)) => *value,
        _ => 0.0,
    }
}

fn rgba_alpha(params: &BTreeMap<String, ParamValue>, name: &str) -> f64 {
    match params.get(name) {
        Some(ParamValue::Rgba(color)) => color[3],
        _ => 0.0,
    }
}

fn off_params(params: &BTreeMap<String, ParamValue>) -> BTreeMap<String, ParamValue> {
    params
        .iter()
        .map(|(name, value)| {
            let off = match value {
                ParamValue::Number(_) => ParamValue::Number(0.0),
                ParamValue::Bool(_) => ParamValue::Bool(false),
                ParamValue::Rgba(_) => ParamValue::Rgba([0.0, 0.0, 0.0, 0.0]),
            };
            (name.clone(), off)
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RenderCapabilities {
    pub capabilities: BTreeSet<CapabilityId>,
    pub verified_nodes: BTreeSet<NodeKind>,
    pub compile_failed_nodes: BTreeSet<NodeKind>,
    pub budget_ok: bool,
    pub deadline_ok: bool,
}

/// Choose the primary tier or the first declared matching fallback on the same
/// backend. A fallback with no nodes disables the item; no fallback rejects it.
pub fn evaluate_plan(
    definition: &EffectDefinition,
    resolved: &BTreeMap<String, ParamValue>,
    caps: &RenderCapabilities,
) -> EffectEvaluation {
    let failure = primary_failure(definition, caps);
    if failure.is_none() {
        return EffectEvaluation {
            state: EffectState::Applied,
            actual: node_actual(definition, resolved, &definition.plan.primary),
            off: false,
            reason: None,
        };
    }
    let failure = failure.expect("checked above");
    let reason = failure_reason(failure);
    for fallback in &definition.plan.fallbacks {
        if !fallback.on.contains(&failure) {
            continue;
        }
        if fallback.nodes.is_empty() {
            return EffectEvaluation {
                state: EffectState::Degraded,
                actual: definition.default_params(),
                off: true,
                reason: Some(reason),
            };
        }
        let fallback_ok = fallback.nodes.iter().all(|node| {
            caps.verified_nodes.contains(&node.node)
                && node
                    .node
                    .capabilities()
                    .iter()
                    .all(|cap| caps.capabilities.contains(cap))
        }) && caps.budget_ok;
        if fallback_ok {
            return EffectEvaluation {
                state: EffectState::Degraded,
                actual: node_actual(definition, resolved, &fallback.nodes),
                off: false,
                reason: Some(reason),
            };
        }
    }
    EffectEvaluation {
        state: EffectState::Rejected,
        actual: BTreeMap::new(),
        off: true,
        reason: Some(reason),
    }
}

fn primary_failure(
    definition: &EffectDefinition,
    caps: &RenderCapabilities,
) -> Option<FallbackReason> {
    let node = definition.plan.primary.first()?;
    if !caps.verified_nodes.contains(&node.node) {
        if caps.compile_failed_nodes.contains(&node.node) {
            return Some(FallbackReason::CompileFailed);
        }
        return Some(FallbackReason::MissingCapability);
    }
    if node
        .node
        .capabilities()
        .iter()
        .any(|cap| !caps.capabilities.contains(cap))
    {
        return Some(FallbackReason::MissingCapability);
    }
    if !caps.budget_ok {
        return Some(FallbackReason::BudgetExceeded);
    }
    if !caps.deadline_ok {
        return Some(FallbackReason::Timeout);
    }
    None
}

fn failure_reason(failure: FallbackReason) -> EffectReason {
    match failure {
        FallbackReason::MissingCapability => EffectReason::MissingCapability,
        FallbackReason::CompileFailed => EffectReason::CompileFailed,
        FallbackReason::BudgetExceeded => EffectReason::BudgetExceeded,
        FallbackReason::ExecutionFailed => EffectReason::ExecutionFailed,
        FallbackReason::Timeout => EffectReason::Timeout,
    }
}

fn node_actual(
    definition: &EffectDefinition,
    resolved: &BTreeMap<String, ParamValue>,
    nodes: &[PlanNode],
) -> BTreeMap<String, ParamValue> {
    let mut actual = BTreeMap::new();
    for (name, default) in definition.default_params() {
        let mut value = default;
        'outer: for node in nodes {
            for (arg_name, arg) in &node.args {
                if let ArgValue::Param(param) = arg {
                    if param == &name {
                        if let Some(resolved_value) = resolved.get(param) {
                            value = resolved_value.clone();
                            break 'outer;
                        }
                    }
                } else if arg_name == &name {
                    if let ArgValue::Literal(literal) = arg {
                        value = literal.clone();
                        break 'outer;
                    }
                }
            }
        }
        actual.insert(name, value);
    }
    actual
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderedEffect {
    pub id: String,
    pub stage: EffectStage,
    pub order: i32,
}

/// Sort by the fixed built-in stage order, then the effect's explicit order and
/// finally the effect ID in ASCII order so equal-priority rows stay stable.
pub fn order_effects(effects: &mut [OrderedEffect]) {
    effects.sort_by(|left, right| {
        left.stage
            .rank()
            .cmp(&right.stage.rank())
            .then(left.order.cmp(&right.order))
            .then(left.id.as_bytes().cmp(right.id.as_bytes()))
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DamageRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl DamageRect {
    pub fn new(x: i32, y: i32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    pub fn right(&self) -> i32 {
        self.x + self.width as i32
    }

    pub fn bottom(&self) -> i32 {
        self.y + self.height as i32
    }

    pub fn expand(&self, margin: i32) -> Self {
        Self {
            x: self.x - margin,
            y: self.y - margin,
            width: self.width + (margin * 2).max(0) as u32,
            height: self.height + (margin * 2).max(0) as u32,
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        if self.is_empty() {
            return *other;
        }
        if other.is_empty() {
            return *self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let right = self.right().max(other.right());
        let bottom = self.bottom().max(other.bottom());
        Self {
            x,
            y,
            width: (right - x) as u32,
            height: (bottom - y) as u32,
        }
    }

    pub fn clip_to(&self, bounds: &Self) -> Self {
        let x = self.x.max(bounds.x);
        let y = self.y.max(bounds.y);
        let right = self.right().min(bounds.right());
        let bottom = self.bottom().min(bounds.bottom());
        if right <= x || bottom <= y {
            Self::new(x, y, 0, 0)
        } else {
            Self::new(x, y, (right - x) as u32, (bottom - y) as u32)
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DamageProjectionInput {
    pub output_size: (u32, u32),
    pub window_origin: (i32, i32),
    pub window_size: (u32, u32),
    pub scale: f64,
    pub source_damage: Option<DamageRect>,
    pub blur_radius_dp: f64,
    pub shadow_extent: Option<DamageRect>,
    pub rounded_aa_margin_px: i32,
    pub previous_effect_extent: Option<DamageRect>,
    pub new_effect_extent: Option<DamageRect>,
    pub focus_changed: bool,
    pub rule_changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamagePlan {
    pub full_redraw: bool,
    pub rect: DamageRect,
    pub clamped_samples: bool,
}

/// Project source damage into the current output, expand it by the actual
/// filter footprint and old/new effect extents, and clip to the visible output.
pub fn project_damage(input: &DamageProjectionInput) -> DamagePlan {
    let visible = DamageRect::new(0, 0, input.output_size.0, input.output_size.1);
    let history_missing = input.source_damage.is_none();
    if history_missing && !input.focus_changed && !input.rule_changed {
        return DamagePlan {
            full_redraw: true,
            rect: visible,
            clamped_samples: false,
        };
    }
    let radius_px = (input.blur_radius_dp * input.scale).ceil() as i32;
    let mut region = match input.source_damage {
        Some(damage) => {
            let scale = input.scale.max(0.0);
            let x = input.window_origin.0 + (damage.x as f64 * scale).floor() as i32;
            let y = input.window_origin.1 + (damage.y as f64 * scale).floor() as i32;
            let width = (damage.width as f64 * scale).ceil() as u32;
            let height = (damage.height as f64 * scale).ceil() as u32;
            DamageRect::new(x, y, width, height)
                .expand(radius_px + input.rounded_aa_margin_px.max(0))
        }
        None => DamageRect::new(0, 0, 0, 0),
    };
    if let Some(extent) = input.shadow_extent {
        let translated = DamageRect::new(
            input.window_origin.0 + extent.x,
            input.window_origin.1 + extent.y,
            extent.width,
            extent.height,
        );
        region = region.union(&translated);
    }
    for extent in [input.previous_effect_extent, input.new_effect_extent]
        .into_iter()
        .flatten()
    {
        region = region.union(&extent);
    }
    if region.is_empty() {
        region = DamageRect::new(
            input.window_origin.0,
            input.window_origin.1,
            input.window_size.0,
            input.window_size.1,
        )
        .expand(radius_px + input.rounded_aa_margin_px.max(0));
    }
    let clamped_samples = region.x < 0
        || region.y < 0
        || region.right() > visible.right()
        || region.bottom() > visible.bottom();
    let rect = region.clip_to(&visible);
    DamagePlan {
        full_redraw: false,
        rect,
        clamped_samples,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BudgetGroup {
    Blur,
    Shadow,
    Other,
}

impl BudgetGroup {
    pub fn from_stage(stage: EffectStage) -> Self {
        match stage {
            EffectStage::BackdropBlur => BudgetGroup::Blur,
            EffectStage::Shadow => BudgetGroup::Shadow,
            _ => BudgetGroup::Other,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetedEffect {
    pub id: String,
    pub stage: EffectStage,
    pub cost: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetDegradation {
    pub disabled: Vec<String>,
    pub remaining_cost: u64,
}

/// CPU total budget shortfall disables whole groups in order: blur, shadow,
/// then remaining effects, stopping as soon as the rest fits the budget.
pub fn degrade_for_cpu_budget(effects: &[BudgetedEffect], budget: u64) -> BudgetDegradation {
    let total: u64 = effects.iter().map(|effect| effect.cost).sum();
    if total <= budget {
        return BudgetDegradation {
            disabled: Vec::new(),
            remaining_cost: total,
        };
    }
    let mut disabled = Vec::new();
    let mut remaining = total;
    for group in [BudgetGroup::Blur, BudgetGroup::Shadow, BudgetGroup::Other] {
        if remaining <= budget {
            break;
        }
        let mut group_cost = 0;
        for effect in effects {
            if BudgetGroup::from_stage(effect.stage) == group {
                disabled.push(effect.id.clone());
                group_cost += effect.cost;
            }
        }
        remaining = remaining.saturating_sub(group_cost);
    }
    BudgetDegradation {
        disabled,
        remaining_cost: remaining,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptBinding {
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub capability_generation: u64,
    pub window_generation: u64,
    pub policy_revision: u64,
    pub catalog_revision: u64,
    pub effect_id: String,
    pub effect_version: PackageVersion,
}

#[derive(Clone, Debug, PartialEq)]
pub struct EffectReceipt {
    pub binding: ReceiptBinding,
    pub request: BTreeMap<String, ParamValue>,
    pub state: EffectState,
    pub actual: Option<BTreeMap<String, ParamValue>>,
    pub off: bool,
    pub reason: Option<EffectReason>,
    /// Unique frame ID within the current host generation once proven.
    pub frame_id: Option<u64>,
    pub backend: Option<BackendFamily>,
    pub tier: Option<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FrameEffectEvidence {
    pub frame_id: u64,
    pub host_generation: HostGeneration,
    pub capability_generation: u64,
    pub window_generation: u64,
    pub policy_revision: u64,
    pub complete: bool,
    pub sync_verified: bool,
    pub authorized: bool,
    pub state: EffectState,
    pub actual: BTreeMap<String, ParamValue>,
    pub off: bool,
    pub reason: Option<EffectReason>,
    pub backend: BackendFamily,
    pub tier: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptUpdate {
    Applied(u64),
    IgnoredStale,
    Rejected,
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct EffectReceipts {
    receipts: BTreeMap<String, EffectReceipt>,
}

impl EffectReceipts {
    pub fn new() -> Self {
        Self::default()
    }

    /// A legal request accepted for evaluation starts as `pending`; no actual
    /// value is reported until a matching complete frame proves it.
    pub fn request(&mut self, binding: ReceiptBinding, request: BTreeMap<String, ParamValue>) {
        self.receipts.insert(
            binding.effect_id.clone(),
            EffectReceipt {
                binding,
                request,
                state: EffectState::Pending,
                actual: None,
                off: false,
                reason: None,
                frame_id: None,
                backend: None,
                tier: None,
            },
        );
    }

    pub fn get(&self, id: &str) -> Option<&EffectReceipt> {
        self.receipts.get(id)
    }

    pub fn mark_rejected(&mut self, id: &str, reason: EffectReason) {
        if let Some(receipt) = self.receipts.get_mut(id) {
            receipt.state = EffectState::Rejected;
            receipt.actual = None;
            receipt.frame_id = None;
            receipt.off = true;
            receipt.reason = Some(reason);
        }
    }

    /// Publish a new capability generation: old actuals are dropped so the
    /// remaining intent recomputes and waits for a new frame.
    pub fn invalidate_capability(&mut self, generation: u64, catalog_revision: u64) {
        for receipt in self.receipts.values_mut() {
            if receipt.binding.capability_generation != generation
                || receipt.binding.catalog_revision != catalog_revision
            {
                receipt.binding.capability_generation = generation;
                receipt.binding.catalog_revision = catalog_revision;
                receipt.state = EffectState::Pending;
                receipt.actual = None;
                receipt.frame_id = None;
                receipt.off = false;
                receipt.reason = None;
                receipt.backend = None;
                receipt.tier = None;
            }
        }
    }

    pub fn apply_frame(&mut self, id: &str, evidence: &FrameEffectEvidence) -> ReceiptUpdate {
        let Some(receipt) = self.receipts.get_mut(id) else {
            return ReceiptUpdate::IgnoredStale;
        };
        if evidence.host_generation != receipt.binding.host_generation
            || evidence.capability_generation != receipt.binding.capability_generation
            || evidence.window_generation != receipt.binding.window_generation
            || evidence.policy_revision != receipt.binding.policy_revision
        {
            // A late completion from an old revision or generation may settle
            // only its old account; it never updates the current image.
            return ReceiptUpdate::IgnoredStale;
        }
        if receipt
            .frame_id
            .is_some_and(|frame_id| evidence.frame_id <= frame_id)
        {
            // Host frame order decides what is current; a completion that
            // arrives late for an earlier frame cannot overwrite a newer one.
            return ReceiptUpdate::IgnoredStale;
        }
        if !evidence.complete || !evidence.sync_verified || !evidence.authorized {
            receipt.state = EffectState::Rejected;
            receipt.reason = Some(if evidence.authorized {
                EffectReason::RecoveryUnproven
            } else {
                EffectReason::InputDenied
            });
            receipt.actual = None;
            receipt.frame_id = None;
            return ReceiptUpdate::Rejected;
        }
        receipt.state = evidence.state;
        receipt.actual = Some(evidence.actual.clone());
        receipt.off = evidence.off;
        receipt.reason = evidence.reason.clone();
        receipt.frame_id = Some(evidence.frame_id);
        receipt.backend = Some(evidence.backend);
        receipt.tier = Some(evidence.tier);
        ReceiptUpdate::Applied(evidence.frame_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, f64)]) -> BTreeMap<String, ParamValue> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), ParamValue::Number(*value)))
            .collect()
    }

    fn focus_test_definition() -> EffectDefinition {
        EffectDefinition {
            id: "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline".to_string(),
            version: BUILTIN_VERSION,
            origin: CatalogOrigin::ApprovedTest,
            effect_api: (1, 1),
            params: vec![
                number_param("width_dp", ParamUnit::Dp, 0.0, 4.0, 1.0),
                rgba_param("color_rgba", [1.0, 0.0, 0.0, 1.0]),
            ],
            inputs: [InputKind::WindowMask, InputKind::Focus]
                .into_iter()
                .collect(),
            capabilities: [CapabilityId::ShapeMask, CapabilityId::LinearBlend]
                .into_iter()
                .collect(),
            stage: EffectStage::FocusOutline,
            cost_limit: builtin_budget(),
            plan: node_plan(NodeKind::FocusOutline, &["width_dp", "color_rgba"]),
            enabled_by_default: false,
        }
    }

    #[test]
    fn catalog_starts_with_three_builtins_and_separates_test_definitions() {
        let mut catalog = EffectCatalog::new();
        assert_eq!(catalog.visible_entries().len(), 3);
        catalog
            .register_test_definition(focus_test_definition())
            .unwrap();
        assert_eq!(catalog.visible_entries().len(), 3);
        assert_eq!(
            catalog
                .lookup(
                    "user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline",
                    BUILTIN_VERSION
                )
                .unwrap()
                .origin,
            CatalogOrigin::ApprovedTest
        );
    }

    #[test]
    fn registration_rejects_incompatible_version_and_unknown_parameters() {
        let mut definition = builtin_rounded_corners();
        definition.id = "window.test".to_string();
        definition.effect_api = (2, 1);
        let mut catalog = EffectCatalog::new();
        assert!(matches!(
            catalog.register_definition(definition),
            Err(CatalogError::IncompatibleVersion(2, 1))
        ));

        let mut bad_param = builtin_rounded_corners();
        bad_param.id = "window.test".to_string();
        let mut plan = node_plan(NodeKind::RoundClip, &["radius_dp"]);
        plan.primary[0].args.insert(
            "radius_dp".to_string(),
            ArgValue::Param("missing".to_string()),
        );
        bad_param.plan = plan;
        assert!(catalog.register_definition(bad_param).is_err());
    }

    #[test]
    fn builtin_effective_values_respect_window_state_and_never_rewrite_request() {
        let requested = params(&[("radius_dp", 8.0)]);
        let normal = WindowState {
            maximized: false,
            tiled: false,
            fullscreen: false,
            focused: true,
        };
        let applied = evaluate_builtin(ROUNDED_CORNERS_ID, &requested, &normal, false);
        assert_eq!(applied.state, EffectState::Applied);
        assert_eq!(
            applied.actual.get("radius_dp"),
            Some(&ParamValue::Number(8.0))
        );

        let maximized = WindowState {
            maximized: true,
            ..normal
        };
        let degraded = evaluate_builtin(ROUNDED_CORNERS_ID, &requested, &maximized, false);
        assert_eq!(degraded.state, EffectState::Degraded);
        assert_eq!(degraded.reason, Some(EffectReason::WindowState));
        assert_eq!(
            degraded.actual.get("radius_dp"),
            Some(&ParamValue::Number(0.0))
        );
    }

    #[test]
    fn backdrop_blur_off_when_maximized_unless_policy_and_sampling_allow() {
        let mut requested = params(&[("radius_dp", 12.0), ("intensity", 1.0)]);
        requested.insert("intensity".to_string(), ParamValue::Number(1.0));
        let maximized = WindowState {
            maximized: true,
            tiled: false,
            fullscreen: false,
            focused: true,
        };
        let off = evaluate_builtin(BACKDROP_BLUR_ID, &requested, &maximized, false);
        assert_eq!(off.state, EffectState::Degraded);
        assert!(off.off);
        let allowed = evaluate_builtin(BACKDROP_BLUR_ID, &requested, &maximized, true);
        assert_eq!(allowed.state, EffectState::Applied);
        assert!(!allowed.off);
    }

    #[test]
    fn plan_falls_back_on_same_backend_or_rejects_when_missing() {
        let mut definition = focus_test_definition();
        definition.plan.fallbacks = vec![PlanFallback {
            on: vec![FallbackReason::MissingCapability],
            nodes: Vec::new(),
        }];
        let resolved = resolve_parameters(&definition, &BTreeMap::new()).unwrap();
        let caps_missing = RenderCapabilities {
            capabilities: BTreeSet::new(),
            verified_nodes: BTreeSet::from([NodeKind::Shadow]),
            compile_failed_nodes: BTreeSet::new(),
            budget_ok: true,
            deadline_ok: true,
        };
        let degraded = evaluate_plan(&definition, &resolved, &caps_missing);
        assert_eq!(degraded.state, EffectState::Degraded);
        assert_eq!(degraded.reason, Some(EffectReason::MissingCapability));
        assert!(degraded.off);

        definition.plan.fallbacks.clear();
        let rejected = evaluate_plan(&definition, &resolved, &caps_missing);
        assert_eq!(rejected.state, EffectState::Rejected);
        assert_eq!(rejected.reason, Some(EffectReason::MissingCapability));

        let caps_ok = RenderCapabilities {
            capabilities: [CapabilityId::ShapeMask, CapabilityId::LinearBlend]
                .into_iter()
                .collect(),
            verified_nodes: BTreeSet::from([NodeKind::FocusOutline]),
            compile_failed_nodes: BTreeSet::new(),
            budget_ok: true,
            deadline_ok: true,
        };
        let applied = evaluate_plan(&definition, &resolved, &caps_ok);
        assert_eq!(applied.state, EffectState::Applied);
    }

    #[test]
    fn plan_declared_fallback_selected_with_its_own_parameters() {
        let mut definition = EffectDefinition {
            id: "window.shadow".to_string(),
            version: BUILTIN_VERSION,
            origin: CatalogOrigin::Builtin,
            effect_api: (1, 1),
            params: vec![number_param("radius_dp", ParamUnit::Dp, 0.0, 32.0, 0.0)],
            inputs: [InputKind::WindowMask].into_iter().collect(),
            capabilities: [
                CapabilityId::ShapeMask,
                CapabilityId::BoundedFilter,
                CapabilityId::LinearBlend,
            ]
            .into_iter()
            .collect(),
            stage: EffectStage::Shadow,
            cost_limit: builtin_budget(),
            plan: node_plan(NodeKind::BackdropBlur, &["radius_dp"]),
            enabled_by_default: false,
        };
        definition.plan.fallbacks = vec![PlanFallback {
            on: vec![FallbackReason::MissingCapability],
            nodes: vec![PlanNode {
                node: NodeKind::RoundClip,
                args: BTreeMap::from([(
                    "radius_dp".to_string(),
                    ArgValue::Literal(ParamValue::Number(8.0)),
                )]),
            }],
        }];
        let resolved = resolve_parameters(
            &definition,
            &BTreeMap::from([("radius_dp".to_string(), ParamValue::Number(4.0))]),
        )
        .unwrap();
        let caps_missing = RenderCapabilities {
            capabilities: BTreeSet::from([CapabilityId::ShapeMask]),
            verified_nodes: BTreeSet::from([NodeKind::RoundClip]),
            compile_failed_nodes: BTreeSet::new(),
            budget_ok: true,
            deadline_ok: true,
        };
        let degraded = evaluate_plan(&definition, &resolved, &caps_missing);
        assert_eq!(degraded.state, EffectState::Degraded);
        assert_eq!(degraded.reason, Some(EffectReason::MissingCapability));
        assert_eq!(
            degraded.actual.get("radius_dp"),
            Some(&ParamValue::Number(8.0))
        );

        let caps_none = RenderCapabilities {
            capabilities: BTreeSet::from([CapabilityId::ShapeMask]),
            verified_nodes: BTreeSet::new(),
            compile_failed_nodes: BTreeSet::new(),
            budget_ok: true,
            deadline_ok: true,
        };
        let rejected = evaluate_plan(&definition, &resolved, &caps_none);
        assert_eq!(rejected.state, EffectState::Rejected);
    }

    #[test]
    fn order_is_stage_then_order_then_effect_id() {
        let mut effects = vec![
            OrderedEffect {
                id: "window.rounded-corners".to_string(),
                stage: EffectStage::RoundClip,
                order: 0,
            },
            OrderedEffect {
                id: "user.b.edge".to_string(),
                stage: EffectStage::FocusOutline,
                order: 1,
            },
            OrderedEffect {
                id: "window.shadow".to_string(),
                stage: EffectStage::Shadow,
                order: 0,
            },
            OrderedEffect {
                id: "user.a.edge".to_string(),
                stage: EffectStage::FocusOutline,
                order: 1,
            },
            OrderedEffect {
                id: "window.backdrop-blur".to_string(),
                stage: EffectStage::BackdropBlur,
                order: 0,
            },
        ];
        order_effects(&mut effects);
        let ids: Vec<&str> = effects.iter().map(|effect| effect.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "window.backdrop-blur",
                "window.shadow",
                "window.rounded-corners",
                "user.a.edge",
                "user.b.edge"
            ]
        );
    }

    #[test]
    fn cpu_budget_disables_groups_blur_then_shadow_then_rest() {
        let effects = vec![
            BudgetedEffect {
                id: "blur".to_string(),
                stage: EffectStage::BackdropBlur,
                cost: 50,
            },
            BudgetedEffect {
                id: "shadow".to_string(),
                stage: EffectStage::Shadow,
                cost: 30,
            },
            BudgetedEffect {
                id: "corner".to_string(),
                stage: EffectStage::RoundClip,
                cost: 20,
            },
        ];
        assert_eq!(
            degrade_for_cpu_budget(&effects, 100).disabled,
            Vec::<String>::new()
        );
        let plan = degrade_for_cpu_budget(&effects, 80);
        assert_eq!(plan.disabled, vec!["blur".to_string()]);
        assert_eq!(plan.remaining_cost, 50);
        let plan = degrade_for_cpu_budget(&effects, 20);
        assert_eq!(
            plan.disabled,
            vec!["blur".to_string(), "shadow".to_string()]
        );
        assert_eq!(plan.remaining_cost, 20);
    }

    #[test]
    fn damage_projection_expands_blur_footprint_and_clamps_to_visible_output() {
        let input = DamageProjectionInput {
            output_size: (100, 80),
            window_origin: (10, 10),
            window_size: (40, 30),
            scale: 1.0,
            source_damage: Some(DamageRect::new(5, 5, 10, 10)),
            blur_radius_dp: 12.0,
            shadow_extent: Some(DamageRect::new(-5, -5, 50, 40)),
            rounded_aa_margin_px: 1,
            previous_effect_extent: None,
            new_effect_extent: None,
            focus_changed: false,
            rule_changed: false,
        };
        let plan = project_damage(&input);
        assert!(!plan.full_redraw);
        assert!(!plan.clamped_samples);
        // source expands to [-2,-2,44,44] in output space and is merged with
        // the projected shadow extent [5,5,50,40].
        assert!(plan.rect.x <= 5 && plan.rect.y <= 5);
        assert!(plan.rect.right() >= 55 && plan.rect.bottom() >= 45);

        let mut edge = input.clone();
        edge.window_origin = (0, 0);
        edge.shadow_extent = Some(DamageRect::new(-20, -20, 40, 40));
        let plan = project_damage(&edge);
        assert!(plan.clamped_samples);
        assert_eq!(plan.rect.x, 0);
        assert_eq!(plan.rect.y, 0);
    }

    #[test]
    fn missing_damage_history_redraws_the_whole_visible_region() {
        let input = DamageProjectionInput {
            output_size: (100, 80),
            window_origin: (10, 10),
            window_size: (40, 30),
            scale: 1.0,
            source_damage: None,
            blur_radius_dp: 12.0,
            shadow_extent: None,
            rounded_aa_margin_px: 0,
            previous_effect_extent: None,
            new_effect_extent: None,
            focus_changed: false,
            rule_changed: false,
        };
        let plan = project_damage(&input);
        assert!(plan.full_redraw);
        assert_eq!(plan.rect, DamageRect::new(0, 0, 100, 80));
    }

    fn binding(generation: u64, policy: u64) -> ReceiptBinding {
        ReceiptBinding {
            login_instance: 1,
            login_generation: 2,
            domain: 3,
            host_generation: HostGeneration::random(),
            capability_generation: generation,
            window_generation: 4,
            policy_revision: policy,
            catalog_revision: 1,
            effect_id: ROUNDED_CORNERS_ID.to_string(),
            effect_version: BUILTIN_VERSION,
        }
    }

    fn evidence(
        binding: &ReceiptBinding,
        frame_id: u64,
        state: EffectState,
    ) -> FrameEffectEvidence {
        FrameEffectEvidence {
            frame_id,
            host_generation: binding.host_generation,
            capability_generation: binding.capability_generation,
            window_generation: binding.window_generation,
            policy_revision: binding.policy_revision,
            complete: true,
            sync_verified: true,
            authorized: true,
            state,
            actual: params(&[("radius_dp", 8.0)]),
            off: false,
            reason: None,
            backend: BackendFamily::OpenGl,
            tier: 0,
        }
    }

    #[test]
    fn receipt_stays_pending_until_matching_complete_frame_and_ignores_late_old() {
        let mut receipts = EffectReceipts::new();
        let current = binding(5, 2);
        receipts.request(current.clone(), params(&[("radius_dp", 8.0)]));
        assert_eq!(
            receipts.get(ROUNDED_CORNERS_ID).unwrap().state,
            EffectState::Pending
        );
        assert!(receipts.get(ROUNDED_CORNERS_ID).unwrap().actual.is_none());

        let mut stale = evidence(&current, 1, EffectState::Applied);
        stale.policy_revision = 1;
        assert_eq!(
            receipts.apply_frame(ROUNDED_CORNERS_ID, &stale),
            ReceiptUpdate::IgnoredStale
        );
        assert_eq!(
            receipts.get(ROUNDED_CORNERS_ID).unwrap().state,
            EffectState::Pending
        );

        let fresh = evidence(&current, 2, EffectState::Applied);
        assert_eq!(
            receipts.apply_frame(ROUNDED_CORNERS_ID, &fresh),
            ReceiptUpdate::Applied(2)
        );
        let receipt = receipts.get(ROUNDED_CORNERS_ID).unwrap();
        assert_eq!(receipt.state, EffectState::Applied);
        assert_eq!(receipt.frame_id, Some(2));

        // Capability change invalidates the proven actual.
        receipts.invalidate_capability(6, 2);
        let receipt = receipts.get(ROUNDED_CORNERS_ID).unwrap();
        assert_eq!(receipt.state, EffectState::Pending);
        assert!(receipt.actual.is_none());
        assert_eq!(
            receipts.apply_frame(ROUNDED_CORNERS_ID, &fresh),
            ReceiptUpdate::IgnoredStale
        );
    }

    #[test]
    fn unauthorized_or_unsynced_frame_rejects_instead_of_applying() {
        let mut receipts = EffectReceipts::new();
        let current = binding(5, 2);
        receipts.request(current.clone(), params(&[("radius_dp", 8.0)]));
        let mut bad = evidence(&current, 3, EffectState::Applied);
        bad.authorized = false;
        assert_eq!(
            receipts.apply_frame(ROUNDED_CORNERS_ID, &bad),
            ReceiptUpdate::Rejected
        );
        let receipt = receipts.get(ROUNDED_CORNERS_ID).unwrap();
        assert_eq!(receipt.state, EffectState::Rejected);
        assert_eq!(receipt.reason, Some(EffectReason::InputDenied));
        assert!(receipt.actual.is_none());
    }
}
