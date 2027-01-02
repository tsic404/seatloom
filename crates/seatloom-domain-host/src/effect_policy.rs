//! Static effect policy engine (C-R10-P4).
//!
//! Rules are user-owned files that only the supervised Settings caller may
//! reload or roll back. They override effect preferences for visible,
//! authorized windows of the current domain; they never grant target or input
//! rights, so every handoff still goes through the window's current
//! authorization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::effect_catalog::{
    resolve_parameters, EffectDefinition, EffectReason, EffectReceipts, EffectState,
};
use crate::effect_package::{is_lower_hex_32, PackageVersion, ParamValue};
use crate::generation::HostGeneration;
use crate::render_projection::BackendFamily;
use crate::strict_json::{parse_strict, JsonValue};

pub const POLICY_FORMAT: u32 = 1;
pub const MAX_POLICY_BYTES: usize = 128 * 1024;
pub const MAX_POLICY_RULES: usize = 256;
pub const MAX_RULE_EFFECTS: usize = 16;
pub const MAX_MATCH_STRING_BYTES: usize = 256;
pub const MAX_RULE_ID_BYTES: usize = 64;
pub const MAX_EFFECT_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyErrorKind {
    InvalidArgument,
    NotRegistered,
    StaleRevision,
    NotAvailable,
}

impl PolicyErrorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyErrorKind::InvalidArgument => "invalid_argument",
            PolicyErrorKind::NotRegistered => "not_registered",
            PolicyErrorKind::StaleRevision => "stale_revision",
            PolicyErrorKind::NotAvailable => "not_available",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    pub kind: PolicyErrorKind,
    pub detail: String,
    pub rule: Option<String>,
    pub rule_index: Option<usize>,
    pub field: Option<String>,
}

impl PolicyError {
    fn new(kind: PolicyErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            rule: None,
            rule_index: None,
            field: None,
        }
    }

    fn invalid(detail: impl Into<String>) -> Self {
        Self::new(PolicyErrorKind::InvalidArgument, detail)
    }

    fn at(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    pub fn with_rule(mut self, index: usize, rule: &str) -> Self {
        self.rule_index = Some(index);
        self.rule = Some(rule.to_string());
        self
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.as_str(), self.detail)?;
        if let Some(index) = self.rule_index {
            write!(f, " (rule {index}")?;
            if let Some(rule) = &self.rule {
                write!(f, " {rule}")?;
            }
            write!(f, ")")?;
        } else if let Some(rule) = &self.rule {
            write!(f, " (rule {rule})")?;
        }
        if let Some(field) = &self.field {
            write!(f, " at {field}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PolicyError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowPin {
    pub id: String,
    pub generation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowKind {
    Normal,
    Dialog,
}

impl WindowKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            WindowKind::Normal => "normal",
            WindowKind::Dialog => "dialog",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "normal" => Some(WindowKind::Normal),
            "dialog" => Some(WindowKind::Dialog),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub window: Option<WindowPin>,
    pub app: Option<String>,
    pub kind: Option<WindowKind>,
    pub title: Option<String>,
}

impl RuleMatch {
    fn field_count(&self) -> u8 {
        u8::from(self.window.is_some())
            + u8::from(self.app.is_some())
            + u8::from(self.kind.is_some())
            + u8::from(self.title.is_some())
    }

    /// A pinned current window instance is more specific than an app selector,
    /// which in turn is more specific than window metadata alone.
    fn tier(&self) -> u8 {
        if self.window.is_some() {
            2
        } else if self.app.is_some() {
            1
        } else {
            0
        }
    }

    fn matches(&self, window: &WindowFacts) -> bool {
        if let Some(pin) = &self.window {
            if pin.id != window.window.id || pin.generation != window.window.generation {
                return false;
            }
        }
        if let Some(app) = &self.app {
            if window.app != *app {
                return false;
            }
        }
        if let Some(kind) = self.kind {
            if window.kind != Some(kind) {
                return false;
            }
        }
        if let Some(title) = &self.title {
            if window.title.as_deref() != Some(title.as_str()) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum RuleEffectOp {
    Apply {
        params: BTreeMap<String, ParamValue>,
        order: i32,
    },
    Disable,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RuleEffect {
    pub id: String,
    pub version: PackageVersion,
    pub op: RuleEffectOp,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PolicyRule {
    pub rule: String,
    pub priority: i32,
    pub match_spec: RuleMatch,
    pub effects: Vec<RuleEffect>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PolicyFile {
    pub format: u32,
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WindowFacts {
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub window: WindowPin,
    pub window_generation: u64,
    pub app: String,
    pub kind: Option<WindowKind>,
    pub title: Option<String>,
    pub visible: bool,
    pub authorized: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinState {
    Registered,
    Disabled,
    Withdrawn,
    Unregistered,
}

/// Read-only view the policy engine needs from the host's package registry
/// and authorized window tree.
pub trait PolicyCatalog {
    fn catalog_revision(&self) -> u64;
    fn capability_generation(&self) -> u64;
    fn permission_generation(&self) -> u64;
    fn window_visible(&self, pin: &WindowPin) -> bool;
    fn pin_state(&self, id: &str, version: PackageVersion) -> PinState;
    fn definition(&self, id: &str, version: PackageVersion) -> Option<&EffectDefinition>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct PreferenceEntry {
    pub effect_id: String,
    pub version: PackageVersion,
    pub params: BTreeMap<String, ParamValue>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectSource {
    Policy { rule: String, priority: i32 },
    Preference,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedEffect {
    pub effect_id: String,
    pub version: PackageVersion,
    pub source: EffectSource,
    pub params: BTreeMap<String, ParamValue>,
    pub order: i32,
    pub overridden_rules: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DisabledEffect {
    pub effect_id: String,
    pub version: PackageVersion,
    pub rule: String,
    pub priority: i32,
    pub overridden_rules: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RejectedEffect {
    pub effect_id: String,
    pub version: PackageVersion,
    pub reason: EffectReason,
    pub rule: Option<String>,
    pub overridden_rules: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct WindowResolution {
    pub matched_rules: Vec<String>,
    pub effects: Vec<ResolvedEffect>,
    pub disabled: Vec<DisabledEffect>,
    pub rejected: Vec<RejectedEffect>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExplainedSource {
    PolicyOverride,
    Preference,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExplainedItem {
    pub effect_id: String,
    pub request_version: Option<PackageVersion>,
    pub request_params: BTreeMap<String, ParamValue>,
    pub resolved_params: Option<BTreeMap<String, ParamValue>>,
    pub winner_rule: Option<String>,
    pub overridden_rules: Vec<String>,
    pub source: ExplainedSource,
    pub policy_override: bool,
    pub backend: Option<BackendFamily>,
    pub tier: Option<u8>,
    pub state: EffectState,
    pub actual: Option<BTreeMap<String, ParamValue>>,
    pub off: bool,
    pub reason: Option<EffectReason>,
    pub frame_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExplainedDisabled {
    pub effect_id: String,
    pub version: PackageVersion,
    pub rule: String,
    pub priority: i32,
    pub overridden_rules: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExplainSnapshot {
    pub policy_revision: u64,
    pub catalog_revision: u64,
    pub capability_generation: u64,
    pub host_generation: HostGeneration,
    pub window_generation: u64,
    pub matched_rules: Vec<String>,
    pub items: Vec<ExplainedItem>,
    pub disabled: Vec<ExplainedDisabled>,
}

#[derive(Clone, Debug, Default)]
pub struct PolicyEngine {
    revision: u64,
    rules: Vec<PolicyRule>,
    previous_rules: Vec<PolicyRule>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    pub fn previous_rules(&self) -> &[PolicyRule] {
        &self.previous_rules
    }

    /// Parse a policy file without touching the committed rules. Callers that
    /// need atomic reload should use the policy engine reload entry point.
    pub fn parse(bytes: &[u8]) -> Result<PolicyFile, PolicyError> {
        parse_policy_file(bytes)
    }

    /// Validate and atomically replace the rule set at a frame boundary.
    pub fn reload(
        &mut self,
        bytes: &[u8],
        expected_revision: u64,
        catalog: &dyn PolicyCatalog,
    ) -> Result<u64, PolicyError> {
        if expected_revision != self.revision {
            return Err(PolicyError::new(
                PolicyErrorKind::StaleRevision,
                format!(
                    "expected policy revision {expected_revision}, current is {}",
                    self.revision
                ),
            ));
        }
        let epoch = Epoch::capture(catalog);
        let file = parse_policy_file(bytes)?;
        validate_rules(&file.rules, catalog)?;
        epoch.ensure_unchanged(catalog)?;
        self.commit(file.rules);
        Ok(self.revision)
    }

    /// Restore the previously committed rules as a brand-new submission. This
    /// never restores old generations, packages, permissions or pixels.
    pub fn rollback(
        &mut self,
        expected_revision: u64,
        catalog: &dyn PolicyCatalog,
    ) -> Result<u64, PolicyError> {
        if expected_revision != self.revision {
            return Err(PolicyError::new(
                PolicyErrorKind::StaleRevision,
                format!(
                    "expected policy revision {expected_revision}, current is {}",
                    self.revision
                ),
            ));
        }
        let epoch = Epoch::capture(catalog);
        let candidate = self.previous_rules.clone();
        validate_rules(&candidate, catalog)?;
        epoch.ensure_unchanged(catalog)?;
        self.commit(candidate);
        Ok(self.revision)
    }

    fn commit(&mut self, rules: Vec<PolicyRule>) {
        self.previous_rules = std::mem::replace(&mut self.rules, rules);
        self.revision += 1;
    }

    /// Resolve all effect items for one visible, authorized window. Hidden or
    /// unauthorized targets are reported as not_available instead of
    /// revealing whether a rule matches.
    pub fn resolve(
        &self,
        window: &WindowFacts,
        catalog: &dyn PolicyCatalog,
        preferences: &[PreferenceEntry],
    ) -> Result<WindowResolution, PolicyError> {
        if !window.visible || !window.authorized {
            return Err(PolicyError::new(
                PolicyErrorKind::NotAvailable,
                "window is not visible or not authorized",
            ));
        }
        let evaluated = self.evaluate_window(window, catalog, preferences);
        let mut effects = Vec::new();
        let mut rejected = Vec::new();
        for item in evaluated.items {
            match item.rejection {
                None => effects.push(ResolvedEffect {
                    effect_id: item.effect_id,
                    version: item.version,
                    source: item.source,
                    params: item.resolved_params.unwrap_or_default(),
                    order: item.order,
                    overridden_rules: item.overridden_rules,
                }),
                Some(reason) => rejected.push(RejectedEffect {
                    effect_id: item.effect_id,
                    version: item.version,
                    reason,
                    rule: item.winner_rule,
                    overridden_rules: item.overridden_rules,
                }),
            }
        }
        Ok(WindowResolution {
            matched_rules: evaluated.matched_rules,
            effects,
            disabled: evaluated.disabled,
            rejected,
        })
    }

    /// Read-only diagnosis for one current visible window.
    #[allow(clippy::too_many_arguments)]
    pub fn explain(
        &self,
        window: &WindowFacts,
        catalog: &dyn PolicyCatalog,
        receipts: &EffectReceipts,
        preferences: &[PreferenceEntry],
        backend: Option<BackendFamily>,
        tier: Option<u8>,
    ) -> Result<ExplainSnapshot, PolicyError> {
        if !window.visible || !window.authorized {
            return Err(PolicyError::new(
                PolicyErrorKind::NotAvailable,
                "window is not visible or not authorized",
            ));
        }
        let evaluated = self.evaluate_window(window, catalog, preferences);
        let catalog_revision = catalog.catalog_revision();
        let capability_generation = catalog.capability_generation();
        let mut items = Vec::new();
        for item in evaluated.items {
            let policy_override = matches!(item.source, EffectSource::Policy { .. });
            let explained_source = if policy_override {
                ExplainedSource::PolicyOverride
            } else {
                ExplainedSource::Preference
            };
            if let Some(reason) = item.rejection {
                items.push(ExplainedItem {
                    effect_id: item.effect_id,
                    request_version: Some(item.version),
                    request_params: item.request_params,
                    resolved_params: None,
                    winner_rule: item.winner_rule,
                    overridden_rules: item.overridden_rules,
                    source: explained_source,
                    policy_override,
                    backend,
                    tier,
                    state: EffectState::Rejected,
                    actual: None,
                    off: true,
                    reason: Some(reason),
                    frame_id: None,
                });
                continue;
            }
            let evidence = receipts.get(&item.effect_id).filter(|receipt| {
                receipt.binding.login_instance == window.login_instance
                    && receipt.binding.login_generation == window.login_generation
                    && receipt.binding.domain == window.domain
                    && receipt.binding.host_generation == window.host_generation
                    && receipt.binding.capability_generation == capability_generation
                    && receipt.binding.window_generation == window.window_generation
                    && receipt.binding.policy_revision == self.revision
                    && receipt.binding.catalog_revision == catalog_revision
                    && receipt.binding.effect_version == item.version
            });
            let (state, actual, off, reason, frame_id, receipt_backend, receipt_tier) =
                match evidence {
                    Some(receipt) => (
                        receipt.state,
                        receipt.actual.clone(),
                        receipt.off,
                        receipt.reason.clone(),
                        receipt.frame_id,
                        receipt.backend,
                        receipt.tier,
                    ),
                    None => (EffectState::Pending, None, false, None, None, None, None),
                };
            items.push(ExplainedItem {
                effect_id: item.effect_id,
                request_version: Some(item.version),
                request_params: item.request_params,
                resolved_params: item.resolved_params,
                winner_rule: item.winner_rule,
                overridden_rules: item.overridden_rules,
                source: explained_source,
                policy_override,
                backend: receipt_backend.or(backend),
                tier: receipt_tier.or(tier),
                state,
                actual,
                off,
                reason,
                frame_id,
            });
        }
        let disabled = evaluated
            .disabled
            .into_iter()
            .map(|entry| ExplainedDisabled {
                effect_id: entry.effect_id,
                version: entry.version,
                rule: entry.rule,
                priority: entry.priority,
                overridden_rules: entry.overridden_rules,
            })
            .collect();
        Ok(ExplainSnapshot {
            policy_revision: self.revision,
            catalog_revision,
            capability_generation,
            host_generation: window.host_generation,
            window_generation: window.window_generation,
            matched_rules: evaluated.matched_rules,
            items,
            disabled,
        })
    }

    fn evaluate_window(
        &self,
        window: &WindowFacts,
        catalog: &dyn PolicyCatalog,
        preferences: &[PreferenceEntry],
    ) -> EvaluatedWindow {
        let mut matched: Vec<(usize, &PolicyRule)> = self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.match_spec.matches(window))
            .collect();
        matched.sort_by(|(_, left), (_, right)| left.rule.as_bytes().cmp(right.rule.as_bytes()));
        let matched_rules = matched.iter().map(|(_, rule)| rule.rule.clone()).collect();

        let mut per_effect: BTreeMap<String, Vec<Candidate<'_>>> = BTreeMap::new();
        for (_, rule) in &matched {
            for effect in &rule.effects {
                per_effect
                    .entry(effect.id.clone())
                    .or_default()
                    .push(Candidate { rule, effect });
            }
        }

        let mut items = Vec::new();
        let mut disabled = Vec::new();
        for (effect_id, mut candidates) in per_effect {
            candidates.sort_by(rank);
            let winner = &candidates[0];
            let overridden_rules = candidates[1..]
                .iter()
                .map(|candidate| candidate.rule.rule.clone())
                .collect::<Vec<_>>();
            match &winner.effect.op {
                RuleEffectOp::Disable => {
                    disabled.push(DisabledEffect {
                        effect_id,
                        version: winner.effect.version,
                        rule: winner.rule.rule.clone(),
                        priority: winner.rule.priority,
                        overridden_rules,
                    });
                }
                RuleEffectOp::Apply { params, order } => {
                    let state = catalog.pin_state(&effect_id, winner.effect.version);
                    let (resolved_params, rejection) = match state {
                        PinState::Registered => {
                            match catalog.definition(&effect_id, winner.effect.version) {
                                Some(definition) => match resolve_parameters(definition, params) {
                                    Ok(resolved) => (Some(resolved), None),
                                    Err(_) => (None, Some(EffectReason::InvalidParameter)),
                                },
                                None => (None, Some(EffectReason::InputDenied)),
                            }
                        }
                        PinState::Withdrawn => (None, Some(EffectReason::Withdrawn)),
                        PinState::Disabled | PinState::Unregistered => {
                            (None, Some(EffectReason::InputDenied))
                        }
                    };
                    items.push(EvaluatedItem {
                        effect_id,
                        version: winner.effect.version,
                        source: EffectSource::Policy {
                            rule: winner.rule.rule.clone(),
                            priority: winner.rule.priority,
                        },
                        request_params: params.clone(),
                        resolved_params,
                        winner_rule: Some(winner.rule.rule.clone()),
                        overridden_rules,
                        order: *order,
                        rejection,
                    });
                }
            }
        }

        let item_ids: BTreeSet<String> = items.iter().map(|item| item.effect_id.clone()).collect();
        let disabled_ids: BTreeSet<String> = disabled
            .iter()
            .map(|entry| entry.effect_id.clone())
            .collect();
        for preference in preferences {
            if item_ids.contains(&preference.effect_id)
                || disabled_ids.contains(&preference.effect_id)
            {
                continue;
            }
            let state = catalog.pin_state(&preference.effect_id, preference.version);
            let (resolved_params, rejection) = match state {
                PinState::Registered => match catalog
                    .definition(&preference.effect_id, preference.version)
                {
                    Some(definition) => match resolve_parameters(definition, &preference.params) {
                        Ok(resolved) => (Some(resolved), None),
                        Err(_) => (None, Some(EffectReason::IncompatibleVersion)),
                    },
                    None => (None, Some(EffectReason::IncompatibleVersion)),
                },
                PinState::Withdrawn => (None, Some(EffectReason::Withdrawn)),
                PinState::Disabled | PinState::Unregistered => {
                    (None, Some(EffectReason::InputDenied))
                }
            };
            items.push(EvaluatedItem {
                effect_id: preference.effect_id.clone(),
                version: preference.version,
                source: EffectSource::Preference,
                request_params: preference.params.clone(),
                resolved_params,
                winner_rule: None,
                overridden_rules: Vec::new(),
                order: 0,
                rejection,
            });
        }

        EvaluatedWindow {
            matched_rules,
            items,
            disabled,
        }
    }
}

struct EvaluatedWindow {
    matched_rules: Vec<String>,
    items: Vec<EvaluatedItem>,
    disabled: Vec<DisabledEffect>,
}

struct EvaluatedItem {
    effect_id: String,
    version: PackageVersion,
    source: EffectSource,
    request_params: BTreeMap<String, ParamValue>,
    resolved_params: Option<ResolvedParameters>,
    winner_rule: Option<String>,
    overridden_rules: Vec<String>,
    order: i32,
    rejection: Option<EffectReason>,
}

type ResolvedParameters = BTreeMap<String, ParamValue>;

fn rank(left: &Candidate<'_>, right: &Candidate<'_>) -> std::cmp::Ordering {
    right
        .rule
        .priority
        .cmp(&left.rule.priority)
        .then_with(|| {
            right
                .rule
                .match_spec
                .tier()
                .cmp(&left.rule.match_spec.tier())
        })
        .then_with(|| {
            right
                .rule
                .match_spec
                .field_count()
                .cmp(&left.rule.match_spec.field_count())
        })
        .then_with(|| left.rule.rule.as_bytes().cmp(right.rule.rule.as_bytes()))
}

struct Candidate<'a> {
    rule: &'a PolicyRule,
    effect: &'a RuleEffect,
}

struct Epoch {
    catalog_revision: u64,
    capability_generation: u64,
    permission_generation: u64,
}

impl Epoch {
    fn capture(catalog: &dyn PolicyCatalog) -> Self {
        Self {
            catalog_revision: catalog.catalog_revision(),
            capability_generation: catalog.capability_generation(),
            permission_generation: catalog.permission_generation(),
        }
    }

    fn ensure_unchanged(&self, catalog: &dyn PolicyCatalog) -> Result<(), PolicyError> {
        if self.catalog_revision != catalog.catalog_revision()
            || self.capability_generation != catalog.capability_generation()
            || self.permission_generation != catalog.permission_generation()
        {
            return Err(PolicyError::new(
                PolicyErrorKind::StaleRevision,
                "catalog or permission state changed during policy validation",
            ));
        }
        Ok(())
    }
}

fn validate_rules(rules: &[PolicyRule], catalog: &dyn PolicyCatalog) -> Result<(), PolicyError> {
    for (index, rule) in rules.iter().enumerate() {
        if let Some(pin) = &rule.match_spec.window {
            if !catalog.window_visible(pin) {
                return Err(PolicyError::new(
                    PolicyErrorKind::NotAvailable,
                    "pinned window is not a current visible instance",
                )
                .with_rule(index, &rule.rule)
                .at("match.window"));
            }
        }
        for effect in &rule.effects {
            let state = catalog.pin_state(&effect.id, effect.version);
            match &effect.op {
                RuleEffectOp::Apply { params, .. } => {
                    if state != PinState::Registered {
                        return Err(PolicyError::new(
                            PolicyErrorKind::NotRegistered,
                            format!(
                                "effect {} version {} is not registered (state {state:?})",
                                effect.id, effect.version
                            ),
                        )
                        .with_rule(index, &rule.rule)
                        .at("effects"));
                    }
                    let Some(definition) = catalog.definition(&effect.id, effect.version) else {
                        return Err(PolicyError::new(
                            PolicyErrorKind::NotRegistered,
                            format!("effect {} has no current definition", effect.id),
                        )
                        .with_rule(index, &rule.rule)
                        .at("effects"));
                    };
                    for (name, value) in params {
                        let Some(spec) = definition.param(name) else {
                            return Err(PolicyError::invalid(format!(
                                "effect {} has no parameter {name}",
                                effect.id
                            ))
                            .with_rule(index, &rule.rule)
                            .at("effects.params"));
                        };
                        if spec.validate(value).is_err() {
                            return Err(PolicyError::invalid(format!(
                                "parameter {name} for effect {} is outside its schema",
                                effect.id
                            ))
                            .with_rule(index, &rule.rule)
                            .at("effects.params"));
                        }
                    }
                }
                RuleEffectOp::Disable => {
                    if !matches!(state, PinState::Registered | PinState::Disabled) {
                        return Err(PolicyError::new(
                            PolicyErrorKind::NotRegistered,
                            format!(
                                "disable reference {} version {} is not registered or disabled",
                                effect.id, effect.version
                            ),
                        )
                        .with_rule(index, &rule.rule)
                        .at("effects"));
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_policy_file(bytes: &[u8]) -> Result<PolicyFile, PolicyError> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::invalid(format!(
            "policy file is {} bytes, limit is {MAX_POLICY_BYTES}",
            bytes.len()
        )));
    }
    let value = parse_strict(bytes).map_err(|error| {
        PolicyError::invalid(format!(
            "invalid policy JSON at byte {}: {}",
            error.offset, error.message
        ))
    })?;
    let fields = object_fields(&value, "policy")?;
    check_allowed(fields, &["format", "rules"], "policy")?;
    let format = required(fields, "format", "policy")?
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| PolicyError::invalid("format must be an integer").at("format"))?;
    if format != POLICY_FORMAT {
        return Err(
            PolicyError::invalid(format!("unsupported policy format {format}")).at("format"),
        );
    }
    let rule_values = required(fields, "rules", "policy")?
        .as_array()
        .ok_or_else(|| PolicyError::invalid("rules must be an array").at("rules"))?;
    if rule_values.len() > MAX_POLICY_RULES {
        return Err(PolicyError::invalid(format!(
            "policy has {} rules, limit is {MAX_POLICY_RULES}",
            rule_values.len()
        ))
        .at("rules"));
    }
    let mut seen_rules = BTreeSet::new();
    let mut rules = Vec::with_capacity(rule_values.len());
    for (index, rule_value) in rule_values.iter().enumerate() {
        let rule = parse_rule(rule_value).map_err(|error| {
            let rule_name = error.rule.clone().unwrap_or_else(|| format!("#{index}"));
            error.with_rule(index, &rule_name)
        })?;
        if !seen_rules.insert(rule.rule.clone()) {
            return Err(
                PolicyError::invalid(format!("duplicate rule id {}", rule.rule))
                    .with_rule(index, &rule.rule)
                    .at("rule"),
            );
        }
        rules.push(rule);
    }
    Ok(PolicyFile { format, rules })
}

fn parse_rule(value: &JsonValue) -> Result<PolicyRule, PolicyError> {
    let fields = object_fields(value, "rule")?;
    check_allowed(fields, &["rule", "priority", "match", "effects"], "rule")?;
    let rule = required(fields, "rule", "rule")?
        .as_str()
        .ok_or_else(|| PolicyError::invalid("rule must be a string").at("rule"))?
        .to_string();
    if rule.is_empty()
        || rule.len() > MAX_RULE_ID_BYTES
        || !rule.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
        })
    {
        return Err(PolicyError::invalid(
            "rule id must be 1-64 ASCII bytes of lowercase letters, digits, dots or hyphens",
        )
        .at("rule"));
    }
    let priority = required(fields, "priority", "rule")?
        .as_i32()
        .ok_or_else(|| PolicyError::invalid("priority must be an int32").at("priority"))?;
    let match_spec = parse_match(required(fields, "match", "rule")?)?;
    let effect_values = required(fields, "effects", "rule")?
        .as_array()
        .ok_or_else(|| PolicyError::invalid("effects must be an array").at("effects"))?;
    if effect_values.is_empty() || effect_values.len() > MAX_RULE_EFFECTS {
        return Err(
            PolicyError::invalid(format!("rule must have 1-{MAX_RULE_EFFECTS} effects"))
                .at("effects"),
        );
    }
    let mut seen_effects = BTreeSet::new();
    let mut effects = Vec::with_capacity(effect_values.len());
    for effect_value in effect_values {
        let effect = parse_effect(effect_value)?;
        if !seen_effects.insert(effect.id.clone()) {
            return Err(
                PolicyError::invalid(format!("duplicate effect id {} in rule", effect.id))
                    .at("effects"),
            );
        }
        effects.push(effect);
    }
    Ok(PolicyRule {
        rule,
        priority,
        match_spec,
        effects,
    })
}

fn parse_match(value: &JsonValue) -> Result<RuleMatch, PolicyError> {
    let fields = object_fields(value, "match")?;
    check_allowed(fields, &["window", "app", "kind", "title"], "match")?;
    if fields.is_empty() {
        return Err(PolicyError::invalid("match must contain at least one item").at("match"));
    }
    let mut match_spec = RuleMatch {
        window: None,
        app: None,
        kind: None,
        title: None,
    };
    for (key, value) in fields {
        match key.as_str() {
            "window" => {
                match_spec.window = Some(parse_window_pin(value)?);
            }
            "app" => {
                let text = value
                    .as_str()
                    .ok_or_else(|| PolicyError::invalid("app must be a string").at("match.app"))?;
                check_display_string(text, "match.app")?;
                let valid_prefix = text
                    .strip_prefix("wayland:")
                    .or_else(|| text.strip_prefix("x11:"))
                    .is_some_and(|rest| !rest.is_empty());
                if !valid_prefix {
                    return Err(PolicyError::invalid(
                        "app must be wayland:<app-id> or x11:<class>",
                    )
                    .at("match.app"));
                }
                match_spec.app = Some(text.to_string());
            }
            "kind" => {
                let text = value.as_str().ok_or_else(|| {
                    PolicyError::invalid("kind must be a string").at("match.kind")
                })?;
                let kind = WindowKind::parse(text).ok_or_else(|| {
                    PolicyError::invalid("kind must be normal or dialog").at("match.kind")
                })?;
                match_spec.kind = Some(kind);
            }
            "title" => {
                let text = value.as_str().ok_or_else(|| {
                    PolicyError::invalid("title must be a string").at("match.title")
                })?;
                check_display_string(text, "match.title")?;
                match_spec.title = Some(text.to_string());
            }
            _ => unreachable!("already checked allowed keys"),
        }
    }
    Ok(match_spec)
}

fn parse_window_pin(value: &JsonValue) -> Result<WindowPin, PolicyError> {
    let fields = object_fields(value, "match.window")?;
    check_allowed(fields, &["kind", "id", "generation"], "match.window")?;
    let kind = required(fields, "kind", "match.window")?
        .as_str()
        .ok_or_else(|| PolicyError::invalid("kind must be a string").at("match.window.kind"))?;
    if kind != "window" {
        return Err(
            PolicyError::invalid("match.window.kind must be window").at("match.window.kind")
        );
    }
    let id = required(fields, "id", "match.window")?
        .as_str()
        .ok_or_else(|| PolicyError::invalid("id must be a string").at("match.window.id"))?;
    if !is_lower_hex_32(id) {
        return Err(
            PolicyError::invalid("match.window.id must be 32 lowercase hex characters")
                .at("match.window.id"),
        );
    }
    let generation = required(fields, "generation", "match.window")?
        .as_str()
        .ok_or_else(|| {
            PolicyError::invalid("generation must be a string").at("match.window.generation")
        })?;
    if !is_lower_hex_32(generation) {
        return Err(PolicyError::invalid(
            "match.window.generation must be 32 lowercase hex characters",
        )
        .at("match.window.generation"));
    }
    Ok(WindowPin {
        id: id.to_string(),
        generation: generation.to_string(),
    })
}

fn parse_effect(value: &JsonValue) -> Result<RuleEffect, PolicyError> {
    let fields = object_fields(value, "effect")?;
    check_allowed(
        fields,
        &["id", "version", "op", "params", "order"],
        "effect",
    )?;
    let id = required(fields, "id", "effect")?
        .as_str()
        .ok_or_else(|| PolicyError::invalid("id must be a string").at("effects.id"))?
        .to_string();
    if id.is_empty()
        || id.len() > MAX_EFFECT_ID_BYTES
        || id.contains(char::is_whitespace)
        || !id.is_ascii()
    {
        return Err(
            PolicyError::invalid("effect id must be 1-128 ASCII bytes without whitespace")
                .at("effects.id"),
        );
    }
    let version_text = required(fields, "version", "effect")?
        .as_str()
        .ok_or_else(|| PolicyError::invalid("version must be a string").at("effects.version"))?;
    let version = PackageVersion::parse(version_text).ok_or_else(|| {
        PolicyError::invalid("version must be exact MAJOR.MINOR.PATCH").at("effects.version")
    })?;
    let op = required(fields, "op", "effect")?
        .as_str()
        .ok_or_else(|| PolicyError::invalid("op must be a string").at("effects.op"))?;
    match op {
        "apply" => {
            let params = match fields.iter().find(|(key, _)| key == "params") {
                Some((_, value)) => parse_params(value)?,
                None => BTreeMap::new(),
            };
            let order = match fields.iter().find(|(key, _)| key == "order") {
                Some((_, value)) => value.as_i32().ok_or_else(|| {
                    PolicyError::invalid("order must be an int32").at("effects.order")
                })?,
                None => 0,
            };
            Ok(RuleEffect {
                id,
                version,
                op: RuleEffectOp::Apply { params, order },
            })
        }
        "disable" => {
            if fields
                .iter()
                .any(|(key, _)| key == "params" || key == "order")
            {
                return Err(
                    PolicyError::invalid("disable must not carry params or order").at("effects"),
                );
            }
            Ok(RuleEffect {
                id,
                version,
                op: RuleEffectOp::Disable,
            })
        }
        _ => Err(PolicyError::invalid("op must be apply or disable").at("effects.op")),
    }
}

fn parse_params(value: &JsonValue) -> Result<BTreeMap<String, ParamValue>, PolicyError> {
    let fields = object_fields(value, "effects.params")?;
    let mut params = BTreeMap::new();
    for (name, raw) in fields {
        if name.is_empty() || name.len() > 32 || !name.is_ascii() {
            return Err(
                PolicyError::invalid("parameter names must be 1-32 ASCII bytes")
                    .at("effects.params"),
            );
        }
        let parsed = match raw {
            JsonValue::Number { value, .. } if value.is_finite() => ParamValue::Number(*value),
            JsonValue::Bool(value) => ParamValue::Bool(*value),
            JsonValue::Array(items) if items.len() == 4 => {
                let mut color = [0.0f64; 4];
                for (slot, item) in color.iter_mut().zip(items) {
                    let JsonValue::Number { value, .. } = item else {
                        return Err(PolicyError::invalid("RGBA parameters must be four numbers")
                            .at("effects.params"));
                    };
                    if !value.is_finite() {
                        return Err(PolicyError::invalid("RGBA components must be finite")
                            .at("effects.params"));
                    }
                    *slot = *value;
                }
                ParamValue::Rgba(color)
            }
            _ => {
                return Err(PolicyError::invalid(format!(
                    "parameter {name} has an unsupported JSON value"
                ))
                .at("effects.params"));
            }
        };
        params.insert(name.clone(), parsed);
    }
    Ok(params)
}

fn object_fields<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a [(String, JsonValue)], PolicyError> {
    value
        .as_object()
        .ok_or_else(|| PolicyError::invalid(format!("{context} must be an object")))
}

fn check_allowed(
    fields: &[(String, JsonValue)],
    allowed: &[&str],
    context: &str,
) -> Result<(), PolicyError> {
    for (key, _) in fields {
        if !allowed.contains(&key.as_str()) {
            return Err(
                PolicyError::invalid(format!("{context} has unknown key {key}"))
                    .at(format!("{context}.{key}")),
            );
        }
    }
    Ok(())
}

fn required<'a>(
    fields: &'a [(String, JsonValue)],
    name: &str,
    context: &str,
) -> Result<&'a JsonValue, PolicyError> {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
        .ok_or_else(|| PolicyError::invalid(format!("{context} is missing {name}")).at(name))
}

fn check_display_string(text: &str, field: &str) -> Result<(), PolicyError> {
    if text.len() > MAX_MATCH_STRING_BYTES {
        return Err(PolicyError::invalid(format!(
            "{field} exceeds {MAX_MATCH_STRING_BYTES} UTF-8 bytes"
        ))
        .at(field));
    }
    if text.chars().any(char::is_control) {
        return Err(PolicyError::invalid(format!("{field} contains control characters")).at(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect_catalog::{
        EffectCatalog, FrameEffectEvidence, ReceiptBinding, ReceiptUpdate,
    };
    use std::cell::Cell;

    fn version(text: &str) -> PackageVersion {
        PackageVersion::parse(text).expect("valid test version")
    }

    fn pin(id: &str, generation: &str) -> WindowPin {
        WindowPin {
            id: id.to_string(),
            generation: generation.to_string(),
        }
    }

    fn window_facts(window: WindowPin) -> WindowFacts {
        WindowFacts {
            login_instance: 7,
            login_generation: 2,
            domain: 11,
            host_generation: HostGeneration::from_bytes([9; 16]).expect("nonzero generation"),
            window,
            window_generation: 3,
            app: "wayland:demo".to_string(),
            kind: Some(WindowKind::Normal),
            title: Some("Demo".to_string()),
            visible: true,
            authorized: true,
        }
    }

    struct TestCatalog {
        inner: EffectCatalog,
        pins: BTreeMap<(String, PackageVersion), PinState>,
        visible: BTreeSet<(String, String)>,
        permission_generation: u64,
        revision: Cell<u64>,
        bump_on_lookup: Cell<bool>,
    }

    impl TestCatalog {
        fn new() -> Self {
            let inner = EffectCatalog::new();
            let revision = inner.revision();
            let mut pins = BTreeMap::new();
            for id in [
                "window.rounded-corners",
                "window.shadow",
                "window.backdrop-blur",
            ] {
                pins.insert((id.to_string(), version("1.0.0")), PinState::Registered);
            }
            Self {
                inner,
                pins,
                visible: BTreeSet::new(),
                permission_generation: 1,
                revision: Cell::new(revision),
                bump_on_lookup: Cell::new(false),
            }
        }

        fn set_pin(&mut self, id: &str, version_text: &str, state: PinState) {
            self.pins
                .insert((id.to_string(), version(version_text)), state);
        }

        fn make_visible(&mut self, window: &WindowPin) {
            self.visible
                .insert((window.id.clone(), window.generation.clone()));
        }

        fn bump_revision(&self) {
            self.revision.set(self.revision.get() + 1);
        }
    }

    impl PolicyCatalog for TestCatalog {
        fn catalog_revision(&self) -> u64 {
            self.revision.get()
        }

        fn capability_generation(&self) -> u64 {
            self.inner.capability_generation()
        }

        fn permission_generation(&self) -> u64 {
            self.permission_generation
        }

        fn window_visible(&self, pin: &WindowPin) -> bool {
            self.visible
                .contains(&(pin.id.clone(), pin.generation.clone()))
        }

        fn pin_state(&self, id: &str, version: PackageVersion) -> PinState {
            self.pins
                .get(&(id.to_string(), version))
                .copied()
                .unwrap_or(PinState::Unregistered)
        }

        fn definition(&self, id: &str, version: PackageVersion) -> Option<&EffectDefinition> {
            if self.bump_on_lookup.get() {
                self.bump_revision();
            }
            self.inner.lookup(id, version)
        }
    }

    fn rounded_policy(rule: &str, priority: i32, radius: f64) -> String {
        format!(
            r#"{{"format":1,"rules":[{{"rule":"{rule}","priority":{priority},"match":{{"app":"wayland:demo"}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":{radius}}}}}]}}]}}"#
        )
    }

    fn catalog_with_window() -> (TestCatalog, WindowPin) {
        let mut catalog = TestCatalog::new();
        let pin = pin(
            "0102030405060708090a0b0c0d0e0f10",
            "1112131415161718191a1b1c1d1e1f20",
        );
        catalog.make_visible(&pin);
        (catalog, pin)
    }

    #[test]
    fn parse_rejects_duplicate_keys_and_unknown_fields() {
        let duplicate = br#"{"format":1,"format":1,"rules":[]}"#;
        let error = PolicyEngine::parse(duplicate).expect_err("duplicate key must fail");
        assert_eq!(error.kind, PolicyErrorKind::InvalidArgument);

        let unknown = br#"{"format":1,"rules":[],"script":"x"}"#;
        let error = PolicyEngine::parse(unknown).expect_err("unknown key must fail");
        assert_eq!(error.kind, PolicyErrorKind::InvalidArgument);

        let bad_format = br#"{"format":2,"rules":[]}"#;
        assert_eq!(
            PolicyEngine::parse(bad_format).expect_err("format 2").kind,
            PolicyErrorKind::InvalidArgument
        );

        let empty_match = br#"{"format":1,"rules":[{"rule":"a","priority":0,"match":{},"effects":[{"id":"window.shadow","version":"1.0.0","op":"apply"}]}]}"#;
        assert_eq!(
            PolicyEngine::parse(empty_match)
                .expect_err("empty match")
                .kind,
            PolicyErrorKind::InvalidArgument
        );

        let upper_hex = br#"{"format":1,"rules":[{"rule":"a","priority":0,"match":{"window":{"kind":"window","id":"ABCDEF01234567890123456789012345","generation":"0102030405060708090a0b0c0d0e0f10"}},"effects":[{"id":"window.shadow","version":"1.0.0","op":"apply"}]}]}"#;
        assert_eq!(
            PolicyEngine::parse(upper_hex)
                .expect_err("uppercase hex")
                .kind,
            PolicyErrorKind::InvalidArgument
        );

        let extra_window_key = br#"{"format":1,"rules":[{"rule":"a","priority":0,"match":{"window":{"kind":"window","id":"0102030405060708090a0b0c0d0e0f10","generation":"0102030405060708090a0b0c0d0e0f10","seat":1}},"effects":[{"id":"window.shadow","version":"1.0.0","op":"apply"}]}]}"#;
        assert_eq!(
            PolicyEngine::parse(extra_window_key)
                .expect_err("extra key")
                .kind,
            PolicyErrorKind::InvalidArgument
        );

        let disable_with_params = br#"{"format":1,"rules":[{"rule":"a","priority":0,"match":{"app":"wayland:demo"},"effects":[{"id":"window.shadow","version":"1.0.0","op":"disable","params":{}}]}]}"#;
        assert_eq!(
            PolicyEngine::parse(disable_with_params)
                .expect_err("disable params")
                .kind,
            PolicyErrorKind::InvalidArgument
        );

        let bad_version = br#"{"format":1,"rules":[{"rule":"a","priority":0,"match":{"app":"wayland:demo"},"effects":[{"id":"window.shadow","version":"1.0","op":"apply"}]}]}"#;
        assert_eq!(
            PolicyEngine::parse(bad_version)
                .expect_err("bad version")
                .kind,
            PolicyErrorKind::InvalidArgument
        );
    }

    #[test]
    fn reload_is_atomic_and_requires_current_revision() {
        let (catalog, _) = catalog_with_window();
        let mut engine = PolicyEngine::new();

        let error = engine
            .reload(rounded_policy("a", 0, 4.0).as_bytes(), 1, &catalog)
            .expect_err("wrong expected revision");
        assert_eq!(error.kind, PolicyErrorKind::StaleRevision);
        assert_eq!(engine.revision(), 0);

        let revision = engine
            .reload(rounded_policy("a", 0, 4.0).as_bytes(), 0, &catalog)
            .expect("valid reload");
        assert_eq!(revision, 1);
        assert_eq!(engine.rules().len(), 1);

        let error = engine
            .reload(b"{not json", 1, &catalog)
            .expect_err("broken file must not replace rules");
        assert_eq!(error.kind, PolicyErrorKind::InvalidArgument);
        assert_eq!(engine.revision(), 1);
        assert_eq!(engine.rules()[0].rule, "a");

        let unknown_effect = br#"{"format":1,"rules":[{"rule":"b","priority":0,"match":{"app":"wayland:demo"},"effects":[{"id":"window.unknown","version":"1.0.0","op":"apply"}]}]}"#;
        let error = engine
            .reload(unknown_effect, 1, &catalog)
            .expect_err("unregistered package must fail");
        assert_eq!(error.kind, PolicyErrorKind::NotRegistered);
        assert_eq!(error.rule.as_deref(), Some("b"));
        assert_eq!(engine.revision(), 1);

        let out_of_range = rounded_policy("b", 0, 99.0);
        let error = engine
            .reload(out_of_range.as_bytes(), 1, &catalog)
            .expect_err("out of range radius must fail");
        assert_eq!(error.kind, PolicyErrorKind::InvalidArgument);
        assert_eq!(engine.revision(), 1);
    }

    #[test]
    fn reload_rejects_invisible_pinned_window() {
        let (catalog, _) = catalog_with_window();
        let mut engine = PolicyEngine::new();
        let file = br#"{"format":1,"rules":[{"rule":"pin","priority":0,"match":{"window":{"kind":"window","id":"ffffffffffffffffffffffffffffffff","generation":"0102030405060708090a0b0c0d0e0f10"}},"effects":[{"id":"window.rounded-corners","version":"1.0.0","op":"apply"}]}]}"#;
        let error = engine
            .reload(file, 0, &catalog)
            .expect_err("invisible window must fail");
        assert_eq!(error.kind, PolicyErrorKind::NotAvailable);
        assert_eq!(engine.revision(), 0);
    }

    #[test]
    fn reload_rejects_state_change_during_validation() {
        let (catalog, _) = catalog_with_window();
        catalog.bump_on_lookup.set(true);
        let mut engine = PolicyEngine::new();
        let error = engine
            .reload(rounded_policy("a", 0, 4.0).as_bytes(), 0, &catalog)
            .expect_err("catalog change must reject");
        assert_eq!(error.kind, PolicyErrorKind::StaleRevision);
        assert_eq!(engine.revision(), 0);
    }

    #[test]
    fn rollback_is_a_new_revision_and_checks_current_catalog() {
        let (mut catalog, _) = catalog_with_window();
        let mut engine = PolicyEngine::new();
        engine
            .reload(rounded_policy("a", 0, 4.0).as_bytes(), 0, &catalog)
            .expect("first reload");
        engine
            .reload(rounded_policy("b", 0, 8.0).as_bytes(), 1, &catalog)
            .expect("second reload");
        assert_eq!(engine.rules()[0].rule, "b");

        let revision = engine.rollback(2, &catalog).expect("rollback");
        assert_eq!(revision, 3);
        assert_eq!(engine.rules()[0].rule, "a");

        catalog.set_pin("window.rounded-corners", "1.0.0", PinState::Withdrawn);
        let error = engine
            .rollback(3, &catalog)
            .expect_err("withdrawn package cannot be restored");
        assert_eq!(error.kind, PolicyErrorKind::NotRegistered);
        assert_eq!(engine.revision(), 3);
    }

    #[test]
    fn winner_uses_priority_specificity_and_rule_id_without_merging() {
        let (catalog, pin) = catalog_with_window();
        let mut engine = PolicyEngine::new();
        let file = format!(
            r#"{{"format":1,"rules":[
              {{"rule":"zeta","priority":5,"match":{{"app":"wayland:demo"}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":8}}}}]}},
              {{"rule":"alpha","priority":5,"match":{{"app":"wayland:demo"}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":12}}}}]}},
              {{"rule":"meta","priority":5,"match":{{"kind":"normal"}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":16}}}}]}},
              {{"rule":"pinned","priority":4,"match":{{"window":{{"kind":"window","id":"{}","generation":"{}"}}}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":20}}}}]}}
            ]}}"#,
            pin.id, pin.generation
        );
        engine
            .reload(file.as_bytes(), 0, &catalog)
            .expect("valid policy");
        let facts = window_facts(pin.clone());
        let resolution = engine
            .resolve(&facts, &catalog, &[])
            .expect("visible window resolves");
        assert_eq!(resolution.matched_rules.len(), 4);
        let effect = &resolution.effects[0];
        assert_eq!(effect.effect_id, "window.rounded-corners");
        assert_eq!(effect.params["radius_dp"], ParamValue::Number(12.0));
        assert_eq!(
            effect.source,
            EffectSource::Policy {
                rule: "alpha".to_string(),
                priority: 5
            }
        );
        assert_eq!(effect.overridden_rules, vec!["zeta", "meta", "pinned"]);

        // A higher-priority metadata rule beats a lower-priority pinned rule:
        // specificity only breaks ties within the same priority.
        let mut pinned_wins = PolicyEngine::new();
        let file = format!(
            r#"{{"format":1,"rules":[
              {{"rule":"meta","priority":7,"match":{{"kind":"normal"}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":16}}}}]}},
              {{"rule":"pinned","priority":6,"match":{{"window":{{"kind":"window","id":"{}","generation":"{}"}}}},"effects":[{{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{{"radius_dp":20}}}}]}}
            ]}}"#,
            pin.id, pin.generation
        );
        pinned_wins
            .reload(file.as_bytes(), 0, &catalog)
            .expect("valid policy");
        let resolution = pinned_wins
            .resolve(&facts, &catalog, &[])
            .expect("visible window resolves");
        assert_eq!(
            resolution.effects[0].params["radius_dp"],
            ParamValue::Number(16.0)
        );
        assert_eq!(
            resolution.effects[0].source,
            EffectSource::Policy {
                rule: "meta".to_string(),
                priority: 7
            }
        );
    }

    #[test]
    fn disable_blocks_all_versions_and_preferences_but_not_other_ids() {
        let (mut catalog, pin) = catalog_with_window();
        catalog.set_pin("window.rounded-corners", "2.0.0", PinState::Disabled);
        let mut engine = PolicyEngine::new();
        let file = br#"{"format":1,"rules":[{"rule":"kill","priority":1,"match":{"app":"wayland:demo"},"effects":[{"id":"window.rounded-corners","version":"1.0.0","op":"disable"}]}]}"#;
        engine.reload(file, 0, &catalog).expect("disable pin");
        let preferences = vec![
            PreferenceEntry {
                effect_id: "window.rounded-corners".to_string(),
                version: version("2.0.0"),
                params: BTreeMap::new(),
            },
            PreferenceEntry {
                effect_id: "window.shadow".to_string(),
                version: version("1.0.0"),
                params: BTreeMap::new(),
            },
        ];
        let resolution = engine
            .resolve(&window_facts(pin), &catalog, &preferences)
            .expect("visible window");
        assert_eq!(resolution.disabled.len(), 1);
        assert_eq!(resolution.disabled[0].effect_id, "window.rounded-corners");
        assert_eq!(resolution.effects.len(), 1);
        assert_eq!(resolution.effects[0].effect_id, "window.shadow");
        assert_eq!(resolution.effects[0].source, EffectSource::Preference);

        // A disable row cannot reference an unregistered or withdrawn pin.
        let mut engine2 = PolicyEngine::new();
        let unregistered = br#"{"format":1,"rules":[{"rule":"kill","priority":1,"match":{"app":"wayland:demo"},"effects":[{"id":"window.backdrop-blur","version":"9.0.0","op":"disable"}]}]}"#;
        assert_eq!(
            engine2
                .reload(unregistered, 0, &catalog)
                .expect_err("unregistered disable")
                .kind,
            PolicyErrorKind::NotRegistered
        );
    }

    #[test]
    fn explain_distinguishes_policy_override_from_saved_preference() {
        let (catalog, pin) = catalog_with_window();
        let mut engine = PolicyEngine::new();
        engine
            .reload(rounded_policy("a", 0, 6.0).as_bytes(), 0, &catalog)
            .expect("valid policy");
        let facts = window_facts(pin);
        let preferences = vec![
            PreferenceEntry {
                effect_id: "window.rounded-corners".to_string(),
                version: version("1.0.0"),
                params: BTreeMap::from([("radius_dp".to_string(), ParamValue::Number(16.0))]),
            },
            PreferenceEntry {
                effect_id: "window.shadow".to_string(),
                version: version("1.0.0"),
                params: BTreeMap::from([("blur_radius_dp".to_string(), ParamValue::Number(4.0))]),
            },
        ];
        let mut receipts = EffectReceipts::new();
        let snapshot = engine
            .explain(
                &facts,
                &catalog,
                &receipts,
                &preferences,
                Some(BackendFamily::OpenGl),
                Some(1),
            )
            .expect("visible window explains");
        assert_eq!(snapshot.policy_revision, 1);
        let rounded = snapshot
            .items
            .iter()
            .find(|item| item.effect_id == "window.rounded-corners")
            .expect("rounded item");
        assert!(rounded.policy_override);
        assert_eq!(rounded.source, ExplainedSource::PolicyOverride);
        assert_eq!(
            rounded.request_params["radius_dp"],
            ParamValue::Number(6.0),
            "policy request is not rewritten from the preference"
        );
        assert_eq!(rounded.state, EffectState::Pending);
        assert!(rounded.actual.is_none());
        assert!(rounded.frame_id.is_none());

        let shadow = snapshot
            .items
            .iter()
            .find(|item| item.effect_id == "window.shadow")
            .expect("shadow item");
        assert!(!shadow.policy_override);
        assert_eq!(shadow.source, ExplainedSource::Preference);

        // Only a complete frame matching the current snapshot proves actuals.
        receipts.request(
            ReceiptBinding {
                login_instance: facts.login_instance,
                login_generation: facts.login_generation,
                domain: facts.domain,
                host_generation: facts.host_generation,
                capability_generation: catalog.capability_generation(),
                window_generation: facts.window_generation,
                policy_revision: 1,
                catalog_revision: catalog.catalog_revision(),
                effect_id: "window.rounded-corners".to_string(),
                effect_version: version("1.0.0"),
            },
            BTreeMap::from([("radius_dp".to_string(), ParamValue::Number(6.0))]),
        );
        let applied = FrameEffectEvidence {
            frame_id: 41,
            host_generation: facts.host_generation,
            capability_generation: catalog.capability_generation(),
            window_generation: facts.window_generation,
            policy_revision: 1,
            complete: true,
            sync_verified: true,
            authorized: true,
            state: EffectState::Applied,
            actual: BTreeMap::from([("radius_dp".to_string(), ParamValue::Number(6.0))]),
            off: false,
            reason: None,
            backend: BackendFamily::OpenGl,
            tier: 1,
        };
        assert!(matches!(
            receipts.apply_frame("window.rounded-corners", &applied),
            ReceiptUpdate::Applied(41)
        ));
        let snapshot = engine
            .explain(&facts, &catalog, &receipts, &preferences, None, None)
            .expect("visible window explains");
        let rounded = snapshot
            .items
            .iter()
            .find(|item| item.effect_id == "window.rounded-corners")
            .expect("rounded item");
        assert_eq!(rounded.state, EffectState::Applied);
        assert_eq!(rounded.frame_id, Some(41));
        assert_eq!(
            rounded.actual.as_ref().unwrap()["radius_dp"],
            ParamValue::Number(6.0)
        );
        assert_eq!(rounded.backend, Some(BackendFamily::OpenGl));
    }

    #[test]
    fn explain_does_not_leak_invisible_windows_or_stale_receipts() {
        let (mut catalog, pin) = catalog_with_window();
        let mut engine = PolicyEngine::new();
        engine
            .reload(rounded_policy("a", 0, 6.0).as_bytes(), 0, &catalog)
            .expect("valid policy");
        let facts = window_facts(pin.clone());
        let mut hidden = facts.clone();
        hidden.visible = false;
        assert_eq!(
            engine
                .explain(&hidden, &catalog, &EffectReceipts::new(), &[], None, None)
                .expect_err("invisible window")
                .kind,
            PolicyErrorKind::NotAvailable
        );
        assert_eq!(
            engine
                .resolve(&hidden, &catalog, &[])
                .expect_err("invisible window")
                .kind,
            PolicyErrorKind::NotAvailable
        );

        let mut receipts = EffectReceipts::new();
        let binding = ReceiptBinding {
            login_instance: facts.login_instance,
            login_generation: facts.login_generation,
            domain: facts.domain,
            host_generation: facts.host_generation,
            capability_generation: catalog.capability_generation(),
            window_generation: facts.window_generation,
            policy_revision: 0,
            catalog_revision: catalog.catalog_revision(),
            effect_id: "window.rounded-corners".to_string(),
            effect_version: version("1.0.0"),
        };
        receipts.request(binding, BTreeMap::new());
        let snapshot = engine
            .explain(&facts, &catalog, &receipts, &[], None, None)
            .expect("visible window");
        let rounded = &snapshot.items[0];
        assert_eq!(rounded.state, EffectState::Pending);
        assert!(rounded.actual.is_none());
        assert!(rounded.frame_id.is_none());

        // Withdrawing the pinned package turns the item into rejected/withdrawn
        // and does not restore a lower rule or saved preference.
        catalog.set_pin("window.rounded-corners", "1.0.0", PinState::Withdrawn);
        let snapshot = engine
            .explain(&facts, &catalog, &receipts, &[], None, None)
            .expect("visible window");
        let rounded = &snapshot.items[0];
        assert_eq!(rounded.state, EffectState::Rejected);
        assert_eq!(rounded.reason, Some(EffectReason::Withdrawn));
        assert_eq!(rounded.request_version, Some(version("1.0.0")));
        assert!(rounded.actual.is_none());
    }
}
