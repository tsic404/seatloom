//! Invocation requests, asynchronous extension replies and validated plans.
//!
//! The compositor states request correlation, entry, object and snapshot,
//! session, instance, capability, config generation/revision and a deadline on
//! the shared monotonic clock. Extensions return plans bound to the same
//! request. The host checks capability, shape and budget; the compositor
//! re-verifies allowed action, generation, target, deadline and snapshot
//! revision before a plan is applied.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{
    ActionId, CapabilityGeneration, ClockId, ConfigGeneration, ConfigRevision, EntryId,
    InstanceGeneration, InstanceReference, MonotonicTick, NodeName, ObjectGeneration,
    ObjectReference, ParamName, RequestId, RequestRevision, SnapshotRevision,
};
use crate::limits::HostLimits;
use crate::manifest::{
    validate_graph_shape, EntryCategory, EntrySpec, GraphError, ParamKind, ParamSchema,
};
use crate::view::LogicalRect;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deadline {
    pub clock: ClockId,
    pub tick: MonotonicTick,
}

impl Deadline {
    pub fn new(clock: ClockId, tick: MonotonicTick) -> Self {
        Self { clock, tick }
    }

    pub fn is_expired(&self, now: MonotonicTick) -> bool {
        now >= self.tick
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimit {
    pub max_nodes: u32,
    pub max_params: u32,
    pub max_graph_depth: u32,
    pub max_memory_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invocation {
    pub correlation: RequestId,
    pub request_revision: RequestRevision,
    pub entry: EntryId,
    pub object: ObjectReference,
    pub object_generation: ObjectGeneration,
    pub snapshot_revision: SnapshotRevision,
    pub session: crate::identity::SessionReference,
    pub session_generation: crate::identity::SessionGeneration,
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub capability: crate::identity::CapabilityId,
    pub capability_generation: CapabilityGeneration,
    pub config_generation: ConfigGeneration,
    pub config_revision: ConfigRevision,
    pub deadline: Deadline,
    pub limit: ResourceLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchedCall {
    pub invocation: Invocation,
    pub dispatched_at: MonotonicTick,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotDispatchedReason {
    UnknownInstance,
    DuplicateRequest,
    InstanceNotActive,
    NegotiationDisabled,
    NotBound,
    GenerationMismatch,
    TargetUnavailable,
    ObjectRetired,
    ClockMismatch,
    DeadlineExpired,
    CapabilityNotGranted,
    CapabilityExpired,
    EntryNotGranted,
    UnknownEntry,
    ObjectNotInSnapshot,
    MissingRequiredField(crate::manifest::ViewField),
    SnapshotMismatch,
    StaleRevision,
    QueueFull,
    LimitExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvocationOutcome {
    Dispatched(Box<DispatchedCall>),
    NotDispatched(NotDispatchedReason),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamValue {
    Bool(bool),
    Integer(i64),
    Number(f64),
    Text(String),
    Color(String),
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ParamMap(pub BTreeMap<ParamName, ParamValue>);

impl ParamMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: ParamName, value: ParamValue) -> Option<ParamValue> {
        self.0.insert(name, value)
    }

    pub fn get(&self, name: &ParamName) -> Option<&ParamValue> {
        self.0.get(name)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ParamName, &ParamValue)> {
        self.0.iter()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParamValidationError {
    #[error("unknown parameter {0}")]
    UnknownParam(ParamName),
    #[error("missing required parameter {0}")]
    MissingRequired(ParamName),
    #[error("parameter {0} has the wrong kind")]
    KindMismatch(ParamName),
    #[error("numeric parameter {0} is not finite")]
    NonFinite(ParamName),
}

fn kind_matches(param_kind: ParamKind, value: &ParamValue) -> bool {
    matches!(
        (param_kind, value),
        (ParamKind::Bool, ParamValue::Bool(_))
            | (ParamKind::Integer, ParamValue::Integer(_))
            | (ParamKind::Number, ParamValue::Number(_))
            | (ParamKind::Text, ParamValue::Text(_))
            | (ParamKind::Color, ParamValue::Color(_))
    )
}

pub fn validate_params(
    params: &ParamMap,
    schema: &ParamSchema,
) -> Result<(), ParamValidationError> {
    for (name, value) in params.iter() {
        let spec = schema
            .get(name)
            .ok_or_else(|| ParamValidationError::UnknownParam(name.clone()))?;
        if let ParamValue::Number(number) = value {
            if !number.is_finite() {
                return Err(ParamValidationError::NonFinite(name.clone()));
            }
        }
        if !kind_matches(spec.kind, value) {
            return Err(ParamValidationError::KindMismatch(name.clone()));
        }
    }
    for spec in schema.params() {
        if spec.required && params.get(&spec.name).is_none() {
            return Err(ParamValidationError::MissingRequired(spec.name.clone()));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Deny,
    NoAdditionalLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPlan {
    pub decision: PolicyDecision,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayoutPlan {
    pub geometry: LogicalRect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnimationCurve {
    Linear,
    EaseIn,
    EaseOut,
    EaseInOut,
    Step,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Keyframe {
    pub offset_millis: u32,
    pub value: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimationPlan {
    pub curve: AnimationCurve,
    pub keyframes: Vec<Keyframe>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GesturePlan {
    pub intent: ActionId,
    pub params: ParamMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BorderSpec {
    pub width: f64,
    pub color: String,
}

impl BorderSpec {
    pub fn validate(&self) -> Result<(), PlanError> {
        if !self.width.is_finite() || self.width < 0.0 {
            return Err(PlanError::InvalidBorder);
        }
        if self.color.is_empty() || self.color.len() > 64 {
            return Err(PlanError::InvalidBorder);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecorationPlan {
    pub border: Option<BorderSpec>,
    pub params: ParamMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanNode {
    pub name: NodeName,
    pub inputs: Vec<NodeName>,
    pub params: ParamMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectPlan {
    pub nodes: Vec<PlanNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionPlan {
    Policy(PolicyPlan),
    Layout(LayoutPlan),
    Animation(AnimationPlan),
    Gesture(GesturePlan),
    Decoration(DecorationPlan),
    Effect(EffectPlan),
}

impl ExtensionPlan {
    pub fn category(&self) -> EntryCategory {
        match self {
            ExtensionPlan::Policy(_) => EntryCategory::Policy,
            ExtensionPlan::Layout(_) => EntryCategory::Layout,
            ExtensionPlan::Animation(_) => EntryCategory::Animation,
            ExtensionPlan::Gesture(_) => EntryCategory::Gesture,
            ExtensionPlan::Decoration(_) => EntryCategory::Decoration,
            ExtensionPlan::Effect(_) => EntryCategory::Effect,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    #[error("plan category {found:?} does not match entry category {expected:?}")]
    CategoryMismatch {
        expected: EntryCategory,
        found: EntryCategory,
    },
    #[error("animation plan has no keyframes")]
    EmptyAnimation,
    #[error("animation keyframe offsets must be strictly increasing")]
    KeyframeOrder,
    #[error("animation keyframe value is not finite")]
    NonFiniteKeyframe,
    #[error("decoration border is invalid")]
    InvalidBorder,
    #[error("plan has {count} nodes, limit is {limit}")]
    TooManyNodes { count: u32, limit: u32 },
    #[error("plan has {count} parameters, limit is {limit}")]
    TooManyParams { count: u32, limit: u32 },
    #[error("parameter validation failed: {0}")]
    Param(#[from] ParamValidationError),
    #[error("graph validation failed: {0}")]
    Graph(#[from] GraphError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanBudget {
    pub max_nodes: u32,
    pub max_params: u32,
    pub max_graph_depth: u32,
    pub max_memory_bytes: u64,
    pub max_call_millis: u64,
}

impl PlanBudget {
    pub fn for_call(entry: &EntrySpec, limit: &ResourceLimit, limits: &HostLimits) -> Self {
        Self {
            max_nodes: entry
                .cost
                .max_nodes
                .min(limit.max_nodes)
                .min(limits.max_nodes_per_plan),
            max_params: entry
                .cost
                .max_params
                .min(limit.max_params)
                .min(limits.max_params_per_plan),
            max_graph_depth: entry
                .cost
                .max_graph_depth
                .min(limit.max_graph_depth)
                .min(limits.max_graph_depth),
            max_memory_bytes: entry
                .cost
                .max_memory_bytes
                .min(limit.max_memory_bytes)
                .min(limits.max_memory_bytes),
            max_call_millis: entry.cost.max_call_millis.min(limits.max_call_millis),
        }
    }
}

fn validate_effect(
    plan: &EffectPlan,
    entry: &EntrySpec,
    budget: &PlanBudget,
) -> Result<(), PlanError> {
    let node_count = plan.nodes.len() as u32;
    if node_count > budget.max_nodes {
        return Err(PlanError::TooManyNodes {
            count: node_count,
            limit: budget.max_nodes,
        });
    }
    let mut param_total: u32 = 0;
    let mut shape = Vec::with_capacity(plan.nodes.len());
    for node in &plan.nodes {
        param_total = param_total.saturating_add(node.params.len() as u32);
        validate_params(&node.params, &entry.params)?;
        shape.push((node.name.clone(), node.inputs.clone()));
    }
    if param_total > budget.max_params {
        return Err(PlanError::TooManyParams {
            count: param_total,
            limit: budget.max_params,
        });
    }
    validate_graph_shape(&shape, budget.max_nodes, budget.max_graph_depth)?;
    Ok(())
}

pub fn validate_plan(
    plan: &ExtensionPlan,
    entry: &EntrySpec,
    budget: &PlanBudget,
) -> Result<(), PlanError> {
    let expected = entry.category;
    let found = plan.category();
    if expected != found {
        return Err(PlanError::CategoryMismatch { expected, found });
    }
    match plan {
        ExtensionPlan::Policy(_) => Ok(()),
        ExtensionPlan::Layout(_) => Ok(()),
        ExtensionPlan::Animation(animation) => {
            if animation.keyframes.is_empty() {
                return Err(PlanError::EmptyAnimation);
            }
            let count = animation.keyframes.len() as u32;
            if count > budget.max_nodes {
                return Err(PlanError::TooManyNodes {
                    count,
                    limit: budget.max_nodes,
                });
            }
            let mut previous: Option<u32> = None;
            for keyframe in &animation.keyframes {
                if !keyframe.value.is_finite() {
                    return Err(PlanError::NonFiniteKeyframe);
                }
                if let Some(last) = previous {
                    if keyframe.offset_millis <= last {
                        return Err(PlanError::KeyframeOrder);
                    }
                }
                previous = Some(keyframe.offset_millis);
            }
            Ok(())
        }
        ExtensionPlan::Gesture(gesture) => {
            let count = gesture.params.len() as u32;
            if count > budget.max_params {
                return Err(PlanError::TooManyParams {
                    count,
                    limit: budget.max_params,
                });
            }
            validate_params(&gesture.params, &entry.params)?;
            Ok(())
        }
        ExtensionPlan::Decoration(decoration) => {
            if let Some(border) = &decoration.border {
                border.validate()?;
            }
            let count = decoration.params.len() as u32;
            if count > budget.max_params {
                return Err(PlanError::TooManyParams {
                    count,
                    limit: budget.max_params,
                });
            }
            validate_params(&decoration.params, &entry.params)?;
            Ok(())
        }
        ExtensionPlan::Effect(effect) => validate_effect(effect, entry, budget),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionFailure {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyBody {
    Plan(ExtensionPlan),
    Failure(ExtensionFailure),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionReply {
    pub correlation: RequestId,
    pub request_revision: RequestRevision,
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub body: ReplyBody,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanCandidate {
    pub correlation: RequestId,
    pub request_revision: RequestRevision,
    pub config_revision: ConfigRevision,
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub entry: EntryId,
    pub object: ObjectReference,
    pub object_generation: ObjectGeneration,
    pub snapshot_revision: SnapshotRevision,
    pub capability_generation: CapabilityGeneration,
    pub plan: ExtensionPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplyRejection {
    UnknownRequest,
    DuplicateReply,
    Voided,
    WrongInstance,
    WrongGeneration,
    RevisionMismatch,
    InstanceNotActive,
    ClockMismatch,
    DeadlineExpired,
    CapabilityNotGranted,
    CapabilityExpired,
    EntryNotGranted,
    ShapeMismatch {
        expected: EntryCategory,
        found: EntryCategory,
    },
    BudgetExceeded(String),
    InvalidPlan,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ReplyOutcome {
    Candidate(PlanCandidate),
    Failure(ExtensionFailure),
    Rejected(ReplyRejection),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApplyRejection {
    UnknownRequest,
    Voided,
    InstanceNotActive,
    NotBound,
    GenerationMismatch,
    CapabilityNotGranted,
    CapabilityExpired,
    CapabilityGenerationMismatch,
    ClockMismatch,
    DeadlineExpired,
    SnapshotStale,
    ObjectGone,
    ObjectRetired,
    ObjectGenerationChanged,
    TargetUnavailable,
    ActionNotAllowed,
    PolicyDenied,
    ConfigRevisionMismatch,
    StaleRevision,
    DuplicateResult,
    InvalidPlan,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppliedPlan {
    pub correlation: RequestId,
    pub request_revision: RequestRevision,
    pub config_revision: ConfigRevision,
    pub entry: EntryId,
    pub object: ObjectReference,
    pub object_generation: ObjectGeneration,
    pub snapshot_revision: SnapshotRevision,
    pub plan: ExtensionPlan,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ApplyOutcome {
    Applied(AppliedPlan),
    FallbackBase(ApplyRejection),
    Denied(ApplyRejection),
    Discarded(ApplyRejection),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityOffer;
    use crate::identity::Purpose;
    use crate::manifest::{CostDeclaration, Fallback, ParamSchema, ParamSpec, ViewField};
    use crate::permit::CapabilityProjection;
    use crate::view::LogicalRect;

    fn param(name: &str, kind: ParamKind, required: bool) -> ParamSpec {
        ParamSpec {
            name: ParamName::new(name).expect("valid"),
            kind,
            required,
        }
    }

    fn entry(category: EntryCategory, schema: ParamSchema) -> EntrySpec {
        EntrySpec {
            id: EntryId::new("entry").expect("valid"),
            category,
            required_fields: vec![ViewField::Focus],
            capabilities: CapabilityOffer::new(Vec::new(), Vec::new()).expect("empty"),
            params: schema,
            cost: CostDeclaration {
                max_nodes: 3,
                max_params: 3,
                max_graph_depth: 2,
                max_call_millis: 100,
                max_memory_bytes: 1024,
            },
            fallback: Fallback::BaseBehavior,
        }
    }

    fn budget() -> PlanBudget {
        let schema =
            ParamSchema::new(vec![param("width", ParamKind::Number, false)]).expect("schema");
        let entry = entry(EntryCategory::Decoration, schema);
        PlanBudget::for_call(
            &entry,
            &ResourceLimit {
                max_nodes: 8,
                max_params: 8,
                max_graph_depth: 4,
                max_memory_bytes: 8192,
            },
            &HostLimits::default(),
        )
    }

    #[test]
    fn params_validate_kind_required_and_finiteness() {
        let schema = ParamSchema::new(vec![
            param("width", ParamKind::Number, true),
            param("color", ParamKind::Color, false),
        ])
        .expect("schema");
        let mut params = ParamMap::new();
        params.insert(
            ParamName::new("width").expect("valid"),
            ParamValue::Number(2.0),
        );
        params.insert(
            ParamName::new("color").expect("valid"),
            ParamValue::Color("#fff".to_string()),
        );
        assert_eq!(validate_params(&params, &schema), Ok(()));

        let mut missing = ParamMap::new();
        assert_eq!(
            validate_params(&missing, &schema),
            Err(ParamValidationError::MissingRequired(
                ParamName::new("width").expect("valid")
            ))
        );
        missing.insert(
            ParamName::new("width").expect("valid"),
            ParamValue::Text("wide".to_string()),
        );
        assert_eq!(
            validate_params(&missing, &schema),
            Err(ParamValidationError::KindMismatch(
                ParamName::new("width").expect("valid")
            ))
        );
        missing.insert(
            ParamName::new("width").expect("valid"),
            ParamValue::Number(f64::NAN),
        );
        assert_eq!(
            validate_params(&missing, &schema),
            Err(ParamValidationError::NonFinite(
                ParamName::new("width").expect("valid")
            ))
        );
        missing.insert(
            ParamName::new("width").expect("valid"),
            ParamValue::Number(1.0),
        );
        missing.insert(
            ParamName::new("other").expect("valid"),
            ParamValue::Bool(true),
        );
        assert_eq!(
            validate_params(&missing, &schema),
            Err(ParamValidationError::UnknownParam(
                ParamName::new("other").expect("valid")
            ))
        );
    }

    #[test]
    fn plan_validation_checks_category_params_and_bounds() {
        let schema =
            ParamSchema::new(vec![param("width", ParamKind::Number, false)]).expect("schema");
        let decoration_entry = entry(EntryCategory::Decoration, schema.clone());
        let budget = budget();
        let valid = ExtensionPlan::Decoration(DecorationPlan {
            border: Some(BorderSpec {
                width: 2.0,
                color: "#ffffff".to_string(),
            }),
            params: ParamMap::new(),
        });
        assert_eq!(validate_plan(&valid, &decoration_entry, &budget), Ok(()));
        let no_border = ExtensionPlan::Decoration(DecorationPlan {
            border: None,
            params: ParamMap::new(),
        });
        assert_eq!(
            validate_plan(&no_border, &decoration_entry, &budget),
            Ok(())
        );

        let wrong_category = ExtensionPlan::Layout(LayoutPlan {
            geometry: LogicalRect::new(0.0, 0.0, 1.0, 1.0).expect("valid"),
        });
        assert_eq!(
            validate_plan(&wrong_category, &decoration_entry, &budget),
            Err(PlanError::CategoryMismatch {
                expected: EntryCategory::Decoration,
                found: EntryCategory::Layout,
            })
        );

        let bad_border = ExtensionPlan::Decoration(DecorationPlan {
            border: Some(BorderSpec {
                width: -1.0,
                color: "#ffffff".to_string(),
            }),
            params: ParamMap::new(),
        });
        assert_eq!(
            validate_plan(&bad_border, &decoration_entry, &budget),
            Err(PlanError::InvalidBorder)
        );
        let bad_color = BorderSpec {
            width: 1.0,
            color: String::new(),
        };
        assert_eq!(bad_color.validate(), Err(PlanError::InvalidBorder));

        let animation_entry = entry(EntryCategory::Animation, ParamSchema::default());
        let empty = ExtensionPlan::Animation(AnimationPlan {
            curve: AnimationCurve::Linear,
            keyframes: Vec::new(),
        });
        assert_eq!(
            validate_plan(&empty, &animation_entry, &budget),
            Err(PlanError::EmptyAnimation)
        );
        let unordered = ExtensionPlan::Animation(AnimationPlan {
            curve: AnimationCurve::EaseInOut,
            keyframes: vec![
                Keyframe {
                    offset_millis: 10,
                    value: 0.0,
                },
                Keyframe {
                    offset_millis: 10,
                    value: 1.0,
                },
            ],
        });
        assert_eq!(
            validate_plan(&unordered, &animation_entry, &budget),
            Err(PlanError::KeyframeOrder)
        );
        let nonfinite = ExtensionPlan::Animation(AnimationPlan {
            curve: AnimationCurve::Step,
            keyframes: vec![Keyframe {
                offset_millis: 0,
                value: f64::INFINITY,
            }],
        });
        assert_eq!(
            validate_plan(&nonfinite, &animation_entry, &budget),
            Err(PlanError::NonFiniteKeyframe)
        );
        let valid_animation = ExtensionPlan::Animation(AnimationPlan {
            curve: AnimationCurve::Linear,
            keyframes: vec![
                Keyframe {
                    offset_millis: 0,
                    value: 0.0,
                },
                Keyframe {
                    offset_millis: 50,
                    value: 1.0,
                },
            ],
        });
        assert_eq!(
            validate_plan(&valid_animation, &animation_entry, &budget),
            Ok(())
        );
    }

    #[test]
    fn effect_plan_enforces_params_graph_shape_and_budget() {
        let schema =
            ParamSchema::new(vec![param("width", ParamKind::Number, false)]).expect("schema");
        let effect_entry = entry(EntryCategory::Effect, schema);
        let budget = budget();
        let node = |name: &str, inputs: &[&str]| PlanNode {
            name: NodeName::new(name).expect("valid"),
            inputs: inputs
                .iter()
                .map(|text| NodeName::new(*text).expect("valid"))
                .collect(),
            params: ParamMap::new(),
        };
        let valid = ExtensionPlan::Effect(EffectPlan {
            nodes: vec![node("source", &[]), node("blur", &["source"])],
        });
        assert_eq!(validate_plan(&valid, &effect_entry, &budget), Ok(()));

        let cycle = ExtensionPlan::Effect(EffectPlan {
            nodes: vec![node("a", &["b"]), node("b", &["a"])],
        });
        assert_eq!(
            validate_plan(&cycle, &effect_entry, &budget),
            Err(PlanError::Graph(GraphError::Cycle))
        );

        let mut too_many = Vec::new();
        for index in 0..4 {
            too_many.push(node(&format!("n{index}"), &[]));
        }
        let wide = ExtensionPlan::Effect(EffectPlan { nodes: too_many });
        assert_eq!(
            validate_plan(&wide, &effect_entry, &budget),
            Err(PlanError::TooManyNodes { count: 4, limit: 3 })
        );

        let mut many_params = node("a", &[]);
        for index in 0..4 {
            many_params.params.insert(
                ParamName::new(format!("p{index}")).expect("valid"),
                ParamValue::Bool(true),
            );
        }
        let many = ExtensionPlan::Effect(EffectPlan {
            nodes: vec![many_params],
        });
        assert!(matches!(
            validate_plan(&many, &effect_entry, &budget),
            Err(PlanError::Param(ParamValidationError::UnknownParam(_)))
        ));
    }

    #[test]
    fn deadlines_and_budgets_are_bounded() {
        let clock = ClockId::new("host.monotonic").expect("valid");
        let deadline = Deadline::new(clock, MonotonicTick::new(10));
        assert!(!deadline.is_expired(MonotonicTick::new(9)));
        assert!(deadline.is_expired(MonotonicTick::new(10)));

        let schema = ParamSchema::new(Vec::new()).expect("empty");
        let entry = entry(EntryCategory::Policy, schema);
        let limit = ResourceLimit {
            max_nodes: 1,
            max_params: 2,
            max_graph_depth: 1,
            max_memory_bytes: 16,
        };
        let limits = HostLimits::default();
        let budget = PlanBudget::for_call(&entry, &limit, &limits);
        assert_eq!(budget.max_nodes, 1);
        assert_eq!(budget.max_params, 2);
        assert_eq!(budget.max_graph_depth, 1);
        assert_eq!(budget.max_memory_bytes, 16);
        assert_eq!(
            budget.max_call_millis,
            entry.cost.max_call_millis.min(limits.max_call_millis)
        );

        let projection_fields = vec![ViewField::Focus];
        let projection = CapabilityProjection {
            instance: InstanceReference::from_raw(1).expect("non-zero"),
            instance_generation: InstanceGeneration::from_raw(1).expect("non-zero"),
            entry: entry.id.clone(),
            allowed_fields: projection_fields,
            allowed_actions: vec![ActionId::new("click").expect("valid")],
            allowed_objects: vec![ObjectReference::from_raw(2).expect("non-zero")],
            purpose: Purpose::new("decoration").expect("valid"),
            capability_generation: CapabilityGeneration::from_raw(1).expect("non-zero"),
            expires_at: MonotonicTick::new(50),
        };
        assert!(projection.allows_field(ViewField::Focus));
    }
}
