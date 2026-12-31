//! Install-time package declarations.
//!
//! Registration keeps the package ID, version/compat range, entry categories,
//! capability requests, parameter schemas, cost declarations and fallbacks.
//! A signature is recorded but never grants a permit; external package trust
//! remains undecided. Loading validates declarations, references, graph cycles
//! and bounded cost before an instance can become active.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::capability::{ids, CapabilityOffer, OfferError};
use crate::identity::{EntryId, NodeName, PackageId, ParamName};
use crate::limits::HostLimits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackageVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl PackageVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn satisfies(self, range: &CompatRange) -> bool {
        self >= range.min && self <= range.max
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatRange {
    pub min: PackageVersion,
    pub max: PackageVersion,
}

impl CompatRange {
    pub fn new(min: PackageVersion, max: PackageVersion) -> Result<Self, ManifestError> {
        if max < min {
            return Err(ManifestError::CompatRangeInverted);
        }
        Ok(Self { min, max })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryCategory {
    Decoration,
    Layout,
    Animation,
    Gesture,
    Policy,
    Effect,
}

impl EntryCategory {
    pub fn label(self) -> &'static str {
        match self {
            EntryCategory::Decoration => "decoration",
            EntryCategory::Layout => "layout",
            EntryCategory::Animation => "animation",
            EntryCategory::Gesture => "gesture",
            EntryCategory::Policy => "policy",
            EntryCategory::Effect => "effect",
        }
    }

    pub fn capability_id(self) -> &'static str {
        match self {
            EntryCategory::Decoration => ids::ENTRY_DECORATION,
            EntryCategory::Layout => ids::ENTRY_LAYOUT,
            EntryCategory::Animation => ids::ENTRY_ANIMATION,
            EntryCategory::Gesture => ids::ENTRY_GESTURE,
            EntryCategory::Policy => ids::ENTRY_POLICY,
            EntryCategory::Effect => ids::ENTRY_EFFECT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewField {
    Surface,
    VisibleRect,
    OutputView,
    Focus,
}

impl ViewField {
    pub fn label(self) -> &'static str {
        match self {
            ViewField::Surface => "surface",
            ViewField::VisibleRect => "visible_rect",
            ViewField::OutputView => "output_view",
            ViewField::Focus => "focus",
        }
    }

    pub fn capability_id(self) -> &'static str {
        match self {
            ViewField::Surface => ids::FIELD_SURFACE,
            ViewField::VisibleRect => ids::FIELD_VISIBLE_RECT,
            ViewField::OutputView => ids::FIELD_OUTPUT_VIEW,
            ViewField::Focus => ids::FIELD_FOCUS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    Bool,
    Integer,
    Number,
    Text,
    Color,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: ParamName,
    pub kind: ParamKind,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParamSchemaError {
    #[error("duplicate parameter {0}")]
    DuplicateParam(ParamName),
    #[error("parameter schema has {count} parameters, limit is {limit}")]
    TooManyParams { count: usize, limit: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ParamSchema {
    params: Vec<ParamSpec>,
}

impl ParamSchema {
    pub fn new(params: Vec<ParamSpec>) -> Result<Self, ParamSchemaError> {
        let mut seen = BTreeSet::new();
        for spec in &params {
            if !seen.insert(spec.name.clone()) {
                return Err(ParamSchemaError::DuplicateParam(spec.name.clone()));
            }
        }
        Ok(Self { params })
    }

    pub fn params(&self) -> &[ParamSpec] {
        &self.params
    }

    pub fn get(&self, name: &ParamName) -> Option<&ParamSpec> {
        self.params.iter().find(|spec| &spec.name == name)
    }

    pub fn validate_limits(&self, limits: &HostLimits) -> Result<(), ParamSchemaError> {
        let count = self.params.len();
        if count > limits.max_params_per_plan as usize {
            return Err(ParamSchemaError::TooManyParams {
                count,
                limit: limits.max_params_per_plan as usize,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostDeclaration {
    pub max_nodes: u32,
    pub max_params: u32,
    pub max_graph_depth: u32,
    pub max_call_millis: u64,
    pub max_memory_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fallback {
    BaseBehavior,
    Entry(EntryId),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySpec {
    pub id: EntryId,
    pub category: EntryCategory,
    pub required_fields: Vec<ViewField>,
    pub capabilities: CapabilityOffer,
    pub params: ParamSchema,
    pub cost: CostDeclaration,
    pub fallback: Fallback,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GraphError {
    #[error("graph has {count} nodes, limit is {limit}")]
    TooManyNodes { count: u32, limit: u32 },
    #[error("duplicate graph node {0}")]
    DuplicateNode(NodeName),
    #[error("node {node} references unknown input {input}")]
    UnknownInput { node: NodeName, input: NodeName },
    #[error("graph contains a cycle")]
    Cycle,
    #[error("graph depth {depth} exceeds limit {limit}")]
    DepthExceeded { depth: u32, limit: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNodeDeclaration {
    pub name: NodeName,
    pub inputs: Vec<NodeName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GraphDeclaration {
    pub nodes: Vec<GraphNodeDeclaration>,
}

impl GraphDeclaration {
    pub fn validate(&self, limits: &HostLimits) -> Result<(), GraphError> {
        let nodes: Vec<(NodeName, Vec<NodeName>)> = self
            .nodes
            .iter()
            .map(|node| (node.name.clone(), node.inputs.clone()))
            .collect();
        validate_graph_shape(&nodes, limits.max_nodes_per_plan, limits.max_graph_depth)
    }
}

pub(crate) fn validate_graph_shape(
    nodes: &[(NodeName, Vec<NodeName>)],
    max_nodes: u32,
    max_depth: u32,
) -> Result<(), GraphError> {
    let count = nodes.len() as u32;
    if count > max_nodes {
        return Err(GraphError::TooManyNodes {
            count,
            limit: max_nodes,
        });
    }
    let mut index: BTreeMap<&NodeName, &[NodeName]> = BTreeMap::new();
    for (name, inputs) in nodes {
        if index.insert(name, inputs.as_slice()).is_some() {
            return Err(GraphError::DuplicateNode(name.clone()));
        }
    }
    for (name, inputs) in nodes {
        for input in inputs {
            if !index.contains_key(input) {
                return Err(GraphError::UnknownInput {
                    node: name.clone(),
                    input: input.clone(),
                });
            }
        }
    }
    let mut depths: BTreeMap<NodeName, u32> = BTreeMap::new();
    for (name, _) in nodes {
        node_depth(name, &index, &mut depths, &mut BTreeSet::new(), max_depth)?;
    }
    Ok(())
}

fn node_depth<'a>(
    name: &'a NodeName,
    index: &BTreeMap<&'a NodeName, &'a [NodeName]>,
    depths: &mut BTreeMap<NodeName, u32>,
    visiting: &mut BTreeSet<NodeName>,
    max_depth: u32,
) -> Result<u32, GraphError> {
    if let Some(depth) = depths.get(name) {
        return Ok(*depth);
    }
    if !visiting.insert(name.clone()) {
        return Err(GraphError::Cycle);
    }
    let inputs = index.get(name).expect("node is indexed");
    let mut depth = 1u32;
    for input in *inputs {
        let input_depth = node_depth(input, index, depths, visiting, max_depth)?;
        depth = depth.max(input_depth.saturating_add(1));
    }
    if depth > max_depth {
        return Err(GraphError::DepthExceeded {
            depth,
            limit: max_depth,
        });
    }
    visiting.remove(name);
    depths.insert(name.clone(), depth);
    Ok(depth)
}

/// Recorded signature metadata. Signature is not a permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSignature {
    pub key_id: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("compat range max is lower than min")]
    CompatRangeInverted,
    #[error("package version is outside its declared compat range")]
    VersionOutsideCompat,
    #[error("package declares no entries")]
    NoEntries,
    #[error("package has {count} entries, limit is {limit}")]
    TooManyEntries { count: usize, limit: usize },
    #[error("duplicate entry {0}")]
    DuplicateEntry(EntryId),
    #[error("entry repeats required field {0:?}")]
    DuplicateRequiredField(ViewField),
    #[error("fallback references unknown entry {0}")]
    UnknownFallback(EntryId),
    #[error("capability request is invalid: {0}")]
    Capabilities(#[from] OfferError),
    #[error("parameter schema is invalid: {0}")]
    Params(#[from] ParamSchemaError),
    #[error("declared cost exceeds host limit: {0}")]
    CostExceedsLimit(&'static str),
    #[error("graph declaration is invalid: {0}")]
    Graph(#[from] GraphError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManifest {
    pub package_id: PackageId,
    pub version: PackageVersion,
    pub compat: CompatRange,
    pub entries: Vec<EntrySpec>,
    pub graph: GraphDeclaration,
    pub signature: Option<PackageSignature>,
}

impl PackageManifest {
    pub fn entry(&self, id: &EntryId) -> Option<&EntrySpec> {
        self.entries.iter().find(|entry| &entry.id == id)
    }

    pub fn validate(&self, limits: &HostLimits) -> Result<(), ManifestError> {
        if !self.version.satisfies(&self.compat) {
            return Err(ManifestError::VersionOutsideCompat);
        }
        if self.entries.is_empty() {
            return Err(ManifestError::NoEntries);
        }
        if self.entries.len() > limits.max_entries_per_package {
            return Err(ManifestError::TooManyEntries {
                count: self.entries.len(),
                limit: limits.max_entries_per_package,
            });
        }
        let mut ids = BTreeSet::new();
        for entry in &self.entries {
            if !ids.insert(entry.id.clone()) {
                return Err(ManifestError::DuplicateEntry(entry.id.clone()));
            }
        }
        for entry in &self.entries {
            let mut fields = BTreeSet::new();
            for field in &entry.required_fields {
                if !fields.insert(*field) {
                    return Err(ManifestError::DuplicateRequiredField(*field));
                }
            }
            entry.capabilities.validate_limits(limits)?;
            entry.params.validate_limits(limits)?;
            if entry.cost.max_nodes > limits.max_nodes_per_plan {
                return Err(ManifestError::CostExceedsLimit("max_nodes"));
            }
            if entry.cost.max_params > limits.max_params_per_plan {
                return Err(ManifestError::CostExceedsLimit("max_params"));
            }
            if entry.cost.max_graph_depth > limits.max_graph_depth {
                return Err(ManifestError::CostExceedsLimit("max_graph_depth"));
            }
            if entry.cost.max_call_millis > limits.max_call_millis {
                return Err(ManifestError::CostExceedsLimit("max_call_millis"));
            }
            if entry.cost.max_memory_bytes > limits.max_memory_bytes {
                return Err(ManifestError::CostExceedsLimit("max_memory_bytes"));
            }
            if let Fallback::Entry(target) = &entry.fallback {
                if !ids.contains(target) {
                    return Err(ManifestError::UnknownFallback(target.clone()));
                }
            }
        }
        self.graph.validate(limits)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::EntryId;

    fn entry(id: &str) -> EntrySpec {
        EntrySpec {
            id: EntryId::new(id).expect("valid id"),
            category: EntryCategory::Decoration,
            required_fields: vec![ViewField::Focus, ViewField::VisibleRect],
            capabilities: CapabilityOffer::new(Vec::new(), Vec::new()).expect("empty"),
            params: ParamSchema::new(Vec::new()).expect("empty"),
            cost: CostDeclaration {
                max_nodes: 2,
                max_params: 4,
                max_graph_depth: 2,
                max_call_millis: 50,
                max_memory_bytes: 1024,
            },
            fallback: Fallback::BaseBehavior,
        }
    }

    fn manifest(entries: Vec<EntrySpec>, nodes: Vec<GraphNodeDeclaration>) -> PackageManifest {
        PackageManifest {
            package_id: PackageId::new("example.decoration").expect("valid id"),
            version: PackageVersion::new(0, 1, 0),
            compat: CompatRange::new(PackageVersion::new(0, 1, 0), PackageVersion::new(0, 9, 0))
                .expect("ordered"),
            entries,
            graph: GraphDeclaration { nodes },
            signature: None,
        }
    }

    fn node(name: &str, inputs: &[&str]) -> GraphNodeDeclaration {
        GraphNodeDeclaration {
            name: NodeName::new(name).expect("valid node"),
            inputs: inputs
                .iter()
                .map(|text| NodeName::new(*text).expect("valid input"))
                .collect(),
        }
    }

    #[test]
    fn valid_manifest_passes_and_lookup_finds_entries() {
        let manifest = manifest(vec![entry("focus-border")], Vec::new());
        assert!(manifest.validate(&HostLimits::default()).is_ok());
        let id = EntryId::new("focus-border").expect("valid id");
        assert_eq!(
            manifest.entry(&id).map(|spec| spec.category),
            Some(EntryCategory::Decoration)
        );
        assert!(manifest
            .entry(&EntryId::new("missing").expect("valid id"))
            .is_none());
        assert!(manifest.version.satisfies(&manifest.compat));
        assert_eq!(
            CompatRange::new(PackageVersion::new(1, 0, 0), PackageVersion::new(0, 9, 0)),
            Err(ManifestError::CompatRangeInverted)
        );
    }

    #[test]
    fn manifest_rejects_version_outside_its_compat_range() {
        let mut outside = manifest(vec![entry("focus-border")], Vec::new());
        outside.version = PackageVersion::new(1, 0, 0);
        assert_eq!(
            outside.validate(&HostLimits::default()),
            Err(ManifestError::VersionOutsideCompat)
        );
    }

    #[test]
    fn manifest_rejects_empty_duplicate_and_unknown_fallback_entries() {
        let limits = HostLimits::default();
        assert_eq!(
            manifest(Vec::new(), Vec::new()).validate(&limits),
            Err(ManifestError::NoEntries)
        );
        assert_eq!(
            manifest(vec![entry("a"), entry("a")], Vec::new()).validate(&limits),
            Err(ManifestError::DuplicateEntry(
                EntryId::new("a").expect("valid id")
            ))
        );
        let mut dangling = entry("a");
        dangling.fallback = Fallback::Entry(EntryId::new("missing").expect("valid id"));
        assert_eq!(
            manifest(vec![dangling], Vec::new()).validate(&limits),
            Err(ManifestError::UnknownFallback(
                EntryId::new("missing").expect("valid id")
            ))
        );
        let mut repeated = entry("a");
        repeated.required_fields = vec![ViewField::Focus, ViewField::Focus];
        assert_eq!(
            manifest(vec![repeated], Vec::new()).validate(&limits),
            Err(ManifestError::DuplicateRequiredField(ViewField::Focus))
        );
        let mut chained = entry("a");
        chained.fallback = Fallback::Entry(EntryId::new("b").expect("valid id"));
        assert!(manifest(vec![chained, entry("b")], Vec::new())
            .validate(&limits)
            .is_ok());
    }

    #[test]
    fn manifest_enforces_entry_and_cost_limits() {
        let limits = HostLimits {
            max_entries_per_package: 1,
            ..HostLimits::default()
        };
        assert_eq!(
            manifest(vec![entry("a"), entry("b")], Vec::new()).validate(&limits),
            Err(ManifestError::TooManyEntries { count: 2, limit: 1 })
        );

        let limits = HostLimits::default();
        let mut expensive = entry("a");
        expensive.cost.max_nodes = limits.max_nodes_per_plan + 1;
        assert_eq!(
            manifest(vec![expensive], Vec::new()).validate(&limits),
            Err(ManifestError::CostExceedsLimit("max_nodes"))
        );
        let mut slow = entry("a");
        slow.cost.max_call_millis = limits.max_call_millis + 1;
        assert_eq!(
            manifest(vec![slow], Vec::new()).validate(&limits),
            Err(ManifestError::CostExceedsLimit("max_call_millis"))
        );
        let mut heavy = entry("a");
        heavy.cost.max_memory_bytes = limits.max_memory_bytes + 1;
        assert_eq!(
            manifest(vec![heavy], Vec::new()).validate(&limits),
            Err(ManifestError::CostExceedsLimit("max_memory_bytes"))
        );
        let mut wide = entry("a");
        wide.params = ParamSchema::new(vec![
            ParamSpec {
                name: ParamName::new("a").expect("valid"),
                kind: ParamKind::Bool,
                required: false,
            },
            ParamSpec {
                name: ParamName::new("b").expect("valid"),
                kind: ParamKind::Bool,
                required: false,
            },
        ])
        .expect("unique");
        let mut tight = limits;
        tight.max_params_per_plan = 1;
        assert_eq!(
            manifest(vec![wide], Vec::new()).validate(&tight),
            Err(ManifestError::Params(ParamSchemaError::TooManyParams {
                count: 2,
                limit: 1,
            }))
        );
        assert_eq!(
            ParamSchema::new(vec![
                ParamSpec {
                    name: ParamName::new("a").expect("valid"),
                    kind: ParamKind::Bool,
                    required: false,
                },
                ParamSpec {
                    name: ParamName::new("a").expect("valid"),
                    kind: ParamKind::Bool,
                    required: false,
                },
            ]),
            Err(ParamSchemaError::DuplicateParam(
                ParamName::new("a").expect("valid")
            ))
        );
    }

    #[test]
    fn graph_validation_rejects_cycles_unknown_inputs_and_excess_depth() {
        let limits = HostLimits::default();
        assert!(
            manifest(vec![entry("a")], vec![node("n1", &[]), node("n2", &["n1"])])
                .validate(&limits)
                .is_ok()
        );
        assert_eq!(
            manifest(vec![entry("a")], vec![node("n1", &["n1"])]).validate(&limits),
            Err(ManifestError::Graph(GraphError::Cycle))
        );
        assert_eq!(
            manifest(
                vec![entry("a")],
                vec![node("n1", &["n2"]), node("n2", &["n1"])]
            )
            .validate(&limits),
            Err(ManifestError::Graph(GraphError::Cycle))
        );
        assert_eq!(
            manifest(vec![entry("a")], vec![node("n1", &["missing"])]).validate(&limits),
            Err(ManifestError::Graph(GraphError::UnknownInput {
                node: NodeName::new("n1").expect("valid"),
                input: NodeName::new("missing").expect("valid"),
            }))
        );
        assert_eq!(
            manifest(vec![entry("a")], vec![node("n1", &[]), node("n1", &[])]).validate(&limits),
            Err(ManifestError::Graph(GraphError::DuplicateNode(
                NodeName::new("n1").expect("valid")
            )))
        );
        let mut tight = limits;
        tight.max_graph_depth = 1;
        assert_eq!(
            GraphDeclaration {
                nodes: vec![node("n1", &[]), node("n2", &["n1"])],
            }
            .validate(&tight),
            Err(GraphError::DepthExceeded { depth: 2, limit: 1 })
        );
        let mut tight = limits;
        tight.max_nodes_per_plan = 1;
        assert_eq!(
            GraphDeclaration {
                nodes: vec![node("n1", &[]), node("n2", &[])],
            }
            .validate(&tight),
            Err(GraphError::TooManyNodes { count: 2, limit: 1 })
        );
    }
}
