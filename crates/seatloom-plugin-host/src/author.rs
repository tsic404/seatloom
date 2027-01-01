//! Authoring tools for the candidate extension tier: versioned manifest and
//! entry templates, graph and shader candidate validation, a simulated
//! session with permit and backend, a nested host preview and package export.
//!
//! The authoring tools never issue a deployment permit and do not require the
//! LUWE application SDK or a settings entry. A test install is registered
//! disabled and needs no full-machine restart.

use crate::capability::{ids, CapabilityOffer, NegotiationOffer, Version, VersionSet};
use crate::host::{
    ActivateOutcome, EnableAuthorization, EnableRequest, HostProfile, InstallOutcome,
    NegotiationOutcome, SessionHost,
};
use crate::identity::{
    ActionId, CapabilityGeneration, CapabilityId, ClockId, ConfigGeneration, ConfigRevision,
    ConnectionGeneration, EntryId, InstanceGeneration, InstanceReference, MonotonicTick, NodeName,
    ObjectGeneration, ObjectReference, PackageId, Purpose, SessionGeneration, SessionReference,
    SnapshotRevision, TargetGeneration, TargetReference,
};
use crate::limits::HostLimits;
use crate::manifest::{
    CompatRange, CostDeclaration, EntryCategory, EntrySpec, Fallback, GraphDeclaration,
    GraphNodeDeclaration, PackageManifest, PackageVersion, ParamSchema, ViewField,
};
use crate::permit::{Binding, CapabilityProjection};
use crate::plan::{
    ApplyOutcome, Deadline, ExtensionPlan, Invocation, InvocationOutcome, ReplyBody, ReplyOutcome,
    ResourceLimit,
};
use crate::view::{LogicalRect, ObjectCategory, SessionSnapshot, ViewObject};

/// Result of one authoring validation check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationCheck {
    pub name: String,
    pub passed: bool,
    pub detail: Option<String>,
}

impl ValidationCheck {
    fn new(name: &str, result: Result<(), String>) -> Self {
        match result {
            Ok(()) => Self {
                name: String::from(name),
                passed: true,
                detail: None,
            },
            Err(detail) => Self {
                name: String::from(name),
                passed: false,
                detail: Some(detail),
            },
        }
    }
}

/// Evidence collected while validating a candidate package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    pub checks: Vec<ValidationCheck>,
}

impl ValidationReport {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| check.passed)
    }

    pub fn failed(&self) -> impl Iterator<Item = &ValidationCheck> {
        self.checks.iter().filter(|check| !check.passed)
    }
}

/// Exported package: manifest plus validation evidence. Exporting never
/// issues a deployment permit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageExport {
    pub manifest: PackageManifest,
    pub evidence: ValidationReport,
    pub test_install_default_disabled: bool,
}

/// Versioned manifest and entry template for one entry category.
pub fn manifest_template(package_id: PackageId, category: EntryCategory) -> PackageManifest {
    let entry_id = EntryId::new(format!("{}.main", category.label()))
        .expect("template entry id uses label characters only");
    let capability = CapabilityId::new(category.capability_id())
        .expect("category capability ids are valid identifiers");
    let capabilities = CapabilityOffer::new(vec![capability], Vec::new())
        .expect("a single required capability is a valid offer");
    let entry = EntrySpec {
        id: entry_id,
        category,
        required_fields: vec![ViewField::VisibleRect],
        capabilities,
        params: ParamSchema::new(Vec::new()).expect("an empty parameter schema is valid"),
        cost: CostDeclaration {
            max_nodes: 4,
            max_params: 8,
            max_graph_depth: 4,
            max_call_millis: 50,
            max_memory_bytes: 1024 * 1024,
        },
        fallback: Fallback::BaseBehavior,
    };
    let nodes = if category == EntryCategory::Effect {
        vec![GraphNodeDeclaration {
            name: NodeName::new("source").expect("static node name"),
            inputs: Vec::new(),
        }]
    } else {
        Vec::new()
    };
    PackageManifest {
        package_id,
        version: PackageVersion::new(0, 1, 0),
        compat: CompatRange::new(PackageVersion::new(0, 1, 0), PackageVersion::new(0, 9, 0))
            .expect("template compat range is ordered"),
        entries: vec![entry],
        graph: GraphDeclaration { nodes },
        signature: None,
    }
}

fn check_bounded_cost(manifest: &PackageManifest, limits: &HostLimits) -> Result<(), String> {
    for entry in &manifest.entries {
        if entry.cost.max_nodes > limits.max_nodes_per_plan {
            return Err(format!("entry {} declares too many nodes", entry.id));
        }
        if entry.cost.max_params > limits.max_params_per_plan {
            return Err(format!("entry {} declares too many params", entry.id));
        }
        if entry.cost.max_graph_depth > limits.max_graph_depth {
            return Err(format!("entry {} declares too deep a graph", entry.id));
        }
        if entry.cost.max_call_millis > limits.max_call_millis {
            return Err(format!("entry {} declares too long a call", entry.id));
        }
        if entry.cost.max_memory_bytes > limits.max_memory_bytes {
            return Err(format!("entry {} declares too much memory", entry.id));
        }
    }
    Ok(())
}

fn check_shader_candidate(manifest: &PackageManifest) -> Result<(), String> {
    let needs_graph = manifest
        .entries
        .iter()
        .any(|entry| entry.category == EntryCategory::Effect);
    if needs_graph && manifest.graph.nodes.is_empty() {
        return Err(String::from(
            "effect entry requires a declared graph or shader candidate",
        ));
    }
    Ok(())
}

/// Validate a candidate package in authoring mode. The report is evidence
/// only; it grants nothing.
pub fn validate_candidate(manifest: &PackageManifest, limits: &HostLimits) -> ValidationReport {
    let checks = vec![
        ValidationCheck::new(
            "manifest_declarations",
            manifest.validate(limits).map_err(|error| error.to_string()),
        ),
        ValidationCheck::new(
            "compat_version",
            if manifest.version.satisfies(&manifest.compat) {
                Ok(())
            } else {
                Err(String::from("package version is outside its compat range"))
            },
        ),
        ValidationCheck::new(
            "graph_and_shader_candidate",
            manifest
                .graph
                .validate(limits)
                .map_err(|error| error.to_string())
                .and_then(|()| check_shader_candidate(manifest)),
        ),
        ValidationCheck::new("bounded_cost", check_bounded_cost(manifest, limits)),
    ];
    ValidationReport { checks }
}

/// Export a package with its manifest and validation evidence. The exported
/// package still defaults to disabled on test install and carries no permit.
pub fn export_package(manifest: PackageManifest, evidence: ValidationReport) -> PackageExport {
    PackageExport {
        manifest,
        evidence,
        test_install_default_disabled: true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("simulated {stage} failed: {message}")]
pub struct SimulatedError {
    pub stage: &'static str,
    pub message: String,
}

impl SimulatedError {
    fn new(stage: &'static str, message: impl Into<String>) -> Self {
        Self {
            stage,
            message: message.into(),
        }
    }
}

/// Facts a simulated compositor grants for one previewed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedBinding {
    pub instance: InstanceReference,
    pub entry: EntryId,
    pub capability: CapabilityId,
    pub target: TargetReference,
    pub object: ObjectReference,
    pub snapshot_revision: SnapshotRevision,
    pub instance_generation: InstanceGeneration,
    pub config_generation: ConfigGeneration,
    pub config_revision: ConfigRevision,
    pub capability_generation: CapabilityGeneration,
}

fn non_zero<T>(raw: u64) -> T
where
    T: NonZeroReference,
{
    T::from_raw(raw).expect("simulated references start at one")
}

trait NonZeroReference: Sized {
    fn from_raw(raw: u64) -> Option<Self>;
}

macro_rules! non_zero_reference {
    ($($name:ty),* $(,)?) => {
        $(impl NonZeroReference for $name {
            fn from_raw(raw: u64) -> Option<Self> {
                <$name>::from_raw(raw)
            }
        })*
    };
}

non_zero_reference!(
    InstanceGeneration,
    ConfigGeneration,
    ConfigRevision,
    CapabilityGeneration,
    SnapshotRevision,
    TargetGeneration,
    ObjectGeneration,
);

fn simulated_clock() -> ClockId {
    ClockId::new("simulated-clock").expect("static clock id")
}

fn simulated_offer() -> NegotiationOffer {
    let capabilities = [
        ids::ENTRY_DECORATION,
        ids::ENTRY_LAYOUT,
        ids::ENTRY_ANIMATION,
        ids::ENTRY_GESTURE,
        ids::ENTRY_POLICY,
        ids::ENTRY_EFFECT,
        ids::FIELD_SURFACE,
        ids::FIELD_VISIBLE_RECT,
        ids::FIELD_OUTPUT_VIEW,
        ids::FIELD_FOCUS,
        ids::PIXEL_READ,
    ];
    let offer = CapabilityOffer::new(
        Vec::new(),
        capabilities
            .iter()
            .map(|name| CapabilityId::new(*name).expect("static capability id"))
            .collect(),
    )
    .expect("optional capabilities are unique");
    let versions = VersionSet::new(vec![Version::new(1, 0)]).expect("a single version is unique");
    NegotiationOffer::new(versions, offer)
}

fn simulated_view() -> SessionSnapshot {
    let rect = |x: f64| LogicalRect::new(x, 0.0, 100.0, 50.0).expect("finite rectangle");
    let window = |raw: u64, focus: bool, x: f64| ViewObject {
        reference: ObjectReference::from_raw(raw).expect("simulated object"),
        generation: non_zero::<ObjectGeneration>(1),
        category: ObjectCategory::Window,
        surface: None,
        visible_rect: Some(rect(x)),
        output_view: None,
        focus: Some(focus),
    };
    SessionSnapshot::new(
        non_zero::<SnapshotRevision>(1),
        vec![window(10, true, 0.0), window(11, false, 100.0)],
    )
}

/// Simulated compositor session with permit and backend facts, backed by a
/// nested host. It previews and tests a package without a full-machine
/// restart and never issues a deployment permit.
pub struct SimulatedSession {
    host: SessionHost,
}

impl SimulatedSession {
    pub fn new(limits: HostLimits) -> Self {
        let profile = HostProfile {
            clock: simulated_clock(),
            offer: simulated_offer(),
        };
        let host = SessionHost::new(
            limits,
            profile,
            SessionReference::from_raw(1).expect("simulated session"),
            SessionGeneration::from_raw(1).expect("simulated session generation"),
            ConnectionGeneration::from_raw(1).expect("simulated connection"),
        );
        Self { host }
    }

    pub fn host(&self) -> &SessionHost {
        &self.host
    }

    pub fn host_mut(&mut self) -> &mut SessionHost {
        &mut self.host
    }

    /// Test install: the package is registered disabled.
    pub fn install_for_test(&mut self, manifest: PackageManifest) -> InstallOutcome {
        self.host.install(manifest)
    }

    /// Simulate explicit authorization, negotiation and activation.
    pub fn enable_install(&mut self, instance: InstanceReference) -> Result<(), SimulatedError> {
        let request = EnableRequest {
            instance,
            authorization: EnableAuthorization::Granted,
            instance_generation: non_zero(1),
            config_generation: non_zero(1),
            config_revision: non_zero(1),
        };
        self.host
            .enable(request)
            .map_err(|error| SimulatedError::new("enable", error.to_string()))?;
        match self
            .host
            .negotiate(instance, &simulated_offer())
            .map_err(|error| SimulatedError::new("negotiate", error.to_string()))?
        {
            NegotiationOutcome::Enabled { .. } => {}
            NegotiationOutcome::Disabled { reason, .. } => {
                return Err(SimulatedError::new("negotiate", format!("{reason:?}")))
            }
        }
        match self
            .host
            .activate(instance, true)
            .map_err(|error| SimulatedError::new("activate", error.to_string()))?
        {
            ActivateOutcome::Active(_) => Ok(()),
            ActivateOutcome::StartFailed { state, .. } => Err(SimulatedError::new(
                "activate",
                format!("instance stayed {state:?}"),
            )),
        }
    }

    /// Simulate a permit for one entry and publish a session view with two
    /// local windows, the first focused.
    pub fn bind_entry(
        &mut self,
        instance: InstanceReference,
        entry: &EntryId,
    ) -> Result<SimulatedBinding, SimulatedError> {
        let (version, category) = {
            let manifest = self
                .host
                .instance_manifest(instance)
                .ok_or_else(|| SimulatedError::new("bind", "unknown instance"))?;
            let spec = manifest
                .entry(entry)
                .ok_or_else(|| SimulatedError::new("bind", "entry is not declared"))?;
            (manifest.version, spec.category)
        };
        let target = TargetReference::from_raw(1).expect("simulated target");
        let target_generation: TargetGeneration = non_zero(1);
        self.host.register_target(target, target_generation);
        let capability = CapabilityId::new(category.capability_id()).expect("static capability id");
        let object = ObjectReference::from_raw(10).expect("simulated object");
        let projection = CapabilityProjection {
            instance,
            instance_generation: non_zero(1),
            entry: entry.clone(),
            allowed_fields: vec![
                ViewField::Surface,
                ViewField::VisibleRect,
                ViewField::OutputView,
                ViewField::Focus,
            ],
            allowed_actions: vec![ActionId::new("simulated.action").expect("static action id")],
            allowed_objects: vec![
                ObjectReference::from_raw(10).expect("simulated object"),
                ObjectReference::from_raw(11).expect("simulated object"),
            ],
            purpose: Purpose::new("preview").expect("static purpose"),
            capability_generation: non_zero(1),
            expires_at: MonotonicTick::new(10_000),
        };
        self.host
            .bind(
                instance,
                Binding {
                    package_version: version,
                    instance,
                    instance_generation: non_zero(1),
                    config_revision: non_zero(1),
                    target,
                    target_generation,
                    projection,
                },
            )
            .map_err(|error| SimulatedError::new("bind", error.to_string()))?;
        let published = self
            .host
            .publish_view(instance, simulated_view())
            .map_err(|error| SimulatedError::new("publish view", error.to_string()))?;
        Ok(SimulatedBinding {
            instance,
            entry: entry.clone(),
            capability,
            target,
            object,
            snapshot_revision: published.snapshot_revision,
            instance_generation: non_zero(1),
            config_generation: non_zero(1),
            config_revision: non_zero(1),
            capability_generation: non_zero(1),
        })
    }

    /// Dispatch one preview call through the nested host, validate the
    /// extension plan and apply it, returning the compositor-side outcome.
    pub fn preview_plan(
        &mut self,
        binding: &SimulatedBinding,
        request: u64,
        plan: ExtensionPlan,
    ) -> Result<ApplyOutcome, SimulatedError> {
        let now = MonotonicTick::new(1);
        let correlation = crate::identity::RequestId::from_raw(request)
            .ok_or_else(|| SimulatedError::new("dispatch", "request id must be non-zero"))?;
        let request_revision = crate::identity::RequestRevision::from_raw(request)
            .ok_or_else(|| SimulatedError::new("dispatch", "request revision must be non-zero"))?;
        let invocation = Invocation {
            correlation,
            request_revision,
            entry: binding.entry.clone(),
            object: binding.object,
            object_generation: non_zero(1),
            snapshot_revision: binding.snapshot_revision,
            session: SessionReference::from_raw(1).expect("simulated session"),
            session_generation: SessionGeneration::from_raw(1).expect("simulated generation"),
            instance: binding.instance,
            instance_generation: binding.instance_generation,
            capability: binding.capability.clone(),
            capability_generation: binding.capability_generation,
            config_generation: binding.config_generation,
            config_revision: binding.config_revision,
            deadline: Deadline::new(simulated_clock(), MonotonicTick::new(500)),
            limit: ResourceLimit {
                max_nodes: 32,
                max_params: 64,
                max_graph_depth: 8,
                max_memory_bytes: 2 * 1024 * 1024,
            },
        };
        match self.host.dispatch(now, invocation) {
            InvocationOutcome::Dispatched(call) => {
                let reply = crate::plan::ExtensionReply {
                    correlation: call.invocation.correlation,
                    request_revision: call.invocation.request_revision,
                    instance: binding.instance,
                    instance_generation: binding.instance_generation,
                    body: ReplyBody::Plan(plan),
                };
                match self.host.receive_reply(now, reply) {
                    ReplyOutcome::Candidate(candidate) => Ok(self.host.apply(now, candidate)),
                    ReplyOutcome::Failure(failure) => {
                        Err(SimulatedError::new("reply", failure.message))
                    }
                    ReplyOutcome::Rejected(rejection) => {
                        Err(SimulatedError::new("reply", format!("{rejection:?}")))
                    }
                }
            }
            InvocationOutcome::NotDispatched(reason) => {
                Err(SimulatedError::new("dispatch", format!("{reason:?}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::ActivateRejection;
    use crate::lifecycle::InstanceState;
    use crate::plan::{BorderSpec, DecorationPlan, ParamMap};

    fn package_id() -> PackageId {
        PackageId::new("example.decoration").expect("valid package id")
    }

    #[test]
    fn template_exports_validation_evidence_and_test_install_stays_disabled() {
        let limits = HostLimits::default();
        let manifest = manifest_template(package_id(), EntryCategory::Decoration);
        let report = validate_candidate(&manifest, &limits);
        assert!(report.passed(), "{:?}", report.failed().collect::<Vec<_>>());
        let export = export_package(manifest, report);
        assert!(export.test_install_default_disabled);
        let mut session = SimulatedSession::new(limits);
        let InstallOutcome::Disabled(receipt) = session.install_for_test(export.manifest.clone())
        else {
            panic!("test install must validate and stay disabled");
        };
        assert_eq!(receipt.state, InstanceState::Disabled);
        assert_eq!(session.host().instance_count(), 1);
    }

    #[test]
    fn invalid_candidate_reports_failed_checks_instead_of_permit() {
        let mut manifest = manifest_template(package_id(), EntryCategory::Decoration);
        manifest.entries.clear();
        let report = validate_candidate(&manifest, &HostLimits::default());
        assert!(!report.passed());
        assert!(report
            .failed()
            .any(|check| check.name == "manifest_declarations"));
    }

    #[test]
    fn effect_template_declares_a_graph_candidate() {
        let manifest = manifest_template(
            PackageId::new("example.effect").expect("valid package id"),
            EntryCategory::Effect,
        );
        assert!(!manifest.graph.nodes.is_empty());
        assert!(validate_candidate(&manifest, &HostLimits::default()).passed());
        let mut graphless = manifest_template(
            PackageId::new("example.effect").expect("valid package id"),
            EntryCategory::Effect,
        );
        graphless.graph.nodes.clear();
        let report = validate_candidate(&graphless, &HostLimits::default());
        assert!(report
            .failed()
            .any(|check| check.name == "graph_and_shader_candidate"));
    }

    #[test]
    fn simulated_session_previews_decoration_plan_and_rejects_wrong_shape() {
        let mut session = SimulatedSession::new(HostLimits::default());
        let manifest = manifest_template(package_id(), EntryCategory::Decoration);
        let InstallOutcome::Disabled(receipt) = session.install_for_test(manifest) else {
            panic!("template must install disabled");
        };
        session
            .enable_install(receipt.instance)
            .expect("simulated enable");
        let entry = EntryId::new("decoration.main").expect("template entry");
        let binding = session
            .bind_entry(receipt.instance, &entry)
            .expect("simulated bind");
        let plan = ExtensionPlan::Decoration(DecorationPlan {
            border: Some(BorderSpec {
                width: 2.0,
                color: String::from("#336699"),
            }),
            params: ParamMap::new(),
        });
        let outcome = session.preview_plan(&binding, 1, plan).expect("preview");
        assert!(matches!(outcome, ApplyOutcome::Applied(_)));
        let wrong_shape = ExtensionPlan::Layout(crate::plan::LayoutPlan {
            geometry: LogicalRect::new(0.0, 0.0, 10.0, 10.0).expect("rect"),
        });
        let error = session
            .preview_plan(&binding, 2, wrong_shape)
            .expect_err("shape mismatch must be rejected");
        assert_eq!(error.stage, "reply");
        let missing = EntryId::new("unknown.entry").expect("valid identifier");
        assert!(session.bind_entry(receipt.instance, &missing).is_err());
    }

    #[test]
    fn simulated_session_reports_activation_failure_without_a_view() {
        let mut session = SimulatedSession::new(HostLimits::default());
        let manifest = manifest_template(package_id(), EntryCategory::Decoration);
        let InstallOutcome::Disabled(receipt) = session.install_for_test(manifest) else {
            panic!("template must install disabled");
        };
        session
            .host_mut()
            .enable(EnableRequest {
                instance: receipt.instance,
                authorization: EnableAuthorization::Granted,
                instance_generation: non_zero(1),
                config_generation: non_zero(1),
                config_revision: non_zero(1),
            })
            .expect("enable accepted");
        let error = session
            .enable_install(receipt.instance)
            .expect_err("an instance already loading cannot be enabled twice");
        assert_eq!(error.stage, "enable");
        assert!(matches!(
            session.host_mut().activate(receipt.instance, true),
            Ok(ActivateOutcome::StartFailed { .. })
        ));
        assert!(matches!(
            session.host_mut().activate(receipt.instance, true),
            Ok(ActivateOutcome::StartFailed { .. })
        ));
        let outcome = session
            .host_mut()
            .activate(receipt.instance, true)
            .map_err(|error: ActivateRejection| error.to_string());
        assert!(outcome.is_ok());
    }
}
