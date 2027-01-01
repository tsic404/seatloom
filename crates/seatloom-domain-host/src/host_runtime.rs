use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::effect_catalog::{
    evaluate_builtin, evaluate_plan, CatalogError, EffectCatalog, EffectDefinition,
    EffectEvaluation, EffectReason, EffectReceipts, EffectState, FrameEffectEvidence,
    ReceiptBinding, RenderCapabilities, WindowState,
};
use crate::effect_package::{CapabilityId, InputKind, PackageDigest, PackageVersion, ParamValue};
use crate::effect_policy::{
    ExplainSnapshot, PinState, PolicyCatalog, PolicyEngine, PolicyError, PreferenceEntry,
    WindowFacts, WindowKind, WindowPin,
};
use crate::effect_registry::{
    PackageRecord, PackageRegistry, PackageState, RegistryError, SupervisorState, ValidationReceipt,
};
use crate::generation::{HostGeneration, LaunchId};
use crate::host::HostScope;
use crate::launch::{HostWindowFact, LaunchError};
use crate::render_projection::{
    project_for_domain, report_frame_status, select_backend, validate_frame_descriptor,
    BackendFamily, BackendSelectionMode, CapabilityProjection, DescriptorError, DeviceController,
    DeviceLoss, FrameDescriptor, FrameReadLedger, FrameRequirement, FrameStatusReport,
    InstanceState, LateCompletion, LossStage, OutputFrameQueue, OutputTargetProjection,
    ProjectionBindings, ProjectionError, ProjectionVerifier, QueueError, ReaderKind, RecoveryError,
    RecoveryOutcome, SelectionOutcome, SubmitOutcome, SystemPresentationReceipt, SystemSnapshot,
    TicketOutcome,
};

#[derive(Clone, Debug, PartialEq)]
pub enum HostRenderError {
    Launch(LaunchError),
    Projection(ProjectionError),
    Descriptor(DescriptorError),
    Queue(QueueError),
    Recovery(RecoveryError),
    Policy(PolicyError),
    Registry(RegistryError),
    Catalog(CatalogError),
    Read(crate::render_projection::ReadError),
    InvalidArgument(String),
    DeviceNotActive,
    NotAuthorized,
    NotAvailable,
}

impl fmt::Display for HostRenderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for HostRenderError {}

impl From<LaunchError> for HostRenderError {
    fn from(error: LaunchError) -> Self {
        Self::Launch(error)
    }
}

impl From<ProjectionError> for HostRenderError {
    fn from(error: ProjectionError) -> Self {
        Self::Projection(error)
    }
}

impl From<DescriptorError> for HostRenderError {
    fn from(error: DescriptorError) -> Self {
        Self::Descriptor(error)
    }
}

impl From<QueueError> for HostRenderError {
    fn from(error: QueueError) -> Self {
        Self::Queue(error)
    }
}

impl From<RecoveryError> for HostRenderError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}

impl From<PolicyError> for HostRenderError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

impl From<RegistryError> for HostRenderError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

impl From<CatalogError> for HostRenderError {
    fn from(error: CatalogError) -> Self {
        Self::Catalog(error)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogEntryView {
    pub id: String,
    pub version: PackageVersion,
    pub builtin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowView {
    pub pin: WindowPin,
    pub window_generation: u64,
    pub app: String,
    pub kind: Option<WindowKind>,
    pub visible: bool,
    pub authorized: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageView {
    pub id: String,
    pub version: PackageVersion,
    pub digest: PackageDigest,
    pub publisher: String,
    pub state: PackageState,
    pub available_backends: Vec<BackendFamily>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageEnableValidation {
    pub token: u64,
    pub raw: Box<[u8]>,
}

#[derive(Clone, Debug)]
pub struct CapabilitySnapshot {
    pub snapshot: SystemSnapshot,
    pub mode: BackendSelectionMode,
    pub output_id: u64,
    pub output_generation: u64,
    pub layout_generation: u64,
    pub visible_size: (u32, u32),
}

#[derive(Clone, Debug)]
pub struct FrameStatusQuery {
    pub frame_id: u64,
    pub capability_generation: u64,
    pub domain_complete: bool,
    pub receipt: Option<SystemPresentationReceipt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostWindowStateReport {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub launch_id: LaunchId,
    pub window: u64,
    pub view: u64,
    pub state: WindowState,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SettingsRequest {
    GetLocalPublisher,
    ListCatalog,
    ListWindows,
    ValidatePackage {
        raw: Box<[u8]>,
        backend_results: Vec<(BackendFamily, bool)>,
    },
    RegisterPackage {
        token: u64,
        raw: Box<[u8]>,
    },
    ListPackages,
    SetPackageEnabled {
        effect_id: String,
        version: PackageVersion,
        digest: PackageDigest,
        enabled: bool,
        validation: Option<PackageEnableValidation>,
    },
    WithdrawPackage {
        effect_id: String,
        version: PackageVersion,
        digest: PackageDigest,
    },
    ReloadPolicy {
        bytes: Vec<u8>,
        expected_revision: u64,
    },
    RollbackPolicy {
        expected_revision: u64,
    },
    SetPreferences {
        window: WindowPin,
        preferences: Vec<PreferenceEntry>,
    },
    ExplainWindow {
        window: WindowPin,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum SettingsResponse {
    LocalPublisher {
        publisher: String,
        login_instance: u64,
        login_generation: u32,
        domain: u64,
        host_generation: HostGeneration,
    },
    Catalog(Vec<CatalogEntryView>),
    Windows(Vec<WindowView>),
    PackageValidated(ValidationReceipt),
    Package(PackageView),
    Packages(Vec<PackageView>),
    PolicyReloaded {
        revision: u64,
    },
    PolicyRolledBack {
        revision: u64,
    },
    PreferencesSet {
        window: WindowPin,
    },
    Explain(ExplainSnapshot),
}

#[derive(Clone, Debug, PartialEq)]
struct PlannedEffect {
    binding: ReceiptBinding,
    request: BTreeMap<String, ParamValue>,
}

#[derive(Clone, Debug, PartialEq)]
struct ManagedWindow {
    pin: WindowPin,
    window_generation: u64,
    launch_id: crate::generation::LaunchId,
    window: u64,
    view: u64,
    revision: u64,
    app: String,
    kind: Option<WindowKind>,
    title: Option<String>,
    visible: bool,
    authorized: bool,
    state: Option<WindowState>,
    planned: Vec<PlannedEffect>,
    receipts: EffectReceipts,
}

struct RuntimeCatalog<'a> {
    catalog: &'a EffectCatalog,
    registry: &'a PackageRegistry,
    windows: &'a BTreeMap<String, ManagedWindow>,
    permission_generation: u64,
}

impl PolicyCatalog for RuntimeCatalog<'_> {
    fn catalog_revision(&self) -> u64 {
        self.catalog.revision()
    }

    fn capability_generation(&self) -> u64 {
        self.catalog.capability_generation()
    }

    fn permission_generation(&self) -> u64 {
        self.permission_generation
    }

    fn window_visible(&self, pin: &WindowPin) -> bool {
        self.windows
            .get(&pin.id)
            .is_some_and(|window| window.visible && window.pin.generation == pin.generation)
    }

    fn pin_state(&self, id: &str, version: PackageVersion) -> PinState {
        match self.catalog.lookup(id, version) {
            Some(definition) if definition.origin.is_builtin() => PinState::Registered,
            _ => self.registry.pin_state(id, version),
        }
    }

    fn definition(&self, id: &str, version: PackageVersion) -> Option<&EffectDefinition> {
        self.catalog.lookup(id, version)
    }
}

pub(crate) struct ManagedDomainRuntime {
    scope: HostScope,
    host_generation: HostGeneration,
    renderer_generation: u64,
    authorization_generation: u64,
    catalog: EffectCatalog,
    policy: PolicyEngine,
    registry: PackageRegistry,
    permission_generation: u64,
    preferences: BTreeMap<String, Vec<PreferenceEntry>>,
    windows: BTreeMap<String, ManagedWindow>,
    next_window_generation: u64,
    bindings: Option<ProjectionBindings>,
    projection: Option<CapabilityProjection>,
    target: Option<OutputTargetProjection>,
    selection: Option<SelectionOutcome>,
    mode: BackendSelectionMode,
    verifier: ProjectionVerifier,
    queue: OutputFrameQueue,
    ledgers: BTreeMap<u64, FrameReadLedger>,
    device: Option<DeviceController>,
    device_key: Option<(u64, u64)>,
}

impl ManagedDomainRuntime {
    pub(crate) fn new(
        scope: HostScope,
        host_generation: HostGeneration,
        renderer_generation: u64,
        authorization_generation: u64,
        registry: PackageRegistry,
    ) -> Self {
        Self {
            scope,
            host_generation,
            renderer_generation,
            authorization_generation,
            catalog: EffectCatalog::new(),
            policy: PolicyEngine::new(),
            registry,
            permission_generation: 0,
            preferences: BTreeMap::new(),
            windows: BTreeMap::new(),
            next_window_generation: 1,
            bindings: None,
            projection: None,
            target: None,
            selection: None,
            mode: BackendSelectionMode::Auto,
            verifier: ProjectionVerifier::default(),
            queue: OutputFrameQueue::new(true),
            ledgers: BTreeMap::new(),
            device: None,
            device_key: None,
        }
    }

    pub(crate) fn matches_scope(&self, scope: HostScope) -> bool {
        self.scope.login_instance == scope.login_instance
            && self.scope.login_generation == scope.login_generation
            && self.scope.domain == scope.domain
    }

    pub(crate) fn host_generation(&self) -> HostGeneration {
        self.host_generation
    }

    pub(crate) fn rebind_host(
        &mut self,
        host_generation: HostGeneration,
        renderer_generation: u64,
        authorization_generation: u64,
    ) {
        self.host_generation = host_generation;
        self.renderer_generation = renderer_generation;
        self.authorization_generation = authorization_generation;
        self.permission_generation = self.permission_generation.saturating_add(1);
        self.policy = PolicyEngine::new();
        self.preferences.clear();
        self.windows.clear();
        self.bindings = None;
        self.projection = None;
        self.target = None;
        self.selection = None;
        self.mode = BackendSelectionMode::Auto;
        self.verifier = ProjectionVerifier::default();
        self.queue = OutputFrameQueue::new(true);
        self.ledgers.clear();
        self.device = None;
        self.device_key = None;
    }

    pub(crate) fn observe_window(&mut self, fact: &HostWindowFact) -> Result<(), HostRenderError> {
        let pin = self.pin_for(fact);
        let Some(window) = self.windows.get_mut(&pin.id) else {
            let window_generation = self.next_window_generation;
            self.next_window_generation = self.next_window_generation.saturating_add(1);
            let window = ManagedWindow {
                pin: pin.clone(),
                window_generation,
                launch_id: fact.launch_id,
                window: fact.window,
                view: fact.view,
                revision: fact.revision,
                app: format!("{}:window-{}", fact.protocol.as_str(), fact.window),
                kind: Some(WindowKind::Normal),
                title: None,
                visible: true,
                authorized: true,
                state: None,
                planned: Vec::new(),
                receipts: EffectReceipts::new(),
            };
            self.windows.insert(pin.id.clone(), window);
            return self.refresh_window(&pin.id);
        };
        window.revision = fact.revision;
        self.refresh_window(&pin.id)
    }

    pub(crate) fn report_window_state(
        &mut self,
        fact: &HostWindowFact,
        state: WindowState,
    ) -> Result<(), HostRenderError> {
        let pin = self.pin_for(fact);
        let changed = {
            let window = self
                .windows
                .get_mut(&pin.id)
                .ok_or(HostRenderError::NotAvailable)?;
            if window.state == Some(state) {
                false
            } else {
                window.state = Some(state);
                true
            }
        };
        if changed {
            self.refresh_window(&pin.id)?;
        }
        Ok(())
    }

    pub(crate) fn present_window(
        &mut self,
        fact: &HostWindowFact,
        frame_id: u64,
    ) -> Result<(), HostRenderError> {
        let pin = self.pin_for(fact);
        let Some((_, _, backend)) = self.selection.as_ref().and_then(SelectionOutcome::selected)
        else {
            return Ok(());
        };
        let Some(window) = self.windows.get(&pin.id) else {
            return Ok(());
        };
        let Some(window_state) = window.state else {
            return Ok(());
        };
        let capability_generation = self.catalog.capability_generation();
        let policy_revision = self.policy.revision();
        let window_generation = window.window_generation;
        let authorized = window.authorized;
        let planned = window.planned.clone();
        let evaluations: Vec<(String, EffectEvaluation)> = planned
            .into_iter()
            .filter_map(|item| {
                let definition = self
                    .catalog
                    .lookup(&item.binding.effect_id, item.binding.effect_version)?;
                let evaluation = if definition.origin.is_builtin() {
                    evaluate_builtin(&item.binding.effect_id, &item.request, &window_state, false)
                } else {
                    let evaluation =
                        evaluate_plan(definition, &item.request, &render_capabilities(definition));
                    if definition.inputs.contains(&InputKind::Focus)
                        && !window_state.focused
                        && !evaluation.off
                    {
                        EffectEvaluation {
                            state: EffectState::Degraded,
                            actual: off_params(&item.request),
                            off: true,
                            reason: Some(EffectReason::Unfocused),
                        }
                    } else {
                        evaluation
                    }
                };
                Some((item.binding.effect_id, evaluation))
            })
            .collect();
        let Some(window) = self.windows.get_mut(&pin.id) else {
            return Ok(());
        };
        for (effect_id, evaluation) in evaluations {
            let evidence = FrameEffectEvidence {
                frame_id,
                host_generation: self.host_generation,
                capability_generation,
                window_generation,
                policy_revision,
                complete: true,
                sync_verified: true,
                authorized,
                state: evaluation.state,
                actual: evaluation.actual,
                off: evaluation.off,
                reason: evaluation.reason,
                backend,
                tier: 0,
            };
            window.receipts.apply_frame(&effect_id, &evidence);
        }
        Ok(())
    }

    pub(crate) fn on_renderer_lost(&mut self) {
        self.queue.revoke();
        for ledger in self.ledgers.values_mut() {
            ledger.quarantine_unsettled();
        }
        self.reset_receipts_pending();
        if let (Some(device), Some((capability_id, capability_generation))) =
            (self.device.as_mut(), self.device_key)
        {
            if matches!(device.state(), InstanceState::Active { .. }) {
                let _ = device.report_loss(&DeviceLoss {
                    capability_id,
                    capability_generation,
                    stage: LossStage::Render,
                });
            }
        }
    }

    pub(crate) fn on_host_lost(&mut self) {
        self.queue.revoke();
        for ledger in self.ledgers.values_mut() {
            ledger.quarantine_unsettled();
        }
        self.ledgers.clear();
        self.queue = OutputFrameQueue::new(true);
        self.policy = PolicyEngine::new();
        self.preferences.clear();
        self.windows.clear();
        self.bindings = None;
        self.projection = None;
        self.target = None;
        self.selection = None;
        self.device = None;
        self.device_key = None;
        self.permission_generation = self.permission_generation.saturating_add(1);
    }

    pub(crate) fn publish_capability_snapshot(
        &mut self,
        snapshot: &SystemSnapshot,
        mode: BackendSelectionMode,
        output_id: u64,
        output_generation: u64,
        layout_generation: u64,
        visible_size: (u32, u32),
    ) -> Result<SelectionOutcome, HostRenderError> {
        let bindings = ProjectionBindings {
            login_instance: self.scope.login_instance,
            login_generation: self.scope.login_generation,
            domain: self.scope.domain,
            host_generation: self.host_generation,
            output_layout_generation: layout_generation,
            authorization_generation: self.authorization_generation,
        };
        let projection = project_for_domain(
            snapshot,
            &bindings,
            output_id,
            output_generation,
            visible_size,
        );
        self.verifier.verify(&projection, &bindings)?;
        let target = projection
            .targets
            .first()
            .cloned()
            .ok_or(HostRenderError::NotAvailable)?;
        let requirement = FrameRequirement::for_size(visible_size.0, visible_size.1);
        let selection = select_backend(&projection, &target, mode.clone(), &requirement);
        let previous_generation = self.catalog.capability_generation();
        let output_changed = self.target.as_ref().is_some_and(|current| {
            current.output_id != target.output_id
                || current.output_generation != target.output_generation
        });
        let layout_changed = self
            .bindings
            .as_ref()
            .is_some_and(|current| current.output_layout_generation != layout_generation);
        if output_changed
            || layout_changed
            || previous_generation != snapshot.capability_generation
            || self.queue.is_sealed()
        {
            self.rotate_frame_account();
        }
        self.catalog
            .set_capability_generation(snapshot.capability_generation);
        self.bindings = Some(bindings);
        self.projection = Some(projection);
        self.target = Some(target);
        self.selection = Some(selection.clone());
        self.mode = mode;
        let recovering = matches!(
            self.device.as_ref().map(DeviceController::state),
            Some(InstanceState::Lost { .. } | InstanceState::Recovering { .. })
        );
        if !recovering {
            match selection.selected() {
                Some((capability_id, capability_generation, _)) => {
                    if self.device_key != Some((capability_id, capability_generation)) {
                        self.device =
                            Some(DeviceController::new(capability_id, capability_generation));
                        self.device_key = Some((capability_id, capability_generation));
                    }
                }
                None => {
                    self.device = None;
                    self.device_key = None;
                }
            }
        }
        self.refresh_all_windows()?;
        Ok(selection)
    }

    pub(crate) fn submit_frame(
        &mut self,
        descriptor: FrameDescriptor,
        expected_fd_generation: u64,
    ) -> Result<SubmitOutcome, HostRenderError> {
        let target = self.target.as_ref().ok_or(HostRenderError::NotAvailable)?;
        let selection = self
            .selection
            .as_ref()
            .ok_or(HostRenderError::NotAvailable)?;
        validate_frame_descriptor(&descriptor, target, selection, expected_fd_generation)?;
        let Some(device) = &self.device else {
            return Err(HostRenderError::DeviceNotActive);
        };
        if !device.accepts_frame(descriptor.capability_generation) {
            return Err(HostRenderError::DeviceNotActive);
        }
        let frame_id = descriptor.frame_id;
        let capability_generation = descriptor.capability_generation;
        let outcome = self.queue.submit(descriptor);
        match &outcome {
            SubmitOutcome::Started { frame_id } | SubmitOutcome::Queued { frame_id } => {
                self.ledgers.insert(
                    *frame_id,
                    FrameReadLedger::new(*frame_id, capability_generation),
                );
            }
            SubmitOutcome::ReplacedPending {
                frame_id,
                returned_source,
            } => {
                self.ledgers.remove(returned_source);
                self.ledgers.insert(
                    *frame_id,
                    FrameReadLedger::new(*frame_id, capability_generation),
                );
            }
            SubmitOutcome::Backpressure { .. } | SubmitOutcome::Rejected(_) => {
                if frame_id == 0 {
                    return Err(HostRenderError::InvalidArgument(
                        "frame id must be non-zero".to_string(),
                    ));
                }
            }
        }
        Ok(outcome)
    }

    pub(crate) fn complete_frame(&mut self) -> Option<FrameDescriptor> {
        self.queue.complete_executing()
    }

    pub(crate) fn open_frame_reader(
        &mut self,
        frame_id: u64,
        reader: ReaderKind,
    ) -> Result<(), HostRenderError> {
        let ledger = self
            .ledgers
            .get_mut(&frame_id)
            .ok_or(HostRenderError::NotAvailable)?;
        if ledger.is_sealed() {
            return Err(HostRenderError::Read(
                crate::render_projection::ReadError::Sealed,
            ));
        }
        ledger.open_ticket(reader);
        Ok(())
    }

    pub(crate) fn signal_frame_acquire(&mut self, frame_id: u64) -> Result<(), HostRenderError> {
        let ledger = self
            .ledgers
            .get_mut(&frame_id)
            .ok_or(HostRenderError::NotAvailable)?;
        ledger.signal_acquire();
        Ok(())
    }

    pub(crate) fn read_frame_source(
        &mut self,
        frame_id: u64,
        reader: ReaderKind,
    ) -> Result<(), HostRenderError> {
        let ledger = self
            .ledgers
            .get_mut(&frame_id)
            .ok_or(HostRenderError::NotAvailable)?;
        ledger.read_source(reader).map_err(HostRenderError::Read)
    }

    pub(crate) fn settle_frame_reader(
        &mut self,
        frame_id: u64,
        reader: ReaderKind,
        outcome: TicketOutcome,
    ) -> Result<(), HostRenderError> {
        let ledger = self
            .ledgers
            .get_mut(&frame_id)
            .ok_or(HostRenderError::NotAvailable)?;
        ledger.settle(reader, outcome);
        Ok(())
    }

    pub(crate) fn frame_buffer_reusable(&self, frame_id: u64) -> Result<bool, HostRenderError> {
        self.ledgers
            .get(&frame_id)
            .map(FrameReadLedger::buffer_reusable)
            .ok_or(HostRenderError::NotAvailable)
    }

    pub(crate) fn revoke_frames(&mut self) -> Option<u64> {
        let returned = self.queue.revoke();
        for ledger in self.ledgers.values_mut() {
            ledger.quarantine_unsettled();
        }
        self.reset_receipts_pending();
        returned
    }

    pub(crate) fn device_lost(
        &mut self,
        loss: DeviceLoss,
    ) -> Result<InstanceState, HostRenderError> {
        let Some(device) = self.device.as_mut() else {
            return Err(HostRenderError::DeviceNotActive);
        };
        device.report_loss(&loss)?;
        let state = device.state().clone();
        self.rotate_frame_account();
        self.reset_receipts_pending();
        Ok(state)
    }

    pub(crate) fn begin_device_recovery(&mut self) -> Result<(), HostRenderError> {
        let Some(device) = self.device.as_mut() else {
            return Err(HostRenderError::DeviceNotActive);
        };
        device.begin_recovery()?;
        Ok(())
    }

    pub(crate) fn replay_device_projection(&mut self) -> Result<(), HostRenderError> {
        let Some(device) = self.device.as_mut() else {
            return Err(HostRenderError::DeviceNotActive);
        };
        device.replay_projection();
        Ok(())
    }

    pub(crate) fn complete_device_recovery(
        &mut self,
        new_generation: u64,
        stage: LossStage,
    ) -> Result<RecoveryOutcome, HostRenderError> {
        let selection = self
            .selection
            .clone()
            .ok_or(HostRenderError::NotAvailable)?;
        if let Some((_, selected_generation, _)) = selection.selected() {
            if selected_generation != new_generation {
                return Err(HostRenderError::InvalidArgument(
                    "recovery generation does not match the selected capability".to_string(),
                ));
            }
        }
        let Some(device) = self.device.as_mut() else {
            return Err(HostRenderError::DeviceNotActive);
        };
        let outcome = device.complete_recovery(&self.mode, &selection, new_generation, stage)?;
        match &outcome {
            RecoveryOutcome::Active { .. } => {
                self.device_key = selection
                    .selected()
                    .map(|(capability_id, generation, _)| (capability_id, generation));
                self.queue = OutputFrameQueue::new(true);
            }
            RecoveryOutcome::Unavailable { .. } => {
                self.device_key = None;
            }
        }
        Ok(outcome)
    }

    pub(crate) fn late_completion(
        &self,
        capability_generation: u64,
    ) -> Result<LateCompletion, HostRenderError> {
        let Some(device) = &self.device else {
            return Err(HostRenderError::DeviceNotActive);
        };
        Ok(device.late_completion(capability_generation))
    }

    pub(crate) fn handle_settings(
        &mut self,
        request: SettingsRequest,
        supervisor: &mut SupervisorState,
        account: &str,
        now: u64,
    ) -> Result<SettingsResponse, HostRenderError> {
        match request {
            SettingsRequest::GetLocalPublisher => {
                let publisher = self.ensure_publisher(supervisor, account)?;
                Ok(SettingsResponse::LocalPublisher {
                    publisher,
                    login_instance: self.scope.login_instance,
                    login_generation: self.scope.login_generation,
                    domain: self.scope.domain,
                    host_generation: self.host_generation,
                })
            }
            SettingsRequest::ListCatalog => {
                let entries = self
                    .catalog
                    .visible_entries()
                    .into_iter()
                    .map(|entry| CatalogEntryView {
                        id: entry.id.clone(),
                        version: entry.version,
                        builtin: entry.origin.is_builtin(),
                    })
                    .collect();
                Ok(SettingsResponse::Catalog(entries))
            }
            SettingsRequest::ListWindows => Ok(SettingsResponse::Windows(
                self.windows.values().map(window_view).collect(),
            )),
            SettingsRequest::ValidatePackage {
                raw,
                backend_results,
            } => {
                let publisher = self.ensure_publisher(supervisor, account)?;
                let receipt =
                    self.registry
                        .validate_local(&publisher, &raw, now, &backend_results)?;
                Ok(SettingsResponse::PackageValidated(receipt))
            }
            SettingsRequest::RegisterPackage { token, raw } => {
                let state =
                    self.registry
                        .register(token, now, supervisor, &mut self.catalog, &raw)?;
                self.permission_generation = self.permission_generation.saturating_add(1);
                self.refresh_all_windows()?;
                let view = self.package_view_from_raw(&raw, state)?;
                Ok(SettingsResponse::Package(view))
            }
            SettingsRequest::ListPackages => Ok(SettingsResponse::Packages(
                self.registry
                    .records()
                    .into_iter()
                    .map(package_view)
                    .collect(),
            )),
            SettingsRequest::SetPackageEnabled {
                effect_id,
                version,
                digest,
                enabled,
                validation,
            } => {
                self.verify_package_record(&effect_id, version, digest)?;
                let state = if enabled {
                    let validation = validation.ok_or_else(|| {
                        HostRenderError::InvalidArgument(
                            "enabling a package requires fresh validation".to_string(),
                        )
                    })?;
                    if PackageDigest::of(&validation.raw) != digest {
                        return Err(HostRenderError::InvalidArgument(
                            "enabled package bytes do not match digest".to_string(),
                        ));
                    }
                    self.registry
                        .enable(validation.token, now, &validation.raw, &self.catalog)?
                } else {
                    self.registry.disable(&effect_id, version)?
                };
                self.permission_generation = self.permission_generation.saturating_add(1);
                self.refresh_all_windows()?;
                let record = self
                    .registry
                    .record(&effect_id, version)
                    .ok_or(HostRenderError::NotAvailable)?;
                let mut view = package_view(record);
                view.state = state;
                Ok(SettingsResponse::Package(view))
            }
            SettingsRequest::WithdrawPackage {
                effect_id,
                version,
                digest,
            } => {
                self.verify_package_record(&effect_id, version, digest)?;
                let result =
                    self.registry
                        .withdraw(&effect_id, version, supervisor, &mut self.catalog);
                self.permission_generation = self.permission_generation.saturating_add(1);
                let refresh = self.refresh_all_windows();
                let state = result?;
                refresh?;
                let record = self
                    .registry
                    .record(&effect_id, version)
                    .ok_or(HostRenderError::NotAvailable)?;
                let mut view = package_view(record);
                view.state = state;
                Ok(SettingsResponse::Package(view))
            }
            SettingsRequest::ReloadPolicy {
                bytes,
                expected_revision,
            } => {
                let revision = {
                    let catalog = RuntimeCatalog {
                        catalog: &self.catalog,
                        registry: &self.registry,
                        windows: &self.windows,
                        permission_generation: self.permission_generation,
                    };
                    self.policy.reload(&bytes, expected_revision, &catalog)?
                };
                self.refresh_all_windows()?;
                Ok(SettingsResponse::PolicyReloaded { revision })
            }
            SettingsRequest::RollbackPolicy { expected_revision } => {
                let revision = {
                    let catalog = RuntimeCatalog {
                        catalog: &self.catalog,
                        registry: &self.registry,
                        windows: &self.windows,
                        permission_generation: self.permission_generation,
                    };
                    self.policy.rollback(expected_revision, &catalog)?
                };
                self.refresh_all_windows()?;
                Ok(SettingsResponse::PolicyRolledBack { revision })
            }
            SettingsRequest::SetPreferences {
                window,
                preferences,
            } => {
                let id = self.window_id_for_pin(&window)?;
                let previous = self.preferences.insert(id.clone(), preferences);
                if let Err(error) = self.refresh_window(&id) {
                    match previous {
                        Some(previous) => {
                            self.preferences.insert(id.clone(), previous);
                        }
                        None => {
                            self.preferences.remove(&id);
                        }
                    }
                    let _ = self.refresh_window(&id);
                    return Err(error);
                }
                Ok(SettingsResponse::PreferencesSet { window })
            }
            SettingsRequest::ExplainWindow { window } => {
                let id = self.window_id_for_pin(&window)?;
                let facts = self.facts_for_id(&id)?;
                let preferences = self.preferences.get(&id).cloned().unwrap_or_default();
                let backend = self
                    .selection
                    .as_ref()
                    .and_then(SelectionOutcome::selected)
                    .map(|(_, _, api)| api);
                let tier = backend.map(|_| 0);
                let window = self.windows.get(&id).ok_or(HostRenderError::NotAvailable)?;
                let snapshot = {
                    let catalog = RuntimeCatalog {
                        catalog: &self.catalog,
                        registry: &self.registry,
                        windows: &self.windows,
                        permission_generation: self.permission_generation,
                    };
                    self.policy.explain(
                        &facts,
                        &catalog,
                        &window.receipts,
                        &preferences,
                        backend,
                        tier,
                    )?
                };
                Ok(SettingsResponse::Explain(snapshot))
            }
        }
    }

    fn pin_for(&self, fact: &HostWindowFact) -> WindowPin {
        let host = hex_bytes(&fact.host_generation.as_bytes());
        let launch = hex_bytes(&fact.launch_id.as_bytes());
        let identity = format!(
            "{}:{}:{}:{}:{}",
            self.scope.login_instance, self.scope.login_generation, self.scope.domain, host, launch
        );
        WindowPin {
            id: hex_id(&format!(
                "window-id:{identity}:{}:{}",
                fact.window, fact.view
            )),
            generation: hex_id(&format!(
                "window-generation:{identity}:{}:{}:{}",
                fact.window, fact.view, fact.owner.pid
            )),
        }
    }

    fn refresh_all_windows(&mut self) -> Result<(), HostRenderError> {
        let ids: Vec<String> = self.windows.keys().cloned().collect();
        for id in ids {
            self.refresh_window(&id)?;
        }
        Ok(())
    }

    fn refresh_window(&mut self, id: &str) -> Result<(), HostRenderError> {
        let facts = self.facts_for_id(id)?;
        let preferences = self.preferences.get(id).cloned().unwrap_or_default();
        let resolution = {
            let catalog = RuntimeCatalog {
                catalog: &self.catalog,
                registry: &self.registry,
                windows: &self.windows,
                permission_generation: self.permission_generation,
            };
            self.policy.resolve(&facts, &catalog, &preferences)?
        };
        let policy_revision = self.policy.revision();
        let catalog_revision = self.catalog.revision();
        let capability_generation = self.catalog.capability_generation();
        let window = self
            .windows
            .get_mut(id)
            .ok_or(HostRenderError::NotAvailable)?;
        window.receipts = EffectReceipts::new();
        window.planned.clear();
        for effect in resolution.effects {
            let binding = ReceiptBinding {
                login_instance: self.scope.login_instance,
                login_generation: self.scope.login_generation,
                domain: self.scope.domain,
                host_generation: self.host_generation,
                capability_generation,
                window_generation: window.window_generation,
                policy_revision,
                catalog_revision,
                effect_id: effect.effect_id.clone(),
                effect_version: effect.version,
            };
            window
                .receipts
                .request(binding.clone(), effect.params.clone());
            window.planned.push(PlannedEffect {
                binding,
                request: effect.params,
            });
        }
        Ok(())
    }

    fn reset_receipts_pending(&mut self) {
        for window in self.windows.values_mut() {
            let planned = window.planned.clone();
            for item in planned {
                window.receipts.request(item.binding, item.request);
            }
        }
    }

    fn rotate_frame_account(&mut self) {
        let returned = self.queue.revoke();
        self.queue = OutputFrameQueue::new(true);
        for ledger in self.ledgers.values_mut() {
            ledger.quarantine_unsettled();
        }
        let _ = returned;
    }

    fn facts_for_id(&self, id: &str) -> Result<WindowFacts, HostRenderError> {
        let window = self.windows.get(id).ok_or(HostRenderError::NotAvailable)?;
        Ok(WindowFacts {
            login_instance: self.scope.login_instance,
            login_generation: self.scope.login_generation,
            domain: self.scope.domain,
            host_generation: self.host_generation,
            window: window.pin.clone(),
            window_generation: window.window_generation,
            app: window.app.clone(),
            kind: window.kind,
            title: window.title.clone(),
            visible: window.visible,
            authorized: window.authorized,
        })
    }

    fn window_id_for_pin(&self, pin: &WindowPin) -> Result<String, HostRenderError> {
        let Some(window) = self.windows.get(&pin.id) else {
            return Err(HostRenderError::NotAvailable);
        };
        if window.pin.generation != pin.generation || !window.visible || !window.authorized {
            return Err(HostRenderError::NotAvailable);
        }
        Ok(pin.id.clone())
    }

    fn ensure_publisher(
        &self,
        supervisor: &mut SupervisorState,
        account: &str,
    ) -> Result<String, RegistryError> {
        let login = self.scope.login_instance;
        if let Ok(publisher) = supervisor.local_publisher(login, account) {
            return Ok(publisher);
        }
        let publisher = hex_id(&format!("local-publisher:{login}:{account}"));
        supervisor.bind_publisher(login, account, &publisher)
    }

    fn verify_package_record(
        &self,
        effect_id: &str,
        version: PackageVersion,
        digest: PackageDigest,
    ) -> Result<(), HostRenderError> {
        let Some(record) = self.registry.record(effect_id, version) else {
            return Err(HostRenderError::NotAvailable);
        };
        if record.identity.digest != digest {
            return Err(HostRenderError::InvalidArgument(
                "package digest does not match the registered identity".to_string(),
            ));
        }
        Ok(())
    }

    fn package_view_from_raw(
        &self,
        raw: &[u8],
        state: PackageState,
    ) -> Result<PackageView, HostRenderError> {
        let package =
            crate::effect_package::parse_package(raw).map_err(|_| HostRenderError::NotAvailable)?;
        let record = self
            .registry
            .record(&package.manifest.id, package.manifest.version)
            .ok_or(HostRenderError::NotAvailable)?;
        let mut view = package_view(record);
        view.state = state;
        Ok(view)
    }
}

fn package_view(record: &PackageRecord) -> PackageView {
    PackageView {
        id: record.identity.id.clone(),
        version: record.identity.version,
        digest: record.identity.digest,
        publisher: record.publisher.clone(),
        state: record.state,
        available_backends: record.available_backends.clone(),
    }
}

fn window_view(window: &ManagedWindow) -> WindowView {
    WindowView {
        pin: window.pin.clone(),
        window_generation: window.window_generation,
        app: window.app.clone(),
        kind: window.kind,
        visible: window.visible,
        authorized: window.authorized,
    }
}

fn render_capabilities(definition: &EffectDefinition) -> RenderCapabilities {
    let mut capabilities: BTreeSet<CapabilityId> = definition.capabilities.clone();
    let mut verified_nodes = BTreeSet::new();
    for node in &definition.plan.primary {
        verified_nodes.insert(node.node);
        capabilities.extend(node.node.capabilities().iter().cloned());
    }
    for fallback in &definition.plan.fallbacks {
        for node in &fallback.nodes {
            verified_nodes.insert(node.node);
            capabilities.extend(node.node.capabilities().iter().cloned());
        }
    }
    RenderCapabilities {
        capabilities,
        verified_nodes,
        compile_failed_nodes: BTreeSet::new(),
        budget_ok: true,
        deadline_ok: true,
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

fn hex_bytes(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use fmt::Write as _;
        let _ = write!(&mut encoded, "{byte:02x}");
    }
    encoded
}

fn hex_id(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    hex_bytes(&digest[..16])
}

pub(crate) fn frame_status(
    frame_id: u64,
    capability_generation: u64,
    domain_complete: bool,
    receipt: Option<&crate::render_projection::SystemPresentationReceipt>,
) -> FrameStatusReport {
    report_frame_status(frame_id, capability_generation, domain_complete, receipt)
}
