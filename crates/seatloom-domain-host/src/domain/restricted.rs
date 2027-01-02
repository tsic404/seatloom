//! Restricted consumer entries for the domain desktop (C-R10).
//!
//! The Shell reads a scoped window/workspace projection and submits explicit
//! activation or layout intents with receipts. Settings submits explicit
//! per-window rule revisions and reads back the per-item result. Every request
//! carries its target and current scope; nothing resolves by window title,
//! application name, old focus or a global address.

use std::collections::{BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{
    DomainDesktop, InteractionToken, Layer, SceneRevision, ScopeId, SubjectId, WindowId,
    WindowPresentation, WindowRole, WindowSource, WorkspaceId, WorkspaceScope,
};
use crate::endpoint::Protocol;
use crate::generation::HostGeneration;
use crate::geometry::Rect;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerRole {
    Shell,
    Settings,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumerContext {
    pub role: ConsumerRole,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub seat: u64,
    pub connection: u64,
    pub subject: SubjectId,
    pub scope: ScopeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumerLogin {
    pub login_instance: u64,
    pub login_generation: u32,
    pub seat: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionCursor {
    pub connection: u64,
    pub role: ConsumerRole,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceProjection {
    pub id: WorkspaceId,
    pub active: bool,
    pub name: Option<String>,
    pub order: u64,
    pub scope: WorkspaceScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_count: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowProjection {
    pub id: WindowId,
    pub protocol: Protocol,
    pub role: WindowRole,
    pub layer: Layer,
    pub parent: Option<WindowId>,
    pub workspace: WorkspaceId,
    pub geometry: Rect,
    pub visible: bool,
    pub interactive: bool,
    pub hidden: bool,
    pub minimized: bool,
    pub occluded: bool,
    pub paused: bool,
    pub capturable: bool,
    pub activatable: bool,
    pub focused: bool,
    pub pointer_focused: bool,
    pub presentation: WindowPresentation,
    pub app_id: Option<String>,
    pub title: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionSnapshot {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub scene_revision: SceneRevision,
    pub projection_revision: u64,
    pub active_workspace: WorkspaceId,
    pub workspaces: Vec<WorkspaceProjection>,
    pub windows: Vec<WindowProjection>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectionUpdate {
    Snapshot(ProjectionSnapshot),
    Unchanged { revision: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IntentId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlTarget {
    Window(WindowId),
    Workspace(WorkspaceId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutIntent {
    MoveToWorkspace(WorkspaceId),
    Maximize,
    Fullscreen,
    Restore,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShellIntent {
    ActivateWindow {
        window: WindowId,
    },
    SwitchWorkspace {
        workspace: WorkspaceId,
    },
    SetLayout {
        window: WindowId,
        layout: LayoutIntent,
    },
}

impl ShellIntent {
    pub fn target(&self) -> ControlTarget {
        match self {
            ShellIntent::ActivateWindow { window } | ShellIntent::SetLayout { window, .. } => {
                ControlTarget::Window(*window)
            }
            ShellIntent::SwitchWorkspace { workspace } => ControlTarget::Workspace(*workspace),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellRequest {
    pub id: IntentId,
    pub expected_scene_revision: SceneRevision,
    pub interaction: InteractionToken,
    pub intent: ShellIntent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    StaleRevision,
    StaleInteraction,
    ForeignSeat,
    Locked,
    UnknownTarget,
    UnknownWorkspace,
    OutOfScope,
    WindowNotVisible,
    WindowNotFocusable,
    EffectUnconfirmed,
    InvalidGeometry,
    ExtensionNotApproved,
    ExtensionUnsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Applied,
    Rejected(RejectReason),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentReceipt {
    pub request_id: IntentId,
    pub target: ControlTarget,
    pub status: IntentStatus,
    pub scene_revision: SceneRevision,
    pub domain: u64,
    pub host_generation: HostGeneration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellIntentAcceptance {
    Pending(IntentReceipt),
    Settled(IntentReceipt),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleRevision(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleRequestId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleAction {
    AssignWorkspace { workspace: WorkspaceId },
    Place { geometry: Rect },
    Maximize,
    Fullscreen,
    Restore,
    Extension { extension: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowRule {
    pub id: RuleId,
    pub target: WindowId,
    pub action: RuleAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSubmission {
    pub request_id: RuleRequestId,
    pub revision: RuleRevision,
    pub rules: Vec<WindowRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDegrade {
    PlacementStoredForRestore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    Applied,
    Degraded(RuleDegrade),
    Rejected(RejectReason),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleItemReceipt {
    pub rule_id: RuleId,
    pub target: WindowId,
    pub action: RuleAction,
    pub status: RuleStatus,
    pub scene_revision: SceneRevision,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleReceipt {
    pub request_id: RuleRequestId,
    pub revision: RuleRevision,
    pub scope: ScopeId,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub scene_revision: SceneRevision,
    pub items: Vec<RuleItemReceipt>,
}

/// Targets a consumer might try to write through a global path instead of a
/// scoped domain entry. All of them are rejected without side effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalControlTarget {
    DomainWindow(WindowId),
    SystemTrusted(u64),
    PhysicalMode(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ControlError {
    #[error("request targets another domain")]
    WrongDomain,
    #[error("request was issued for an older host generation")]
    StaleGeneration,
    #[error("consumer role or subject is not authorized for this entry")]
    NotAuthorized,
    #[error("request scope is not the current scope for this subject")]
    ScopeNotCurrent,
    #[error("target is outside the current scope")]
    OutOfScope,
    #[error("system trusted surfaces are outside domain control")]
    SystemTargetRejected,
    #[error("physical mode writes are outside domain control")]
    PhysicalModeRejected,
    #[error("rule revision is older than the accepted revision")]
    StaleRevision,
    #[error("request conflicts with an earlier request carrying the same identity")]
    Conflict,
    #[error("request is structurally invalid and had no effect")]
    InvalidRequest,
    #[error("no receipt exists for this connection and request")]
    UnknownRequest,
}

struct RuleRequestRecord {
    revision: RuleRevision,
    rules: Vec<WindowRule>,
    receipt: RuleReceipt,
}

struct IntentRecord {
    expected: SceneRevision,
    interaction: InteractionToken,
    intent: ShellIntent,
    receipt: IntentReceipt,
    settled: bool,
}

pub(crate) struct HostControlState {
    last_rule_revision: Option<RuleRevision>,
    rule_requests: HashMap<(u64, RuleRequestId), RuleRequestRecord>,
    intents: HashMap<(u64, IntentId), IntentRecord>,
    consumer_login: Option<ConsumerLogin>,
    bindings: HashMap<u64, ConsumerContext>,
}

impl HostControlState {
    pub(crate) fn new() -> Self {
        HostControlState {
            last_rule_revision: None,
            rule_requests: HashMap::new(),
            intents: HashMap::new(),
            consumer_login: None,
            bindings: HashMap::new(),
        }
    }
    pub(super) fn login_seat(&self) -> Option<u64> {
        self.consumer_login.map(|login| login.seat)
    }
}

impl DomainDesktop {
    pub fn configure_consumer_login(
        &mut self,
        login_instance: u64,
        login_generation: u32,
        seat: u64,
    ) {
        self.control.consumer_login = Some(ConsumerLogin {
            login_instance,
            login_generation,
            seat,
        });
        self.control.bindings.clear();
        self.control.intents.clear();
        self.control.rule_requests.clear();
        self.control.last_rule_revision = None;
        self.keyboard_focus = None;
        self.pointer_focus = None;
        self.session_locked = false;
        self.clear_interaction_contacts();
        self.interaction_serial = self.interaction_serial.wrapping_add(1);
        self.touch_projection();
    }

    pub fn bind_consumer(&mut self, ctx: &ConsumerContext) -> Result<(), ControlError> {
        self.validate_context_authority(ctx)?;
        if self.control.bindings.contains_key(&ctx.connection) {
            self.control.bindings.remove(&ctx.connection);
            self.control
                .intents
                .retain(|(connection, _), _| *connection != ctx.connection);
            self.control
                .rule_requests
                .retain(|(connection, _), _| *connection != ctx.connection);
        }
        self.control.bindings.insert(ctx.connection, *ctx);
        self.touch_projection();
        Ok(())
    }

    pub fn unbind_consumer(&mut self, connection: u64) {
        if self.control.bindings.remove(&connection).is_none() {
            return;
        }
        self.control
            .intents
            .retain(|(candidate, _), _| *candidate != connection);
        self.control
            .rule_requests
            .retain(|(candidate, _), _| *candidate != connection);
        self.touch_projection();
    }

    fn validate_context_authority(&self, ctx: &ConsumerContext) -> Result<(), ControlError> {
        if ctx.domain != self.domain {
            return Err(ControlError::WrongDomain);
        }
        if ctx.host_generation != self.host_generation {
            return Err(ControlError::StaleGeneration);
        }
        let Some(login) = self.control.consumer_login else {
            return Err(ControlError::NotAuthorized);
        };
        if login.login_instance != ctx.login_instance
            || login.login_generation != ctx.login_generation
            || login.seat != ctx.seat
        {
            return Err(ControlError::NotAuthorized);
        }
        if !self.subjects.contains(&ctx.subject) {
            return Err(ControlError::NotAuthorized);
        }
        match self.scopes.get(&ctx.scope) {
            Some(grant) if grant.subject == ctx.subject => Ok(()),
            _ => Err(ControlError::ScopeNotCurrent),
        }
    }

    fn validate_consumer(&self, ctx: &ConsumerContext) -> Result<(), ControlError> {
        self.validate_context_authority(ctx)?;
        match self.control.bindings.get(&ctx.connection) {
            Some(binding) if binding == ctx => Ok(()),
            _ => Err(ControlError::NotAuthorized),
        }
    }

    fn validate_role(&self, ctx: &ConsumerContext, role: ConsumerRole) -> Result<(), ControlError> {
        self.validate_consumer(ctx)?;
        if ctx.role != role {
            return Err(ControlError::NotAuthorized);
        }
        Ok(())
    }

    fn check_window_identity(&self, window: WindowId) -> Result<(), ControlError> {
        if window.domain != self.domain {
            return Err(ControlError::WrongDomain);
        }
        if window.host_generation != self.host_generation {
            return Err(ControlError::StaleGeneration);
        }
        Ok(())
    }

    fn check_workspace_identity(&self, workspace: WorkspaceId) -> Result<(), ControlError> {
        if workspace.domain != self.domain {
            return Err(ControlError::WrongDomain);
        }
        if workspace.host_generation != self.host_generation {
            return Err(ControlError::StaleGeneration);
        }
        Ok(())
    }

    fn scope_covers_window(&self, ctx: &ConsumerContext, window: WindowId) -> bool {
        let Some(grant) = self.scopes.get(&ctx.scope) else {
            return false;
        };
        let Some(state) = self.windows.get(&window) else {
            return false;
        };
        grant.range.covers(window, state.workspace)
    }

    fn scope_covers_workspace(&self, ctx: &ConsumerContext, workspace: WorkspaceId) -> bool {
        self.scopes
            .get(&ctx.scope)
            .is_some_and(|grant| grant.range.covers_workspace(workspace))
    }

    fn projection_snapshot(&self, ctx: &ConsumerContext) -> ProjectionSnapshot {
        let grant = self
            .scopes
            .get(&ctx.scope)
            .expect("consumer context was validated before projection");
        let mut workspaces = Vec::new();
        let mut windows = Vec::new();
        let mut workspace_order: Vec<(u64, WorkspaceId)> = self
            .workspaces
            .iter()
            .map(|(id, state)| (state.order, *id))
            .collect();
        workspace_order.sort_by_key(|(order, id)| (*order, id.serial));
        for (_, workspace) in workspace_order {
            let Some(workspace_state) = self.workspaces.get(&workspace) else {
                continue;
            };
            let scoped: Vec<WindowId> = self
                .stacking_for_workspace(workspace)
                .into_iter()
                .filter(|window| {
                    grant.range.covers(*window, workspace)
                        && self.viewer_can_see(super::Viewer::Subject(ctx.subject), *window)
                })
                .collect();
            if scoped.is_empty() && !grant.range.covers_workspace(workspace) {
                continue;
            }
            let included: BTreeSet<WindowId> = scoped.iter().copied().collect();
            for window in &scoped {
                let Some(state) = self.windows.get(window) else {
                    continue;
                };
                let presented = self.is_presented_window(*window);
                windows.push(WindowProjection {
                    id: *window,
                    protocol: match state.source {
                        WindowSource::Wayland { .. } => Protocol::Wayland,
                        WindowSource::X11 { .. } => Protocol::X11,
                    },
                    role: state.role,
                    layer: state.layer,
                    parent: state.parent.filter(|parent| included.contains(parent)),
                    workspace,
                    geometry: state.geometry,
                    visible: presented,
                    interactive: presented && state.accepts_input && !state.paused,
                    hidden: state.hidden,
                    minimized: state.minimized,
                    occluded: state.occluded,
                    paused: state.paused,
                    capturable: presented && !state.paused,
                    activatable: self.is_activatable_window(*window),
                    focused: self.keyboard_focus == Some(*window),
                    pointer_focused: self.pointer_focus == Some(*window),
                    presentation: state.presentation,
                    app_id: state.app_id.clone(),
                    title: state.title.clone(),
                });
            }
            workspaces.push(WorkspaceProjection {
                id: workspace,
                active: workspace == self.active_workspace,
                name: workspace_state.name.clone(),
                order: workspace_state.order,
                scope: workspace_state.scope,
                window_count: grant
                    .range
                    .covers_workspace(workspace)
                    .then_some(scoped.len()),
            });
        }
        ProjectionSnapshot {
            domain: self.domain,
            host_generation: self.host_generation,
            scene_revision: self.scene_revision(),
            projection_revision: self.projection_revision,
            active_workspace: self.active_workspace,
            workspaces,
            windows,
        }
    }

    pub fn project_windows(
        &self,
        ctx: &ConsumerContext,
    ) -> Result<ProjectionSnapshot, ControlError> {
        self.validate_role(ctx, ConsumerRole::Shell)?;
        Ok(self.projection_snapshot(ctx))
    }

    pub fn subscribe_projection(
        &self,
        ctx: &ConsumerContext,
        cursor: Option<ProjectionCursor>,
    ) -> Result<ProjectionUpdate, ControlError> {
        self.validate_role(ctx, ConsumerRole::Shell)?;
        let snapshot = self.projection_snapshot(ctx);
        if let Some(cursor) = cursor {
            if cursor.connection == ctx.connection
                && cursor.role == ctx.role
                && cursor.revision == snapshot.projection_revision
            {
                return Ok(ProjectionUpdate::Unchanged {
                    revision: snapshot.projection_revision,
                });
            }
        }
        Ok(ProjectionUpdate::Snapshot(snapshot))
    }

    fn validate_shell_targets(&self, intent: &ShellIntent) -> Result<(), ControlError> {
        match intent {
            ShellIntent::ActivateWindow { window } => self.check_window_identity(*window),
            ShellIntent::SwitchWorkspace { workspace } => self.check_workspace_identity(*workspace),
            ShellIntent::SetLayout { window, layout } => {
                self.check_window_identity(*window)?;
                if let LayoutIntent::MoveToWorkspace(workspace) = layout {
                    self.check_workspace_identity(*workspace)?;
                }
                Ok(())
            }
        }
    }

    fn shell_intent_in_scope(&self, ctx: &ConsumerContext, intent: &ShellIntent) -> bool {
        match intent {
            ShellIntent::ActivateWindow { window } => self.scope_covers_window(ctx, *window),
            ShellIntent::SwitchWorkspace { workspace } => {
                self.scope_covers_workspace(ctx, *workspace)
            }
            ShellIntent::SetLayout { window, layout } => {
                if !self.scope_covers_window(ctx, *window) {
                    return false;
                }
                match layout {
                    LayoutIntent::MoveToWorkspace(workspace) => {
                        self.scope_covers_workspace(ctx, *workspace)
                            && self
                                .window_tree(*window)
                                .into_iter()
                                .all(|candidate| self.scope_covers_window(ctx, candidate))
                    }
                    LayoutIntent::Maximize | LayoutIntent::Fullscreen | LayoutIntent::Restore => {
                        true
                    }
                }
            }
        }
    }

    pub fn submit_shell_intent(
        &mut self,
        ctx: &ConsumerContext,
        request: &ShellRequest,
    ) -> Result<IntentReceipt, ControlError> {
        match self.accept_shell_intent(ctx, request)? {
            ShellIntentAcceptance::Pending(receipt) | ShellIntentAcceptance::Settled(receipt) => {
                Ok(receipt)
            }
        }
    }

    /// Submit a Shell intent and report whether the returned receipt is still
    /// awaiting terminal protocol confirmation or is already immutable. A
    /// replay returns the stored receipt without applying a new effect.
    pub fn accept_shell_intent(
        &mut self,
        ctx: &ConsumerContext,
        request: &ShellRequest,
    ) -> Result<ShellIntentAcceptance, ControlError> {
        self.validate_role(ctx, ConsumerRole::Shell)?;
        self.validate_shell_targets(&request.intent)?;
        let key = (ctx.connection, request.id);
        if let Some(record) = self.control.intents.get(&key) {
            if record.interaction == request.interaction
                && record.intent == request.intent
                && record.expected == request.expected_scene_revision
            {
                if !self.shell_intent_in_scope(ctx, &record.intent) {
                    return Err(ControlError::OutOfScope);
                }
                return Ok(if record.settled {
                    ShellIntentAcceptance::Settled(record.receipt.clone())
                } else {
                    ShellIntentAcceptance::Pending(record.receipt.clone())
                });
            }
            return Err(ControlError::Conflict);
        }
        let target = request.intent.target();
        let status = if request.expected_scene_revision != self.scene_revision() {
            IntentStatus::Rejected(RejectReason::StaleRevision)
        } else if request.interaction.seat != ctx.seat {
            IntentStatus::Rejected(RejectReason::ForeignSeat)
        } else if self.session_locked {
            IntentStatus::Rejected(RejectReason::Locked)
        } else if request.interaction.serial != self.interaction_serial {
            IntentStatus::Rejected(RejectReason::StaleInteraction)
        } else {
            self.apply_shell_intent(ctx, &request.intent)
        };
        let receipt = IntentReceipt {
            request_id: request.id,
            target,
            status,
            scene_revision: self.scene_revision(),
            domain: self.domain,
            host_generation: self.host_generation,
        };
        let settled = status != IntentStatus::Applied;
        let acceptance = if settled {
            ShellIntentAcceptance::Settled(receipt.clone())
        } else {
            ShellIntentAcceptance::Pending(receipt.clone())
        };
        self.control.intents.insert(
            key,
            IntentRecord {
                expected: request.expected_scene_revision,
                interaction: request.interaction,
                intent: request.intent.clone(),
                receipt: receipt.clone(),
                settled,
            },
        );
        Ok(acceptance)
    }

    /// Settle the stored receipt of an applied intent once the protocol
    /// dispatch finishes. A failed or unconfirmed effect must not remain
    /// `Applied` for replay; later requests never turn it back into success.
    pub fn settle_shell_intent(
        &mut self,
        ctx: &ConsumerContext,
        request: &ShellRequest,
        confirmed: bool,
    ) -> Result<IntentReceipt, ControlError> {
        self.validate_role(ctx, ConsumerRole::Shell)?;
        let key = (ctx.connection, request.id);
        let Some(record) = self.control.intents.get_mut(&key) else {
            return Err(ControlError::UnknownRequest);
        };
        if record.interaction != request.interaction
            || record.intent != request.intent
            || record.expected != request.expected_scene_revision
        {
            return Err(ControlError::Conflict);
        }
        if record.settled {
            return Ok(record.receipt.clone());
        }
        if !confirmed && record.receipt.status == IntentStatus::Applied {
            record.receipt.status = IntentStatus::Rejected(RejectReason::EffectUnconfirmed);
        }
        record.settled = true;
        Ok(record.receipt.clone())
    }

    fn apply_shell_intent(&mut self, ctx: &ConsumerContext, intent: &ShellIntent) -> IntentStatus {
        match intent {
            ShellIntent::ActivateWindow { window } => {
                if !self.windows.contains_key(window) {
                    return IntentStatus::Rejected(RejectReason::UnknownTarget);
                }
                if !self.scope_covers_window(ctx, *window) {
                    return IntentStatus::Rejected(RejectReason::OutOfScope);
                }
                let Some(state) = self.windows.get(window) else {
                    return IntentStatus::Rejected(RejectReason::UnknownTarget);
                };
                if !state.mapped || state.workspace != self.active_workspace || state.hidden {
                    return IntentStatus::Rejected(RejectReason::WindowNotVisible);
                }
                if !state.accepts_input {
                    return IntentStatus::Rejected(RejectReason::WindowNotFocusable);
                }
                let minimized = state.minimized;
                let mut changed = false;
                if minimized {
                    if let Some(state) = self.windows.get_mut(window) {
                        state.minimized = false;
                    }
                    changed = true;
                }
                if self.keyboard_focus != Some(*window) {
                    self.keyboard_focus = Some(*window);
                    self.clear_interaction_contacts();
                    changed = true;
                }
                let rank = self.next_stack_rank;
                if self
                    .windows
                    .get(window)
                    .is_some_and(|state| state.stack_rank != rank)
                {
                    self.next_stack_rank += 1;
                    if let Some(state) = self.windows.get_mut(window) {
                        state.stack_rank = rank;
                    }
                    changed = true;
                }
                if changed {
                    self.touch_scene();
                }
                IntentStatus::Applied
            }
            ShellIntent::SwitchWorkspace { workspace } => {
                if !self.workspaces.contains_key(workspace) {
                    return IntentStatus::Rejected(RejectReason::UnknownWorkspace);
                }
                if !self.scope_covers_workspace(ctx, *workspace) {
                    return IntentStatus::Rejected(RejectReason::OutOfScope);
                }
                if self.active_workspace != *workspace {
                    self.switch_active_workspace(*workspace);
                }
                IntentStatus::Applied
            }
            ShellIntent::SetLayout { window, layout } => {
                if !self.windows.contains_key(window) {
                    return IntentStatus::Rejected(RejectReason::UnknownTarget);
                }
                if !self.scope_covers_window(ctx, *window) {
                    return IntentStatus::Rejected(RejectReason::OutOfScope);
                }
                match layout {
                    LayoutIntent::MoveToWorkspace(workspace) => {
                        if !self.workspaces.contains_key(workspace) {
                            return IntentStatus::Rejected(RejectReason::UnknownWorkspace);
                        }
                        if !self.scope_covers_workspace(ctx, *workspace) {
                            return IntentStatus::Rejected(RejectReason::OutOfScope);
                        }
                        let authorized = self
                            .window_tree(*window)
                            .into_iter()
                            .all(|candidate| self.scope_covers_window(ctx, candidate));
                        if !authorized {
                            return IntentStatus::Rejected(RejectReason::OutOfScope);
                        }
                        if self.set_window_workspace_tree(*window, *workspace) {
                            self.touch_scene();
                        }
                    }
                    LayoutIntent::Maximize => {
                        self.apply_presentation_with_touch(
                            *window,
                            WindowPresentation {
                                maximized: true,
                                fullscreen: false,
                            },
                        );
                    }
                    LayoutIntent::Fullscreen => {
                        self.apply_presentation_with_touch(
                            *window,
                            WindowPresentation {
                                maximized: false,
                                fullscreen: true,
                            },
                        );
                    }
                    LayoutIntent::Restore => {
                        self.apply_presentation_with_touch(*window, WindowPresentation::default());
                    }
                }
                IntentStatus::Applied
            }
        }
    }

    fn apply_presentation_with_touch(
        &mut self,
        window: WindowId,
        presentation: WindowPresentation,
    ) {
        if DomainDesktop::apply_presentation(self, window, presentation) {
            self.touch_scene();
        }
    }

    pub fn approve_extension(&mut self, extension: impl Into<String>) {
        self.approved_extensions.insert(extension.into());
    }

    fn validate_rule_structure(&self, submission: &RuleSubmission) -> Result<(), ControlError> {
        let mut rule_ids = BTreeSet::new();
        for rule in &submission.rules {
            if !rule_ids.insert(rule.id) {
                return Err(ControlError::InvalidRequest);
            }
            self.check_window_identity(rule.target)?;
            if let RuleAction::AssignWorkspace { workspace } = rule.action {
                self.check_workspace_identity(workspace)?;
            }
        }
        Ok(())
    }

    pub fn submit_window_rules(
        &mut self,
        ctx: &ConsumerContext,
        submission: &RuleSubmission,
    ) -> Result<RuleReceipt, ControlError> {
        self.validate_role(ctx, ConsumerRole::Settings)?;
        self.validate_rule_structure(submission)?;
        let key = (ctx.connection, submission.request_id);
        if let Some(record) = self.control.rule_requests.get(&key) {
            if record.revision == submission.revision && record.rules == submission.rules {
                return Ok(record.receipt.clone());
            }
            return Err(ControlError::Conflict);
        }
        if let Some(last) = self.control.last_rule_revision {
            if submission.revision < last {
                return Err(ControlError::StaleRevision);
            }
            if submission.revision == last {
                return Err(ControlError::Conflict);
            }
        }
        let mut items = Vec::with_capacity(submission.rules.len());
        for rule in &submission.rules {
            items.push(self.apply_rule(ctx, rule));
        }
        self.control.last_rule_revision = Some(submission.revision);
        let receipt = RuleReceipt {
            request_id: submission.request_id,
            revision: submission.revision,
            scope: ctx.scope,
            domain: self.domain,
            host_generation: self.host_generation,
            scene_revision: self.scene_revision(),
            items,
        };
        self.control.rule_requests.insert(
            key,
            RuleRequestRecord {
                revision: submission.revision,
                rules: submission.rules.clone(),
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
    }

    fn apply_rule(&mut self, ctx: &ConsumerContext, rule: &WindowRule) -> RuleItemReceipt {
        let status = self.apply_rule_action(ctx, rule);
        RuleItemReceipt {
            rule_id: rule.id,
            target: rule.target,
            action: rule.action.clone(),
            status,
            scene_revision: self.scene_revision(),
        }
    }

    fn apply_rule_action(&mut self, ctx: &ConsumerContext, rule: &WindowRule) -> RuleStatus {
        if !self.windows.contains_key(&rule.target) {
            return RuleStatus::Rejected(RejectReason::UnknownTarget);
        }
        if !self.scope_covers_window(ctx, rule.target) {
            return RuleStatus::Rejected(RejectReason::OutOfScope);
        }
        match &rule.action {
            RuleAction::AssignWorkspace { workspace } => {
                if !self.workspaces.contains_key(workspace) {
                    return RuleStatus::Rejected(RejectReason::UnknownWorkspace);
                }
                if !self.scope_covers_workspace(ctx, *workspace) {
                    return RuleStatus::Rejected(RejectReason::OutOfScope);
                }
                let authorized = self
                    .window_tree(rule.target)
                    .into_iter()
                    .all(|candidate| self.scope_covers_window(ctx, candidate));
                if !authorized {
                    return RuleStatus::Rejected(RejectReason::OutOfScope);
                }
                if self.set_window_workspace_tree(rule.target, *workspace) {
                    self.touch_scene();
                }
                RuleStatus::Applied
            }
            RuleAction::Place { geometry } => {
                if geometry.is_empty() {
                    return RuleStatus::Rejected(RejectReason::InvalidGeometry);
                }
                let presentation = self
                    .windows
                    .get(&rule.target)
                    .map(|state| state.presentation)
                    .unwrap_or_default();
                let presented = presentation.maximized || presentation.fullscreen;
                let changed = if presented {
                    self.windows
                        .get(&rule.target)
                        .is_some_and(|state| state.restore_geometry != Some(*geometry))
                } else {
                    self.windows
                        .get(&rule.target)
                        .is_some_and(|state| state.geometry != *geometry || !state.origin_placed)
                };
                if changed {
                    if let Some(state) = self.windows.get_mut(&rule.target) {
                        if presented {
                            state.restore_geometry = Some(*geometry);
                        } else {
                            state.geometry = *geometry;
                            state.restore_geometry = None;
                        }
                        state.origin_placed = true;
                    }
                    self.touch_scene();
                }
                if presented {
                    RuleStatus::Degraded(RuleDegrade::PlacementStoredForRestore)
                } else {
                    RuleStatus::Applied
                }
            }
            RuleAction::Maximize => {
                self.apply_presentation_with_touch(
                    rule.target,
                    WindowPresentation {
                        maximized: true,
                        fullscreen: false,
                    },
                );
                RuleStatus::Applied
            }
            RuleAction::Fullscreen => {
                self.apply_presentation_with_touch(
                    rule.target,
                    WindowPresentation {
                        maximized: false,
                        fullscreen: true,
                    },
                );
                RuleStatus::Applied
            }
            RuleAction::Restore => {
                self.apply_presentation_with_touch(rule.target, WindowPresentation::default());
                RuleStatus::Applied
            }
            RuleAction::Extension { extension } => {
                if !self.approved_extensions.contains(extension) {
                    RuleStatus::Rejected(RejectReason::ExtensionNotApproved)
                } else {
                    RuleStatus::Rejected(RejectReason::ExtensionUnsupported)
                }
            }
        }
    }

    pub fn read_window_rule_receipt(
        &self,
        ctx: &ConsumerContext,
        request_id: RuleRequestId,
    ) -> Result<RuleReceipt, ControlError> {
        self.validate_role(ctx, ConsumerRole::Settings)?;
        let record = self
            .control
            .rule_requests
            .get(&(ctx.connection, request_id))
            .ok_or(ControlError::UnknownRequest)?;
        if record.receipt.scope != ctx.scope {
            return Err(ControlError::ScopeNotCurrent);
        }
        Ok(record.receipt.clone())
    }

    pub fn submit_global_write(
        &mut self,
        ctx: &ConsumerContext,
        target: GlobalControlTarget,
    ) -> Result<(), ControlError> {
        self.validate_consumer(ctx)?;
        match target {
            GlobalControlTarget::DomainWindow(window) => {
                self.check_window_identity(window)?;
                Err(ControlError::NotAuthorized)
            }
            GlobalControlTarget::SystemTrusted(_) => Err(ControlError::SystemTargetRejected),
            GlobalControlTarget::PhysicalMode(_) => Err(ControlError::PhysicalModeRejected),
        }
    }
}

#[cfg(test)]
mod tests;
