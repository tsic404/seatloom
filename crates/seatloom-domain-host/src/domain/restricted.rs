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
    DomainDesktop, Layer, SceneRevision, ScopeId, SubjectId, WindowId, WindowPresentation,
    WindowRole, WindowSource, WorkspaceId,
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
    pub window_count: usize,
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
    pub intent: ShellIntent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    StaleRevision,
    UnknownTarget,
    UnknownWorkspace,
    OutOfScope,
    WindowNotVisible,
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
    #[error("system_reserved_combination")]
    SystemReservedCombination,
    #[error("stale_reserved_set")]
    StaleReservedSet,
    #[error("shortcut_conflict")]
    ShortcutConflict,
    #[error("shortcut_expired")]
    ShortcutExpired,
    #[error("shortcut has an empty or invalid definition")]
    InvalidShortcut,
}

struct RuleRequestRecord {
    revision: RuleRevision,
    rules: Vec<WindowRule>,
    receipt: RuleReceipt,
}

struct IntentRecord {
    expected: SceneRevision,
    intent: ShellIntent,
    receipt: IntentReceipt,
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
        self.shortcuts.reset_for_login_change();
        self.touch_projection();
    }

    pub(super) fn consumer_login(&self) -> Option<ConsumerLogin> {
        self.control.consumer_login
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
        self.shortcuts.on_authority_changed();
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
        self.shortcuts.on_authority_changed();
        self.touch_projection();
    }

    pub(super) fn validate_context_authority(
        &self,
        ctx: &ConsumerContext,
    ) -> Result<(), ControlError> {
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

    pub(super) fn validate_consumer(&self, ctx: &ConsumerContext) -> Result<(), ControlError> {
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

    pub(super) fn check_window_identity(&self, window: WindowId) -> Result<(), ControlError> {
        if window.domain != self.domain {
            return Err(ControlError::WrongDomain);
        }
        if window.host_generation != self.host_generation {
            return Err(ControlError::StaleGeneration);
        }
        Ok(())
    }

    pub(super) fn check_workspace_identity(
        &self,
        workspace: WorkspaceId,
    ) -> Result<(), ControlError> {
        if workspace.domain != self.domain {
            return Err(ControlError::WrongDomain);
        }
        if workspace.host_generation != self.host_generation {
            return Err(ControlError::StaleGeneration);
        }
        Ok(())
    }

    pub(super) fn scope_covers_window(&self, ctx: &ConsumerContext, window: WindowId) -> bool {
        let Some(grant) = self.scopes.get(&ctx.scope) else {
            return false;
        };
        let Some(state) = self.windows.get(&window) else {
            return false;
        };
        grant.range.covers(window, state.workspace)
    }

    pub(super) fn scope_covers_workspace(
        &self,
        ctx: &ConsumerContext,
        workspace: WorkspaceId,
    ) -> bool {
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
        for workspace in self.workspaces.keys().copied() {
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
                let visible = workspace == self.active_workspace;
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
                    visible,
                    interactive: visible && state.accepts_input,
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
                window_count: scoped.len(),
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

    pub fn submit_shell_intent(
        &mut self,
        ctx: &ConsumerContext,
        request: &ShellRequest,
    ) -> Result<IntentReceipt, ControlError> {
        self.validate_role(ctx, ConsumerRole::Shell)?;
        self.validate_shell_targets(&request.intent)?;
        let key = (ctx.connection, request.id);
        if let Some(record) = self.control.intents.get(&key) {
            if record.intent == request.intent && record.expected == request.expected_scene_revision
            {
                return Ok(record.receipt.clone());
            }
            return Err(ControlError::Conflict);
        }
        let target = request.intent.target();
        let status = if request.expected_scene_revision != self.scene_revision() {
            IntentStatus::Rejected(RejectReason::StaleRevision)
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
        self.control.intents.insert(
            key,
            IntentRecord {
                expected: request.expected_scene_revision,
                intent: request.intent.clone(),
                receipt: receipt.clone(),
            },
        );
        Ok(receipt)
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
                if !self.is_legal_window(*window) {
                    return IntentStatus::Rejected(RejectReason::WindowNotVisible);
                }
                let mut changed = self.keyboard_focus != Some(*window);
                if changed {
                    self.keyboard_focus = Some(*window);
                    self.shortcuts.on_focus_changed();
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
                    self.active_workspace = *workspace;
                    self.touch_scene();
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
