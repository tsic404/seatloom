//! Domain-wide window, surface, workspace, focus and hit-testing facts.
//!
//! One `DomainDesktop` is the host's single authority for the windows of one
//! managed domain. Wayland surfaces and X11 windows land in the same tree,
//! workspace stack and focus record; X11 instance identities stay instance
//! local. Restricted projections and window-rule receipts live in
//! [`restricted`].

mod restricted;

pub use restricted::*;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::generation::HostGeneration;
use crate::geometry::{logical_size, Point, Rect, Region, Size, Transform};

pub const MAX_APP_ID_LEN: usize = 256;
pub const MAX_TITLE_LEN: usize = 1024;
pub const MAX_WORKSPACE_NAME_LEN: usize = 128;
const PROVISIONAL_PLACEMENT_STEP: i32 = 32;

macro_rules! domain_identifier {
    ($name:ident) => {
        #[derive(
            Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
        )]
        pub struct $name {
            pub domain: u64,
            pub host_generation: HostGeneration,
            pub serial: u64,
        }

        impl $name {
            pub fn belongs_to(&self, domain: u64, host_generation: HostGeneration) -> bool {
                self.domain == domain && self.host_generation == host_generation
            }
        }
    };
}

domain_identifier!(WindowId);
domain_identifier!(WorkspaceId);
domain_identifier!(SurfaceId);
domain_identifier!(ClientId);
domain_identifier!(X11InstanceId);
domain_identifier!(SubjectId);
domain_identifier!(ScopeId);

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct SceneRevision(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowRole {
    Toplevel,
    Popup,
    Panel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Background,
    Normal,
    Shell,
    Overlay,
    Secure,
}

impl Layer {
    fn rank(self) -> u8 {
        match self {
            Layer::Background => 0,
            Layer::Normal => 1,
            Layer::Shell => 2,
            Layer::Overlay => 3,
            Layer::Secure => 4,
        }
    }
}

/// Caller category for policy mutations. Applications may only change facts
/// they own; layers above `normal`, focus, workspace and input gates are host
/// policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    Application,
    TrustedHost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowSource {
    Wayland { client: ClientId },
    X11 { instance: X11InstanceId, xid: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferInfo {
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowPresentation {
    pub maximized: bool,
    pub fullscreen: bool,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceScope {
    #[default]
    Global,
    PerScreen {
        output: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionToken {
    pub seat: u64,
    pub serial: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRange {
    pub windows: BTreeSet<WindowId>,
    pub workspaces: BTreeSet<WorkspaceId>,
    #[serde(default)]
    pub all: bool,
}

impl ScopeRange {
    pub fn new() -> Self {
        ScopeRange {
            windows: BTreeSet::new(),
            workspaces: BTreeSet::new(),
            all: false,
        }
    }

    /// Server-derived scope for the domain shell: every window and workspace
    /// of the authenticated domain, including ones created later.
    pub fn domain_wide() -> Self {
        ScopeRange {
            windows: BTreeSet::new(),
            workspaces: BTreeSet::new(),
            all: true,
        }
    }

    pub fn with_window(mut self, window: WindowId) -> Self {
        self.windows.insert(window);
        self
    }

    pub fn with_workspace(mut self, workspace: WorkspaceId) -> Self {
        self.workspaces.insert(workspace);
        self
    }

    pub fn covers(&self, window: WindowId, workspace: WorkspaceId) -> bool {
        self.all || self.windows.contains(&window) || self.workspaces.contains(&workspace)
    }

    pub fn covers_workspace(&self, workspace: WorkspaceId) -> bool {
        self.all || self.workspaces.contains(&workspace)
    }
}

impl Default for ScopeRange {
    fn default() -> Self {
        ScopeRange::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Viewer {
    TrustedHost,
    Subject(SubjectId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedBlocker {
    pub id: u64,
    pub rect: Rect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HitTarget {
    Window(WindowId),
    TrustedBlocker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    pub target: HitTarget,
    pub revision: SceneRevision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelReason {
    SceneRevisionChanged,
    AuthorizationLost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerResponse {
    Deliver {
        target: HitTarget,
        window: Option<WindowId>,
        revision: SceneRevision,
    },
    Cancelled {
        reason: CancelReason,
    },
    None {
        revision: SceneRevision,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSnapshot {
    pub id: WindowId,
    pub source: WindowSource,
    pub role: WindowRole,
    pub layer: Layer,
    pub parent: Option<WindowId>,
    pub workspace: WorkspaceId,
    pub geometry: Rect,
    pub mapped: bool,
    pub configured: bool,
    pub accepts_input: bool,
    pub presentation: WindowPresentation,
    pub hidden: bool,
    pub minimized: bool,
    pub occluded: bool,
    pub paused: bool,
    pub presented: bool,
    pub capturable: bool,
    pub keyboard_focus: bool,
    pub pointer_focus: bool,
    pub app_id: Option<String>,
    pub title: Option<String>,
    pub input_region: Option<Region>,
    pub opaque_region: Option<Region>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    pub id: WorkspaceId,
    pub active: bool,
    pub name: Option<String>,
    pub order: u64,
    pub scope: WorkspaceScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemState {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub active_workspace: WorkspaceId,
    pub keyboard_focus: Option<WindowId>,
    pub scene_revision: SceneRevision,
    pub stacking: Vec<WindowId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub client: ClientId,
    pub surface: SurfaceId,
    pub window: Option<WindowId>,
    pub revision: u64,
    pub buffer: Option<BufferInfo>,
    pub mapped: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("client {0:?} is not admitted in this domain")]
    UnknownClient(ClientId),
    #[error("surface {0:?} is not in this domain")]
    UnknownSurface(SurfaceId),
    #[error("window {0:?} is not in this domain")]
    UnknownWindow(WindowId),
    #[error("workspace {0:?} is not in this domain")]
    UnknownWorkspace(WorkspaceId),
    #[error("X11 instance {0:?} is not in this domain")]
    UnknownInstance(X11InstanceId),
    #[error("X11 window {1} is not known in instance {0:?}")]
    UnknownX11Window(X11InstanceId, u32),
    #[error("X11 window {1} is the root of instance {0:?}, not a domain window")]
    X11RootWindow(X11InstanceId, u32),
    #[error("X11 window {1} is already mapped in instance {0:?}")]
    DuplicateX11Window(X11InstanceId, u32),
    #[error("subject {0:?} is not registered in this domain")]
    UnknownSubject(SubjectId),
    #[error("scope {0:?} is not granted in this domain")]
    UnknownScope(ScopeId),
    #[error("surface {0:?} already carries a window role")]
    SurfaceAlreadyHasRole(SurfaceId),
    #[error("parent window {0:?} belongs to another client or instance")]
    ParentInOtherClient(WindowId),
    #[error("parent window {0:?} would create a cycle")]
    ParentCycle(WindowId),
    #[error("window role {0:?} requires a parent window")]
    ParentRequired(WindowRole),
    #[error("window role {0:?} cannot carry a parent window")]
    ParentNotAllowed(WindowRole),
    #[error("window {0:?} is not mapped")]
    WindowNotMapped(WindowId),
    #[error("window {0:?} is not on the active workspace")]
    WindowNotVisible(WindowId),
    #[error("window {0:?} does not accept focus")]
    WindowNotFocusable(WindowId),
    #[error("the session is locked")]
    SessionLocked,
    #[error("workspace {0:?} is active and needs an explicit fallback workspace")]
    ActiveWorkspaceRequiresFallback(WorkspaceId),
    #[error("per-screen workspace scope has no proven output binding")]
    UnprovenWorkspaceScope,
    #[error("fallback workspace {0:?} is not a different live workspace")]
    InvalidFallbackWorkspace(WorkspaceId),
    #[error("buffer scale must be at least 1")]
    InvalidScale,
    #[error("geometry must cover at least one logical pixel")]
    InvalidGeometry,
    #[error("this caller may not change host policy state")]
    NotAuthorized,
}

struct ClientState {
    surfaces: Vec<SurfaceId>,
}

struct X11InstanceRecord {
    root: u32,
    windows: Vec<WindowId>,
}

struct SurfaceState {
    client: ClientId,
    window: Option<WindowId>,
    pending_buffer: Option<BufferInfo>,
    committed_buffer: Option<BufferInfo>,
    pending_scale: u32,
    committed_scale: u32,
    pending_transform: Transform,
    committed_transform: Transform,
    pending_input_region: Option<Region>,
    committed_input_region: Option<Region>,
    pending_opaque_region: Option<Region>,
    committed_opaque_region: Option<Region>,
    revision: u64,
}

impl SurfaceState {
    fn new(client: ClientId) -> Self {
        SurfaceState {
            client,
            window: None,
            pending_buffer: None,
            committed_buffer: None,
            pending_scale: 1,
            committed_scale: 1,
            pending_transform: Transform::Normal,
            committed_transform: Transform::Normal,
            pending_input_region: None,
            committed_input_region: None,
            pending_opaque_region: None,
            committed_opaque_region: None,
            revision: 0,
        }
    }
}

struct WindowState {
    surface: Option<SurfaceId>,
    source: WindowSource,
    role: WindowRole,
    layer: Layer,
    parent: Option<WindowId>,
    children: Vec<WindowId>,
    workspace: WorkspaceId,
    geometry: Rect,
    restore_geometry: Option<Rect>,
    origin_placed: bool,
    mapped: bool,
    configured: bool,
    accepts_input: bool,
    presentation: WindowPresentation,
    hidden: bool,
    minimized: bool,
    occluded: bool,
    paused: bool,
    app_id: Option<String>,
    title: Option<String>,
    stack_rank: u64,
    input_region: Option<Region>,
    opaque_region: Option<Region>,
}

struct WorkspaceState {
    name: Option<String>,
    order: u64,
    scope: WorkspaceScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ScopeGrant {
    subject: SubjectId,
    range: ScopeRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PressSequence {
    window: WindowId,
    revision: SceneRevision,
    viewer: Viewer,
}

/// One managed domain's only window, workspace, focus and hit authority.
pub struct DomainDesktop {
    domain: u64,
    host_generation: HostGeneration,
    next_serial: u64,
    scene_revision: u64,
    projection_revision: u64,
    next_workspace_order: u64,
    next_stack_rank: u64,
    next_placement_slot: i32,
    output_bounds: Rect,
    active_workspace: WorkspaceId,
    workspaces: BTreeMap<WorkspaceId, WorkspaceState>,
    clients: BTreeMap<ClientId, ClientState>,
    x11_instances: HashMap<X11InstanceId, X11InstanceRecord>,
    surfaces: HashMap<SurfaceId, SurfaceState>,
    windows: BTreeMap<WindowId, WindowState>,
    x11_index: HashMap<(X11InstanceId, u32), WindowId>,
    keyboard_focus: Option<WindowId>,
    pointer_focus: Option<WindowId>,
    press_sequence: Option<PressSequence>,
    press_cancelled: Option<CancelReason>,
    grab: Option<WindowId>,
    interaction_serial: u64,
    session_locked: bool,
    pressed_keys: BTreeSet<u32>,
    active_touches: BTreeSet<u64>,
    blocker: Option<TrustedBlocker>,
    render_masks: HashMap<WindowId, Region>,
    subjects: BTreeSet<SubjectId>,
    scopes: BTreeMap<ScopeId, ScopeGrant>,
    approved_extensions: BTreeSet<String>,
    control: HostControlState,
}

impl DomainDesktop {
    pub fn new(domain: u64, host_generation: HostGeneration) -> Self {
        let mut desktop = DomainDesktop {
            domain,
            host_generation,
            next_serial: 1,
            scene_revision: 0,
            projection_revision: 0,
            next_workspace_order: 1,
            next_stack_rank: 1,
            next_placement_slot: 0,
            output_bounds: Rect::new(0, 0, 1024, 768),
            active_workspace: WorkspaceId {
                domain,
                host_generation,
                serial: 0,
            },
            workspaces: BTreeMap::new(),
            clients: BTreeMap::new(),
            x11_instances: HashMap::new(),
            surfaces: HashMap::new(),
            windows: BTreeMap::new(),
            x11_index: HashMap::new(),
            keyboard_focus: None,
            pointer_focus: None,
            press_sequence: None,
            press_cancelled: None,
            grab: None,
            interaction_serial: 1,
            session_locked: false,
            pressed_keys: BTreeSet::new(),
            active_touches: BTreeSet::new(),
            blocker: None,
            render_masks: HashMap::new(),
            subjects: BTreeSet::new(),
            scopes: BTreeMap::new(),
            approved_extensions: BTreeSet::new(),
            control: HostControlState::new(),
        };
        let workspace = desktop.allocate_workspace_id();
        desktop.workspaces.insert(
            workspace,
            WorkspaceState {
                name: None,
                order: 0,
                scope: WorkspaceScope::Global,
            },
        );
        desktop.active_workspace = workspace;
        desktop
    }

    fn allocate_serial(&mut self) -> u64 {
        let serial = self.next_serial;
        self.next_serial += 1;
        serial
    }

    fn allocate_window_id(&mut self) -> WindowId {
        WindowId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        }
    }

    fn allocate_workspace_id(&mut self) -> WorkspaceId {
        WorkspaceId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        }
    }

    fn allocate_surface_id(&mut self) -> SurfaceId {
        SurfaceId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        }
    }

    fn allocate_subject_id(&mut self) -> SubjectId {
        SubjectId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        }
    }

    fn allocate_scope_id(&mut self) -> ScopeId {
        ScopeId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        }
    }

    pub fn domain(&self) -> u64 {
        self.domain
    }

    pub fn host_generation(&self) -> HostGeneration {
        self.host_generation
    }

    pub fn scene_revision(&self) -> SceneRevision {
        SceneRevision(self.scene_revision)
    }

    pub fn projection_revision(&self) -> u64 {
        self.projection_revision
    }

    pub fn active_workspace(&self) -> WorkspaceId {
        self.active_workspace
    }

    fn touch_projection(&mut self) {
        self.projection_revision += 1;
    }

    fn touch_scene(&mut self) {
        self.scene_revision += 1;
        self.projection_revision += 1;
        if self.press_sequence.take().is_some() {
            self.press_cancelled = Some(CancelReason::SceneRevisionChanged);
        }
        self.reconcile_input();
    }

    fn clear_interaction_contacts(&mut self) {
        self.grab = None;
        self.pressed_keys.clear();
        self.active_touches.clear();
        self.interaction_serial = self.interaction_serial.wrapping_add(1);
        if self.press_sequence.take().is_some() {
            self.press_cancelled = Some(CancelReason::SceneRevisionChanged);
        }
    }

    pub fn set_output_bounds(&mut self, bounds: Rect) -> Result<(), DomainError> {
        if bounds.is_empty() {
            return Err(DomainError::InvalidGeometry);
        }
        if self.output_bounds == bounds {
            return Ok(());
        }
        self.output_bounds = bounds;
        let presented: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|(_, state)| state.presentation.maximized || state.presentation.fullscreen)
            .map(|(id, _)| *id)
            .collect();
        for window in presented {
            if let Some(state) = self.windows.get_mut(&window) {
                state.geometry = bounds;
            }
        }
        self.touch_scene();
        Ok(())
    }

    fn is_legal_window(&self, window: WindowId) -> bool {
        self.windows.get(&window).is_some_and(|state| {
            state.mapped
                && state.workspace == self.active_workspace
                && !state.hidden
                && !state.minimized
        })
    }

    fn is_focusable_window(&self, window: WindowId) -> bool {
        self.is_legal_window(window)
            && self
                .windows
                .get(&window)
                .is_some_and(|state| state.accepts_input)
    }

    fn is_presented_window(&self, window: WindowId) -> bool {
        self.is_legal_window(window)
            && self
                .windows
                .get(&window)
                .is_some_and(|state| !state.occluded)
    }

    fn is_activatable_window(&self, window: WindowId) -> bool {
        self.windows.get(&window).is_some_and(|state| {
            state.mapped
                && state.workspace == self.active_workspace
                && !state.hidden
                && state.accepts_input
                && !self.session_locked
        })
    }

    fn accepts_pointer(&self, window: WindowId) -> bool {
        self.is_presented_window(window)
            && self
                .windows
                .get(&window)
                .is_some_and(|state| state.accepts_input && !state.paused)
    }

    fn reconcile_input(&mut self) {
        let focus_invalid = self
            .keyboard_focus
            .is_some_and(|window| !self.is_focusable_window(window));
        if focus_invalid {
            self.keyboard_focus = None;
        }
        if self
            .pointer_focus
            .is_some_and(|window| !self.accepts_pointer(window))
        {
            self.set_pointer_focus(None);
        }
        let grab_invalid = self
            .grab
            .is_some_and(|window| !self.is_focusable_window(window));
        if grab_invalid {
            self.grab = None;
        }
        if focus_invalid || grab_invalid {
            self.clear_interaction_contacts();
        }
    }

    fn set_pointer_focus(&mut self, target: Option<WindowId>) -> bool {
        if self.pointer_focus == target {
            return false;
        }
        self.pointer_focus = target;
        self.touch_projection();
        true
    }

    pub fn system_state(&self) -> SystemState {
        SystemState {
            domain: self.domain,
            host_generation: self.host_generation,
            active_workspace: self.active_workspace,
            keyboard_focus: self.keyboard_focus,
            scene_revision: self.scene_revision(),
            stacking: self.stacking_order(),
        }
    }

    pub fn workspaces(&self) -> Vec<WorkspaceSnapshot> {
        let mut entries: Vec<_> = self.workspaces.iter().collect();
        entries.sort_by_key(|(id, state)| (state.order, id.serial));
        entries
            .into_iter()
            .map(|(id, state)| WorkspaceSnapshot {
                id: *id,
                active: *id == self.active_workspace,
                name: state.name.clone(),
                order: state.order,
                scope: state.scope,
            })
            .collect()
    }

    pub fn create_workspace(&mut self) -> WorkspaceId {
        let id = self.allocate_workspace_id();
        let order = self.next_workspace_order;
        self.next_workspace_order += 1;
        self.workspaces.insert(
            id,
            WorkspaceState {
                name: None,
                order,
                scope: WorkspaceScope::Global,
            },
        );
        self.touch_projection();
        id
    }

    pub fn rename_workspace(
        &mut self,
        workspace: WorkspaceId,
        name: Option<String>,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let state = self
            .workspaces
            .get_mut(&workspace)
            .ok_or(DomainError::UnknownWorkspace(workspace))?;
        let name = name.map(|value| truncate(value, MAX_WORKSPACE_NAME_LEN));
        if state.name != name {
            state.name = name;
            self.touch_projection();
        }
        Ok(())
    }

    pub fn set_workspace_scope(
        &mut self,
        workspace: WorkspaceId,
        scope: WorkspaceScope,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if matches!(scope, WorkspaceScope::PerScreen { .. }) {
            return Err(DomainError::UnprovenWorkspaceScope);
        }
        let state = self
            .workspaces
            .get_mut(&workspace)
            .ok_or(DomainError::UnknownWorkspace(workspace))?;
        if state.scope != scope {
            state.scope = scope;
            self.touch_projection();
        }
        Ok(())
    }

    pub fn delete_workspace(
        &mut self,
        workspace: WorkspaceId,
        fallback: Option<WorkspaceId>,
        authority: Authority,
    ) -> Result<Vec<WindowId>, DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if !self.workspaces.contains_key(&workspace) {
            return Err(DomainError::UnknownWorkspace(workspace));
        }
        if let Some(target) = fallback {
            if target == workspace || !self.workspaces.contains_key(&target) {
                return Err(DomainError::InvalidFallbackWorkspace(target));
            }
        }
        let was_active = self.active_workspace == workspace;
        if was_active && fallback.is_none() {
            return Err(DomainError::ActiveWorkspaceRequiresFallback(workspace));
        }
        let affected: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|(_, state)| state.workspace == workspace)
            .map(|(id, _)| *id)
            .collect();
        let holds_interaction = self.keyboard_focus.is_some_and(|id| affected.contains(&id))
            || self.grab.is_some_and(|id| affected.contains(&id))
            || self.pointer_focus.is_some_and(|id| affected.contains(&id))
            || self
                .press_sequence
                .is_some_and(|sequence| affected.contains(&sequence.window));
        for window in &affected {
            if let Some(state) = self.windows.get_mut(window) {
                match fallback {
                    Some(target) => state.workspace = target,
                    None => state.mapped = false,
                }
            }
        }
        if was_active {
            self.active_workspace = fallback.expect("active workspace has a fallback");
            self.keyboard_focus = None;
            self.pointer_focus = None;
            self.clear_interaction_contacts();
        } else if holds_interaction {
            self.clear_interaction_contacts();
        }
        self.workspaces.remove(&workspace);
        self.touch_scene();
        Ok(affected)
    }

    pub fn set_active_workspace(
        &mut self,
        workspace: WorkspaceId,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if !self.workspaces.contains_key(&workspace) {
            return Err(DomainError::UnknownWorkspace(workspace));
        }
        if self.active_workspace == workspace {
            return Ok(());
        }
        self.switch_active_workspace(workspace);
        Ok(())
    }

    fn switch_active_workspace(&mut self, workspace: WorkspaceId) {
        self.active_workspace = workspace;
        self.keyboard_focus = None;
        self.pointer_focus = None;
        self.clear_interaction_contacts();
        self.touch_scene();
    }

    pub fn interaction_token(&self, seat: u64) -> Option<InteractionToken> {
        if self.control.login_seat()? != seat {
            return None;
        }
        Some(InteractionToken {
            seat,
            serial: self.interaction_serial,
        })
    }

    pub fn interaction_serial(&self) -> u64 {
        self.interaction_serial
    }

    pub fn set_session_locked(
        &mut self,
        locked: bool,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if self.session_locked == locked {
            return Ok(());
        }
        self.session_locked = locked;
        if locked {
            self.keyboard_focus = None;
            self.pointer_focus = None;
            self.clear_interaction_contacts();
        }
        self.touch_scene();
        Ok(())
    }

    pub fn session_locked(&self) -> bool {
        self.session_locked
    }

    pub fn key_press(&mut self, key: u32) -> bool {
        if !self.pressed_keys.insert(key) {
            return false;
        }
        self.interaction_serial = self.interaction_serial.wrapping_add(1);
        true
    }

    pub fn key_release(&mut self, key: u32) -> bool {
        self.pressed_keys.remove(&key)
    }

    pub fn touch_begin(&mut self, touch: u64) -> bool {
        if !self.active_touches.insert(touch) {
            return false;
        }
        self.interaction_serial = self.interaction_serial.wrapping_add(1);
        true
    }

    pub fn touch_end(&mut self, touch: u64) -> bool {
        self.active_touches.remove(&touch)
    }

    pub fn pressed_keys(&self) -> &BTreeSet<u32> {
        &self.pressed_keys
    }

    pub fn active_touches(&self) -> &BTreeSet<u64> {
        &self.active_touches
    }

    pub fn assign_window_workspace(
        &mut self,
        window: WindowId,
        workspace: WorkspaceId,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if !self.workspaces.contains_key(&workspace) {
            return Err(DomainError::UnknownWorkspace(workspace));
        }
        if !self.windows.contains_key(&window) {
            return Err(DomainError::UnknownWindow(window));
        }
        if self.set_window_workspace_tree(window, workspace) {
            self.touch_scene();
        }
        Ok(())
    }

    fn set_window_workspace_tree(&mut self, window: WindowId, workspace: WorkspaceId) -> bool {
        let mut pending = vec![window];
        let mut changed = false;
        while let Some(current) = pending.pop() {
            let Some(state) = self.windows.get_mut(&current) else {
                continue;
            };
            if state.workspace != workspace {
                state.workspace = workspace;
                changed = true;
            }
            pending.extend(state.children.iter().copied());
        }
        changed
    }

    pub fn window_tree(&self, window: WindowId) -> Vec<WindowId> {
        let mut pending = vec![window];
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::new();
        while let Some(current) = pending.pop() {
            if !seen.insert(current) {
                continue;
            }
            let Some(state) = self.windows.get(&current) else {
                continue;
            };
            ordered.push(current);
            pending.extend(state.children.iter().copied());
        }
        ordered
    }

    pub fn stacking_order(&self) -> Vec<WindowId> {
        self.stacking_for_workspace(self.active_workspace)
    }

    fn stacking_for_workspace(&self, workspace: WorkspaceId) -> Vec<WindowId> {
        let mut stack: Vec<(WindowId, &WindowState)> = self
            .windows
            .iter()
            .filter(|(_, state)| state.mapped && state.workspace == workspace)
            .map(|(id, state)| (*id, state))
            .collect();
        stack.sort_by_key(|(id, state)| (state.layer.rank(), state.stack_rank, id.serial));
        stack.into_iter().map(|(id, _)| id).collect()
    }

    pub fn admit_wayland_client(&mut self) -> ClientId {
        let id = ClientId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        };
        self.clients.insert(
            id,
            ClientState {
                surfaces: Vec::new(),
            },
        );
        id
    }

    pub fn end_client(&mut self, client: ClientId) -> Result<Vec<WindowId>, DomainError> {
        let state = self
            .clients
            .remove(&client)
            .ok_or(DomainError::UnknownClient(client))?;
        let mut removed = Vec::new();
        for surface in state.surfaces {
            if let Some(surface_state) = self.surfaces.remove(&surface) {
                if let Some(window) = surface_state.window {
                    self.remove_window_subtree(window, &mut removed);
                }
            }
        }
        self.touch_scene();
        Ok(removed)
    }

    pub fn create_surface(&mut self, client: ClientId) -> Result<SurfaceId, DomainError> {
        if !self.clients.contains_key(&client) {
            return Err(DomainError::UnknownClient(client));
        }
        let id = self.allocate_surface_id();
        self.surfaces.insert(id, SurfaceState::new(client));
        if let Some(state) = self.clients.get_mut(&client) {
            state.surfaces.push(id);
        }
        Ok(id)
    }

    pub fn destroy_surface(&mut self, surface: SurfaceId) -> Result<Vec<WindowId>, DomainError> {
        let state = self
            .surfaces
            .remove(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        if let Some(client) = self.clients.get_mut(&state.client) {
            client.surfaces.retain(|candidate| *candidate != surface);
        }
        let mut removed = Vec::new();
        if let Some(window) = state.window {
            self.remove_window_subtree(window, &mut removed);
        }
        self.touch_scene();
        Ok(removed)
    }

    pub fn attach_buffer(
        &mut self,
        surface: SurfaceId,
        buffer: Option<BufferInfo>,
    ) -> Result<(), DomainError> {
        let state = self
            .surfaces
            .get_mut(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        state.pending_buffer = buffer;
        Ok(())
    }

    pub fn set_buffer_scale(&mut self, surface: SurfaceId, scale: u32) -> Result<(), DomainError> {
        if scale == 0 {
            return Err(DomainError::InvalidScale);
        }
        let state = self
            .surfaces
            .get_mut(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        state.pending_scale = scale;
        Ok(())
    }

    pub fn set_buffer_transform(
        &mut self,
        surface: SurfaceId,
        transform: Transform,
    ) -> Result<(), DomainError> {
        let state = self
            .surfaces
            .get_mut(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        state.pending_transform = transform;
        Ok(())
    }

    pub fn set_input_region(
        &mut self,
        surface: SurfaceId,
        region: Option<Region>,
    ) -> Result<(), DomainError> {
        let state = self
            .surfaces
            .get_mut(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        state.pending_input_region = region;
        Ok(())
    }

    pub fn set_opaque_region(
        &mut self,
        surface: SurfaceId,
        region: Option<Region>,
    ) -> Result<(), DomainError> {
        let state = self
            .surfaces
            .get_mut(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        state.pending_opaque_region = region;
        Ok(())
    }

    /// Apply all pending surface state in one revision. A toplevel maps once
    /// its initial configure was acknowledged and a buffer is attached;
    /// committing a null buffer unmaps it while keeping its identity.
    pub fn commit_surface(&mut self, surface: SurfaceId) -> Result<Frame, DomainError> {
        let state = self
            .surfaces
            .get_mut(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        state.committed_buffer = state.pending_buffer;
        state.committed_scale = state.pending_scale;
        state.committed_transform = state.pending_transform;
        state.committed_input_region = state.pending_input_region.clone();
        state.committed_opaque_region = state.pending_opaque_region.clone();
        state.revision += 1;
        let revision = state.revision;
        let client = state.client;
        let window = state.window;
        let buffer = state.committed_buffer;
        let logical = buffer.map(|buffer| {
            logical_size(
                Size::new(buffer.width, buffer.height),
                state.committed_scale,
                state.committed_transform,
            )
        });
        let input_region = state.committed_input_region.clone();
        let opaque_region = state.committed_opaque_region.clone();

        let mut mapped = false;
        if let Some(window_id) = window {
            mapped = self.apply_window_commit(window_id, logical, input_region, opaque_region)?;
            self.touch_scene();
        }
        Ok(Frame {
            client,
            surface,
            window,
            revision,
            buffer,
            mapped,
        })
    }

    fn apply_window_commit(
        &mut self,
        window: WindowId,
        logical: Option<Size>,
        input_region: Option<Region>,
        opaque_region: Option<Region>,
    ) -> Result<bool, DomainError> {
        let Some(state) = self.windows.get(&window) else {
            return Ok(false);
        };
        let workspace_live = self.workspaces.contains_key(&state.workspace);
        let should_map = state.configured && logical.is_some() && workspace_live;
        let was_mapped = state.mapped;
        let mut offset = None;
        if should_map && !state.origin_placed {
            let step = PROVISIONAL_PLACEMENT_STEP.saturating_mul(self.next_placement_slot);
            self.next_placement_slot += 1;
            offset = Some(step);
        }
        let new_rank = if should_map && !was_mapped {
            let rank = self.next_stack_rank;
            self.next_stack_rank += 1;
            Some(rank)
        } else {
            None
        };
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if let Some(size) = logical {
            if state.presentation.maximized || state.presentation.fullscreen {
                let mut restore = state.restore_geometry.unwrap_or(state.geometry);
                restore.width = size.width as i32;
                restore.height = size.height as i32;
                state.restore_geometry = Some(restore);
            } else {
                state.geometry.width = size.width as i32;
                state.geometry.height = size.height as i32;
            }
        }
        state.input_region = input_region;
        state.opaque_region = opaque_region;
        if let Some(step) = offset {
            state.geometry.x = step;
            state.geometry.y = step;
            state.origin_placed = true;
        }
        if let Some(rank) = new_rank {
            state.stack_rank = rank;
        }
        state.mapped = should_map;
        Ok(should_map)
    }

    fn default_layer(role: WindowRole) -> Layer {
        match role {
            WindowRole::Panel => Layer::Shell,
            WindowRole::Toplevel | WindowRole::Popup => Layer::Normal,
        }
    }

    pub fn create_window(
        &mut self,
        surface: SurfaceId,
        role: WindowRole,
        parent: Option<WindowId>,
        app_id: Option<String>,
        authority: Authority,
    ) -> Result<WindowId, DomainError> {
        if role == WindowRole::Panel && authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let surface_state = self
            .surfaces
            .get(&surface)
            .ok_or(DomainError::UnknownSurface(surface))?;
        if surface_state.window.is_some() {
            return Err(DomainError::SurfaceAlreadyHasRole(surface));
        }
        let client = surface_state.client;
        let mut parent_layer = None;
        let mut parent_workspace = None;
        match (role, parent) {
            (WindowRole::Popup, None) => return Err(DomainError::ParentRequired(role)),
            (WindowRole::Popup, Some(parent_id)) => {
                let parent_state = self
                    .windows
                    .get(&parent_id)
                    .ok_or(DomainError::UnknownWindow(parent_id))?;
                if !matches!(parent_state.source, WindowSource::Wayland { client: owner } if owner == client)
                {
                    return Err(DomainError::ParentInOtherClient(parent_id));
                }
                parent_layer = Some(parent_state.layer);
                parent_workspace = Some(parent_state.workspace);
            }
            (_, Some(parent_id)) => {
                if !self.windows.contains_key(&parent_id) {
                    return Err(DomainError::UnknownWindow(parent_id));
                }
                return Err(DomainError::ParentNotAllowed(role));
            }
            (_, None) => {}
        }
        let id = self.allocate_window_id();
        let layer = parent_layer.unwrap_or_else(|| Self::default_layer(role));
        let workspace = parent_workspace.unwrap_or(self.active_workspace);
        self.windows.insert(
            id,
            WindowState {
                surface: Some(surface),
                source: WindowSource::Wayland { client },
                role,
                layer,
                parent,
                children: Vec::new(),
                workspace,
                geometry: Rect::default(),
                restore_geometry: None,
                origin_placed: false,
                mapped: false,
                configured: false,
                accepts_input: true,
                presentation: WindowPresentation::default(),
                hidden: false,
                minimized: false,
                occluded: false,
                paused: false,
                app_id: app_id.map(|value| truncate(value, MAX_APP_ID_LEN)),
                title: None,
                stack_rank: 0,
                input_region: None,
                opaque_region: None,
            },
        );
        if let Some(state) = self.surfaces.get_mut(&surface) {
            state.window = Some(id);
        }
        if let Some(parent_id) = parent {
            if let Some(parent_state) = self.windows.get_mut(&parent_id) {
                parent_state.children.push(id);
            }
        }
        self.touch_scene();
        Ok(id)
    }

    pub fn destroy_window(&mut self, window: WindowId) -> Result<Vec<WindowId>, DomainError> {
        if !self.windows.contains_key(&window) {
            return Err(DomainError::UnknownWindow(window));
        }
        let mut removed = Vec::new();
        self.remove_window_subtree(window, &mut removed);
        self.touch_scene();
        Ok(removed)
    }

    fn remove_window_subtree(&mut self, window: WindowId, removed: &mut Vec<WindowId>) {
        let Some(state) = self.windows.remove(&window) else {
            return;
        };
        let held_interaction = self.keyboard_focus == Some(window)
            || self.pointer_focus == Some(window)
            || self.grab == Some(window)
            || self
                .press_sequence
                .is_some_and(|sequence| sequence.window == window);
        if held_interaction {
            self.clear_interaction_contacts();
        }
        for child in state.children {
            self.remove_window_subtree(child, removed);
        }
        if let Some(parent) = state.parent {
            if let Some(parent_state) = self.windows.get_mut(&parent) {
                parent_state.children.retain(|child| *child != window);
            }
        }
        if let Some(surface) = state.surface {
            if let Some(surface_state) = self.surfaces.get_mut(&surface) {
                surface_state.window = None;
            }
        }
        if let WindowSource::X11 { instance, xid } = state.source {
            self.x11_index.remove(&(instance, xid));
            if let Some(record) = self.x11_instances.get_mut(&instance) {
                record.windows.retain(|candidate| *candidate != window);
            }
        }
        for grant in self.scopes.values_mut() {
            grant.range.windows.remove(&window);
        }
        self.render_masks.remove(&window);
        removed.push(window);
    }

    pub fn set_window_parent(
        &mut self,
        window: WindowId,
        parent: WindowId,
        authority: Authority,
    ) -> Result<(), DomainError> {
        let state = self
            .windows
            .get(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.role != WindowRole::Popup {
            return Err(DomainError::ParentNotAllowed(state.role));
        }
        if parent == window {
            return Err(DomainError::ParentCycle(parent));
        }
        let parent_state = self
            .windows
            .get(&parent)
            .ok_or(DomainError::UnknownWindow(parent))?;
        if !same_owner(state.source, parent_state.source) {
            return Err(DomainError::ParentInOtherClient(parent));
        }
        let parent_workspace = parent_state.workspace;
        let parent_layer = parent_state.layer;
        if authority != Authority::TrustedHost
            && !matches!(state.source, WindowSource::Wayland { .. })
        {
            return Err(DomainError::NotAuthorized);
        }
        let mut cursor = Some(parent);
        while let Some(current) = cursor {
            if current == window {
                return Err(DomainError::ParentCycle(parent));
            }
            cursor = self
                .windows
                .get(&current)
                .and_then(|candidate| candidate.parent);
        }
        let old_parent = state.parent;
        if old_parent == Some(parent) {
            return Ok(());
        }
        if let Some(old) = old_parent {
            if let Some(old_state) = self.windows.get_mut(&old) {
                old_state.children.retain(|child| *child != window);
            }
        }
        let workspace = parent_workspace;
        let layer = parent_layer;
        if let Some(parent_state) = self.windows.get_mut(&parent) {
            parent_state.children.push(window);
        }
        if let Some(state) = self.windows.get_mut(&window) {
            state.parent = Some(parent);
            state.layer = layer;
        }
        self.set_window_workspace_tree(window, workspace);
        self.touch_scene();
        Ok(())
    }

    pub fn set_window_app_id(
        &mut self,
        window: WindowId,
        app_id: Option<String>,
    ) -> Result<(), DomainError> {
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        state.app_id = app_id.map(|value| truncate(value, MAX_APP_ID_LEN));
        self.touch_projection();
        Ok(())
    }

    pub fn set_window_title(
        &mut self,
        window: WindowId,
        title: Option<String>,
    ) -> Result<(), DomainError> {
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        state.title = title.map(|value| truncate(value, MAX_TITLE_LEN));
        self.touch_projection();
        Ok(())
    }

    pub fn ack_window_configure(&mut self, window: WindowId) -> Result<(), DomainError> {
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        state.configured = true;
        Ok(())
    }

    pub fn place_window(
        &mut self,
        window: WindowId,
        geometry: Rect,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if geometry.is_empty() {
            return Err(DomainError::InvalidGeometry);
        }
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        let presented = state.presentation.maximized || state.presentation.fullscreen;
        if presented {
            if state.restore_geometry == Some(geometry) {
                return Ok(());
            }
            state.restore_geometry = Some(geometry);
            state.origin_placed = true;
            self.touch_scene();
            return Ok(());
        }
        if state.geometry == geometry && state.origin_placed {
            return Ok(());
        }
        state.geometry = geometry;
        state.restore_geometry = None;
        state.origin_placed = true;
        self.touch_scene();
        Ok(())
    }

    pub fn raise_window(
        &mut self,
        window: WindowId,
        authority: Authority,
    ) -> Result<(), DomainError> {
        let state = self
            .windows
            .get(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if !state.mapped {
            return Err(DomainError::WindowNotMapped(window));
        }
        if authority != Authority::TrustedHost && state.layer != Layer::Normal {
            return Err(DomainError::NotAuthorized);
        }
        let rank = self.next_stack_rank;
        self.next_stack_rank += 1;
        if let Some(state) = self.windows.get_mut(&window) {
            state.stack_rank = rank;
        }
        self.touch_scene();
        Ok(())
    }

    pub fn set_layer(
        &mut self,
        window: WindowId,
        layer: Layer,
        authority: Authority,
    ) -> Result<(), DomainError> {
        let state = self
            .windows
            .get(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if authority != Authority::TrustedHost
            && (state.layer != Layer::Normal || layer != Layer::Normal)
        {
            return Err(DomainError::NotAuthorized);
        }
        if state.layer == layer {
            return Ok(());
        }
        if let Some(state) = self.windows.get_mut(&window) {
            state.layer = layer;
        }
        self.touch_scene();
        Ok(())
    }

    pub fn set_window_presentation(
        &mut self,
        window: WindowId,
        presentation: WindowPresentation,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if !self.windows.contains_key(&window) {
            return Err(DomainError::UnknownWindow(window));
        }
        if self.apply_presentation(window, presentation) {
            self.touch_scene();
        }
        Ok(())
    }

    pub fn set_window_hidden(
        &mut self,
        window: WindowId,
        hidden: bool,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.hidden == hidden {
            return Ok(());
        }
        state.hidden = hidden;
        self.touch_scene();
        Ok(())
    }

    pub fn set_window_minimized(
        &mut self,
        window: WindowId,
        minimized: bool,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.minimized == minimized {
            return Ok(());
        }
        state.minimized = minimized;
        self.touch_scene();
        Ok(())
    }

    pub fn set_window_occluded(
        &mut self,
        window: WindowId,
        occluded: bool,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.occluded == occluded {
            return Ok(());
        }
        state.occluded = occluded;
        self.touch_scene();
        Ok(())
    }

    pub fn set_window_paused(
        &mut self,
        window: WindowId,
        paused: bool,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.paused == paused {
            return Ok(());
        }
        state.paused = paused;
        self.touch_scene();
        Ok(())
    }

    pub(super) fn apply_presentation(
        &mut self,
        window: WindowId,
        presentation: WindowPresentation,
    ) -> bool {
        let Some(state) = self.windows.get_mut(&window) else {
            return false;
        };
        if state.presentation == presentation {
            return false;
        }
        let was_active = state.presentation.maximized || state.presentation.fullscreen;
        let becomes_active = presentation.maximized || presentation.fullscreen;
        if becomes_active {
            if !was_active {
                state.restore_geometry = Some(state.geometry);
            }
            state.geometry = self.output_bounds;
        } else if let Some(restore) = state.restore_geometry.take() {
            state.geometry = restore;
        }
        state.presentation = presentation;
        true
    }

    pub fn set_accepts_input(
        &mut self,
        window: WindowId,
        accepts_input: bool,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.accepts_input == accepts_input {
            return Ok(());
        }
        state.accepts_input = accepts_input;
        self.touch_scene();
        Ok(())
    }

    pub fn set_keyboard_focus(
        &mut self,
        window: Option<WindowId>,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        match window {
            None => {
                if self.keyboard_focus.take().is_some() {
                    self.clear_interaction_contacts();
                    self.touch_scene();
                }
            }
            Some(id) => {
                if self.session_locked {
                    return Err(DomainError::SessionLocked);
                }
                let state = self
                    .windows
                    .get(&id)
                    .ok_or(DomainError::UnknownWindow(id))?;
                if !state.mapped {
                    return Err(DomainError::WindowNotMapped(id));
                }
                if state.workspace != self.active_workspace || state.hidden || state.minimized {
                    return Err(DomainError::WindowNotVisible(id));
                }
                if !state.accepts_input {
                    return Err(DomainError::WindowNotFocusable(id));
                }
                if self.keyboard_focus == Some(id) {
                    return Ok(());
                }
                self.keyboard_focus = Some(id);
                self.clear_interaction_contacts();
                self.touch_scene();
            }
        }
        Ok(())
    }

    pub fn keyboard_focus(&self) -> Option<WindowId> {
        self.keyboard_focus
    }

    pub fn pointer_focus(&self) -> Option<WindowId> {
        self.pointer_focus
    }

    /// The only target keyboard input may reach; it is the current legal
    /// keyboard focus, never a previously rendered or pointed window.
    pub fn keyboard_target(&self) -> Option<WindowId> {
        self.keyboard_focus
            .filter(|window| self.is_focusable_window(*window))
    }

    pub fn set_trusted_blocker(
        &mut self,
        blocker: Option<TrustedBlocker>,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if self.blocker == blocker {
            return Ok(());
        }
        self.blocker = blocker;
        self.touch_scene();
        Ok(())
    }

    pub fn set_grab(
        &mut self,
        window: Option<WindowId>,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if let Some(id) = window {
            if !self.windows.contains_key(&id) {
                return Err(DomainError::UnknownWindow(id));
            }
            if !self.is_legal_window(id) {
                return Err(DomainError::WindowNotVisible(id));
            }
            if !self.is_focusable_window(id) {
                return Err(DomainError::WindowNotFocusable(id));
            }
        }
        if self.grab == window {
            return Ok(());
        }
        self.grab = window;
        self.touch_scene();
        Ok(())
    }

    pub fn grab(&self) -> Option<WindowId> {
        self.grab
    }

    /// Record a render-side mask. Hit testing never consults it; keeping the
    /// mask separate is what makes visual effects unable to change input.
    pub fn set_render_mask(
        &mut self,
        window: WindowId,
        mask: Region,
        authority: Authority,
    ) -> Result<(), DomainError> {
        if authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        if !self.windows.contains_key(&window) {
            return Err(DomainError::UnknownWindow(window));
        }
        self.render_masks.insert(window, mask);
        Ok(())
    }

    pub fn render_mask(&self, window: WindowId) -> Option<&Region> {
        self.render_masks.get(&window)
    }

    fn viewer_can_see(&self, viewer: Viewer, window: WindowId) -> bool {
        match viewer {
            Viewer::TrustedHost => true,
            Viewer::Subject(subject) => {
                let Some(state) = self.windows.get(&window) else {
                    return false;
                };
                self.scopes.values().any(|grant| {
                    grant.subject == subject && grant.range.covers(window, state.workspace)
                })
            }
        }
    }

    fn hit_window(&self, viewer: Viewer, window: WindowId, point: Point) -> bool {
        let Some(state) = self.windows.get(&window) else {
            return false;
        };
        if !self.accepts_pointer(window) {
            return false;
        }
        if !self.viewer_can_see(viewer, window) || !state.geometry.contains(point) {
            return false;
        }
        let local = Point::new(
            point.x.saturating_sub(state.geometry.x),
            point.y.saturating_sub(state.geometry.y),
        );
        match &state.input_region {
            Some(region) => region.contains(local),
            None => true,
        }
    }

    /// Top-down hit in the active workspace's current revision. A trusted
    /// blocker always wins; an effective grab keeps input from passing
    /// through to any normal window. Pixel opacity and render masks are never
    /// consulted.
    pub fn hit_test(&self, viewer: Viewer, point: Point) -> Option<Hit> {
        let revision = self.scene_revision();
        if let Some(blocker) = self.blocker {
            if blocker.rect.contains(point) {
                return Some(Hit {
                    target: HitTarget::TrustedBlocker,
                    revision,
                });
            }
        }
        if self.session_locked {
            return None;
        }
        if let Some(grab) = self.grab {
            if self.is_legal_window(grab) && self.viewer_can_see(viewer, grab) {
                return Some(Hit {
                    target: HitTarget::Window(grab),
                    revision,
                });
            }
        }
        for window in self.stacking_order().into_iter().rev() {
            if self.hit_window(viewer, window, point) {
                return Some(Hit {
                    target: HitTarget::Window(window),
                    revision,
                });
            }
        }
        None
    }

    fn take_cancelled(&mut self, reason: CancelReason) -> PointerResponse {
        PointerResponse::Cancelled { reason }
    }

    fn press_viewer_authorized(&self, viewer: Viewer, window: WindowId) -> bool {
        self.is_legal_window(window)
            && self.accepts_pointer(window)
            && self.viewer_can_see(viewer, window)
    }

    fn cancel_press_if_unauthorized(&mut self) {
        let Some(sequence) = self.press_sequence else {
            return;
        };
        if self.press_viewer_authorized(sequence.viewer, sequence.window) {
            return;
        }
        self.press_sequence = None;
        self.press_cancelled = Some(CancelReason::AuthorizationLost);
        if self.pointer_focus == Some(sequence.window) {
            self.set_pointer_focus(None);
        }
    }

    pub fn pointer_move(&mut self, viewer: Viewer, point: Point) -> PointerResponse {
        if let Some(sequence) = self.press_sequence.take() {
            if sequence.viewer == viewer
                && self.press_viewer_authorized(sequence.viewer, sequence.window)
            {
                self.press_sequence = Some(sequence);
                return PointerResponse::Deliver {
                    target: HitTarget::Window(sequence.window),
                    window: Some(sequence.window),
                    revision: sequence.revision,
                };
            }
            self.press_cancelled = Some(CancelReason::AuthorizationLost);
            if self.pointer_focus == Some(sequence.window) {
                self.set_pointer_focus(None);
            }
            return self.take_cancelled(CancelReason::AuthorizationLost);
        }
        if let Some(reason) = self.press_cancelled.take() {
            return self.take_cancelled(reason);
        }
        match self.hit_test(viewer, point) {
            Some(hit) => {
                let focus = match hit.target {
                    HitTarget::Window(id) => Some(id),
                    HitTarget::TrustedBlocker => None,
                };
                self.set_pointer_focus(focus);
                PointerResponse::Deliver {
                    window: focus,
                    target: hit.target,
                    revision: hit.revision,
                }
            }
            None => {
                self.set_pointer_focus(None);
                PointerResponse::None {
                    revision: self.scene_revision(),
                }
            }
        }
    }

    pub fn pointer_press(&mut self, viewer: Viewer, point: Point) -> PointerResponse {
        self.press_cancelled = None;
        let Some(hit) = self.hit_test(viewer, point) else {
            self.set_pointer_focus(None);
            self.press_sequence = None;
            return PointerResponse::None {
                revision: self.scene_revision(),
            };
        };
        let HitTarget::Window(window) = hit.target else {
            self.set_pointer_focus(None);
            self.press_sequence = None;
            return PointerResponse::Deliver {
                target: hit.target,
                window: None,
                revision: hit.revision,
            };
        };
        if !self.session_locked && self.keyboard_focus != Some(window) {
            self.keyboard_focus = Some(window);
            self.clear_interaction_contacts();
            self.touch_scene();
        }
        self.interaction_serial = self.interaction_serial.wrapping_add(1);
        self.set_pointer_focus(Some(window));
        self.press_sequence = Some(PressSequence {
            window,
            revision: self.scene_revision(),
            viewer,
        });
        PointerResponse::Deliver {
            target: HitTarget::Window(window),
            window: Some(window),
            revision: self.scene_revision(),
        }
    }

    pub fn pointer_release(&mut self, viewer: Viewer, _point: Point) -> PointerResponse {
        if let Some(sequence) = self.press_sequence.take() {
            if sequence.viewer == viewer
                && self.press_viewer_authorized(sequence.viewer, sequence.window)
            {
                self.set_pointer_focus(Some(sequence.window));
                return PointerResponse::Deliver {
                    target: HitTarget::Window(sequence.window),
                    window: Some(sequence.window),
                    revision: sequence.revision,
                };
            }
            self.press_cancelled = Some(CancelReason::AuthorizationLost);
            if self.pointer_focus == Some(sequence.window) {
                self.set_pointer_focus(None);
            }
        }
        if let Some(reason) = self.press_cancelled.take() {
            return self.take_cancelled(reason);
        }
        PointerResponse::None {
            revision: self.scene_revision(),
        }
    }

    pub fn register_subject(&mut self) -> SubjectId {
        let id = self.allocate_subject_id();
        self.subjects.insert(id);
        id
    }

    pub fn grant_scope(
        &mut self,
        subject: SubjectId,
        range: ScopeRange,
    ) -> Result<ScopeId, DomainError> {
        if !self.subjects.contains(&subject) {
            return Err(DomainError::UnknownSubject(subject));
        }
        let id = self.allocate_scope_id();
        self.scopes.insert(id, ScopeGrant { subject, range });
        self.touch_projection();
        self.cancel_press_if_unauthorized();
        Ok(id)
    }

    pub fn update_scope(&mut self, scope: ScopeId, range: ScopeRange) -> Result<(), DomainError> {
        let grant = self
            .scopes
            .get_mut(&scope)
            .ok_or(DomainError::UnknownScope(scope))?;
        grant.range = range;
        self.touch_projection();
        self.cancel_press_if_unauthorized();
        Ok(())
    }

    pub fn revoke_scope(&mut self, scope: ScopeId) -> Result<(), DomainError> {
        self.scopes
            .remove(&scope)
            .ok_or(DomainError::UnknownScope(scope))?;
        self.touch_projection();
        self.cancel_press_if_unauthorized();
        Ok(())
    }

    pub fn visible_to(&self, viewer: Viewer, window: WindowId) -> bool {
        self.viewer_can_see(viewer, window)
    }

    pub fn window(&self, window: WindowId) -> Option<WindowSnapshot> {
        let state = self.windows.get(&window)?;
        Some(WindowSnapshot {
            id: window,
            source: state.source,
            role: state.role,
            layer: state.layer,
            parent: state.parent,
            workspace: state.workspace,
            geometry: state.geometry,
            mapped: state.mapped,
            configured: state.configured,
            accepts_input: state.accepts_input,
            presentation: state.presentation,
            hidden: state.hidden,
            minimized: state.minimized,
            occluded: state.occluded,
            paused: state.paused,
            presented: self.is_presented_window(window),
            capturable: self.is_presented_window(window)
                && self.windows.get(&window).is_some_and(|state| !state.paused),
            keyboard_focus: self.keyboard_focus == Some(window),
            pointer_focus: self.pointer_focus == Some(window),
            app_id: state.app_id.clone(),
            title: state.title.clone(),
            input_region: state.input_region.clone(),
            opaque_region: state.opaque_region.clone(),
        })
    }

    pub fn register_x11_instance(&mut self, root: u32) -> X11InstanceId {
        let id = X11InstanceId {
            domain: self.domain,
            host_generation: self.host_generation,
            serial: self.allocate_serial(),
        };
        self.x11_instances.insert(
            id,
            X11InstanceRecord {
                root,
                windows: Vec::new(),
            },
        );
        id
    }

    pub fn x11_root(&self, instance: X11InstanceId) -> Option<u32> {
        self.x11_instances.get(&instance).map(|record| record.root)
    }

    pub fn x11_windows(&self, instance: X11InstanceId) -> Result<Vec<WindowId>, DomainError> {
        self.x11_instances
            .get(&instance)
            .map(|record| record.windows.clone())
            .ok_or(DomainError::UnknownInstance(instance))
    }

    pub fn destroy_x11_instance(
        &mut self,
        instance: X11InstanceId,
    ) -> Result<Vec<WindowId>, DomainError> {
        let record = self
            .x11_instances
            .remove(&instance)
            .ok_or(DomainError::UnknownInstance(instance))?;
        let mut removed = Vec::new();
        for window in record.windows {
            if self.windows.contains_key(&window) {
                self.remove_window_subtree(window, &mut removed);
            }
        }
        self.touch_scene();
        Ok(removed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_x11_window(
        &mut self,
        instance: X11InstanceId,
        xid: u32,
        role: WindowRole,
        parent: Option<WindowId>,
        geometry: Rect,
        app_id: Option<String>,
        authority: Authority,
    ) -> Result<WindowId, DomainError> {
        if role == WindowRole::Panel && authority != Authority::TrustedHost {
            return Err(DomainError::NotAuthorized);
        }
        let root = self
            .x11_instances
            .get(&instance)
            .ok_or(DomainError::UnknownInstance(instance))?
            .root;
        if xid == root {
            return Err(DomainError::X11RootWindow(instance, xid));
        }
        if self.x11_index.contains_key(&(instance, xid)) {
            return Err(DomainError::DuplicateX11Window(instance, xid));
        }
        if geometry.is_empty() {
            return Err(DomainError::InvalidGeometry);
        }
        let mut parent_layer = None;
        let mut parent_workspace = None;
        match (role, parent) {
            (WindowRole::Popup, None) => return Err(DomainError::ParentRequired(role)),
            (WindowRole::Popup, Some(parent_id)) => {
                let parent_state = self
                    .windows
                    .get(&parent_id)
                    .ok_or(DomainError::UnknownWindow(parent_id))?;
                if !matches!(parent_state.source, WindowSource::X11 { instance: owner, .. } if owner == instance)
                {
                    return Err(DomainError::ParentInOtherClient(parent_id));
                }
                parent_layer = Some(parent_state.layer);
                parent_workspace = Some(parent_state.workspace);
            }
            (_, Some(parent_id)) => {
                if !self.windows.contains_key(&parent_id) {
                    return Err(DomainError::UnknownWindow(parent_id));
                }
                return Err(DomainError::ParentNotAllowed(role));
            }
            (_, None) => {}
        }
        let id = self.allocate_window_id();
        let rank = self.next_stack_rank;
        self.next_stack_rank += 1;
        let layer = parent_layer.unwrap_or_else(|| Self::default_layer(role));
        let workspace = parent_workspace.unwrap_or(self.active_workspace);
        self.x11_index.insert((instance, xid), id);
        if let Some(record) = self.x11_instances.get_mut(&instance) {
            record.windows.push(id);
        }
        self.windows.insert(
            id,
            WindowState {
                surface: None,
                source: WindowSource::X11 { instance, xid },
                role,
                layer,
                parent,
                children: Vec::new(),
                workspace,
                geometry,
                restore_geometry: None,
                origin_placed: true,
                mapped: true,
                configured: true,
                accepts_input: true,
                presentation: WindowPresentation::default(),
                hidden: false,
                minimized: false,
                occluded: false,
                paused: false,
                app_id: app_id.map(|value| truncate(value, MAX_APP_ID_LEN)),
                title: None,
                stack_rank: rank,
                input_region: None,
                opaque_region: None,
            },
        );
        if let Some(parent_id) = parent {
            if let Some(parent_state) = self.windows.get_mut(&parent_id) {
                parent_state.children.push(id);
            }
        }
        self.touch_scene();
        Ok(id)
    }

    fn x11_window(&self, instance: X11InstanceId, xid: u32) -> Result<WindowId, DomainError> {
        self.x11_instances
            .get(&instance)
            .ok_or(DomainError::UnknownInstance(instance))?;
        self.x11_index
            .get(&(instance, xid))
            .copied()
            .ok_or(DomainError::UnknownX11Window(instance, xid))
    }

    pub fn set_x11_mapped(
        &mut self,
        instance: X11InstanceId,
        xid: u32,
        mapped: bool,
    ) -> Result<(), DomainError> {
        let window = self.x11_window(instance, xid)?;
        let state = self
            .windows
            .get(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.mapped == mapped {
            return Ok(());
        }
        if mapped && !self.workspaces.contains_key(&state.workspace) {
            return Err(DomainError::WindowNotVisible(window));
        }
        let rank = if mapped {
            let rank = self.next_stack_rank;
            self.next_stack_rank += 1;
            Some(rank)
        } else {
            None
        };
        if let Some(state) = self.windows.get_mut(&window) {
            state.mapped = mapped;
            if let Some(rank) = rank {
                state.stack_rank = rank;
            }
        }
        self.touch_scene();
        Ok(())
    }

    pub fn set_x11_geometry(
        &mut self,
        instance: X11InstanceId,
        xid: u32,
        geometry: Rect,
    ) -> Result<(), DomainError> {
        if geometry.is_empty() {
            return Err(DomainError::InvalidGeometry);
        }
        let window = self.x11_window(instance, xid)?;
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.presentation.maximized || state.presentation.fullscreen {
            if state.restore_geometry == Some(geometry) {
                return Ok(());
            }
            state.restore_geometry = Some(geometry);
            self.touch_scene();
            return Ok(());
        }
        if state.geometry == geometry {
            return Ok(());
        }
        state.geometry = geometry;
        state.restore_geometry = None;
        self.touch_scene();
        Ok(())
    }

    pub fn set_x11_input_region(
        &mut self,
        instance: X11InstanceId,
        xid: u32,
        region: Option<Region>,
    ) -> Result<(), DomainError> {
        let window = self.x11_window(instance, xid)?;
        let state = self
            .windows
            .get_mut(&window)
            .ok_or(DomainError::UnknownWindow(window))?;
        if state.input_region == region {
            return Ok(());
        }
        state.input_region = region;
        self.touch_scene();
        Ok(())
    }

    pub fn destroy_x11_window(
        &mut self,
        instance: X11InstanceId,
        xid: u32,
    ) -> Result<Vec<WindowId>, DomainError> {
        let window = self.x11_window(instance, xid)?;
        let mut removed = Vec::new();
        self.remove_window_subtree(window, &mut removed);
        self.touch_scene();
        Ok(removed)
    }
}

fn same_owner(left: WindowSource, right: WindowSource) -> bool {
    match (left, right) {
        (WindowSource::Wayland { client: a }, WindowSource::Wayland { client: b }) => a == b,
        (WindowSource::X11 { instance: a, .. }, WindowSource::X11 { instance: b, .. }) => a == b,
        _ => false,
    }
}

fn truncate(value: String, limit: usize) -> String {
    if value.len() <= limit {
        return value;
    }
    let mut end = limit;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

#[cfg(test)]
mod tests;
