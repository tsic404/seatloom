//! Host process bridge between real protocol observations and [`DomainDesktop`].
//!
//! The production host executable feeds every confirmed Wayland and X11 window
//! observation through this runtime. Both protocols therefore land in the same
//! domain generation, workspace tree, projection and hit model, and restricted
//! consumers address that same live model.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::domain::{
    Authority, BufferInfo, ClientId, ConsumerContext, ConsumerRole, ControlError, DomainDesktop,
    DomainError, Hit, IntentReceipt, InteractionToken, PointerResponse, ProjectionCursor,
    ProjectionSnapshot, ProjectionUpdate, RuleReceipt, RuleRequestId, RuleSubmission, ScopeRange,
    ShellIntentAcceptance, ShellRequest, SurfaceId, WindowId, WindowRole, X11InstanceId,
};
use crate::generation::{EndpointRef, HostGeneration, LaunchId};
use crate::geometry::{Point, Rect};
use crate::host::{HostScope, ProcessIdentity};
use crate::launch::HostAppAccess;
use crate::wire::{WaylandWindowObservation, WaylandWindowRemoval};
use crate::x11_origin::{X11WindowObservation, X11WindowRemoval};

type WaylandClientKey = (EndpointRef, LaunchId, ProcessIdentity);
type WaylandWindowKey = (EndpointRef, LaunchId, ProcessIdentity, u64, u64);
type X11InstanceKey = (EndpointRef, LaunchId, ProcessIdentity);
type X11WindowKey = (EndpointRef, LaunchId, ProcessIdentity, u64, u64);

#[derive(Clone, Copy)]
struct WaylandWindowRecord {
    window: WindowId,
    surface: SurfaceId,
}

#[derive(Clone, Copy)]
struct X11WindowRecord {
    instance: X11InstanceId,
    xid: u32,
    window: WindowId,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ProtocolFocus {
    pub wayland_window: Option<u64>,
    pub x11_window: Option<u64>,
}

/// One live managed-domain host model. The executable constructs exactly one
/// runtime from its authenticated [`HostScope`] and host generation.
pub struct DomainHostRuntime {
    desktop: DomainDesktop,
    scope: HostScope,
    verified_interaction: Option<InteractionToken>,
    wayland_clients: HashMap<WaylandClientKey, ClientId>,
    wayland_windows: HashMap<WaylandWindowKey, WaylandWindowRecord>,
    x11_instances: HashMap<X11InstanceKey, X11InstanceId>,
    x11_windows: HashMap<X11WindowKey, X11WindowRecord>,
}

impl DomainHostRuntime {
    pub fn new(
        domain: u64,
        host_generation: HostGeneration,
        scope: &HostScope,
        output_bounds: Rect,
    ) -> Result<Self, DomainError> {
        let mut desktop = DomainDesktop::new(domain, host_generation);
        desktop.configure_consumer_login(scope.login_instance, scope.login_generation, scope.seat);
        desktop.set_output_bounds(output_bounds)?;
        Ok(Self {
            desktop,
            scope: *scope,
            verified_interaction: None,
            wayland_clients: HashMap::new(),
            wayland_windows: HashMap::new(),
            x11_instances: HashMap::new(),
            x11_windows: HashMap::new(),
        })
    }

    pub fn desktop(&self) -> &DomainDesktop {
        &self.desktop
    }

    pub fn desktop_mut(&mut self) -> &mut DomainDesktop {
        &mut self.desktop
    }

    pub fn apply_wayland_observation(
        &mut self,
        observation: &WaylandWindowObservation,
    ) -> Result<WindowId, DomainError> {
        let client_key = (
            observation.endpoint,
            observation.launch_id,
            observation.owner,
        );
        let window_key = (
            observation.endpoint,
            observation.launch_id,
            observation.owner,
            observation.window,
            observation.view,
        );
        let geometry = Rect::new(0, 0, observation.width as i32, observation.height as i32);
        if let Some(record) = self.wayland_windows.get(&window_key).copied() {
            self.desktop.attach_buffer(
                record.surface,
                Some(BufferInfo {
                    width: observation.width,
                    height: observation.height,
                }),
            )?;
            self.desktop.commit_surface(record.surface)?;
            if self.desktop.window(record.window).is_some_and(|window| {
                window.geometry.width != geometry.width || window.geometry.height != geometry.height
            }) {
                let current = self.desktop.window(record.window).unwrap().geometry;
                self.desktop.place_window(
                    record.window,
                    Rect::new(current.x, current.y, geometry.width, geometry.height),
                    Authority::TrustedHost,
                )?;
            }
            return Ok(record.window);
        }
        let client = match self.wayland_clients.get(&client_key).copied() {
            Some(client) => client,
            None => {
                let client = self.desktop.admit_wayland_client();
                self.wayland_clients.insert(client_key, client);
                client
            }
        };
        let surface = self.desktop.create_surface(client)?;
        let window = self.desktop.create_window(
            surface,
            WindowRole::Toplevel,
            None,
            Some(format!("launch-{}", observation.launch_id)),
            Authority::TrustedHost,
        )?;
        self.desktop.ack_window_configure(window)?;
        self.desktop.attach_buffer(
            surface,
            Some(BufferInfo {
                width: observation.width,
                height: observation.height,
            }),
        )?;
        self.desktop.commit_surface(surface)?;
        self.desktop
            .place_window(window, geometry, Authority::TrustedHost)?;
        self.wayland_windows
            .insert(window_key, WaylandWindowRecord { window, surface });
        Ok(window)
    }

    pub fn apply_x11_observation(
        &mut self,
        observation: &X11WindowObservation,
    ) -> Result<WindowId, DomainError> {
        let instance_key = (
            observation.endpoint,
            observation.launch_id,
            observation.owner,
        );
        let window_key = (
            observation.endpoint,
            observation.launch_id,
            observation.owner,
            observation.window,
            observation.view,
        );
        let geometry = Rect::new(0, 0, observation.width as i32, observation.height as i32);
        if let Some(record) = self.x11_windows.get(&window_key).copied() {
            self.desktop
                .set_x11_geometry(record.instance, record.xid, geometry)?;
            return Ok(record.window);
        }
        let previous_views: Vec<X11WindowKey> = self
            .x11_windows
            .keys()
            .filter(|key| {
                key.0 == window_key.0
                    && key.1 == window_key.1
                    && key.2 == window_key.2
                    && key.3 == window_key.3
                    && key.4 != window_key.4
            })
            .copied()
            .collect();
        for key in previous_views {
            if let Some(record) = self.x11_windows.remove(&key) {
                if self.desktop.window(record.window).is_some() {
                    self.desktop
                        .destroy_x11_window(record.instance, record.xid)?;
                }
            }
        }
        let instance = match self.x11_instances.get(&instance_key).copied() {
            Some(instance) => instance,
            None => {
                let instance = self.desktop.register_x11_instance(1);
                self.x11_instances.insert(instance_key, instance);
                instance
            }
        };
        let window = self.desktop.map_x11_window(
            instance,
            observation.window as u32,
            WindowRole::Toplevel,
            None,
            geometry,
            Some(format!("launch-{}", observation.launch_id)),
            Authority::TrustedHost,
        )?;
        self.x11_windows.insert(
            window_key,
            X11WindowRecord {
                instance,
                xid: observation.window as u32,
                window,
            },
        );
        Ok(window)
    }

    pub fn apply_wayland_removal(
        &mut self,
        removal: &WaylandWindowRemoval,
    ) -> Result<Option<WindowId>, DomainError> {
        let keys: Vec<WaylandWindowKey> = self
            .wayland_windows
            .keys()
            .filter(|key| {
                key.0 == removal.endpoint
                    && key.1 == removal.launch_id
                    && key.2 == removal.owner
                    && key.3 == removal.window
            })
            .copied()
            .collect();
        for key in keys {
            if let Some(record) = self.wayland_windows.remove(&key) {
                if self.desktop.window(record.window).is_some() {
                    self.desktop.destroy_surface(record.surface)?;
                }
                return Ok(Some(record.window));
            }
        }
        Ok(None)
    }

    pub fn apply_x11_removal(
        &mut self,
        removal: &X11WindowRemoval,
    ) -> Result<Option<WindowId>, DomainError> {
        let key = (
            removal.endpoint,
            removal.launch_id,
            removal.owner,
            removal.window,
            removal.view,
        );
        let Some(record) = self.x11_windows.remove(&key) else {
            return Ok(None);
        };
        if self.desktop.window(record.window).is_some() {
            self.desktop
                .destroy_x11_window(record.instance, record.xid)?;
        }
        Ok(Some(record.window))
    }

    /// Retire protocol windows whose launch or endpoint is no longer part of
    /// the supervisor-confirmed access set.
    pub fn retain_access(&mut self, access: &HostAppAccess) -> Result<(), DomainError> {
        let access_current = access.domain == self.desktop.domain()
            && access.host_generation == self.desktop.host_generation();
        let active_launches: HashSet<(EndpointRef, LaunchId, ProcessIdentity)> = if access_current {
            access
                .launches
                .iter()
                .flat_map(|launch| {
                    launch
                        .endpoints
                        .iter()
                        .map(move |endpoint| (*endpoint, launch.launch_id, launch.process))
                })
                .collect()
        } else {
            HashSet::new()
        };
        let stale_wayland_clients: Vec<(WaylandClientKey, ClientId)> = self
            .wayland_clients
            .iter()
            .filter(|(key, _)| !active_launches.contains(key))
            .map(|(key, client)| (*key, *client))
            .collect();
        for (key, client) in stale_wayland_clients {
            self.desktop.end_client(client)?;
            self.wayland_clients.remove(&key);
        }
        let stale_wayland_windows: Vec<WaylandWindowKey> = self
            .wayland_windows
            .keys()
            .filter(|(endpoint, launch, owner, _, _)| {
                !active_launches.contains(&(*endpoint, *launch, *owner))
            })
            .copied()
            .collect();
        for key in stale_wayland_windows {
            self.wayland_windows.remove(&key);
        }
        let stale_x11_instances: Vec<(X11InstanceKey, X11InstanceId)> = self
            .x11_instances
            .iter()
            .filter(|(key, _)| !active_launches.contains(key))
            .map(|(key, instance)| (*key, *instance))
            .collect();
        for (key, instance) in stale_x11_instances {
            self.desktop.destroy_x11_instance(instance)?;
            self.x11_instances.remove(&key);
        }
        let stale_x11_windows: Vec<X11WindowKey> = self
            .x11_windows
            .keys()
            .filter(|(endpoint, launch, owner, _, _)| {
                !active_launches.contains(&(*endpoint, *launch, *owner))
            })
            .copied()
            .collect();
        for key in stale_x11_windows {
            self.x11_windows.remove(&key);
        }
        Ok(())
    }

    pub fn hit_test(&self, viewer: crate::domain::Viewer, point: Point) -> Option<Hit> {
        self.desktop.hit_test(viewer, point)
    }

    pub fn pointer_move(&mut self, viewer: crate::domain::Viewer, point: Point) -> PointerResponse {
        self.desktop.pointer_move(viewer, point)
    }

    pub fn pointer_press(
        &mut self,
        viewer: crate::domain::Viewer,
        point: Point,
    ) -> PointerResponse {
        self.desktop.pointer_press(viewer, point)
    }

    pub fn pointer_release(
        &mut self,
        viewer: crate::domain::Viewer,
        point: Point,
    ) -> PointerResponse {
        self.desktop.pointer_release(viewer, point)
    }

    pub fn bind_consumer(&mut self, context: &ConsumerContext) -> Result<(), ControlError> {
        self.desktop.bind_consumer(context)
    }

    pub fn unbind_consumer(&mut self, connection: u64) {
        self.desktop.unbind_consumer(connection);
    }

    pub fn project_windows(
        &self,
        context: &ConsumerContext,
    ) -> Result<ProjectionSnapshot, ControlError> {
        self.desktop.project_windows(context)
    }

    pub fn subscribe_projection(
        &self,
        context: &ConsumerContext,
        cursor: Option<ProjectionCursor>,
    ) -> Result<ProjectionUpdate, ControlError> {
        self.desktop.subscribe_projection(context, cursor)
    }

    pub fn submit_shell_intent(
        &mut self,
        context: &ConsumerContext,
        request: &ShellRequest,
    ) -> Result<IntentReceipt, ControlError> {
        self.desktop.submit_shell_intent(context, request)
    }

    /// Entry-socket intent path: execution qualification requires a current
    /// interaction verified by the trusted input authority. The domain host
    /// never signs the model's interaction serial itself, so without an
    /// externally verified interaction no intent can execute.
    pub fn submit_shell_intent_entry(
        &mut self,
        context: &ConsumerContext,
        request: &ShellRequest,
    ) -> Result<ShellIntentAcceptance, ControlError> {
        if self.verified_interaction != Some(request.interaction) {
            return Err(ControlError::NotAuthorized);
        }
        self.desktop.accept_shell_intent(context, request)
    }

    pub fn settle_shell_intent(
        &mut self,
        context: &ConsumerContext,
        request: &ShellRequest,
        confirmed: bool,
    ) -> Result<IntentReceipt, ControlError> {
        self.desktop
            .settle_shell_intent(context, request, confirmed)
    }

    pub fn submit_window_rules(
        &mut self,
        context: &ConsumerContext,
        submission: &RuleSubmission,
    ) -> Result<RuleReceipt, ControlError> {
        self.desktop.submit_window_rules(context, submission)
    }

    pub fn read_window_rule_receipt(
        &self,
        context: &ConsumerContext,
        request_id: RuleRequestId,
    ) -> Result<RuleReceipt, ControlError> {
        self.desktop.read_window_rule_receipt(context, request_id)
    }

    #[cfg(test)]
    pub(crate) fn install_verified_interaction_for_test(&mut self, token: InteractionToken) {
        self.verified_interaction = Some(token);
    }

    pub fn issue_consumer_context(
        &mut self,
        role: ConsumerRole,
        connection: u64,
        range: ScopeRange,
    ) -> Result<ConsumerContext, DomainError> {
        let subject = self.desktop.register_subject();
        let scope = self.desktop.grant_scope(subject, range)?;
        Ok(ConsumerContext {
            role,
            login_instance: self.scope.login_instance,
            login_generation: self.scope.login_generation,
            domain: self.scope.domain,
            host_generation: self.desktop.host_generation(),
            seat: self.scope.seat,
            connection,
            subject,
            scope,
        })
    }

    pub fn desired_protocol_focus(&self) -> ProtocolFocus {
        let Some(focus) = self.desktop.keyboard_focus() else {
            return ProtocolFocus::default();
        };
        let wayland_window = self
            .wayland_windows
            .iter()
            .find_map(|(key, record)| (record.window == focus).then_some(key.3));
        let x11_window = self
            .x11_windows
            .iter()
            .find_map(|(_, record)| (record.window == focus).then_some(u64::from(record.xid)));
        ProtocolFocus {
            wayland_window,
            x11_window,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        ConsumerRole, HitTarget, IntentId, IntentStatus, LayoutIntent, PointerResponse, RuleAction,
        RuleId, RuleRevision, RuleStatus, ScopeId, ScopeRange, ShellIntent, ShellRequest,
        SubjectId, Viewer, WindowPresentation, WindowRule,
    };
    use crate::endpoint::Protocol;
    use crate::generation::LaunchId;
    use crate::host::{HostScope, ProcessIdentity};
    use crate::launch::HostAppAccess;

    fn scope() -> HostScope {
        HostScope {
            login_instance: 1,
            login_generation: 1,
            domain: 11,
            seat: 1,
            uid: 1000,
        }
    }

    fn generation() -> HostGeneration {
        HostGeneration::from_bytes([5; 16]).unwrap()
    }

    fn owner(pid: u32) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            start_time: 1,
            uid: 1000,
            supervised_instance: 1,
        }
    }

    fn observation_parts(
        launch: u8,
        endpoint: u8,
        pid: u32,
    ) -> (LaunchId, EndpointRef, ProcessIdentity) {
        (
            LaunchId::from_bytes([launch; 16]).unwrap(),
            EndpointRef::from_bytes([endpoint; 16]).unwrap(),
            owner(pid),
        )
    }

    fn wayland_observation(
        launch: u8,
        endpoint: u8,
        pid: u32,
        window: u64,
        size: (u32, u32),
    ) -> WaylandWindowObservation {
        let (launch_id, endpoint_ref, owner) = observation_parts(launch, endpoint, pid);
        WaylandWindowObservation {
            launch_id,
            endpoint: endpoint_ref,
            owner,
            window,
            view: 1,
            revision: 1,
            width: size.0,
            height: size.1,
            content_revision: 1,
            content_digest: 7,
        }
    }

    fn x11_observation(
        launch: u8,
        endpoint: u8,
        pid: u32,
        window: u64,
        size: (u32, u32),
    ) -> X11WindowObservation {
        let (launch_id, endpoint_ref, owner) = observation_parts(launch, endpoint, pid);
        X11WindowObservation {
            launch_id,
            endpoint: endpoint_ref,
            owner,
            window,
            view: 1,
            revision: 1,
            width: size.0,
            height: size.1,
            content_revision: 1,
            content_digest: 9,
            lease_token: None,
        }
    }

    fn context(
        role: ConsumerRole,
        connection: u64,
        subject: SubjectId,
        scope: ScopeId,
    ) -> ConsumerContext {
        ConsumerContext {
            role,
            login_instance: 1,
            login_generation: 1,
            domain: 11,
            host_generation: generation(),
            seat: 1,
            connection,
            subject,
            scope,
        }
    }

    #[test]
    fn both_protocol_observations_share_generation_projection_and_hit() {
        let mut runtime =
            DomainHostRuntime::new(11, generation(), &scope(), Rect::new(0, 0, 1024, 768)).unwrap();
        let wayland = runtime
            .apply_wayland_observation(&wayland_observation(1, 2, 100, 7, (80, 60)))
            .unwrap();
        let x11 = runtime
            .apply_x11_observation(&x11_observation(2, 3, 101, 10, (80, 60)))
            .unwrap();
        let subject = runtime.desktop_mut().register_subject();
        let scope_id = runtime
            .desktop_mut()
            .grant_scope(
                subject,
                ScopeRange::new().with_window(wayland).with_window(x11),
            )
            .unwrap();
        let shell = context(ConsumerRole::Shell, 41, subject, scope_id);
        runtime.bind_consumer(&shell).unwrap();

        let snapshot = runtime.project_windows(&shell).unwrap();
        assert_eq!(snapshot.windows.len(), 2);
        assert_eq!(snapshot.scene_revision, runtime.desktop().scene_revision());
        assert_eq!(
            snapshot.projection_revision,
            runtime.desktop().projection_revision()
        );
        assert_eq!(snapshot.windows[0].protocol, Protocol::Wayland);
        assert_eq!(snapshot.windows[1].protocol, Protocol::X11);
        assert_eq!(snapshot.windows[0].geometry, Rect::new(0, 0, 80, 60));
        assert_eq!(snapshot.windows[1].geometry, Rect::new(0, 0, 80, 60));

        let hit = runtime
            .hit_test(Viewer::Subject(subject), Point::new(10, 10))
            .unwrap();
        assert_eq!(hit.target, HitTarget::Window(x11));
        assert_eq!(hit.revision, snapshot.scene_revision);
        runtime
            .desktop_mut()
            .raise_window(wayland, Authority::TrustedHost)
            .unwrap();
        let hit = runtime
            .hit_test(Viewer::Subject(subject), Point::new(10, 10))
            .unwrap();
        assert_eq!(hit.target, HitTarget::Window(wayland));
        assert_eq!(
            runtime.pointer_press(Viewer::Subject(subject), Point::new(10, 10)),
            PointerResponse::Deliver {
                target: HitTarget::Window(wayland),
                window: Some(wayland),
                revision: runtime.desktop().scene_revision(),
            }
        );
        let request = ShellRequest {
            id: IntentId(1),
            expected_scene_revision: runtime.desktop().scene_revision(),
            interaction: runtime.desktop().interaction_token(1).expect("login seat"),
            intent: ShellIntent::SetLayout {
                window: wayland,
                layout: LayoutIntent::Maximize,
            },
        };
        let receipt = runtime.submit_shell_intent(&shell, &request).unwrap();
        assert_eq!(receipt.status, IntentStatus::Applied);
        let snapshot = runtime.project_windows(&shell).unwrap();
        let wayland_projection = snapshot
            .windows
            .iter()
            .find(|window| window.id == wayland)
            .unwrap();
        assert_eq!(wayland_projection.geometry, Rect::new(0, 0, 1024, 768));
        assert_eq!(
            wayland_projection.presentation,
            WindowPresentation {
                maximized: true,
                fullscreen: false,
            }
        );
    }

    #[test]
    fn losing_launch_access_retires_both_protocol_windows() {
        let mut runtime =
            DomainHostRuntime::new(11, generation(), &scope(), Rect::new(0, 0, 1024, 768)).unwrap();
        let wayland = runtime
            .apply_wayland_observation(&wayland_observation(1, 2, 100, 7, (80, 60)))
            .unwrap();
        let x11 = runtime
            .apply_x11_observation(&x11_observation(2, 3, 101, 10, (80, 60)))
            .unwrap();
        let access = HostAppAccess {
            domain: 11,
            host_generation: generation(),
            endpoints: vec![],
            launches: vec![],
        };
        runtime.retain_access(&access).unwrap();
        assert!(runtime.desktop().window(wayland).is_none());
        assert!(runtime.desktop().window(x11).is_none());
    }

    #[test]
    fn protocol_window_removals_retire_the_shared_model_window() {
        let mut runtime =
            DomainHostRuntime::new(11, generation(), &scope(), Rect::new(0, 0, 1024, 768)).unwrap();
        let wayland_observation = wayland_observation(1, 2, 100, 7, (80, 60));
        let wayland = runtime
            .apply_wayland_observation(&wayland_observation)
            .unwrap();
        let x11_observation = x11_observation(2, 3, 101, 10, (80, 60));
        let x11 = runtime.apply_x11_observation(&x11_observation).unwrap();
        let revision = runtime.desktop().scene_revision();

        let wayland_removed = runtime
            .apply_wayland_removal(&WaylandWindowRemoval {
                launch_id: wayland_observation.launch_id,
                endpoint: wayland_observation.endpoint,
                owner: wayland_observation.owner,
                window: wayland_observation.window,
            })
            .unwrap();
        assert_eq!(wayland_removed, Some(wayland));
        assert!(runtime.desktop().window(wayland).is_none());
        assert!(runtime.desktop().scene_revision() > revision);

        let x11_removed = runtime
            .apply_x11_removal(&X11WindowRemoval {
                launch_id: x11_observation.launch_id,
                endpoint: x11_observation.endpoint,
                owner: x11_observation.owner,
                window: x11_observation.window,
                view: x11_observation.view,
            })
            .unwrap();
        assert_eq!(x11_removed, Some(x11));
        assert!(runtime.desktop().window(x11).is_none());
    }

    #[test]
    fn x11_view_replacement_reuses_one_instance_and_retires_the_old_view() {
        let mut runtime =
            DomainHostRuntime::new(11, generation(), &scope(), Rect::new(0, 0, 1024, 768)).unwrap();
        let first = x11_observation(1, 2, 100, 10, (80, 60));
        let first_window = runtime.apply_x11_observation(&first).unwrap();
        let mut second = first;
        second.view = 2;
        second.width = 200;
        let second_window = runtime.apply_x11_observation(&second).unwrap();
        assert_ne!(first_window, second_window);
        assert!(runtime.desktop().window(first_window).is_none());
        assert_eq!(
            runtime.desktop().window(second_window).unwrap().geometry,
            Rect::new(0, 0, 200, 60)
        );
    }

    #[test]
    fn runtime_rule_entry_applies_real_presentation_and_restore() {
        let mut runtime =
            DomainHostRuntime::new(11, generation(), &scope(), Rect::new(0, 0, 1024, 768)).unwrap();
        let window = runtime
            .apply_wayland_observation(&wayland_observation(1, 2, 100, 7, (80, 60)))
            .unwrap();
        let subject = runtime.desktop_mut().register_subject();
        let scope_id = runtime
            .desktop_mut()
            .grant_scope(subject, ScopeRange::new().with_window(window))
            .unwrap();
        let settings = context(ConsumerRole::Settings, 42, subject, scope_id);
        runtime.bind_consumer(&settings).unwrap();
        let submission = RuleSubmission {
            request_id: RuleRequestId(1),
            revision: RuleRevision(1),
            rules: vec![
                WindowRule {
                    id: RuleId(1),
                    target: window,
                    action: RuleAction::Maximize,
                },
                WindowRule {
                    id: RuleId(2),
                    target: window,
                    action: RuleAction::Extension {
                        extension: "window.shadow".into(),
                    },
                },
            ],
        };
        let receipt = runtime.submit_window_rules(&settings, &submission).unwrap();
        assert_eq!(receipt.items[0].status, RuleStatus::Applied);
        assert_eq!(
            receipt.items[1].status,
            RuleStatus::Rejected(crate::domain::RejectReason::ExtensionNotApproved)
        );
        let shell = context(ConsumerRole::Shell, 43, subject, scope_id);
        runtime.bind_consumer(&shell).unwrap();
        let snapshot = runtime.project_windows(&shell).unwrap();
        assert_eq!(snapshot.windows[0].geometry, Rect::new(0, 0, 1024, 768));
    }

    #[test]
    fn both_protocol_projection_follows_workspace_metadata_and_interaction_tokens() {
        let mut runtime =
            DomainHostRuntime::new(11, generation(), &scope(), Rect::new(0, 0, 1024, 768)).unwrap();
        let wayland = runtime
            .apply_wayland_observation(&wayland_observation(1, 2, 100, 7, (80, 60)))
            .unwrap();
        let x11 = runtime
            .apply_x11_observation(&x11_observation(2, 3, 101, 10, (80, 60)))
            .unwrap();
        let active = runtime.desktop().active_workspace();
        runtime
            .desktop_mut()
            .rename_workspace(active, Some("Main".into()), Authority::TrustedHost)
            .unwrap();
        assert_eq!(
            runtime.desktop_mut().set_workspace_scope(
                active,
                crate::domain::WorkspaceScope::PerScreen { output: 1 },
                Authority::TrustedHost,
            ),
            Err(DomainError::UnprovenWorkspaceScope)
        );
        let subject = runtime.desktop_mut().register_subject();
        let scope_id = runtime
            .desktop_mut()
            .grant_scope(subject, ScopeRange::new().with_workspace(active))
            .unwrap();
        let shell = context(ConsumerRole::Shell, 44, subject, scope_id);
        runtime.bind_consumer(&shell).unwrap();

        let snapshot = runtime.project_windows(&shell).unwrap();
        assert_eq!(snapshot.workspaces.len(), 1);
        assert_eq!(snapshot.workspaces[0].name.as_deref(), Some("Main"));
        assert_eq!(snapshot.workspaces[0].order, 0);
        assert_eq!(
            snapshot.workspaces[0].scope,
            crate::domain::WorkspaceScope::Global
        );
        assert_eq!(snapshot.workspaces[0].window_count, Some(2));
        assert_eq!(snapshot.windows.len(), 2);

        let stale_token = runtime.desktop().interaction_token(1).expect("login seat");
        let x11_request = ShellRequest {
            id: IntentId(1),
            expected_scene_revision: runtime.desktop().scene_revision(),
            interaction: stale_token,
            intent: ShellIntent::ActivateWindow { window: x11 },
        };
        let receipt = runtime.submit_shell_intent(&shell, &x11_request).unwrap();
        assert_eq!(receipt.status, IntentStatus::Applied);
        assert_eq!(runtime.desktop().keyboard_focus(), Some(x11));
        let hit = runtime
            .hit_test(Viewer::Subject(subject), Point::new(10, 10))
            .unwrap();
        assert_eq!(hit.target, HitTarget::Window(x11));

        let stale_request = ShellRequest {
            id: IntentId(2),
            expected_scene_revision: runtime.desktop().scene_revision(),
            interaction: stale_token,
            intent: ShellIntent::ActivateWindow { window: wayland },
        };
        let rejected = runtime.submit_shell_intent(&shell, &stale_request).unwrap();
        assert_eq!(
            rejected.status,
            IntentStatus::Rejected(crate::domain::RejectReason::StaleInteraction)
        );
        assert_eq!(runtime.desktop().keyboard_focus(), Some(x11));

        let wayland_request = ShellRequest {
            id: IntentId(3),
            expected_scene_revision: runtime.desktop().scene_revision(),
            interaction: runtime.desktop().interaction_token(1).expect("login seat"),
            intent: ShellIntent::ActivateWindow { window: wayland },
        };
        let receipt = runtime
            .submit_shell_intent(&shell, &wayland_request)
            .unwrap();
        assert_eq!(receipt.status, IntentStatus::Applied);
        assert_eq!(runtime.desktop().keyboard_focus(), Some(wayland));
        let snapshot = runtime.project_windows(&shell).unwrap();
        let wayland_projection = snapshot
            .windows
            .iter()
            .find(|window| window.id == wayland)
            .unwrap();
        let x11_projection = snapshot
            .windows
            .iter()
            .find(|window| window.id == x11)
            .unwrap();
        assert!(wayland_projection.focused);
        assert!(!x11_projection.focused);
        let hit = runtime
            .hit_test(Viewer::Subject(subject), Point::new(10, 10))
            .unwrap();
        assert_eq!(hit.target, HitTarget::Window(wayland));
    }
}
