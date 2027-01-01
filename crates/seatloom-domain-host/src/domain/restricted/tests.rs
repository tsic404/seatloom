use super::*;
use crate::domain::{
    Authority, BufferInfo, DomainDesktop, DomainError, HitTarget, InteractionToken,
    PointerResponse, ScopeRange, Viewer, WindowId, WindowRole, WorkspaceId, WorkspaceScope,
};
use crate::generation::HostGeneration;
use crate::geometry::{Point, Rect};

fn generation() -> HostGeneration {
    HostGeneration::from_bytes([5u8; 16]).unwrap()
}

fn desktop() -> DomainDesktop {
    DomainDesktop::new(11, generation())
}

fn wayland_window(desktop: &mut DomainDesktop, app_id: &str, geometry: Rect) -> WindowId {
    let client = desktop.admit_wayland_client();
    let surface = desktop.create_surface(client).unwrap();
    let window = desktop
        .create_window(
            surface,
            WindowRole::Toplevel,
            None,
            Some(app_id.to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(window).unwrap();
    desktop
        .attach_buffer(
            surface,
            Some(BufferInfo {
                width: geometry.width as u32,
                height: geometry.height as u32,
            }),
        )
        .unwrap();
    desktop.commit_surface(surface).unwrap();
    desktop
        .place_window(window, geometry, Authority::TrustedHost)
        .unwrap();
    window
}

fn wayland_parent_and_popup(
    desktop: &mut DomainDesktop,
    parent_geometry: Rect,
    popup_geometry: Rect,
) -> (WindowId, WindowId) {
    let client = desktop.admit_wayland_client();
    let parent_surface = desktop.create_surface(client).unwrap();
    let parent = desktop
        .create_window(
            parent_surface,
            WindowRole::Toplevel,
            None,
            Some("parent".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(parent).unwrap();
    desktop
        .attach_buffer(
            parent_surface,
            Some(BufferInfo {
                width: parent_geometry.width as u32,
                height: parent_geometry.height as u32,
            }),
        )
        .unwrap();
    desktop.commit_surface(parent_surface).unwrap();
    desktop
        .place_window(parent, parent_geometry, Authority::TrustedHost)
        .unwrap();

    let popup_surface = desktop.create_surface(client).unwrap();
    let popup = desktop
        .create_window(
            popup_surface,
            WindowRole::Popup,
            Some(parent),
            Some("popup".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(popup).unwrap();
    desktop
        .attach_buffer(
            popup_surface,
            Some(BufferInfo {
                width: popup_geometry.width as u32,
                height: popup_geometry.height as u32,
            }),
        )
        .unwrap();
    desktop.commit_surface(popup_surface).unwrap();
    desktop
        .place_window(popup, popup_geometry, Authority::TrustedHost)
        .unwrap();
    (parent, popup)
}

fn x11_window(desktop: &mut DomainDesktop, xid: u32, geometry: Rect) -> WindowId {
    let instance = desktop.register_x11_instance(1);
    desktop
        .map_x11_window(
            instance,
            xid,
            WindowRole::Toplevel,
            None,
            geometry,
            Some("xapp".to_string()),
            Authority::TrustedHost,
        )
        .unwrap()
}

fn context(
    desktop: &DomainDesktop,
    role: ConsumerRole,
    connection: u64,
    subject: SubjectId,
    scope: ScopeId,
) -> ConsumerContext {
    ConsumerContext {
        role,
        login_instance: 1,
        login_generation: 1,
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        seat: 1,
        connection,
        subject,
        scope,
    }
}

fn ready(desktop: &mut DomainDesktop) {
    desktop.configure_consumer_login(1, 1, 1);
}

fn shell_request(desktop: &DomainDesktop, id: u64, intent: ShellIntent) -> ShellRequest {
    ShellRequest {
        id: IntentId(id),
        expected_scene_revision: desktop.scene_revision(),
        interaction: desktop.interaction_token(1).expect("test login seat"),
        intent,
    }
}

#[test]
fn projection_is_scoped_ordered_and_reports_both_protocols() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "editor", Rect::new(0, 0, 50, 50));
    let second = x11_window(&mut desktop, 10, Rect::new(10, 10, 50, 50));
    let second_workspace = desktop.create_workspace();
    let hidden = wayland_window(&mut desktop, "hidden", Rect::new(0, 0, 20, 20));
    desktop
        .assign_window_workspace(hidden, second_workspace, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let first_scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new().with_workspace(desktop.active_workspace()),
        )
        .unwrap();
    let second_scope = desktop
        .grant_scope(subject, ScopeRange::new().with_workspace(second_workspace))
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, first_scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.domain, desktop.domain());
    assert_eq!(snapshot.host_generation, desktop.host_generation());
    assert_eq!(snapshot.active_workspace, desktop.active_workspace());
    assert_eq!(snapshot.workspaces.len(), 1);
    assert!(snapshot.workspaces[0].active);
    assert_eq!(snapshot.workspaces[0].window_count, Some(2));
    assert_eq!(snapshot.windows.len(), 2);
    assert_eq!(snapshot.windows[0].id, first);
    assert_eq!(snapshot.windows[0].protocol, Protocol::Wayland);
    assert_eq!(snapshot.windows[1].id, second);
    assert_eq!(snapshot.windows[1].protocol, Protocol::X11);
    assert!(snapshot
        .windows
        .iter()
        .all(|window| window.visible && window.interactive));
    assert!(snapshot.windows.iter().all(|window| !window.focused));
    assert!(snapshot
        .windows
        .iter()
        .all(|window| window.app_id.is_some()));

    let other = context(&desktop, ConsumerRole::Shell, 2, subject, second_scope);
    desktop.bind_consumer(&other).unwrap();
    let hidden_snapshot = desktop.project_windows(&other).unwrap();
    assert_eq!(hidden_snapshot.workspaces.len(), 1);
    assert_eq!(hidden_snapshot.workspaces[0].id, second_workspace);
    assert_eq!(hidden_snapshot.windows.len(), 1);
    assert_eq!(hidden_snapshot.windows[0].id, hidden);
    assert!(!hidden_snapshot.windows[0].visible);
    assert!(!hidden_snapshot.windows[0].interactive);

    let current = desktop.project_windows(&ctx).unwrap();
    let cursor = ProjectionCursor {
        connection: 1,
        role: ConsumerRole::Shell,
        revision: current.projection_revision,
    };
    assert_eq!(
        desktop.subscribe_projection(&ctx, Some(cursor)).unwrap(),
        ProjectionUpdate::Unchanged {
            revision: current.projection_revision,
        }
    );
    let stale_cursor = ProjectionCursor {
        revision: current.projection_revision.saturating_sub(1),
        ..cursor
    };
    assert!(matches!(
        desktop
            .subscribe_projection(&ctx, Some(stale_cursor))
            .unwrap(),
        ProjectionUpdate::Snapshot(_)
    ));
    let other_connection = ProjectionCursor {
        connection: 2,
        ..cursor
    };
    assert!(matches!(
        desktop
            .subscribe_projection(&ctx, Some(other_connection))
            .unwrap(),
        ProjectionUpdate::Snapshot(_)
    ));
    let wrong_role = ProjectionCursor {
        role: ConsumerRole::Settings,
        ..cursor
    };
    assert!(matches!(
        desktop
            .subscribe_projection(&ctx, Some(wrong_role))
            .unwrap(),
        ProjectionUpdate::Snapshot(_)
    ));
}

#[test]
fn shell_activation_workspace_and_layout_intents_apply_with_receipts() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = x11_window(&mut desktop, 10, Rect::new(10, 10, 50, 50));
    let second_workspace = desktop.create_workspace();
    let third_workspace = desktop.create_workspace();
    let hidden = wayland_window(&mut desktop, "hidden", Rect::new(0, 0, 20, 20));
    desktop
        .assign_window_workspace(hidden, third_workspace, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_workspace(desktop.active_workspace())
                .with_workspace(second_workspace),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let request = shell_request(&desktop, 1, ShellIntent::ActivateWindow { window: second });
    let receipt = desktop.submit_shell_intent(&ctx, &request).unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(receipt.target, ControlTarget::Window(second));
    assert_eq!(receipt.domain, desktop.domain());
    assert_eq!(receipt.host_generation, desktop.host_generation());
    assert_eq!(desktop.keyboard_focus(), Some(second));
    let revision_after_activation = desktop.scene_revision();
    assert_eq!(receipt.scene_revision, revision_after_activation);

    let replay = desktop.submit_shell_intent(&ctx, &request).unwrap();
    assert_eq!(replay, receipt);
    assert_eq!(desktop.scene_revision(), revision_after_activation);
    let conflicting = ShellRequest {
        intent: ShellIntent::ActivateWindow { window: first },
        ..request.clone()
    };
    assert_eq!(
        desktop.submit_shell_intent(&ctx, &conflicting),
        Err(ControlError::Conflict)
    );
    assert_eq!(desktop.keyboard_focus(), Some(second));

    let stale = ShellRequest {
        id: IntentId(2),
        expected_scene_revision: SceneRevision(revision_after_activation.0 - 1),
        interaction: desktop.interaction_token(1).expect("test login seat"),
        intent: ShellIntent::ActivateWindow { window: first },
    };
    let receipt = desktop.submit_shell_intent(&ctx, &stale).unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::StaleRevision)
    );
    assert_eq!(desktop.keyboard_focus(), Some(second));
    assert_eq!(desktop.scene_revision(), revision_after_activation);

    let out_of_scope = shell_request(&desktop, 3, ShellIntent::ActivateWindow { window: hidden });
    let receipt = desktop.submit_shell_intent(&ctx, &out_of_scope).unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::OutOfScope)
    );
    assert_eq!(desktop.keyboard_focus(), Some(second));
    assert_eq!(desktop.scene_revision(), revision_after_activation);

    let unknown = WindowId {
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        serial: 9999,
    };
    let receipt = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 4, ShellIntent::ActivateWindow { window: unknown }),
        )
        .unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::UnknownTarget)
    );
    let foreign = WindowId {
        domain: 99,
        host_generation: desktop.host_generation(),
        serial: 1,
    };
    assert_eq!(
        desktop.submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 5, ShellIntent::ActivateWindow { window: foreign }),
        ),
        Err(ControlError::WrongDomain)
    );
    let stale_generation = WindowId {
        domain: desktop.domain(),
        host_generation: HostGeneration::from_bytes([6u8; 16]).unwrap(),
        serial: 1,
    };
    assert_eq!(
        desktop.submit_shell_intent(
            &ctx,
            &shell_request(
                &desktop,
                6,
                ShellIntent::ActivateWindow {
                    window: stale_generation,
                },
            ),
        ),
        Err(ControlError::StaleGeneration)
    );
    assert_eq!(desktop.keyboard_focus(), Some(second));
    assert_eq!(desktop.scene_revision(), revision_after_activation);

    let switch = shell_request(
        &desktop,
        7,
        ShellIntent::SwitchWorkspace {
            workspace: second_workspace,
        },
    );
    let receipt = desktop.submit_shell_intent(&ctx, &switch).unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(receipt.target, ControlTarget::Workspace(second_workspace));
    assert_eq!(desktop.active_workspace(), second_workspace);
    assert_eq!(desktop.keyboard_focus(), None);

    let out_of_scope_switch = shell_request(
        &desktop,
        8,
        ShellIntent::SwitchWorkspace {
            workspace: third_workspace,
        },
    );
    let receipt = desktop
        .submit_shell_intent(&ctx, &out_of_scope_switch)
        .unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::OutOfScope)
    );
    assert_eq!(desktop.active_workspace(), second_workspace);
    let unknown_workspace = WorkspaceId {
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        serial: 9999,
    };
    let receipt = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(
                &desktop,
                9,
                ShellIntent::SwitchWorkspace {
                    workspace: unknown_workspace,
                },
            ),
        )
        .unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::UnknownWorkspace)
    );

    let move_intent = shell_request(
        &desktop,
        10,
        ShellIntent::SetLayout {
            window: first,
            layout: LayoutIntent::MoveToWorkspace(second_workspace),
        },
    );
    let receipt = desktop.submit_shell_intent(&ctx, &move_intent).unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(desktop.window(first).unwrap().workspace, second_workspace);

    let out_of_scope_move = shell_request(
        &desktop,
        11,
        ShellIntent::SetLayout {
            window: first,
            layout: LayoutIntent::MoveToWorkspace(third_workspace),
        },
    );
    let receipt = desktop
        .submit_shell_intent(&ctx, &out_of_scope_move)
        .unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::OutOfScope)
    );
    assert_eq!(desktop.window(first).unwrap().workspace, second_workspace);

    let maximize = shell_request(
        &desktop,
        12,
        ShellIntent::SetLayout {
            window: second,
            layout: LayoutIntent::Maximize,
        },
    );
    desktop.submit_shell_intent(&ctx, &maximize).unwrap();
    assert_eq!(
        desktop.window(second).unwrap().presentation,
        WindowPresentation {
            maximized: true,
            fullscreen: false,
        }
    );
    let fullscreen = shell_request(
        &desktop,
        13,
        ShellIntent::SetLayout {
            window: second,
            layout: LayoutIntent::Fullscreen,
        },
    );
    desktop.submit_shell_intent(&ctx, &fullscreen).unwrap();
    assert_eq!(
        desktop.window(second).unwrap().presentation,
        WindowPresentation {
            maximized: false,
            fullscreen: true,
        }
    );
    let restore = shell_request(
        &desktop,
        14,
        ShellIntent::SetLayout {
            window: second,
            layout: LayoutIntent::Restore,
        },
    );
    desktop.submit_shell_intent(&ctx, &restore).unwrap();
    assert_eq!(
        desktop.window(second).unwrap().presentation,
        WindowPresentation::default()
    );
    let unknown_layout = shell_request(
        &desktop,
        15,
        ShellIntent::SetLayout {
            window: unknown,
            layout: LayoutIntent::Restore,
        },
    );
    let receipt = desktop.submit_shell_intent(&ctx, &unknown_layout).unwrap();
    assert_eq!(
        receipt.status,
        IntentStatus::Rejected(RejectReason::UnknownTarget)
    );

    let settings = context(&desktop, ConsumerRole::Settings, 1, subject, scope);
    assert_eq!(
        desktop.submit_shell_intent(&settings, &restore),
        Err(ControlError::NotAuthorized)
    );
}

#[test]
fn consumer_context_rejects_wrong_domain_generation_subject_and_scope() {
    let mut desktop = desktop();
    let window = wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let other_subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(window))
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let mut wrong_domain = ctx;
    wrong_domain.domain = 99;
    assert_eq!(
        desktop.project_windows(&wrong_domain),
        Err(ControlError::WrongDomain)
    );
    let mut wrong_generation = ctx;
    wrong_generation.host_generation = HostGeneration::from_bytes([6u8; 16]).unwrap();
    assert_eq!(
        desktop.project_windows(&wrong_generation),
        Err(ControlError::StaleGeneration)
    );
    let mut unknown_subject = ctx;
    unknown_subject.subject = SubjectId {
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        serial: 9999,
    };
    assert_eq!(
        desktop.project_windows(&unknown_subject),
        Err(ControlError::NotAuthorized)
    );
    let mut other_subjects_scope = ctx;
    other_subjects_scope.subject = other_subject;
    assert_eq!(
        desktop.project_windows(&other_subjects_scope),
        Err(ControlError::ScopeNotCurrent)
    );
    let mut unknown_scope = ctx;
    unknown_scope.scope = ScopeId {
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        serial: 9999,
    };
    assert_eq!(
        desktop.project_windows(&unknown_scope),
        Err(ControlError::ScopeNotCurrent)
    );
}

#[test]
fn scope_updates_change_projection_only_and_revocation_blocks_requests() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = x11_window(&mut desktop, 10, Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(first))
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();
    let state_before = desktop.system_state();
    let scene_before = desktop.scene_revision();
    let projection_before = desktop.projection_revision();

    assert_eq!(desktop.project_windows(&ctx).unwrap().windows[0].id, first);
    desktop
        .update_scope(scope, ScopeRange::new().with_window(second))
        .unwrap();
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.windows.len(), 1);
    assert_eq!(snapshot.windows[0].id, second);
    assert!(desktop.projection_revision() > projection_before);
    assert_eq!(desktop.system_state(), state_before);
    assert_eq!(desktop.scene_revision(), scene_before);

    desktop.revoke_scope(scope).unwrap();
    assert_eq!(
        desktop.project_windows(&ctx),
        Err(ControlError::ScopeNotCurrent)
    );
    assert_eq!(
        desktop.submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 1, ShellIntent::ActivateWindow { window: second }),
        ),
        Err(ControlError::ScopeNotCurrent)
    );
    assert_eq!(desktop.system_state(), state_before);
    assert_eq!(desktop.scene_revision(), scene_before);

    let renewed = desktop
        .grant_scope(subject, ScopeRange::new().with_window(first))
        .unwrap();
    let renewed_ctx = context(&desktop, ConsumerRole::Shell, 1, subject, renewed);
    desktop.bind_consumer(&renewed_ctx).unwrap();
    assert_eq!(
        desktop.project_windows(&renewed_ctx).unwrap().windows[0].id,
        first
    );
    assert_eq!(desktop.system_state(), state_before);
}

#[test]
fn workspace_projection_switch_and_hit_agree_across_protocols() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "wayland", Rect::new(0, 0, 50, 50));
    let second_workspace = desktop.create_workspace();
    let second = x11_window(&mut desktop, 10, Rect::new(0, 0, 50, 50));
    desktop
        .assign_window_workspace(second, second_workspace, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_workspace(desktop.active_workspace())
                .with_workspace(second_workspace),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.windows.len(), 2);
    assert_eq!(snapshot.windows[0].id, first);
    assert!(snapshot.windows[0].visible);
    assert_eq!(snapshot.windows[1].id, second);
    assert!(!snapshot.windows[1].visible);
    assert_eq!(
        desktop
            .hit_test(Viewer::TrustedHost, Point::new(10, 10))
            .unwrap()
            .target,
        HitTarget::Window(first)
    );

    let switch = shell_request(
        &desktop,
        1,
        ShellIntent::SwitchWorkspace {
            workspace: second_workspace,
        },
    );
    let receipt = desktop.submit_shell_intent(&ctx, &switch).unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert!(!snapshot.windows[0].visible);
    assert!(!snapshot.windows[0].interactive);
    assert!(snapshot.windows[1].visible);
    assert!(snapshot.windows[1].interactive);
    assert_eq!(
        desktop
            .hit_test(Viewer::TrustedHost, Point::new(10, 10))
            .unwrap()
            .target,
        HitTarget::Window(second)
    );

    let activate = shell_request(&desktop, 2, ShellIntent::ActivateWindow { window: second });
    desktop.submit_shell_intent(&ctx, &activate).unwrap();
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert!(snapshot.windows[1].focused);
    assert_eq!(desktop.keyboard_target(), Some(second));
    let activate_first = shell_request(
        &desktop,
        3,
        ShellIntent::SwitchWorkspace {
            workspace: desktop.workspaces()[0].id,
        },
    );
    desktop.submit_shell_intent(&ctx, &activate_first).unwrap();
    let activate_first_window =
        shell_request(&desktop, 4, ShellIntent::ActivateWindow { window: first });
    desktop
        .submit_shell_intent(&ctx, &activate_first_window)
        .unwrap();
    assert_eq!(desktop.keyboard_target(), Some(first));
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.windows[0].id, first);
    assert!(snapshot.windows[0].focused);
}

fn rule_request(revision: u64, id: u64, rules: Vec<WindowRule>) -> RuleSubmission {
    RuleSubmission {
        request_id: RuleRequestId(id),
        revision: RuleRevision(revision),
        rules,
    }
}

fn rule(id: u64, target: WindowId, action: RuleAction) -> WindowRule {
    WindowRule {
        id: RuleId(id),
        target,
        action,
    }
}

#[test]
fn window_rules_apply_per_item_and_read_back_with_scope() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = x11_window(&mut desktop, 10, Rect::new(0, 0, 50, 50));
    let second_workspace = desktop.create_workspace();
    let third_workspace = desktop.create_workspace();
    let hidden = wayland_window(&mut desktop, "hidden", Rect::new(0, 0, 20, 20));
    desktop
        .assign_window_workspace(hidden, third_workspace, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_window(first)
                .with_window(second)
                .with_workspace(second_workspace),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Settings, 2, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();
    desktop.approve_extension("window.shadow");
    let unknown_window = WindowId {
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        serial: 9999,
    };
    let unknown_workspace = WorkspaceId {
        domain: desktop.domain(),
        host_generation: desktop.host_generation(),
        serial: 9999,
    };

    let submission = rule_request(
        1,
        10,
        vec![
            rule(
                1,
                first,
                RuleAction::AssignWorkspace {
                    workspace: second_workspace,
                },
            ),
            rule(
                2,
                second,
                RuleAction::Place {
                    geometry: Rect::new(5, 5, 40, 40),
                },
            ),
            rule(3, first, RuleAction::Maximize),
            rule(
                4,
                first,
                RuleAction::Place {
                    geometry: Rect::new(1, 1, 10, 10),
                },
            ),
            rule(
                5,
                second,
                RuleAction::Place {
                    geometry: Rect::new(0, 0, 0, 0),
                },
            ),
            rule(
                6,
                hidden,
                RuleAction::AssignWorkspace {
                    workspace: second_workspace,
                },
            ),
            rule(
                7,
                second,
                RuleAction::AssignWorkspace {
                    workspace: unknown_workspace,
                },
            ),
            rule(
                8,
                first,
                RuleAction::Extension {
                    extension: "window.shadow".to_string(),
                },
            ),
            rule(
                9,
                second,
                RuleAction::Extension {
                    extension: "window.blur".to_string(),
                },
            ),
            rule(10, unknown_window, RuleAction::Restore),
            rule(
                11,
                second,
                RuleAction::AssignWorkspace {
                    workspace: second_workspace,
                },
            ),
        ],
    );
    let receipt = desktop.submit_window_rules(&ctx, &submission).unwrap();
    assert_eq!(receipt.request_id, RuleRequestId(10));
    assert_eq!(receipt.revision, RuleRevision(1));
    assert_eq!(receipt.scope, scope);
    assert_eq!(receipt.domain, desktop.domain());
    assert_eq!(receipt.host_generation, desktop.host_generation());
    assert_eq!(receipt.scene_revision, desktop.scene_revision());
    let statuses: Vec<RuleStatus> = receipt.items.iter().map(|item| item.status).collect();
    assert_eq!(
        statuses,
        vec![
            RuleStatus::Applied,
            RuleStatus::Applied,
            RuleStatus::Applied,
            RuleStatus::Degraded(RuleDegrade::PlacementStoredForRestore),
            RuleStatus::Rejected(RejectReason::InvalidGeometry),
            RuleStatus::Rejected(RejectReason::OutOfScope),
            RuleStatus::Rejected(RejectReason::UnknownWorkspace),
            RuleStatus::Rejected(RejectReason::ExtensionUnsupported),
            RuleStatus::Rejected(RejectReason::ExtensionNotApproved),
            RuleStatus::Rejected(RejectReason::UnknownTarget),
            RuleStatus::Applied,
        ]
    );
    assert_eq!(desktop.window(first).unwrap().workspace, second_workspace);
    assert_eq!(
        desktop.window(first).unwrap().geometry,
        Rect::new(0, 0, 1024, 768)
    );
    assert_eq!(
        desktop.window(first).unwrap().presentation,
        WindowPresentation {
            maximized: true,
            fullscreen: false,
        }
    );
    assert_eq!(desktop.window(second).unwrap().workspace, second_workspace);
    assert_eq!(
        desktop.window(second).unwrap().geometry,
        Rect::new(5, 5, 40, 40)
    );
    assert_eq!(desktop.window(hidden).unwrap().workspace, third_workspace);
    assert_eq!(
        desktop.window(hidden).unwrap().geometry,
        Rect::new(0, 0, 20, 20)
    );
    assert_eq!(
        receipt.scene_revision,
        desktop.system_state().scene_revision
    );

    assert_eq!(
        desktop
            .read_window_rule_receipt(&ctx, RuleRequestId(10))
            .unwrap(),
        receipt
    );
    let other_connection = context(&desktop, ConsumerRole::Settings, 3, subject, scope);
    desktop.bind_consumer(&other_connection).unwrap();
    assert_eq!(
        desktop.read_window_rule_receipt(&other_connection, RuleRequestId(10)),
        Err(ControlError::UnknownRequest)
    );
    let other_scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(first))
        .unwrap();
    let other_scope_ctx = context(&desktop, ConsumerRole::Settings, 2, subject, other_scope);
    assert_eq!(
        desktop.read_window_rule_receipt(&other_scope_ctx, RuleRequestId(10)),
        Err(ControlError::NotAuthorized)
    );
    let shell = context(&desktop, ConsumerRole::Shell, 2, subject, scope);
    assert_eq!(
        desktop.read_window_rule_receipt(&shell, RuleRequestId(10)),
        Err(ControlError::NotAuthorized)
    );

    let revision_after = desktop.scene_revision();
    let replay = desktop.submit_window_rules(&ctx, &submission).unwrap();
    assert_eq!(replay, receipt);
    assert_eq!(desktop.scene_revision(), revision_after);
    let mut conflicting = submission.clone();
    conflicting.rules.truncate(1);
    assert_eq!(
        desktop.submit_window_rules(&ctx, &conflicting),
        Err(ControlError::Conflict)
    );
    let same_revision = rule_request(1, 11, vec![rule(1, first, RuleAction::Restore)]);
    assert_eq!(
        desktop.submit_window_rules(&ctx, &same_revision),
        Err(ControlError::Conflict)
    );
    let older_revision = rule_request(0, 12, vec![rule(1, first, RuleAction::Restore)]);
    assert_eq!(
        desktop.submit_window_rules(&ctx, &older_revision),
        Err(ControlError::StaleRevision)
    );

    let restore = rule_request(2, 13, vec![rule(1, first, RuleAction::Restore)]);
    let receipt = desktop.submit_window_rules(&ctx, &restore).unwrap();
    assert_eq!(receipt.items[0].status, RuleStatus::Applied);
    assert_eq!(
        desktop.window(first).unwrap().presentation,
        WindowPresentation::default()
    );
    assert_eq!(
        desktop.window(first).unwrap().geometry,
        Rect::new(1, 1, 10, 10)
    );

    let duplicate = rule_request(
        3,
        14,
        vec![
            rule(1, first, RuleAction::Restore),
            rule(1, second, RuleAction::Restore),
        ],
    );
    let before = desktop.scene_revision();
    assert_eq!(
        desktop.submit_window_rules(&ctx, &duplicate),
        Err(ControlError::InvalidRequest)
    );
    assert_eq!(desktop.scene_revision(), before);
    let valid_after_duplicate = rule_request(3, 15, vec![rule(1, first, RuleAction::Fullscreen)]);
    let receipt = desktop
        .submit_window_rules(&ctx, &valid_after_duplicate)
        .unwrap();
    assert_eq!(receipt.items[0].status, RuleStatus::Applied);
    assert_eq!(
        desktop.window(first).unwrap().presentation,
        WindowPresentation {
            maximized: false,
            fullscreen: true,
        }
    );

    let foreign = rule_request(
        4,
        16,
        vec![rule(
            1,
            WindowId {
                domain: 99,
                host_generation: desktop.host_generation(),
                serial: 1,
            },
            RuleAction::Restore,
        )],
    );
    assert_eq!(
        desktop.submit_window_rules(&ctx, &foreign),
        Err(ControlError::WrongDomain)
    );
    let stale_generation = rule_request(
        4,
        17,
        vec![rule(
            1,
            WindowId {
                domain: desktop.domain(),
                host_generation: HostGeneration::from_bytes([6u8; 16]).unwrap(),
                serial: 1,
            },
            RuleAction::Restore,
        )],
    );
    assert_eq!(
        desktop.submit_window_rules(&ctx, &stale_generation),
        Err(ControlError::StaleGeneration)
    );
    let shell_submission = rule_request(4, 18, vec![rule(1, first, RuleAction::Restore)]);
    assert_eq!(
        desktop.submit_window_rules(&shell, &shell_submission),
        Err(ControlError::NotAuthorized)
    );
}

#[test]
fn global_control_paths_reject_without_side_effects() {
    let mut desktop = desktop();
    let window = wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(window))
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();
    let state_before = desktop.system_state();
    let scene_before = desktop.scene_revision();

    assert_eq!(
        desktop.submit_global_write(&ctx, GlobalControlTarget::DomainWindow(window)),
        Err(ControlError::NotAuthorized)
    );
    let foreign = WindowId {
        domain: 99,
        host_generation: desktop.host_generation(),
        serial: 1,
    };
    assert_eq!(
        desktop.submit_global_write(&ctx, GlobalControlTarget::DomainWindow(foreign)),
        Err(ControlError::WrongDomain)
    );
    let stale = WindowId {
        domain: desktop.domain(),
        host_generation: HostGeneration::from_bytes([6u8; 16]).unwrap(),
        serial: 1,
    };
    assert_eq!(
        desktop.submit_global_write(&ctx, GlobalControlTarget::DomainWindow(stale)),
        Err(ControlError::StaleGeneration)
    );
    assert_eq!(
        desktop.submit_global_write(&ctx, GlobalControlTarget::SystemTrusted(1)),
        Err(ControlError::SystemTargetRejected)
    );
    assert_eq!(
        desktop.submit_global_write(&ctx, GlobalControlTarget::PhysicalMode(2)),
        Err(ControlError::PhysicalModeRejected)
    );
    assert_eq!(desktop.system_state(), state_before);
    assert_eq!(desktop.scene_revision(), scene_before);

    desktop.revoke_scope(scope).unwrap();
    assert_eq!(
        desktop.submit_global_write(&ctx, GlobalControlTarget::PhysicalMode(2)),
        Err(ControlError::ScopeNotCurrent)
    );
}

#[test]
fn projection_skips_unmapped_windows_and_keeps_parent_only_when_scoped() {
    let mut desktop = desktop();
    let client = desktop.admit_wayland_client();
    let parent_surface = desktop.create_surface(client).unwrap();
    let parent = desktop
        .create_window(
            parent_surface,
            WindowRole::Toplevel,
            None,
            Some("parent".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(parent).unwrap();
    desktop
        .attach_buffer(
            parent_surface,
            Some(BufferInfo {
                width: 60,
                height: 60,
            }),
        )
        .unwrap();
    desktop.commit_surface(parent_surface).unwrap();
    let popup_surface = desktop.create_surface(client).unwrap();
    let popup = desktop
        .create_window(
            popup_surface,
            WindowRole::Popup,
            Some(parent),
            None,
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(popup).unwrap();
    desktop
        .attach_buffer(
            popup_surface,
            Some(BufferInfo {
                width: 20,
                height: 20,
            }),
        )
        .unwrap();
    desktop.commit_surface(popup_surface).unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new().with_workspace(desktop.active_workspace()),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.windows.len(), 2);
    let popup_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == popup)
        .unwrap();
    assert_eq!(popup_projection.parent, Some(parent));

    let only_parent = desktop
        .grant_scope(subject, ScopeRange::new().with_window(parent))
        .unwrap();
    let parent_ctx = context(&desktop, ConsumerRole::Shell, 2, subject, only_parent);
    desktop.bind_consumer(&parent_ctx).unwrap();
    let snapshot = desktop.project_windows(&parent_ctx).unwrap();
    assert_eq!(snapshot.windows.len(), 1);
    assert_eq!(snapshot.windows[0].id, parent);
    assert_eq!(snapshot.windows[0].parent, None);

    desktop.attach_buffer(popup_surface, None).unwrap();
    desktop.commit_surface(popup_surface).unwrap();
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.windows.len(), 1);
    assert_eq!(snapshot.windows[0].id, parent);
}

#[test]
fn rejected_shell_and_rule_targets_leave_other_domain_state_alone() {
    let mut desktop = desktop();
    let window = wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let other_workspace = desktop.create_workspace();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_window(window)
                .with_workspace(other_workspace),
        )
        .unwrap();
    let shell = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    let settings = context(&desktop, ConsumerRole::Settings, 2, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&shell).unwrap();
    desktop.bind_consumer(&settings).unwrap();

    let submission = rule_request(
        1,
        1,
        vec![rule(
            1,
            window,
            RuleAction::AssignWorkspace {
                workspace: other_workspace,
            },
        )],
    );
    let receipt = desktop.submit_window_rules(&settings, &submission).unwrap();
    assert_eq!(receipt.items[0].status, RuleStatus::Applied);
    assert_eq!(desktop.window(window).unwrap().workspace, other_workspace);

    let before = desktop.system_state();
    let hidden = desktop.submit_shell_intent(
        &shell,
        &ShellRequest {
            id: IntentId(9),
            expected_scene_revision: SceneRevision(desktop.scene_revision().0 - 1),
            interaction: desktop.interaction_token(1).expect("test login seat"),
            intent: ShellIntent::ActivateWindow { window },
        },
    );
    assert_eq!(
        hidden.unwrap().status,
        IntentStatus::Rejected(RejectReason::StaleRevision)
    );
    assert_eq!(desktop.system_state(), before);
    assert_eq!(desktop.window(window).unwrap().workspace, other_workspace);
}

#[test]
fn consumer_binding_requires_live_login_seat_connection_and_role() {
    let mut desktop = desktop();
    let window = wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(window))
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    assert_eq!(
        desktop.project_windows(&ctx),
        Err(ControlError::NotAuthorized)
    );
    desktop.bind_consumer(&ctx).unwrap();
    assert!(desktop.project_windows(&ctx).is_ok());

    for mutate in [
        (|candidate: &mut ConsumerContext| candidate.login_instance = 2)
            as fn(&mut ConsumerContext),
        |candidate: &mut ConsumerContext| candidate.login_generation = 2,
        |candidate: &mut ConsumerContext| candidate.seat = 2,
        |candidate: &mut ConsumerContext| candidate.connection = 2,
    ] {
        let mut wrong = ctx;
        mutate(&mut wrong);
        assert_eq!(
            desktop.project_windows(&wrong),
            Err(ControlError::NotAuthorized)
        );
    }

    let settings = context(&desktop, ConsumerRole::Settings, 2, subject, scope);
    desktop.bind_consumer(&settings).unwrap();
    assert_eq!(
        desktop.project_windows(&settings),
        Err(ControlError::NotAuthorized)
    );
    let shell_on_settings_connection = context(&desktop, ConsumerRole::Shell, 2, subject, scope);
    assert_eq!(
        desktop.project_windows(&shell_on_settings_connection),
        Err(ControlError::NotAuthorized)
    );
}

#[test]
fn rebinding_a_connection_discards_old_receipts_and_cursors() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = wayland_window(&mut desktop, "two", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let first_scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(first))
        .unwrap();
    let second_scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(second))
        .unwrap();
    ready(&mut desktop);
    let settings = context(&desktop, ConsumerRole::Settings, 3, subject, first_scope);
    desktop.bind_consumer(&settings).unwrap();
    let submission = rule_request(1, 20, vec![rule(1, first, RuleAction::Maximize)]);
    let receipt = desktop.submit_window_rules(&settings, &submission).unwrap();
    assert_eq!(receipt.items[0].status, RuleStatus::Applied);
    assert_eq!(
        desktop
            .read_window_rule_receipt(&settings, RuleRequestId(20))
            .unwrap(),
        receipt
    );

    let rebound = context(&desktop, ConsumerRole::Settings, 3, subject, second_scope);
    desktop.bind_consumer(&rebound).unwrap();
    assert_eq!(
        desktop.read_window_rule_receipt(&settings, RuleRequestId(20)),
        Err(ControlError::NotAuthorized)
    );
    assert_eq!(
        desktop.read_window_rule_receipt(&rebound, RuleRequestId(20)),
        Err(ControlError::UnknownRequest)
    );

    let shell = context(&desktop, ConsumerRole::Shell, 1, subject, first_scope);
    desktop.bind_consumer(&shell).unwrap();
    let snapshot = desktop.project_windows(&shell).unwrap();
    let cursor = ProjectionCursor {
        connection: shell.connection,
        role: shell.role,
        revision: snapshot.projection_revision,
    };
    assert_eq!(
        desktop.subscribe_projection(&shell, Some(cursor)).unwrap(),
        ProjectionUpdate::Unchanged {
            revision: snapshot.projection_revision,
        }
    );
    desktop
        .bind_consumer(&context(
            &desktop,
            ConsumerRole::Shell,
            1,
            subject,
            second_scope,
        ))
        .unwrap();
    let rebound_shell = context(&desktop, ConsumerRole::Shell, 1, subject, second_scope);
    assert_eq!(
        desktop.project_windows(&shell),
        Err(ControlError::NotAuthorized)
    );
    assert!(matches!(
        desktop
            .subscribe_projection(&rebound_shell, Some(cursor))
            .unwrap(),
        ProjectionUpdate::Snapshot(_)
    ));

    desktop.configure_consumer_login(1, 2, 1);
    assert_eq!(
        desktop.project_windows(&rebound_shell),
        Err(ControlError::NotAuthorized)
    );
    let next_login_shell = ConsumerContext {
        login_generation: 2,
        ..rebound_shell
    };
    desktop.bind_consumer(&next_login_shell).unwrap();
    let snapshot = desktop.project_windows(&next_login_shell).unwrap();
    assert!(matches!(
        desktop
            .subscribe_projection(&next_login_shell, Some(cursor))
            .unwrap(),
        ProjectionUpdate::Snapshot(ref refreshed)
            if refreshed.projection_revision == snapshot.projection_revision
    ));
}

#[test]
fn pointer_target_change_advances_the_subscription_cursor_revision() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = wayland_window(&mut desktop, "two", Rect::new(100, 100, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new().with_window(first).with_window(second),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();
    let snapshot = desktop.project_windows(&ctx).unwrap();
    let cursor = ProjectionCursor {
        connection: ctx.connection,
        role: ctx.role,
        revision: snapshot.projection_revision,
    };

    desktop.pointer_move(Viewer::Subject(subject), Point::new(10, 10));
    let snapshot = desktop.project_windows(&ctx).unwrap();
    let first_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == first)
        .unwrap();
    assert!(first_projection.pointer_focused);
    assert!(snapshot.projection_revision > cursor.revision);
    assert!(matches!(
        desktop.subscribe_projection(&ctx, Some(cursor)).unwrap(),
        ProjectionUpdate::Snapshot(_)
    ));
    let cursor = ProjectionCursor {
        connection: ctx.connection,
        role: ctx.role,
        revision: snapshot.projection_revision,
    };
    assert_eq!(
        desktop.pointer_move(Viewer::Subject(subject), Point::new(20, 20)),
        PointerResponse::Deliver {
            target: HitTarget::Window(first),
            window: Some(first),
            revision: desktop.scene_revision(),
        }
    );
    assert_eq!(
        desktop.subscribe_projection(&ctx, Some(cursor)).unwrap(),
        ProjectionUpdate::Unchanged {
            revision: snapshot.projection_revision,
        }
    );
    desktop.pointer_move(Viewer::Subject(subject), Point::new(110, 110));
    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert!(
        snapshot
            .windows
            .iter()
            .find(|window| window.id == second)
            .unwrap()
            .pointer_focused
    );
    assert!(
        !snapshot
            .windows
            .iter()
            .find(|window| window.id == first)
            .unwrap()
            .pointer_focused
    );
    assert!(matches!(
        desktop.subscribe_projection(&ctx, Some(cursor)).unwrap(),
        ProjectionUpdate::Snapshot(_)
    ));
}

#[test]
fn moving_a_window_tree_rejects_when_any_child_is_out_of_scope() {
    let mut desktop = desktop();
    let (parent, popup) = wayland_parent_and_popup(
        &mut desktop,
        Rect::new(0, 0, 100, 100),
        Rect::new(10, 10, 30, 30),
    );
    let target_workspace = desktop.create_workspace();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_window(parent)
                .with_workspace(target_workspace),
        )
        .unwrap();
    ready(&mut desktop);
    let shell = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    let settings = context(&desktop, ConsumerRole::Settings, 2, subject, scope);
    desktop.bind_consumer(&shell).unwrap();
    desktop.bind_consumer(&settings).unwrap();
    let before_state = desktop.system_state();
    let before_revision = desktop.scene_revision();

    let shell_receipt = desktop
        .submit_shell_intent(
            &shell,
            &shell_request(
                &desktop,
                1,
                ShellIntent::SetLayout {
                    window: parent,
                    layout: LayoutIntent::MoveToWorkspace(target_workspace),
                },
            ),
        )
        .unwrap();
    assert_eq!(
        shell_receipt.status,
        IntentStatus::Rejected(RejectReason::OutOfScope)
    );
    assert_eq!(
        desktop.window(parent).unwrap().workspace,
        desktop.active_workspace()
    );
    assert_eq!(
        desktop.window(popup).unwrap().workspace,
        desktop.active_workspace()
    );
    assert_eq!(desktop.scene_revision(), before_revision);
    assert_eq!(desktop.system_state(), before_state);

    let receipt = desktop
        .submit_window_rules(
            &settings,
            &rule_request(
                1,
                1,
                vec![rule(
                    1,
                    parent,
                    RuleAction::AssignWorkspace {
                        workspace: target_workspace,
                    },
                )],
            ),
        )
        .unwrap();
    assert_eq!(
        receipt.items[0].status,
        RuleStatus::Rejected(RejectReason::OutOfScope)
    );
    assert_eq!(
        desktop.window(parent).unwrap().workspace,
        desktop.active_workspace()
    );
    assert_eq!(
        desktop.window(popup).unwrap().workspace,
        desktop.active_workspace()
    );
    assert_eq!(desktop.scene_revision(), before_revision);
    assert_eq!(desktop.system_state(), before_state);
}

#[test]
fn presentation_changes_effective_geometry_hit_and_restores_stored_placement() {
    let mut desktop = desktop();
    let window = wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new().with_workspace(desktop.active_workspace()),
        )
        .unwrap();
    ready(&mut desktop);
    let shell = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    let settings = context(&desktop, ConsumerRole::Settings, 2, subject, scope);
    desktop.bind_consumer(&shell).unwrap();
    desktop.bind_consumer(&settings).unwrap();

    assert!(desktop
        .hit_test(Viewer::Subject(subject), Point::new(200, 200))
        .is_none());
    let receipt = desktop
        .submit_shell_intent(
            &shell,
            &shell_request(
                &desktop,
                1,
                ShellIntent::SetLayout {
                    window,
                    layout: LayoutIntent::Maximize,
                },
            ),
        )
        .unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(receipt.scene_revision, desktop.scene_revision());
    assert_eq!(
        desktop.window(window).unwrap().geometry,
        Rect::new(0, 0, 1024, 768)
    );
    assert_eq!(
        desktop
            .hit_test(Viewer::Subject(subject), Point::new(200, 200))
            .unwrap()
            .target,
        HitTarget::Window(window)
    );
    let snapshot = desktop.project_windows(&shell).unwrap();
    assert_eq!(snapshot.windows[0].geometry, Rect::new(0, 0, 1024, 768));

    let receipt = desktop
        .submit_window_rules(
            &settings,
            &rule_request(
                1,
                1,
                vec![rule(
                    1,
                    window,
                    RuleAction::Place {
                        geometry: Rect::new(5, 5, 40, 40),
                    },
                )],
            ),
        )
        .unwrap();
    assert_eq!(
        receipt.items[0].status,
        RuleStatus::Degraded(RuleDegrade::PlacementStoredForRestore)
    );
    assert_eq!(
        desktop.window(window).unwrap().geometry,
        Rect::new(0, 0, 1024, 768)
    );
    assert_eq!(
        desktop
            .hit_test(Viewer::Subject(subject), Point::new(200, 200))
            .unwrap()
            .target,
        HitTarget::Window(window)
    );

    let receipt = desktop
        .submit_shell_intent(
            &shell,
            &shell_request(
                &desktop,
                2,
                ShellIntent::SetLayout {
                    window,
                    layout: LayoutIntent::Fullscreen,
                },
            ),
        )
        .unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(
        desktop.window(window).unwrap().geometry,
        Rect::new(0, 0, 1024, 768)
    );

    let receipt = desktop
        .submit_shell_intent(
            &shell,
            &shell_request(
                &desktop,
                3,
                ShellIntent::SetLayout {
                    window,
                    layout: LayoutIntent::Restore,
                },
            ),
        )
        .unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(
        desktop.window(window).unwrap().geometry,
        Rect::new(5, 5, 40, 40)
    );
    assert!(desktop
        .hit_test(Viewer::Subject(subject), Point::new(200, 200))
        .is_none());
    assert_eq!(
        desktop
            .hit_test(Viewer::Subject(subject), Point::new(10, 10))
            .unwrap()
            .target,
        HitTarget::Window(window)
    );
    let snapshot = desktop.project_windows(&shell).unwrap();
    assert_eq!(snapshot.windows[0].geometry, Rect::new(5, 5, 40, 40));
}

#[test]
fn workspace_projection_publishes_metadata_and_omits_unknown_window_count() {
    let mut desktop = desktop();
    let active = desktop.active_workspace();
    desktop
        .rename_workspace(active, Some("Main".to_string()), Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.set_workspace_scope(
            active,
            WorkspaceScope::PerScreen { output: 1 },
            Authority::TrustedHost,
        ),
        Err(DomainError::UnprovenWorkspaceScope)
    );
    let other = desktop.create_workspace();
    desktop
        .rename_workspace(other, Some("Web".to_string()), Authority::TrustedHost)
        .unwrap();
    let empty = desktop.create_workspace();
    let first = wayland_window(&mut desktop, "editor", Rect::new(0, 0, 50, 50));
    let second = x11_window(&mut desktop, 10, Rect::new(10, 10, 50, 50));
    desktop
        .assign_window_workspace(second, other, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_workspace(active)
                .with_workspace(other)
                .with_workspace(empty),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let snapshot = desktop.project_windows(&ctx).unwrap();
    assert_eq!(snapshot.workspaces.len(), 3);
    assert_eq!(snapshot.workspaces[0].id, active);
    assert_eq!(snapshot.workspaces[0].name.as_deref(), Some("Main"));
    assert_eq!(snapshot.workspaces[0].order, 0);
    assert_eq!(snapshot.workspaces[0].scope, WorkspaceScope::Global);
    assert!(snapshot.workspaces[0].active);
    assert_eq!(snapshot.workspaces[0].window_count, Some(1));
    assert_eq!(snapshot.workspaces[1].id, other);
    assert_eq!(snapshot.workspaces[1].name.as_deref(), Some("Web"));
    assert_eq!(snapshot.workspaces[1].order, 1);
    assert_eq!(snapshot.workspaces[1].scope, WorkspaceScope::Global);
    assert!(!snapshot.workspaces[1].active);
    assert_eq!(snapshot.workspaces[1].window_count, Some(1));
    assert_eq!(snapshot.workspaces[2].id, empty);
    assert_eq!(snapshot.workspaces[2].window_count, Some(0));
    let first_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == first)
        .unwrap();
    assert!(first_projection.visible && first_projection.activatable);
    let second_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == second)
        .unwrap();
    assert!(!second_projection.visible && !second_projection.activatable);

    let partial_scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(second))
        .unwrap();
    let partial_ctx = context(&desktop, ConsumerRole::Shell, 2, subject, partial_scope);
    desktop.bind_consumer(&partial_ctx).unwrap();
    let partial = desktop.project_windows(&partial_ctx).unwrap();
    assert_eq!(partial.workspaces.len(), 1);
    assert_eq!(partial.workspaces[0].id, other);
    assert_eq!(partial.workspaces[0].window_count, None);
    let value = serde_json::to_value(&partial).unwrap();
    assert!(value["workspaces"][0].get("window_count").is_none());
    assert_eq!(value["workspaces"][0]["name"], "Web");
}

#[test]
fn shell_activation_requires_current_interaction_and_focusable_target() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "first", Rect::new(0, 0, 50, 50));
    let hidden = wayland_window(&mut desktop, "hidden", Rect::new(60, 0, 50, 50));
    let minimized = wayland_window(&mut desktop, "min", Rect::new(120, 0, 50, 50));
    let paused = wayland_window(&mut desktop, "paused", Rect::new(180, 0, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new().with_workspace(desktop.active_workspace()),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let activation = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 1, ShellIntent::ActivateWindow { window: first }),
        )
        .unwrap();
    assert_eq!(activation.status, IntentStatus::Applied);
    assert_eq!(desktop.keyboard_focus(), Some(first));
    let stale_token = desktop.interaction_token(1).unwrap();
    desktop
        .set_accepts_input(first, false, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.keyboard_target(), None);
    let stale = ShellRequest {
        id: IntentId(2),
        expected_scene_revision: desktop.scene_revision(),
        interaction: stale_token,
        intent: ShellIntent::ActivateWindow { window: first },
    };
    let rejected = desktop.submit_shell_intent(&ctx, &stale).unwrap();
    assert_eq!(
        rejected.status,
        IntentStatus::Rejected(RejectReason::StaleInteraction)
    );
    assert_eq!(desktop.keyboard_focus(), None);

    desktop
        .set_accepts_input(first, true, Authority::TrustedHost)
        .unwrap();
    let foreign = ShellRequest {
        id: IntentId(3),
        expected_scene_revision: desktop.scene_revision(),
        interaction: InteractionToken {
            seat: 2,
            serial: desktop.interaction_serial(),
        },
        intent: ShellIntent::ActivateWindow { window: first },
    };
    let rejected = desktop.submit_shell_intent(&ctx, &foreign).unwrap();
    assert_eq!(
        rejected.status,
        IntentStatus::Rejected(RejectReason::ForeignSeat)
    );
    assert_eq!(desktop.keyboard_focus(), None);

    desktop
        .set_session_locked(true, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    let locked = ShellRequest {
        id: IntentId(4),
        expected_scene_revision: desktop.scene_revision(),
        interaction: desktop.interaction_token(1).unwrap(),
        intent: ShellIntent::ActivateWindow { window: first },
    };
    let before_locked_scene = desktop.scene_revision();
    let rejected = desktop.submit_shell_intent(&ctx, &locked).unwrap();
    assert_eq!(
        rejected.status,
        IntentStatus::Rejected(RejectReason::Locked)
    );
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.scene_revision(), before_locked_scene);
    desktop
        .set_session_locked(false, Authority::TrustedHost)
        .unwrap();

    desktop
        .set_window_hidden(hidden, true, Authority::TrustedHost)
        .unwrap();
    let rejected = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 5, ShellIntent::ActivateWindow { window: hidden }),
        )
        .unwrap();
    assert_eq!(
        rejected.status,
        IntentStatus::Rejected(RejectReason::WindowNotVisible)
    );
    assert_eq!(desktop.keyboard_focus(), None);

    desktop
        .set_accepts_input(first, false, Authority::TrustedHost)
        .unwrap();
    let rejected = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 6, ShellIntent::ActivateWindow { window: first }),
        )
        .unwrap();
    assert_eq!(
        rejected.status,
        IntentStatus::Rejected(RejectReason::WindowNotFocusable)
    );
    desktop
        .set_accepts_input(first, true, Authority::TrustedHost)
        .unwrap();

    desktop
        .set_window_minimized(minimized, true, Authority::TrustedHost)
        .unwrap();
    let minimized_activation = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(
                &desktop,
                7,
                ShellIntent::ActivateWindow { window: minimized },
            ),
        )
        .unwrap();
    assert_eq!(minimized_activation.status, IntentStatus::Applied);
    assert_eq!(desktop.keyboard_focus(), Some(minimized));
    assert!(!desktop.window(minimized).unwrap().minimized);

    desktop
        .set_window_paused(paused, true, Authority::TrustedHost)
        .unwrap();
    let paused_activation = desktop
        .submit_shell_intent(
            &ctx,
            &shell_request(&desktop, 8, ShellIntent::ActivateWindow { window: paused }),
        )
        .unwrap();
    assert_eq!(paused_activation.status, IntentStatus::Applied);
    assert_eq!(desktop.keyboard_focus(), Some(paused));
    assert!(desktop.window(paused).unwrap().paused);
}

#[test]
fn replayed_shell_receipt_cannot_restore_newer_focus_or_workspace() {
    let mut desktop = desktop();
    let original_active = desktop.active_workspace();
    let second_workspace = desktop.create_workspace();
    let first = wayland_window(&mut desktop, "first", Rect::new(0, 0, 50, 50));
    let second = wayland_window(&mut desktop, "second", Rect::new(60, 0, 50, 50));
    desktop
        .assign_window_workspace(second, second_workspace, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_workspace(original_active)
                .with_workspace(second_workspace),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let switch_old = shell_request(
        &desktop,
        1,
        ShellIntent::SwitchWorkspace {
            workspace: second_workspace,
        },
    );
    let old_receipt = desktop.submit_shell_intent(&ctx, &switch_old).unwrap();
    assert_eq!(old_receipt.status, IntentStatus::Applied);
    assert_eq!(desktop.active_workspace(), second_workspace);
    let switch_back = shell_request(
        &desktop,
        2,
        ShellIntent::SwitchWorkspace {
            workspace: original_active,
        },
    );
    desktop.submit_shell_intent(&ctx, &switch_back).unwrap();
    assert_eq!(desktop.active_workspace(), original_active);
    let scene_before_replay = desktop.scene_revision();
    let replay = desktop.submit_shell_intent(&ctx, &switch_old).unwrap();
    assert_eq!(replay, old_receipt);
    assert_eq!(desktop.active_workspace(), original_active);
    assert_eq!(desktop.scene_revision(), scene_before_replay);

    let activate_old = shell_request(&desktop, 3, ShellIntent::ActivateWindow { window: first });
    let activation_receipt = desktop.submit_shell_intent(&ctx, &activate_old).unwrap();
    assert_eq!(activation_receipt.status, IntentStatus::Applied);
    assert_eq!(desktop.keyboard_focus(), Some(first));
    let switch_new = shell_request(
        &desktop,
        4,
        ShellIntent::SwitchWorkspace {
            workspace: second_workspace,
        },
    );
    desktop.submit_shell_intent(&ctx, &switch_new).unwrap();
    assert_eq!(desktop.active_workspace(), second_workspace);
    assert_eq!(desktop.keyboard_focus(), None);
    let scene_before_activation_replay = desktop.scene_revision();
    let replay_activation = desktop.submit_shell_intent(&ctx, &activate_old).unwrap();
    assert_eq!(replay_activation, activation_receipt);
    assert_eq!(desktop.active_workspace(), second_workspace);
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.scene_revision(), scene_before_activation_replay);

    let mut stale_new = shell_request(&desktop, 5, ShellIntent::ActivateWindow { window: first });
    stale_new.expected_scene_revision = activate_old.expected_scene_revision;
    let rejected = desktop.submit_shell_intent(&ctx, &stale_new).unwrap();
    assert_eq!(
        rejected.status,
        IntentStatus::Rejected(RejectReason::StaleRevision)
    );
    assert_eq!(desktop.active_workspace(), second_workspace);
    assert_eq!(desktop.keyboard_focus(), None);
}

#[test]
fn shell_receipt_replay_requires_same_interaction_and_current_read_rights() {
    let mut desktop = desktop();
    let first = wayland_window(&mut desktop, "first", Rect::new(0, 0, 50, 50));
    let second = wayland_window(&mut desktop, "second", Rect::new(60, 0, 50, 50));
    let subject = desktop.register_subject();
    let wide_scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_workspace(desktop.active_workspace())
                .with_window(first)
                .with_window(second),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, wide_scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();

    let request = shell_request(&desktop, 1, ShellIntent::ActivateWindow { window: first });
    let receipt = desktop.submit_shell_intent(&ctx, &request).unwrap();
    assert_eq!(receipt.status, IntentStatus::Applied);
    assert_eq!(desktop.keyboard_focus(), Some(first));
    let scene = desktop.scene_revision();

    let mut changed_interaction = request.clone();
    changed_interaction.interaction.serial = request.interaction.serial.wrapping_add(1);
    assert_eq!(
        desktop.submit_shell_intent(&ctx, &changed_interaction),
        Err(ControlError::Conflict)
    );
    assert_eq!(desktop.scene_revision(), scene);

    let mut changed_seat = request.clone();
    changed_seat.interaction.seat += 1;
    assert_eq!(
        desktop.submit_shell_intent(&ctx, &changed_seat),
        Err(ControlError::Conflict)
    );
    assert_eq!(desktop.scene_revision(), scene);

    assert_eq!(
        desktop.submit_shell_intent(&ctx, &request).unwrap(),
        receipt
    );
    assert_eq!(desktop.scene_revision(), scene);

    desktop
        .update_scope(wide_scope, ScopeRange::new().with_window(second))
        .unwrap();
    assert_eq!(
        desktop.submit_shell_intent(&ctx, &request),
        Err(ControlError::OutOfScope)
    );
    assert_eq!(desktop.scene_revision(), scene);
}

#[test]
fn shell_projection_separates_window_presence_states() {
    let mut desktop = desktop();
    let hidden = wayland_window(&mut desktop, "hidden", Rect::new(0, 0, 50, 50));
    let minimized = wayland_window(&mut desktop, "min", Rect::new(60, 0, 50, 50));
    let occluded = wayland_window(&mut desktop, "occluded", Rect::new(120, 0, 50, 50));
    let paused = wayland_window(&mut desktop, "paused", Rect::new(180, 0, 50, 50));
    let visible = wayland_window(&mut desktop, "visible", Rect::new(240, 0, 50, 50));
    desktop
        .set_window_hidden(hidden, true, Authority::TrustedHost)
        .unwrap();
    desktop
        .set_window_minimized(minimized, true, Authority::TrustedHost)
        .unwrap();
    desktop
        .set_window_occluded(occluded, true, Authority::TrustedHost)
        .unwrap();
    desktop
        .set_window_paused(paused, true, Authority::TrustedHost)
        .unwrap();
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new().with_workspace(desktop.active_workspace()),
        )
        .unwrap();
    let ctx = context(&desktop, ConsumerRole::Shell, 1, subject, scope);
    ready(&mut desktop);
    desktop.bind_consumer(&ctx).unwrap();
    let snapshot = desktop.project_windows(&ctx).unwrap();

    let hidden_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == hidden)
        .unwrap();
    assert!(hidden_projection.hidden);
    assert!(!hidden_projection.minimized);
    assert!(!hidden_projection.visible);
    assert!(!hidden_projection.interactive);
    assert!(!hidden_projection.capturable);
    assert!(!hidden_projection.activatable);
    let minimized_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == minimized)
        .unwrap();
    assert!(minimized_projection.minimized && !minimized_projection.hidden);
    assert!(!minimized_projection.visible && !minimized_projection.interactive);
    assert!(!minimized_projection.capturable && minimized_projection.activatable);
    let occluded_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == occluded)
        .unwrap();
    assert!(occluded_projection.occluded && !occluded_projection.paused);
    assert!(!occluded_projection.visible && !occluded_projection.interactive);
    assert!(!occluded_projection.capturable && occluded_projection.activatable);
    let paused_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == paused)
        .unwrap();
    assert!(paused_projection.paused && !paused_projection.occluded);
    assert!(paused_projection.visible && !paused_projection.interactive);
    assert!(!paused_projection.capturable && paused_projection.activatable);
    let visible_projection = snapshot
        .windows
        .iter()
        .find(|window| window.id == visible)
        .unwrap();
    assert!(
        !visible_projection.hidden
            && !visible_projection.minimized
            && !visible_projection.occluded
            && !visible_projection.paused
    );
    assert!(
        visible_projection.visible
            && visible_projection.interactive
            && visible_projection.capturable
            && visible_projection.activatable
    );
}
