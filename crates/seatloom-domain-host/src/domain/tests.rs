use super::*;

fn generation() -> HostGeneration {
    HostGeneration::from_bytes([9u8; 16]).unwrap()
}

fn desktop() -> DomainDesktop {
    DomainDesktop::new(7, generation())
}

struct WaylandWindow {
    client: ClientId,
    surface: SurfaceId,
    window: WindowId,
}

fn map_wayland_window(desktop: &mut DomainDesktop, app_id: &str, geometry: Rect) -> WaylandWindow {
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
    WaylandWindow {
        client,
        surface,
        window,
    }
}

fn map_x11_window(
    desktop: &mut DomainDesktop,
    instance: X11InstanceId,
    xid: u32,
    geometry: Rect,
) -> WindowId {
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

#[test]
fn wayland_and_x11_windows_share_one_workspace_stack_and_focus() {
    let mut desktop = desktop();
    let wayland = map_wayland_window(&mut desktop, "editor", Rect::new(0, 0, 100, 100));
    let instance = desktop.register_x11_instance(1);
    let x11 = map_x11_window(&mut desktop, instance, 10, Rect::new(20, 20, 100, 100));

    assert_eq!(
        desktop.window(wayland.window).unwrap().workspace,
        desktop.active_workspace()
    );
    assert_eq!(
        desktop.window(x11).unwrap().workspace,
        desktop.active_workspace()
    );
    assert_eq!(desktop.stacking_order(), vec![wayland.window, x11]);

    desktop
        .set_keyboard_focus(Some(x11), Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_target(), Some(x11));

    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(25, 25))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(x11));
    let press = desktop.pointer_press(Viewer::TrustedHost, Point::new(25, 25));
    assert_eq!(
        press,
        PointerResponse::Deliver {
            target: HitTarget::Window(x11),
            window: Some(x11),
            revision: desktop.scene_revision(),
        }
    );
    assert_eq!(desktop.keyboard_target(), Some(x11));

    desktop
        .raise_window(wayland.window, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.stacking_order(), vec![x11, wayland.window]);
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(25, 25))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(wayland.window));
}

#[test]
fn stacking_orders_by_layer_and_applications_cannot_use_system_layers() {
    let mut desktop = desktop();
    let normal = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 100, 100));
    let shell_client = desktop.admit_wayland_client();
    let shell_surface = desktop.create_surface(shell_client).unwrap();
    let panel = desktop
        .create_window(
            shell_surface,
            WindowRole::Panel,
            None,
            None,
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(panel).unwrap();
    desktop
        .attach_buffer(
            shell_surface,
            Some(BufferInfo {
                width: 100,
                height: 20,
            }),
        )
        .unwrap();
    desktop.commit_surface(shell_surface).unwrap();
    desktop
        .place_window(panel, Rect::new(0, 0, 100, 20), Authority::TrustedHost)
        .unwrap();

    assert_eq!(desktop.stacking_order(), vec![normal.window, panel]);
    desktop
        .raise_window(normal.window, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.stacking_order(), vec![normal.window, panel]);
    assert_eq!(
        desktop.raise_window(panel, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_layer(normal.window, Layer::Overlay, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_layer(normal.window, Layer::Normal, Authority::Application),
        Ok(())
    );
    desktop
        .set_layer(panel, Layer::Secure, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.window(panel).unwrap().layer, Layer::Secure);
}

#[test]
fn workspace_switch_changes_visible_stack_and_clears_hidden_focus() {
    let mut desktop = desktop();
    let first = desktop.active_workspace();
    let second = desktop.create_workspace();
    let on_first = map_wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let on_second = map_wayland_window(&mut desktop, "two", Rect::new(0, 0, 50, 50));
    desktop
        .assign_window_workspace(on_second.window, second, Authority::TrustedHost)
        .unwrap();
    desktop
        .set_keyboard_focus(Some(on_first.window), Authority::TrustedHost)
        .unwrap();

    assert_eq!(desktop.stacking_order(), vec![on_first.window]);
    assert!(desktop
        .hit_test(Viewer::TrustedHost, Point::new(1, 1))
        .is_some());

    desktop
        .set_active_workspace(second, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.active_workspace(), second);
    assert_eq!(desktop.keyboard_target(), None);
    assert_eq!(desktop.stacking_order(), vec![on_second.window]);
    assert_eq!(
        desktop
            .hit_test(Viewer::TrustedHost, Point::new(1, 1))
            .unwrap()
            .target,
        HitTarget::Window(on_second.window)
    );
    assert_eq!(
        desktop.set_active_workspace(first, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_keyboard_focus(Some(on_first.window), Authority::TrustedHost),
        Err(DomainError::WindowNotVisible(on_first.window))
    );
    assert_eq!(
        desktop.assign_window_workspace(on_first.window, second, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.assign_window_workspace(on_first.window, second, Authority::TrustedHost),
        Ok(())
    );
    assert_eq!(desktop.window(on_first.window).unwrap().workspace, second);
}

#[test]
fn hit_testing_uses_input_region_and_ignores_render_masks_and_transparency() {
    let mut desktop = desktop();
    let lower = map_wayland_window(&mut desktop, "lower", Rect::new(0, 0, 100, 100));
    let upper = map_wayland_window(&mut desktop, "upper", Rect::new(0, 0, 100, 100));
    desktop
        .set_render_mask(
            upper.window,
            Region::from_rect(Rect::new(0, 0, 100, 100)),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop
        .set_opaque_region(upper.surface, Some(Region::new()))
        .unwrap();
    desktop.commit_surface(upper.surface).unwrap();

    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(50, 50))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(upper.window));

    let mut hole = Region::from_rect(Rect::new(0, 0, 100, 100));
    hole.subtract(Rect::new(40, 40, 20, 20));
    desktop.set_input_region(upper.surface, Some(hole)).unwrap();
    desktop.commit_surface(upper.surface).unwrap();
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(50, 50))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(lower.window));
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(10, 10))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(upper.window));

    desktop
        .set_render_mask(upper.window, Region::new(), Authority::TrustedHost)
        .unwrap();
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(10, 10))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(upper.window));
    assert_eq!(
        desktop.set_render_mask(upper.window, Region::new(), Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert!(desktop.render_mask(upper.window).is_some());
}

#[test]
fn trusted_blocker_and_grab_do_not_pass_through() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 100, 100));
    desktop
        .set_trusted_blocker(
            Some(TrustedBlocker {
                id: 1,
                rect: Rect::new(10, 10, 20, 20),
            }),
            Authority::TrustedHost,
        )
        .unwrap();
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(15, 15))
        .unwrap();
    assert_eq!(hit.target, HitTarget::TrustedBlocker);
    assert_eq!(
        desktop.pointer_press(Viewer::TrustedHost, Point::new(15, 15)),
        PointerResponse::Deliver {
            target: HitTarget::TrustedBlocker,
            window: None,
            revision: desktop.scene_revision(),
        }
    );
    assert_eq!(desktop.keyboard_target(), None);

    desktop
        .set_trusted_blocker(None, Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(window.window), Authority::TrustedHost)
        .unwrap();
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(500, 500))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(window.window));
    assert_eq!(
        desktop.set_grab(Some(window.window), Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    desktop.set_grab(None, Authority::TrustedHost).unwrap();
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(500, 500)),
        None
    );
}

#[test]
fn scene_revision_change_cancels_an_unfinished_press_sequence() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 100, 100));
    let press = desktop.pointer_press(Viewer::TrustedHost, Point::new(10, 10));
    assert_eq!(
        press,
        PointerResponse::Deliver {
            target: HitTarget::Window(window.window),
            window: Some(window.window),
            revision: desktop.scene_revision(),
        }
    );
    assert_eq!(
        desktop.pointer_move(Viewer::TrustedHost, Point::new(50, 50)),
        PointerResponse::Deliver {
            target: HitTarget::Window(window.window),
            window: Some(window.window),
            revision: desktop.scene_revision(),
        }
    );

    desktop
        .place_window(
            window.window,
            Rect::new(0, 0, 120, 120),
            Authority::TrustedHost,
        )
        .unwrap();
    assert_eq!(
        desktop.pointer_move(Viewer::TrustedHost, Point::new(50, 50)),
        PointerResponse::Cancelled {
            reason: CancelReason::SceneRevisionChanged,
        }
    );
    assert_eq!(
        desktop.pointer_release(Viewer::TrustedHost, Point::new(50, 50)),
        PointerResponse::None {
            revision: desktop.scene_revision(),
        }
    );
    assert_eq!(
        desktop.pointer_move(Viewer::TrustedHost, Point::new(50, 50)),
        PointerResponse::Deliver {
            target: HitTarget::Window(window.window),
            window: Some(window.window),
            revision: desktop.scene_revision(),
        }
    );
}

#[test]
fn pointer_move_and_release_outside_a_window_report_none() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    assert_eq!(
        desktop.pointer_move(Viewer::TrustedHost, Point::new(200, 200)),
        PointerResponse::None {
            revision: desktop.scene_revision(),
        }
    );
    assert_eq!(desktop.pointer_focus(), None);
    assert_eq!(
        desktop.pointer_press(Viewer::TrustedHost, Point::new(200, 200)),
        PointerResponse::None {
            revision: desktop.scene_revision(),
        }
    );
    desktop.pointer_press(Viewer::TrustedHost, Point::new(5, 5));
    assert_eq!(
        desktop.pointer_release(Viewer::TrustedHost, Point::new(5, 5)),
        PointerResponse::Deliver {
            target: HitTarget::Window(window.window),
            window: Some(window.window),
            revision: desktop.scene_revision(),
        }
    );
}

#[test]
fn scope_changes_only_visibility_and_never_system_state() {
    let mut desktop = desktop();
    let first = map_wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = map_wayland_window(&mut desktop, "two", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let other = desktop.register_subject();
    let projection_before = desktop.projection_revision();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(first.window))
        .unwrap();
    let state_before = desktop.system_state();
    let scene_before = desktop.scene_revision();

    assert!(desktop.visible_to(Viewer::Subject(subject), first.window));
    assert!(!desktop.visible_to(Viewer::Subject(subject), second.window));
    assert!(!desktop.visible_to(Viewer::Subject(other), first.window));
    assert!(desktop.visible_to(Viewer::TrustedHost, second.window));
    assert_eq!(desktop.system_state(), state_before);
    assert_eq!(desktop.scene_revision(), scene_before);
    assert!(desktop.projection_revision() > projection_before);

    desktop
        .update_scope(scope, ScopeRange::new().with_window(second.window))
        .unwrap();
    assert!(!desktop.visible_to(Viewer::Subject(subject), first.window));
    assert!(desktop.visible_to(Viewer::Subject(subject), second.window));
    assert_eq!(desktop.system_state(), state_before);

    desktop.revoke_scope(scope).unwrap();
    assert!(!desktop.visible_to(Viewer::Subject(subject), second.window));
    assert_eq!(desktop.system_state(), state_before);
    assert_eq!(
        desktop
            .hit_test(Viewer::TrustedHost, Point::new(1, 1))
            .unwrap()
            .target,
        HitTarget::Window(second.window)
    );
    assert_eq!(
        desktop.grant_scope(
            SubjectId {
                domain: 99,
                host_generation: generation(),
                serial: 1,
            },
            ScopeRange::new(),
        ),
        Err(DomainError::UnknownSubject(SubjectId {
            domain: 99,
            host_generation: generation(),
            serial: 1,
        }))
    );
    assert_eq!(
        desktop.revoke_scope(scope),
        Err(DomainError::UnknownScope(scope))
    );
}

#[test]
fn scoped_subject_hit_and_pointer_follow_current_scope() {
    let mut desktop = desktop();
    let first = map_wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = map_wayland_window(&mut desktop, "two", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(subject, ScopeRange::new().with_window(first.window))
        .unwrap();

    let hit = desktop
        .hit_test(Viewer::Subject(subject), Point::new(10, 10))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(first.window));
    let response = desktop.pointer_move(Viewer::Subject(subject), Point::new(10, 10));
    assert_eq!(
        response,
        PointerResponse::Deliver {
            target: HitTarget::Window(first.window),
            window: Some(first.window),
            revision: desktop.scene_revision(),
        }
    );
    desktop
        .update_scope(scope, ScopeRange::new().with_window(second.window))
        .unwrap();
    let hit = desktop
        .hit_test(Viewer::Subject(subject), Point::new(10, 10))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(second.window));
}

#[test]
fn x11_instances_keep_root_and_window_ids_instance_local() {
    let mut desktop = desktop();
    let first_instance = desktop.register_x11_instance(1);
    let second_instance = desktop.register_x11_instance(1);
    assert_eq!(desktop.x11_root(first_instance), Some(1));
    let first = map_x11_window(&mut desktop, first_instance, 10, Rect::new(0, 0, 50, 50));
    let second = map_x11_window(&mut desktop, second_instance, 10, Rect::new(0, 0, 50, 50));
    assert_ne!(first, second);
    assert_eq!(desktop.x11_windows(first_instance).unwrap(), vec![first]);
    assert_eq!(desktop.x11_windows(second_instance).unwrap(), vec![second]);

    assert_eq!(
        desktop.map_x11_window(
            first_instance,
            10,
            WindowRole::Toplevel,
            None,
            Rect::new(0, 0, 10, 10),
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::DuplicateX11Window(first_instance, 10))
    );
    assert_eq!(
        desktop.map_x11_window(
            first_instance,
            1,
            WindowRole::Toplevel,
            None,
            Rect::new(0, 0, 10, 10),
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::X11RootWindow(first_instance, 1))
    );
    assert_eq!(
        desktop.map_x11_window(
            first_instance,
            11,
            WindowRole::Toplevel,
            None,
            Rect::new(0, 0, 0, 10),
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::InvalidGeometry)
    );
    assert_eq!(
        desktop.x11_windows(X11InstanceId {
            domain: 7,
            host_generation: generation(),
            serial: 9999,
        }),
        Err(DomainError::UnknownInstance(X11InstanceId {
            domain: 7,
            host_generation: generation(),
            serial: 9999,
        }))
    );

    let removed = desktop.destroy_x11_instance(first_instance).unwrap();
    assert_eq!(removed, vec![first]);
    assert!(desktop.window(first).is_none());
    assert!(desktop.window(second).is_some());
    assert_eq!(desktop.x11_windows(second_instance).unwrap(), vec![second]);
}

#[test]
fn x11_window_updates_flow_through_the_same_stack_focus_and_hit() {
    let mut desktop = desktop();
    let instance = desktop.register_x11_instance(1);
    let window = map_x11_window(&mut desktop, instance, 10, Rect::new(0, 0, 50, 50));
    assert_eq!(desktop.stacking_order(), vec![window]);

    desktop.set_x11_mapped(instance, 10, false).unwrap();
    assert!(desktop.stacking_order().is_empty());
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(5, 5)),
        None
    );
    desktop.set_x11_mapped(instance, 10, true).unwrap();
    assert_eq!(desktop.stacking_order(), vec![window]);

    desktop
        .set_x11_geometry(instance, 10, Rect::new(10, 10, 50, 50))
        .unwrap();
    assert_eq!(
        desktop.set_x11_geometry(instance, 10, Rect::new(0, 0, 0, 0)),
        Err(DomainError::InvalidGeometry)
    );
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(5, 5)),
        None
    );
    assert_eq!(
        desktop
            .hit_test(Viewer::TrustedHost, Point::new(15, 15))
            .unwrap()
            .target,
        HitTarget::Window(window)
    );

    desktop
        .set_x11_input_region(instance, 10, Some(Region::from_rect(Rect::new(0, 0, 5, 5))))
        .unwrap();
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(20, 20)),
        None
    );
    assert_eq!(
        desktop
            .hit_test(Viewer::TrustedHost, Point::new(12, 12))
            .unwrap()
            .target,
        HitTarget::Window(window)
    );
    assert_eq!(
        desktop.set_x11_input_region(instance, 99, Some(Region::from_rect(Rect::new(0, 0, 5, 5)))),
        Err(DomainError::UnknownX11Window(instance, 99))
    );

    let removed = desktop.destroy_x11_window(instance, 10).unwrap();
    assert_eq!(removed, vec![window]);
    assert!(desktop.window(window).is_none());
    assert_eq!(
        desktop.set_x11_mapped(instance, 10, true),
        Err(DomainError::UnknownX11Window(instance, 10))
    );
}

#[test]
fn popup_parents_stay_in_owner_and_cycles_are_rejected() {
    let mut desktop = desktop();
    let parent = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 100, 100));
    let other_client = desktop.admit_wayland_client();
    let other_surface = desktop.create_surface(other_client).unwrap();
    let other_window = desktop
        .create_window(
            other_surface,
            WindowRole::Toplevel,
            None,
            None,
            Authority::TrustedHost,
        )
        .unwrap();

    let popup_surface = desktop.create_surface(parent.client).unwrap();
    assert_eq!(
        desktop.create_window(
            popup_surface,
            WindowRole::Popup,
            None,
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::ParentRequired(WindowRole::Popup))
    );
    assert_eq!(
        desktop.create_window(
            popup_surface,
            WindowRole::Popup,
            Some(other_window),
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::ParentInOtherClient(other_window))
    );
    let popup = desktop
        .create_window(
            popup_surface,
            WindowRole::Popup,
            Some(parent.window),
            None,
            Authority::TrustedHost,
        )
        .unwrap();
    assert_eq!(
        desktop.create_window(
            parent.surface,
            WindowRole::Toplevel,
            None,
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::SurfaceAlreadyHasRole(parent.surface))
    );
    assert_eq!(
        desktop.create_window(
            other_surface,
            WindowRole::Toplevel,
            None,
            None,
            Authority::TrustedHost,
        ),
        Err(DomainError::SurfaceAlreadyHasRole(other_surface))
    );
    assert_eq!(
        desktop.set_window_parent(popup, popup, Authority::TrustedHost),
        Err(DomainError::ParentCycle(popup))
    );
    assert_eq!(
        desktop.set_window_parent(popup, other_window, Authority::TrustedHost),
        Err(DomainError::ParentInOtherClient(other_window))
    );
    assert_eq!(
        desktop.set_window_parent(parent.window, other_window, Authority::TrustedHost),
        Err(DomainError::ParentNotAllowed(WindowRole::Toplevel))
    );
    assert_eq!(
        desktop.set_window_parent(popup, parent.window, Authority::TrustedHost),
        Ok(())
    );

    let second_workspace = desktop.create_workspace();
    desktop
        .assign_window_workspace(parent.window, second_workspace, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.window(popup).unwrap().workspace, second_workspace);
    desktop.destroy_window(parent.window).unwrap();
    assert!(desktop.window(popup).is_none());
}

#[test]
fn reparenting_moves_a_popup_with_its_new_parent() {
    let mut desktop = desktop();
    let first = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let second_surface = desktop.create_surface(first.client).unwrap();
    let second = desktop
        .create_window(
            second_surface,
            WindowRole::Toplevel,
            None,
            Some("app".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(second).unwrap();
    desktop
        .attach_buffer(
            second_surface,
            Some(BufferInfo {
                width: 50,
                height: 50,
            }),
        )
        .unwrap();
    desktop.commit_surface(second_surface).unwrap();
    desktop
        .place_window(second, Rect::new(0, 0, 50, 50), Authority::TrustedHost)
        .unwrap();
    let other = map_wayland_window(&mut desktop, "other", Rect::new(0, 0, 50, 50));
    let other_workspace = desktop.create_workspace();
    desktop
        .assign_window_workspace(second, other_workspace, Authority::TrustedHost)
        .unwrap();
    let popup_surface = desktop.create_surface(first.client).unwrap();
    let popup = desktop
        .create_window(
            popup_surface,
            WindowRole::Popup,
            Some(first.window),
            None,
            Authority::TrustedHost,
        )
        .unwrap();
    assert_eq!(
        desktop.set_window_parent(popup, second, Authority::TrustedHost),
        Ok(())
    );
    assert_eq!(desktop.window(popup).unwrap().parent, Some(second));
    assert_eq!(desktop.window(popup).unwrap().workspace, other_workspace);
    assert_eq!(
        desktop.set_window_parent(popup, other.window, Authority::TrustedHost),
        Err(DomainError::ParentInOtherClient(other.window))
    );
    desktop
        .assign_window_workspace(second, desktop.active_workspace(), Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.window(popup).unwrap().workspace,
        desktop.active_workspace()
    );
}

#[test]
fn wayland_surface_lifecycle_maps_unmaps_and_destroys() {
    let mut desktop = desktop();
    let client = desktop.admit_wayland_client();
    let surface = desktop.create_surface(client).unwrap();
    let window = desktop
        .create_window(
            surface,
            WindowRole::Toplevel,
            None,
            Some("editor".to_string()),
            Authority::Application,
        )
        .unwrap();
    desktop.set_buffer_scale(surface, 2).unwrap();
    assert_eq!(
        desktop.set_buffer_scale(surface, 0),
        Err(DomainError::InvalidScale)
    );
    desktop
        .set_buffer_transform(surface, Transform::Rotate90)
        .unwrap();
    desktop
        .attach_buffer(
            surface,
            Some(BufferInfo {
                width: 200,
                height: 100,
            }),
        )
        .unwrap();
    let frame = desktop.commit_surface(surface).unwrap();
    assert!(!frame.mapped);
    assert_eq!(desktop.window(window).unwrap().geometry.width, 50);
    assert_eq!(desktop.window(window).unwrap().geometry.height, 100);

    desktop.ack_window_configure(window).unwrap();
    let frame = desktop.commit_surface(surface).unwrap();
    assert!(frame.mapped);
    assert!(desktop.window(window).unwrap().mapped);

    desktop.attach_buffer(surface, None).unwrap();
    let frame = desktop.commit_surface(surface).unwrap();
    assert!(!frame.mapped);
    assert!(!desktop.window(window).unwrap().mapped);
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(1, 1)),
        None
    );

    let removed = desktop.destroy_surface(surface).unwrap();
    assert_eq!(removed, vec![window]);
    assert!(desktop.window(window).is_none());
    assert_eq!(
        desktop.destroy_surface(surface),
        Err(DomainError::UnknownSurface(surface))
    );
}

#[test]
fn ending_a_client_removes_its_windows_and_keeps_others() {
    let mut desktop = desktop();
    let first = map_wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = map_wayland_window(&mut desktop, "two", Rect::new(0, 0, 50, 50));
    let removed = desktop.end_client(first.client).unwrap();
    assert_eq!(removed, vec![first.window]);
    assert!(desktop.window(first.window).is_none());
    assert!(desktop.window(second.window).is_some());
    assert_eq!(desktop.stacking_order(), vec![second.window]);
    assert_eq!(
        desktop.end_client(first.client),
        Err(DomainError::UnknownClient(first.client))
    );
}

#[test]
fn host_policy_fields_are_not_application_writable() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    assert_eq!(
        desktop.place_window(
            window.window,
            Rect::new(0, 0, 10, 10),
            Authority::Application
        ),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_window_presentation(
            window.window,
            WindowPresentation {
                maximized: true,
                fullscreen: false,
            },
            Authority::Application,
        ),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_accepts_input(window.window, false, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_keyboard_focus(Some(window.window), Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    assert_eq!(
        desktop.set_trusted_blocker(None, Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    desktop
        .set_accepts_input(window.window, false, Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(10, 10)),
        None
    );
    assert_eq!(
        desktop.raise_window(window.window, Authority::Application),
        Ok(())
    );
}

#[test]
fn window_metadata_is_truncated_and_updates_projection_revision() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let before = desktop.projection_revision();
    desktop
        .set_window_app_id(window.window, Some("a".repeat(MAX_APP_ID_LEN + 10)))
        .unwrap();
    desktop
        .set_window_title(window.window, Some("t".repeat(MAX_TITLE_LEN + 10)))
        .unwrap();
    assert_eq!(
        desktop.window(window.window).unwrap().app_id.unwrap().len(),
        MAX_APP_ID_LEN
    );
    assert_eq!(
        desktop.window(window.window).unwrap().title.unwrap().len(),
        MAX_TITLE_LEN
    );
    assert!(desktop.projection_revision() > before);
    assert_eq!(
        desktop.set_window_title(
            WindowId {
                domain: 7,
                host_generation: generation(),
                serial: 9999,
            },
            None,
        ),
        Err(DomainError::UnknownWindow(WindowId {
            domain: 7,
            host_generation: generation(),
            serial: 9999,
        }))
    );
    let workspaces = desktop.workspaces();
    assert_eq!(workspaces.len(), 1);
    assert!(workspaces[0].active);
}

#[test]
fn workspace_and_focus_errors_keep_state_unchanged() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let unknown_workspace = WorkspaceId {
        domain: 7,
        host_generation: generation(),
        serial: 9999,
    };
    assert_eq!(
        desktop.set_active_workspace(unknown_workspace, Authority::TrustedHost),
        Err(DomainError::UnknownWorkspace(unknown_workspace))
    );
    assert_eq!(
        desktop.assign_window_workspace(window.window, unknown_workspace, Authority::TrustedHost),
        Err(DomainError::UnknownWorkspace(unknown_workspace))
    );
    desktop
        .set_keyboard_focus(Some(window.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_keyboard_focus(None, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(
        desktop.set_grab(
            Some(WindowId {
                domain: 7,
                host_generation: generation(),
                serial: 9999,
            }),
            Authority::TrustedHost,
        ),
        Err(DomainError::UnknownWindow(WindowId {
            domain: 7,
            host_generation: generation(),
            serial: 9999,
        }))
    );
    assert_eq!(
        desktop.raise_window(
            WindowId {
                domain: 7,
                host_generation: generation(),
                serial: 9999,
            },
            Authority::TrustedHost,
        ),
        Err(DomainError::UnknownWindow(WindowId {
            domain: 7,
            host_generation: generation(),
            serial: 9999,
        }))
    );
}

#[test]
fn scope_narrowing_and_revocation_cancel_a_pressed_sequence_without_redirect() {
    let mut desktop = desktop();
    let first = map_wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second = map_wayland_window(&mut desktop, "two", Rect::new(100, 100, 50, 50));
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_window(first.window)
                .with_window(second.window),
        )
        .unwrap();
    assert_eq!(
        desktop.pointer_press(Viewer::Subject(subject), Point::new(10, 10)),
        PointerResponse::Deliver {
            target: HitTarget::Window(first.window),
            window: Some(first.window),
            revision: desktop.scene_revision(),
        }
    );
    let state_before = desktop.system_state();

    desktop
        .update_scope(scope, ScopeRange::new().with_window(second.window))
        .unwrap();
    assert_eq!(
        desktop.pointer_move(Viewer::Subject(subject), Point::new(10, 10)),
        PointerResponse::Cancelled {
            reason: CancelReason::AuthorizationLost,
        }
    );
    assert_eq!(desktop.system_state(), state_before);

    assert_eq!(
        desktop.pointer_press(Viewer::Subject(subject), Point::new(110, 110)),
        PointerResponse::Deliver {
            target: HitTarget::Window(second.window),
            window: Some(second.window),
            revision: desktop.scene_revision(),
        }
    );
    let state_before_revoke = desktop.system_state();
    desktop.revoke_scope(scope).unwrap();
    assert_eq!(
        desktop.pointer_release(Viewer::Subject(subject), Point::new(110, 110)),
        PointerResponse::Cancelled {
            reason: CancelReason::AuthorizationLost,
        }
    );
    assert_eq!(desktop.pointer_focus(), None);
    assert_eq!(desktop.system_state(), state_before_revoke);
}

#[test]
fn pointer_sequence_from_another_viewer_is_cancelled_instead_of_delivered() {
    let mut desktop = desktop();
    let window = map_wayland_window(&mut desktop, "app", Rect::new(0, 0, 50, 50));
    let subject = desktop.register_subject();
    desktop
        .grant_scope(subject, ScopeRange::new().with_window(window.window))
        .unwrap();
    desktop.pointer_press(Viewer::Subject(subject), Point::new(10, 10));
    let state_before = desktop.system_state();
    assert_eq!(
        desktop.pointer_move(Viewer::TrustedHost, Point::new(10, 10)),
        PointerResponse::Cancelled {
            reason: CancelReason::AuthorizationLost,
        }
    );
    assert_eq!(desktop.system_state(), state_before);
}

#[test]
fn workspace_rename_scope_and_delete_keep_window_identity_and_scope() {
    let mut desktop = desktop();
    let first = desktop.active_workspace();
    let second = desktop.create_workspace();
    let third = desktop.create_workspace();
    let first_window = map_wayland_window(&mut desktop, "one", Rect::new(0, 0, 50, 50));
    let second_window = map_wayland_window(&mut desktop, "two", Rect::new(60, 0, 50, 50));
    desktop
        .assign_window_workspace(second_window.window, second, Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.rename_workspace(second, Some("Web".to_string()), Authority::Application),
        Err(DomainError::NotAuthorized)
    );
    desktop
        .rename_workspace(second, Some("Web".to_string()), Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.set_workspace_scope(
            second,
            WorkspaceScope::PerScreen { output: 2 },
            Authority::TrustedHost,
        ),
        Err(DomainError::UnprovenWorkspaceScope)
    );
    let subject = desktop.register_subject();
    let scope = desktop
        .grant_scope(
            subject,
            ScopeRange::new()
                .with_window(first_window.window)
                .with_window(second_window.window),
        )
        .unwrap();
    let before = desktop.window(second_window.window).unwrap();
    assert_eq!(before.id, second_window.window);
    assert_eq!(before.workspace, second);
    assert!(desktop.visible_to(Viewer::Subject(subject), second_window.window));

    let moved = desktop
        .delete_workspace(second, Some(first), Authority::TrustedHost)
        .unwrap();
    assert_eq!(moved, vec![second_window.window]);
    let after = desktop.window(second_window.window).unwrap();
    assert_eq!(after.id, before.id);
    assert_eq!(after.workspace, first);
    assert_eq!(after.source, before.source);
    assert_eq!(after.mapped, before.mapped);
    assert!(desktop.visible_to(Viewer::Subject(subject), second_window.window));
    assert_eq!(desktop.workspaces().len(), 2);

    let fourth = desktop.create_workspace();
    desktop
        .assign_window_workspace(second_window.window, fourth, Authority::TrustedHost)
        .unwrap();
    let unmapped = desktop
        .delete_workspace(fourth, None, Authority::TrustedHost)
        .unwrap();
    assert_eq!(unmapped, vec![second_window.window]);
    let after_unmap = desktop.window(second_window.window).unwrap();
    assert_eq!(after_unmap.id, before.id);
    assert_eq!(after_unmap.workspace, fourth);
    assert!(!after_unmap.mapped);
    assert!(desktop.visible_to(Viewer::Subject(subject), second_window.window));

    assert_eq!(
        desktop.delete_workspace(first, None, Authority::TrustedHost),
        Err(DomainError::ActiveWorkspaceRequiresFallback(first))
    );
    assert_eq!(
        desktop.delete_workspace(third, Some(third), Authority::TrustedHost),
        Err(DomainError::InvalidFallbackWorkspace(third))
    );
    desktop
        .set_keyboard_focus(Some(first_window.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(first_window.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(30));
    assert!(desktop.touch_begin(4));
    let fallback = desktop.create_workspace();
    let active_deleted = desktop
        .delete_workspace(first, Some(fallback), Authority::TrustedHost)
        .unwrap();
    assert_eq!(active_deleted, vec![first_window.window]);
    assert_eq!(desktop.active_workspace(), fallback);
    assert_eq!(
        desktop.window(first_window.window).unwrap().workspace,
        fallback
    );
    assert_eq!(
        desktop.window(first_window.window).unwrap().id,
        first_window.window
    );
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());
    assert!(desktop
        .workspaces()
        .iter()
        .all(|workspace| workspace.id != first));
    assert_eq!(
        desktop.rename_workspace(third, Some("x".repeat(200)), Authority::TrustedHost),
        Ok(())
    );
    let third_name = desktop
        .workspaces()
        .into_iter()
        .find(|workspace| workspace.id == third)
        .unwrap()
        .name
        .unwrap();
    assert_eq!(third_name.len(), MAX_WORKSPACE_NAME_LEN);
    let _ = scope;
}

#[test]
fn window_presence_states_are_distinct_and_control_hit_and_focus() {
    let mut desktop = desktop();
    let hidden = map_wayland_window(&mut desktop, "hidden", Rect::new(0, 0, 50, 50));
    let minimized = map_wayland_window(&mut desktop, "min", Rect::new(60, 0, 50, 50));
    let occluded = map_wayland_window(&mut desktop, "occluded", Rect::new(120, 0, 50, 50));
    let paused = map_wayland_window(&mut desktop, "paused", Rect::new(180, 0, 50, 50));

    desktop
        .set_window_hidden(hidden.window, true, Authority::TrustedHost)
        .unwrap();
    let hidden_state = desktop.window(hidden.window).unwrap();
    assert!(
        hidden_state.hidden
            && !hidden_state.minimized
            && !hidden_state.occluded
            && !hidden_state.paused
    );
    assert!(!hidden_state.presented && !hidden_state.capturable);
    assert!(desktop
        .hit_test(Viewer::TrustedHost, Point::new(10, 10))
        .is_none());
    assert_eq!(
        desktop.set_keyboard_focus(Some(hidden.window), Authority::TrustedHost),
        Err(DomainError::WindowNotVisible(hidden.window))
    );

    desktop
        .set_keyboard_focus(Some(minimized.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_window_minimized(minimized.window, true, Authority::TrustedHost)
        .unwrap();
    let minimized_state = desktop.window(minimized.window).unwrap();
    assert!(minimized_state.minimized && !minimized_state.hidden);
    assert!(!minimized_state.presented && !minimized_state.capturable);
    assert_eq!(desktop.keyboard_focus(), None);
    assert!(desktop
        .hit_test(Viewer::TrustedHost, Point::new(70, 10))
        .is_none());
    assert_eq!(
        desktop.set_keyboard_focus(Some(minimized.window), Authority::TrustedHost),
        Err(DomainError::WindowNotVisible(minimized.window))
    );

    desktop
        .set_keyboard_focus(Some(occluded.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_window_occluded(occluded.window, true, Authority::TrustedHost)
        .unwrap();
    let occluded_state = desktop.window(occluded.window).unwrap();
    assert!(occluded_state.occluded && !occluded_state.paused);
    assert!(!occluded_state.presented && !occluded_state.capturable);
    assert_eq!(desktop.keyboard_focus(), Some(occluded.window));
    assert!(desktop
        .hit_test(Viewer::TrustedHost, Point::new(130, 10))
        .is_none());

    desktop
        .set_window_paused(paused.window, true, Authority::TrustedHost)
        .unwrap();
    let paused_state = desktop.window(paused.window).unwrap();
    assert!(paused_state.paused && !paused_state.occluded);
    assert!(paused_state.presented && !paused_state.capturable);
    assert!(desktop
        .hit_test(Viewer::TrustedHost, Point::new(190, 10))
        .is_none());
    desktop
        .set_keyboard_focus(Some(paused.window), Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_target(), Some(paused.window));

    desktop
        .set_accepts_input(paused.window, false, Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.set_keyboard_focus(Some(paused.window), Authority::TrustedHost),
        Err(DomainError::WindowNotFocusable(paused.window))
    );
}

#[test]
fn focus_workspace_parent_destroy_lock_and_client_loss_clear_grabs_keys_and_touches() {
    let mut desktop = desktop();
    let first = map_wayland_window(&mut desktop, "first", Rect::new(0, 0, 50, 50));
    let second = map_wayland_window(&mut desktop, "second", Rect::new(60, 0, 50, 50));
    desktop
        .set_keyboard_focus(Some(first.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(first.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(30));
    assert!(desktop.touch_begin(4));
    desktop
        .set_keyboard_focus(Some(second.window), Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());

    desktop
        .set_grab(Some(second.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(31));
    assert!(desktop.touch_begin(5));
    let other_workspace = desktop.create_workspace();
    desktop
        .set_active_workspace(other_workspace, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.grab(), None);
    assert_eq!(desktop.keyboard_focus(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());

    let on_other = map_wayland_window(&mut desktop, "other", Rect::new(0, 0, 50, 50));
    desktop
        .set_keyboard_focus(Some(on_other.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(on_other.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(32));
    assert!(desktop.touch_begin(6));
    let serial_before_lock = desktop.interaction_serial();
    desktop
        .set_session_locked(true, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());
    assert_eq!(
        desktop.set_keyboard_focus(Some(on_other.window), Authority::TrustedHost),
        Err(DomainError::SessionLocked)
    );
    assert!(desktop
        .hit_test(Viewer::TrustedHost, Point::new(10, 10))
        .is_none());
    assert_eq!(
        desktop.pointer_press(Viewer::TrustedHost, Point::new(10, 10)),
        PointerResponse::None {
            revision: desktop.scene_revision(),
        }
    );
    let serial_while_locked = desktop.interaction_serial();
    assert_ne!(serial_before_lock, serial_while_locked);
    desktop
        .set_session_locked(false, Authority::TrustedHost)
        .unwrap();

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
                width: 100,
                height: 100,
            }),
        )
        .unwrap();
    desktop.commit_surface(parent_surface).unwrap();
    desktop
        .place_window(parent, Rect::new(0, 0, 100, 100), Authority::TrustedHost)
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
                width: 50,
                height: 50,
            }),
        )
        .unwrap();
    desktop.commit_surface(popup_surface).unwrap();
    desktop
        .place_window(popup, Rect::new(0, 0, 50, 50), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_keyboard_focus(Some(popup), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(popup), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(33));
    assert!(desktop.touch_begin(7));
    desktop.pointer_press(Viewer::TrustedHost, Point::new(10, 10));
    desktop.destroy_window(parent).unwrap();
    assert!(desktop.window(popup).is_none());
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());
    assert_eq!(
        desktop.pointer_release(Viewer::TrustedHost, Point::new(10, 10)),
        PointerResponse::Cancelled {
            reason: CancelReason::SceneRevisionChanged,
        }
    );

    let client_loss_client = desktop.admit_wayland_client();
    let client_loss_surface = desktop.create_surface(client_loss_client).unwrap();
    let client_loss = desktop
        .create_window(
            client_loss_surface,
            WindowRole::Toplevel,
            None,
            Some("lost".to_string()),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop.ack_window_configure(client_loss).unwrap();
    desktop
        .attach_buffer(
            client_loss_surface,
            Some(BufferInfo {
                width: 50,
                height: 50,
            }),
        )
        .unwrap();
    desktop.commit_surface(client_loss_surface).unwrap();
    desktop
        .place_window(
            client_loss,
            Rect::new(300, 0, 50, 50),
            Authority::TrustedHost,
        )
        .unwrap();
    desktop
        .set_keyboard_focus(Some(client_loss), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(client_loss), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(34));
    assert!(desktop.touch_begin(8));
    desktop.end_client(client_loss_client).unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());

    let current = map_wayland_window(&mut desktop, "current", Rect::new(400, 0, 50, 50));
    let fresh = map_wayland_window(&mut desktop, "fresh", Rect::new(200, 0, 50, 50));
    let hit = desktop
        .hit_test(Viewer::TrustedHost, Point::new(410, 10))
        .unwrap();
    assert_eq!(hit.target, HitTarget::Window(current.window));
    desktop.pointer_press(Viewer::TrustedHost, Point::new(410, 10));
    desktop
        .set_keyboard_focus(Some(fresh.window), Authority::TrustedHost)
        .unwrap();
    assert_eq!(
        desktop.pointer_release(Viewer::TrustedHost, Point::new(10, 10)),
        PointerResponse::Cancelled {
            reason: CancelReason::SceneRevisionChanged,
        }
    );
    assert_eq!(desktop.keyboard_focus(), Some(fresh.window));
}

#[test]
fn losing_focus_eligibility_clears_old_grab_keys_touches_and_keyboard_target() {
    let mut desktop = desktop();
    let focused = map_wayland_window(&mut desktop, "focused", Rect::new(0, 0, 50, 50));
    let grabbed = map_wayland_window(&mut desktop, "grabbed", Rect::new(60, 0, 50, 50));
    desktop
        .set_keyboard_focus(Some(focused.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(grabbed.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(30));
    assert!(desktop.touch_begin(4));
    assert_eq!(desktop.keyboard_target(), Some(focused.window));
    assert_eq!(desktop.grab(), Some(grabbed.window));

    desktop
        .set_accepts_input(focused.window, false, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.keyboard_target(), None);
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());
    assert_eq!(
        desktop.hit_test(Viewer::TrustedHost, Point::new(70, 10)),
        Some(Hit {
            target: HitTarget::Window(grabbed.window),
            revision: desktop.scene_revision(),
        })
    );

    desktop
        .set_keyboard_focus(Some(focused.window), Authority::TrustedHost)
        .unwrap_err();
    desktop
        .set_keyboard_focus(Some(grabbed.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(grabbed.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(31));
    assert!(desktop.touch_begin(5));
    desktop
        .set_accepts_input(grabbed.window, false, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.keyboard_focus(), None);
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());
    assert_eq!(
        desktop.set_grab(Some(grabbed.window), Authority::TrustedHost),
        Err(DomainError::WindowNotFocusable(grabbed.window))
    );
    desktop
        .set_accepts_input(grabbed.window, true, Authority::TrustedHost)
        .unwrap();
    desktop
        .set_keyboard_focus(Some(grabbed.window), Authority::TrustedHost)
        .unwrap();
    desktop
        .set_grab(Some(grabbed.window), Authority::TrustedHost)
        .unwrap();
    assert!(desktop.key_press(32));
    assert!(desktop.touch_begin(6));
    desktop
        .set_window_hidden(grabbed.window, true, Authority::TrustedHost)
        .unwrap();
    assert_eq!(desktop.grab(), None);
    assert!(desktop.pressed_keys().is_empty());
    assert!(desktop.active_touches().is_empty());
}
