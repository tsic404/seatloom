use seatloom_plugin_host::capability::ids;
use seatloom_plugin_host::limits::HostLimits;
use seatloom_plugin_host::manifest::CompatRange;
use seatloom_plugin_host::*;

const ALL_CAPS: [&str; 11] = [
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

fn clock() -> ClockId {
    ClockId::new("session-clock").expect("valid clock id")
}

fn session() -> SessionReference {
    SessionReference::from_raw(1).expect("non-zero session reference")
}

fn session_gen(raw: u64) -> SessionGeneration {
    SessionGeneration::from_raw(raw).expect("non-zero session generation")
}

fn connection(raw: u64) -> ConnectionGeneration {
    ConnectionGeneration::from_raw(raw).expect("non-zero connection generation")
}

fn instance_ref(raw: u64) -> InstanceReference {
    InstanceReference::from_raw(raw).expect("non-zero instance reference")
}

fn instance_gen(raw: u64) -> InstanceGeneration {
    InstanceGeneration::from_raw(raw).expect("non-zero instance generation")
}

fn config_gen(raw: u64) -> ConfigGeneration {
    ConfigGeneration::from_raw(raw).expect("non-zero config generation")
}

fn config_rev(raw: u64) -> ConfigRevision {
    ConfigRevision::from_raw(raw).expect("non-zero config revision")
}

fn cap_gen(raw: u64) -> CapabilityGeneration {
    CapabilityGeneration::from_raw(raw).expect("non-zero capability generation")
}

fn object(raw: u64) -> ObjectReference {
    ObjectReference::from_raw(raw).expect("non-zero object reference")
}

fn object_gen(raw: u64) -> ObjectGeneration {
    ObjectGeneration::from_raw(raw).expect("non-zero object generation")
}

fn request_id(raw: u64) -> RequestId {
    RequestId::from_raw(raw).expect("non-zero request id")
}

fn request_rev(raw: u64) -> RequestRevision {
    RequestRevision::from_raw(raw).expect("non-zero request revision")
}

fn snapshot_rev(raw: u64) -> SnapshotRevision {
    SnapshotRevision::from_raw(raw).expect("non-zero snapshot revision")
}

fn target(raw: u64) -> TargetReference {
    TargetReference::from_raw(raw).expect("non-zero target reference")
}

fn target_gen(raw: u64) -> TargetGeneration {
    TargetGeneration::from_raw(raw).expect("non-zero target generation")
}

fn capability(name: &str) -> CapabilityId {
    CapabilityId::new(name).expect("valid capability id")
}

fn entry_id(name: &str) -> EntryId {
    EntryId::new(name).expect("valid entry id")
}

fn offer(versions: &[(u32, u32)], required: &[&str], optional: &[&str]) -> NegotiationOffer {
    let versions = versions
        .iter()
        .map(|(major, minor)| Version::new(*major, *minor))
        .collect();
    let required = required.iter().map(|name| capability(name)).collect();
    let optional = optional.iter().map(|name| capability(name)).collect();
    NegotiationOffer::new(
        VersionSet::new(versions).expect("unique versions"),
        CapabilityOffer::new(required, optional).expect("valid capability offer"),
    )
}

fn host_offer() -> NegotiationOffer {
    offer(&[(1, 0), (2, 0)], &[ids::ENTRY_DECORATION], &ALL_CAPS[1..])
}

fn compositor_offer() -> NegotiationOffer {
    offer(&[(1, 0), (2, 0)], &[ids::ENTRY_DECORATION], &ALL_CAPS[1..])
}

fn entry_spec(id: &str, category: EntryCategory, required_fields: &[ViewField]) -> EntrySpec {
    EntrySpec {
        id: entry_id(id),
        category,
        required_fields: required_fields.to_vec(),
        capabilities: CapabilityOffer::new(vec![capability(category.capability_id())], Vec::new())
            .expect("valid entry capability offer"),
        params: ParamSchema::new(Vec::new()).expect("empty params"),
        cost: CostDeclaration {
            max_nodes: 4,
            max_params: 4,
            max_graph_depth: 2,
            max_call_millis: 50,
            max_memory_bytes: 1 << 20,
        },
        fallback: Fallback::BaseBehavior,
    }
}

fn manifest_with_entries(entries: Vec<EntrySpec>) -> PackageManifest {
    PackageManifest {
        package_id: PackageId::new("example.decorations").expect("valid package id"),
        version: PackageVersion::new(1, 0, 0),
        compat: CompatRange::new(PackageVersion::new(1, 0, 0), PackageVersion::new(1, 9, 0))
            .expect("ordered compat range"),
        entries,
        graph: GraphDeclaration::default(),
        signature: None,
    }
}

fn decoration_manifest() -> PackageManifest {
    manifest_with_entries(vec![entry_spec(
        "decoration.border",
        EntryCategory::Decoration,
        &[ViewField::Focus, ViewField::VisibleRect],
    )])
}

fn host_with(limits: HostLimits) -> SessionHost {
    SessionHost::new(
        limits,
        HostProfile {
            clock: clock(),
            offer: host_offer(),
        },
        session(),
        session_gen(1),
        connection(1),
    )
}

fn new_host() -> SessionHost {
    let mut host = host_with(HostLimits::default());
    host.register_target(target(1), target_gen(1));
    host
}

fn enable_request(instance: InstanceReference) -> EnableRequest {
    EnableRequest {
        instance,
        authorization: EnableAuthorization::Granted,
        instance_generation: instance_gen(1),
        config_generation: config_gen(1),
        config_revision: config_rev(1),
    }
}

fn install_disabled(host: &mut SessionHost, manifest: PackageManifest) -> InstanceReference {
    match host.install(manifest) {
        InstallOutcome::Disabled(receipt) => {
            assert_eq!(receipt.state, InstanceState::Disabled);
            receipt.instance
        }
        other => panic!("expected a disabled install, got {other:?}"),
    }
}

fn install_enable_activate(host: &mut SessionHost, manifest: PackageManifest) -> InstanceReference {
    let instance = install_disabled(host, manifest);
    let receipt = host
        .enable(enable_request(instance))
        .expect("enable accepted");
    assert_eq!(receipt.state, InstanceState::Loading);
    let outcome = host
        .negotiate(instance, &compositor_offer())
        .expect("offer accepted");
    assert!(matches!(outcome, NegotiationOutcome::Enabled { .. }));
    let outcome = host.activate(instance, true).expect("activation evaluated");
    assert!(matches!(outcome, ActivateOutcome::Active(_)));
    instance
}

fn binding_for(
    instance: InstanceReference,
    entry: &str,
    fields: &[ViewField],
    actions: &[&str],
    objects: &[u64],
    expires_at: u64,
) -> Binding {
    Binding {
        package_version: PackageVersion::new(1, 0, 0),
        instance,
        instance_generation: instance_gen(1),
        config_revision: config_rev(1),
        target: target(1),
        target_generation: target_gen(1),
        projection: CapabilityProjection {
            instance,
            instance_generation: instance_gen(1),
            entry: entry_id(entry),
            allowed_fields: fields.to_vec(),
            allowed_actions: actions
                .iter()
                .map(|name| ActionId::new(*name).expect("valid action id"))
                .collect(),
            allowed_objects: objects.iter().map(|raw| object(*raw)).collect(),
            purpose: Purpose::new("preview").expect("valid purpose"),
            capability_generation: cap_gen(1),
            expires_at: MonotonicTick::new(expires_at),
        },
    }
}

fn window(raw: u64, focus: bool, rect: (f64, f64, f64, f64), output_view: u64) -> ViewObject {
    ViewObject {
        reference: object(raw),
        generation: object_gen(1),
        category: ObjectCategory::Window,
        surface: None,
        visible_rect: Some(LogicalRect::new(rect.0, rect.1, rect.2, rect.3).expect("valid rect")),
        output_view: Some(
            OutputViewReference::from_raw(output_view).expect("non-zero output view"),
        ),
        focus: Some(focus),
    }
}

fn snapshot(revision: u64, objects: Vec<ViewObject>) -> SessionSnapshot {
    SessionSnapshot::new(snapshot_rev(revision), objects)
}

fn invocation(
    instance: InstanceReference,
    correlation: u64,
    request_revision: u64,
    entry: &str,
    capability_name: &str,
    object_raw: u64,
    snapshot_revision: u64,
) -> Invocation {
    Invocation {
        correlation: request_id(correlation),
        request_revision: request_rev(request_revision),
        entry: entry_id(entry),
        object: object(object_raw),
        object_generation: object_gen(1),
        snapshot_revision: snapshot_rev(snapshot_revision),
        session: session(),
        session_generation: session_gen(1),
        instance,
        instance_generation: instance_gen(1),
        capability: capability(capability_name),
        capability_generation: cap_gen(1),
        config_generation: config_gen(1),
        config_revision: config_rev(1),
        deadline: Deadline::new(clock(), MonotonicTick::new(100)),
        limit: ResourceLimit {
            max_nodes: 16,
            max_params: 16,
            max_graph_depth: 4,
            max_memory_bytes: 1 << 20,
        },
    }
}

fn decoration_call(
    instance: InstanceReference,
    correlation: u64,
    request_revision: u64,
    object_raw: u64,
    snapshot_revision: u64,
) -> Invocation {
    invocation(
        instance,
        correlation,
        request_revision,
        "decoration.border",
        ids::ENTRY_DECORATION,
        object_raw,
        snapshot_revision,
    )
}

fn decoration_plan(border: Option<BorderSpec>) -> ExtensionPlan {
    ExtensionPlan::Decoration(DecorationPlan {
        border,
        params: ParamMap::new(),
    })
}

fn decoration_reply(
    instance: InstanceReference,
    correlation: u64,
    request_revision: u64,
    border: Option<BorderSpec>,
) -> ExtensionReply {
    ExtensionReply {
        correlation: request_id(correlation),
        request_revision: request_rev(request_revision),
        instance,
        instance_generation: instance_gen(1),
        body: ReplyBody::Plan(decoration_plan(border)),
    }
}

fn border(width: f64, color: &str) -> BorderSpec {
    BorderSpec {
        width,
        color: color.to_string(),
    }
}

#[test]
fn install_keeps_valid_package_disabled_and_rejects_invalid_or_over_limit() {
    let mut host = host_with(HostLimits {
        max_instances: 1,
        ..HostLimits::default()
    });
    let outcome = host.install(decoration_manifest());
    let InstallOutcome::Disabled(receipt) = outcome else {
        panic!("expected a disabled install, got {outcome:?}");
    };
    assert_eq!(receipt.instance, instance_ref(1));
    assert_eq!(
        receipt.package_id,
        PackageId::new("example.decorations").expect("valid")
    );
    assert_eq!(receipt.version, PackageVersion::new(1, 0, 0));
    assert_eq!(receipt.state, InstanceState::Disabled);
    assert!(!receipt.signature_recorded);
    assert_eq!(
        host.instance_state(receipt.instance),
        Some(InstanceState::Disabled)
    );

    let invalid = manifest_with_entries(Vec::new());
    assert_eq!(
        host.install(invalid),
        InstallOutcome::Rejected(InstallRejection::Manifest(ManifestError::NoEntries))
    );
    assert_eq!(host.instance_count(), 1);

    assert_eq!(
        host.install(decoration_manifest()),
        InstallOutcome::Rejected(InstallRejection::TooManyInstances { limit: 1 })
    );

    // A recorded signature is evidence only, never a permit: the instance stays disabled.
    let mut signed_host = new_host();
    let mut signed = decoration_manifest();
    signed.signature = Some(PackageSignature {
        key_id: "test-key".to_string(),
        bytes: vec![1, 2, 3],
    });
    let outcome = signed_host.install(signed);
    let InstallOutcome::Disabled(receipt) = outcome else {
        panic!("expected a disabled install, got {outcome:?}");
    };
    assert!(receipt.signature_recorded);
    assert_eq!(receipt.state, InstanceState::Disabled);
}

#[test]
fn enable_requires_authorization_and_activation_requires_negotiation() {
    let mut host = new_host();
    let instance = install_disabled(&mut host, decoration_manifest());

    let denied = host.enable(EnableRequest {
        authorization: EnableAuthorization::Denied,
        ..enable_request(instance)
    });
    assert_eq!(denied, Err(EnableRejection::AuthorizationDenied));
    assert_eq!(host.instance_state(instance), Some(InstanceState::Disabled));

    let receipt = host
        .enable(enable_request(instance))
        .expect("enable accepted");
    assert_eq!(receipt.state, InstanceState::Loading);
    assert_eq!(host.instance_state(instance), Some(InstanceState::Loading));

    // Activation without an enabled negotiation falls back to disabled.
    assert_eq!(
        host.activate(instance, true).expect("activation evaluated"),
        ActivateOutcome::StartFailed {
            instance,
            state: InstanceState::Disabled,
        }
    );

    host.enable(enable_request(instance))
        .expect("enable accepted");
    assert!(matches!(
        host.negotiate(instance, &compositor_offer())
            .expect("offer accepted"),
        NegotiationOutcome::Enabled { .. }
    ));
    assert_eq!(
        host.activate(instance, true).expect("activation evaluated"),
        ActivateOutcome::Active(ActivateReceipt {
            instance,
            instance_generation: instance_gen(1),
            config_generation: config_gen(1),
            config_revision: config_rev(1),
            state: InstanceState::Active,
        })
    );
    assert!(matches!(
        host.activate(instance, false)
            .expect("activation evaluated"),
        ActivateOutcome::Active(_)
    ));

    let unknown = instance_ref(99);
    assert_eq!(
        host.enable(enable_request(unknown)),
        Err(EnableRejection::UnknownInstance(unknown))
    );
    assert_eq!(
        host.activate(unknown, true).unwrap_err(),
        ActivateRejection::UnknownInstance(unknown)
    );
}

#[test]
fn negotiation_selects_highest_common_version_and_disables_on_gaps() {
    let mut host = new_host();
    let instance = install_disabled(&mut host, decoration_manifest());
    host.enable(enable_request(instance))
        .expect("enable accepted");

    let compositor = offer(&[(1, 0), (2, 0)], &[ids::ENTRY_DECORATION], &ALL_CAPS[1..]);
    let outcome = host
        .negotiate(instance, &compositor)
        .expect("offer accepted");
    let NegotiationOutcome::Enabled {
        version,
        capabilities,
        ..
    } = outcome
    else {
        panic!("expected enabled negotiation, got {outcome:?}");
    };
    assert_eq!(version, Version::new(2, 0));
    assert!(capabilities.contains(&capability(ids::ENTRY_DECORATION)));
    assert!(capabilities.contains(&capability(ids::FIELD_FOCUS)));

    // Optional capabilities only one side offers stay off.
    let narrow = offer(
        &[(1, 0)],
        &[ids::ENTRY_DECORATION],
        &[ids::FIELD_FOCUS, "custom.unknown"],
    );
    let outcome = host.negotiate(instance, &narrow).expect("offer accepted");
    let NegotiationOutcome::Enabled {
        version,
        capabilities,
        ..
    } = outcome
    else {
        panic!("expected enabled negotiation, got {outcome:?}");
    };
    assert_eq!(version, Version::new(1, 0));
    assert!(capabilities.contains(&capability(ids::FIELD_FOCUS)));
    assert!(!capabilities.contains(&capability("custom.unknown")));

    // No common major version disables the instance and opens no view.
    let mut mismatch_host = new_host();
    let other = install_disabled(&mut mismatch_host, decoration_manifest());
    mismatch_host
        .enable(enable_request(other))
        .expect("enable accepted");
    let outcome = mismatch_host
        .negotiate(other, &offer(&[(3, 0)], &[ids::ENTRY_DECORATION], &[]))
        .expect("offer accepted");
    assert_eq!(
        outcome,
        NegotiationOutcome::Disabled {
            session: session(),
            session_generation: session_gen(1),
            reason: NegotiationRejection::NoCommonVersion,
        }
    );
    assert_eq!(
        mismatch_host.instance_state(other),
        Some(InstanceState::Disabled)
    );
    assert!(mismatch_host.active_view(other).is_none());

    // A missing required capability disables the instance as well.
    let mut gap_host = new_host();
    let third = install_disabled(&mut gap_host, decoration_manifest());
    gap_host
        .enable(enable_request(third))
        .expect("enable accepted");
    let outcome = gap_host
        .negotiate(third, &offer(&[(1, 0)], &[], &ALL_CAPS[1..]))
        .expect("offer accepted");
    assert_eq!(
        outcome,
        NegotiationOutcome::Disabled {
            session: session(),
            session_generation: session_gen(1),
            reason: NegotiationRejection::MissingRequired {
                missing: vec![capability(ids::ENTRY_DECORATION)],
            },
        }
    );
    assert_eq!(
        gap_host.instance_state(third),
        Some(InstanceState::Disabled)
    );

    assert_eq!(
        host.negotiate(instance_ref(99), &compositor_offer()),
        Err(NegotiationError::UnknownInstance(instance_ref(99)))
    );
}

#[test]
fn bind_requires_active_generation_entry_and_available_target() {
    let mut host = host_with(HostLimits::default());
    let instance = install_disabled(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    assert_eq!(
        host.bind(
            instance,
            binding_for(instance, "decoration.border", &fields, &[], &[10], 1000)
        ),
        Err(BindRejection::InstanceNotActive)
    );

    host.enable(enable_request(instance))
        .expect("enable accepted");
    host.negotiate(instance, &compositor_offer())
        .expect("offer accepted");
    host.activate(instance, true).expect("activation evaluated");

    // Out-of-domain, nonexistent and revoked targets are indistinguishable.
    let missing_target = host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    );
    assert_eq!(missing_target, Err(BindRejection::TargetUnavailable));
    host.register_target(target(2), target_gen(2));
    host.revoke_target(target(2));
    let mut revoked_binding = binding_for(instance, "decoration.border", &fields, &[], &[10], 1000);
    revoked_binding.target = target(2);
    revoked_binding.target_generation = target_gen(2);
    let revoked_target = host.bind(instance, revoked_binding);
    assert_eq!(revoked_target, missing_target);
    let mut nonexistent_binding =
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000);
    nonexistent_binding.target = target(77);
    assert_eq!(host.bind(instance, nonexistent_binding), missing_target);

    host.register_target(target(1), target_gen(1));
    let mut wrong_generation =
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000);
    wrong_generation.instance_generation = instance_gen(2);
    assert_eq!(
        host.bind(instance, wrong_generation),
        Err(BindRejection::GenerationMismatch)
    );
    let mut wrong_projection =
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000);
    wrong_projection.projection.instance = instance_ref(2);
    assert_eq!(
        host.bind(instance, wrong_projection),
        Err(BindRejection::ProjectionMismatch)
    );
    assert_eq!(
        host.bind(
            instance,
            binding_for(instance, "missing.entry", &fields, &[], &[10], 1000)
        ),
        Err(BindRejection::UnknownEntry)
    );
    let receipt = host
        .bind(
            instance,
            binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
        )
        .expect("bind accepted");
    assert_eq!(
        receipt,
        BindReceipt {
            instance,
            instance_generation: instance_gen(1),
            target: target(1),
            target_generation: target_gen(1),
            capability_generation: cap_gen(1),
        }
    );
    assert_eq!(
        host.bind(
            instance_ref(99),
            binding_for(
                instance_ref(99),
                "decoration.border",
                &fields,
                &[],
                &[10],
                1000
            )
        ),
        Err(BindRejection::UnknownInstance(instance_ref(99)))
    );
}

#[test]
fn published_view_only_exposes_allowed_objects_and_granted_fields() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10, 11], 1000),
    )
    .expect("bind accepted");

    let first_snapshot = snapshot(
        1,
        vec![
            window(10, true, (0.0, 0.0, 100.0, 50.0), 1),
            window(11, false, (120.0, 0.0, 100.0, 50.0), 2),
            window(12, true, (240.0, 0.0, 100.0, 50.0), 3),
        ],
    );
    let published = host
        .publish_view(instance, first_snapshot.clone())
        .expect("view published");
    assert_eq!(published.snapshot_revision, snapshot_rev(1));
    assert_eq!(published.view.objects().len(), 2);
    assert!(published.view.object(object(12)).is_none());
    let allowed = published.view.object(object(10)).expect("allowed object");
    assert_eq!(allowed.focus, Some(true));
    assert_eq!(
        allowed.visible_rect,
        Some(LogicalRect::new(0.0, 0.0, 100.0, 50.0).expect("valid rect"))
    );
    assert_eq!(allowed.output_view, None);
    assert_eq!(allowed.surface, None);
    assert_eq!(
        published
            .view
            .object(object(11))
            .expect("allowed object")
            .focus,
        Some(false)
    );

    assert_eq!(
        host.publish_view(instance, first_snapshot),
        Err(ViewRejection::StaleSnapshot)
    );
    let newer = snapshot(2, vec![window(10, true, (5.0, 5.0, 90.0, 40.0), 1)]);
    assert_eq!(
        host.publish_view(instance, newer)
            .expect("view published")
            .snapshot_revision,
        snapshot_rev(2)
    );
    assert_eq!(
        host.publish_view(instance_ref(99), snapshot(1, Vec::new())),
        Err(ViewRejection::UnknownInstance(instance_ref(99)))
    );

    // A view needs a binding, and an oversized snapshot is rejected before projection.
    let mut unbound = new_host();
    let unbound_instance = install_enable_activate(&mut unbound, decoration_manifest());
    assert_eq!(
        unbound.publish_view(unbound_instance, snapshot(1, Vec::new())),
        Err(ViewRejection::NotBound)
    );
    let mut tight = host_with(HostLimits {
        max_snapshot_objects: 1,
        ..HostLimits::default()
    });
    tight.register_target(target(1), target_gen(1));
    let tight_instance = install_enable_activate(&mut tight, decoration_manifest());
    tight
        .bind(
            tight_instance,
            binding_for(
                tight_instance,
                "decoration.border",
                &fields,
                &[],
                &[10, 11],
                1000,
            ),
        )
        .expect("bind accepted");
    assert_eq!(
        tight.publish_view(
            tight_instance,
            snapshot(
                1,
                vec![
                    window(10, true, (0.0, 0.0, 10.0, 10.0), 1),
                    window(11, false, (0.0, 0.0, 10.0, 10.0), 1),
                ],
            ),
        ),
        Err(ViewRejection::View(ViewError::TooManyObjects {
            count: 2,
            limit: 1,
        }))
    );
}

#[test]
fn decoration_border_applies_only_to_authorized_focused_window_in_current_snapshot() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10, 11], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(
            1,
            vec![
                window(10, true, (0.0, 0.0, 100.0, 50.0), 1),
                window(11, false, (120.0, 0.0, 100.0, 50.0), 1),
            ],
        ),
    )
    .expect("view published");

    let projected = host.active_view(instance).expect("published view").clone();
    assert_eq!(
        projected.object(object(10)).and_then(|entry| entry.focus),
        Some(true)
    );
    assert_eq!(
        projected.object(object(11)).and_then(|entry| entry.focus),
        Some(false)
    );

    let focused_border = border(2.0, "#ffffff");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(focused_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 1, 1, Some(focused_border.clone())),
    ) else {
        panic!("expected a validated candidate");
    };
    let focused = match host.apply(MonotonicTick::new(10), focused_candidate) {
        ApplyOutcome::Applied(applied) => applied,
        other => panic!("expected an applied plan, got {other:?}"),
    };
    assert_eq!(focused.object, object(10));
    assert_eq!(focused.snapshot_revision, snapshot_rev(1));
    assert_eq!(focused.plan, decoration_plan(Some(focused_border)));

    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 2, 1, 11, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(unfocused_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 2, 1, None),
    ) else {
        panic!("expected a validated candidate");
    };
    let unfocused = match host.apply(MonotonicTick::new(10), unfocused_candidate) {
        ApplyOutcome::Applied(applied) => applied,
        other => panic!("expected an applied plan, got {other:?}"),
    };
    assert_eq!(unfocused.object, object(11));
    assert_eq!(unfocused.plan, decoration_plan(None));
}

#[test]
fn missing_required_field_skips_the_call_and_keeps_base_behavior() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    let projected = host.active_view(instance).expect("published view").clone();
    let entry = projected.object(object(10)).expect("allowed object");
    assert_eq!(entry.focus, None);
    assert!(!entry.has_field(ViewField::Focus));
    assert!(entry.has_field(ViewField::VisibleRect));

    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::MissingRequiredField(
            ViewField::Focus
        ))
    );

    // A compositor offer without the field capability never negotiates that field.
    let mut narrowed = new_host();
    let narrow_instance = install_disabled(&mut narrowed, decoration_manifest());
    narrowed
        .enable(enable_request(narrow_instance))
        .expect("enable accepted");
    let outcome = narrowed
        .negotiate(
            narrow_instance,
            &offer(
                &[(1, 0)],
                &[ids::ENTRY_DECORATION],
                &[ids::FIELD_VISIBLE_RECT],
            ),
        )
        .expect("offer accepted");
    let NegotiationOutcome::Enabled { capabilities, .. } = outcome else {
        panic!("expected enabled negotiation, got {outcome:?}");
    };
    assert!(!capabilities.contains(&capability(ids::FIELD_FOCUS)));
    assert!(capabilities.contains(&capability(ids::FIELD_VISIBLE_RECT)));
}

#[test]
fn old_rect_plan_is_discarded_after_snapshot_changes_while_focus_permission_holds() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(old_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 1, 1, Some(border(2.0, "#ffffff"))),
    ) else {
        panic!("expected a validated candidate");
    };

    // Only the rect changes; the focus permission stays valid.
    host.publish_view(
        instance,
        snapshot(2, vec![window(10, true, (10.0, 10.0, 120.0, 60.0), 1)]),
    )
    .expect("view published");
    assert_eq!(
        host.apply(MonotonicTick::new(10), old_candidate),
        ApplyOutcome::Discarded(ApplyRejection::SnapshotStale)
    );

    // A plan recomputed for the new snapshot applies against revision 2.
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 2, 2, 10, 2)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(new_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 2, 2, Some(border(3.0, "#000000"))),
    ) else {
        panic!("expected a validated candidate");
    };
    let applied = match host.apply(MonotonicTick::new(10), new_candidate) {
        ApplyOutcome::Applied(applied) => applied,
        other => panic!("expected an applied plan, got {other:?}"),
    };
    assert_eq!(applied.snapshot_revision, snapshot_rev(2));

    // Changing only the output view also invalidates plans bound to the older snapshot.
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 3, 3, 10, 2)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(output_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 3, 3, Some(border(1.0, "#ffffff"))),
    ) else {
        panic!("expected a validated candidate");
    };
    host.publish_view(
        instance,
        snapshot(3, vec![window(10, true, (10.0, 10.0, 120.0, 60.0), 2)]),
    )
    .expect("view published");
    assert_eq!(
        host.apply(MonotonicTick::new(10), output_candidate),
        ApplyOutcome::Discarded(ApplyRejection::SnapshotStale)
    );
}

#[test]
fn capability_revocation_seals_new_calls_and_voids_queued_and_late_plans() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));

    let outcome = host.revoke(Revocation {
        cause: RevocationCause::CapabilityWithdrawn,
        scope: RevocationScope::Capability {
            instance,
            entry: entry_id("decoration.border"),
        },
    });
    assert_eq!(outcome.voided_requests, vec![request_id(1)]);
    assert_eq!(outcome.disabled_instances, vec![instance]);
    assert_eq!(outcome.retained_tickets, 0);
    assert_eq!(host.instance_state(instance), Some(InstanceState::Disabled));
    assert!(host.active_view(instance).is_none());

    let late_reply = decoration_reply(instance, 1, 1, Some(border(2.0, "#ffffff")));
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), late_reply),
        ReplyOutcome::Rejected(ReplyRejection::Voided)
    );
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 2, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::InstanceNotActive)
    );

    // A candidate validated before revocation is not applied afterwards.
    let mut late_host = new_host();
    let late_instance = install_enable_activate(&mut late_host, decoration_manifest());
    late_host
        .bind(
            late_instance,
            binding_for(
                late_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                1000,
            ),
        )
        .expect("bind accepted");
    late_host
        .publish_view(
            late_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert!(matches!(
        late_host.dispatch(
            MonotonicTick::new(10),
            decoration_call(late_instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(stale_candidate) = late_host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(late_instance, 1, 1, Some(border(2.0, "#ffffff"))),
    ) else {
        panic!("expected a validated candidate");
    };
    late_host.revoke(Revocation {
        cause: RevocationCause::CapabilityWithdrawn,
        scope: RevocationScope::Capability {
            instance: late_instance,
            entry: entry_id("decoration.border"),
        },
    });
    assert_eq!(
        late_host.apply(MonotonicTick::new(10), stale_candidate),
        ApplyOutcome::Discarded(ApplyRejection::Voided)
    );
}

#[test]
fn object_and_session_revocation_only_touch_their_scope() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10, 11], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(
            1,
            vec![
                window(10, true, (0.0, 0.0, 100.0, 50.0), 1),
                window(11, true, (120.0, 0.0, 100.0, 50.0), 1),
            ],
        ),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 2, 1, 11, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));

    let outcome = host.revoke(Revocation {
        cause: RevocationCause::ObjectRetired,
        scope: RevocationScope::Object(object(10)),
    });
    assert_eq!(outcome.voided_requests, vec![request_id(1)]);
    assert!(outcome.disabled_instances.is_empty());
    assert_eq!(outcome.retained_tickets, 0);
    assert_eq!(host.instance_state(instance), Some(InstanceState::Active));

    // The retired object is rejected while the other object keeps working.
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 3, 2, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::ObjectRetired)
    );
    assert_eq!(
        host.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(instance, 1, 1, None)
        ),
        ReplyOutcome::Rejected(ReplyRejection::Voided)
    );
    let ReplyOutcome::Candidate(other_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 2, 1, None),
    ) else {
        panic!("expected a validated candidate");
    };
    assert!(matches!(
        host.apply(MonotonicTick::new(10), other_candidate),
        ApplyOutcome::Applied(_)
    ));

    // Session revocation seals every instance and resets the target directory.
    let second = install_enable_activate(&mut host, decoration_manifest());
    host.bind(
        second,
        binding_for(second, "decoration.border", &fields, &[], &[11], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        second,
        snapshot(1, vec![window(11, true, (0.0, 0.0, 10.0, 10.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(MonotonicTick::new(10), decoration_call(second, 4, 1, 11, 1)),
        InvocationOutcome::Dispatched(_)
    ));
    let outcome = host.revoke(Revocation {
        cause: RevocationCause::Lock,
        scope: RevocationScope::Session,
    });
    assert_eq!(outcome.disabled_instances, vec![instance, second]);
    assert_eq!(outcome.voided_requests, vec![request_id(4)]);
    assert_eq!(host.instance_state(instance), Some(InstanceState::Disabled));
    assert_eq!(host.instance_state(second), Some(InstanceState::Disabled));

    host.enable(enable_request(second))
        .expect("enable accepted");
    host.negotiate(second, &compositor_offer())
        .expect("offer accepted");
    host.activate(second, true).expect("activation evaluated");
    assert_eq!(
        host.bind(
            second,
            binding_for(second, "decoration.border", &fields, &[], &[11], 1000)
        ),
        Err(BindRejection::TargetUnavailable)
    );
    host.register_target(target(1), target_gen(1));
    host.bind(
        second,
        binding_for(second, "decoration.border", &fields, &[], &[11], 1000),
    )
    .expect("bind accepted");
}

#[test]
fn reconnect_requires_fresh_negotiation_and_rejects_old_connection_results() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));

    assert_eq!(
        host.reconnect(session(), session_gen(1), connection(1)),
        Err(ReconnectRejection::ConnectionNotFresh)
    );
    let receipt = host
        .reconnect(session(), session_gen(1), connection(2))
        .expect("fresh connection accepted");
    assert_eq!(receipt.session, session());
    assert_eq!(receipt.session_generation, session_gen(1));
    assert_eq!(receipt.connection, connection(2));
    assert_eq!(receipt.disabled_instances, vec![instance]);
    assert_eq!(receipt.voided_requests, vec![request_id(1)]);
    assert_eq!(receipt.retained_tickets, 0);
    assert_eq!(host.connection(), connection(2));

    // Results and calls from the old connection are rejected.
    assert_eq!(
        host.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(instance, 1, 1, None)
        ),
        ReplyOutcome::Rejected(ReplyRejection::Voided)
    );
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 2, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::InstanceNotActive)
    );

    // The new connection needs fresh negotiation, binding and target facts.
    host.enable(enable_request(instance))
        .expect("enable accepted");
    assert!(matches!(
        host.negotiate(instance, &compositor_offer())
            .expect("offer accepted"),
        NegotiationOutcome::Enabled { .. }
    ));
    assert!(matches!(
        host.activate(instance, true).expect("activation evaluated"),
        ActivateOutcome::Active(_)
    ));
    assert_eq!(
        host.bind(
            instance,
            binding_for(instance, "decoration.border", &fields, &[], &[10], 1000)
        ),
        Err(BindRejection::TargetUnavailable)
    );
    host.register_target(target(1), target_gen(1));
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 3, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
}

#[test]
fn read_ticket_needs_separate_grant_and_settles_once_under_original_permission() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    let sampling =
        SamplingRange::new(LogicalRect::new(10.0, 10.0, 20.0, 20.0).expect("valid rect"));
    let request =
        |instance_generation: u64, object_generation: u64, purpose: &str, range: SamplingRange| {
            ReadTicketRequest {
                instance,
                instance_generation: instance_gen(instance_generation),
                object: object(10),
                object_generation: object_gen(object_generation),
                purpose: Purpose::new(purpose).expect("valid purpose"),
                sampling: range,
            }
        };
    assert_eq!(
        host.grant_read(MonotonicTick::new(10), request(1, 1, "other", sampling)),
        Err(PixelRejection::PurposeNotAuthorized)
    );
    let outside = SamplingRange::new(LogicalRect::new(90.0, 0.0, 20.0, 10.0).expect("valid rect"));
    assert_eq!(
        host.grant_read(MonotonicTick::new(10), request(1, 1, "preview", outside)),
        Err(PixelRejection::SamplingOutOfRange)
    );
    assert_eq!(
        host.grant_read(MonotonicTick::new(10), request(2, 1, "preview", sampling)),
        Err(PixelRejection::WrongGeneration)
    );
    assert_eq!(
        host.grant_read(MonotonicTick::new(10), request(1, 2, "preview", sampling)),
        Err(PixelRejection::ObjectNotAvailable)
    );
    assert_eq!(
        host.grant_read(
            MonotonicTick::new(10),
            ReadTicketRequest {
                instance: instance_ref(99),
                ..request(1, 1, "preview", sampling)
            }
        ),
        Err(PixelRejection::UnknownInstance)
    );

    let ticket = host
        .grant_read(MonotonicTick::new(10), request(1, 1, "preview", sampling))
        .expect("ticket granted");
    assert_eq!(ticket.id, ReadTicketId::from_raw(1).expect("non-zero"));
    assert_eq!(ticket.granted_at, MonotonicTick::new(10));
    assert_eq!(ticket.expires_at, MonotonicTick::new(1000));
    assert_eq!(
        ticket.purpose,
        Purpose::new("preview").expect("valid purpose")
    );
    assert_eq!(ticket.sampling, sampling);

    // Revocation seals calls, but a held ticket still settles once under its original grant.
    let outcome = host.revoke(Revocation {
        cause: RevocationCause::Deactivated,
        scope: RevocationScope::Instance(instance),
    });
    assert_eq!(outcome.retained_tickets, 1);
    assert_eq!(
        host.settle_ticket(MonotonicTick::new(20), ticket.id),
        ReadTicketOutcome::Settled(SettledRead {
            ticket: ticket.id,
            object: object(10),
            object_generation: object_gen(1),
            purpose: Purpose::new("preview").expect("valid purpose"),
            sampling,
            settled_at: MonotonicTick::new(20),
        })
    );
    assert_eq!(
        host.settle_ticket(MonotonicTick::new(20), ticket.id),
        ReadTicketOutcome::Rejected(PixelRejection::AlreadySettled)
    );
    assert_eq!(
        host.settle_ticket(
            MonotonicTick::new(20),
            ReadTicketId::from_raw(99).expect("non-zero")
        ),
        ReadTicketOutcome::Rejected(PixelRejection::UnknownTicket)
    );
    assert_eq!(
        host.grant_read(MonotonicTick::new(20), request(1, 1, "preview", sampling)),
        Err(PixelRejection::InstanceNotActive)
    );

    // Expired grants and retired objects reject settlement.
    let mut expiring = new_host();
    let expiring_instance = install_enable_activate(&mut expiring, decoration_manifest());
    expiring
        .bind(
            expiring_instance,
            binding_for(
                expiring_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                50,
            ),
        )
        .expect("bind accepted");
    expiring
        .publish_view(
            expiring_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    let expiring_ticket = expiring
        .grant_read(
            MonotonicTick::new(10),
            ReadTicketRequest {
                instance: expiring_instance,
                instance_generation: instance_gen(1),
                object: object(10),
                object_generation: object_gen(1),
                purpose: Purpose::new("preview").expect("valid purpose"),
                sampling,
            },
        )
        .expect("ticket granted");
    assert_eq!(
        expiring.settle_ticket(MonotonicTick::new(50), expiring_ticket.id),
        ReadTicketOutcome::Rejected(PixelRejection::Expired)
    );
    assert_eq!(
        expiring.grant_read(
            MonotonicTick::new(50),
            ReadTicketRequest {
                instance: expiring_instance,
                instance_generation: instance_gen(1),
                object: object(10),
                object_generation: object_gen(1),
                purpose: Purpose::new("preview").expect("valid purpose"),
                sampling,
            }
        ),
        Err(PixelRejection::Expired)
    );

    let mut retiring = new_host();
    let retiring_instance = install_enable_activate(&mut retiring, decoration_manifest());
    retiring
        .bind(
            retiring_instance,
            binding_for(
                retiring_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                1000,
            ),
        )
        .expect("bind accepted");
    retiring
        .publish_view(
            retiring_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    let retiring_ticket = retiring
        .grant_read(
            MonotonicTick::new(10),
            ReadTicketRequest {
                instance: retiring_instance,
                instance_generation: instance_gen(1),
                object: object(10),
                object_generation: object_gen(1),
                purpose: Purpose::new("preview").expect("valid purpose"),
                sampling,
            },
        )
        .expect("ticket granted");
    retiring.revoke(Revocation {
        cause: RevocationCause::ObjectRetired,
        scope: RevocationScope::Object(object(10)),
    });
    assert_eq!(
        retiring.settle_ticket(MonotonicTick::new(20), retiring_ticket.id),
        ReadTicketOutcome::Rejected(PixelRejection::ObjectRetired)
    );
}

#[test]
fn read_tickets_require_negotiation_binding_and_active_instance() {
    let mut host = new_host();
    let instance = install_disabled(&mut host, decoration_manifest());
    let sampling = SamplingRange::new(LogicalRect::new(0.0, 0.0, 10.0, 10.0).expect("valid rect"));
    let request = ReadTicketRequest {
        instance,
        instance_generation: instance_gen(1),
        object: object(10),
        object_generation: object_gen(1),
        purpose: Purpose::new("preview").expect("valid purpose"),
        sampling,
    };
    assert_eq!(
        host.grant_read(MonotonicTick::new(10), request.clone()),
        Err(PixelRejection::InstanceNotActive)
    );
    host.enable(enable_request(instance))
        .expect("enable accepted");
    host.negotiate(instance, &compositor_offer())
        .expect("offer accepted");
    host.activate(instance, true).expect("activation evaluated");
    assert_eq!(
        host.grant_read(MonotonicTick::new(10), request.clone()),
        Err(PixelRejection::NotBound)
    );

    // Without a negotiated pixel.read capability the optional pixel path stays closed.
    let mut narrow_host = new_host();
    let narrow_instance = install_disabled(&mut narrow_host, decoration_manifest());
    narrow_host
        .enable(enable_request(narrow_instance))
        .expect("enable accepted");
    let narrow = offer(
        &[(1, 0)],
        &[ids::ENTRY_DECORATION],
        &[ids::FIELD_FOCUS, ids::FIELD_VISIBLE_RECT],
    );
    narrow_host
        .negotiate(narrow_instance, &narrow)
        .expect("offer accepted");
    narrow_host
        .activate(narrow_instance, true)
        .expect("activation evaluated");
    narrow_host
        .bind(
            narrow_instance,
            binding_for(
                narrow_instance,
                "decoration.border",
                &[ViewField::Focus, ViewField::VisibleRect],
                &[],
                &[10],
                1000,
            ),
        )
        .expect("bind accepted");
    narrow_host
        .publish_view(
            narrow_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert_eq!(
        narrow_host.grant_read(
            MonotonicTick::new(10),
            ReadTicketRequest {
                instance: narrow_instance,
                ..request
            }
        ),
        Err(PixelRejection::NotNegotiated)
    );
}

#[test]
fn pause_resume_overrun_and_safe_mode_seal_effects_without_touching_other_instances() {
    let mut host = new_host();
    let first = install_enable_activate(&mut host, decoration_manifest());
    let second = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    for instance in [first, second] {
        host.bind(
            instance,
            binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
        )
        .expect("bind accepted");
        host.publish_view(
            instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    }
    assert!(matches!(
        host.dispatch(MonotonicTick::new(10), decoration_call(first, 1, 1, 10, 1)),
        InvocationOutcome::Dispatched(_)
    ));

    let paused = host
        .pause(first, PauseReason::Pause)
        .expect("pause accepted");
    assert_eq!(paused.state, InstanceState::Paused);
    assert_eq!(paused.voided_requests, vec![request_id(1)]);
    assert_eq!(host.instance_state(first), Some(InstanceState::Paused));
    assert_eq!(host.instance_state(second), Some(InstanceState::Active));
    assert_eq!(
        host.resume(first, ResumeCheck::current(false, true)),
        Err(ResumeRejection::NotCurrent)
    );
    assert_eq!(
        host.resume(first, ResumeCheck::current(true, true))
            .expect("resume accepted")
            .state,
        InstanceState::Active
    );
    assert_eq!(
        host.resume(first, ResumeCheck::current(true, true)),
        Err(ResumeRejection::Lifecycle(LifecycleError {
            state: InstanceState::Active,
            action: "resume",
        }))
    );

    assert!(matches!(
        host.dispatch(MonotonicTick::new(10), decoration_call(first, 2, 2, 10, 1)),
        InvocationOutcome::Dispatched(_)
    ));
    assert_eq!(
        host.report_overrun(first).expect("overrun handled"),
        OverrunOutcome::Paused {
            instance: first,
            state: InstanceState::Paused,
        }
    );
    assert_eq!(
        host.report_overrun(first).expect("overrun handled"),
        OverrunOutcome::Disabled {
            instance: first,
            state: InstanceState::Disabled,
            effects_sealed: true,
        }
    );
    assert!(host.active_view(first).is_none());

    assert!(matches!(
        host.dispatch(MonotonicTick::new(10), decoration_call(second, 3, 1, 10, 1)),
        InvocationOutcome::Dispatched(_)
    ));
    let report = host.enter_safe_mode();
    assert_eq!(report.disabled_instances, vec![second]);
    assert_eq!(report.voided_requests, vec![request_id(3)]);
    assert_eq!(report.retained_tickets, 0);
    assert_eq!(host.instance_state(first), Some(InstanceState::Disabled));
    assert_eq!(host.instance_state(second), Some(InstanceState::Disabled));

    // Unloading one disabled instance leaves the other untouched.
    let receipt = host.unload(first).expect("disabled instance unloads");
    assert_eq!(receipt.state, InstanceState::Unloaded);
    assert_eq!(receipt.remaining_instances, 1);
    assert_eq!(host.instance_state(first), None);
    assert_eq!(host.instance_state(second), Some(InstanceState::Disabled));
    assert_eq!(
        host.unload(first),
        Err(UnloadRejection::UnknownInstance(first))
    );

    // Unloading an active instance is rejected until it is disabled.
    let mut active_host = new_host();
    let active = install_enable_activate(&mut active_host, decoration_manifest());
    assert_eq!(
        active_host.unload(active),
        Err(UnloadRejection::Lifecycle(LifecycleError {
            state: InstanceState::Active,
            action: "unload",
        }))
    );
    assert_eq!(
        active_host.pause(instance_ref(99), PauseReason::Pause),
        Err(PauseRejection::UnknownInstance(instance_ref(99)))
    );
    assert_eq!(
        active_host.report_overrun(instance_ref(99)),
        Err(PauseRejection::UnknownInstance(instance_ref(99)))
    );
    assert_eq!(
        active_host.resume(instance_ref(99), ResumeCheck::current(true, true)),
        Err(ResumeRejection::UnknownInstance(instance_ref(99)))
    );
}

#[test]
fn package_update_switches_validated_version_and_keeps_or_falls_back() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    let invalid_update = VersionUpdate {
        manifest: manifest_with_entries(Vec::new()),
        config_generation: config_gen(2),
        config_revision: config_rev(2),
        prevalidated: true,
    };
    assert_eq!(
        host.update_package(MonotonicTick::new(10), instance, invalid_update),
        Ok(VersionSwitchOutcome::OldVersionKept {
            instance,
            package_version: PackageVersion::new(1, 0, 0),
            reason: UpdateFailure::InvalidManifest(ManifestError::NoEntries),
        })
    );
    assert_eq!(host.instance_state(instance), Some(InstanceState::Active));
    assert_eq!(
        host.instance_manifest(instance).expect("manifest").version,
        PackageVersion::new(1, 0, 0)
    );

    let mut next_manifest = decoration_manifest();
    next_manifest.version = PackageVersion::new(1, 1, 0);
    let unvalidated = VersionUpdate {
        manifest: next_manifest.clone(),
        config_generation: config_gen(2),
        config_revision: config_rev(2),
        prevalidated: false,
    };
    assert_eq!(
        host.update_package(MonotonicTick::new(10), instance, unvalidated),
        Ok(VersionSwitchOutcome::OldVersionKept {
            instance,
            package_version: PackageVersion::new(1, 0, 0),
            reason: UpdateFailure::NotPrevalidated,
        })
    );

    let switched = host
        .update_package(
            MonotonicTick::new(10),
            instance,
            VersionUpdate {
                manifest: next_manifest,
                config_generation: config_gen(2),
                config_revision: config_rev(2),
                prevalidated: true,
            },
        )
        .expect("update evaluated");
    assert_eq!(
        switched,
        VersionSwitchOutcome::Switched(ActivateReceipt {
            instance,
            instance_generation: instance_gen(1),
            config_generation: config_gen(2),
            config_revision: config_rev(2),
            state: InstanceState::Active,
        })
    );
    assert_eq!(
        host.instance_manifest(instance).expect("manifest").version,
        PackageVersion::new(1, 1, 0)
    );

    // A failed update on an expired permission falls back to base behavior.
    let mut expiring = new_host();
    let expiring_instance = install_enable_activate(&mut expiring, decoration_manifest());
    expiring
        .bind(
            expiring_instance,
            binding_for(
                expiring_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                50,
            ),
        )
        .expect("bind accepted");
    expiring
        .publish_view(
            expiring_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert_eq!(
        expiring.update_package(
            MonotonicTick::new(60),
            expiring_instance,
            VersionUpdate {
                manifest: manifest_with_entries(Vec::new()),
                config_generation: config_gen(2),
                config_revision: config_rev(2),
                prevalidated: true,
            },
        ),
        Ok(VersionSwitchOutcome::FallbackBase {
            instance: expiring_instance,
            reason: UpdateFailure::InvalidManifest(ManifestError::NoEntries),
        })
    );
    assert_eq!(
        expiring.instance_state(expiring_instance),
        Some(InstanceState::Disabled)
    );
    assert!(expiring.active_view(expiring_instance).is_none());

    assert_eq!(
        host.update_package(
            MonotonicTick::new(10),
            instance_ref(99),
            VersionUpdate {
                manifest: decoration_manifest(),
                config_generation: config_gen(2),
                config_revision: config_rev(2),
                prevalidated: true,
            },
        ),
        Err(VersionSwitchError::UnknownInstance(instance_ref(99)))
    );
}

#[test]
fn dispatch_gates_reject_wrong_generation_deadlines_grants_and_limits() {
    let mut host = new_host();
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance_ref(99), 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::UnknownInstance)
    );

    let instance = install_disabled(&mut host, decoration_manifest());
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::InstanceNotActive)
    );
    host.enable(enable_request(instance))
        .expect("enable accepted");
    host.negotiate(instance, &compositor_offer())
        .expect("offer accepted");
    host.activate(instance, true).expect("activation evaluated");
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::NotBound)
    );

    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10, 11], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(
            1,
            vec![
                window(10, true, (0.0, 0.0, 100.0, 50.0), 1),
                window(11, true, (120.0, 0.0, 100.0, 50.0), 1),
            ],
        ),
    )
    .expect("view published");

    let base = decoration_call(instance, 100, 1, 10, 1);
    let mut wrong_instance_generation = base.clone();
    wrong_instance_generation.instance_generation = instance_gen(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_instance_generation),
        InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch)
    );
    let mut wrong_session = base.clone();
    wrong_session.session = SessionReference::from_raw(2).expect("non-zero");
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_session),
        InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch)
    );
    let mut wrong_session_generation = base.clone();
    wrong_session_generation.session_generation = session_gen(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_session_generation),
        InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch)
    );
    let mut wrong_clock = base.clone();
    wrong_clock.deadline = Deadline::new(
        ClockId::new("other-clock").expect("valid"),
        MonotonicTick::new(100),
    );
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_clock),
        InvocationOutcome::NotDispatched(NotDispatchedReason::ClockMismatch)
    );
    assert_eq!(
        host.dispatch(MonotonicTick::new(100), base.clone()),
        InvocationOutcome::NotDispatched(NotDispatchedReason::DeadlineExpired)
    );
    let mut wrong_config_generation = base.clone();
    wrong_config_generation.config_generation = config_gen(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_config_generation),
        InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch)
    );
    let mut wrong_config_revision = base.clone();
    wrong_config_revision.config_revision = config_rev(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_config_revision),
        InvocationOutcome::NotDispatched(NotDispatchedReason::StaleRevision)
    );
    let mut unknown_entry = base.clone();
    unknown_entry.entry = entry_id("missing.entry");
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), unknown_entry),
        InvocationOutcome::NotDispatched(NotDispatchedReason::UnknownEntry)
    );
    let mut wrong_capability = base.clone();
    wrong_capability.capability = capability(ids::ENTRY_LAYOUT);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_capability),
        InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityNotGranted)
    );
    let mut wrong_capability_generation = base.clone();
    wrong_capability_generation.capability_generation = cap_gen(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_capability_generation),
        InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch)
    );
    let mut wrong_snapshot = base.clone();
    wrong_snapshot.snapshot_revision = snapshot_rev(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_snapshot),
        InvocationOutcome::NotDispatched(NotDispatchedReason::SnapshotMismatch)
    );
    let mut wrong_object_generation = base.clone();
    wrong_object_generation.object_generation = object_gen(2);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), wrong_object_generation),
        InvocationOutcome::NotDispatched(NotDispatchedReason::GenerationMismatch)
    );
    let mut missing_object = base.clone();
    missing_object.object = object(77);
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), missing_object),
        InvocationOutcome::NotDispatched(NotDispatchedReason::ObjectNotInSnapshot)
    );
    let mut over_limit = base.clone();
    over_limit.limit.max_nodes = 1;
    assert_eq!(
        host.dispatch(MonotonicTick::new(10), over_limit),
        InvocationOutcome::NotDispatched(NotDispatchedReason::LimitExceeded)
    );

    // Entry not granted by the projection: the package declares a second entry
    // but the binding only grants decoration.border.
    let mut two_entry_host = new_host();
    let two_entry_manifest = manifest_with_entries(vec![
        entry_spec(
            "decoration.border",
            EntryCategory::Decoration,
            &[ViewField::Focus, ViewField::VisibleRect],
        ),
        entry_spec(
            "decoration.shadow",
            EntryCategory::Decoration,
            &[ViewField::Focus, ViewField::VisibleRect],
        ),
    ]);
    let two_entry_instance = install_enable_activate(&mut two_entry_host, two_entry_manifest);
    two_entry_host
        .bind(
            two_entry_instance,
            binding_for(
                two_entry_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                1000,
            ),
        )
        .expect("bind accepted");
    two_entry_host
        .publish_view(
            two_entry_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert_eq!(
        two_entry_host.dispatch(
            MonotonicTick::new(10),
            invocation(
                two_entry_instance,
                1,
                1,
                "decoration.shadow",
                ids::ENTRY_DECORATION,
                10,
                1,
            ),
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::EntryNotGranted)
    );

    // Capability expiry is checked before dispatch.
    let mut expiring = new_host();
    let expiring_instance = install_enable_activate(&mut expiring, decoration_manifest());
    expiring
        .bind(
            expiring_instance,
            binding_for(
                expiring_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                50,
            ),
        )
        .expect("bind accepted");
    expiring
        .publish_view(
            expiring_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert_eq!(
        expiring.dispatch(
            MonotonicTick::new(50),
            decoration_call(expiring_instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityExpired)
    );

    // Queue depth is bounded and duplicate or stale requests are rejected.
    let mut bounded = host_with(HostLimits {
        max_queue_depth: 1,
        ..HostLimits::default()
    });
    bounded.register_target(target(1), target_gen(1));
    let bounded_instance = install_enable_activate(&mut bounded, decoration_manifest());
    bounded
        .bind(
            bounded_instance,
            binding_for(
                bounded_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                1000,
            ),
        )
        .expect("bind accepted");
    bounded
        .publish_view(
            bounded_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert!(matches!(
        bounded.dispatch(
            MonotonicTick::new(10),
            decoration_call(bounded_instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    assert_eq!(
        bounded.dispatch(
            MonotonicTick::new(10),
            decoration_call(bounded_instance, 1, 2, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::DuplicateRequest)
    );
    assert_eq!(
        bounded.dispatch(
            MonotonicTick::new(10),
            decoration_call(bounded_instance, 2, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::StaleRevision)
    );
    assert_eq!(
        bounded.dispatch(
            MonotonicTick::new(10),
            decoration_call(bounded_instance, 3, 2, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::QueueFull)
    );
}

#[test]
fn reply_validation_rejects_unknown_duplicate_wrong_generation_shape_and_failure() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    assert_eq!(
        host.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(instance, 99, 1, None)
        ),
        ReplyOutcome::Rejected(ReplyRejection::UnknownRequest)
    );
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let mut wrong_instance = decoration_reply(instance, 1, 1, None);
    wrong_instance.instance = instance_ref(2);
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), wrong_instance),
        ReplyOutcome::Rejected(ReplyRejection::WrongInstance)
    );
    let mut wrong_generation = decoration_reply(instance, 1, 1, None);
    wrong_generation.instance_generation = instance_gen(2);
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), wrong_generation),
        ReplyOutcome::Rejected(ReplyRejection::WrongGeneration)
    );
    let mut wrong_revision = decoration_reply(instance, 1, 1, None);
    wrong_revision.request_revision = request_rev(2);
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), wrong_revision),
        ReplyOutcome::Rejected(ReplyRejection::RevisionMismatch)
    );
    assert_eq!(
        host.receive_reply(
            MonotonicTick::new(100),
            decoration_reply(instance, 1, 1, Some(border(2.0, "#ffffff")))
        ),
        ReplyOutcome::Rejected(ReplyRejection::DeadlineExpired)
    );

    // A plan of the wrong category is rejected by shape.
    let layout = ExtensionPlan::Layout(LayoutPlan {
        geometry: LogicalRect::new(0.0, 0.0, 10.0, 10.0).expect("valid rect"),
    });
    let wrong_shape = ExtensionReply {
        correlation: request_id(1),
        request_revision: request_rev(1),
        instance,
        instance_generation: instance_gen(1),
        body: ReplyBody::Plan(layout),
    };
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), wrong_shape),
        ReplyOutcome::Rejected(ReplyRejection::ShapeMismatch {
            expected: EntryCategory::Decoration,
            found: EntryCategory::Layout,
        })
    );

    // An invalid plan value is rejected after shape validation.
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 2, 2, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    assert_eq!(
        host.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(instance, 2, 2, Some(border(-1.0, "#ffffff")))
        ),
        ReplyOutcome::Rejected(ReplyRejection::InvalidPlan)
    );

    // A valid reply produces a candidate; the same correlation is a duplicate.
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 3, 3, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let reply = decoration_reply(instance, 3, 3, Some(border(2.0, "#ffffff")));
    let ReplyOutcome::Candidate(candidate) =
        host.receive_reply(MonotonicTick::new(10), reply.clone())
    else {
        panic!("expected a validated candidate");
    };
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), reply),
        ReplyOutcome::Rejected(ReplyRejection::DuplicateReply)
    );
    assert_eq!(
        host.apply(MonotonicTick::new(10), candidate.clone()),
        ApplyOutcome::Applied(AppliedPlan {
            correlation: request_id(3),
            request_revision: request_rev(3),
            config_revision: config_rev(1),
            entry: entry_id("decoration.border"),
            object: object(10),
            object_generation: object_gen(1),
            snapshot_revision: snapshot_rev(1),
            plan: decoration_plan(Some(border(2.0, "#ffffff"))),
        })
    );
    assert_eq!(
        host.apply(MonotonicTick::new(10), candidate),
        ApplyOutcome::Discarded(ApplyRejection::DuplicateResult)
    );

    // An extension failure returns the failure without producing a candidate.
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 4, 4, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let failure = ExtensionReply {
        correlation: request_id(4),
        request_revision: request_rev(4),
        instance,
        instance_generation: instance_gen(1),
        body: ReplyBody::Failure(ExtensionFailure {
            message: "cannot compute border".to_string(),
        }),
    };
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), failure),
        ReplyOutcome::Failure(ExtensionFailure {
            message: "cannot compute border".to_string(),
        })
    );
}

#[test]
fn apply_revalidates_generations_grants_snapshot_deadline_and_ordering() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    let validate_candidate = |host: &mut SessionHost, correlation: u64, request_revision: u64| {
        assert!(matches!(
            host.dispatch(
                MonotonicTick::new(10),
                decoration_call(instance, correlation, request_revision, 10, 1)
            ),
            InvocationOutcome::Dispatched(_)
        ));
        let ReplyOutcome::Candidate(candidate) = host.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(instance, correlation, request_revision, None),
        ) else {
            panic!("expected a validated candidate");
        };
        candidate
    };

    // Tampered candidate facts are rejected.
    let mut tampered_snapshot = validate_candidate(&mut host, 1, 1);
    tampered_snapshot.snapshot_revision = snapshot_rev(2);
    assert_eq!(
        host.apply(MonotonicTick::new(10), tampered_snapshot),
        ApplyOutcome::Discarded(ApplyRejection::InvalidPlan)
    );
    let mut tampered_generation = validate_candidate(&mut host, 2, 2);
    tampered_generation.instance_generation = instance_gen(2);
    assert_eq!(
        host.apply(MonotonicTick::new(10), tampered_generation),
        ApplyOutcome::FallbackBase(ApplyRejection::GenerationMismatch)
    );
    let mut tampered_config = validate_candidate(&mut host, 3, 3);
    tampered_config.config_revision = config_rev(2);
    assert_eq!(
        host.apply(MonotonicTick::new(10), tampered_config),
        ApplyOutcome::FallbackBase(ApplyRejection::ConfigRevisionMismatch)
    );
    let mut tampered_plan = validate_candidate(&mut host, 4, 4);
    tampered_plan.plan = decoration_plan(Some(border(-1.0, "#ffffff")));
    assert_eq!(
        host.apply(MonotonicTick::new(10), tampered_plan),
        ApplyOutcome::Discarded(ApplyRejection::InvalidPlan)
    );

    // A revoked target invalidates a previously validated candidate.
    let target_candidate = validate_candidate(&mut host, 5, 5);
    host.revoke_target(target(1));
    assert_eq!(
        host.apply(MonotonicTick::new(10), target_candidate),
        ApplyOutcome::FallbackBase(ApplyRejection::TargetUnavailable)
    );
    host.register_target(target(1), target_gen(1));

    // Expired deadlines and permissions reject at apply time.
    let deadline_candidate = validate_candidate(&mut host, 6, 6);
    assert_eq!(
        host.apply(MonotonicTick::new(100), deadline_candidate),
        ApplyOutcome::FallbackBase(ApplyRejection::DeadlineExpired)
    );
    let mut expiring = new_host();
    let expiring_instance = install_enable_activate(&mut expiring, decoration_manifest());
    expiring
        .bind(
            expiring_instance,
            binding_for(
                expiring_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                50,
            ),
        )
        .expect("bind accepted");
    expiring
        .publish_view(
            expiring_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    assert!(matches!(
        expiring.dispatch(
            MonotonicTick::new(10),
            decoration_call(expiring_instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(expiring_candidate) = expiring.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(expiring_instance, 1, 1, None),
    ) else {
        panic!("expected a validated candidate");
    };
    assert_eq!(
        expiring.apply(MonotonicTick::new(60), expiring_candidate),
        ApplyOutcome::FallbackBase(ApplyRejection::CapabilityExpired)
    );

    // Results apply monotonically per entry and object; older or duplicate results do not overwrite.
    let mut ordered = new_host();
    let ordered_instance = install_enable_activate(&mut ordered, decoration_manifest());
    ordered
        .bind(
            ordered_instance,
            binding_for(
                ordered_instance,
                "decoration.border",
                &fields,
                &[],
                &[10],
                1000,
            ),
        )
        .expect("bind accepted");
    ordered
        .publish_view(
            ordered_instance,
            snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
        )
        .expect("view published");
    let mut first_candidate = None;
    let mut second_candidate = None;
    for (correlation, revision) in [(1, 1), (2, 2)] {
        assert!(matches!(
            ordered.dispatch(
                MonotonicTick::new(10),
                decoration_call(ordered_instance, correlation, revision, 10, 1)
            ),
            InvocationOutcome::Dispatched(_)
        ));
        let ReplyOutcome::Candidate(candidate) = ordered.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(ordered_instance, correlation, revision, None),
        ) else {
            panic!("expected a validated candidate");
        };
        if correlation == 1 {
            first_candidate = Some(candidate);
        } else {
            second_candidate = Some(candidate);
        }
    }
    assert!(matches!(
        ordered.apply(MonotonicTick::new(10), second_candidate.expect("second")),
        ApplyOutcome::Applied(_)
    ));
    assert_eq!(
        ordered.apply(MonotonicTick::new(10), first_candidate.expect("first")),
        ApplyOutcome::Discarded(ApplyRejection::StaleRevision)
    );
}

#[test]
fn policy_and_gesture_plans_deny_without_granted_action_or_policy_allow() {
    let manifest = manifest_with_entries(vec![
        entry_spec(
            "policy.guard",
            EntryCategory::Policy,
            &[ViewField::Focus, ViewField::VisibleRect],
        ),
        entry_spec(
            "gesture.primary",
            EntryCategory::Gesture,
            &[ViewField::Focus, ViewField::VisibleRect],
        ),
    ]);
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, manifest);
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "policy.guard", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            invocation(instance, 1, 1, "policy.guard", ids::ENTRY_POLICY, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(deny_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        ExtensionReply {
            correlation: request_id(1),
            request_revision: request_rev(1),
            instance,
            instance_generation: instance_gen(1),
            body: ReplyBody::Plan(ExtensionPlan::Policy(PolicyPlan {
                decision: PolicyDecision::Deny,
            })),
        },
    ) else {
        panic!("expected a validated candidate");
    };
    assert_eq!(
        host.apply(MonotonicTick::new(10), deny_candidate),
        ApplyOutcome::Denied(ApplyRejection::PolicyDenied)
    );
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            invocation(instance, 2, 2, "policy.guard", ids::ENTRY_POLICY, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(allow_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        ExtensionReply {
            correlation: request_id(2),
            request_revision: request_rev(2),
            instance,
            instance_generation: instance_gen(1),
            body: ReplyBody::Plan(ExtensionPlan::Policy(PolicyPlan {
                decision: PolicyDecision::NoAdditionalLimit,
            })),
        },
    ) else {
        panic!("expected a validated candidate");
    };
    assert!(matches!(
        host.apply(MonotonicTick::new(10), allow_candidate),
        ApplyOutcome::Applied(_)
    ));

    host.bind(
        instance,
        binding_for(
            instance,
            "gesture.primary",
            &fields,
            &["click"],
            &[10],
            1000,
        ),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            invocation(instance, 3, 1, "gesture.primary", ids::ENTRY_GESTURE, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(gesture_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        ExtensionReply {
            correlation: request_id(3),
            request_revision: request_rev(1),
            instance,
            instance_generation: instance_gen(1),
            body: ReplyBody::Plan(ExtensionPlan::Gesture(GesturePlan {
                intent: ActionId::new("click").expect("valid action"),
                params: ParamMap::new(),
            })),
        },
    ) else {
        panic!("expected a validated candidate");
    };
    assert!(matches!(
        host.apply(MonotonicTick::new(10), gesture_candidate),
        ApplyOutcome::Applied(_)
    ));
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            invocation(instance, 4, 2, "gesture.primary", ids::ENTRY_GESTURE, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(blocked_candidate) = host.receive_reply(
        MonotonicTick::new(10),
        ExtensionReply {
            correlation: request_id(4),
            request_revision: request_rev(2),
            instance,
            instance_generation: instance_gen(1),
            body: ReplyBody::Plan(ExtensionPlan::Gesture(GesturePlan {
                intent: ActionId::new("close").expect("valid action"),
                params: ParamMap::new(),
            })),
        },
    ) else {
        panic!("expected a validated candidate");
    };
    assert_eq!(
        host.apply(MonotonicTick::new(10), blocked_candidate),
        ApplyOutcome::Denied(ApplyRejection::ActionNotAllowed)
    );
}

#[test]
fn effect_plan_budget_excesses_are_reported_by_resource() {
    let mut spec = entry_spec(
        "effect.glow",
        EntryCategory::Effect,
        &[ViewField::VisibleRect],
    );
    spec.cost.max_nodes = 2;
    spec.cost.max_params = 1;
    spec.cost.max_graph_depth = 1;
    spec.params = ParamSchema::new(vec![
        ParamSpec {
            name: ParamName::new("a").expect("valid param name"),
            kind: ParamKind::Integer,
            required: false,
        },
        ParamSpec {
            name: ParamName::new("b").expect("valid param name"),
            kind: ParamKind::Integer,
            required: false,
        },
    ])
    .expect("valid params schema");
    let manifest = manifest_with_entries(vec![spec]);
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, manifest);
    let fields = [ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "effect.glow", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    let node = |name: &str, inputs: Vec<&str>, params: ParamMap| -> PlanNode {
        PlanNode {
            name: NodeName::new(name).expect("valid node name"),
            inputs: inputs
                .into_iter()
                .map(|input| NodeName::new(input).expect("valid node name"))
                .collect(),
            params,
        }
    };
    let reply = |correlation: u64, revision: u64, nodes: Vec<PlanNode>| ExtensionReply {
        correlation: request_id(correlation),
        request_revision: request_rev(revision),
        instance,
        instance_generation: instance_gen(1),
        body: ReplyBody::Plan(ExtensionPlan::Effect(EffectPlan { nodes })),
    };
    let dispatch_effect = |host: &mut SessionHost, correlation: u64, revision: u64| {
        assert!(matches!(
            host.dispatch(
                MonotonicTick::new(10),
                invocation(
                    instance,
                    correlation,
                    revision,
                    "effect.glow",
                    ids::ENTRY_EFFECT,
                    10,
                    1
                )
            ),
            InvocationOutcome::Dispatched(_)
        ));
    };

    dispatch_effect(&mut host, 1, 1);
    let too_many_nodes = vec![
        node("a", Vec::new(), ParamMap::new()),
        node("b", Vec::new(), ParamMap::new()),
        node("c", Vec::new(), ParamMap::new()),
    ];
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), reply(1, 1, too_many_nodes)),
        ReplyOutcome::Rejected(ReplyRejection::BudgetExceeded("nodes".to_string()))
    );

    dispatch_effect(&mut host, 2, 2);
    let mut two_params = ParamMap::new();
    two_params.insert(ParamName::new("a").expect("valid"), ParamValue::Integer(1));
    two_params.insert(ParamName::new("b").expect("valid"), ParamValue::Integer(2));
    let too_many_params = vec![node("a", Vec::new(), two_params)];
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), reply(2, 2, too_many_params)),
        ReplyOutcome::Rejected(ReplyRejection::BudgetExceeded("params".to_string()))
    );

    dispatch_effect(&mut host, 3, 3);
    let too_deep = vec![
        node("a", Vec::new(), ParamMap::new()),
        node("b", vec!["a"], ParamMap::new()),
    ];
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), reply(3, 3, too_deep)),
        ReplyOutcome::Rejected(ReplyRejection::BudgetExceeded("graph_depth".to_string()))
    );

    dispatch_effect(&mut host, 4, 4);
    let cyclic = vec![
        node("a", vec!["b"], ParamMap::new()),
        node("b", vec!["a"], ParamMap::new()),
    ];
    assert_eq!(
        host.receive_reply(MonotonicTick::new(10), reply(4, 4, cyclic)),
        ReplyOutcome::Rejected(ReplyRejection::InvalidPlan)
    );

    dispatch_effect(&mut host, 5, 5);
    let valid = vec![node("a", Vec::new(), ParamMap::new())];
    assert!(matches!(
        host.receive_reply(MonotonicTick::new(10), reply(5, 5, valid)),
        ReplyOutcome::Candidate(_)
    ));
}

#[test]
fn dispatch_requires_entry_capability_declaration() {
    let mut spec = entry_spec(
        "decoration.border",
        EntryCategory::Decoration,
        &[ViewField::Focus, ViewField::VisibleRect],
    );
    spec.capabilities =
        CapabilityOffer::new(Vec::new(), Vec::new()).expect("empty capability offer");
    let manifest = manifest_with_entries(vec![spec]);

    let mut host = new_host();
    let instance = install_disabled(&mut host, manifest);
    host.enable(enable_request(instance))
        .expect("enable accepted");
    let outcome = host
        .negotiate(instance, &compositor_offer())
        .expect("offer accepted");
    let NegotiationOutcome::Enabled { capabilities, .. } = outcome else {
        panic!("expected enabled negotiation, got {outcome:?}");
    };
    assert!(capabilities.contains(&capability(ids::ENTRY_DECORATION)));
    assert!(matches!(
        host.activate(instance, true).expect("activation evaluated"),
        ActivateOutcome::Active(_)
    ));
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");

    // Session-level negotiation allows entry.decoration, but the entry does
    // not declare that capability, so the call must not be dispatched.
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityNotGranted)
    );
}

#[test]
fn apply_requires_entry_capability_declaration() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));
    let ReplyOutcome::Candidate(candidate) = host.receive_reply(
        MonotonicTick::new(10),
        decoration_reply(instance, 1, 1, Some(border(2.0, "#ffffff"))),
    ) else {
        panic!("expected a validated candidate");
    };

    // The entry capability declaration is removed after the candidate was
    // validated; applying that candidate must fail the final host gate.
    let mut undeclared = decoration_manifest();
    undeclared.version = PackageVersion::new(1, 1, 0);
    undeclared.entries[0].capabilities =
        CapabilityOffer::new(Vec::new(), Vec::new()).expect("empty capability offer");
    assert_eq!(
        host.update_package(
            MonotonicTick::new(10),
            instance,
            VersionUpdate {
                manifest: undeclared,
                config_generation: config_gen(2),
                config_revision: config_rev(2),
                prevalidated: true,
            },
        ),
        Ok(VersionSwitchOutcome::Switched(ActivateReceipt {
            instance,
            instance_generation: instance_gen(1),
            config_generation: config_gen(2),
            config_revision: config_rev(2),
            state: InstanceState::Active,
        }))
    );
    assert_eq!(
        host.apply(MonotonicTick::new(10), candidate),
        ApplyOutcome::FallbackBase(ApplyRejection::CapabilityNotGranted)
    );
}

#[test]
fn reply_acceptance_requires_entry_capability_declaration() {
    let mut host = new_host();
    let instance = install_enable_activate(&mut host, decoration_manifest());
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert!(matches!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::Dispatched(_)
    ));

    // A package update drops the entry's capability declaration while the
    // session negotiation still allows entry.decoration; the pending reply
    // must be rejected at acceptance.
    let mut undeclared = decoration_manifest();
    undeclared.version = PackageVersion::new(1, 1, 0);
    undeclared.entries[0].capabilities =
        CapabilityOffer::new(Vec::new(), Vec::new()).expect("empty capability offer");
    assert_eq!(
        host.update_package(
            MonotonicTick::new(10),
            instance,
            VersionUpdate {
                manifest: undeclared,
                config_generation: config_gen(2),
                config_revision: config_rev(2),
                prevalidated: true,
            },
        ),
        Ok(VersionSwitchOutcome::Switched(ActivateReceipt {
            instance,
            instance_generation: instance_gen(1),
            config_generation: config_gen(2),
            config_revision: config_rev(2),
            state: InstanceState::Active,
        }))
    );
    assert_eq!(
        host.receive_reply(
            MonotonicTick::new(10),
            decoration_reply(instance, 1, 1, Some(border(2.0, "#ffffff"))),
        ),
        ReplyOutcome::Rejected(ReplyRejection::CapabilityNotGranted)
    );
}

#[test]
fn entry_required_capability_missing_from_negotiation_blocks_dispatch() {
    let mut spec = entry_spec(
        "decoration.border",
        EntryCategory::Decoration,
        &[ViewField::Focus, ViewField::VisibleRect],
    );
    spec.capabilities = CapabilityOffer::new(
        vec![
            capability(ids::ENTRY_DECORATION),
            capability(ids::FIELD_FOCUS),
        ],
        Vec::new(),
    )
    .expect("valid capability offer");
    let manifest = manifest_with_entries(vec![spec]);

    let mut host = new_host();
    let instance = install_disabled(&mut host, manifest);
    host.enable(enable_request(instance))
        .expect("enable accepted");
    // Host offers field.focus as optional; the compositor does not offer it at
    // all, so the negotiation result keeps only entry.decoration.
    let narrowed = offer(&[(1, 0)], &[ids::ENTRY_DECORATION], &[]);
    let outcome = host.negotiate(instance, &narrowed).expect("offer accepted");
    let NegotiationOutcome::Enabled { capabilities, .. } = outcome else {
        panic!("expected enabled negotiation, got {outcome:?}");
    };
    assert!(capabilities.contains(&capability(ids::ENTRY_DECORATION)));
    assert!(!capabilities.contains(&capability(ids::FIELD_FOCUS)));
    assert!(matches!(
        host.activate(instance, true).expect("activation evaluated"),
        ActivateOutcome::Active(_)
    ));
    let fields = [ViewField::Focus, ViewField::VisibleRect];
    host.bind(
        instance,
        binding_for(instance, "decoration.border", &fields, &[], &[10], 1000),
    )
    .expect("bind accepted");
    host.publish_view(
        instance,
        snapshot(1, vec![window(10, true, (0.0, 0.0, 100.0, 50.0), 1)]),
    )
    .expect("view published");
    assert_eq!(
        host.dispatch(
            MonotonicTick::new(10),
            decoration_call(instance, 1, 1, 10, 1)
        ),
        InvocationOutcome::NotDispatched(NotDispatchedReason::CapabilityNotGranted)
    );
}
