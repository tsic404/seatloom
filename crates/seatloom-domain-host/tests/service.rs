use std::collections::BTreeSet;
use std::sync::Arc;

use seatloom_domain_host::bridge::{BridgePrerequisites, BridgeSettings, LibraryCapabilities};
use seatloom_domain_host::effect_catalog::{EffectReason, EffectState, WindowState};
use seatloom_domain_host::effect_package::{PackageDigest, PackageVersion, ParamValue};
use seatloom_domain_host::effect_policy::PolicyErrorKind;
use seatloom_domain_host::effect_registry::PackageState;
use seatloom_domain_host::render_projection::{
    AcquireSync, BackendFamily, BackendSelectionMode, DeviceLoss, FrameDescriptor,
    FrameStatusReport, InstanceState, LateCompletion, LossStage, PlaneDescriptor, ReadError,
    ReaderKind, RecoveryOutcome, SelectionOutcome, SubmitOutcome, SystemCandidate,
    SystemPresentationReceipt as RenderPresentationReceipt, SystemSnapshot, TicketOutcome,
};
use seatloom_domain_host::{
    layout_generation_token, restricted_xauthority_path, AuthorityView, BridgeState,
    ControlChannel, ControlPeer, DomainHostService, Endpoint, EndpointRef, EndpointReport,
    EndpointState, HostGeneration, HostScope, HostWindowFact, HostWindowStateReport,
    InputGateEvidence, LaunchError, LaunchId, LaunchPhase, LaunchQuery, LaunchRequest,
    ManualHostClock, PackageEnableValidation, PreparedLaunch, PresentationCommit, ProcessIdentity,
    ProcessProofSource, Protocol, SessionBinding, SessionRole, SettingsRequest, SettingsResponse,
    StaticProcessProbe, SupervisedProcess, SupervisorBinding, SystemPresentationReceipt, X07,
};

const SUPERVISOR_GENERATION: u64 = 7;
const LOGIN: u64 = 10;
const LOGIN_GEN: u32 = 1;
const DOMAIN: u64 = 20;
const UID: u32 = 1000;

const SUPERVISOR_PID: u32 = 100;
const SUPERVISOR_START: u64 = 200;
const SUPERVISOR_GROUP: u64 = 300;

const SESSION: u64 = 30;
const SESSION_GROUP: u64 = 400;
const SESSION_PID: u32 = 500;
const SESSION_START: u64 = 600;

const HOST_PID: u32 = 700;
const HOST_START: u64 = 800;
const HOST_GROUP: u64 = 900;

const REPLACEMENT_HOST_PID: u32 = 710;
const REPLACEMENT_HOST_START: u64 = 810;
const REPLACEMENT_HOST_GROUP: u64 = 910;

const LAUNCH_PID: u32 = 501;
const LAUNCH_START: u64 = 601;

const SETTINGS_SESSION: u64 = 31;
const SETTINGS_GROUP: u64 = 410;
const SETTINGS_PID: u32 = 510;
const SETTINGS_START: u64 = 610;

struct Fixture {
    clock: Arc<ManualHostClock>,
    probe: Arc<StaticProcessProbe>,
    service: DomainHostService,
}

fn scope(domain: u64, uid: u32) -> HostScope {
    HostScope {
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        domain,
        seat: 1,
        uid,
    }
}

fn peer(channel: ControlChannel, pid: u32, start_time: u64) -> ControlPeer {
    peer_as(channel, pid, start_time, UID)
}

fn peer_as(channel: ControlChannel, pid: u32, start_time: u64, uid: u32) -> ControlPeer {
    ControlPeer {
        channel,
        pid,
        start_time,
        uid,
    }
}

fn supervisor() -> ControlPeer {
    peer(ControlChannel::Supervisor, SUPERVISOR_PID, SUPERVISOR_START)
}

fn host() -> ControlPeer {
    peer(ControlChannel::Host, HOST_PID, HOST_START)
}

fn replacement_host() -> ControlPeer {
    peer(
        ControlChannel::Host,
        REPLACEMENT_HOST_PID,
        REPLACEMENT_HOST_START,
    )
}

fn session() -> ControlPeer {
    peer(ControlChannel::Session, SESSION_PID, SESSION_START)
}

fn binding(session_instance: u64) -> SessionBinding {
    SessionBinding {
        session_instance,
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        domain: DOMAIN,
        uid: UID,
        role: SessionRole::SessionLauncher,
        supervisor_instance: SESSION_GROUP,
        pid: SESSION_PID,
        start_time: SESSION_START,
    }
}

fn settings_peer() -> ControlPeer {
    peer(ControlChannel::Session, SETTINGS_PID, SETTINGS_START)
}

fn settings_binding() -> SessionBinding {
    SessionBinding {
        session_instance: SETTINGS_SESSION,
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        domain: DOMAIN,
        uid: UID,
        role: SessionRole::Settings,
        supervisor_instance: SETTINGS_GROUP,
        pid: SETTINGS_PID,
        start_time: SETTINGS_START,
    }
}

fn system_snapshot(generation: u64, revision: u64) -> SystemSnapshot {
    let mut local = SystemCandidate::new(101, BackendFamily::OpenGl);
    local.domain_bindings = BTreeSet::from([DOMAIN]);
    let mut foreign = SystemCandidate::new(102, BackendFamily::Vulkan);
    foreign.domain_bindings = BTreeSet::from([DOMAIN + 1]);
    SystemSnapshot {
        schema_version: 1,
        capability_generation: generation,
        capability_revision: revision,
        topology_generation: 1,
        candidates: vec![local, foreign],
    }
}

fn frame_descriptor(frame_id: u64, capability_generation: u64) -> FrameDescriptor {
    FrameDescriptor {
        frame_id,
        source_id: frame_id,
        output_id: 1,
        output_generation: 1,
        capability_id: 101,
        capability_generation,
        width: 640,
        height: 480,
        format: "rgba8".to_string(),
        modifier: "linear".to_string(),
        planes: vec![PlaneDescriptor {
            fd_generation: 1,
            offset: 0,
            stride: 640 * 4,
            size: 640 * 480 * 4,
        }],
        acquire: AcquireSync::Explicit {
            fence_generation: frame_id,
        },
        sync_verified: true,
        damage: None,
    }
}

fn managed_x07() -> X07 {
    X07 {
        settings: BridgeSettings { enabled: true },
        capabilities: LibraryCapabilities::complete_v2_with_xi2(),
        prerequisites: BridgePrerequisites::all_current(),
        announcement: seatloom_domain_host::BridgeAnnouncement::proven(),
    }
}

fn ready_endpoints_in(scope: &HostScope) -> Vec<Endpoint> {
    vec![
        Endpoint::ready_wayland("wayland-0").expect("wayland"),
        Endpoint::ready_x11(":1", restricted_xauthority_path(scope)).expect("x11"),
    ]
}

fn ready_endpoints_for(domain: u64) -> Vec<Endpoint> {
    ready_endpoints_in(&scope(domain, UID))
}

fn ready_endpoints() -> Vec<Endpoint> {
    ready_endpoints_for(DOMAIN)
}

fn fixture() -> Fixture {
    let clock = Arc::new(ManualHostClock::new(1_000));
    let probe = Arc::new(StaticProcessProbe::new());
    probe.add(SUPERVISOR_PID, SUPERVISOR_START, UID, SUPERVISOR_GROUP);
    probe.add(SESSION_PID, SESSION_START, UID, SESSION_GROUP);
    probe.add(HOST_PID, HOST_START, UID, HOST_GROUP);
    probe.add(
        REPLACEMENT_HOST_PID,
        REPLACEMENT_HOST_START,
        UID,
        REPLACEMENT_HOST_GROUP,
    );
    let probe_handle: Arc<dyn seatloom_domain_host::ProcessProbe> = probe.clone();
    let mut service = DomainHostService::new(
        clock.clone(),
        probe_handle,
        SUPERVISOR_GENERATION,
        Some(SupervisorBinding {
            pid: SUPERVISOR_PID,
            start_time: SUPERVISOR_START,
            uid: UID,
        }),
    );
    service
        .bind_supervisor(supervisor(), SUPERVISOR_GENERATION)
        .expect("bind supervisor");
    Fixture {
        clock,
        probe,
        service,
    }
}

fn host_identity() -> ProcessIdentity {
    ProcessIdentity {
        pid: HOST_PID,
        start_time: HOST_START,
        uid: UID,
        supervised_instance: HOST_GROUP,
    }
}

fn replacement_host_identity() -> ProcessIdentity {
    ProcessIdentity {
        pid: REPLACEMENT_HOST_PID,
        start_time: REPLACEMENT_HOST_START,
        uid: UID,
        supervised_instance: REPLACEMENT_HOST_GROUP,
    }
}

fn launch_identity() -> ProcessIdentity {
    ProcessIdentity {
        pid: LAUNCH_PID,
        start_time: LAUNCH_START,
        uid: UID,
        supervised_instance: SESSION_GROUP,
    }
}

impl Fixture {
    fn start_host(&mut self, domain: u64) -> HostGeneration {
        self.service
            .register_login(scope(domain, UID))
            .expect("login");
        let start = self
            .service
            .start_host(supervisor(), domain, host_identity())
            .expect("host");
        self.service
            .publish_endpoints(
                host(),
                EndpointReport {
                    domain,
                    host_generation: start.host_generation,
                    endpoints: ready_endpoints_for(domain),
                    x07: managed_x07(),
                },
            )
            .expect("publish");
        self.service
            .bind_session_role(supervisor(), binding(SESSION))
            .expect("bind");
        start.host_generation
    }

    fn ready_domain(&mut self) -> (HostGeneration, AuthorityView) {
        let host_generation = self.start_host(DOMAIN);
        (host_generation, self.service.authority_view(DOMAIN))
    }

    fn prepared(&mut self, launch_id: LaunchId) -> (HostGeneration, AuthorityView, PreparedLaunch) {
        let (host_generation, view) = self.ready_domain();
        let prepared = self
            .service
            .prepare_launch(
                session(),
                SESSION,
                LaunchRequest {
                    login_instance: LOGIN,
                    login_generation: LOGIN_GEN,
                    domain: DOMAIN,
                    launch_id,
                    host_generation,
                    authority_generation: view.authority_generation,
                    revision: view.revision,
                    endpoint: None,
                },
            )
            .expect("prepare");
        (host_generation, view, prepared)
    }

    fn confirm(&mut self, prepared: &PreparedLaunch) {
        self.probe.add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP);
        self.service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .expect("confirm");
    }

    fn commit(
        &mut self,
        launch_id: LaunchId,
        host_generation: HostGeneration,
        endpoint: EndpointRef,
        renderer_generation: u64,
    ) -> PresentationCommit {
        let commit = PresentationCommit {
            launch_id,
            host_generation,
            renderer_generation,
            endpoint,
            protocol: Protocol::Wayland,
            owner: launch_identity(),
            window: 77,
            view: 88,
            layout_generation: layout_generation_token(1),
            frame_id: 9,
            presented_at_ns: 1_500,
            frame_revision: 3,
            host_hit_revision: 3,
            output_id: 1,
            output_generation: 1,
        };
        let _ = self.service.report_window_fact(
            host(),
            HostWindowFact {
                domain: DOMAIN,
                host_generation,
                launch_id,
                endpoint,
                protocol: Protocol::Wayland,
                owner: launch_identity(),
                window: commit.window,
                view: commit.view,
                revision: commit.frame_revision,
                width: 640,
                height: 480,
                content_revision: 3,
                content_digest: 1,
            },
        );
        commit
    }

    fn receipt(&self, commit: &PresentationCommit) -> SystemPresentationReceipt {
        SystemPresentationReceipt {
            domain: DOMAIN,
            producer_id: 1,
            authorization_generation: 1,
            renderer_generation: commit.renderer_generation,
            presentation_sequence: commit.frame_id,
            frame_id: commit.frame_id,
            output_id: commit.output_id,
            output_generation: commit.output_generation,
            layout_generation: 1,
            presented_at_ns: commit.presented_at_ns,
            route_generation: 1,
            first_frame_proven: true,
            content_revision: 3,
            content_digest: 1,
            width: 640,
            height: 480,
            host_generation: Some(commit.host_generation),
            launch_id: Some(commit.launch_id),
            window: commit.window,
            view: commit.view,
            host_hit_revision: commit.host_hit_revision,
        }
    }

    fn report_window_state(
        &mut self,
        host_generation: HostGeneration,
        launch_id: LaunchId,
        window: u64,
        view: u64,
        state: WindowState,
    ) {
        self.service
            .host_report_window_state(
                host(),
                HostWindowStateReport {
                    domain: DOMAIN,
                    host_generation,
                    launch_id,
                    window,
                    view,
                    state,
                },
            )
            .expect("window state");
    }

    fn wayland_ref(&mut self, domain: u64) -> EndpointRef {
        self.service
            .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, domain)
            .expect("view")
            .endpoints
            .iter()
            .find(|endpoint| endpoint.protocol == Protocol::Wayland)
            .expect("wayland endpoint")
            .endpoint
    }

    fn launch_view(
        &mut self,
        launch_id: LaunchId,
    ) -> Result<seatloom_domain_host::LaunchView, LaunchError> {
        self.service.get_launch(
            session(),
            LaunchQuery {
                session_instance: SESSION,
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id,
            },
        )
    }

    fn bind_settings(&mut self) {
        self.probe
            .add(SETTINGS_PID, SETTINGS_START, UID, SETTINGS_GROUP);
        self.service
            .bind_session_role(supervisor(), settings_binding())
            .expect("bind settings");
    }

    fn settings(
        &mut self,
        request: SettingsRequest,
    ) -> Result<SettingsResponse, seatloom_domain_host::HostRenderError> {
        self.service
            .handle_settings_request(settings_peer(), request)
    }

    fn publish_snapshot(
        &mut self,
        _host_generation: HostGeneration,
        generation: u64,
        revision: u64,
    ) -> SelectionOutcome {
        self.service
            .publish_capability_snapshot(
                supervisor(),
                DOMAIN,
                seatloom_domain_host::CapabilitySnapshot {
                    snapshot: system_snapshot(generation, revision),
                    mode: BackendSelectionMode::Auto,
                    output_id: 1,
                    output_generation: 1,
                    layout_generation: 1,
                    visible_size: (640, 480),
                },
            )
            .expect("snapshot")
    }
}

#[test]
fn host_start_requires_the_bound_supervisor_and_a_real_supervised_group() {
    let mut fixture = fixture();
    fixture
        .service
        .register_login(scope(DOMAIN, UID))
        .expect("login");
    assert_eq!(
        fixture
            .service
            .start_host(session(), DOMAIN, host_identity())
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    assert_eq!(
        fixture
            .service
            .start_host(host(), DOMAIN, host_identity())
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    let wrong_group = ProcessIdentity {
        supervised_instance: SESSION_GROUP,
        ..host_identity()
    };
    assert_eq!(
        fixture
            .service
            .start_host(supervisor(), DOMAIN, wrong_group)
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
    let start = fixture
        .service
        .start_host(supervisor(), DOMAIN, host_identity())
        .expect("host");
    assert_eq!(
        fixture
            .service
            .current_host(DOMAIN)
            .expect("current")
            .process,
        Some(host_identity())
    );
    assert_eq!(
        fixture
            .service
            .publish_endpoints(
                supervisor(),
                EndpointReport {
                    domain: DOMAIN,
                    host_generation: start.host_generation,
                    endpoints: ready_endpoints(),
                    x07: managed_x07(),
                },
            )
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
}

#[test]
fn attached_host_reads_its_own_binding_only_over_the_host_channel() {
    let mut fixture = fixture();
    fixture
        .service
        .register_login(scope(DOMAIN, UID))
        .expect("login");
    assert_eq!(
        fixture.service.host_binding(host(), DOMAIN).unwrap_err(),
        LaunchError::NotReady
    );
    let start = fixture
        .service
        .start_host(supervisor(), DOMAIN, host_identity())
        .expect("host");
    let binding = fixture
        .service
        .host_binding(host(), DOMAIN)
        .expect("binding");
    assert_eq!(binding.domain, DOMAIN);
    assert_eq!(binding.host_generation, start.host_generation);
    assert_eq!(binding.instance_generation, start.instance_generation);
    assert_eq!(binding.protocol_epoch, start.protocol_epoch);
    assert_eq!(binding.scope, scope(DOMAIN, UID));
    assert_eq!(
        fixture
            .service
            .host_binding(supervisor(), DOMAIN)
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    assert_eq!(
        fixture.service.host_binding(session(), DOMAIN).unwrap_err(),
        LaunchError::Unauthenticated
    );
}

#[test]
fn endpoints_are_not_ready_until_the_host_publishes_them() {
    let mut fixture = fixture();
    fixture
        .service
        .register_login(scope(DOMAIN, UID))
        .expect("login");
    let before = fixture.service.authority_view(DOMAIN);
    assert_eq!(
        fixture
            .service
            .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    let start = fixture
        .service
        .start_host(supervisor(), DOMAIN, host_identity())
        .expect("host");
    fixture
        .service
        .bind_session_role(supervisor(), binding(SESSION))
        .expect("bind");
    let view = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view");
    assert_eq!(view.host_generation, start.host_generation);
    assert_eq!(view.authority_generation, before.authority_generation);
    assert!(view
        .endpoints
        .iter()
        .all(|endpoint| endpoint.address.is_none()));
    assert!(view
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Preparing));
    assert!(view
        .endpoints
        .iter()
        .all(|endpoint| endpoint.reason.as_deref() == Some("starting")));
}

#[test]
fn ready_view_reports_both_protocols_only_ready_addresses_and_endpoint_refs() {
    let mut fixture = fixture();
    let (host_generation, authority) = fixture.ready_domain();
    let view = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view");
    assert_eq!(view.publisher.profile, "luwe_managed");
    assert_eq!(view.publisher.role, "seatloom_domain");
    assert_eq!(view.host_generation, host_generation);
    assert_eq!(view.authority_generation, authority.authority_generation);
    assert_eq!(view.endpoints.len(), 2);
    let wayland = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .expect("wayland");
    assert_eq!(wayland.address.as_deref(), Some("wayland-0"));
    assert!(wayland.reason.is_none());
    assert!(!wayland.endpoint.is_zero());
    let x11 = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .expect("x11");
    assert_eq!(x11.address.as_deref(), Some(":1"));
    assert_eq!(
        x11.xauthority_path.as_deref(),
        Some(restricted_xauthority_path(&scope(DOMAIN, UID)).as_str())
    );
    assert_ne!(wayland.endpoint, x11.endpoint);
    let bridge = fixture
        .service
        .get_bridge_status(supervisor(), DOMAIN, host_generation)
        .expect("bridge status");
    assert_eq!(bridge.state, BridgeState::Ready);
    assert!(bridge.announces_x07);
    assert!(bridge.announces_xi2_modern);
}

#[test]
fn non_ready_endpoint_reasons_are_validated() {
    let preparing = Endpoint::preparing(Protocol::Wayland);
    assert_eq!(preparing.state, EndpointState::Preparing);
    assert_eq!(preparing.reason.as_deref(), Some("starting"));
    preparing.validate().expect("preparing reason accepted");
    let mut missing = Endpoint::preparing(Protocol::Wayland);
    missing.reason = None;
    assert!(missing.validate().is_err());
    let unavailable = Endpoint::unavailable(Protocol::X11, "xserver_unavailable");
    assert!(unavailable.address.is_none());
    assert!(unavailable.validate().is_ok());
}

#[test]
fn unavailable_x11_is_reported_not_substituted_with_wayland_only() {
    let mut fixture = fixture();
    fixture
        .service
        .register_login(scope(DOMAIN, UID))
        .expect("login");
    let start = fixture
        .service
        .start_host(supervisor(), DOMAIN, host_identity())
        .expect("host");
    fixture
        .service
        .bind_session_role(supervisor(), binding(SESSION))
        .expect("bind");
    fixture
        .service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation: start.host_generation,
                endpoints: vec![
                    Endpoint::ready_wayland("wayland-0").expect("wayland"),
                    Endpoint::unavailable(Protocol::X11, "xserver_unavailable"),
                ],
                x07: managed_x07(),
            },
        )
        .expect("publish");
    let view = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view");
    let x11 = view
        .endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .expect("x11 reported");
    assert_eq!(x11.state, EndpointState::Unavailable);
    assert_eq!(x11.reason.as_deref(), Some("xserver_unavailable"));
    assert!(x11.address.is_none());
    let bridge = fixture
        .service
        .get_bridge_status(supervisor(), DOMAIN, start.host_generation)
        .expect("bridge status");
    assert_eq!(bridge.state, BridgeState::Unavailable);
    assert!(!bridge.announces_x07);
}

#[test]
fn xauthority_path_must_belong_to_the_original_login_scope() {
    let mut fixture = fixture();
    fixture
        .service
        .register_login(scope(DOMAIN, UID))
        .expect("login");
    let start = fixture
        .service
        .start_host(supervisor(), DOMAIN, host_identity())
        .expect("host");
    let foreign: Vec<Endpoint> = ready_endpoints()
        .into_iter()
        .map(|endpoint| {
            if endpoint.protocol == Protocol::X11 {
                Endpoint::ready_x11(":1", "/run/user/1000/other/xauthority").expect("x11")
            } else {
                endpoint
            }
        })
        .collect();
    assert_eq!(
        fixture
            .service
            .publish_endpoints(
                host(),
                EndpointReport {
                    domain: DOMAIN,
                    host_generation: start.host_generation,
                    endpoints: foreign,
                    x07: managed_x07(),
                },
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
}

#[test]
fn prepare_is_idempotent_and_changed_registration_conflicts() {
    let mut fixture = fixture();
    let (host_generation, authority, prepared) = fixture.prepared(LaunchId::random());
    let request = LaunchRequest {
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        domain: DOMAIN,
        launch_id: prepared.launch_id,
        host_generation,
        authority_generation: authority.authority_generation,
        revision: authority.revision,
        endpoint: None,
    };
    let repeated = fixture
        .service
        .prepare_launch(session(), SESSION, request.clone())
        .expect("repeat");
    assert!(repeated.already_registered);
    assert_eq!(repeated.launch_slot, prepared.launch_slot);
    let mut changed = request;
    changed.endpoint = Some(fixture.wayland_ref(DOMAIN));
    assert_eq!(
        fixture
            .service
            .prepare_launch(session(), SESSION, changed)
            .unwrap_err(),
        LaunchError::Conflict
    );
}

#[test]
fn stale_meta_or_wrong_generation_cannot_prepare() {
    let mut fixture = fixture();
    let (host_generation, authority, _) = fixture.prepared(LaunchId::random());
    let mut request = LaunchRequest {
        login_instance: LOGIN,
        login_generation: LOGIN_GEN,
        domain: DOMAIN,
        launch_id: LaunchId::random(),
        host_generation,
        authority_generation: authority.authority_generation,
        revision: authority.revision,
        endpoint: None,
    };
    request.revision += 1;
    assert_eq!(
        fixture
            .service
            .prepare_launch(session(), SESSION, request.clone())
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    request.revision -= 1;
    request.host_generation = HostGeneration::random();
    assert_eq!(
        fixture
            .service
            .prepare_launch(session(), SESSION, request.clone())
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    request.host_generation = host_generation;
    request.endpoint = Some(EndpointRef::random());
    assert_eq!(
        fixture
            .service
            .prepare_launch(session(), SESSION, request)
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
}

#[test]
fn slot_expires_after_thirty_seconds_and_rejects_confirm() {
    let mut fixture = fixture();
    let (host_generation, authority, prepared) = fixture.prepared(LaunchId::random());
    fixture.confirm(&prepared);
    let second = fixture
        .service
        .prepare_launch(
            session(),
            SESSION,
            LaunchRequest {
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id: LaunchId::random(),
                host_generation,
                authority_generation: authority.authority_generation,
                revision: authority.revision,
                endpoint: None,
            },
        )
        .expect("second");
    fixture.clock.advance(30_000_000_000);
    fixture
        .probe
        .add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP);
    let err = fixture
        .service
        .confirm_launch(
            supervisor(),
            SupervisedProcess {
                slot: second.launch_slot,
                identity: launch_identity(),
                source: ProcessProofSource::SupervisedLaunch,
            },
        )
        .unwrap_err();
    assert_eq!(err, LaunchError::Expired);
    let view = fixture.launch_view(second.launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Failed);
    assert_eq!(view.failure.as_deref(), Some("expired"));
}

#[test]
fn dispatch_is_not_a_first_window_and_presentation_needs_a_system_receipt() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    let before = fixture.launch_view(prepared.launch_id).expect("registered");
    assert_eq!(before.phase, LaunchPhase::Registered);
    assert!(before.window.is_none());
    fixture.confirm(&prepared);
    let dispatched = fixture.launch_view(prepared.launch_id).expect("dispatched");
    assert_eq!(dispatched.phase, LaunchPhase::Dispatched);
    assert!(dispatched.window.is_none());
    assert!(dispatched.presented_at_ns.is_none());
    let endpoint = fixture.wayland_ref(DOMAIN);
    let renderer = fixture
        .service
        .current_host(DOMAIN)
        .expect("host")
        .renderer_generation;
    let commit = fixture.commit(prepared.launch_id, host_generation, endpoint, renderer);
    let mut receipt = fixture.receipt(&commit);
    receipt.first_frame_proven = false;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), commit.clone(), receipt)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let mut receipt = fixture.receipt(&commit);
    receipt.route_generation = 0;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), commit.clone(), receipt)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let mut stale_renderer = commit.clone();
    stale_renderer.renderer_generation = renderer + 1;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), stale_renderer, fixture.receipt(&commit))
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), fixture.receipt(&commit))
        .expect("present");
    let view = fixture.launch_view(prepared.launch_id).expect("presented");
    assert_eq!(view.phase, LaunchPhase::Presented);
    assert_eq!(view.endpoint, Some(endpoint));
    assert_eq!(view.protocol, Some(Protocol::Wayland));
    assert_eq!(view.window, Some(77));
    assert_eq!(view.frame_id, Some(9));
    assert!(!view.interactive);
}

#[test]
fn interactive_requires_presented_and_the_current_input_gate() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    fixture.confirm(&prepared);
    let gate = InputGateEvidence {
        domain: Some(DOMAIN),
        producer_id: Some(1),
        input_route_generation: 1,
        ordinary_input_open: true,
        first_frame_proven: true,
        presented_frame_id: Some(9),
        presentation_sequence: 9,
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, gate.clone())
            .unwrap_err(),
        LaunchError::Invalid
    );
    let endpoint = fixture.wayland_ref(DOMAIN);
    let renderer = fixture
        .service
        .current_host(DOMAIN)
        .expect("host")
        .renderer_generation;
    // A commit whose reported frame revision disagrees with the window fact
    // the host actually observed is not presentable evidence.
    let mut mismatched = fixture.commit(prepared.launch_id, host_generation, endpoint, renderer);
    mismatched.host_hit_revision = 4;
    assert_eq!(
        fixture
            .service
            .record_presented(
                supervisor(),
                mismatched.clone(),
                fixture.receipt(&mismatched),
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
    let commit = fixture.commit(prepared.launch_id, host_generation, endpoint, renderer);
    let proof = fixture
        .service
        .record_presented(supervisor(), commit.clone(), fixture.receipt(&commit))
        .expect("present")
        .expect("matching frame proof");
    fixture
        .service
        .reopen_route(supervisor(), DOMAIN, host_generation, proof)
        .expect("reopen route");
    // The gate snapshot must belong to this frame and producer while the
    // ordinary input route is actually open.
    let wrong_frame = InputGateEvidence {
        presented_frame_id: Some(10),
        ..gate.clone()
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, wrong_frame)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let wrong_sequence = InputGateEvidence {
        presentation_sequence: 10,
        ..gate.clone()
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, wrong_sequence)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let closed_gate = InputGateEvidence {
        ordinary_input_open: false,
        ..gate.clone()
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, closed_gate)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let view = fixture.launch_view(prepared.launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Presented);
    assert!(!view.interactive);
    fixture
        .service
        .record_interactive(supervisor(), prepared.launch_id, gate)
        .expect("interactive");
    let view = fixture.launch_view(prepared.launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Interactive);
    assert!(view.interactive);
}

#[test]
fn supervisor_confirmation_is_single_use_and_checks_supervision_group() {
    let mut fixture = fixture();
    let (_, _, prepared) = fixture.prepared(LaunchId::random());
    fixture
        .probe
        .add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP);
    let wrong_group = ProcessIdentity {
        supervised_instance: 999,
        ..launch_identity()
    };
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: wrong_group,
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                session(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SelfReported,
                },
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
    fixture.confirm(&prepared);
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
}

#[test]
fn confirm_checks_the_kernel_supervision_group_separately_from_the_reported_group() {
    let mut fixture = fixture();
    let (_, _, prepared) = fixture.prepared(LaunchId::random());
    // The reported group matches the session binding, but the kernel says the
    // process is not in that group (not registered at all).
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
    // Register the process with a different kernel group while it still
    // reports the session group.
    fixture
        .probe
        .add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP + 1);
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
    fixture
        .probe
        .add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP);
    fixture.confirm(&prepared);
}

#[test]
fn confirm_requires_the_original_session_to_be_alive_and_unreplayed() {
    let mut fixture = fixture();
    let (host_generation, authority, prepared) = fixture.prepared(LaunchId::random());
    let second = fixture
        .service
        .prepare_launch(
            session(),
            SESSION,
            LaunchRequest {
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id: LaunchId::random(),
                host_generation,
                authority_generation: authority.authority_generation,
                revision: authority.revision,
                endpoint: None,
            },
        )
        .expect("second launch");
    let third = fixture
        .service
        .prepare_launch(
            session(),
            SESSION,
            LaunchRequest {
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id: LaunchId::random(),
                host_generation,
                authority_generation: authority.authority_generation,
                revision: authority.revision,
                endpoint: None,
            },
        )
        .expect("third launch");
    fixture
        .probe
        .add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP);
    fixture.probe.remove(SESSION_PID);
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    fixture
        .probe
        .add(SESSION_PID, SESSION_START, UID, SESSION_GROUP);
    fixture.confirm(&second);
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: third.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::Conflict
    );
}

#[test]
fn host_and_session_channels_allow_a_login_uid_distinct_from_the_supervisor() {
    const SUPERVISOR_UID: u32 = 2000;
    let clock = Arc::new(ManualHostClock::new(1_000));
    let probe = Arc::new(StaticProcessProbe::new());
    probe.add(
        SUPERVISOR_PID,
        SUPERVISOR_START,
        SUPERVISOR_UID,
        SUPERVISOR_GROUP,
    );
    probe.add(SESSION_PID, SESSION_START, UID, SESSION_GROUP);
    probe.add(HOST_PID, HOST_START, UID, HOST_GROUP);
    let probe_handle: Arc<dyn seatloom_domain_host::ProcessProbe> = probe.clone();
    let mut service = DomainHostService::new(
        clock,
        probe_handle,
        SUPERVISOR_GENERATION,
        Some(SupervisorBinding {
            pid: SUPERVISOR_PID,
            start_time: SUPERVISOR_START,
            uid: SUPERVISOR_UID,
        }),
    );
    let supervisor = peer_as(
        ControlChannel::Supervisor,
        SUPERVISOR_PID,
        SUPERVISOR_START,
        SUPERVISOR_UID,
    );
    assert_eq!(
        service
            .bind_supervisor(
                peer_as(
                    ControlChannel::Supervisor,
                    SUPERVISOR_PID,
                    SUPERVISOR_START,
                    UID,
                ),
                SUPERVISOR_GENERATION,
            )
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    service
        .bind_supervisor(supervisor, SUPERVISOR_GENERATION)
        .expect("bind supervisor");
    service.register_login(scope(DOMAIN, UID)).expect("login");
    let start = service
        .start_host(supervisor, DOMAIN, host_identity())
        .expect("host");
    service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation: start.host_generation,
                endpoints: ready_endpoints(),
                x07: managed_x07(),
            },
        )
        .expect("publish");
    service
        .bind_session_role(supervisor, binding(SESSION))
        .expect("bind session");
    let view = service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("bound session with login uid");
    assert_eq!(view.host_generation, start.host_generation);
    assert_eq!(
        service
            .get_endpoints(
                peer_as(ControlChannel::Session, 999, SESSION_START, UID),
                SESSION,
                LOGIN,
                LOGIN_GEN,
                DOMAIN,
            )
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
}

#[test]
fn renderer_loss_keeps_endpoints_and_accepts_only_a_new_renderer_generation() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    let before = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view");
    let loss = fixture
        .service
        .renderer_lost(supervisor(), DOMAIN, host_generation, 1)
        .expect("renderer loss");
    assert_eq!(loss.host_generation, host_generation);
    assert_eq!(
        loss.endpoints.ready_protocols(),
        vec![Protocol::Wayland, Protocol::X11]
    );
    assert_eq!(loss.renderer_generation, 2);
    assert!(!loss.ordinary_input_open);
    assert!(!loss.candidate_rights);
    let after = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view");
    assert_eq!(after.host_generation, before.host_generation);
    assert_eq!(after.endpoints, before.endpoints);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let old = fixture.commit(prepared.launch_id, host_generation, endpoint, 1);
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), old.clone(), fixture.receipt(&old))
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    let current = fixture.commit(prepared.launch_id, host_generation, endpoint, 2);
    let proof = fixture
        .service
        .record_presented(supervisor(), current.clone(), fixture.receipt(&current))
        .expect("present")
        .expect("current renderer frame proof");
    fixture
        .service
        .reopen_route(supervisor(), DOMAIN, host_generation, proof)
        .expect("reopen route");
    assert!(
        fixture
            .service
            .current_host(DOMAIN)
            .expect("host")
            .ordinary_input_open
    );
}

#[test]
fn unconsumed_old_slot_after_host_loss_returns_stale_generation_and_is_not_dispatched() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    let loss = fixture
        .service
        .host_lost(supervisor(), DOMAIN, host_generation)
        .expect("host loss");
    assert_eq!(loss.lost_generation, host_generation);
    let rebuilt = fixture
        .service
        .start_host(supervisor(), DOMAIN, replacement_host_identity())
        .expect("rebuild");
    assert_ne!(rebuilt.host_generation, host_generation);
    fixture
        .service
        .publish_endpoints(
            replacement_host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation: rebuilt.host_generation,
                endpoints: ready_endpoints(),
                x07: managed_x07(),
            },
        )
        .expect("rebuilt host ready");
    let ready = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("ready view");
    assert_eq!(ready.host_generation, rebuilt.host_generation);
    assert!(ready
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Ready));
    fixture
        .probe
        .add(LAUNCH_PID, LAUNCH_START, UID, SESSION_GROUP);
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    let audited = fixture
        .service
        .audit_launch(supervisor(), prepared.launch_id)
        .expect("audit after rejected confirm");
    assert_ne!(
        audited.phase,
        LaunchPhase::Dispatched,
        "rejecting a stale slot must not record a dispatched side effect"
    );
    assert_eq!(audited.phase, LaunchPhase::Failed);
    assert_eq!(audited.failure.as_deref(), Some("stale_generation"));
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: prepared.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
    assert_eq!(
        fixture.launch_view(prepared.launch_id).unwrap_err(),
        LaunchError::StaleGeneration
    );
    assert_eq!(
        fixture
            .service
            .current_host(DOMAIN)
            .expect("current")
            .generation,
        rebuilt.host_generation
    );
}

#[test]
fn stale_host_loss_report_does_not_revoke_a_successor() {
    let mut fixture = fixture();
    let (host_generation, _, _) = fixture.prepared(LaunchId::random());
    fixture
        .service
        .host_lost(host(), DOMAIN, host_generation)
        .expect("host loss");
    let rebuilt = fixture
        .service
        .start_host(supervisor(), DOMAIN, replacement_host_identity())
        .expect("rebuild");
    assert_eq!(
        fixture
            .service
            .host_lost(supervisor(), DOMAIN, host_generation)
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    assert_eq!(
        fixture
            .service
            .current_host(DOMAIN)
            .expect("current")
            .generation,
        rebuilt.host_generation
    );
    assert_eq!(
        fixture
            .service
            .host_lost(host(), DOMAIN, rebuilt.host_generation)
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    assert_eq!(
        fixture
            .service
            .current_host(DOMAIN)
            .expect("current")
            .generation,
        rebuilt.host_generation
    );
}

#[test]
fn stale_renderer_loss_report_does_not_affect_a_successor() {
    let mut fixture = fixture();
    let (host_generation, _, _) = fixture.prepared(LaunchId::random());
    fixture
        .service
        .host_lost(supervisor(), DOMAIN, host_generation)
        .expect("host loss");
    let rebuilt = fixture
        .service
        .start_host(supervisor(), DOMAIN, replacement_host_identity())
        .expect("rebuild");
    assert_eq!(
        fixture
            .service
            .renderer_lost(supervisor(), DOMAIN, host_generation, 1)
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    let current = fixture.service.current_host(DOMAIN).expect("current");
    assert_eq!(current.generation, rebuilt.host_generation);
    assert_eq!(current.renderer_generation, 1);
    assert!(current.candidate_rights);
}

#[test]
fn duplicate_renderer_loss_report_does_not_advance_the_generation() {
    let mut fixture = fixture();
    let (host_generation, _, _) = fixture.prepared(LaunchId::random());
    let first = fixture
        .service
        .renderer_lost(supervisor(), DOMAIN, host_generation, 1)
        .expect("first renderer loss");
    assert_eq!(first.lost_renderer_generation, 1);
    assert_eq!(first.renderer_generation, 2);
    assert_eq!(
        fixture
            .service
            .renderer_lost(supervisor(), DOMAIN, host_generation, 1)
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    let current = fixture.service.current_host(DOMAIN).expect("current");
    assert_eq!(current.generation, host_generation);
    assert_eq!(current.renderer_generation, 2);
    assert!(!current.ordinary_input_open);
    assert!(!current.candidate_rights);
}

#[test]
fn presented_launch_cannot_borrow_another_frames_gate() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let renderer = fixture
        .service
        .current_host(DOMAIN)
        .expect("host")
        .renderer_generation;
    let commit = fixture.commit(prepared.launch_id, host_generation, endpoint, renderer);
    // Both ledgers are open: the host route is reopened with the real frame
    // proof and the gate snapshot carries the same frame/sequence.
    let proof = fixture
        .service
        .record_presented(supervisor(), commit.clone(), fixture.receipt(&commit))
        .expect("present")
        .expect("frame proof");
    fixture
        .service
        .reopen_route(supervisor(), DOMAIN, host_generation, proof)
        .expect("host route open");

    let gate = InputGateEvidence {
        domain: Some(DOMAIN),
        producer_id: Some(1),
        input_route_generation: 1,
        ordinary_input_open: true,
        first_frame_proven: true,
        presented_frame_id: Some(commit.frame_id),
        presentation_sequence: commit.frame_id,
    };
    // A different frame on the same producer cannot stand in for this one.
    let other_frame = InputGateEvidence {
        presented_frame_id: Some(commit.frame_id + 1),
        ..gate.clone()
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, other_frame)
            .unwrap_err(),
        LaunchError::Invalid
    );
    // A different presentation sequence for the same frame is equally refused.
    let other_sequence = InputGateEvidence {
        presentation_sequence: commit.frame_id + 1,
        ..gate.clone()
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, other_sequence)
            .unwrap_err(),
        LaunchError::Invalid
    );
    // Another producer cannot claim the window's gate.
    let other_producer = InputGateEvidence {
        producer_id: Some(2),
        ..gate.clone()
    };
    assert_eq!(
        fixture
            .service
            .record_interactive(supervisor(), prepared.launch_id, other_producer)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let view = fixture.launch_view(prepared.launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Presented);
    assert!(!view.interactive);
    fixture
        .service
        .record_interactive(supervisor(), prepared.launch_id, gate)
        .expect("the matching gate is accepted");
    let view = fixture.launch_view(prepared.launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Interactive);
    assert!(view.interactive);
}

#[test]
fn presented_requires_the_host_window_fact_observed_for_this_peer_and_endpoint() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let commit = PresentationCommit {
        launch_id,
        host_generation,
        renderer_generation: 1,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window: 77,
        view: 88,
        layout_generation: layout_generation_token(1),
        frame_id: 9,
        presented_at_ns: 1_500,
        frame_revision: 3,
        host_hit_revision: 3,
        output_id: 1,
        output_generation: 1,
    };
    let receipt = fixture.receipt(&commit);
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), commit.clone(), receipt)
            .unwrap_err(),
        LaunchError::Invalid,
        "a commit with no host-observed window fact is not a first window"
    );
    assert_eq!(
        fixture
            .service
            .report_window_fact(
                session(),
                HostWindowFact {
                    domain: DOMAIN,
                    host_generation,
                    launch_id,
                    endpoint,
                    protocol: Protocol::Wayland,
                    owner: launch_identity(),
                    window: 77,
                    view: 88,
                    revision: 3,
                    width: 640,
                    height: 480,
                    content_revision: 3,
                    content_digest: 1,
                },
            )
            .unwrap_err(),
        LaunchError::Unauthenticated,
        "window facts must come from the current host channel"
    );
    fixture
        .service
        .report_window_fact(
            host(),
            HostWindowFact {
                domain: DOMAIN,
                host_generation,
                launch_id,
                endpoint,
                protocol: Protocol::Wayland,
                owner: launch_identity(),
                window: 77,
                view: 88,
                revision: 3,
                width: 640,
                height: 480,
                content_revision: 3,
                content_digest: 1,
            },
        )
        .expect("observed window fact");
    // Neither a caller-supplied frame revision nor a system receipt carrying
    // another frame's content revision or geometry can prove this window.
    let mut wrong_revision = commit.clone();
    wrong_revision.frame_revision = 2;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), wrong_revision, receipt)
            .unwrap_err(),
        LaunchError::Invalid,
        "a frame revision the host did not observe is not first-window evidence"
    );
    let mut wrong_hit = commit.clone();
    wrong_hit.host_hit_revision = 4;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), wrong_hit, receipt)
            .unwrap_err(),
        LaunchError::Invalid,
        "a host hit revision the host did not observe is not first-window evidence"
    );
    let mut wrong_content = receipt;
    wrong_content.content_revision = 4;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), commit.clone(), wrong_content)
            .unwrap_err(),
        LaunchError::Invalid,
        "a receipt for another content revision cannot stand in for this window"
    );
    let mut wrong_geometry = receipt;
    wrong_geometry.width = 800;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), commit.clone(), wrong_geometry)
            .unwrap_err(),
        LaunchError::Invalid,
        "a receipt for another geometry cannot stand in for this window"
    );
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), receipt)
        .expect("present");

    // A later observation of a different window from the same confirmed peer
    // is acknowledged without replacing the first window.
    let other_window = HostWindowFact {
        domain: DOMAIN,
        host_generation,
        launch_id,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window: 77,
        view: 99,
        revision: 3,
        width: 640,
        height: 480,
        content_revision: 3,
        content_digest: 1,
    };
    fixture
        .service
        .report_window_fact(host(), other_window)
        .expect("another window of the same peer must not fail the host");
    let mut other_commit = commit.clone();
    other_commit.view = 99;
    let other_receipt = fixture.receipt(&other_commit);
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), other_commit, other_receipt)
            .unwrap_err(),
        LaunchError::Invalid,
        "a second window cannot replace the settled first window"
    );
    let view = fixture.launch_view(launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Presented);
    assert_eq!(view.window, Some(77));
    assert_eq!(view.view, Some(88));
}

#[test]
fn another_window_with_identical_numbers_cannot_impersonate_the_first_window() {
    let mut fixture = fixture();
    let (host_generation, _, first) = fixture.prepared(LaunchId::random());
    fixture.confirm(&first);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let authority = fixture.service.authority_view(DOMAIN);
    let second = fixture
        .service
        .prepare_launch(
            session(),
            SESSION,
            LaunchRequest {
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id: LaunchId::random(),
                host_generation,
                authority_generation: authority.authority_generation,
                revision: authority.revision,
                endpoint: None,
            },
        )
        .expect("second launch");
    let second_identity = ProcessIdentity {
        pid: LAUNCH_PID + 1,
        start_time: LAUNCH_START + 1,
        uid: UID,
        supervised_instance: SESSION_GROUP,
    };
    fixture.probe.add(
        second_identity.pid,
        second_identity.start_time,
        second_identity.uid,
        second_identity.supervised_instance,
    );
    fixture
        .service
        .confirm_launch(
            supervisor(),
            SupervisedProcess {
                slot: second.launch_slot,
                identity: second_identity,
                source: ProcessProofSource::SupervisedLaunch,
            },
        )
        .expect("confirm second");
    let fact =
        |launch_id: LaunchId, owner: ProcessIdentity, window: u64, view: u64| HostWindowFact {
            domain: DOMAIN,
            host_generation,
            launch_id,
            endpoint,
            protocol: Protocol::Wayland,
            owner,
            window,
            view,
            revision: 3,
            width: 640,
            height: 480,
            content_revision: 3,
            content_digest: 1,
        };
    fixture
        .service
        .report_window_fact(host(), fact(first.launch_id, launch_identity(), 77, 88))
        .expect("first window fact");
    fixture
        .service
        .report_window_fact(host(), fact(second.launch_id, second_identity, 99, 100))
        .expect("second window fact with identical geometry and revision");

    // Both windows report the same revision, content revision and geometry.
    // The system receipt comes from the second window's flipped frame; it
    // must not prove the first window even when every number matches.
    let first_commit = PresentationCommit {
        launch_id: first.launch_id,
        host_generation,
        renderer_generation: 1,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window: 77,
        view: 88,
        layout_generation: layout_generation_token(1),
        frame_id: 9,
        presented_at_ns: 1_500,
        frame_revision: 3,
        host_hit_revision: 3,
        output_id: 1,
        output_generation: 1,
    };
    let mut second_receipt = fixture.receipt(&first_commit);
    second_receipt.launch_id = Some(second.launch_id);
    second_receipt.window = 99;
    second_receipt.view = 100;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), first_commit.clone(), second_receipt)
            .unwrap_err(),
        LaunchError::Invalid,
        "another window's identical receipt cannot prove this window"
    );
    assert_eq!(
        fixture.launch_view(first.launch_id).expect("view").phase,
        LaunchPhase::Dispatched,
        "a rejected impersonation must not advance the phase"
    );
    // A receipt with no Host window binding, and a request whose layout is
    // not the one the system actually flipped, are both refused without
    // publishing the first-window fields.
    let mut unbound = fixture.receipt(&first_commit);
    unbound.host_generation = None;
    unbound.launch_id = None;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), first_commit.clone(), unbound)
            .unwrap_err(),
        LaunchError::Invalid
    );
    assert_eq!(
        fixture.launch_view(first.launch_id).expect("view").phase,
        LaunchPhase::Dispatched
    );
    let mut wrong_layout_commit = first_commit.clone();
    wrong_layout_commit.layout_generation = layout_generation_token(2);
    assert_eq!(
        fixture
            .service
            .record_presented(
                supervisor(),
                wrong_layout_commit,
                fixture.receipt(&first_commit)
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
    let refused = fixture.launch_view(first.launch_id).expect("view");
    assert_eq!(refused.phase, LaunchPhase::Dispatched);
    assert_eq!(refused.window, None);
    // The same window's own receipt still proves it.
    let mut first_receipt = fixture.receipt(&first_commit);
    first_receipt.launch_id = Some(first.launch_id);
    let proof = fixture
        .service
        .record_presented(supervisor(), first_commit.clone(), first_receipt)
        .expect("own receipt")
        .expect("presentation proof");
    fixture
        .service
        .reopen_route(supervisor(), DOMAIN, host_generation, proof)
        .expect("reopen route");
    fixture
        .service
        .record_interactive(
            supervisor(),
            first.launch_id,
            InputGateEvidence {
                domain: Some(DOMAIN),
                producer_id: Some(1),
                input_route_generation: 1,
                ordinary_input_open: true,
                first_frame_proven: true,
                presented_frame_id: Some(first_commit.frame_id),
                presentation_sequence: first_commit.frame_id,
            },
        )
        .expect("first window interactive");
    assert_eq!(
        fixture.launch_view(first.launch_id).expect("view").phase,
        LaunchPhase::Interactive
    );
    assert_eq!(
        fixture.launch_view(first.launch_id).expect("view").window,
        Some(77)
    );
    // Likewise the second window only advances with its own receipt.
    let mut second_commit = first_commit;
    second_commit.launch_id = second.launch_id;
    second_commit.owner = second_identity;
    second_commit.window = 99;
    second_commit.view = 100;
    second_commit.frame_id = 10;
    second_commit.presented_at_ns = 2_500;
    let mut own_second = fixture.receipt(&second_commit);
    own_second.launch_id = Some(second.launch_id);
    own_second.window = 99;
    own_second.view = 100;
    let second_proof = fixture
        .service
        .record_presented(supervisor(), second_commit, own_second)
        .expect("second window own receipt")
        .expect("second presentation proof");
    fixture
        .service
        .reopen_route(supervisor(), DOMAIN, host_generation, second_proof)
        .expect("reopen route for second window");
    fixture
        .service
        .record_interactive(
            supervisor(),
            second.launch_id,
            InputGateEvidence {
                domain: Some(DOMAIN),
                producer_id: Some(1),
                input_route_generation: 1,
                ordinary_input_open: true,
                first_frame_proven: true,
                presented_frame_id: Some(10),
                presentation_sequence: 10,
            },
        )
        .expect("second window interactive");
    assert_eq!(
        fixture.launch_view(second.launch_id).expect("view").phase,
        LaunchPhase::Interactive
    );
}

#[test]
fn interactive_launch_ignores_later_frames_without_rewriting_the_first_window() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let fact = |revision: u64, window: u64, view: u64| HostWindowFact {
        domain: DOMAIN,
        host_generation,
        launch_id,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window,
        view,
        revision,
        width: 320,
        height: 240,
        content_revision: revision,
        content_digest: 1,
    };
    fixture
        .service
        .report_window_fact(host(), fact(1, 77, 88))
        .expect("first fact");
    let commit = PresentationCommit {
        launch_id,
        host_generation,
        renderer_generation: 1,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window: 77,
        view: 88,
        layout_generation: layout_generation_token(1),
        frame_id: 9,
        presented_at_ns: 1_500,
        frame_revision: 1,
        host_hit_revision: 1,
        output_id: 1,
        output_generation: 1,
    };
    let mut receipt = fixture.receipt(&commit);
    receipt.content_revision = 1;
    receipt.width = 320;
    receipt.height = 240;
    let proof = fixture
        .service
        .record_presented(supervisor(), commit.clone(), receipt)
        .expect("present")
        .expect("proof");
    fixture
        .service
        .reopen_route(supervisor(), DOMAIN, host_generation, proof)
        .expect("route");
    let gate = InputGateEvidence {
        domain: Some(DOMAIN),
        producer_id: Some(1),
        input_route_generation: 1,
        ordinary_input_open: true,
        first_frame_proven: true,
        presented_frame_id: Some(commit.frame_id),
        presentation_sequence: commit.frame_id,
    };
    fixture
        .service
        .record_interactive(supervisor(), launch_id, gate)
        .expect("interactive");
    let before = fixture.launch_view(launch_id).expect("view");
    assert_eq!(before.phase, LaunchPhase::Interactive);

    // Continuous frames after the first window settled: same window, a
    // different window and an older revision are all accepted without
    // rewriting the first window.
    fixture
        .service
        .report_window_fact(host(), fact(2, 77, 88))
        .expect("later same-window frame");
    fixture
        .service
        .report_window_fact(host(), fact(2, 99, 100))
        .expect("different window on the same confirmed peer");
    fixture
        .service
        .report_window_fact(host(), fact(1, 77, 88))
        .expect("late older revision");
    let after = fixture.launch_view(launch_id).expect("view");
    assert_eq!(after.phase, LaunchPhase::Interactive);
    assert_eq!(after.window, Some(77));
    assert_eq!(after.view, Some(88));
    assert_eq!(after.frame_id, Some(commit.frame_id));
    assert_eq!(after.presentation_sequence, before.presentation_sequence);
    assert!(after.interactive);
}

#[test]
fn window_fact_revision_advances_on_the_same_window_and_stale_revisions_are_refused() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let observed = |revision: u64, content_revision: u64, width: u32, height: u32| HostWindowFact {
        domain: DOMAIN,
        host_generation,
        launch_id,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window: 77,
        view: 88,
        revision,
        width,
        height,
        content_revision,
        content_digest: 1,
    };
    fixture
        .service
        .report_window_fact(host(), observed(1, 1, 320, 240))
        .expect("first commit");
    fixture
        .service
        .report_window_fact(host(), observed(2, 2, 320, 240))
        .expect("a later commit on the same window advances the revision");
    fixture
        .service
        .report_window_fact(host(), observed(2, 2, 320, 240))
        .expect("an identical report is idempotent");
    assert_eq!(
        fixture
            .service
            .report_window_fact(host(), observed(2, 3, 320, 240))
            .unwrap_err(),
        LaunchError::Conflict,
        "two different observations for the same revision conflict"
    );
    assert_eq!(
        fixture
            .service
            .report_window_fact(host(), observed(1, 1, 320, 240))
            .unwrap_err(),
        LaunchError::StaleGeneration,
        "an older revision cannot roll the window fact back"
    );
    fixture
        .service
        .report_window_fact(host(), observed(3, 3, 640, 480))
        .expect("a third commit with new geometry is a new revision");
    let commit = PresentationCommit {
        launch_id,
        host_generation,
        renderer_generation: 1,
        endpoint,
        protocol: Protocol::Wayland,
        owner: launch_identity(),
        window: 77,
        view: 88,
        layout_generation: layout_generation_token(1),
        frame_id: 9,
        presented_at_ns: 1_500,
        frame_revision: 3,
        host_hit_revision: 3,
        output_id: 1,
        output_generation: 1,
    };
    let mut receipt = fixture.receipt(&commit);
    receipt.content_revision = 3;
    receipt.width = 640;
    receipt.height = 480;
    fixture
        .service
        .record_presented(supervisor(), commit, receipt)
        .expect("the current revision and geometry prove the window");
}

#[test]
fn confirmed_x11_setup_without_a_host_window_fact_is_not_a_first_window() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.confirm(&prepared);
    let x11 = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view")
        .endpoints
        .into_iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .expect("x11 endpoint")
        .endpoint;
    let commit = PresentationCommit {
        launch_id,
        host_generation,
        renderer_generation: 1,
        endpoint: x11,
        protocol: Protocol::X11,
        owner: launch_identity(),
        window: 77,
        view: 88,
        layout_generation: layout_generation_token(1),
        frame_id: 9,
        presented_at_ns: 1_500,
        frame_revision: 1,
        host_hit_revision: 1,
        output_id: 1,
        output_generation: 1,
    };
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), commit.clone(), fixture.receipt(&commit))
            .unwrap_err(),
        LaunchError::Invalid,
        "an authenticated X11 setup alone is never a first-window proof"
    );
    let view = fixture.launch_view(launch_id).expect("view");
    assert_eq!(view.phase, LaunchPhase::Dispatched);
    assert!(!view.interactive);
}

#[test]
fn stale_or_mismatched_presentation_receipts_are_rejected() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let commit = fixture.commit(prepared.launch_id, host_generation, endpoint, 1);
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), fixture.receipt(&commit))
        .expect("present first frame");
    let mut wrong_frame = commit.clone();
    wrong_frame.frame_id = 10;
    wrong_frame.presented_at_ns = 1_700;
    let mut stale = fixture.receipt(&wrong_frame);
    stale.presentation_sequence = commit.frame_id - 1;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), wrong_frame.clone(), stale)
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    let mut wrong_receipt = fixture.receipt(&wrong_frame);
    wrong_receipt.frame_id = 10;
    wrong_receipt.presentation_sequence = commit.frame_id;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), wrong_frame.clone(), wrong_receipt)
            .unwrap_err(),
        LaunchError::Invalid
    );
    let mut changed_geometry = commit.clone();
    changed_geometry.frame_revision = 4;
    changed_geometry.host_hit_revision = 4;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), changed_geometry, fixture.receipt(&commit))
            .unwrap_err(),
        LaunchError::Invalid
    );
    let mut other_producer = fixture.receipt(&wrong_frame);
    other_producer.frame_id = 10;
    other_producer.presentation_sequence = 10;
    other_producer.producer_id = 2;
    assert_eq!(
        fixture
            .service
            .record_presented(supervisor(), wrong_frame, other_producer)
            .unwrap_err(),
        LaunchError::Invalid
    );
}

#[test]
fn endpoint_replacement_invalidates_the_old_slot_and_first_window() {
    let mut fixture = fixture();
    let (host_generation, _, first) = fixture.prepared(LaunchId::random());
    fixture.confirm(&first);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let commit = fixture.commit(first.launch_id, host_generation, endpoint, 1);
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), fixture.receipt(&commit))
        .expect("first window present");
    assert_eq!(
        fixture
            .service
            .audit_launch(supervisor(), first.launch_id)
            .expect("audit presented")
            .phase,
        LaunchPhase::Presented
    );
    let authority = fixture.service.authority_view(DOMAIN);
    let second = fixture
        .service
        .prepare_launch(
            session(),
            SESSION,
            LaunchRequest {
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id: LaunchId::random(),
                host_generation,
                authority_generation: authority.authority_generation,
                revision: authority.revision,
                endpoint: None,
            },
        )
        .expect("second");
    fixture
        .service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation,
                endpoints: ready_endpoints(),
                x07: managed_x07(),
            },
        )
        .expect("replace");
    assert_eq!(
        fixture
            .service
            .confirm_launch(
                supervisor(),
                SupervisedProcess {
                    slot: second.launch_slot,
                    identity: launch_identity(),
                    source: ProcessProofSource::SupervisedLaunch,
                },
            )
            .unwrap_err(),
        LaunchError::StaleGeneration
    );
    assert_eq!(
        fixture.launch_view(first.launch_id).unwrap_err(),
        LaunchError::StaleGeneration
    );
}

#[test]
fn historical_endpoint_refs_do_not_revive() {
    let mut fixture = fixture();
    fixture
        .service
        .register_login(scope(DOMAIN, UID))
        .expect("login");
    let start = fixture
        .service
        .start_host(supervisor(), DOMAIN, host_identity())
        .expect("host");
    let first = ready_endpoints();
    let first_refs: Vec<EndpointRef> = first.iter().map(|endpoint| endpoint.endpoint).collect();
    fixture
        .service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation: start.host_generation,
                endpoints: first.clone(),
                x07: managed_x07(),
            },
        )
        .expect("first publication");
    fixture
        .service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation: start.host_generation,
                endpoints: ready_endpoints(),
                x07: managed_x07(),
            },
        )
        .expect("replacement publication");
    let revived: Vec<Endpoint> = first
        .into_iter()
        .map(|mut endpoint| {
            endpoint.state = EndpointState::Unavailable;
            endpoint.reason = Some("replaced".to_string());
            endpoint.address = None;
            endpoint.xauthority_path = None;
            endpoint
        })
        .collect();
    assert!(revived
        .iter()
        .map(|endpoint| endpoint.endpoint)
        .eq(first_refs.iter().copied()));
    assert_eq!(
        fixture
            .service
            .publish_endpoints(
                host(),
                EndpointReport {
                    domain: DOMAIN,
                    host_generation: start.host_generation,
                    endpoints: revived,
                    x07: managed_x07(),
                },
            )
            .unwrap_err(),
        LaunchError::Invalid
    );
}

#[test]
fn wrong_domain_and_foreign_session_are_rejected() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    let mut other = binding(31);
    other.domain = 21;
    other.login_instance = 11;
    let mut other_scope = scope(21, UID);
    other_scope.login_instance = 11;
    fixture
        .service
        .register_login(other_scope)
        .expect("second login");
    let start = fixture
        .service
        .start_host(supervisor(), 21, host_identity())
        .expect("host 21");
    fixture
        .service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: 21,
                host_generation: start.host_generation,
                endpoints: ready_endpoints_in(&other_scope),
                x07: managed_x07(),
            },
        )
        .expect("publish 21");
    fixture
        .service
        .bind_session_role(supervisor(), other.clone())
        .expect("bind other");
    assert_eq!(
        fixture
            .service
            .get_endpoints(session(), 31, LOGIN, LOGIN_GEN, DOMAIN)
            .unwrap_err(),
        LaunchError::NotAvailable
    );
    assert_eq!(
        fixture
            .service
            .get_launch(
                session(),
                LaunchQuery {
                    session_instance: 31,
                    login_instance: 11,
                    login_generation: LOGIN_GEN,
                    domain: 21,
                    launch_id: prepared.launch_id,
                },
            )
            .unwrap_err(),
        LaunchError::NotAvailable
    );
    let mut sibling = binding(32);
    sibling.pid = 503;
    sibling.start_time = 603;
    fixture.probe.add(503, 603, UID, SESSION_GROUP);
    fixture
        .service
        .bind_session_role(supervisor(), sibling)
        .expect("bind sibling");
    assert_eq!(
        fixture
            .service
            .get_launch(
                peer(ControlChannel::Session, 503, 603),
                LaunchQuery {
                    session_instance: 32,
                    login_instance: LOGIN,
                    login_generation: LOGIN_GEN,
                    domain: DOMAIN,
                    launch_id: prepared.launch_id,
                },
            )
            .unwrap_err(),
        LaunchError::NotAvailable
    );
    let _ = (host_generation, start);
}

#[test]
fn session_requests_use_the_kernel_peer_identity_not_self_reporting() {
    let mut fixture = fixture();
    let _ = fixture.prepared(LaunchId::random());
    assert_eq!(
        fixture
            .service
            .get_endpoints(supervisor(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    assert_eq!(
        fixture
            .service
            .get_endpoints(
                peer(ControlChannel::Session, 999, SESSION_START),
                SESSION,
                LOGIN,
                LOGIN_GEN,
                DOMAIN,
            )
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
    fixture.probe.remove(SESSION_PID);
    assert_eq!(
        fixture
            .service
            .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
            .unwrap_err(),
        LaunchError::AuthorityUnavailable
    );
}

#[test]
fn system_ops_can_audit_but_cannot_query_endpoints_as_launcher() {
    let mut fixture = fixture();
    let (host_generation, _, prepared) = fixture.prepared(LaunchId::random());
    fixture.confirm(&prepared);
    let mut ops = binding(33);
    ops.role = SessionRole::SystemOps;
    ops.pid = 504;
    ops.start_time = 604;
    fixture.probe.add(504, 604, UID, SESSION_GROUP);
    fixture
        .service
        .bind_session_role(supervisor(), ops)
        .expect("bind ops");
    let ops_peer = peer(ControlChannel::Session, 504, 604);
    assert_eq!(
        fixture
            .service
            .get_endpoints(ops_peer, 33, LOGIN, LOGIN_GEN, DOMAIN)
            .unwrap_err(),
        LaunchError::NotAuthorized
    );
    let view = fixture
        .service
        .get_launch(
            ops_peer,
            LaunchQuery {
                session_instance: 33,
                login_instance: LOGIN,
                login_generation: LOGIN_GEN,
                domain: DOMAIN,
                launch_id: prepared.launch_id,
            },
        )
        .expect("audit read");
    assert_eq!(view.host_generation, host_generation);
    assert_eq!(view.phase, LaunchPhase::Dispatched);
}

#[test]
fn retire_domain_ends_sessions_and_slots() {
    let mut fixture = fixture();
    let (_, _, prepared) = fixture.prepared(LaunchId::random());
    fixture
        .service
        .retire_domain(supervisor(), DOMAIN, "logout")
        .expect("retire");
    assert_eq!(
        fixture
            .service
            .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
            .unwrap_err(),
        LaunchError::Unauthenticated
    );
    assert_eq!(
        fixture.launch_view(prepared.launch_id).unwrap_err(),
        LaunchError::Unauthenticated
    );
}

#[test]
fn another_domain_change_does_not_stale_this_domain() {
    let mut fixture = fixture();
    let (host_generation, authority, prepared) = fixture.prepared(LaunchId::random());
    fixture.confirm(&prepared);
    let mut other_scope = scope(21, UID);
    other_scope.login_instance = 11;
    fixture
        .service
        .register_login(other_scope)
        .expect("second login");
    let other_start = fixture
        .service
        .start_host(supervisor(), 21, host_identity())
        .expect("host 21");
    fixture
        .service
        .publish_endpoints(
            host(),
            EndpointReport {
                domain: 21,
                host_generation: other_start.host_generation,
                endpoints: ready_endpoints_in(&other_scope),
                x07: managed_x07(),
            },
        )
        .expect("publish 21");
    let mut other_session = binding(31);
    other_session.login_instance = 11;
    other_session.domain = 21;
    fixture
        .service
        .bind_session_role(supervisor(), other_session)
        .expect("bind 31");
    let after = fixture
        .service
        .get_endpoints(session(), SESSION, LOGIN, LOGIN_GEN, DOMAIN)
        .expect("view");
    assert_eq!(after.host_generation, host_generation);
    assert_eq!(after.authority_generation, authority.authority_generation);
    assert_eq!(after.revision, authority.revision);
    let view = fixture.launch_view(prepared.launch_id).expect("launch");
    assert_eq!(view.phase, LaunchPhase::Dispatched);
    let other_authority = fixture.service.authority_view(21);
    let reused = fixture.service.prepare_launch(
        session(),
        31,
        LaunchRequest {
            login_instance: 11,
            login_generation: LOGIN_GEN,
            domain: 21,
            launch_id: prepared.launch_id,
            host_generation: other_start.host_generation,
            authority_generation: other_authority.authority_generation,
            revision: other_authority.revision,
            endpoint: None,
        },
    );
    assert_eq!(reused.unwrap_err(), LaunchError::Conflict);
}

#[test]
fn host_creation_quota_applies_to_every_creation() {
    let mut fixture = fixture();
    let (first, _, _) = fixture.prepared(LaunchId::random());
    fixture
        .service
        .host_lost(supervisor(), DOMAIN, first)
        .expect("first lost");
    let rebuilt = fixture
        .service
        .start_host(supervisor(), DOMAIN, replacement_host_identity())
        .expect("rebuild");
    fixture
        .service
        .host_lost(supervisor(), DOMAIN, rebuilt.host_generation)
        .expect("second lost");
    assert_eq!(
        fixture
            .service
            .start_host(supervisor(), DOMAIN, replacement_host_identity())
            .unwrap_err(),
        LaunchError::RecoveryExhausted
    );
}

#[test]
fn launch_errors_expose_stable_codes() {
    assert_eq!(LaunchError::NotReady.code(), "not_ready");
    assert_eq!(LaunchError::NotAuthorized.code(), "not_authorized");
    assert_eq!(LaunchError::NotAvailable.code(), "not_available");
    assert_eq!(LaunchError::Unauthenticated.code(), "unauthenticated");
    assert_eq!(LaunchError::StaleGeneration.code(), "stale_generation");
    assert_eq!(LaunchError::Conflict.code(), "conflict");
    assert_eq!(LaunchError::Expired.code(), "expired");
    assert_eq!(LaunchError::Invalid.code(), "invalid");
    assert_eq!(LaunchError::RecoveryExhausted.code(), "recovery_exhausted");
}

#[test]
fn host_requests_project_capabilities_and_bound_frame_queue_and_readers() {
    let mut fixture = fixture();
    let host_generation = fixture.start_host(DOMAIN);
    let selection = fixture.publish_snapshot(host_generation, 1, 1);
    assert_eq!(
        selection,
        SelectionOutcome::Selected {
            capability_id: 101,
            capability_generation: 1,
            api: BackendFamily::OpenGl,
        }
    );

    assert_eq!(
        fixture.service.host_submit_frame(
            supervisor(),
            DOMAIN,
            host_generation,
            frame_descriptor(1, 1),
            1,
        ),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::Unauthenticated
        ))
    );
    assert_eq!(
        fixture.service.publish_capability_snapshot(
            host(),
            DOMAIN,
            seatloom_domain_host::CapabilitySnapshot {
                snapshot: system_snapshot(2, 2),
                mode: BackendSelectionMode::Auto,
                output_id: 1,
                output_generation: 1,
                layout_generation: 1,
                visible_size: (640, 480),
            },
        ),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::Unauthenticated
        ))
    );

    assert_eq!(
        fixture
            .service
            .host_submit_frame(host(), DOMAIN, host_generation, frame_descriptor(1, 1), 1)
            .expect("submit"),
        SubmitOutcome::Started { frame_id: 1 }
    );
    assert_eq!(
        fixture
            .service
            .host_submit_frame(host(), DOMAIN, host_generation, frame_descriptor(2, 1), 1)
            .expect("queue"),
        SubmitOutcome::Queued { frame_id: 2 }
    );
    assert_eq!(
        fixture
            .service
            .host_submit_frame(host(), DOMAIN, host_generation, frame_descriptor(3, 1), 1)
            .expect("replace pending"),
        SubmitOutcome::ReplacedPending {
            frame_id: 3,
            returned_source: 2,
        }
    );
    assert_eq!(
        fixture
            .service
            .host_submit_frame(host(), DOMAIN, host_generation, frame_descriptor(4, 1), 1)
            .expect("replace pending again"),
        SubmitOutcome::ReplacedPending {
            frame_id: 4,
            returned_source: 3,
        }
    );
    let completed = fixture
        .service
        .host_complete_frame(host(), DOMAIN, host_generation)
        .expect("complete")
        .expect("frame");
    assert_eq!(completed.frame_id, 1);
    assert_eq!(
        fixture
            .service
            .host_frame_buffer_reusable(host(), DOMAIN, host_generation, 2,),
        Err(seatloom_domain_host::HostRenderError::NotAvailable)
    );

    fixture
        .service
        .host_open_frame_reader(host(), DOMAIN, host_generation, 1, ReaderKind::Gpu)
        .expect("open ticket");
    assert_eq!(
        fixture
            .service
            .host_read_frame_source(host(), DOMAIN, host_generation, 1, ReaderKind::Gpu,),
        Err(seatloom_domain_host::HostRenderError::Read(
            ReadError::NotAcquired
        ))
    );
    fixture
        .service
        .host_signal_frame_acquire(host(), DOMAIN, host_generation, 1)
        .expect("signal");
    fixture
        .service
        .host_read_frame_source(host(), DOMAIN, host_generation, 1, ReaderKind::Gpu)
        .expect("read");
    assert!(!fixture
        .service
        .host_frame_buffer_reusable(host(), DOMAIN, host_generation, 1)
        .expect("reusable before settle"));
    fixture
        .service
        .host_settle_frame_reader(
            host(),
            DOMAIN,
            host_generation,
            1,
            ReaderKind::Gpu,
            TicketOutcome::Complete,
        )
        .expect("settle");
    assert!(fixture
        .service
        .host_frame_buffer_reusable(host(), DOMAIN, host_generation, 1)
        .expect("reusable after settle"));
    fixture
        .service
        .host_open_frame_reader(host(), DOMAIN, host_generation, 1, ReaderKind::Delivery)
        .expect("open delivery ticket");
    fixture
        .service
        .host_revoke_frames(host(), DOMAIN, host_generation)
        .expect("revoke");
    assert!(!fixture
        .service
        .host_frame_buffer_reusable(host(), DOMAIN, host_generation, 1)
        .expect("quarantined"));
    assert_eq!(
        fixture
            .service
            .host_read_frame_source(host(), DOMAIN, host_generation, 1, ReaderKind::Gpu,),
        Err(seatloom_domain_host::HostRenderError::Read(
            ReadError::Sealed
        ))
    );
}

#[test]
fn device_loss_stops_frames_and_recovery_uses_only_the_new_account() {
    let mut fixture = fixture();
    let host_generation = fixture.start_host(DOMAIN);
    fixture.publish_snapshot(host_generation, 1, 1);
    fixture
        .service
        .host_submit_frame(host(), DOMAIN, host_generation, frame_descriptor(20, 1), 1)
        .expect("frame");
    fixture
        .service
        .host_open_frame_reader(host(), DOMAIN, host_generation, 20, ReaderKind::Gpu)
        .expect("ticket");
    let lost = fixture
        .service
        .host_device_lost(
            supervisor(),
            DOMAIN,
            host_generation,
            DeviceLoss {
                capability_id: 101,
                capability_generation: 1,
                stage: LossStage::Render,
            },
        )
        .expect("loss");
    assert_eq!(
        lost,
        InstanceState::Lost {
            capability_generation: 1,
            stage: LossStage::Render,
        }
    );
    assert_eq!(
        fixture.service.host_submit_frame(
            host(),
            DOMAIN,
            host_generation,
            frame_descriptor(21, 1),
            1
        ),
        Err(seatloom_domain_host::HostRenderError::DeviceNotActive)
    );
    assert!(!fixture
        .service
        .host_frame_buffer_reusable(host(), DOMAIN, host_generation, 20)
        .expect("quarantined"));

    fixture
        .service
        .host_begin_device_recovery(supervisor(), DOMAIN, host_generation)
        .expect("recover");
    fixture.publish_snapshot(host_generation, 2, 2);
    fixture
        .service
        .host_replay_device_projection(supervisor(), DOMAIN, host_generation)
        .expect("replay");
    let recovered = fixture
        .service
        .host_complete_device_recovery(supervisor(), DOMAIN, host_generation, 2, LossStage::Render)
        .expect("complete recovery");
    assert_eq!(
        recovered,
        RecoveryOutcome::Active {
            capability_generation: 2,
        }
    );
    assert_eq!(
        fixture
            .service
            .host_device_late_completion(supervisor(), DOMAIN, host_generation, 1)
            .expect("late old"),
        LateCompletion::SettledOldAccountOnly
    );
    assert_eq!(
        fixture
            .service
            .host_device_late_completion(supervisor(), DOMAIN, host_generation, 2)
            .expect("late new"),
        LateCompletion::Current
    );
    fixture
        .service
        .host_submit_frame(host(), DOMAIN, host_generation, frame_descriptor(22, 2), 1)
        .expect("new frame");

    let without_receipt: FrameStatusReport = fixture
        .service
        .host_record_frame_status(
            host(),
            DOMAIN,
            host_generation,
            seatloom_domain_host::FrameStatusQuery {
                frame_id: 22,
                capability_generation: 2,
                domain_complete: true,
                receipt: None,
            },
        )
        .expect("domain status");
    assert_eq!(
        without_receipt,
        FrameStatusReport {
            frame_id: 22,
            domain_complete: true,
            kms_accepted: false,
            presented: false,
            buffer_reusable: false,
        }
    );
    let stale_receipt = RenderPresentationReceipt {
        frame_id: 22,
        task_id: 7,
        capability_generation: 1,
        kms_accepted: true,
        presented: true,
        buffer_reusable: true,
    };
    let stale: FrameStatusReport = fixture
        .service
        .host_record_frame_status(
            host(),
            DOMAIN,
            host_generation,
            seatloom_domain_host::FrameStatusQuery {
                frame_id: 22,
                capability_generation: 2,
                domain_complete: true,
                receipt: Some(stale_receipt.clone()),
            },
        )
        .expect("stale status");
    assert!(!stale.kms_accepted && !stale.presented && !stale.buffer_reusable);
    let receipt = RenderPresentationReceipt {
        capability_generation: 2,
        ..stale_receipt
    };
    let presented: FrameStatusReport = fixture
        .service
        .host_record_frame_status(
            host(),
            DOMAIN,
            host_generation,
            seatloom_domain_host::FrameStatusQuery {
                frame_id: 22,
                capability_generation: 2,
                domain_complete: true,
                receipt: Some(receipt),
            },
        )
        .expect("system status");
    assert!(presented.kms_accepted && presented.presented && presented.buffer_reusable);
}

fn policy_bytes(effects: &str) -> Vec<u8> {
    format!(
        r#"{{"format":1,"rules":[{{"rule":"window-rule","priority":10,"match":{{"app":"wayland:window-77"}},"effects":[{effects}]}}]}}"#
    )
    .into_bytes()
}

#[test]
fn settings_policy_and_presented_frames_drive_window_effect_receipts() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.bind_settings();
    fixture.publish_snapshot(host_generation, 1, 1);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let commit = fixture.commit(launch_id, host_generation, endpoint, 1);
    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: false,
            tiled: false,
            fullscreen: false,
            focused: true,
        },
    );
    let windows = match fixture
        .settings(SettingsRequest::ListWindows)
        .expect("windows")
    {
        SettingsResponse::Windows(windows) => windows,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(windows.len(), 1);
    let pin = windows[0].pin.clone();
    assert_eq!(windows[0].app, "wayland:window-77");

    let reloaded = fixture
        .settings(SettingsRequest::ReloadPolicy {
            bytes: policy_bytes(
                r#"{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{"radius_dp":6}}"#,
            ),
            expected_revision: 0,
        })
        .expect("reload");
    assert_eq!(reloaded, SettingsResponse::PolicyReloaded { revision: 1 });
    let before = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain pending")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(before.policy_revision, 1);
    assert_eq!(before.items.len(), 1);
    assert_eq!(before.items[0].state, EffectState::Pending);
    assert_eq!(before.items[0].frame_id, None);
    assert_eq!(
        before.items[0]
            .resolved_params
            .as_ref()
            .and_then(|params| params.get("radius_dp")),
        Some(&ParamValue::Number(6.0))
    );

    let receipt = fixture.receipt(&commit);
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), receipt)
        .expect("present")
        .expect("proof");
    let applied = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain applied")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(applied.items[0].state, EffectState::Applied);
    assert_eq!(applied.items[0].frame_id, Some(commit.frame_id));
    assert_eq!(applied.items[0].backend, Some(BackendFamily::OpenGl));
    assert_eq!(
        applied.items[0]
            .actual
            .as_ref()
            .and_then(|params| params.get("radius_dp")),
        Some(&ParamValue::Number(6.0))
    );
    assert!(fixture
        .service
        .record_presented(supervisor(), commit.clone(), receipt)
        .expect("duplicate")
        .is_none());

    let selection = fixture.publish_snapshot(host_generation, 2, 2);
    assert_eq!(
        selection,
        SelectionOutcome::Selected {
            capability_id: 101,
            capability_generation: 2,
            api: BackendFamily::OpenGl,
        }
    );
    let after_capability_change = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain after capability change")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(after_capability_change.capability_generation, 2);
    assert_eq!(after_capability_change.items[0].state, EffectState::Pending);
    assert_eq!(after_capability_change.items[0].frame_id, None);

    let mut next_commit = commit;
    next_commit.frame_id = 10;
    next_commit.presented_at_ns = 2_000;
    let next_receipt = fixture.receipt(&next_commit);
    fixture
        .service
        .record_presented(supervisor(), next_commit.clone(), next_receipt)
        .expect("second present")
        .expect("second proof");
    let reapplied = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain reapplied")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(reapplied.items[0].state, EffectState::Applied);
    assert_eq!(reapplied.items[0].frame_id, Some(10));

    let rolled_back = fixture
        .settings(SettingsRequest::RollbackPolicy {
            expected_revision: 1,
        })
        .expect("rollback");
    assert_eq!(
        rolled_back,
        SettingsResponse::PolicyRolledBack { revision: 2 }
    );
    let empty = match fixture
        .settings(SettingsRequest::ExplainWindow { window: pin })
        .expect("explain rolled back")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(empty.policy_revision, 2);
    assert!(empty.items.is_empty());
}

#[test]
fn host_window_state_degrades_builtins_when_maximized_or_fullscreen() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.bind_settings();
    fixture.publish_snapshot(host_generation, 1, 1);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let commit = fixture.commit(launch_id, host_generation, endpoint, 1);
    let pin = match fixture
        .settings(SettingsRequest::ListWindows)
        .expect("windows")
    {
        SettingsResponse::Windows(windows) => windows[0].pin.clone(),
        other => panic!("unexpected response: {other:?}"),
    };
    fixture
        .settings(SettingsRequest::ReloadPolicy {
            bytes: policy_bytes(
                r#"{"id":"window.rounded-corners","version":"1.0.0","op":"apply","params":{"radius_dp":6}}"#,
            ),
            expected_revision: 0,
        })
        .expect("reload");

    let first_receipt = fixture.receipt(&commit);
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), first_receipt)
        .expect("present before state")
        .expect("proof before state");
    let before_state = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain before state")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(before_state.items[0].state, EffectState::Pending);
    assert_eq!(before_state.items[0].frame_id, None);

    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: false,
            tiled: false,
            fullscreen: false,
            focused: true,
        },
    );
    let mut normal_commit = commit.clone();
    normal_commit.frame_id = 10;
    normal_commit.presented_at_ns = 2_000;
    let normal_receipt = fixture.receipt(&normal_commit);
    fixture
        .service
        .record_presented(supervisor(), normal_commit.clone(), normal_receipt)
        .expect("present normal")
        .expect("normal proof");
    let normal = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain normal")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(normal.items[0].state, EffectState::Applied);
    assert!(!normal.items[0].off);
    assert_eq!(normal.items[0].frame_id, Some(10));
    assert_eq!(
        normal.items[0]
            .actual
            .as_ref()
            .and_then(|params| params.get("radius_dp")),
        Some(&ParamValue::Number(6.0))
    );

    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: true,
            tiled: false,
            fullscreen: false,
            focused: true,
        },
    );
    let maximized_pending = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain maximized pending")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(maximized_pending.items[0].state, EffectState::Pending);
    assert_eq!(maximized_pending.items[0].frame_id, None);
    let mut maximized_commit = normal_commit.clone();
    maximized_commit.frame_id = 11;
    maximized_commit.presented_at_ns = 3_000;
    let maximized_receipt = fixture.receipt(&maximized_commit);
    fixture
        .service
        .record_presented(supervisor(), maximized_commit.clone(), maximized_receipt)
        .expect("present maximized")
        .expect("maximized proof");
    let maximized = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain maximized")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(maximized.items[0].state, EffectState::Degraded);
    assert!(maximized.items[0].off);
    assert_eq!(maximized.items[0].reason, Some(EffectReason::WindowState));
    assert_eq!(maximized.items[0].frame_id, Some(11));
    assert_eq!(
        maximized.items[0]
            .actual
            .as_ref()
            .and_then(|params| params.get("radius_dp")),
        Some(&ParamValue::Number(0.0))
    );

    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: false,
            tiled: false,
            fullscreen: true,
            focused: true,
        },
    );
    let mut fullscreen_commit = maximized_commit.clone();
    fullscreen_commit.frame_id = 12;
    fullscreen_commit.presented_at_ns = 4_000;
    let fullscreen_receipt = fixture.receipt(&fullscreen_commit);
    fixture
        .service
        .record_presented(supervisor(), fullscreen_commit.clone(), fullscreen_receipt)
        .expect("present fullscreen")
        .expect("fullscreen proof");
    let fullscreen = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain fullscreen")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(fullscreen.items[0].state, EffectState::Degraded);
    assert!(fullscreen.items[0].off);
    assert_eq!(fullscreen.items[0].reason, Some(EffectReason::WindowState));
    assert_eq!(fullscreen.items[0].frame_id, Some(12));

    assert_eq!(
        fixture.service.host_report_window_state(
            supervisor(),
            HostWindowStateReport {
                domain: DOMAIN,
                host_generation,
                launch_id,
                window: 77,
                view: 88,
                state: WindowState {
                    maximized: false,
                    tiled: false,
                    fullscreen: false,
                    focused: true,
                },
            },
        ),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::Unauthenticated
        ))
    );
    assert_eq!(
        fixture.service.host_report_window_state(
            host(),
            HostWindowStateReport {
                domain: DOMAIN,
                host_generation,
                launch_id,
                window: 78,
                view: 88,
                state: WindowState {
                    maximized: false,
                    tiled: false,
                    fullscreen: false,
                    focused: true,
                },
            },
        ),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::Invalid
        ))
    );
}

#[test]
fn settings_package_lifecycle_is_reachable_and_host_replacement_resets_policy() {
    let mut fixture = fixture();
    let launch_id = LaunchId::random();
    let (host_generation, _, prepared) = fixture.prepared(launch_id);
    fixture.bind_settings();
    fixture.publish_snapshot(host_generation, 1, 1);
    fixture.confirm(&prepared);
    let endpoint = fixture.wayland_ref(DOMAIN);
    let commit = fixture.commit(launch_id, host_generation, endpoint, 1);
    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: false,
            tiled: false,
            fullscreen: false,
            focused: true,
        },
    );
    let pin = match fixture
        .settings(SettingsRequest::ListWindows)
        .expect("windows")
    {
        SettingsResponse::Windows(windows) => windows[0].pin.clone(),
        other => panic!("unexpected response: {other:?}"),
    };
    let publisher = match fixture
        .settings(SettingsRequest::GetLocalPublisher)
        .expect("publisher")
    {
        SettingsResponse::LocalPublisher {
            publisher,
            login_instance,
            login_generation,
            domain,
            host_generation: publisher_host,
        } => {
            assert_eq!(login_instance, LOGIN);
            assert_eq!(login_generation, LOGIN_GEN);
            assert_eq!(domain, DOMAIN);
            assert_eq!(publisher_host, host_generation);
            publisher
        }
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(publisher.len(), 32);
    assert!(publisher
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let catalog = match fixture
        .settings(SettingsRequest::ListCatalog)
        .expect("catalog")
    {
        SettingsResponse::Catalog(entries) => entries,
        other => panic!("unexpected response: {other:?}"),
    };
    assert!(catalog
        .iter()
        .any(|entry| entry.id == "window.rounded-corners"));

    let sample = std::str::from_utf8(include_bytes!("fixtures/focus-outline-sample.json"))
        .expect("fixture")
        .replace("7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e", &publisher);
    let raw = sample.into_bytes();
    let validation = match fixture
        .settings(SettingsRequest::ValidatePackage {
            raw: raw.clone().into_boxed_slice(),
            backend_results: vec![(BackendFamily::OpenGl, true)],
        })
        .expect("validate")
    {
        SettingsResponse::PackageValidated(receipt) => receipt,
        other => panic!("unexpected response: {other:?}"),
    };
    let effect_id = format!("user.{publisher}.focus-outline");
    assert_eq!(validation.identity.id, effect_id);
    assert_eq!(
        validation.identity.version,
        PackageVersion {
            major: 1,
            minor: 0,
            patch: 0,
        }
    );
    let digest = validation.identity.digest;
    let version = validation.identity.version;
    assert_eq!(digest, PackageDigest::of(&raw));
    let registered = match fixture
        .settings(SettingsRequest::RegisterPackage {
            token: validation.token,
            raw: raw.clone().into_boxed_slice(),
        })
        .expect("register")
    {
        SettingsResponse::Package(view) => view,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(registered.state, PackageState::Registered);
    assert_eq!(registered.id, effect_id);
    let listed = match fixture
        .settings(SettingsRequest::ListPackages)
        .expect("packages")
    {
        SettingsResponse::Packages(packages) => packages,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, PackageState::Registered);

    let package_policy = format!(
        r#"{{"format":1,"rules":[{{"rule":"package-rule","priority":5,"match":{{"app":"wayland:window-77"}},"effects":[{{"id":"{effect_id}","version":"1.0.0","op":"apply","params":{{"width_dp":2}}}}]}}]}}"#
    )
    .into_bytes();
    let reloaded = fixture
        .settings(SettingsRequest::ReloadPolicy {
            bytes: package_policy.clone(),
            expected_revision: 0,
        })
        .expect("reload package policy");
    assert_eq!(reloaded, SettingsResponse::PolicyReloaded { revision: 1 });
    let pending = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain package pending")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(pending.items.len(), 1);
    assert_eq!(pending.items[0].effect_id, effect_id);
    assert_eq!(pending.items[0].state, EffectState::Pending);
    let receipt = fixture.receipt(&commit);
    fixture
        .service
        .record_presented(supervisor(), commit.clone(), receipt)
        .expect("present")
        .expect("proof");
    let applied = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain package applied")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(applied.items[0].state, EffectState::Applied);
    assert_eq!(applied.items[0].frame_id, Some(commit.frame_id));
    assert_eq!(
        applied.items[0]
            .actual
            .as_ref()
            .and_then(|params| params.get("width_dp")),
        Some(&ParamValue::Number(2.0))
    );

    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: false,
            tiled: false,
            fullscreen: false,
            focused: false,
        },
    );
    let unfocused_pending = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain unfocused pending")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(unfocused_pending.items[0].state, EffectState::Pending);
    assert_eq!(unfocused_pending.items[0].frame_id, None);
    let mut unfocused_commit = commit.clone();
    unfocused_commit.frame_id = 10;
    unfocused_commit.presented_at_ns = 2_000;
    let unfocused_receipt = fixture.receipt(&unfocused_commit);
    fixture
        .service
        .record_presented(supervisor(), unfocused_commit.clone(), unfocused_receipt)
        .expect("present unfocused")
        .expect("unfocused proof");
    let unfocused = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain unfocused")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(unfocused.items[0].state, EffectState::Degraded);
    assert_eq!(unfocused.items[0].reason, Some(EffectReason::Unfocused));
    assert!(unfocused.items[0].off);
    assert_eq!(unfocused.items[0].frame_id, Some(10));
    assert_eq!(
        unfocused.items[0]
            .actual
            .as_ref()
            .and_then(|params| params.get("width_dp")),
        Some(&ParamValue::Number(0.0))
    );

    fixture.report_window_state(
        host_generation,
        launch_id,
        77,
        88,
        WindowState {
            maximized: false,
            tiled: false,
            fullscreen: false,
            focused: true,
        },
    );
    let refocused_pending = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain refocused pending")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(refocused_pending.items[0].state, EffectState::Pending);
    let mut refocused_commit = unfocused_commit.clone();
    refocused_commit.frame_id = 11;
    refocused_commit.presented_at_ns = 3_000;
    let refocused_receipt = fixture.receipt(&refocused_commit);
    fixture
        .service
        .record_presented(supervisor(), refocused_commit.clone(), refocused_receipt)
        .expect("present refocused")
        .expect("refocused proof");
    let refocused = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain refocused")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(refocused.items[0].state, EffectState::Applied);
    assert!(!refocused.items[0].off);
    assert_eq!(refocused.items[0].frame_id, Some(11));

    let disabled = match fixture
        .settings(SettingsRequest::SetPackageEnabled {
            effect_id: effect_id.clone(),
            version,
            digest,
            enabled: false,
            validation: None,
        })
        .expect("disable")
    {
        SettingsResponse::Package(view) => view,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(disabled.state, PackageState::Disabled);
    let rejected = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain disabled")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(rejected.items[0].state, EffectState::Rejected);
    assert_eq!(rejected.items[0].reason, Some(EffectReason::InputDenied));

    let revalidation = match fixture
        .settings(SettingsRequest::ValidatePackage {
            raw: raw.clone().into_boxed_slice(),
            backend_results: vec![(BackendFamily::OpenGl, true)],
        })
        .expect("revalidate")
    {
        SettingsResponse::PackageValidated(receipt) => receipt,
        other => panic!("unexpected response: {other:?}"),
    };
    let enabled = match fixture
        .settings(SettingsRequest::SetPackageEnabled {
            effect_id: effect_id.clone(),
            version,
            digest,
            enabled: true,
            validation: Some(PackageEnableValidation {
                token: revalidation.token,
                raw: raw.clone().into_boxed_slice(),
            }),
        })
        .expect("enable")
    {
        SettingsResponse::Package(view) => view,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(enabled.state, PackageState::Registered);
    let pending_again = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain reenabled")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(pending_again.items[0].state, EffectState::Pending);

    let withdrawn = match fixture
        .settings(SettingsRequest::WithdrawPackage {
            effect_id: effect_id.clone(),
            version,
            digest,
        })
        .expect("withdraw")
    {
        SettingsResponse::Package(view) => view,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(withdrawn.state, PackageState::Withdrawn);
    let withdrawn_explain = match fixture
        .settings(SettingsRequest::ExplainWindow {
            window: pin.clone(),
        })
        .expect("explain withdrawn")
    {
        SettingsResponse::Explain(snapshot) => snapshot,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(withdrawn_explain.items[0].state, EffectState::Rejected);
    assert_eq!(
        withdrawn_explain.items[0].reason,
        Some(EffectReason::Withdrawn)
    );
    let reload_withdrawn = fixture.settings(SettingsRequest::ReloadPolicy {
        bytes: package_policy,
        expected_revision: 1,
    });
    match reload_withdrawn {
        Err(seatloom_domain_host::HostRenderError::Policy(error)) => {
            assert_eq!(error.kind, PolicyErrorKind::NotRegistered);
        }
        other => panic!("unexpected reload result: {other:?}"),
    }

    fixture
        .service
        .host_lost(supervisor(), DOMAIN, host_generation)
        .expect("host lost");
    let rebuilt = fixture
        .service
        .start_host(supervisor(), DOMAIN, replacement_host_identity())
        .expect("rebuilt");
    fixture
        .service
        .publish_endpoints(
            replacement_host(),
            EndpointReport {
                domain: DOMAIN,
                host_generation: rebuilt.host_generation,
                endpoints: ready_endpoints(),
                x07: managed_x07(),
            },
        )
        .expect("rebuilt endpoints");
    let windows = match fixture
        .settings(SettingsRequest::ListWindows)
        .expect("windows after replacement")
    {
        SettingsResponse::Windows(windows) => windows,
        other => panic!("unexpected response: {other:?}"),
    };
    assert!(windows.is_empty());
    assert_eq!(
        fixture.settings(SettingsRequest::ExplainWindow { window: pin }),
        Err(seatloom_domain_host::HostRenderError::NotAvailable)
    );
    match fixture.settings(SettingsRequest::ReloadPolicy {
        bytes: policy_bytes(r#"{"id":"window.rounded-corners","version":"1.0.0","op":"apply"}"#),
        expected_revision: 1,
    }) {
        Err(seatloom_domain_host::HostRenderError::Policy(error)) => {
            assert_eq!(error.kind, PolicyErrorKind::StaleRevision);
        }
        other => panic!("unexpected reload result: {other:?}"),
    }
    let windows = match fixture
        .settings(SettingsRequest::ListWindows)
        .expect("windows still empty")
    {
        SettingsResponse::Windows(windows) => windows,
        other => panic!("unexpected response: {other:?}"),
    };
    assert!(windows.is_empty());
}

#[test]
fn settings_entry_rejects_non_settings_callers() {
    let mut fixture = fixture();
    fixture.start_host(DOMAIN);
    fixture.bind_settings();
    assert_eq!(
        fixture
            .service
            .handle_settings_request(session(), SettingsRequest::GetLocalPublisher,),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::NotAuthorized
        ))
    );
    assert_eq!(
        fixture
            .service
            .handle_settings_request(host(), SettingsRequest::GetLocalPublisher),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::Unauthenticated
        ))
    );
    assert_eq!(
        fixture
            .service
            .handle_settings_request(supervisor(), SettingsRequest::GetLocalPublisher,),
        Err(seatloom_domain_host::HostRenderError::Launch(
            LaunchError::Unauthenticated
        ))
    );
}
