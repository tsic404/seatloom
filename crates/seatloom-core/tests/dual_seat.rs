use std::sync::Arc;

use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    Engine, EngineConfig, FirstFrameProof, HeadlessBackend, InputEvent, InputKind, InputTrust,
    LoginGrant, ManualClock, OutputConfig, RouteDecision, RouteFacts, RouteTarget, SeatConfig,
    SeatState, StaticProcessVerifier, TransitionProof,
};

fn verifier() -> Arc<StaticProcessVerifier> {
    Arc::new(StaticProcessVerifier::new())
}

fn engine(seat_id: u64, alias: &str) -> Engine {
    let mut primary = OutputConfig::standard(alias, 640, 480);
    primary.full_system_composition = true;
    Engine::new(
        EngineConfig::new(SeatConfig {
            seat_id,
            outputs: vec![primary],
        }),
        Arc::new(ManualClock::new(1)),
        verifier(),
        CredentialSigner::new([9u8; 32], 1),
        Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(1)))),
    )
    .expect("engine")
}

fn desktop(engine: &mut Engine, domain: u64, producer: u64, device: u64) {
    engine
        .grant_login(LoginGrant {
            login_instance: domain,
            login_generation: 1,
            domain,
            seat: engine.seat_id(),
            uid: 1000,
            authorized_outputs: None,
        })
        .expect("grant");
    engine.system_mut().bind_device(device, 1);
    engine.system_mut().producer_activated(true);
    engine.system_mut().first_frame_presented(
        FirstFrameProof::current(true, true, true, true, true),
        RouteFacts {
            domain,
            producer_id: producer,
            authorization_generation: 1,
        },
    );
    assert_eq!(engine.system().state(), SeatState::Desktop);
}

fn input(engine: &Engine, device: u64) -> InputEvent {
    InputEvent {
        device_id: device,
        device_generation: 1,
        seat_id: engine.seat_id(),
        seat_generation: engine.system().lifecycle().seat_generation(),
        route_generation: engine.system().route_generation(),
        authorization_generation: 1,
        trust: InputTrust::Ordinary,
        kind: InputKind::Keyboard,
        challenge_id: None,
        challenge_generation: None,
    }
}

fn routed_domain(engine: &mut Engine, device: u64) -> u64 {
    let event = input(engine, device);
    match engine.system_mut().route_input(&event) {
        RouteDecision::Routed(RouteTarget::DomainProducer { domain, .. }) => domain,
        other => panic!("expected producer route, got {other:?}"),
    }
}

fn assert_dropped(engine: &mut Engine, device: u64) {
    let event = input(engine, device);
    assert!(matches!(
        engine.system_mut().route_input(&event),
        RouteDecision::Dropped(_)
    ));
}

#[test]
fn two_seats_keep_state_lock_reset_and_input_routing_independent() {
    let mut first = engine(1, "seat1");
    let mut second = engine(2, "seat2");
    desktop(&mut first, 7, 70, 10);
    desktop(&mut second, 8, 80, 20);

    assert_eq!(routed_domain(&mut first, 10), 7);
    assert_eq!(routed_domain(&mut second, 20), 8);
    assert_eq!(first.system().device_generation(), 1);
    assert_eq!(second.system().device_generation(), 1);

    // Locking one Seat retires only that Seat.
    first
        .system_mut()
        .lock(TransitionProof::complete(true, true));
    assert_eq!(first.system().state(), SeatState::Locked);
    assert!(first.system().is_normal_input_sealed());
    assert_dropped(&mut first, 10);
    assert_eq!(second.system().state(), SeatState::Desktop);
    assert_eq!(routed_domain(&mut second, 20), 8);

    // A GPU reset on one Seat quarantines only that Seat.
    second.gpu_reset();
    assert_eq!(second.system().state(), SeatState::Quarantined);
    assert!(second.system().is_normal_input_sealed());
    assert_dropped(&mut second, 20);
    assert_eq!(first.system().state(), SeatState::Locked);
    assert_eq!(first.system().device_generation(), 1);
    assert_eq!(second.system().device_generation(), 2);
}
