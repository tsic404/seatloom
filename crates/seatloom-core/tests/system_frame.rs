//! System-owned trusted frame and Greeter lifecycle at the public Engine
//! boundary. These tests prove the boot path can present a safe surface
//! without any producer connection and that only a confirmed flip proves
//! coverage.

use std::os::fd::BorrowedFd;
use std::sync::Arc;

use seatloom_core::render::trusted_surface;
use seatloom_core::{
    BackendDecision, BackendError, BackendFrame, CredentialSigner, Engine, EngineConfig,
    HeadlessBackend, LoginGrant, ManualClock, OutputConfig, PresentationBackend, QuarantineReason,
    SeatConfig, StaticProcessVerifier, SystemLayer, TrustedLayerKind,
};
use seatloom_protocol::Reason;

fn engine_with(backend: Box<dyn PresentationBackend>) -> Engine {
    Engine::new(
        EngineConfig::new(SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 640, 480)],
        }),
        Arc::new(ManualClock::new(1)),
        Arc::new(StaticProcessVerifier::new()),
        CredentialSigner::new([3; 32], 1),
        backend,
    )
    .expect("engine")
}

fn headless() -> Engine {
    engine_with(Box::new(HeadlessBackend::new(Arc::new(ManualClock::new(
        1,
    )))))
}

fn show_greeter(engine: &mut Engine) -> (u64, u64) {
    let base = engine
        .show_trusted_layer(1, TrustedLayerKind::SafetyBase, 1, true, true)
        .expect("base");
    let greeter = engine
        .show_trusted_layer(1, TrustedLayerKind::Greeter, 10, true, true)
        .expect("greeter");
    (base.layer_id, greeter.layer_id)
}

fn rendered(ids: &[u64]) -> Vec<(u64, seatloom_core::render::OwnedSurface)> {
    ids.iter()
        .map(|id| {
            let kind = if *id == 1 {
                TrustedLayerKind::SafetyBase
            } else {
                TrustedLayerKind::Greeter
            };
            (*id, trusted_surface(*id, kind, 640, 480, true))
        })
        .collect()
}

#[test]
fn system_frame_proves_trusted_coverage_without_a_producer() {
    let mut engine = headless();
    let (base, greeter) = show_greeter(&mut engine);
    let flip = engine
        .present_system_frame(1, &rendered(&[base, greeter]))
        .expect("system frame presents");
    assert_eq!(flip.output_id, 1);
    assert!(engine.system().trusted_coverage_proven(1, 1));
    assert!(engine.trace_json().contains("frame_presented"));
    let step = engine.display_manager_ready(true, true);
    assert_eq!(step.state, seatloom_core::SeatState::Greeter);
    assert!(engine.begin_authentication().is_some());
    assert_eq!(
        engine.system().state(),
        seatloom_core::SeatState::Authenticating
    );
}

#[test]
fn incomplete_or_wrong_geometry_trusted_surfaces_are_refused() {
    let mut engine = headless();
    let (base, greeter) = show_greeter(&mut engine);
    assert!(engine.present_system_frame(1, &rendered(&[base])).is_err());
    assert!(engine
        .present_system_frame(
            1,
            &[base, greeter, 99]
                .iter()
                .copied()
                .map(|id| {
                    (
                        id,
                        trusted_surface(id, TrustedLayerKind::Greeter, 640, 480, true),
                    )
                })
                .collect::<Vec<_>>()
        )
        .is_err());
    let wrong_size = vec![
        (
            base,
            trusted_surface(base, TrustedLayerKind::SafetyBase, 10, 10, true),
        ),
        (
            greeter,
            trusted_surface(greeter, TrustedLayerKind::Greeter, 640, 480, true),
        ),
    ];
    assert!(engine.present_system_frame(1, &wrong_size).is_err());
    assert!(!engine.system().trusted_coverage_proven(1, 1));
}

#[test]
fn successful_authentication_reaches_preparing_but_not_desktop() {
    let mut engine = headless();
    let (base, greeter) = show_greeter(&mut engine);
    engine
        .present_system_frame(1, &rendered(&[base, greeter]))
        .expect("present");
    engine.display_manager_ready(true, true);
    engine.begin_authentication().expect("challenge");
    engine
        .authentication_succeeded(LoginGrant {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: 1000,
            authorized_outputs: None,
        })
        .expect("grant");
    assert_eq!(engine.system().state(), seatloom_core::SeatState::Preparing);
    assert!(engine.system().is_normal_input_sealed());
}

#[test]
fn unavailable_authentication_returns_to_a_fresh_greeter_challenge() {
    let mut engine = headless();
    let (base, greeter) = show_greeter(&mut engine);
    engine
        .present_system_frame(1, &rendered(&[base, greeter]))
        .expect("present");
    engine.display_manager_ready(true, true);
    let first = engine.begin_authentication().expect("challenge");
    engine.authentication_unavailable();
    assert_eq!(engine.system().state(), seatloom_core::SeatState::Greeter);
    let second = engine.system().trusted_challenge().expect("new challenge");
    assert_ne!(first, second);
}

struct UncertainSystem;

impl PresentationBackend for UncertainSystem {
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Rejected(Reason::Unavailable)
    }

    fn submit_system(
        &mut self,
        _output_id: u64,
        _output_generation: u32,
        _layers: &[SystemLayer],
    ) -> BackendDecision {
        BackendDecision::Uncertain(Reason::Unavailable)
    }
}

#[test]
fn uncertain_system_flip_quarantines_and_seals_input() {
    let mut engine = engine_with(Box::new(UncertainSystem));
    let (base, greeter) = show_greeter(&mut engine);
    let error = engine
        .present_system_frame(1, &rendered(&[base, greeter]))
        .expect_err("uncertain flip is not coverage");
    assert!(matches!(error, BackendError::Protocol(_)));
    assert!(engine.is_output_quarantined(1));
    assert_eq!(
        engine.system().state(),
        seatloom_core::SeatState::Quarantined
    );
    assert!(engine.system().is_normal_input_sealed());
    assert_eq!(
        engine.system().quarantine_reason(1, 1),
        Some(QuarantineReason::UnknownCommitOutcome)
    );
}

#[test]
fn a_backend_that_cannot_draw_system_layers_is_reported() {
    struct Unsupported;
    impl PresentationBackend for Unsupported {
        fn submit(
            &mut self,
            _frame: &BackendFrame,
            _storage: &[BorrowedFd<'_>],
        ) -> BackendDecision {
            BackendDecision::Rejected(Reason::Unsupported)
        }
    }
    let mut engine = engine_with(Box::new(Unsupported));
    let (base, greeter) = show_greeter(&mut engine);
    let error = engine
        .present_system_frame(1, &rendered(&[base, greeter]))
        .expect_err("unsupported system frame");
    assert!(matches!(error, BackendError::Unsupported(_)));
}
