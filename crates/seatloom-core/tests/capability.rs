//! Stage 3-5 capability gate: only frozen and proven tiers are announced;
//! closed tiers are refused with their unlift condition and counted, and the
//! Buffer path keeps working as the defined fallback.

use std::sync::Arc;

use seatloom_core::capability::{self, Evidence, GateDecision, SpecStatus};
use seatloom_core::credential::CredentialSigner;
use seatloom_core::{
    Engine, EngineConfig, HandleOutcome, HeadlessBackend, Inbound, ManualClock, OutputConfig,
    PeerIdentity, SeatConfig, StaticProcessVerifier,
};
use seatloom_protocol::{Hello, Message, Reason, VersionRange};

const NOW: u64 = 1_000_000_000_000;

fn engine_with(seat: SeatConfig) -> Result<Engine, seatloom_core::ConfigError> {
    let clock = Arc::new(ManualClock::new(NOW));
    Engine::new(
        EngineConfig::new(seat),
        clock.clone(),
        Arc::new(StaticProcessVerifier::new()),
        CredentialSigner::new([1u8; 32], 1),
        Box::new(HeadlessBackend::new(clock)),
    )
}

fn engine() -> Engine {
    engine_with(SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 640, 480)],
    })
    .expect("engine")
}

fn hello(required: &[&str], optional: &[&str]) -> Message {
    Message::Hello(Hello {
        versions: vec![VersionRange {
            major: 1,
            minor_min: 0,
            minor_max: 2,
        }],
        required: required.iter().map(|value| value.to_string()).collect(),
        optional: optional.iter().map(|value| value.to_string()).collect(),
    })
}

fn send(engine: &mut Engine, connection: u64, message: Message) -> HandleOutcome {
    engine.handle(
        connection,
        Inbound {
            message,
            request_id: 1,
            generation: 0,
            fds: Vec::new(),
        },
    )
}

fn connect(engine: &mut Engine) -> u64 {
    engine.open_connection(PeerIdentity {
        pid: 10,
        uid: 1000,
        gid: 1000,
        start_time: Some(20),
    })
}

fn refusal_count(engine: &Engine, wire: &str) -> u64 {
    engine
        .capability_refusals()
        .into_iter()
        .find(|entry| entry.wire == wire)
        .map(|entry| entry.count)
        .unwrap_or(0)
}

#[test]
fn table_marks_only_frozen_and_proven_tiers() {
    let table: Vec<&str> = capability::announced().map(|spec| spec.wire).collect();
    assert!(table.contains(&"buffer.v1"));
    assert!(table.contains(&"input.v1"));
    assert!(table.contains(&"render.v1"));

    for spec in capability::TIERS {
        if spec.announced() {
            assert_eq!(spec.status, SpecStatus::Frozen);
            assert_eq!(spec.evidence, Evidence::Proven);
            continue;
        }
        assert_eq!(spec.evidence, Evidence::Pending, "{}", spec.wire);
        assert!(
            !spec.unlift.is_empty() && spec.unlift != "none; announced",
            "{} must record its unlift condition",
            spec.wire
        );
    }
}

#[test]
fn announced_set_follows_effective_tier_availability() {
    let mut engine = engine();
    // The table marks input.v1 and render.v1 as frozen and proven, but this
    // deployment has neither effective input routing nor a managed render
    // path, so only buffer.v1 is announced.
    assert_eq!(engine.announced_capabilities(), vec!["buffer.v1"]);
    assert_eq!(engine.support_report().announced, vec!["buffer.v1"]);

    engine.set_input_enabled(true);
    assert_eq!(
        engine.announced_capabilities(),
        vec!["buffer.v1", "input.v1"]
    );
    let report = engine.support_report();
    assert_eq!(report.announced, vec!["buffer.v1", "input.v1"]);
    assert!(
        report
            .tiers
            .iter()
            .find(|tier| tier.wire == "input.v1")
            .expect("input row")
            .announced
    );
    assert!(
        !report
            .tiers
            .iter()
            .find(|tier| tier.wire == "render.v1")
            .expect("render row")
            .announced,
        "render.v1 needs a verified managed render path"
    );

    // A verified managed render path becomes effective independently and is
    // announced only while it stays proven.
    engine.set_render_available(true);
    assert_eq!(
        engine.announced_capabilities(),
        vec!["buffer.v1", "input.v1", "render.v1"]
    );
    let report = engine.support_report();
    assert_eq!(report.announced, vec!["buffer.v1", "input.v1", "render.v1"]);
    assert!(
        report
            .tiers
            .iter()
            .find(|tier| tier.wire == "render.v1")
            .expect("render row")
            .announced
    );
    engine.set_render_available(false);

    // Withdrawing routing withdraws the announcement again.
    engine.set_input_enabled(false);
    assert_eq!(engine.announced_capabilities(), vec!["buffer.v1"]);
    assert_eq!(
        seatloom_core::support::announced_wires(seatloom_core::support::TierAvailability::new(
            false, false
        )),
        vec!["buffer.v1"]
    );
    assert_eq!(
        seatloom_core::support::announced_wires(seatloom_core::support::TierAvailability::new(
            true, false
        )),
        vec!["buffer.v1", "input.v1"]
    );
    assert_eq!(
        seatloom_core::support::announced_wires(seatloom_core::support::TierAvailability::new(
            true, true
        )),
        vec!["buffer.v1", "input.v1", "render.v1"]
    );
}

#[test]
fn required_input_capability_is_refused_when_routing_is_not_effective() {
    let mut gate = engine();
    let connection = connect(&mut gate);
    let outcome = send(
        &mut gate,
        connection,
        hello(&["buffer.v1", "input.v1"], &[]),
    );
    assert!(outcome.close);
    let detail = match &outcome.out[0].message {
        Message::Unsupported(unsupported) => {
            assert_eq!(unsupported.reason, Reason::Unsupported);
            unsupported.detail.clone().expect("detail")
        }
        other => panic!("expected unsupported, got {other:?}"),
    };
    assert!(detail.contains("input.v1"), "{detail}");
    assert!(detail.contains("not effective"), "{detail}");
    assert_eq!(refusal_count(&gate, "input.v1"), 1);

    // Optional input stays the defined buffer fallback and is recorded.
    let connection = connect(&mut gate);
    let outcome = send(&mut gate, connection, hello(&["buffer.v1"], &["input.v1"]));
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => {
            assert_eq!(welcome.capabilities, vec!["buffer.v1".to_string()]);
        }
        other => panic!("expected welcome, got {other:?}"),
    }
    assert_eq!(refusal_count(&gate, "input.v1"), 2);

    // With routing effective both are announced and a required input request
    // negotiates.
    let mut gate = engine();
    gate.set_input_enabled(true);
    let connection = connect(&mut gate);
    let outcome = send(
        &mut gate,
        connection,
        hello(&["buffer.v1", "input.v1"], &[]),
    );
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => {
            assert_eq!(
                welcome.capabilities,
                vec!["buffer.v1".to_string(), "input.v1".to_string()]
            );
        }
        other => panic!("expected welcome, got {other:?}"),
    }
    assert_eq!(refusal_count(&gate, "input.v1"), 0);
}

#[test]
fn candidate_tier_as_required_capability_is_refused_and_counted() {
    let mut engine = engine();
    let connection = connect(&mut engine);
    let outcome = send(
        &mut engine,
        connection,
        hello(&["buffer.v1", "scene.v1"], &[]),
    );
    assert!(outcome.close);
    let detail = match &outcome.out[0].message {
        Message::Unsupported(unsupported) => {
            assert_eq!(unsupported.reason, Reason::Unsupported);
            unsupported.detail.clone().expect("detail")
        }
        other => panic!("expected unsupported, got {other:?}"),
    };
    assert!(detail.contains("scene.v1"), "{detail}");
    assert!(detail.contains("candidate"), "{detail}");
    assert_eq!(refusal_count(&engine, "scene.v1"), 1);
}

#[test]
fn every_closed_tier_is_refused_when_required() {
    let closed: Vec<&str> = capability::TIERS
        .iter()
        .filter(|spec| !spec.announced())
        .map(|spec| spec.wire)
        .collect();
    assert!(!closed.is_empty());
    for wire in closed {
        let mut engine = engine();
        let connection = connect(&mut engine);
        let outcome = send(&mut engine, connection, hello(&[wire], &[]));
        assert!(outcome.close, "{wire} must close the connection");
        let reason = match &outcome.out[0].message {
            Message::Unsupported(unsupported) => unsupported.reason,
            other => panic!("{wire}: expected unsupported, got {other:?}"),
        };
        assert_eq!(reason, Reason::Unsupported, "{wire}");
        assert_eq!(refusal_count(&engine, wire), 1, "{wire}");
    }
}

#[test]
fn unknown_required_capability_is_refused_without_echoing_it_in_counts() {
    let mut engine = engine();
    let connection = connect(&mut engine);
    let outcome = send(
        &mut engine,
        connection,
        hello(&["future-capability-9"], &[]),
    );
    assert!(outcome.close);
    assert!(matches!(outcome.out[0].message, Message::Unsupported(_)));
    assert_eq!(refusal_count(&engine, "unknown"), 1);
    assert_eq!(refusal_count(&engine, "future-capability-9"), 0);
}

#[test]
fn optional_closed_tier_falls_back_to_the_buffer_path() {
    let mut engine = engine();
    let connection = connect(&mut engine);
    let outcome = send(
        &mut engine,
        connection,
        hello(&["buffer.v1"], &["scene.v1", "refresh.240"]),
    );
    assert!(!outcome.close);
    match &outcome.out[0].message {
        Message::Welcome(welcome) => {
            assert_eq!(welcome.capabilities, vec!["buffer.v1".to_string()]);
        }
        other => panic!("expected welcome, got {other:?}"),
    }
    assert_eq!(refusal_count(&engine, "scene.v1"), 1);
    assert_eq!(refusal_count(&engine, "refresh.240"), 1);
}

#[test]
fn configured_modes_and_refresh_ranges_cannot_leak_a_closed_tier() {
    let mut output = OutputConfig::standard("primary", 640, 480);
    output.modes = vec!["scene".to_string()];
    let err = engine_with(SeatConfig {
        seat_id: 1,
        outputs: vec![output],
    })
    .map(|_| ())
    .expect_err("candidate mode must be rejected");
    assert_eq!(
        err,
        seatloom_core::ConfigError::UnannouncedMode("scene".to_string())
    );

    // A configured refresh window is timing information, not a refresh-tier
    // promise: the deployment may declare its panel range while every
    // `refresh.*` tier stays closed and unannounced.
    let mut output = OutputConfig::standard("primary", 640, 480);
    output.refresh_min_mhz = 59_000;
    output.refresh_max_mhz = 144_000;
    let engine = engine_with(SeatConfig {
        seat_id: 1,
        outputs: vec![output],
    })
    .expect("a timing window must not announce a refresh tier");
    let report = engine.support_report();
    let output = &report.outputs[0];
    assert_eq!(output.refresh_min_mhz, 59_000);
    assert_eq!(output.refresh_max_mhz, 144_000);
    assert!(
        !output.refresh_announced,
        "a configured window must not announce a refresh tier"
    );
    assert!(!capability::refresh_announced(60_000));
    assert!(!capability::refresh_announced(120_000));
}

#[test]
fn support_report_exposes_announced_set_and_unlift_conditions() {
    let engine = engine();
    let report = engine.support_report();
    assert_eq!(report.schema, seatloom_core::SUPPORT_SCHEMA_VERSION);
    assert_eq!(report.backend, "headless");
    assert_eq!(report.announced, vec!["buffer.v1"]);
    assert_eq!(report.tiers.len(), capability::TIERS.len());
    for tier in &report.tiers {
        if !tier.announced {
            assert!(!tier.unlift.is_empty(), "{}", tier.wire);
        }
    }

    let input_tier = report
        .tiers
        .iter()
        .find(|tier| tier.wire == "input.v1")
        .expect("input row");
    assert!(
        !input_tier.announced,
        "the detail row must use the same effective state as the top-level set"
    );
    assert_eq!(input_tier.status, SpecStatus::Frozen);
    assert_eq!(input_tier.evidence, Evidence::Proven);
    assert_eq!(input_tier.unlift, seatloom_core::support::INPUT_UNLIFT);
    let render_tier = report
        .tiers
        .iter()
        .find(|tier| tier.wire == "render.v1")
        .expect("render row");
    assert!(
        !render_tier.announced,
        "the detail row must use the same effective state as the top-level set"
    );
    assert_eq!(render_tier.status, SpecStatus::Frozen);
    assert_eq!(render_tier.evidence, Evidence::Proven);
    assert_eq!(render_tier.unlift, seatloom_core::support::RENDER_UNLIFT);
    let buffer_tier = report
        .tiers
        .iter()
        .find(|tier| tier.wire == "buffer.v1")
        .expect("buffer row");
    assert!(buffer_tier.announced);

    let output = &report.outputs[0];
    assert_eq!(output.modes, vec!["buffer".to_string()]);
    assert_eq!(output.refresh_min_mhz, 0);
    assert_eq!(output.refresh_max_mhz, 0);
    assert!(!output.refresh_announced);

    let json = serde_json::to_string(&report).expect("report serializes");
    assert!(json.contains("\"scene.v1\""));
    assert!(json.contains("\"unlift\""));
}

#[test]
fn explicit_tier_request_is_refused_without_changing_the_announced_set() {
    let mut engine = engine();
    let decision = engine.request_tier("dri3");
    assert!(!decision.announced);
    assert_eq!(decision.reason, Some("not_announced"));
    assert_eq!(decision.status, "candidate");
    assert!(!decision.unlift.is_empty());
    assert_eq!(refusal_count(&engine, "dri3"), 1);

    let announced = engine.request_tier("buffer.v1");
    assert!(announced.announced);
    assert_eq!(announced.reason, None);

    let unknown = engine.request_tier("scene.v9");
    assert!(!unknown.announced);
    assert_eq!(unknown.reason, Some("unknown"));
    assert_eq!(refusal_count(&engine, "unknown"), 1);
}

#[test]
fn gate_decisions_match_the_table() {
    assert_eq!(capability::gate("buffer.v1"), GateDecision::Announced);
    assert!(matches!(
        capability::gate("scene.v1"),
        GateDecision::Refused(spec) if spec.wire == "scene.v1"
    ));
    assert_eq!(capability::gate("nope"), GateDecision::Unknown);
    assert_eq!(capability::announced_modes(), &["buffer"]);
    assert!(!capability::refresh_announced(240_000));
    assert!(!capability::refresh_announced(59_940));
}

#[test]
fn support_matrix_document_lists_every_tier() {
    let document = include_str!("../../../docs/support-matrix.md");
    for spec in capability::TIERS {
        assert!(
            document.contains(spec.wire),
            "docs/support-matrix.md is missing {}",
            spec.wire
        );
    }
}
