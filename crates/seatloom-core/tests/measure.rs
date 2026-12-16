//! AC/TC-249 T side: deterministic measurement over trace events. The report
//! must classify missing evidence instead of counting it as a pass, and a
//! sample set recorded at one rate must never announce a higher tier.

use std::sync::Arc;

use seatloom_core::diagnostic::{EvidenceKind, TraceEvent, TraceName, TraceResult};
use seatloom_core::measure::{
    frames_from_events, report_from_frames, report_from_trace, EvidenceState, FrameMeasure,
};
use seatloom_core::presentation::PresentationPath;
use seatloom_core::{Clock, DiagnosticTrace, ManualClock};

fn accepted(trace_id: u64, frame: u64, at: u64) -> TraceEvent {
    TraceEvent::new(at, trace_id, TraceName::FrameAccepted)
        .with_frame(frame, Some(1))
        .with_output(1, 1, Some(1))
        .with_result(TraceResult::Accepted)
}

fn presented(trace_id: u64, frame: u64, at: u64, path: &str) -> TraceEvent {
    TraceEvent::new(at, trace_id, TraceName::FramePresented)
        .with_frame(frame, Some(1))
        .with_output(1, 1, Some(1))
        .with_transition(path)
        .with_evidence(EvidenceKind::HardwareFlip)
        .with_result(TraceResult::Presented)
}

fn discarded(trace_id: u64, frame: u64, at: u64) -> TraceEvent {
    TraceEvent::new(at, trace_id, TraceName::FrameDiscarded)
        .with_frame(frame, Some(1))
        .with_output(1, 1, Some(1))
        .with_result(TraceResult::Discarded)
}

#[test]
fn percentiles_follow_a_fixed_nearest_rank_rule() {
    let frames: Vec<FrameMeasure> = [10u64, 20, 30, 40]
        .into_iter()
        .enumerate()
        .map(|(index, latency)| FrameMeasure {
            frame_id: index as u64 + 1,
            output_id: Some(1),
            accepted_ns: Some(0),
            presented_ns: Some(latency),
            discarded: false,
            hardware_flip: true,
            path: Some(PresentationPath::DirectScanout),
        })
        .collect();
    let report = report_from_frames(&frames, Some(60_000));
    assert_eq!(report.evidence, EvidenceState::Proven);
    assert_eq!(report.presented, 4);
    let latency = report.latency.expect("latency");
    assert_eq!(latency.samples, 4);
    assert_eq!(latency.p50_ns, 20);
    assert_eq!(latency.p95_ns, 40);
    assert_eq!(latency.p99_ns, 40);
    assert_eq!(
        report.paths,
        vec![("direct_scanout".to_string(), 4)],
        "path counters are grouped, not guessed"
    );
}

#[test]
fn missing_presentation_and_flip_evidence_are_classified_pending() {
    let frames = frames_from_events(&[accepted(1, 1, 0), accepted(1, 2, 100)]);
    let report = report_from_frames(&frames, Some(60_000));
    assert_eq!(report.presented, 0);
    assert_eq!(report.missing_presentation, 2);
    assert_eq!(report.evidence, EvidenceState::Pending);
    assert!(report.latency.is_none(), "no sample means no latency claim");
    assert!(!report.can_announce(60_000));

    // A presented frame without flip evidence must not count as presented.
    let frames = frames_from_events(&[accepted(2, 7, 0)]);
    let mut frames = frames;
    frames[0].presented_ns = Some(5_000);
    frames[0].hardware_flip = false;
    let report = report_from_frames(&frames, Some(60_000));
    assert_eq!(report.presented, 0);
    assert_eq!(report.missing_flip_evidence, 1);
    assert_eq!(report.evidence, EvidenceState::Pending);
}

#[test]
fn unproven_refresh_tier_blocks_every_announcement() {
    let mut trace = DiagnosticTrace::new(16);
    for frame in 1..=3u64 {
        trace
            .record(accepted(9, frame, frame * 1_000_000))
            .expect("accepted");
        trace
            .record(presented(
                9,
                frame,
                frame * 1_000_000 + 16_667,
                "direct_scanout",
            ))
            .expect("presented");
    }
    let report = report_from_trace(&trace, Some(60_000));
    assert_eq!(report.evidence, EvidenceState::Proven);
    assert_eq!(report.latency.expect("latency").p50_ns, 16_667);
    // State the premise this test depends on: no refresh tier is proven yet,
    // so every announcement is refused by the tier check. The separate
    // requirement "a report recorded at one rate cannot announce another" is
    // proven by the `announce_decision` unit test in `measure.rs`, which
    // injects a proven tier and would fail if the rate comparison were dropped.
    assert_eq!(report.refresh_mhz, Some(60_000));
    assert!(!seatloom_core::capability::refresh_announced(60_000));
    assert!(!report.refresh_announced);
    assert!(!report.can_announce(60_000));
    assert!(!report.can_announce(120_000));
    assert!(!report.can_announce(240_000));
}

#[test]
fn report_is_order_independent_and_idempotent() {
    let events = vec![
        presented(3, 2, 1_020, "plane_composition"),
        accepted(3, 1, 1_000),
        accepted(3, 2, 1_010),
        presented(3, 1, 1_016, "plane_composition"),
        discarded(3, 3, 1_030),
        accepted(3, 3, 1_025),
    ];
    let mut reversed = events.clone();
    reversed.reverse();
    assert_eq!(frames_from_events(&events), frames_from_events(&reversed));

    let report = report_from_frames(&frames_from_events(&events), None);
    assert_eq!(report.presented, 2);
    assert_eq!(report.discarded, 1);
    assert_eq!(report.missing_presentation, 0);
    assert_eq!(report.evidence, EvidenceState::Proven);
    let latency = report.latency.expect("latency");
    assert_eq!(latency.samples, 2);
    assert_eq!(latency.p50_ns, 10);

    // Duplicating an event does not change a count: the frame is keyed once.
    let mut doubled = events.clone();
    doubled.extend(events.iter().cloned());
    assert_eq!(
        report_from_frames(&frames_from_events(&doubled), None),
        report
    );
}

#[test]
fn trace_frames_are_grouped_by_trace_and_frame() {
    // The same frame id in two traces is two presentations, not one.
    let events = vec![
        accepted(1, 5, 0),
        presented(1, 5, 10, "direct_scanout"),
        accepted(2, 5, 0),
        presented(2, 5, 20, "direct_scanout"),
    ];
    let frames = frames_from_events(&events);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].presented_ns, Some(10));
    assert_eq!(frames[1].presented_ns, Some(20));
    let report = report_from_frames(&frames, None);
    assert_eq!(report.presented, 2);
}

#[test]
fn clock_backed_trace_produces_the_same_report() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut trace = DiagnosticTrace::new(8);
    trace
        .record(
            TraceEvent::new(clock.mono_ns(), 1, TraceName::FrameAccepted)
                .with_frame(1, Some(1))
                .with_output(1, 1, Some(1))
                .with_result(TraceResult::Accepted),
        )
        .expect("accepted");
    clock.advance(8_333);
    trace
        .record(
            TraceEvent::new(clock.mono_ns(), 1, TraceName::FramePresented)
                .with_frame(1, Some(1))
                .with_output(1, 1, Some(1))
                .with_transition("direct_scanout")
                .with_evidence(EvidenceKind::HardwareFlip)
                .with_result(TraceResult::Presented),
        )
        .expect("presented");
    let report = report_from_trace(&trace, Some(120_000));
    assert_eq!(report.presented, 1);
    assert_eq!(report.latency.expect("latency").p50_ns, 8_333);
    assert_eq!(report.refresh_mhz, Some(120_000));
    assert!(!report.refresh_announced);
}
