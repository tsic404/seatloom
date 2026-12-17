//! Deterministic presentation measurement over diagnostic trace events.
//!
//! The report exists so a support-tier claim is computed, not asserted: it
//! groups frames by trace/frame id, requires a hardware-flip event for every
//! presented frame, classifies missing evidence instead of treating it as a
//! pass, and computes percentiles with a fixed nearest-rank rule. A rate that
//! has no proven tier can never be announced by this report, so a 60 Hz sample
//! set cannot lift a higher refresh tier.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::capability;
use crate::diagnostic::{DiagnosticTrace, EvidenceKind, TraceEvent, TraceName};
use crate::presentation::PresentationPath;

/// One frame's observed timing, as derived from trace events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameMeasure {
    pub frame_id: u64,
    pub output_id: Option<u64>,
    pub accepted_ns: Option<u64>,
    pub presented_ns: Option<u64>,
    pub discarded: bool,
    pub hardware_flip: bool,
    pub path: Option<PresentationPath>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceState {
    /// Every presented frame has hardware-flip evidence and no accepted frame
    /// is missing its terminal event.
    Proven,
    /// At least one frame lacks presentation evidence; the tier stays pending.
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeasurementReport {
    pub presented: usize,
    pub discarded: usize,
    /// Accepted frames with neither `PRESENTED` nor `DISCARDED`.
    pub missing_presentation: usize,
    /// Presented frames without hardware-flip evidence (never produced by the
    /// trace schema, but rejected instead of counted as a pass).
    pub missing_flip_evidence: usize,
    pub evidence: EvidenceState,
    pub latency: Option<LatencyStats>,
    /// Frames per presentation path, sorted by path name.
    pub paths: Vec<(String, usize)>,
    pub refresh_mhz: Option<u32>,
    /// True only when the evidence is proven *and* the rate has a proven tier.
    pub refresh_announced: bool,
}

impl MeasurementReport {
    /// Whether this report may be used to announce `mhz`. A report that is
    /// pending, empty or recorded at a different rate cannot.
    pub fn can_announce(&self, mhz: u32) -> bool {
        announce_decision(
            self.evidence,
            self.refresh_mhz,
            mhz,
            capability::refresh_announced(mhz),
        )
    }
}

/// Pure decision behind `can_announce`.
///
/// The recorded-rate comparison is deliberately separate from the tier-proof
/// argument: a report recorded at 60 Hz must stay unusable for 120 Hz even
/// after the 120 Hz tier becomes proven. Splitting it out keeps that
/// requirement testable while every tier is still pending.
pub fn announce_decision(
    evidence: EvidenceState,
    recorded_mhz: Option<u32>,
    requested_mhz: u32,
    tier_proven: bool,
) -> bool {
    evidence == EvidenceState::Proven && recorded_mhz == Some(requested_mhz) && tier_proven
}

fn path_from_transition(event: &TraceEvent) -> Option<PresentationPath> {
    match event.transition.as_deref() {
        Some("direct_scanout") => Some(PresentationPath::DirectScanout),
        Some("plane_composition") => Some(PresentationPath::PlaneComposition),
        Some("full_system_composition") => Some(PresentationPath::FullSystemComposition),
        _ => None,
    }
}

/// Group trace events into per-frame measurements. Events are keyed by
/// `(trace_id, frame_id)`; an event without a frame id is ignored because it
/// cannot be attributed to one presentation.
pub fn frames_from_events(events: &[TraceEvent]) -> Vec<FrameMeasure> {
    let mut frames: BTreeMap<(u64, u64), FrameMeasure> = BTreeMap::new();
    for event in events {
        let Some(frame_id) = event.frame_id else {
            continue;
        };
        let entry = frames
            .entry((event.trace_id, frame_id))
            .or_insert(FrameMeasure {
                frame_id,
                output_id: event.output_id,
                accepted_ns: None,
                presented_ns: None,
                discarded: false,
                hardware_flip: false,
                path: None,
            });
        match event.event_name {
            TraceName::FrameAccepted => entry.accepted_ns = Some(event.timestamp_ns),
            TraceName::FrameExecuting => {
                if entry.path.is_none() {
                    entry.path = path_from_transition(event);
                }
            }
            TraceName::FramePresented => {
                entry.presented_ns = Some(event.timestamp_ns);
                entry.hardware_flip = event.evidence_kind == Some(EvidenceKind::HardwareFlip);
                if entry.path.is_none() {
                    entry.path = path_from_transition(event);
                }
            }
            TraceName::FrameDiscarded => entry.discarded = true,
            _ => {}
        }
    }
    frames.into_values().collect()
}

/// Nearest-rank percentile of an ascending slice. `percent` is 50, 95 or 99.
fn percentile(sorted: &[u64], percent: usize) -> u64 {
    let rank = (percent * sorted.len()).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

pub fn report_from_frames(frames: &[FrameMeasure], refresh_mhz: Option<u32>) -> MeasurementReport {
    let mut presented = 0;
    let mut discarded = 0;
    let mut missing_presentation = 0;
    let mut missing_flip_evidence = 0;
    let mut durations = Vec::new();
    let mut paths: BTreeMap<String, usize> = BTreeMap::new();

    for frame in frames {
        if frame.discarded {
            discarded += 1;
            continue;
        }
        match (frame.accepted_ns, frame.presented_ns) {
            (Some(accepted_at), Some(presented_at)) => {
                if !frame.hardware_flip {
                    missing_flip_evidence += 1;
                    continue;
                }
                presented += 1;
                durations.push(presented_at.saturating_sub(accepted_at));
                let label = frame
                    .path
                    .map(|path| path.as_state().label().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                *paths.entry(label).or_insert(0) += 1;
            }
            (Some(_), None) => missing_presentation += 1,
            (None, _) => missing_presentation += 1,
        }
    }

    durations.sort_unstable();
    let latency = (!durations.is_empty()).then(|| LatencyStats {
        samples: durations.len(),
        p50_ns: percentile(&durations, 50),
        p95_ns: percentile(&durations, 95),
        p99_ns: percentile(&durations, 99),
    });
    let proven = presented > 0 && missing_presentation == 0 && missing_flip_evidence == 0;
    let evidence = if proven {
        EvidenceState::Proven
    } else {
        EvidenceState::Pending
    };
    let refresh_announced =
        evidence == EvidenceState::Proven && refresh_mhz.is_some_and(capability::refresh_announced);

    MeasurementReport {
        presented,
        discarded,
        missing_presentation,
        missing_flip_evidence,
        evidence,
        latency,
        paths: paths.into_iter().collect(),
        refresh_mhz,
        refresh_announced,
    }
}

pub fn report_from_trace(trace: &DiagnosticTrace, refresh_mhz: Option<u32>) -> MeasurementReport {
    report_from_frames(&frames_from_events(trace.events()), refresh_mhz)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_recorded_at_one_rate_cannot_announce_another() {
        // Simulate a proven 60 Hz tier: the recorded-rate comparison is then
        // the only remaining reason these announcements can be refused.
        assert!(announce_decision(
            EvidenceState::Proven,
            Some(60_000),
            60_000,
            true
        ));
        for requested in [120_000, 144_000, 240_000] {
            assert!(
                !announce_decision(EvidenceState::Proven, Some(60_000), requested, true),
                "a 60 Hz report must not announce {requested} mHz"
            );
        }
        // A missing or different record is refused even for the same tier.
        assert!(!announce_decision(
            EvidenceState::Proven,
            None,
            60_000,
            true
        ));
        assert!(!announce_decision(
            EvidenceState::Proven,
            Some(120_000),
            60_000,
            true
        ));
        // Pending evidence and an unproven tier fail independently.
        assert!(!announce_decision(
            EvidenceState::Pending,
            Some(60_000),
            60_000,
            true
        ));
        assert!(!announce_decision(
            EvidenceState::Proven,
            Some(60_000),
            60_000,
            false
        ));
    }
}
