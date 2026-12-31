//! Versioned, redacted end-to-end diagnostics.
//!
//! The trace schema is deliberately closed: every field is either a stable
//! enum, an opaque numeric identifier/clock, or a validated alias. Free-form
//! payloads (pixels, shader source, fd paths, credentials, window titles or
//! application arguments) have no place in the schema and are rejected.
//! Missing object identifiers stay explicit `null`, never zero.

use std::collections::HashSet;

use serde::Serialize;
use thiserror::Error;

use crate::ledger::ConsumerKind;
use seatloom_protocol::Reason;

pub const EVENT_SCHEMA_VERSION: u16 = 1;
pub const DEFAULT_TRACE_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceName {
    SeatState,
    LoginGranted,
    ProducerActivated,
    TrustedLayerShown,
    TrustedLayerHidden,
    InputRouted,
    InputDropped,
    InputSealed,
    FrameAccepted,
    FrameQueued,
    FrameExecuting,
    FramePresented,
    FrameDiscarded,
    TicketReleased,
    FrameReadersSettled,
    BufferReusable,
    OutputQuarantined,
    OutputReprobed,
    DeviceReset,
    WorkerCrash,
    CompositorDisconnected,
    ControlPlaneLost,
    ControlPlaneRestored,
    VtYield,
    VtResume,
    Hotplug,
    Suspend,
    Resume,
    SeatRemoved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceResult {
    Ok,
    Accepted,
    Presented,
    Discarded,
    Rejected,
    Dropped,
    Sealed,
    Quarantined,
    Pending,
    Missing,
}

/// Evidence classes. Only physical presentation evidence may produce a
/// `PRESENTED` frame event; the remaining classes are completion or
/// observation evidence and never promote a frame to presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    ProtocolAck,
    WorkerComplete,
    TestOnlyCommit,
    HardwareFlip,
    GpuFence,
    CopyComplete,
    ScanoutComplete,
    CaptureComplete,
    Quarantined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceStage {
    Accepted,
    Queued,
    Executing,
    Presented,
    ReadersSettled,
    Reusable,
}

const ALLOWED_TRANSITIONS: &[&str] = &[
    "no_target",
    "authorized",
    "snapshot_ready",
    "queued",
    "executing",
    "direct_scanout",
    "plane_composition",
    "full_system_composition",
    "flip_confirmed",
    "readers_settled",
    "reusable",
    "revoking",
    "checking",
    "greeter",
    "authenticating",
    "preparing",
    "desktop",
    "retiring",
    "locked",
    "recovering",
    "paused",
    "quarantined",
    "unknown",
    "sealed",
    "stale_generation",
    "routed",
];

const FORBIDDEN_ALIAS_WORDS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "token",
    "credential",
    "title",
    "shader",
    "pixel",
    "/dev/",
    "/proc/",
    "fd=",
    "app_arg",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceEvent {
    pub event_schema_version: u16,
    pub event_name: TraceName,
    pub timestamp_ns: u64,
    pub trace_id: u64,
    pub request_id: Option<u64>,
    pub event_id: Option<u64>,
    pub frame_id: Option<u64>,
    pub snapshot_id: Option<u64>,
    pub producer_generation: Option<u32>,
    pub authorization_generation: Option<u32>,
    pub seat_alias: Option<String>,
    pub output_id: Option<u64>,
    pub output_generation: Option<u32>,
    pub capability_generation: Option<u32>,
    pub device_generation: Option<u32>,
    pub ticket_id: Option<u64>,
    pub consumer_kind: Option<ConsumerKind>,
    pub transition: Option<String>,
    pub result: Option<TraceResult>,
    pub reason_code: Option<String>,
    pub queue_depth: Option<usize>,
    pub deadline_ns: Option<u64>,
    pub evidence_kind: Option<EvidenceKind>,
}

impl TraceEvent {
    pub fn new(timestamp_ns: u64, trace_id: u64, event_name: TraceName) -> Self {
        TraceEvent {
            event_schema_version: EVENT_SCHEMA_VERSION,
            event_name,
            timestamp_ns,
            trace_id,
            request_id: None,
            event_id: None,
            frame_id: None,
            snapshot_id: None,
            producer_generation: None,
            authorization_generation: None,
            seat_alias: None,
            output_id: None,
            output_generation: None,
            capability_generation: None,
            device_generation: None,
            ticket_id: None,
            consumer_kind: None,
            transition: None,
            result: None,
            reason_code: None,
            queue_depth: None,
            deadline_ns: None,
            evidence_kind: None,
        }
    }

    pub fn with_result(mut self, result: TraceResult) -> Self {
        self.result = Some(result);
        self
    }

    pub fn with_transition(mut self, transition: &str) -> Self {
        self.transition = Some(transition.to_string());
        self
    }

    pub fn with_reason(mut self, reason: Reason) -> Self {
        self.reason_code = Some(reason.name().to_string());
        self
    }

    pub fn with_evidence(mut self, evidence: EvidenceKind) -> Self {
        self.evidence_kind = Some(evidence);
        self
    }

    pub fn with_frame(mut self, frame_id: u64, snapshot_id: Option<u64>) -> Self {
        self.frame_id = Some(frame_id);
        self.snapshot_id = snapshot_id;
        self
    }

    pub fn with_request(mut self, request_id: u64, event_id: Option<u64>) -> Self {
        self.request_id = Some(request_id);
        self.event_id = event_id;
        self
    }

    pub fn with_output(
        mut self,
        output_id: u64,
        output_generation: u32,
        capability_generation: Option<u32>,
    ) -> Self {
        self.output_id = Some(output_id);
        self.output_generation = Some(output_generation);
        self.capability_generation = capability_generation;
        self
    }

    pub fn with_seat_alias(mut self, alias: &str) -> Self {
        self.seat_alias = Some(alias.to_string());
        self
    }

    pub fn with_ticket(mut self, ticket_id: u64, consumer_kind: ConsumerKind) -> Self {
        self.ticket_id = Some(ticket_id);
        self.consumer_kind = Some(consumer_kind);
        self
    }

    pub fn with_queue(mut self, queue_depth: usize, deadline_ns: Option<u64>) -> Self {
        self.queue_depth = Some(queue_depth);
        self.deadline_ns = deadline_ns;
        self
    }

    fn validate(&self) -> Result<(), TraceError> {
        if self.event_schema_version != EVENT_SCHEMA_VERSION {
            return Err(TraceError::UnsupportedSchema(self.event_schema_version));
        }
        if self.trace_id == 0 {
            return Err(TraceError::ZeroTraceId);
        }
        if let Some(transition) = &self.transition {
            if !ALLOWED_TRANSITIONS.contains(&transition.as_str()) {
                return Err(TraceError::InvalidTransition);
            }
        }
        if let Some(reason) = &self.reason_code {
            if Reason::from_name(reason).is_none() {
                return Err(TraceError::InvalidReasonCode);
            }
        }
        if let Some(alias) = &self.seat_alias {
            validate_alias(alias)?;
        }
        if self.event_name == TraceName::FramePresented
            && self.evidence_kind != Some(EvidenceKind::HardwareFlip)
        {
            return Err(TraceError::NonPhysicalPresentedEvidence);
        }
        Ok(())
    }
}

fn validate_alias(alias: &str) -> Result<(), TraceError> {
    if alias.is_empty() || alias.len() > 64 {
        return Err(TraceError::InvalidAlias);
    }
    if !alias
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(TraceError::InvalidAlias);
    }
    let lowered = alias.to_ascii_lowercase();
    if FORBIDDEN_ALIAS_WORDS
        .iter()
        .any(|word| lowered.contains(word))
    {
        return Err(TraceError::InvalidAlias);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TraceError {
    #[error("unsupported trace schema version {0}")]
    UnsupportedSchema(u16),
    #[error("trace id must be nonzero")]
    ZeroTraceId,
    #[error("transition is not a stable state name")]
    InvalidTransition,
    #[error("reason code is not a stable protocol reason")]
    InvalidReasonCode,
    #[error("seat alias is not a safe stable alias")]
    InvalidAlias,
    #[error("presented trace requires physical flip evidence")]
    NonPhysicalPresentedEvidence,
}

/// Bounded, append-only diagnostic trace. Capacity pressure drops the
/// oldest events and records the count; it never grows without bound.
#[derive(Debug, Default)]
pub struct DiagnosticTrace {
    events: Vec<TraceEvent>,
    capacity: usize,
    dropped: u64,
}

impl DiagnosticTrace {
    pub fn new(capacity: usize) -> Self {
        DiagnosticTrace {
            events: Vec::new(),
            capacity: capacity.max(1),
            dropped: 0,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped
    }

    pub fn record(&mut self, event: TraceEvent) -> Result<(), TraceError> {
        event.validate()?;
        if self.events.len() == self.capacity {
            self.events.remove(0);
            self.dropped += 1;
        }
        self.events.push(event);
        Ok(())
    }

    pub fn events(&self) -> &[TraceEvent] {
        &self.events
    }

    pub fn events_for_frame(&self, frame_id: u64) -> Vec<&TraceEvent> {
        self.events
            .iter()
            .filter(|event| event.frame_id == Some(frame_id))
            .collect()
    }

    pub fn events_for_request(&self, request_id: u64) -> Vec<&TraceEvent> {
        self.events
            .iter()
            .filter(|event| event.request_id == Some(request_id))
            .collect()
    }

    pub fn events_for_output(&self, output_id: u64, generation: u32) -> Vec<&TraceEvent> {
        self.events
            .iter()
            .filter(|event| {
                event.output_id == Some(output_id) && event.output_generation == Some(generation)
            })
            .collect()
    }

    pub fn events_for_trace(&self, trace_id: u64) -> Vec<&TraceEvent> {
        self.events
            .iter()
            .filter(|event| event.trace_id == trace_id)
            .collect()
    }

    /// Stages with direct observed evidence. Missing stages are never
    /// inferred from neighbouring events.
    pub fn observed_stages(&self, trace_id: u64, frame_id: u64) -> HashSet<TraceStage> {
        let mut stages = HashSet::new();
        for event in &self.events {
            if event.trace_id != trace_id || event.frame_id != Some(frame_id) {
                continue;
            }
            match event.event_name {
                TraceName::FrameAccepted => {
                    stages.insert(TraceStage::Accepted);
                }
                TraceName::FrameQueued => {
                    stages.insert(TraceStage::Queued);
                }
                TraceName::FrameExecuting => {
                    stages.insert(TraceStage::Executing);
                }
                TraceName::FramePresented
                    if event.evidence_kind == Some(EvidenceKind::HardwareFlip) =>
                {
                    stages.insert(TraceStage::Presented);
                }
                TraceName::FrameReadersSettled => {
                    stages.insert(TraceStage::ReadersSettled);
                }
                TraceName::BufferReusable => {
                    stages.insert(TraceStage::Reusable);
                }
                _ => {}
            }
        }
        stages
    }

    pub fn missing_stages(
        &self,
        trace_id: u64,
        frame_id: u64,
        required: &[TraceStage],
    ) -> Vec<TraceStage> {
        let observed = self.observed_stages(trace_id, frame_id);
        required
            .iter()
            .copied()
            .filter(|stage| !observed.contains(stage))
            .collect()
    }

    pub fn event_json(event: &TraceEvent) -> String {
        serde_json::to_string(event).expect("trace event serializes")
    }

    pub fn events_json(&self) -> String {
        serde_json::to_string(&self.events).expect("trace serializes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(frame: u64) -> TraceEvent {
        TraceEvent::new(12, 7, TraceName::FrameAccepted)
            .with_frame(frame, Some(99))
            .with_request(4, Some(3))
            .with_output(2, 5, Some(6))
            .with_seat_alias("seat-a")
            .with_result(TraceResult::Accepted)
            .with_transition("authorized")
            .with_evidence(EvidenceKind::ProtocolAck)
    }

    #[test]
    fn stable_schema_keeps_nulls_for_absent_identifiers() {
        let mut trace = DiagnosticTrace::new(8);
        trace.record(event(10)).expect("record accepted");
        trace
            .record(
                TraceEvent::new(20, 7, TraceName::FramePresented)
                    .with_frame(10, Some(99))
                    .with_output(2, 5, None)
                    .with_evidence(EvidenceKind::HardwareFlip)
                    .with_result(TraceResult::Presented),
            )
            .expect("record presented");
        let json = trace.events_json();
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("json");
        let first = &parsed[0];
        assert_eq!(first["event_schema_version"], EVENT_SCHEMA_VERSION);
        assert_eq!(first["event_name"], "frame_accepted");
        assert!(
            first["ticket_id"].is_null(),
            "absent ticket is explicit null"
        );
        assert!(first["device_generation"].is_null());
        assert!(first["reason_code"].is_null());
        assert_eq!(first["snapshot_id"], 99);
        assert_eq!(first["output_generation"], 5);
        assert_eq!(first["consumer_kind"], serde_json::Value::Null);
        let keys: HashSet<&str> = first
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        for key in [
            "event_schema_version",
            "event_name",
            "timestamp_ns",
            "trace_id",
            "request_id",
            "event_id",
            "frame_id",
            "snapshot_id",
            "producer_generation",
            "authorization_generation",
            "seat_alias",
            "output_id",
            "output_generation",
            "capability_generation",
            "device_generation",
            "ticket_id",
            "consumer_kind",
            "transition",
            "result",
            "reason_code",
            "queue_depth",
            "deadline_ns",
            "evidence_kind",
        ] {
            assert!(keys.contains(key), "missing stable field {key}");
        }
        assert_eq!(keys.len(), 23, "no ad-hoc payload fields");
    }

    #[test]
    fn redaction_rejects_secretish_aliases_and_free_text() {
        let mut trace = DiagnosticTrace::new(8);
        let mut leaked = event(1);
        leaked.seat_alias = Some("password=hunter2".to_string());
        assert_eq!(trace.record(leaked), Err(TraceError::InvalidAlias));

        let mut path = event(1);
        path.seat_alias = Some("/dev/dri/card0".to_string());
        assert_eq!(trace.record(path), Err(TraceError::InvalidAlias));

        let mut title = event(1);
        title.transition = Some("Secret Window Title".to_string());
        assert_eq!(trace.record(title), Err(TraceError::InvalidTransition));

        let mut reason = event(1);
        reason.reason_code = Some("token".to_string());
        assert_eq!(trace.record(reason), Err(TraceError::InvalidReasonCode));

        let mut zero_trace = event(1);
        zero_trace.trace_id = 0;
        assert_eq!(trace.record(zero_trace), Err(TraceError::ZeroTraceId));

        let mut wrong_schema = event(1);
        wrong_schema.event_schema_version = EVENT_SCHEMA_VERSION + 1;
        assert_eq!(
            trace.record(wrong_schema),
            Err(TraceError::UnsupportedSchema(EVENT_SCHEMA_VERSION + 1))
        );

        let mut fake = event(1);
        fake.event_name = TraceName::FramePresented;
        fake.evidence_kind = Some(EvidenceKind::WorkerComplete);
        assert_eq!(
            trace.record(fake),
            Err(TraceError::NonPhysicalPresentedEvidence)
        );
    }

    #[test]
    fn correlation_queries_filter_by_request_frame_output_and_trace() {
        let mut trace = DiagnosticTrace::new(16);
        trace.record(event(10)).expect("record");
        trace
            .record(
                TraceEvent::new(30, 8, TraceName::FramePresented)
                    .with_frame(10, Some(99))
                    .with_request(4, Some(5))
                    .with_output(2, 5, None)
                    .with_evidence(EvidenceKind::HardwareFlip),
            )
            .expect("record presented");
        trace
            .record(TraceEvent::new(40, 7, TraceName::FrameAccepted).with_frame(11, Some(100)))
            .expect("record other frame");

        assert_eq!(trace.events_for_frame(10).len(), 2);
        assert_eq!(trace.events_for_request(4).len(), 2);
        assert_eq!(trace.events_for_output(2, 5).len(), 2);
        assert!(trace.events_for_output(2, 6).is_empty());
        assert_eq!(trace.events_for_trace(7).len(), 2);
        assert_eq!(trace.events_for_trace(8).len(), 1);
    }

    #[test]
    fn missing_stage_is_reported_not_inferred() {
        let mut trace = DiagnosticTrace::new(16);
        trace.record(event(10)).expect("record accepted");
        trace
            .record(
                TraceEvent::new(20, 7, TraceName::FramePresented)
                    .with_frame(10, Some(99))
                    .with_evidence(EvidenceKind::HardwareFlip),
            )
            .expect("record presented");
        let required = [
            TraceStage::Accepted,
            TraceStage::Queued,
            TraceStage::Executing,
            TraceStage::Presented,
            TraceStage::ReadersSettled,
            TraceStage::Reusable,
        ];
        let missing = trace.missing_stages(7, 10, &required);
        assert_eq!(
            missing,
            vec![
                TraceStage::Queued,
                TraceStage::Executing,
                TraceStage::ReadersSettled,
                TraceStage::Reusable
            ],
            "absent stages must stay explicit missing evidence"
        );
        let observed = trace.observed_stages(7, 10);
        assert!(observed.contains(&TraceStage::Accepted));
        assert!(observed.contains(&TraceStage::Presented));
        assert!(!observed.contains(&TraceStage::Reusable));

        // A presented event without hardware flip evidence does not satisfy
        // the Presented stage.
        let mut fake = DiagnosticTrace::new(8);
        let mut presented = TraceEvent::new(1, 7, TraceName::FramePresented);
        presented.frame_id = Some(1);
        presented.evidence_kind = Some(EvidenceKind::WorkerComplete);
        assert!(fake.record(presented).is_err());
    }

    #[test]
    fn capacity_drops_oldest_and_tracks_count() {
        let mut trace = DiagnosticTrace::new(2);
        trace.record(event(1)).expect("record");
        trace.record(event(2)).expect("record");
        trace.record(event(3)).expect("record");
        assert_eq!(trace.events().len(), 2);
        assert_eq!(trace.events()[0].frame_id, Some(2));
        assert_eq!(trace.events()[1].frame_id, Some(3));
        assert_eq!(trace.dropped_count(), 1);
        assert_eq!(trace.capacity(), 2);
        assert_eq!(DiagnosticTrace::new(0).capacity(), 1);
    }
}
