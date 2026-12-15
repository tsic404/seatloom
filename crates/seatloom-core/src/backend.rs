use std::sync::Arc;

use seatloom_protocol::Reason;

use crate::model::{BufferId, Clock, OutputId, SnapshotId};

/// A frame offered to the output backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendFrame {
    pub frame_id: u64,
    pub snapshot_id: SnapshotId,
    pub output_id: OutputId,
    pub output_generation: u32,
    pub buffer_id: BufferId,
    pub buffer_generation: u32,
    pub width: u32,
    pub height: u32,
    pub content_revision: u64,
}

/// What the backend observed when it received the submission. `Presented`
/// means the backend holds actual presentation evidence for this frame; it is
/// a stage-0 headless stand-in and never a physical KMS observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendDecision {
    Presented {
        output_frame_id: u64,
        monotonic_time_ns: u64,
    },
    Queued,
    Rejected(Reason),
}

/// Output backend boundary. Stage 0 only supplies deterministic in-process
/// backends; real KMS commit and scanout evidence arrives with the system
/// presentation stage.
pub trait PresentationBackend: Send {
    fn submit(&mut self, frame: &BackendFrame) -> BackendDecision;
}

/// Immediately reports presentation of every accepted frame. Used by the
/// daemon and the end-to-end example; not physical evidence.
pub struct HeadlessBackend {
    clock: Arc<dyn Clock>,
    next_output_frame_id: u64,
}

impl HeadlessBackend {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        HeadlessBackend {
            clock,
            next_output_frame_id: 1,
        }
    }
}

impl PresentationBackend for HeadlessBackend {
    fn submit(&mut self, _frame: &BackendFrame) -> BackendDecision {
        let output_frame_id = self.next_output_frame_id;
        self.next_output_frame_id += 1;
        BackendDecision::Presented {
            output_frame_id,
            monotonic_time_ns: self.clock.mono_ns(),
        }
    }
}

/// Accepts frames into a manual queue; tests drive presentation and ticket
/// completion explicitly.
#[derive(Debug, Default)]
pub struct QueuedBackend;

impl PresentationBackend for QueuedBackend {
    fn submit(&mut self, _frame: &BackendFrame) -> BackendDecision {
        BackendDecision::Queued
    }
}

/// Drops every submission with the given reason.
pub struct RejectingBackend {
    reason: Reason,
}

impl RejectingBackend {
    pub fn new(reason: Reason) -> Self {
        RejectingBackend { reason }
    }
}

impl PresentationBackend for RejectingBackend {
    fn submit(&mut self, _frame: &BackendFrame) -> BackendDecision {
        BackendDecision::Rejected(self.reason)
    }
}
