use std::os::fd::BorrowedFd;
use std::sync::Arc;

use seatloom_protocol::{BufferDescriptor, Reason};
use serde::Serialize;

use crate::model::{BufferId, Clock, OutputId, SnapshotId};
use crate::presentation::PresentationPath;
use crate::render::OwnedSurface;
use crate::trusted_ui::TrustedLayerKind;

/// Trusted layer metadata the backend needs to compose or place a trusted
/// surface. Pixels remain owned by the system renderer; Domain content cannot
/// read or replace them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustedLayerDescriptor {
    pub layer_id: u64,
    pub kind: TrustedLayerKind,
    pub visible_order: u32,
    pub opaque: bool,
    pub covers_output: bool,
}
/// One system-owned trusted layer with its already rendered pixels. The
/// control plane verifies the metadata against its active trusted stack; the
/// backend only composes these system surfaces and never reads Domain content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLayer {
    pub descriptor: TrustedLayerDescriptor,
    pub pixels: OwnedSurface,
}

/// A frame offered to the output backend together with the imported storage
/// descriptors the backend may use for scanout or composition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendFrame {
    pub frame_id: u64,
    pub snapshot_id: SnapshotId,
    pub output_id: OutputId,
    pub output_generation: u32,
    pub layout_generation: u32,
    pub device_generation: u32,
    pub buffer_id: BufferId,
    pub buffer_generation: u32,
    pub width: u32,
    pub height: u32,
    pub content_revision: u64,
    pub path: PresentationPath,
    pub descriptor: BufferDescriptor,
    /// Trusted layers the approved path must actually include.
    pub trusted_layer_ids: Vec<u64>,
    pub trusted_layers: Vec<TrustedLayerDescriptor>,
}

/// Evidence the backend actually holds when it answers a submission.
///
/// Only `FlipConfirmed` may turn into a `PRESENTED` frame event. A KMS
/// `TEST_ONLY` commit, a Worker completion or a protocol acknowledgement is
/// not presentation evidence and must never be reported as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlipEvidence {
    /// The output reported a matching flip for this frame. `layer_ids` is the
    /// plane/layer set the flip actually committed and `submission_sequence`
    /// is the commit sequence the backend associated with it.
    FlipConfirmed {
        /// The path the backend actually executed for this frame.
        path: PresentationPath,
        output_frame_id: u64,
        monotonic_time_ns: u64,
        /// The backend reports that this frame's scanout reader also ended
        /// (the in-process stand-in has no asynchronous scanout).
        scanout_complete: bool,
        /// The backend completed the composition/GPU reader before the flip.
        copy_complete: bool,
        layer_ids: Vec<u64>,
        submission_sequence: u64,
    },
    /// The backend accepted an atomic test commit only.
    TestOnlyCommit,
    /// A Worker finished writing its target; nothing reached the output.
    WorkerComplete,
    /// A protocol acknowledgement, not a display observation.
    ProtocolAck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendDecision {
    Presented(FlipEvidence),
    Queued,
    /// The commit result is unknown (for example a flip event timed out).
    /// The engine must isolate the frame and its tickets, never discard it
    /// into a reusable path.
    Uncertain(Reason),
    Rejected(Reason),
}

impl BackendDecision {
    /// Evidence that may produce a presented frame, if any.
    pub fn flip(&self) -> Option<(u64, u64)> {
        match self {
            BackendDecision::Presented(FlipEvidence::FlipConfirmed {
                output_frame_id,
                monotonic_time_ns,
                ..
            }) => Some((*output_frame_id, *monotonic_time_ns)),
            _ => None,
        }
    }

    /// Non-flip evidence classes, kept so the control plane can discard the
    /// frame with an accurate reason instead of claiming presentation.
    pub fn non_presenting_evidence(&self) -> Option<FlipEvidence> {
        match self {
            BackendDecision::Presented(evidence) if self.flip().is_none() => Some(evidence.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    #[error("backend operation unsupported: {0}")]
    Unsupported(String),
    #[error("backend I/O failed: {0}")]
    Io(String),
    #[error("backend protocol failed: {0}")]
    Protocol(String),
    /// The commit was accepted by the kernel, but evidence after the commit
    /// could not be obtained. The outcome is unknown, never a rejection.
    #[error("commit outcome unknown: {0}")]
    CommitUnknown(String),
}

impl From<String> for BackendError {
    fn from(value: String) -> Self {
        BackendError::Unavailable(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitMode {
    Ordinary,
    Resume,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitRefusal {
    Sealed,
    Busy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitError {
    Refused(CommitRefusal),
    Backend(BackendError),
}

/// Orders one real write-port commit with terminal retirement seals. The gate
/// must hold its write-port permission for the duration of `commit`, so a seal
/// that wins before the commit prevents the write, while a seal that cannot
/// acquire the occupied port observes the outcome as unknown.
pub trait CommitGate: Send + Sync {
    fn run_commit(
        &self,
        mode: CommitMode,
        commit: &mut dyn FnMut() -> Result<(), BackendError>,
    ) -> Result<(), CommitError>;
}

pub struct OpenCommitGate;

impl CommitGate for OpenCommitGate {
    fn run_commit(
        &self,
        _mode: CommitMode,
        commit: &mut dyn FnMut() -> Result<(), BackendError>,
    ) -> Result<(), CommitError> {
        commit().map_err(CommitError::Backend)
    }
}

pub static OPEN_COMMIT_GATE: OpenCommitGate = OpenCommitGate;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaneType {
    Primary,
    Overlay,
    Cursor,
}

/// Kernel-reported plane state captured after a commit or scanout stop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlaneState {
    pub plane_id: u32,
    pub plane_type: PlaneType,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub src_x: u32,
    pub src_y: u32,
    pub src_w: u32,
    pub src_h: u32,
    pub crtc_x: i32,
    pub crtc_y: i32,
    pub crtc_w: u32,
    pub crtc_h: u32,
    pub zpos: Option<i32>,
}

/// Vblank/flip timestamp reported by the display backend. `sequence` is the
/// kernel vblank counter; `monotonic_time_ns` is derived from tv_sec/tv_usec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VblankStamp {
    pub sequence: u32,
    pub tv_sec: u32,
    pub tv_usec: u32,
    pub monotonic_time_ns: u64,
}

/// Physical flip evidence retained by the backend for audit and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlipCompletion {
    pub output_id: u64,
    pub output_generation: u32,
    pub output_frame_id: u64,
    pub submission_sequence: u64,
    pub vblank: VblankStamp,
    pub planes: Vec<PlaneState>,
}

/// Evidence that an output stopped scanning out all of its planes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanoutStopEvidence {
    pub output_id: u64,
    pub output_generation: u32,
    pub crtc_id: u32,
    pub crtc_active: bool,
    pub planes: Vec<PlaneState>,
    pub observed_at_ns: u64,
}

/// Per-output path capabilities verified by the device probe. `None` from a
/// backend means it has no probe data and the configured requests stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbedPaths {
    pub plane_composition: bool,
    pub full_system_composition: bool,
}

/// Output backend boundary. The DRM/KMS backend performs real atomic commits
/// and returns evidence only from matching flip/vblank and kernel plane state;
/// the in-process backends here remain deterministic stand-ins for protocol
/// and state-machine verification.
pub trait PresentationBackend: Send {
    fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision;

    /// Commit one frame under the real write-port gate. Backends whose
    /// submission is itself the irreversible commit inherit this default;
    /// DRM overrides it to gate only the atomic commit and wait for flip
    /// evidence outside the gate.
    fn submit_with_gate(
        &mut self,
        frame: &BackendFrame,
        storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        let mut decision = None;
        let result = gate.run_commit(mode, &mut || {
            decision = Some(self.submit(frame, storage));
            Ok(())
        });
        match result {
            Ok(()) => decision.unwrap_or(BackendDecision::Rejected(Reason::Unavailable)),
            Err(CommitError::Refused(CommitRefusal::Busy)) => {
                BackendDecision::Uncertain(Reason::Unavailable)
            }
            Err(_) => BackendDecision::Rejected(Reason::Unavailable),
        }
    }

    /// Present a system-owned frame that contains only trusted layers. This is
    /// the boot, Greeter and lock-screen path: no producer buffer or Domain
    /// authorization exists yet, but the output still needs a real commit.
    fn submit_system(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
    ) -> BackendDecision {
        let _ = (output_id, output_generation, layers);
        BackendDecision::Rejected(Reason::Unsupported)
    }

    /// Commit one system-owned frame under the real write-port gate.
    fn submit_system_with_gate(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        let mut decision = None;
        let result = gate.run_commit(mode, &mut || {
            decision = Some(self.submit_system(output_id, output_generation, layers));
            Ok(())
        });
        match result {
            Ok(()) => decision.unwrap_or(BackendDecision::Rejected(Reason::Unavailable)),
            Err(CommitError::Refused(CommitRefusal::Busy)) => {
                BackendDecision::Uncertain(Reason::Unavailable)
            }
            Err(_) => BackendDecision::Rejected(Reason::Unavailable),
        }
    }

    /// True when a real commit has been accepted under the write-port gate
    /// and its post-commit flip evidence still needs a completion receipt.
    fn has_pending_commit(&self) -> bool {
        false
    }

    /// Collect one post-commit completion receipt outside the write-port
    /// gate. Engines pump this after `submit*_with_gate` returns `Queued`.
    fn complete_pending_commit(&mut self) -> Option<BackendDecision> {
        None
    }

    /// Stable name of the selected output path for the support entry. It
    /// reports which backend answered, never a device path or identifier.
    fn label(&self) -> &'static str {
        "unspecified"
    }

    /// Path capabilities from the latest probe or reopen. The engine applies
    /// these on top of the configured requests for each output generation.
    fn probed_paths(&self, output_id: u64) -> Option<ProbedPaths> {
        let _ = output_id;
        None
    }

    /// Called when the device session is disabled/enabled (VT switch,
    /// logind/libseat seat handoff). A real backend stops accepting commits
    /// while disabled and re-probes on enable.
    fn set_session_enabled(&mut self, enabled: bool) -> Result<(), BackendError> {
        let _ = enabled;
        Ok(())
    }

    /// Stop scanout on an output and return kernel state evidence proving the
    /// planes and CRTC are no longer scanning out.
    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        let _ = (output_id, output_generation);
        Err(BackendError::Unsupported(
            "backend cannot stop scanout".to_string(),
        ))
    }

    fn last_flip(&self) -> Option<FlipCompletion> {
        None
    }

    fn last_scanout_stop(&self) -> Option<ScanoutStopEvidence> {
        None
    }

    /// Replace the device connection with a newly proven platform fd. The
    /// backend must re-probe the device and must not fall back to direct open.
    fn replace_device_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), BackendError> {
        let _ = fd;
        Err(BackendError::Unsupported(
            "backend cannot replace its device fd".to_string(),
        ))
    }
}

/// Immediately reports a confirmed flip of every accepted frame, echoing the
/// layer set and submission sequence the engine asked it to compose.
///
/// The evidence is a flip confirmation for a virtual output, not a physical
/// KMS observation: it carries no plane state, vblank or scanout record.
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
    fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        let output_frame_id = self.next_output_frame_id;
        self.next_output_frame_id += 1;
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: frame.path,
            output_frame_id,
            monotonic_time_ns: self.clock.mono_ns(),
            scanout_complete: true,
            copy_complete: true,
            layer_ids: frame.trusted_layer_ids.clone(),
            submission_sequence: frame.snapshot_id,
        })
    }

    fn submit_system(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
    ) -> BackendDecision {
        let _ = (output_id, output_generation);
        let output_frame_id = self.next_output_frame_id;
        self.next_output_frame_id += 1;
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: PresentationPath::FullSystemComposition,
            output_frame_id,
            monotonic_time_ns: self.clock.mono_ns(),
            scanout_complete: true,
            copy_complete: true,
            layer_ids: layers
                .iter()
                .map(|layer| layer.descriptor.layer_id)
                .collect(),
            submission_sequence: output_frame_id,
        })
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        Ok(ScanoutStopEvidence {
            output_id,
            output_generation,
            crtc_id: 0,
            crtc_active: false,
            planes: Vec::new(),
            observed_at_ns: self.clock.mono_ns(),
        })
    }

    fn label(&self) -> &'static str {
        "headless"
    }
}

/// Accepts frames into a manual queue; tests drive presentation and ticket
/// completion explicitly.
#[derive(Debug, Default)]
pub struct QueuedBackend;

impl PresentationBackend for QueuedBackend {
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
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
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Rejected(self.reason)
    }
}

/// Reports one fixed evidence class for every submission. Used to prove that
/// test-only commits, Worker completions and protocol acknowledgements never
/// produce a presented frame or reusable storage.
#[derive(Debug, Clone)]
pub struct EvidenceBackend {
    evidence: FlipEvidence,
}

impl EvidenceBackend {
    pub fn new(evidence: FlipEvidence) -> Self {
        EvidenceBackend { evidence }
    }
}

impl PresentationBackend for EvidenceBackend {
    fn submit(&mut self, _frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
        BackendDecision::Presented(self.evidence.clone())
    }
}
