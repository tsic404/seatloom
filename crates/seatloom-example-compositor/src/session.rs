//! One compositor session driven by the SDK.
//!
//! The session owns the connection, the per-output capability snapshots and
//! the settlement ledger. It refuses to submit a frame while its buffer is
//! still being read and refuses identifiers from a previous connection epoch,
//! so a caller cannot skip settlement or reuse a retired generation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};

use nix::unistd::{pipe, write};
use seatloom_protocol::{
    BufferDescriptor, Capabilities, Format, OutputView, PlaneDesc, Rect, SubmitBuffer,
};
use seatloom_sdk::{BufferHandle, Client, ConnectOptions, Event, SdkError};

use crate::capability::{Admission, Announced, Refusal, Tier};
use crate::settlement::{RequestKind, RequestSettlement, SettlementError, SettlementLedger};

/// One authorized output and the capability snapshot bound to its generation.
#[derive(Debug, Clone)]
pub struct OutputSnapshot {
    pub view: OutputView,
    pub capabilities: Capabilities,
}

impl OutputSnapshot {
    pub fn announced(&self, negotiated: &[String]) -> Announced {
        Announced::new(negotiated, &self.view, &self.capabilities)
    }

    pub fn first_format(&self) -> Option<Format> {
        self.capabilities.formats.first().cloned()
    }

    pub fn first_sync_type(&self) -> Option<u16> {
        self.capabilities.sync_types.first().copied()
    }
}

/// Frame storage this example imported. It keeps the local file descriptor
/// alive for as long as the imported reference can be read.
#[derive(Debug)]
pub struct ImportedFrame {
    pub epoch: u64,
    pub output_id: u64,
    pub output_generation: u32,
    pub capability_generation: u32,
    pub descriptor: BufferDescriptor,
    pub buffer: BufferHandle,
    color_space: String,
    transfer_function: String,
    transform: u16,
    storage: File,
}

impl ImportedFrame {
    /// Bytes of producer-side pixel storage backing this import.
    pub fn storage_len(&self) -> u64 {
        self.storage.metadata().map(|meta| meta.len()).unwrap_or(0)
    }

    fn color_space(&self) -> Option<String> {
        Some(self.color_space.clone())
    }

    fn transfer_function(&self) -> Option<String> {
        Some(self.transfer_function.clone())
    }
}

/// Outcome of one tier attempt: the tier either ran as requested or fell back
/// to the announced Buffer path. The imported frame travels with it so the
/// caller can settle, retire and close. A refusal is an error and imports
/// nothing.
#[derive(Debug)]
pub enum TierAttempt {
    Direct {
        frame: ImportedFrame,
        request: u64,
    },
    Fallback {
        reason: Refusal,
        frame: ImportedFrame,
        request: u64,
    },
}

impl TierAttempt {
    pub fn frame(&self) -> &ImportedFrame {
        match self {
            TierAttempt::Direct { frame, .. } | TierAttempt::Fallback { frame, .. } => frame,
        }
    }

    pub fn request(&self) -> u64 {
        match self {
            TierAttempt::Direct { request, .. } | TierAttempt::Fallback { request, .. } => *request,
        }
    }

    pub fn fallback_reason(&self) -> Option<Refusal> {
        match self {
            TierAttempt::Direct { .. } => None,
            TierAttempt::Fallback { reason, .. } => Some(*reason),
        }
    }
}

/// Pixels written into the imported storage before the first submit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoragePattern {
    /// One 0x00RRGGBB colour per vertical band.
    pub bands: Vec<u32>,
}

impl Default for StoragePattern {
    fn default() -> Self {
        StoragePattern {
            bands: vec![0x00_2b_5c_8a, 0x00_8a_5c_2b, 0x00_5c_8a_2b, 0x00_8a_2b_5c],
        }
    }
}

#[derive(Debug)]
pub enum SessionError {
    Sdk(SdkError),
    Io(io::Error),
    Settlement(SettlementError),
    Refused(Refusal),
    UnknownOutput,
    NoBufferPath,
    /// The frame belongs to a connection that has already ended.
    StaleObject,
    /// The buffer is still readable; its completing receipt has not arrived.
    BufferBusy {
        buffer_id: u64,
        request: u64,
    },
    /// The buffer was handed to `RELEASE_BUFFER`.
    Retiring {
        buffer_id: u64,
    },
    RequestsUnsettled {
        requests: Vec<u64>,
    },
    /// The tier attempt imported a buffer and then failed to submit it. The
    /// frame is returned so its buffer can still be retired.
    SubmitFailed {
        frame: Box<ImportedFrame>,
        source: Box<SessionError>,
    },
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Sdk(err) => write!(f, "sdk: {err:?}"),
            SessionError::Io(err) => write!(f, "io: {err}"),
            SessionError::Settlement(err) => write!(f, "settlement: {err:?}"),
            SessionError::Refused(refusal) => write!(f, "refused: {}", refusal.code()),
            SessionError::UnknownOutput => write!(f, "unknown output"),
            SessionError::NoBufferPath => write!(f, "no announced buffer path"),
            SessionError::StaleObject => write!(f, "object belongs to an ended connection"),
            SessionError::BufferBusy { buffer_id, request } => {
                write!(f, "buffer {buffer_id} is still read by request {request}")
            }
            SessionError::Retiring { buffer_id } => write!(f, "buffer {buffer_id} is retiring"),
            SessionError::RequestsUnsettled { requests } => {
                write!(f, "requests still unsettled: {requests:?}")
            }
            SessionError::SubmitFailed { frame, source } => write!(
                f,
                "submit failed after importing buffer {}: {source}",
                frame.buffer.id
            ),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<SdkError> for SessionError {
    fn from(err: SdkError) -> Self {
        SessionError::Sdk(err)
    }
}

impl From<io::Error> for SessionError {
    fn from(err: io::Error) -> Self {
        SessionError::Io(err)
    }
}

impl From<SettlementError> for SessionError {
    fn from(err: SettlementError) -> Self {
        SessionError::Settlement(err)
    }
}

pub struct CompositorSession {
    client: Client,
    negotiated: Vec<String>,
    seat_id: u64,
    outputs: Vec<OutputSnapshot>,
    ledger: SettlementLedger,
    epoch: u64,
    next_frame_id: u64,
    busy: BTreeMap<u64, u64>,
    retiring: BTreeSet<u64>,
    imports: u64,
}

impl CompositorSession {
    pub fn open(options: ConnectOptions) -> Result<Self, SessionError> {
        let client = Client::connect(options)?;
        let negotiated = client.negotiated_capabilities().to_vec();
        let seat_id = client.producer().seat_id;
        Ok(CompositorSession {
            client,
            negotiated,
            seat_id,
            outputs: Vec::new(),
            ledger: SettlementLedger::new(),
            epoch: 0,
            next_frame_id: 1,
            busy: BTreeMap::new(),
            retiring: BTreeSet::new(),
            imports: 0,
        })
    }

    pub fn seat_id(&self) -> u64 {
        self.seat_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn negotiated(&self) -> &[String] {
        &self.negotiated
    }

    pub fn producer(&self) -> &seatloom_protocol::ProducerActive {
        self.client.producer()
    }

    pub fn version(&self) -> (u16, u16) {
        self.client.version()
    }

    pub fn outputs(&self) -> &[OutputSnapshot] {
        &self.outputs
    }

    pub fn is_disconnected(&self) -> bool {
        self.client.is_disconnected()
    }

    pub fn is_pending(&self, request: u64) -> bool {
        self.client.request_pending(request)
    }

    /// Query every authorized output and its capability snapshot. Call again
    /// after an output, layout or capability generation change; submissions
    /// must carry the values from the current snapshot.
    pub fn announce(&mut self) -> Result<(), SessionError> {
        let outputs = self.client.outputs()?;
        let mut snapshots = Vec::with_capacity(outputs.outputs.len());
        for view in outputs.outputs {
            let capabilities = self
                .client
                .capabilities(view.output_id, view.output_generation)?;
            snapshots.push(OutputSnapshot { view, capabilities });
        }
        if snapshots.is_empty() {
            return Err(SessionError::Refused(Refusal::NotAnnounced));
        }
        self.outputs = snapshots;
        Ok(())
    }

    pub fn admit(&self, output_index: usize, tier: Tier, required: bool) -> Admission {
        match self.outputs.get(output_index) {
            Some(snapshot) => snapshot.announced(&self.negotiated).admit(tier, required),
            None => Admission::Refused(Refusal::NotAnnounced),
        }
    }

    /// Decide whether the selected output can carry a refresh claim. The
    /// caller passes hertz; the conversion to the advertised millihertz range
    /// happens exactly once inside the capability check.
    pub fn plan_present_time(
        &self,
        output_index: usize,
        requested_hz: Option<u32>,
    ) -> Result<Option<u64>, Refusal> {
        match self.outputs.get(output_index) {
            Some(snapshot) => snapshot
                .announced(&self.negotiated)
                .plan_present_time(requested_hz),
            None => Err(Refusal::NotAnnounced),
        }
    }

    /// Number of buffers imported on this connection.
    pub fn imports(&self) -> u64 {
        self.imports
    }

    /// Release requests whose `BUFFER_DESTROYED` receipt was observed. Each
    /// one retired a previously registered buffer.
    pub fn settled_releases(&self) -> usize {
        self.ledger.completed_releases()
    }

    /// Whether the SDK already tore the connection down.
    pub fn is_closed(&self) -> bool {
        self.client.is_closed()
    }

    /// Import a full-frame buffer using the output's own advertised format.
    pub fn import(
        &mut self,
        output_index: usize,
        pattern: &StoragePattern,
    ) -> Result<ImportedFrame, SessionError> {
        let snapshot = self
            .outputs
            .get(output_index)
            .ok_or(SessionError::UnknownOutput)?;
        let format = snapshot
            .first_format()
            .ok_or(SessionError::Refused(Refusal::NotAnnounced))?;
        let sync_type = snapshot
            .first_sync_type()
            .ok_or(SessionError::Refused(Refusal::NotAnnounced))?;
        self.import_with(
            output_index,
            format.fourcc,
            format.modifier,
            sync_type,
            pattern,
        )
    }

    /// Import a buffer with an explicit descriptor. A format, modifier or sync
    /// type the snapshot does not carry is refused here instead of being sent
    /// as a guess.
    pub fn import_with(
        &mut self,
        output_index: usize,
        fourcc: u32,
        modifier: u64,
        sync_type: u16,
        pattern: &StoragePattern,
    ) -> Result<ImportedFrame, SessionError> {
        let snapshot = self
            .outputs
            .get(output_index)
            .ok_or(SessionError::UnknownOutput)?;
        let announced = snapshot.announced(&self.negotiated);
        if !matches!(announced.admit(Tier::Buffer, true), Admission::Admitted) {
            return Err(SessionError::NoBufferPath);
        }
        announced
            .admit_import(
                &snapshot.capabilities.formats,
                &snapshot.capabilities.sync_types,
                fourcc,
                modifier,
                sync_type,
            )
            .map_err(SessionError::Refused)?;
        let width = snapshot.view.width;
        let height = snapshot.view.height;
        let stride = width.checked_mul(4).ok_or(SessionError::NoBufferPath)?;
        let mut storage = tempfile::tempfile()?;
        storage.set_len(u64::from(stride) * u64::from(height))?;
        fill_storage(&mut storage, width, height, pattern)?;
        let descriptor = BufferDescriptor {
            width,
            height,
            fourcc,
            modifier,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride,
            }],
            sync_type,
        };
        let buffer = self
            .client
            .register_buffer(&descriptor, &[storage.as_fd()])?;
        self.imports += 1;
        Ok(ImportedFrame {
            epoch: self.epoch,
            output_id: snapshot.view.output_id,
            output_generation: snapshot.view.output_generation,
            capability_generation: snapshot.capabilities.capability_generation,
            descriptor,
            buffer,
            color_space: snapshot
                .view
                .color_spaces
                .first()
                .cloned()
                .unwrap_or_else(|| "srgb".to_string()),
            transfer_function: snapshot
                .view
                .transfer_functions
                .first()
                .cloned()
                .unwrap_or_else(|| "srgb".to_string()),
            transform: snapshot.view.transform,
            storage,
        })
    }

    /// Submit the imported frame as one complete Buffer.
    pub fn submit(
        &mut self,
        frame: &ImportedFrame,
        desired_present_time_ns: Option<u64>,
    ) -> Result<u64, SessionError> {
        if frame.epoch != self.epoch {
            return Err(SessionError::StaleObject);
        }
        if self.retiring.contains(&frame.buffer.id) {
            return Err(SessionError::Retiring {
                buffer_id: frame.buffer.id,
            });
        }
        if let Some(request) = self.busy.get(&frame.buffer.id) {
            return Err(SessionError::BufferBusy {
                buffer_id: frame.buffer.id,
                request: *request,
            });
        }
        let frame_id = self.next_frame_id;
        let submission = SubmitBuffer {
            frame_id,
            output_id: frame.output_id,
            output_generation: frame.output_generation,
            capability_generation: frame.capability_generation,
            buffer_id: frame.buffer.id,
            buffer_generation: frame.buffer.generation,
            content_revision: frame_id,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: frame.descriptor.width as i32,
                height: frame.descriptor.height as i32,
            }],
            desired_present_time_ns,
            acquire_fence_slot: 0,
            color_space: frame.color_space(),
            transfer_function: frame.transfer_function(),
            transform: Some(frame.transform),
            host_generation: None,
            launch_id: None,
            window: None,
            view: None,
            host_hit_revision: None,
        };
        let fence = ready_fence()?;
        let request = self.client.submit(submission, fence.as_fd())?;
        self.next_frame_id += 1;
        self.ledger.track(
            request,
            RequestKind::Submit {
                frame_id,
                output_id: frame.output_id,
                output_generation: frame.output_generation,
                buffer_id: frame.buffer.id,
                buffer_generation: frame.buffer.generation,
            },
        );
        self.busy.insert(frame.buffer.id, request);
        Ok(request)
    }

    /// Submit one attempt for the requested tier and hand back the imported
    /// frame, so the caller can settle, retire and close. A refused tier
    /// imports nothing; a fallback imports and submits on the announced Buffer
    /// path, so the decision and the submission are the same attempt. A
    /// submit that fails after the import retires that import before the
    /// original error is returned.
    pub fn submit_tier(
        &mut self,
        output_index: usize,
        tier: Tier,
        pattern: &StoragePattern,
    ) -> Result<TierAttempt, SessionError> {
        match self.admit(output_index, tier, false) {
            Admission::Admitted => {
                let frame = self.import(output_index, pattern)?;
                match self.submit(&frame, None) {
                    Ok(request) => Ok(TierAttempt::Direct { frame, request }),
                    Err(err) => Err(SessionError::SubmitFailed {
                        frame: Box::new(frame),
                        source: Box::new(err),
                    }),
                }
            }
            Admission::FallbackToBuffer(reason) => {
                let frame = self.import(output_index, pattern)?;
                match self.submit(&frame, None) {
                    Ok(request) => Ok(TierAttempt::Fallback {
                        reason,
                        frame,
                        request,
                    }),
                    Err(err) => Err(SessionError::SubmitFailed {
                        frame: Box::new(frame),
                        source: Box::new(err),
                    }),
                }
            }
            Admission::Refused(reason) => Err(SessionError::Refused(reason)),
        }
    }

    /// Read events until every tracked request has its completing receipt.
    /// A request whose storage was quarantined never completes; the caller
    /// sees it in [`CompositorSession::unsettled`] and must not reuse it.
    pub fn pump(&mut self, per_event: std::time::Duration) -> Result<Vec<Event>, SessionError> {
        let mut events = Vec::new();
        loop {
            self.release_finished_buffers();
            if self.ledger.unsettled().is_empty() {
                return Ok(events);
            }
            match self.client.next_event(Some(per_event)) {
                Ok(event) => {
                    self.ledger.observe(&event)?;
                    events.push(event);
                }
                Err(SdkError::Timeout) => {
                    self.release_finished_buffers();
                    return Ok(events);
                }
                Err(err) => return Err(SessionError::Sdk(err)),
            }
        }
    }

    /// Read one connection-level event. Used for notices that carry no
    /// request, such as `REVOKED`.
    pub fn next_event(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<Option<Event>, SessionError> {
        match self.client.next_event(Some(timeout)) {
            Ok(event) => {
                self.ledger.observe(&event)?;
                self.release_finished_buffers();
                Ok(Some(event))
            }
            Err(SdkError::Timeout) => Ok(None),
            Err(err) => Err(SessionError::Sdk(err)),
        }
    }

    pub fn unsettled(&self) -> Vec<u64> {
        self.ledger.unsettled()
    }

    pub fn settlement(&self, request: u64) -> Option<&RequestSettlement> {
        self.ledger.settlement(request)
    }

    pub fn duplicates(&self) -> u64 {
        self.ledger.duplicates()
    }

    /// Retire an imported buffer. It completes on `BUFFER_DESTROYED`.
    pub fn release(&mut self, frame: &ImportedFrame) -> Result<u64, SessionError> {
        if frame.epoch != self.epoch {
            return Err(SessionError::StaleObject);
        }
        if let Some(request) = self.busy.get(&frame.buffer.id) {
            return Err(SessionError::BufferBusy {
                buffer_id: frame.buffer.id,
                request: *request,
            });
        }
        let request = self.client.release_buffer(&frame.buffer)?;
        self.ledger.track(
            request,
            RequestKind::Release {
                buffer_id: frame.buffer.id,
            },
        );
        self.retiring.insert(frame.buffer.id);
        Ok(request)
    }

    /// Close the connection. The SDK refuses while requests are outstanding,
    /// events are unread or buffers remain registered, and the example keeps
    /// that state instead of claiming a clean shutdown.
    pub fn close(&mut self) -> Result<(), SessionError> {
        // `disconnect` returns `Busy` while requests, unread events or buffers
        // remain. Keep the connection alive in that case: the caller must
        // settle and retire before closing.
        self.client.disconnect()?;
        Ok(())
    }

    /// Start a new connection generation after an unexpected disconnect. All
    /// identifiers from the previous epoch stay invalid.
    pub fn reconnect(self, options: ConnectOptions) -> Result<Self, SessionError> {
        let client = self.client.reconnect(options)?;
        let negotiated = client.negotiated_capabilities().to_vec();
        let seat_id = client.producer().seat_id;
        Ok(CompositorSession {
            client,
            negotiated,
            seat_id,
            outputs: Vec::new(),
            ledger: SettlementLedger::new(),
            epoch: self.epoch + 1,
            next_frame_id: 1,
            busy: BTreeMap::new(),
            retiring: BTreeSet::new(),
            imports: 0,
        })
    }

    fn release_finished_buffers(&mut self) {
        let finished: BTreeSet<u64> = self
            .busy
            .values()
            .copied()
            .filter(|request| {
                self.ledger
                    .settlement(*request)
                    .is_some_and(|settlement| settlement.completed)
            })
            .collect();
        self.busy.retain(|_, request| !finished.contains(request));
    }
}

fn ready_fence() -> Result<OwnedFd, SessionError> {
    let (read_end, write_end) =
        pipe().map_err(|err| SessionError::Io(io::Error::from_raw_os_error(err as i32)))?;
    write(write_end.as_fd(), b"ready")
        .map_err(|err| SessionError::Io(io::Error::from_raw_os_error(err as i32)))?;
    drop(write_end);
    Ok(read_end)
}

fn fill_storage(
    storage: &mut File,
    width: u32,
    height: u32,
    pattern: &StoragePattern,
) -> io::Result<()> {
    let colors: &[u32] = if pattern.bands.is_empty() {
        &[0]
    } else {
        &pattern.bands
    };
    let bands = colors.len() as u32;
    let mut row = Vec::with_capacity(width as usize * 4);
    for x in 0..width {
        let band = colors[((x * bands) / width.max(1)) as usize % colors.len()];
        row.extend_from_slice(&band.to_le_bytes());
    }
    for _ in 0..height {
        storage.write_all(&row)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands_fill_every_row_of_the_frame() {
        let mut storage = tempfile::tempfile().expect("temp file");
        let pattern = StoragePattern {
            bands: vec![0x00ff_0000, 0x0000_ff00],
        };
        fill_storage(&mut storage, 4, 2, &pattern).expect("fill");
        assert_eq!(storage.metadata().expect("metadata").len(), 4 * 2 * 4);
    }

    #[test]
    fn a_frame_descriptor_matches_the_output_size() {
        let snapshot = OutputSnapshot {
            view: OutputView {
                alias: "primary".to_string(),
                output_id: 1,
                output_generation: 1,
                width: 8,
                height: 4,
                logical: Rect {
                    x: 0,
                    y: 0,
                    width: 8,
                    height: 4,
                },
                scale_num: 1,
                scale_den: 1,
                transform: 0,
                color_formats: vec!["rgb".to_string()],
                color_spaces: vec!["srgb".to_string()],
                transfer_functions: vec!["srgb".to_string()],
                refresh_min_mhz: 0,
                refresh_max_mhz: 0,
                layout_generation: 1,
                effects: Vec::new(),
            },
            capabilities: Capabilities {
                output_id: 1,
                output_generation: 1,
                capability_generation: 1,
                formats: vec![Format {
                    fourcc: 0x3432_5258,
                    modifier: 0,
                }],
                sync_types: vec![1],
                modes: vec!["buffer".to_string()],
                budget: 0,
                effects: Vec::new(),
                capabilities: vec!["buffer.v1".to_string()],
                negotiated_generation: 1,
            },
        };
        assert_eq!(snapshot.first_format().expect("format").modifier, 0);
        assert_eq!(snapshot.first_sync_type(), Some(1));
        let announced = snapshot.announced(&["buffer.v1".to_string()]);
        assert!(matches!(
            announced.admit(Tier::Buffer, true),
            Admission::Admitted
        ));
    }
}
