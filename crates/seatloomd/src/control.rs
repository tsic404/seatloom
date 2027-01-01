use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use seatloom_domain_host::{
    Endpoint, HostGeneration, HostWindowFact, LaunchId, LaunchRequest, LaunchSlot,
    PresentationCommit, SessionBinding, X07,
};

use crate::host_render::{
    CapabilitySnapshotWire, DeviceLossWire, FrameDescriptorWire, HostWindowStateReportWire,
    SettingsRequestWire,
};

/// Control-plane requests are local, length-prefixed JSON on a protected
/// `SOCK_STREAM` socket. Only the configured authority UID may use it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    GrantLogin {
        login_instance: u64,
        login_generation: u32,
        domain: u64,
        seat: u64,
        uid: u32,
        authorized_outputs: Option<Vec<String>>,
    },
    IssueCredential {
        login_instance: u64,
        login_generation: u32,
        process_pid: u32,
        process_start_time: u64,
        role: u16,
        purpose: u16,
        domain: u64,
        seat: u64,
    },
    RevokeDomain {
        domain: u64,
        reason: String,
    },
    SeatStatus,
    /// Refuse or accept an explicit capability-tier enable request. The
    /// daemon never widens its announced set at runtime; the response carries
    /// the tier status and the condition that would lift it.
    EnableTier {
        tier: String,
    },
    /// Product support entry: announced tiers, closed tiers with unlift
    /// conditions, per-output paths and refusal counters.
    SupportInfo,
    /// Operations readback of the current managed capability projection.
    GetCapabilitySnapshot,
    SeatLock {
        trusted_coverage_proven: bool,
        stop_scan_proven: bool,
    },
    SeatUnlock {
        challenge_current: bool,
    },
    SeatLogout {
        trusted_coverage_proven: bool,
        stop_scan_proven: bool,
    },
    SeatVtYield {
        trusted_coverage_proven: bool,
        stop_scan_proven: bool,
    },
    SeatVtResume {
        device_reprobed: bool,
        new_device_generation: u32,
        target: String,
    },
    SeatHotplug {
        layout_generation: u32,
    },
    SeatGpuReset,
    SeatCompositorLost,
    SeatControlPlaneLost {
        safe_state_proven: bool,
    },
    SeatControlPlaneRestored,
    /// Privileged display-manager action: seal input, show the lock surface
    /// and bind a fresh unlock challenge only after trusted coverage.
    DisplayLock,
    /// Privileged display-manager action: return to the Greeter and end the
    /// current session through the display manager.
    DisplayLogout,
    /// Privileged managed-platform VT entry. Low-level `SeatVtYield` stays
    /// refused as `managed`; this request enters the live managed barrier.
    DisplayVtYield {
        trusted_coverage_proven: bool,
        stop_scan_proven: bool,
    },
    TrustedLayerShow {
        output_id: u64,
        kind: String,
        visible_order: u32,
        opaque: bool,
        covers_output: bool,
    },
    TrustedLayerHide {
        output_id: u64,
        layer_id: u64,
    },
    QuarantineOutput {
        output_id: u64,
        reason: String,
    },
    ReprobeOutput {
        output_id: u64,
        generation: u32,
    },
    InputRoute {
        device_id: u64,
        device_generation: u32,
        seat_id: u64,
        seat_generation: u32,
        route_generation: u32,
        authorization_generation: u32,
        trust: String,
        kind: String,
        challenge_id: Option<u64>,
        challenge_generation: Option<u32>,
    },
    TraceDump,
    InputStatus,
    TrustedInputPoll,
    /// System supervision reports the real host process it created for a
    /// live domain. Seatloom verifies the identity before allocating a host
    /// generation.
    BindSupervisor {
        generation: u64,
    },
    StartDomainHost {
        domain: u64,
        process_pid: u32,
        process_start_time: u64,
        process_uid: u32,
        supervised_instance: u64,
    },
    /// Current host generation publishes its Wayland/X11 endpoints and X07
    /// bridge admission input.
    PublishDomainEndpoints {
        domain: u64,
        host_generation: HostGeneration,
        endpoints: Vec<Endpoint>,
        x07: X07,
    },
    /// The attached host process reads the generation the daemon allocated.
    GetHostBinding {
        domain: u64,
    },
    GetHostAppAccess {
        domain: u64,
        host_generation: HostGeneration,
    },
    ReportWindowFact {
        fact: HostWindowFact,
    },
    /// Current host reports the window state it observed for a dispatched
    /// launch; the host ledger validates the window fact identity itself.
    ReportHostWindowState {
        report: HostWindowStateReportWire,
    },
    /// System probe publishes the internal render capability snapshot for a
    /// domain; the host projects the effective capability, not the raw probe.
    PublishCapabilitySnapshot {
        domain: u64,
        snapshot: CapabilitySnapshotWire,
    },
    SubmitHostFrame {
        domain: u64,
        host_generation: HostGeneration,
        descriptor: FrameDescriptorWire,
        expected_fd_generation: u64,
    },
    CompleteHostFrame {
        domain: u64,
        host_generation: HostGeneration,
    },
    HostDeviceLost {
        domain: u64,
        host_generation: HostGeneration,
        loss: DeviceLossWire,
    },
    HostBeginDeviceRecovery {
        domain: u64,
        host_generation: HostGeneration,
    },
    /// Restricted Settings entry: only the login's supervised Settings
    /// process can pass the host ledger's role check for this request.
    SettingsRequest {
        request: SettingsRequestWire,
    },
    /// The login's session explicitly dispatches the fixed Settings entry.
    /// The daemon launches it in the session's supervised process group and
    /// binds the real process identity as the single Settings role.
    OpenSettingsEntry {
        session_instance: u64,
        login_instance: u64,
        login_generation: u32,
        domain: u64,
    },
    DomainRendererLost {
        domain: u64,
        host_generation: HostGeneration,
        renderer_generation: u64,
    },
    DomainHostLost {
        domain: u64,
        lost_generation: HostGeneration,
    },
    RetireDomain {
        domain: u64,
        reason: String,
    },
    BindSessionRole {
        binding: SessionBinding,
    },
    GetEndpoints {
        session_instance: u64,
        login_instance: u64,
        login_generation: u32,
        domain: u64,
    },
    PrepareLaunch {
        session_instance: u64,
        request: LaunchRequest,
    },
    ConfirmLaunch {
        slot: LaunchSlot,
        process_pid: u32,
        process_start_time: u64,
        process_uid: u32,
        supervised_instance: u64,
    },
    /// The session's protected launch handoff: it hands the one-time slot and
    /// the requested application to the system supervisor, which creates the
    /// process and confirms its real kernel identity itself.
    LaunchSupervised {
        session_instance: u64,
        launch_id: LaunchId,
        slot: LaunchSlot,
        program: String,
        args: Vec<String>,
        environment: Vec<(String, String)>,
    },
    RecordPresented {
        commit: PresentationCommit,
    },
    RecordInteractive {
        launch_id: LaunchId,
    },
    GetLaunch {
        session_instance: u64,
        login_instance: u64,
        login_generation: u32,
        domain: u64,
        launch_id: LaunchId,
    },
    FailLaunch {
        launch_id: LaunchId,
        reason: String,
    },
    MarkLaunchUnknown {
        launch_id: LaunchId,
    },
    GetBridgeStatus {
        domain: u64,
        host_generation: HostGeneration,
    },
}

/// One Seat in a batch status response. It carries only the opaque reference,
/// its current generation and the C-87 state; retired history is deliberately
/// absent until the architecture decision for removal lands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatRecord {
    pub seat_id: u64,
    pub seat_generation: u32,
    pub state: String,
}

/// One explicit batch item. The wire discriminator keeps successful Seat
/// projections and per-position `unavailable` entries unambiguous.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SeatStatusItem {
    Seat {
        seat_id: u64,
        seat_generation: u32,
        state: String,
    },
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok {
        credential: Option<Vec<u8>>,
    },
    Seat {
        seat_id: u64,
        seat_generation: u32,
        state: String,
        input_sealed: bool,
        quarantined_outputs: Vec<u64>,
        trace_events: usize,
    },
    Seats {
        seats: Vec<SeatRecord>,
    },
    SeatStatusBatch {
        results: Vec<SeatStatusItem>,
    },
    Layer {
        layer_id: u64,
    },
    Route {
        routed: bool,
        target: Option<String>,
        drop_reason: Option<String>,
    },
    Trace {
        json: String,
    },
    Support {
        json: String,
    },
    CapabilitySnapshot {
        json: String,
    },
    Tier {
        wire: String,
        announced: bool,
        spec_status: String,
        evidence: String,
        clause: String,
        unlift: String,
        reason: Option<String>,
    },
    Input {
        enabled: bool,
    },
    Host {
        json: String,
    },
    Endpoints {
        json: String,
    },
    Launch {
        json: String,
    },
    TrustedInput {
        events: Vec<TrustedInputEvent>,
    },
    Err {
        error: String,
    },
}

/// Normalized input that reached the current trusted challenge. Control
/// clients are the trusted-UI receiver, so polling drains the daemon queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedInputEvent {
    pub challenge_id: u64,
    pub challenge_generation: u32,
    pub device_id: u64,
    /// `key`, `button`, `motion`, `motion_absolute` or `touch`.
    pub kind: String,
    pub code: u32,
    pub pressed: bool,
    pub x: i32,
    pub y: i32,
    pub contact_id: u32,
    /// `none`, `down`, `motion`, `up` or `cancel`.
    pub phase: String,
}

// Settings policy and effect package payloads travel as hex inside JSON; the
// design caps them at 128 KiB and 256 KiB, so the envelope needs more than the
// old 64 KiB frame limit.
const MAX_FRAME: usize = 1024 * 1024;
pub(crate) const MAX_SUPERVISOR_CONNECTIONS: usize = 16;
pub(crate) const SUPERVISOR_FRAME_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct ControlConnectionSlot {
    active: Arc<AtomicUsize>,
}

impl ControlConnectionSlot {
    pub(crate) fn acquire(active: Arc<AtomicUsize>) -> Option<Self> {
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_SUPERVISOR_CONNECTIONS {
            active.fetch_sub(1, Ordering::SeqCst);
            None
        } else {
            Some(Self { active })
        }
    }
}

impl Drop for ControlConnectionSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct DeadlineReader<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}

impl<'a> DeadlineReader<'a> {
    pub(crate) fn new(stream: &'a mut UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "supervisor control read deadline",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

/// Read one length-prefixed JSON frame. `Ok(None)` means the peer closed the
/// stream between frames.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_bytes = [0u8; 4];
    match reader.read_exact(&mut len_bytes) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control frame too large",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn write_frame<W: Write>(writer: &mut W, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control frame too large",
        ));
    }
    writer.write_all(&(body.len() as u32).to_le_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

/// Write one framed request.
pub fn write_request<W: Write>(writer: &mut W, request: &ControlRequest) -> io::Result<()> {
    let body = serde_json::to_vec(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    write_frame(writer, &body)
}

/// Write one framed request carrying the target Seat id and generation. The
/// supervisor envelope is flat (`seat_id`/`seat_generation`); requests that
/// already carry a seat target keep their own fields and must agree with it.
pub fn write_request_with_seat<W: Write>(
    writer: &mut W,
    seat_id: u64,
    seat_generation: u32,
    request: &ControlRequest,
) -> io::Result<()> {
    let mut value = serde_json::to_value(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        if let Some(seat) = object.get("seat") {
            let seat = seat.as_u64().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seat must be an unsigned integer",
                )
            })?;
            if seat != seat_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seat conflicts with target",
                ));
            }
        }
        if let Some(canonical) = object.get("seat_id") {
            let canonical = canonical.as_u64().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seat_id must be an unsigned integer",
                )
            })?;
            if canonical != seat_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seat_id conflicts with target",
                ));
            }
        } else {
            object.insert("seat_id".to_string(), serde_json::json!(seat_id));
        }
        if let Some(canonical) = object.get("seat_generation") {
            let canonical = canonical.as_u64().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seat_generation must be an unsigned integer",
                )
            })?;
            let canonical = u32::try_from(canonical).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "seat_generation out of range")
            })?;
            if canonical != seat_generation {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "seat_generation conflicts with target",
                ));
            }
        } else {
            object.insert(
                "seat_generation".to_string(),
                serde_json::json!(seat_generation),
            );
        }
    }
    let body = serde_json::to_vec(&value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    write_frame(writer, &body)
}

/// Read one framed response. `Ok(None)` means the peer closed the stream.
pub fn read_response<R: Read>(reader: &mut R) -> io::Result<Option<ControlResponse>> {
    let Some(body) = read_frame(reader)? else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Read one framed request.
pub fn read_request<R: Read>(reader: &mut R) -> io::Result<Option<ControlRequest>> {
    let Some(body) = read_frame(reader)? else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Target Seat carried in the supervisor envelope alongside a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatTarget {
    pub seat_id: u64,
    pub seat_generation: u32,
}

pub(crate) enum SupervisorRequest {
    Untargeted(ControlRequest),
    Targeted {
        target: SeatTarget,
        request: ControlRequest,
    },
    SeatStatusBatch(Vec<Option<SeatTarget>>),
}

fn parse_seat_target(value: &serde_json::Value) -> Result<SeatTarget, ()> {
    let seat_id = value.get("seat_id").and_then(|v| v.as_u64()).ok_or(())?;
    let generation = value
        .get("seat_generation")
        .and_then(|v| v.as_u64())
        .ok_or(())?;
    let seat_generation = u32::try_from(generation).map_err(|_| ())?;
    if let Some(seat) = value.get("seat") {
        let seat = seat.as_u64().ok_or(())?;
        if seat != seat_id {
            return Err(());
        }
    }
    Ok(SeatTarget {
        seat_id,
        seat_generation,
    })
}

pub(crate) fn request_binds_target(target: SeatTarget, request: &ControlRequest) -> bool {
    match request {
        ControlRequest::GrantLogin { seat, .. } | ControlRequest::IssueCredential { seat, .. } => {
            *seat == target.seat_id
        }
        ControlRequest::InputRoute {
            seat_id,
            seat_generation,
            ..
        } => *seat_id == target.seat_id && *seat_generation == target.seat_generation,
        _ => true,
    }
}

pub(crate) fn parse_supervisor_request(
    mut value: serde_json::Value,
) -> Result<SupervisorRequest, ()> {
    let op = value
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or(())?
        .to_string();
    if value.get("targets").is_some() {
        if op != "seat_status"
            || value.get("seat_id").is_some()
            || value.get("seat_generation").is_some()
            || value.get("seat").is_some()
        {
            return Err(());
        }
        let Some(items) = value.get("targets").and_then(|v| v.as_array()) else {
            return Err(());
        };
        if items.len() > 256 {
            return Err(());
        }
        return Ok(SupervisorRequest::SeatStatusBatch(
            items
                .iter()
                .map(|item| parse_seat_target(item).ok())
                .collect(),
        ));
    }
    let has_explicit = value.get("seat_id").is_some() || value.get("seat_generation").is_some();
    let has_seat = value.get("seat").is_some();
    if !has_explicit && !has_seat {
        let request = serde_json::from_value(value).map_err(|_| ())?;
        return Ok(SupervisorRequest::Untargeted(request));
    }
    let target = parse_seat_target(&value)?;
    if op != "input_route" {
        if let Some(object) = value.as_object_mut() {
            object.remove("seat_id");
            object.remove("seat_generation");
        }
    }
    let request: ControlRequest = serde_json::from_value(value).map_err(|_| ())?;
    if !request_binds_target(target, &request) {
        return Err(());
    }
    Ok(SupervisorRequest::Targeted { target, request })
}

/// Read one framed request together with its optional supervisor seat target.
/// The envelope fields are read separately from the request so the handler can
/// verify the target Seat and generation before acting on a request.
pub fn read_request_with_seat<R: Read>(
    reader: &mut R,
) -> io::Result<Option<(ControlRequest, Option<SeatTarget>)>> {
    let Some(body) = read_frame(reader)? else {
        return Ok(None);
    };
    let value: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let seat = match (
        value.get("seat_id").and_then(|v| v.as_u64()),
        value
            .get("seat_generation")
            .and_then(|v| v.as_u64())
            .and_then(|generation| u32::try_from(generation).ok()),
    ) {
        (Some(seat_id), Some(seat_generation)) => Some(SeatTarget {
            seat_id,
            seat_generation,
        }),
        _ => None,
    };
    let request: ControlRequest = serde_json::from_value(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    Ok(Some((request, seat)))
}

/// Write one framed response.
pub fn write_response<W: Write>(writer: &mut W, response: &ControlResponse) -> io::Result<()> {
    let body = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    write_frame(writer, &body)
}
