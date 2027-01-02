use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

use seatloom_domain_host::{
    Endpoint, HostGeneration, HostWindowFact, LaunchId, LaunchRequest, LaunchSlot,
    PresentationCommit, SessionBinding, X07,
};

use crate::gpu_switch_control::{
    GpuCopyFault, GpuCopyPlanInput, GpuCopySegmentSpec, GpuCopyTicketKind, GpuFrameObservation,
    GpuMeterCopy, GpuMeterWindow, GpuMovementObservation, GpuPathRequest, GpuSwitchSpec,
    GpuSwitchStep,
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
    /// Restricted backend diagnostics for the configured authority UID only.
    RenderDiagnostics,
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
    /// Device-authority-confirmed Linux Seat removal or authorized logical
    /// Seat deletion (C-87-R1). The targeted `seat_id`/`seat_generation`
    /// envelope binds the removal to the original discovery instance.
    SeatRemove {
        source: String,
        #[serde(default)]
        discovery_instance: Option<u64>,
    },
    /// Closure proofs aggregated by the Seat supervisor from real writers
    /// and planes for the removed Seat generation (C-87-R3/R4). Stop-scan
    /// and safe-replacement proofs are absent on purpose: only the runtime's
    /// own writer/plane receipts can prove the safety surface (C-87-R1 step 3).
    SeatRemovalProof {
        #[serde(default)]
        input_route_closed: bool,
        #[serde(default)]
        challenge_closed: bool,
        #[serde(default)]
        old_frame_gate_closed: bool,
        #[serde(default)]
        capture_egress_closed: bool,
        #[serde(default)]
        remote_egress_closed: bool,
        #[serde(default)]
        device_returned: bool,
        #[serde(default)]
        read_tickets_isolated: bool,
        #[serde(default)]
        failed: bool,
    },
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
    /// Restricted diagnostic trace (C-87-R5). A trace larger than one control
    /// frame is returned in pages; `cursor` is the token from the previous
    /// page's `next_cursor`.
    TraceDump {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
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
    GpuSwitchBegin {
        spec: GpuSwitchSpec,
    },
    GpuSwitchAdvance {
        operation: u64,
        step: GpuSwitchStep,
    },
    GpuSwitchStatus {
        operation: Option<u64>,
    },
    GpuPathQuery {
        request: GpuPathRequest,
    },
    GpuCopyPlan {
        input: GpuCopyPlanInput,
    },
    GpuCopyEnqueue {
        spec: GpuCopySegmentSpec,
    },
    GpuCopyComplete {
        segment_id: u64,
        target_write_ready_proven: bool,
    },
    GpuCopyIssueTicket {
        segment_id: u64,
        kind: GpuCopyTicketKind,
    },
    GpuCopySettleTicket {
        ticket_id: u64,
    },
    GpuCopyFail {
        segment_id: u64,
        fault: GpuCopyFault,
        known_moved_bytes: Option<u64>,
    },
    GpuCopyStatus {
        segment_id: u64,
    },
    GpuMeterBegin {
        window: GpuMeterWindow,
    },
    GpuMeterRecordCopy {
        copy: GpuMeterCopy,
    },
    GpuMeterObserveMovement {
        movement: GpuMovementObservation,
    },
    GpuMeterRequestUpdate,
    GpuMeterObserveFrame {
        observation: GpuFrameObservation,
    },
    GpuMeterQuery,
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
    Removed {
        seat_id: u64,
        seat_generation: u32,
        acceptance: Option<String>,
        phase: String,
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
    RenderDiagnostics {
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
    GpuSwitch {
        json: String,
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

pub(crate) const MAX_FRAME: usize = 64 * 1024;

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
