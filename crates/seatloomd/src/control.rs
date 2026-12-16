use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok {
        credential: Option<Vec<u8>>,
    },
    Seat {
        state: String,
        input_sealed: bool,
        quarantined_outputs: Vec<u64>,
        trace_events: usize,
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

const MAX_FRAME: usize = 64 * 1024;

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

/// Write one framed response.
pub fn write_response<W: Write>(writer: &mut W, response: &ControlResponse) -> io::Result<()> {
    let body = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    write_frame(writer, &body)
}
