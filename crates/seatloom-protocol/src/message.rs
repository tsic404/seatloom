use crate::error::WireError;
use crate::header::{Header, Kind, PROTOCOL_MAJOR, PROTOCOL_MINOR};
use crate::tlv::{decode_string_list, string_list, Tlv, TlvReader, TlvWriter, Value};

/// Stable protocol reason codes shared by errors and discard/revoke results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Reason {
    Invalid = 1,
    Unsupported = 2,
    Unavailable = 3,
    NotReady = 4,
    ResyncRequired = 5,
    Backpressure = 6,
    BudgetExceeded = 7,
    FenceTimeout = 8,
    DeviceLost = 9,
    Conflict = 10,
    Busy = 11,
    CompileFailed = 12,
}

impl Reason {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Option<Self> {
        let reason = match code {
            1 => Reason::Invalid,
            2 => Reason::Unsupported,
            3 => Reason::Unavailable,
            4 => Reason::NotReady,
            5 => Reason::ResyncRequired,
            6 => Reason::Backpressure,
            7 => Reason::BudgetExceeded,
            8 => Reason::FenceTimeout,
            9 => Reason::DeviceLost,
            10 => Reason::Conflict,
            11 => Reason::Busy,
            12 => Reason::CompileFailed,
            _ => return None,
        };
        Some(reason)
    }

    pub fn name(self) -> &'static str {
        match self {
            Reason::Invalid => "invalid",
            Reason::Unsupported => "unsupported",
            Reason::Unavailable => "unavailable",
            Reason::NotReady => "not_ready",
            Reason::ResyncRequired => "resync_required",
            Reason::Backpressure => "backpressure",
            Reason::BudgetExceeded => "budget_exceeded",
            Reason::FenceTimeout => "fence_timeout",
            Reason::DeviceLost => "device_lost",
            Reason::Conflict => "conflict",
            Reason::Busy => "busy",
            Reason::CompileFailed => "compile_failed",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let code = match name {
            "invalid" => 1,
            "unsupported" => 2,
            "unavailable" => 3,
            "not_ready" => 4,
            "resync_required" => 5,
            "backpressure" => 6,
            "budget_exceeded" => 7,
            "fence_timeout" => 8,
            "device_lost" => 9,
            "conflict" => 10,
            "busy" => 11,
            "compile_failed" => 12,
            _ => return None,
        };
        Reason::from_code(code)
    }
}

/// Reason attached to a `DISCARDED` frame event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum DiscardReason {
    Superseded = 1,
    Revoked = 2,
    Rejected = 3,
    DeviceLost = 4,
    Timeout = 5,
}

impl DiscardReason {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Result<Self, WireError> {
        match code {
            1 => Ok(DiscardReason::Superseded),
            2 => Ok(DiscardReason::Revoked),
            3 => Ok(DiscardReason::Rejected),
            4 => Ok(DiscardReason::DeviceLost),
            5 => Ok(DiscardReason::Timeout),
            other => Err(WireError::UnknownDiscardReason(other)),
        }
    }
}

/// Reason attached to a `BUFFER_REUSABLE` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ReuseReason {
    AllReadersReleased = 1,
    Quarantined = 2,
}

impl ReuseReason {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Result<Self, WireError> {
        match code {
            1 => Ok(ReuseReason::AllReadersReleased),
            2 => Ok(ReuseReason::Quarantined),
            other => Err(WireError::UnknownReuseReason(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRange {
    pub major: u16,
    pub minor_min: u16,
    pub minor_max: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub versions: Vec<VersionRange>,
    pub required: Vec<String>,
    pub optional: Vec<String>,
}

const MAX_VERSIONS: usize = 8;
const MAX_CAPS: usize = 16;
const MAX_CAP_LEN: usize = 128;

impl Hello {
    /// Fixed-layout negotiation packet: `version_count`, versions, then
    /// length-prefixed capability names. It carries no TLV extension.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.versions.is_empty() || self.versions.len() > MAX_VERSIONS {
            return Err(WireError::TooManyItems);
        }
        if self.required.len() > MAX_CAPS || self.optional.len() > MAX_CAPS {
            return Err(WireError::TooManyItems);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(self.versions.len() as u16).to_le_bytes());
        for version in &self.versions {
            if version.minor_min > version.minor_max {
                return Err(WireError::InvalidVersionRange);
            }
            out.extend_from_slice(&version.major.to_le_bytes());
            out.extend_from_slice(&version.minor_min.to_le_bytes());
            out.extend_from_slice(&version.minor_max.to_le_bytes());
        }
        for caps in [&self.required, &self.optional] {
            out.extend_from_slice(&(caps.len() as u16).to_le_bytes());
            for cap in caps {
                if cap.len() > MAX_CAP_LEN {
                    return Err(WireError::TooLong);
                }
                out.extend_from_slice(&(cap.len() as u16).to_le_bytes());
                out.extend_from_slice(cap.as_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, WireError> {
        let mut cursor = 0usize;
        let read_u16 = |cursor: &mut usize, bytes: &[u8]| -> Result<u16, WireError> {
            if bytes.len() - *cursor < 2 {
                return Err(WireError::MalformedHello);
            }
            let value = u16::from_le_bytes(
                bytes[*cursor..*cursor + 2]
                    .try_into()
                    .expect("checked length"),
            );
            *cursor += 2;
            Ok(value)
        };

        let version_count = read_u16(&mut cursor, payload)? as usize;
        if version_count == 0 || version_count > MAX_VERSIONS {
            return Err(WireError::MalformedHello);
        }
        let mut versions = Vec::with_capacity(version_count);
        for _ in 0..version_count {
            if payload.len() - cursor < 6 {
                return Err(WireError::MalformedHello);
            }
            let major = read_u16(&mut cursor, payload)?;
            let minor_min = read_u16(&mut cursor, payload)?;
            let minor_max = read_u16(&mut cursor, payload)?;
            if minor_min > minor_max {
                return Err(WireError::InvalidVersionRange);
            }
            versions.push(VersionRange {
                major,
                minor_min,
                minor_max,
            });
        }

        let mut caps_lists = Vec::with_capacity(2);
        for _ in 0..2 {
            let count = read_u16(&mut cursor, payload)? as usize;
            if count > MAX_CAPS {
                return Err(WireError::TooManyItems);
            }
            let mut caps = Vec::with_capacity(count);
            for _ in 0..count {
                let len = read_u16(&mut cursor, payload)? as usize;
                if len > MAX_CAP_LEN {
                    return Err(WireError::TooLong);
                }
                if payload.len() - cursor < len {
                    return Err(WireError::MalformedHello);
                }
                let text = std::str::from_utf8(&payload[cursor..cursor + len])
                    .map_err(|_| WireError::BadUtf8)?
                    .to_string();
                cursor += len;
                caps.push(text);
            }
            caps_lists.push(caps);
        }
        if cursor != payload.len() {
            return Err(WireError::MalformedHello);
        }
        let optional = caps_lists.pop().expect("two lists");
        let required = caps_lists.pop().expect("two lists");
        Ok(Hello {
            versions,
            required,
            optional,
        })
    }

    /// Highest minor shared with `major` across the offered ranges.
    pub fn best_minor(&self, major: u16, our_minor: u16) -> Option<u16> {
        let mut best: Option<u16> = None;
        for range in &self.versions {
            if range.major != major {
                continue;
            }
            if our_minor < range.minor_min || our_minor > range.minor_max {
                continue;
            }
            let chosen = our_minor.min(range.minor_max);
            best = Some(best.map_or(chosen, |current| current.max(chosen)));
        }
        best
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsupported {
    pub reason: Reason,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducerActive {
    pub producer_id: u64,
    pub domain_id: u64,
    pub seat_id: u64,
    pub connection_generation: u32,
    pub authorization_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectRef {
    pub id: String,
    pub version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputView {
    pub alias: String,
    pub output_id: u64,
    pub output_generation: u32,
    pub width: u32,
    pub height: u32,
    pub logical: Rect,
    pub scale_num: u32,
    pub scale_den: u32,
    pub transform: u16,
    pub color_formats: Vec<String>,
    pub color_spaces: Vec<String>,
    pub transfer_functions: Vec<String>,
    pub refresh_min_mhz: u32,
    pub refresh_max_mhz: u32,
    pub layout_generation: u32,
    pub effects: Vec<EffectRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outputs {
    pub output_revision: u32,
    pub outputs: Vec<OutputView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetCapabilities {
    pub output_id: u64,
    pub output_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Format {
    pub fourcc: u32,
    pub modifier: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub output_id: u64,
    pub output_generation: u32,
    pub capability_generation: u32,
    pub formats: Vec<Format>,
    pub sync_types: Vec<u16>,
    pub modes: Vec<String>,
    pub budget: u64,
    pub effects: Vec<EffectRef>,
    /// Capabilities this connection currently holds on the output. A producer
    /// re-queries after `CAPABILITIES_CHANGED` to learn whether a negotiated
    /// tier such as `input.v1` is still effective. Optional on the wire: a 1.0
    /// peer omits it and reads an empty list.
    pub capabilities: Vec<String>,
    /// Connection-scoped generation of the effective set. Optional on the
    /// wire (0 = the peer does not report one); it lets a client discard a
    /// reply that was snapshotted before a capability change.
    pub negotiated_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneDesc {
    pub fd_slot: u16,
    pub offset: u32,
    pub stride: u32,
}

/// Buffer registration descriptor. The `fd_count` header field must equal the
/// number of distinct plane slots (which must be dense from zero).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferDescriptor {
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub planes: Vec<PlaneDesc>,
    pub sync_type: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferRegistered {
    pub buffer_id: u64,
    pub buffer_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBuffer {
    pub buffer_id: u64,
    pub buffer_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferRetired {
    pub event_id: u64,
    pub buffer_id: u64,
    pub buffer_generation: u32,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferDestroyed {
    pub event_id: u64,
    pub buffer_id: u64,
    pub buffer_generation: u32,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitBuffer {
    pub frame_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    pub capability_generation: u32,
    pub buffer_id: u64,
    pub buffer_generation: u32,
    pub content_revision: u64,
    pub damage: Vec<Rect>,
    pub desired_present_time_ns: Option<u64>,
    pub acquire_fence_slot: u16,
    /// Frame color space as declared by the producer. Missing fields are
    /// rejected by path selection instead of defaulting to output config.
    pub color_space: Option<String>,
    pub transfer_function: Option<String>,
    pub transform: Option<u16>,
    /// Optional host-verified window identity from the managed Host-to-
    /// Renderer handoff. A frame carrying it lets the Engine receipt bind the
    /// actual flip to the same Host generation, launch, window, view and
    /// Host-observed window revision. Legacy producers omit these fields.
    pub host_generation: Option<[u8; 16]>,
    pub launch_id: Option<[u8; 16]>,
    pub window: Option<u64>,
    pub view: Option<u64>,
    pub host_hit_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub event_id: u64,
    pub frame_id: u64,
    pub snapshot_id: u64,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub event_id: u64,
    pub frame_id: u64,
    pub snapshot_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    pub output_frame_id: u64,
    pub monotonic_time_ns: u64,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discarded {
    pub event_id: u64,
    pub frame_id: u64,
    pub snapshot_id: u64,
    pub reason: DiscardReason,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferReusable {
    pub event_id: u64,
    pub frame_id: u64,
    pub snapshot_id: u64,
    pub buffer_id: u64,
    pub buffer_generation: u32,
    pub ticket_id: u64,
    pub reason: ReuseReason,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputsChanged {
    pub event_id: u64,
    pub output_revision: u32,
    pub authorization_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitiesChanged {
    pub event_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    pub capability_generation: u32,
    /// Effective capabilities for this connection after the change. The
    /// connection-scoped set can change without the output's capability
    /// generation moving, so the event carries the new set explicitly.
    /// Optional on the wire, like `Capabilities::capabilities`.
    pub capabilities: Vec<String>,
    /// Connection-scoped generation of the new effective set, sharing its
    /// version space with `Welcome::capability_generation`.
    pub negotiated_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub event_id: u64,
    pub domain_id: u64,
    pub authorization_generation: u32,
    pub barrier_id: u64,
    pub reason: Reason,
}

/// Touch contact lifecycle carried by an input event. `None` marks non-touch
/// payloads and keeps the field explicit on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum TouchPhase {
    None = 0,
    Down = 1,
    Motion = 2,
    Up = 3,
    Cancel = 4,
}

impl TouchPhase {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Result<Self, WireError> {
        let phase = match code {
            0 => TouchPhase::None,
            1 => TouchPhase::Down,
            2 => TouchPhase::Motion,
            3 => TouchPhase::Up,
            4 => TouchPhase::Cancel,
            _ => return Err(WireError::InvalidValue),
        };
        Ok(phase)
    }
}

/// Concrete normalized input delivered to the approved Domain producer.
/// `kind` separates relative and absolute motion; touch events carry their
/// contact slot and lifecycle phase so the receiver can track each contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum InputEventKind {
    Key = 1,
    Button = 2,
    Motion = 3,
    Touch = 4,
    MotionAbsolute = 5,
}

impl InputEventKind {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Result<Self, WireError> {
        let kind = match code {
            1 => InputEventKind::Key,
            2 => InputEventKind::Button,
            3 => InputEventKind::Motion,
            4 => InputEventKind::Touch,
            5 => InputEventKind::MotionAbsolute,
            _ => return Err(WireError::InvalidValue),
        };
        Ok(kind)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEvent {
    /// Connection-scoped event sequence, allocated by the server.
    pub event_id: u64,
    pub device_id: u64,
    pub kind: InputEventKind,
    pub code: u32,
    pub pressed: bool,
    pub x: i32,
    pub y: i32,
    pub contact_id: u32,
    pub phase: TouchPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub reason: Reason,
    pub detail: Option<String>,
    pub request_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    pub version_major: u16,
    pub version_minor: u16,
    pub capabilities: Vec<String>,
    pub capability_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivateProducer {
    pub credential: Vec<u8>,
}

/// A decoded producer protocol message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello(Hello),
    Welcome(Welcome),
    Unsupported(Unsupported),
    ActivateProducer(ActivateProducer),
    ProducerActive(ProducerActive),
    GetOutputs,
    Outputs(Outputs),
    GetCapabilities(GetCapabilities),
    Capabilities(Capabilities),
    Close,
    CloseAck,
    RegisterBuffer(BufferDescriptor),
    BufferRegistered(BufferRegistered),
    ReleaseBuffer(ReleaseBuffer),
    BufferRetired(BufferRetired),
    BufferDestroyed(BufferDestroyed),
    SubmitBuffer(SubmitBuffer),
    Accepted(Accepted),
    Presented(Presented),
    Discarded(Discarded),
    BufferReusable(BufferReusable),
    OutputsChanged(OutputsChanged),
    CapabilitiesChanged(CapabilitiesChanged),
    Revoked(Revoked),
    InputEvent(InputEvent),
    Error(ProtocolError),
}

impl Message {
    pub fn kind(&self) -> Kind {
        match self {
            Message::Hello(_) => Kind::Hello,
            Message::Welcome(_) => Kind::Welcome,
            Message::Unsupported(_) => Kind::Unsupported,
            Message::ActivateProducer(_) => Kind::ActivateProducer,
            Message::ProducerActive(_) => Kind::ProducerActive,
            Message::GetOutputs => Kind::GetOutputs,
            Message::Outputs(_) => Kind::Outputs,
            Message::GetCapabilities(_) => Kind::GetCapabilities,
            Message::Capabilities(_) => Kind::Capabilities,
            Message::Close => Kind::Close,
            Message::CloseAck => Kind::CloseAck,
            Message::RegisterBuffer(_) => Kind::RegisterBuffer,
            Message::BufferRegistered(_) => Kind::BufferRegistered,
            Message::ReleaseBuffer(_) => Kind::ReleaseBuffer,
            Message::BufferRetired(_) => Kind::BufferRetired,
            Message::BufferDestroyed(_) => Kind::BufferDestroyed,
            Message::SubmitBuffer(_) => Kind::SubmitBuffer,
            Message::Accepted(_) => Kind::Accepted,
            Message::Presented(_) => Kind::Presented,
            Message::Discarded(_) => Kind::Discarded,
            Message::BufferReusable(_) => Kind::BufferReusable,
            Message::OutputsChanged(_) => Kind::OutputsChanged,
            Message::CapabilitiesChanged(_) => Kind::CapabilitiesChanged,
            Message::Revoked(_) => Kind::Revoked,
            Message::InputEvent(_) => Kind::InputEvent,
            Message::Error(_) => Kind::Error,
        }
    }

    /// Encode the payload for this message kind.
    pub fn encode_payload(&self) -> Result<Vec<u8>, WireError> {
        match self {
            Message::Hello(hello) => hello.encode(),
            Message::Welcome(welcome) => {
                let mut w = TlvWriter::new();
                w.u16(1, welcome.version_major);
                w.u16(2, welcome.version_minor);
                w.list(3, string_list(&welcome.capabilities));
                w.u32(4, welcome.capability_generation);
                Ok(w.finish())
            }
            Message::Unsupported(unsupported) => {
                let mut w = TlvWriter::new();
                w.u16(1, unsupported.reason.code());
                if let Some(detail) = &unsupported.detail {
                    w.utf8(2, detail);
                }
                Ok(w.finish())
            }
            Message::ActivateProducer(activate) => {
                let mut w = TlvWriter::new();
                w.bytes(1, &activate.credential);
                Ok(w.finish())
            }
            Message::ProducerActive(active) => {
                let mut w = TlvWriter::new();
                w.u64(1, active.producer_id);
                w.u64(2, active.domain_id);
                w.u64(3, active.seat_id);
                w.u32(4, active.connection_generation);
                w.u32(5, active.authorization_generation);
                Ok(w.finish())
            }
            Message::GetOutputs => Ok(Vec::new()),
            Message::Outputs(outputs) => {
                let mut w = TlvWriter::new();
                w.u32(1, outputs.output_revision);
                let items = outputs
                    .outputs
                    .iter()
                    .map(encode_output_view)
                    .collect::<Vec<_>>();
                w.list(2, items);
                Ok(w.finish())
            }
            Message::GetCapabilities(get) => {
                let mut w = TlvWriter::new();
                w.u64(1, get.output_id);
                w.u32(2, get.output_generation);
                Ok(w.finish())
            }
            Message::Capabilities(caps) => {
                let mut w = TlvWriter::new();
                w.u64(1, caps.output_id);
                w.u32(2, caps.output_generation);
                w.u32(3, caps.capability_generation);
                let formats = caps
                    .formats
                    .iter()
                    .map(|format| {
                        vec![
                            Tlv {
                                tag: 1,
                                required: true,
                                value: Value::U32(format.fourcc),
                            },
                            Tlv {
                                tag: 2,
                                required: true,
                                value: Value::U64(format.modifier),
                            },
                        ]
                    })
                    .collect();
                w.list(4, formats);
                let syncs = caps
                    .sync_types
                    .iter()
                    .map(|sync| {
                        vec![Tlv {
                            tag: 1,
                            required: true,
                            value: Value::U16(*sync),
                        }]
                    })
                    .collect();
                w.list(5, syncs);
                w.list(6, string_list(&caps.modes));
                w.u64(7, caps.budget);
                w.list(8, caps.effects.iter().map(encode_effect_ref).collect());
                if !caps.capabilities.is_empty() {
                    w.push(9, false, Value::List(string_list(&caps.capabilities)));
                }
                if caps.negotiated_generation != 0 {
                    w.push(10, false, Value::U32(caps.negotiated_generation));
                }
                Ok(w.finish())
            }
            Message::Close => Ok(Vec::new()),
            Message::CloseAck => Ok(Vec::new()),
            Message::RegisterBuffer(descriptor) => {
                let mut w = TlvWriter::new();
                w.u32(1, descriptor.width);
                w.u32(2, descriptor.height);
                w.u32(3, descriptor.fourcc);
                w.u64(4, descriptor.modifier);
                let planes = descriptor
                    .planes
                    .iter()
                    .map(|plane| {
                        vec![
                            Tlv {
                                tag: 1,
                                required: true,
                                value: Value::U16(plane.fd_slot),
                            },
                            Tlv {
                                tag: 2,
                                required: true,
                                value: Value::U32(plane.offset),
                            },
                            Tlv {
                                tag: 3,
                                required: true,
                                value: Value::U32(plane.stride),
                            },
                        ]
                    })
                    .collect();
                w.list(5, planes);
                w.u16(6, descriptor.sync_type);
                Ok(w.finish())
            }
            Message::BufferRegistered(registered) => {
                let mut w = TlvWriter::new();
                w.u64(1, registered.buffer_id);
                w.u32(2, registered.buffer_generation);
                Ok(w.finish())
            }
            Message::ReleaseBuffer(release) => {
                let mut w = TlvWriter::new();
                w.u64(1, release.buffer_id);
                w.u32(2, release.buffer_generation);
                Ok(w.finish())
            }
            Message::BufferRetired(retired) => {
                let mut w = TlvWriter::new();
                w.u64(1, retired.event_id);
                w.u64(2, retired.buffer_id);
                w.u32(3, retired.buffer_generation);
                w.bool(4, retired.request_complete);
                Ok(w.finish())
            }
            Message::BufferDestroyed(destroyed) => {
                let mut w = TlvWriter::new();
                w.u64(1, destroyed.event_id);
                w.u64(2, destroyed.buffer_id);
                w.u32(3, destroyed.buffer_generation);
                w.bool(4, destroyed.request_complete);
                Ok(w.finish())
            }
            Message::SubmitBuffer(submit) => {
                let mut w = TlvWriter::new();
                w.u64(1, submit.frame_id);
                w.u64(2, submit.output_id);
                w.u32(3, submit.output_generation);
                w.u32(4, submit.capability_generation);
                w.u64(5, submit.buffer_id);
                w.u32(6, submit.buffer_generation);
                w.u64(7, submit.content_revision);
                let damage = submit.damage.iter().map(encode_rect).collect();
                w.list(8, damage);
                w.optional_u64(9, submit.desired_present_time_ns);
                w.u16(10, submit.acquire_fence_slot);
                if let Some(color_space) = &submit.color_space {
                    w.utf8(11, color_space);
                }
                if let Some(transfer_function) = &submit.transfer_function {
                    w.utf8(12, transfer_function);
                }
                w.optional_u16(13, submit.transform);
                w.optional_bytes(
                    14,
                    submit
                        .host_generation
                        .as_ref()
                        .map(|bytes| bytes.as_slice()),
                );
                w.optional_bytes(15, submit.launch_id.as_ref().map(|bytes| bytes.as_slice()));
                w.optional_u64(16, submit.window);
                w.optional_u64(17, submit.view);
                w.optional_u64(18, submit.host_hit_revision);
                Ok(w.finish())
            }
            Message::Accepted(accepted) => {
                let mut w = TlvWriter::new();
                w.u64(1, accepted.event_id);
                w.u64(2, accepted.frame_id);
                w.u64(3, accepted.snapshot_id);
                w.bool(4, accepted.request_complete);
                Ok(w.finish())
            }
            Message::Presented(presented) => {
                let mut w = TlvWriter::new();
                w.u64(1, presented.event_id);
                w.u64(2, presented.frame_id);
                w.u64(3, presented.snapshot_id);
                w.u64(4, presented.output_id);
                w.u32(5, presented.output_generation);
                w.u64(6, presented.output_frame_id);
                w.u64(7, presented.monotonic_time_ns);
                w.bool(8, presented.request_complete);
                Ok(w.finish())
            }
            Message::Discarded(discarded) => {
                let mut w = TlvWriter::new();
                w.u64(1, discarded.event_id);
                w.u64(2, discarded.frame_id);
                w.u64(3, discarded.snapshot_id);
                w.u16(4, discarded.reason.code());
                w.bool(5, discarded.request_complete);
                Ok(w.finish())
            }
            Message::BufferReusable(reusable) => {
                let mut w = TlvWriter::new();
                w.u64(1, reusable.event_id);
                w.u64(2, reusable.frame_id);
                w.u64(3, reusable.snapshot_id);
                w.u64(4, reusable.buffer_id);
                w.u32(5, reusable.buffer_generation);
                w.u64(6, reusable.ticket_id);
                w.u16(7, reusable.reason.code());
                w.bool(8, reusable.request_complete);
                Ok(w.finish())
            }
            Message::OutputsChanged(changed) => {
                let mut w = TlvWriter::new();
                w.u64(1, changed.event_id);
                w.u32(2, changed.output_revision);
                w.u32(3, changed.authorization_generation);
                Ok(w.finish())
            }
            Message::CapabilitiesChanged(changed) => {
                let mut w = TlvWriter::new();
                w.u64(1, changed.event_id);
                w.u64(2, changed.output_id);
                w.u32(3, changed.output_generation);
                w.u32(4, changed.capability_generation);
                if !changed.capabilities.is_empty() {
                    w.push(5, false, Value::List(string_list(&changed.capabilities)));
                }
                if changed.negotiated_generation != 0 {
                    w.push(6, false, Value::U32(changed.negotiated_generation));
                }
                Ok(w.finish())
            }
            Message::Revoked(revoked) => {
                let mut w = TlvWriter::new();
                w.u64(1, revoked.event_id);
                w.u64(2, revoked.domain_id);
                w.u32(3, revoked.authorization_generation);
                w.u64(4, revoked.barrier_id);
                w.u16(5, revoked.reason.code());
                Ok(w.finish())
            }
            Message::Error(error) => {
                let mut w = TlvWriter::new();
                w.u16(1, error.reason.code());
                if let Some(detail) = &error.detail {
                    w.utf8(2, detail);
                }
                w.bool(3, error.request_complete);
                Ok(w.finish())
            }
            Message::InputEvent(event) => {
                let mut w = TlvWriter::new();
                w.u64(1, event.device_id);
                w.u16(2, event.kind.code());
                w.u32(3, event.code);
                w.bool(4, event.pressed);
                w.i32(5, event.x);
                w.i32(6, event.y);
                w.u64(7, event.event_id);
                w.u32(8, event.contact_id);
                w.u16(9, event.phase.code());
                Ok(w.finish())
            }
        }
    }

    pub fn decode_payload(kind: Kind, payload: &[u8]) -> Result<Message, WireError> {
        let message = match kind {
            Kind::Hello => Message::Hello(Hello::decode(payload)?),
            Kind::Welcome => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4])?;
                Message::Welcome(Welcome {
                    version_major: r.u16(1)?,
                    version_minor: r.u16(2)?,
                    capabilities: decode_string_list(&r.list(3)?)?,
                    capability_generation: r.u32(4)?,
                })
            }
            Kind::Unsupported => {
                let r = TlvReader::parse_known(payload, &[1, 2])?;
                Message::Unsupported(Unsupported {
                    reason: Reason::from_code(r.u16(1)?).unwrap_or(Reason::Unsupported),
                    detail: r.optional_utf8(2)?.map(str::to_string),
                })
            }
            Kind::ActivateProducer => {
                let r = TlvReader::parse_known(payload, &[1])?;
                Message::ActivateProducer(ActivateProducer {
                    credential: r.bytes(1)?.to_vec(),
                })
            }
            Kind::ProducerActive => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5])?;
                Message::ProducerActive(ProducerActive {
                    producer_id: r.u64(1)?,
                    domain_id: r.u64(2)?,
                    seat_id: r.u64(3)?,
                    connection_generation: r.u32(4)?,
                    authorization_generation: r.u32(5)?,
                })
            }
            Kind::GetOutputs => {
                if !payload.is_empty() {
                    return Err(WireError::TrailingBytes);
                }
                Message::GetOutputs
            }
            Kind::Outputs => {
                let r = TlvReader::parse_known(payload, &[1, 2])?;
                let outputs = r
                    .list_known(
                        2,
                        &[
                            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                        ],
                    )?
                    .iter()
                    .map(decode_output_view)
                    .collect::<Result<Vec<_>, _>>()?;
                Message::Outputs(Outputs {
                    output_revision: r.u32(1)?,
                    outputs,
                })
            }
            Kind::GetCapabilities => {
                let r = TlvReader::parse_known(payload, &[1, 2])?;
                Message::GetCapabilities(GetCapabilities {
                    output_id: r.u64(1)?,
                    output_generation: r.u32(2)?,
                })
            }
            Kind::Capabilities => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10])?;
                let formats = r
                    .list_known(4, &[1, 2])?
                    .iter()
                    .map(|item| {
                        Ok(Format {
                            fourcc: item.u32(1)?,
                            modifier: item.u64(2)?,
                        })
                    })
                    .collect::<Result<Vec<_>, WireError>>()?;
                let sync_types = r
                    .list_known(5, &[1])?
                    .iter()
                    .map(|item| item.u16(1))
                    .collect::<Result<Vec<_>, _>>()?;
                let modes = decode_string_list(&r.list(6)?)?;
                let effects = r
                    .list_known(8, &[1, 2])?
                    .iter()
                    .map(decode_effect_ref)
                    .collect::<Result<Vec<_>, _>>()?;
                let capabilities = match r.optional_list(9)? {
                    Some(items) => decode_string_list(&items)?,
                    None => Vec::new(),
                };
                let negotiated_generation = r.optional_u32(10)?.unwrap_or(0);
                Message::Capabilities(Capabilities {
                    output_id: r.u64(1)?,
                    output_generation: r.u32(2)?,
                    capability_generation: r.u32(3)?,
                    formats,
                    sync_types,
                    modes,
                    budget: r.u64(7)?,
                    effects,
                    capabilities,
                    negotiated_generation,
                })
            }
            Kind::Close => {
                if !payload.is_empty() {
                    return Err(WireError::TrailingBytes);
                }
                Message::Close
            }
            Kind::CloseAck => {
                if !payload.is_empty() {
                    return Err(WireError::TrailingBytes);
                }
                Message::CloseAck
            }
            Kind::RegisterBuffer => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5, 6])?;
                let planes = r
                    .list_known(5, &[1, 2, 3])?
                    .iter()
                    .map(|item| {
                        Ok(PlaneDesc {
                            fd_slot: item.u16(1)?,
                            offset: item.u32(2)?,
                            stride: item.u32(3)?,
                        })
                    })
                    .collect::<Result<Vec<_>, WireError>>()?;
                Message::RegisterBuffer(BufferDescriptor {
                    width: r.u32(1)?,
                    height: r.u32(2)?,
                    fourcc: r.u32(3)?,
                    modifier: r.u64(4)?,
                    planes,
                    sync_type: r.u16(6)?,
                })
            }
            Kind::BufferRegistered => {
                let r = TlvReader::parse_known(payload, &[1, 2])?;
                Message::BufferRegistered(BufferRegistered {
                    buffer_id: r.u64(1)?,
                    buffer_generation: r.u32(2)?,
                })
            }
            Kind::ReleaseBuffer => {
                let r = TlvReader::parse_known(payload, &[1, 2])?;
                Message::ReleaseBuffer(ReleaseBuffer {
                    buffer_id: r.u64(1)?,
                    buffer_generation: r.u32(2)?,
                })
            }
            Kind::BufferRetired => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4])?;
                Message::BufferRetired(BufferRetired {
                    event_id: r.u64(1)?,
                    buffer_id: r.u64(2)?,
                    buffer_generation: r.u32(3)?,
                    request_complete: r.bool(4)?,
                })
            }
            Kind::BufferDestroyed => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4])?;
                Message::BufferDestroyed(BufferDestroyed {
                    event_id: r.u64(1)?,
                    buffer_id: r.u64(2)?,
                    buffer_generation: r.u32(3)?,
                    request_complete: r.bool(4)?,
                })
            }
            Kind::SubmitBuffer => {
                let r = TlvReader::parse_known(
                    payload,
                    &[
                        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                    ],
                )?;
                let damage = r
                    .list_known(8, &[1, 2, 3, 4])?
                    .iter()
                    .map(|item| {
                        Ok(Rect {
                            x: item.i32(1)?,
                            y: item.i32(2)?,
                            width: item.i32(3)?,
                            height: item.i32(4)?,
                        })
                    })
                    .collect::<Result<Vec<_>, WireError>>()?;
                Message::SubmitBuffer(SubmitBuffer {
                    frame_id: r.u64(1)?,
                    output_id: r.u64(2)?,
                    output_generation: r.u32(3)?,
                    capability_generation: r.u32(4)?,
                    buffer_id: r.u64(5)?,
                    buffer_generation: r.u32(6)?,
                    content_revision: r.u64(7)?,
                    damage,
                    desired_present_time_ns: r.optional_u64(9)?,
                    acquire_fence_slot: r.u16(10)?,
                    color_space: r.optional_utf8(11)?.map(str::to_string),
                    transfer_function: r.optional_utf8(12)?.map(str::to_string),
                    transform: r.optional_u16(13)?,
                    host_generation: decode_optional_identifier(&r, 14)?,
                    launch_id: decode_optional_identifier(&r, 15)?,
                    window: r.optional_u64(16)?,
                    view: r.optional_u64(17)?,
                    host_hit_revision: r.optional_u64(18)?,
                })
            }
            Kind::Accepted => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4])?;
                Message::Accepted(Accepted {
                    event_id: r.u64(1)?,
                    frame_id: r.u64(2)?,
                    snapshot_id: r.u64(3)?,
                    request_complete: r.bool(4)?,
                })
            }
            Kind::Presented => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5, 6, 7, 8])?;
                Message::Presented(Presented {
                    event_id: r.u64(1)?,
                    frame_id: r.u64(2)?,
                    snapshot_id: r.u64(3)?,
                    output_id: r.u64(4)?,
                    output_generation: r.u32(5)?,
                    output_frame_id: r.u64(6)?,
                    monotonic_time_ns: r.u64(7)?,
                    request_complete: r.bool(8)?,
                })
            }
            Kind::Discarded => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5])?;
                Message::Discarded(Discarded {
                    event_id: r.u64(1)?,
                    frame_id: r.u64(2)?,
                    snapshot_id: r.u64(3)?,
                    reason: DiscardReason::from_code(r.u16(4)?)?,
                    request_complete: r.bool(5)?,
                })
            }
            Kind::BufferReusable => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5, 6, 7, 8])?;
                Message::BufferReusable(BufferReusable {
                    event_id: r.u64(1)?,
                    frame_id: r.u64(2)?,
                    snapshot_id: r.u64(3)?,
                    buffer_id: r.u64(4)?,
                    buffer_generation: r.u32(5)?,
                    ticket_id: r.u64(6)?,
                    reason: ReuseReason::from_code(r.u16(7)?)?,
                    request_complete: r.bool(8)?,
                })
            }
            Kind::OutputsChanged => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3])?;
                Message::OutputsChanged(OutputsChanged {
                    event_id: r.u64(1)?,
                    output_revision: r.u32(2)?,
                    authorization_generation: r.u32(3)?,
                })
            }
            Kind::CapabilitiesChanged => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5, 6])?;
                let capabilities = match r.optional_list(5)? {
                    Some(items) => decode_string_list(&items)?,
                    None => Vec::new(),
                };
                Message::CapabilitiesChanged(CapabilitiesChanged {
                    event_id: r.u64(1)?,
                    output_id: r.u64(2)?,
                    output_generation: r.u32(3)?,
                    capability_generation: r.u32(4)?,
                    capabilities,
                    negotiated_generation: r.optional_u32(6)?.unwrap_or(0),
                })
            }
            Kind::Revoked => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5])?;
                Message::Revoked(Revoked {
                    event_id: r.u64(1)?,
                    domain_id: r.u64(2)?,
                    authorization_generation: r.u32(3)?,
                    barrier_id: r.u64(4)?,
                    reason: Reason::from_code(r.u16(5)?).unwrap_or(Reason::Unavailable),
                })
            }
            Kind::Error => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3])?;
                Message::Error(ProtocolError {
                    reason: Reason::from_code(r.u16(1)?).unwrap_or(Reason::Unsupported),
                    detail: r.optional_utf8(2)?.map(str::to_string),
                    request_complete: r.bool(3)?,
                })
            }
            Kind::InputEvent => {
                let r = TlvReader::parse_known(payload, &[1, 2, 3, 4, 5, 6, 7, 8, 9])?;
                Message::InputEvent(InputEvent {
                    device_id: r.u64(1)?,
                    kind: InputEventKind::from_code(r.u16(2)?)?,
                    code: r.u32(3)?,
                    pressed: r.bool(4)?,
                    x: r.i32(5)?,
                    y: r.i32(6)?,
                    event_id: r.u64(7)?,
                    contact_id: r.u32(8)?,
                    phase: TouchPhase::from_code(r.u16(9)?)?,
                })
            }
        };
        Ok(message)
    }
}

fn decode_optional_identifier(reader: &TlvReader, tag: u16) -> Result<Option<[u8; 16]>, WireError> {
    match reader.optional_bytes(tag)? {
        None => Ok(None),
        Some(bytes) => bytes
            .try_into()
            .map(Some)
            .map_err(|_| WireError::WrongType(tag)),
    }
}

fn encode_rect(rect: &Rect) -> Vec<Tlv> {
    vec![
        Tlv {
            tag: 1,
            required: true,
            value: Value::I32(rect.x),
        },
        Tlv {
            tag: 2,
            required: true,
            value: Value::I32(rect.y),
        },
        Tlv {
            tag: 3,
            required: true,
            value: Value::I32(rect.width),
        },
        Tlv {
            tag: 4,
            required: true,
            value: Value::I32(rect.height),
        },
    ]
}

fn encode_effect_ref(effect: &EffectRef) -> Vec<Tlv> {
    vec![
        Tlv {
            tag: 1,
            required: true,
            value: Value::Utf8(effect.id.clone()),
        },
        Tlv {
            tag: 2,
            required: true,
            value: Value::U32(effect.version),
        },
    ]
}

fn decode_effect_ref(item: &TlvReader) -> Result<EffectRef, WireError> {
    item.check_required_unknown(&[1, 2])?;
    Ok(EffectRef {
        id: item.utf8(1)?.to_string(),
        version: item.u32(2)?,
    })
}

fn encode_output_view(view: &OutputView) -> Vec<Tlv> {
    let field = |tag: u16, value: Value| Tlv {
        tag,
        required: true,
        value,
    };
    vec![
        field(1, Value::Utf8(view.alias.clone())),
        field(2, Value::U64(view.output_id)),
        field(3, Value::U32(view.output_generation)),
        field(4, Value::U32(view.width)),
        field(5, Value::U32(view.height)),
        field(6, Value::I32(view.logical.x)),
        field(7, Value::I32(view.logical.y)),
        field(8, Value::I32(view.logical.width)),
        field(9, Value::I32(view.logical.height)),
        field(10, Value::U32(view.scale_num)),
        field(11, Value::U32(view.scale_den)),
        field(12, Value::U16(view.transform)),
        field(13, Value::List(string_list(&view.color_formats))),
        field(14, Value::List(string_list(&view.color_spaces))),
        field(15, Value::List(string_list(&view.transfer_functions))),
        field(16, Value::U32(view.refresh_min_mhz)),
        field(17, Value::U32(view.refresh_max_mhz)),
        field(18, Value::U32(view.layout_generation)),
        field(
            19,
            Value::List(view.effects.iter().map(encode_effect_ref).collect()),
        ),
    ]
}

fn decode_output_view(item: &TlvReader) -> Result<OutputView, WireError> {
    item.check_required_unknown(&[
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    ])?;
    let effects = item
        .list_known(19, &[1, 2])?
        .iter()
        .map(decode_effect_ref)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(OutputView {
        alias: item.utf8(1)?.to_string(),
        output_id: item.u64(2)?,
        output_generation: item.u32(3)?,
        width: item.u32(4)?,
        height: item.u32(5)?,
        logical: Rect {
            x: item.i32(6)?,
            y: item.i32(7)?,
            width: item.i32(8)?,
            height: item.i32(9)?,
        },
        scale_num: item.u32(10)?,
        scale_den: item.u32(11)?,
        transform: item.u16(12)?,
        color_formats: decode_string_list(&item.list(13)?)?,
        color_spaces: decode_string_list(&item.list(14)?)?,
        transfer_functions: decode_string_list(&item.list(15)?)?,
        refresh_min_mhz: item.u32(16)?,
        refresh_max_mhz: item.u32(17)?,
        layout_generation: item.u32(18)?,
        effects,
    })
}

/// Encode a full record: header followed by the payload. `fd_count` must match
/// the descriptor list the caller will attach through `SCM_RIGHTS`.
pub fn encode_record(
    message: &Message,
    request_id: u64,
    generation: u32,
    fd_count: usize,
) -> Result<Vec<u8>, WireError> {
    let payload = message.encode_payload()?;
    if payload.len() > crate::header::MAX_PAYLOAD {
        return Err(WireError::PayloadTooLarge);
    }
    let header = Header::new(
        message.kind(),
        request_id,
        generation,
        payload.len(),
        fd_count,
    );
    let mut out = Vec::with_capacity(crate::header::HEADER_LEN + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Encode a message with its header, deriving the protocol version from this
/// build.
pub fn protocol_version() -> (u16, u16) {
    (PROTOCOL_MAJOR, PROTOCOL_MINOR)
}
