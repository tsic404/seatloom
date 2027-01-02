//! C-R2 user-endpoint wire types for C-36.
//!
//! The types here are the single source of truth shared by `seatloomd` (the
//! system control-view authority and Host input channel system end) and
//! `libseatloom` (the Host's C-R2 client). The CLI-side length-prefixed JSON
//! framing is an internal adapter (ADR-027 option A); these structures keep
//! the C-R2 semantics: opaque 128-bit references, server-proven context,
//! single native error codes and strictly shaped channel packets.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// C-36 control-view protocol major supported by this build.
pub const CONTROL_MAJOR: u16 = 1;
/// C-36 control-view protocol minor supported by this build.
pub const CONTROL_MINOR: u16 = 0;
/// Channel packets are single JSON records no larger than this many bytes.
pub const MAX_CHANNEL_PACKET: usize = 4096;
/// The only channel protocol version understood by this build.
pub const CHANNEL_VERSION: u16 = 1;

pub const KIND_SEAT: &str = "seat";
pub const KIND_LOGIN: &str = "login";
pub const KIND_DOMAIN: &str = "domain";
pub const KIND_HOST_INSTANCE: &str = "host_instance";
pub const KIND_HOST_GENERATION: &str = "host_generation";
pub const KIND_INPUT_ROUTE_GENERATION: &str = "input_route_generation";
pub const KIND_KEYMAP_VERSION: &str = "keymap_version";
pub const KIND_RESERVED_SET_GENERATION: &str = "reserved_set_generation";

pub const OPERATION_BIND: &str = "bind";
pub const OPERATION_BIND_ACK: &str = "bind_ack";
pub const OPERATION_KEY_EVENT: &str = "key_event";
pub const HANDLE_KIND_HOST_INPUT_CHANNEL: &str = "host_input_channel";

pub const BIND_ACK_ACCEPTED: &str = "accepted";
pub const BIND_ACK_REJECTED: &str = "rejected";

pub const REJECT_REASON_UNAUTHENTICATED: &str = "unauthenticated";
pub const REJECT_REASON_NOT_AVAILABLE: &str = "not_available";
pub const REJECT_REASON_STALE_GENERATION: &str = "stale_generation";
pub const REJECT_REASON_INVALID_ARGUMENT: &str = "invalid_argument";

/// Closed set of C-R2-L native error codes relevant to C-36.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cr2ErrorCode {
    ProtocolMismatch,
    InvalidArgument,
    Unsupported,
    Unauthenticated,
    AuthorityUnavailable,
    NotAvailable,
    RequestExpired,
    Conflict,
    StaleGeneration,
    NotAuthorized,
    NotReady,
    Managed,
    Revoked,
    Expired,
    StaleRevision,
    ResourceLimit,
}

impl Cr2ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Cr2ErrorCode::ProtocolMismatch => "protocol_mismatch",
            Cr2ErrorCode::InvalidArgument => "invalid_argument",
            Cr2ErrorCode::Unsupported => "unsupported",
            Cr2ErrorCode::Unauthenticated => "unauthenticated",
            Cr2ErrorCode::AuthorityUnavailable => "authority_unavailable",
            Cr2ErrorCode::NotAvailable => "not_available",
            Cr2ErrorCode::RequestExpired => "request_expired",
            Cr2ErrorCode::Conflict => "conflict",
            Cr2ErrorCode::StaleGeneration => "stale_generation",
            Cr2ErrorCode::NotAuthorized => "not_authorized",
            Cr2ErrorCode::NotReady => "not_ready",
            Cr2ErrorCode::Managed => "managed",
            Cr2ErrorCode::Revoked => "revoked",
            Cr2ErrorCode::Expired => "expired",
            Cr2ErrorCode::StaleRevision => "stale_revision",
            Cr2ErrorCode::ResourceLimit => "resource_limit",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "protocol_mismatch" => Cr2ErrorCode::ProtocolMismatch,
            "invalid_argument" => Cr2ErrorCode::InvalidArgument,
            "unsupported" => Cr2ErrorCode::Unsupported,
            "unauthenticated" => Cr2ErrorCode::Unauthenticated,
            "authority_unavailable" => Cr2ErrorCode::AuthorityUnavailable,
            "not_available" => Cr2ErrorCode::NotAvailable,
            "request_expired" => Cr2ErrorCode::RequestExpired,
            "conflict" => Cr2ErrorCode::Conflict,
            "stale_generation" => Cr2ErrorCode::StaleGeneration,
            "not_authorized" => Cr2ErrorCode::NotAuthorized,
            "not_ready" => Cr2ErrorCode::NotReady,
            "managed" => Cr2ErrorCode::Managed,
            "revoked" => Cr2ErrorCode::Revoked,
            "expired" => Cr2ErrorCode::Expired,
            "stale_revision" => Cr2ErrorCode::StaleRevision,
            "resource_limit" => Cr2ErrorCode::ResourceLimit,
            _ => return None,
        })
    }
}

impl fmt::Display for Cr2ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An opaque 128-bit reference `{kind,id,generation}`.
///
/// `id` and `generation` are exactly 32 lowercase hex characters and never
/// all-zero; a zero value is rejected as an invalid encoding so it cannot be
/// used as an absent-marker.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ref {
    pub kind: String,
    pub id: String,
    pub generation: String,
}

impl Ref {
    /// Build a Ref from two non-zero 128-bit values.
    pub fn opaque(kind: &str, id: u128, generation: u128) -> Self {
        Self {
            kind: kind.to_string(),
            id: encode_u128(id),
            generation: encode_u128(generation),
        }
    }

    /// Build a Ref whose generation is already an opaque 128-bit identifier,
    /// such as a `HostGeneration`.
    pub fn opaque_with_generation(kind: &str, id: u128, generation: &str) -> Self {
        Self {
            kind: kind.to_string(),
            id: encode_u128(id),
            generation: generation.to_string(),
        }
    }

    /// True only for the expected kind and a valid 128-bit encoding of both
    /// fields.
    pub fn is_valid(&self, expected_kind: &str) -> bool {
        self.kind == expected_kind
            && decode_u128(&self.id).is_some()
            && decode_u128(&self.generation).is_some()
    }

    pub fn numeric_id(&self) -> Option<u128> {
        decode_u128(&self.id)
    }

    pub fn numeric_generation(&self) -> Option<u128> {
        decode_u128(&self.generation)
    }
}

/// Encode a non-zero 128-bit value as 32 lowercase hex characters.
pub fn encode_u128(value: u128) -> String {
    hex_bytes(&value.to_be_bytes())
}

/// Encode 16 bytes as 32 lowercase hex characters.
pub fn hex_bytes(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Strictly decode 32 lowercase hex characters into a non-zero 128-bit value.
pub fn decode_u128(text: &str) -> Option<u128> {
    let raw = text.as_bytes();
    if raw.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let high = lowercase_hex_nibble(raw[index * 2])?;
        let low = lowercase_hex_nibble(raw[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    let value = u128::from_be_bytes(bytes);
    if value == 0 {
        None
    } else {
        Some(value)
    }
}

fn lowercase_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Server-proven login/Domain/Seat attachment carried in the view and echoed
/// exactly in a later C-R2 change header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub login: Ref,
    pub domain: Ref,
    pub seat: Ref,
    pub attachment_generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Ref>,
}

impl Context {
    pub fn is_valid_shape(&self) -> bool {
        self.login.is_valid(KIND_LOGIN)
            && self.domain.is_valid(KIND_DOMAIN)
            && self.seat.is_valid(KIND_SEAT)
            && decode_u128(&self.attachment_generation).is_some()
            && self.scope.as_ref().is_none_or(|scope| {
                !scope.kind.is_empty() && is_hex128(&scope.id) && is_hex128(&scope.generation)
            })
    }
}

fn is_hex128(text: &str) -> bool {
    decode_u128(text).is_some()
}

/// Change header for mutating C-R2 operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub request_id: String,
    pub authority_generation: u64,
    pub context: Context,
    pub expected_revision: u64,
}

impl Meta {
    pub fn is_valid_shape(&self) -> bool {
        decode_u128(&self.request_id).is_some() && self.context.is_valid_shape()
    }
}

/// One normalized simultaneously-pressed keycode combination.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCombination {
    pub keycodes: Vec<u32>,
}

/// Sort each combination ascending with duplicates removed and reject an
/// empty set; the outer array is sorted and de-duplicated so the returned
/// list is a canonical full replacement set.
pub fn normalize_combinations(raw: Vec<Vec<u32>>) -> Result<Vec<KeyCombination>, Cr2ErrorCode> {
    let mut normalized = Vec::with_capacity(raw.len());
    for combo in raw {
        let mut keycodes = combo;
        keycodes.sort_unstable();
        keycodes.dedup();
        if keycodes.is_empty() {
            return Err(Cr2ErrorCode::InvalidArgument);
        }
        normalized.push(KeyCombination { keycodes });
    }
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

/// Complete current-seat control snapshot returned by
/// `GetCurrentSeatControlView`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatControlView {
    pub context: Context,
    pub seat: Ref,
    pub input_route_generation: Ref,
    pub keymap_version: Ref,
    pub reserved_set_generation: Ref,
    pub combinations: Vec<KeyCombination>,
    pub revision: u64,
}

impl SeatControlView {
    pub fn is_valid_shape(&self) -> bool {
        self.context.is_valid_shape()
            && self.seat.is_valid(KIND_SEAT)
            && self
                .input_route_generation
                .is_valid(KIND_INPUT_ROUTE_GENERATION)
            && self.keymap_version.is_valid(KIND_KEYMAP_VERSION)
            && self
                .reserved_set_generation
                .is_valid(KIND_RESERVED_SET_GENERATION)
            && self
                .combinations
                .iter()
                .all(|combo| !combo.keycodes.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegotiateResult {
    pub major: u16,
    pub minor: u16,
    pub authority_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveRequestIdResult {
    pub request_id: String,
}

/// C-R2-L descriptor marker accompanying one `SCM_RIGHTS` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInputChannelDescriptor {
    pub handle_kind: String,
    pub channel_id: String,
    pub seat: Ref,
    pub host_generation: Ref,
    pub input_route_generation: Ref,
}

impl HostInputChannelDescriptor {
    pub fn for_channel(
        channel_id: &str,
        seat: &Ref,
        host_generation: &Ref,
        input_route_generation: &Ref,
    ) -> Self {
        Self {
            handle_kind: HANDLE_KIND_HOST_INPUT_CHANNEL.to_string(),
            channel_id: channel_id.to_string(),
            seat: seat.clone(),
            host_generation: host_generation.clone(),
            input_route_generation: input_route_generation.clone(),
        }
    }
}

/// Result of `OpenHostInputChannel`; the matching descriptor is delivered as
/// the only `SCM_RIGHTS` fd on the same reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenHostInputChannelResult {
    pub channel_id: String,
    pub host_instance: Ref,
    pub host_generation: Ref,
    pub seat: Ref,
    pub input_route_generation: Ref,
    pub keymap_version: Ref,
    pub reserved_set_generation: Ref,
    pub first_sequence: u64,
    pub descriptor: HostInputChannelDescriptor,
}

impl OpenHostInputChannelResult {
    pub fn is_valid_shape(&self) -> bool {
        decode_u128(&self.channel_id).is_some()
            && self.host_instance.is_valid(KIND_HOST_INSTANCE)
            && self.host_generation.is_valid(KIND_HOST_GENERATION)
            && self.seat.is_valid(KIND_SEAT)
            && self
                .input_route_generation
                .is_valid(KIND_INPUT_ROUTE_GENERATION)
            && self.keymap_version.is_valid(KIND_KEYMAP_VERSION)
            && self
                .reserved_set_generation
                .is_valid(KIND_RESERVED_SET_GENERATION)
            && self.first_sequence == 1
            && self.descriptor.handle_kind == HANDLE_KIND_HOST_INPUT_CHANNEL
            && self.descriptor.channel_id == self.channel_id
            && self.descriptor.seat == self.seat
            && self.descriptor.host_generation == self.host_generation
            && self.descriptor.input_route_generation == self.input_route_generation
    }
}

/// Envelope for one C-R2 reply frame: exactly one of `ok`/`error`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cr2ReplyEnvelope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Cr2ErrorBody>,
}

impl Cr2ReplyEnvelope {
    pub fn ok<T: Serialize>(value: &T) -> Self {
        Self {
            ok: Some(serde_json::to_value(value).expect("wire value serializes")),
            error: None,
        }
    }

    pub fn error(code: Cr2ErrorCode) -> Self {
        Self {
            ok: None,
            error: Some(Cr2ErrorBody {
                code: code.as_str().to_string(),
                supported_majors: None,
            }),
        }
    }

    pub fn protocol_mismatch() -> Self {
        Self {
            ok: None,
            error: Some(Cr2ErrorBody {
                code: Cr2ErrorCode::ProtocolMismatch.as_str().to_string(),
                supported_majors: Some(vec![CONTROL_MAJOR]),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cr2ErrorBody {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_majors: Option<Vec<u16>>,
}

/// Request bodies accepted by the C-R2 user endpoint. All requests carry the
/// `op` discriminator; unknown keys are rejected by the strict decoder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegotiateRequest {
    pub op: String,
    pub major: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveRequestIdRequest {
    pub op: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetCurrentSeatControlViewRequest {
    pub op: String,
    pub seat: Ref,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenHostInputChannelRequest {
    pub op: String,
    pub meta: Meta,
    pub seat: Ref,
}

/// First system→Host channel packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindPacket {
    pub version: u16,
    pub operation: String,
    pub channel_id: String,
    pub login: Ref,
    pub domain: Ref,
    pub host_instance: Ref,
    pub host_generation: Ref,
    pub seat: Ref,
    pub input_route_generation: Ref,
    pub keymap_version: Ref,
    pub reserved_set_generation: Ref,
    pub first_sequence: u64,
}

/// Host→system acknowledgement of a bind packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindAckPacket {
    pub version: u16,
    pub operation: String,
    pub channel_id: String,
    pub host_instance: Ref,
    pub host_generation: Ref,
    pub input_route_generation: Ref,
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A single normalized keyboard event delivered over an open channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEventPacket {
    pub version: u16,
    pub operation: String,
    pub channel_id: String,
    pub seat: Ref,
    pub input_route_generation: Ref,
    pub keymap_version: Ref,
    pub reserved_set_generation: Ref,
    pub sequence: u64,
    pub keycode: u32,
    pub state: String,
    pub time_monotonic_ns: u64,
}

// Channel packets are short-lived values moved by value, not stored in large
// collections; boxing every variant would add allocation without benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelPacket {
    Bind(BindPacket),
    BindAck(BindAckPacket),
    KeyEvent(KeyEventPacket),
}

/// Error from the strict JSON/channel-packet codec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    #[error("channel packet exceeds the size limit")]
    TooLarge,
    #[error("channel packet is not valid UTF-8")]
    NotUtf8,
    #[error("duplicate JSON key")]
    DuplicateKey,
    #[error("malformed JSON: {0}")]
    Malformed(String),
    #[error("packet shape is invalid: {0}")]
    InvalidShape(&'static str),
}

/// Reject a payload containing duplicate object keys at any nesting depth.
/// `serde_json` keeps both entries in `MapAccess`, so a dedicated visitor
/// sees every key in order instead of silently keeping the last one.
pub fn reject_duplicate_keys(text: &str) -> Result<(), CodecError> {
    serde_json::from_str::<UniqueKeys>(text)
        .map(|_| ())
        .map_err(|err| {
            let message = err.to_string();
            if message.contains("duplicate key") {
                CodecError::DuplicateKey
            } else {
                CodecError::Malformed(message)
            }
        })
}

struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeysVisitor)
    }
}

struct UniqueKeysVisitor;

impl<'de> Visitor<'de> for UniqueKeysVisitor {
    type Value = UniqueKeys;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value with unique object keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate key"));
            }
            map.next_value::<UniqueKeys>()?;
        }
        Ok(UniqueKeys)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<UniqueKeys>()?.is_some() {}
        Ok(UniqueKeys)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueKeys)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(UniqueKeysVisitor)
    }
}

/// Strictly decode any JSON body: valid UTF-8, no duplicate keys, no unknown
/// fields for the target type and no trailing data.
pub fn decode_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CodecError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CodecError::NotUtf8)?;
    reject_duplicate_keys(text)?;
    serde_json::from_str(text).map_err(|err| CodecError::Malformed(err.to_string()))
}

impl ChannelPacket {
    /// Encode the packet as a single compact JSON record no larger than 4096
    /// bytes.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let bytes = match self {
            ChannelPacket::Bind(packet) => serde_json::to_vec(packet),
            ChannelPacket::BindAck(packet) => serde_json::to_vec(packet),
            ChannelPacket::KeyEvent(packet) => serde_json::to_vec(packet),
        }
        .map_err(|err| CodecError::Malformed(err.to_string()))?;
        if bytes.len() > MAX_CHANNEL_PACKET {
            return Err(CodecError::TooLarge);
        }
        Ok(bytes)
    }

    /// Strictly decode one channel record. Rejects oversized, non-UTF-8,
    /// duplicate-key, unknown-key, missing-key, wrong-type, wrong-version and
    /// trailing-data packets.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_CHANNEL_PACKET {
            return Err(CodecError::TooLarge);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| CodecError::NotUtf8)?;
        reject_duplicate_keys(text)?;

        #[derive(Deserialize)]
        struct Operation {
            operation: String,
        }
        let operation: Operation =
            serde_json::from_str(text).map_err(|err| CodecError::Malformed(err.to_string()))?;
        match operation.operation.as_str() {
            OPERATION_BIND => {
                let packet: BindPacket = serde_json::from_str(text)
                    .map_err(|err| CodecError::Malformed(err.to_string()))?;
                validate_bind(&packet)?;
                Ok(ChannelPacket::Bind(packet))
            }
            OPERATION_BIND_ACK => {
                let packet: BindAckPacket = serde_json::from_str(text)
                    .map_err(|err| CodecError::Malformed(err.to_string()))?;
                validate_bind_ack(&packet)?;
                Ok(ChannelPacket::BindAck(packet))
            }
            OPERATION_KEY_EVENT => {
                let packet: KeyEventPacket = serde_json::from_str(text)
                    .map_err(|err| CodecError::Malformed(err.to_string()))?;
                validate_key_event(&packet)?;
                Ok(ChannelPacket::KeyEvent(packet))
            }
            _ => Err(CodecError::InvalidShape("unknown channel operation")),
        }
    }
}

fn validate_bind(packet: &BindPacket) -> Result<(), CodecError> {
    if packet.version != CHANNEL_VERSION {
        return Err(CodecError::InvalidShape("bind version"));
    }
    if packet.operation != OPERATION_BIND {
        return Err(CodecError::InvalidShape("bind operation"));
    }
    if decode_u128(&packet.channel_id).is_none() {
        return Err(CodecError::InvalidShape("channel_id"));
    }
    if !packet.login.is_valid(KIND_LOGIN)
        || !packet.domain.is_valid(KIND_DOMAIN)
        || !packet.host_instance.is_valid(KIND_HOST_INSTANCE)
        || !packet.host_generation.is_valid(KIND_HOST_GENERATION)
        || !packet.seat.is_valid(KIND_SEAT)
        || !packet
            .input_route_generation
            .is_valid(KIND_INPUT_ROUTE_GENERATION)
        || !packet.keymap_version.is_valid(KIND_KEYMAP_VERSION)
        || !packet
            .reserved_set_generation
            .is_valid(KIND_RESERVED_SET_GENERATION)
    {
        return Err(CodecError::InvalidShape("bind reference"));
    }
    if packet.first_sequence != 1 {
        return Err(CodecError::InvalidShape("bind first_sequence"));
    }
    Ok(())
}

fn validate_bind_ack(packet: &BindAckPacket) -> Result<(), CodecError> {
    if packet.version != CHANNEL_VERSION {
        return Err(CodecError::InvalidShape("bind_ack version"));
    }
    if packet.operation != OPERATION_BIND_ACK {
        return Err(CodecError::InvalidShape("bind_ack operation"));
    }
    if decode_u128(&packet.channel_id).is_none() {
        return Err(CodecError::InvalidShape("channel_id"));
    }
    if !packet.host_instance.is_valid(KIND_HOST_INSTANCE)
        || !packet.host_generation.is_valid(KIND_HOST_GENERATION)
        || !packet
            .input_route_generation
            .is_valid(KIND_INPUT_ROUTE_GENERATION)
    {
        return Err(CodecError::InvalidShape("bind_ack reference"));
    }
    match packet.result.as_str() {
        BIND_ACK_ACCEPTED => {
            if packet.reason.is_some() {
                return Err(CodecError::InvalidShape("accepted bind_ack reason"));
            }
        }
        BIND_ACK_REJECTED => {
            let Some(reason) = packet.reason.as_deref() else {
                return Err(CodecError::InvalidShape("rejected bind_ack reason"));
            };
            if !matches!(
                reason,
                REJECT_REASON_UNAUTHENTICATED
                    | REJECT_REASON_NOT_AVAILABLE
                    | REJECT_REASON_STALE_GENERATION
                    | REJECT_REASON_INVALID_ARGUMENT
            ) {
                return Err(CodecError::InvalidShape("bind_ack reject reason"));
            }
        }
        _ => return Err(CodecError::InvalidShape("bind_ack result")),
    }
    Ok(())
}

fn validate_key_event(packet: &KeyEventPacket) -> Result<(), CodecError> {
    if packet.version != CHANNEL_VERSION {
        return Err(CodecError::InvalidShape("key_event version"));
    }
    if packet.operation != OPERATION_KEY_EVENT {
        return Err(CodecError::InvalidShape("key_event operation"));
    }
    if decode_u128(&packet.channel_id).is_none() {
        return Err(CodecError::InvalidShape("channel_id"));
    }
    if !packet.seat.is_valid(KIND_SEAT)
        || !packet
            .input_route_generation
            .is_valid(KIND_INPUT_ROUTE_GENERATION)
        || !packet.keymap_version.is_valid(KIND_KEYMAP_VERSION)
        || !packet
            .reserved_set_generation
            .is_valid(KIND_RESERVED_SET_GENERATION)
    {
        return Err(CodecError::InvalidShape("key_event reference"));
    }
    if packet.state != "pressed" && packet.state != "released" {
        return Err(CodecError::InvalidShape("key_event state"));
    }
    if packet.sequence == 0 {
        return Err(CodecError::InvalidShape("key_event sequence"));
    }
    Ok(())
}

impl Serialize for ChannelPacket {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            ChannelPacket::Bind(packet) => packet.serialize(serializer),
            ChannelPacket::BindAck(packet) => packet.serialize(serializer),
            ChannelPacket::KeyEvent(packet) => packet.serialize(serializer),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bind_packet() -> BindPacket {
        BindPacket {
            version: 1,
            operation: OPERATION_BIND.to_string(),
            channel_id: encode_u128(7),
            login: Ref::opaque(KIND_LOGIN, 1, 1),
            domain: Ref::opaque(KIND_DOMAIN, 1, 1),
            host_instance: Ref::opaque(KIND_HOST_INSTANCE, 1, 1),
            host_generation: Ref::opaque_with_generation(
                KIND_HOST_GENERATION,
                1,
                &hex_bytes(&[9u8; 16]),
            ),
            seat: Ref::opaque(KIND_SEAT, 1, 1),
            input_route_generation: Ref::opaque(KIND_INPUT_ROUTE_GENERATION, 1, 2),
            keymap_version: Ref::opaque(KIND_KEYMAP_VERSION, 1, 1),
            reserved_set_generation: Ref::opaque(KIND_RESERVED_SET_GENERATION, 1, 1),
            first_sequence: 1,
        }
    }

    #[test]
    fn channel_packet_roundtrips_and_rejects_strict_shape_violations() {
        let bind = ChannelPacket::Bind(bind_packet());
        let encoded = bind.encode().expect("encode");
        assert_eq!(ChannelPacket::decode(&encoded).expect("decode"), bind);

        let text = String::from_utf8(encoded).expect("utf8");
        let duplicate = text.replacen("{", "{\"version\":1,", 1);
        assert_eq!(
            ChannelPacket::decode(duplicate.as_bytes()).unwrap_err(),
            CodecError::DuplicateKey
        );
        let unknown = text.replacen("{", "{\"extra\":0,", 1);
        assert!(matches!(
            ChannelPacket::decode(unknown.as_bytes()).unwrap_err(),
            CodecError::Malformed(_)
        ));
        let trailing = format!("{text} {{}}");
        assert!(matches!(
            ChannelPacket::decode(trailing.as_bytes()).unwrap_err(),
            CodecError::Malformed(_)
        ));
        let oversize = vec![b' '; MAX_CHANNEL_PACKET + 1];
        assert_eq!(
            ChannelPacket::decode(&oversize).unwrap_err(),
            CodecError::TooLarge
        );
        let not_utf8 = [0xff, 0xfe];
        assert_eq!(
            ChannelPacket::decode(&not_utf8).unwrap_err(),
            CodecError::NotUtf8
        );
        let mut missing = bind_packet();
        missing.operation = OPERATION_BIND.to_string();
        let value = serde_json::to_value(&missing).expect("value");
        let mut object = value.as_object().cloned().expect("object");
        object.remove("keymap_version");
        let body = serde_json::to_vec(&object).expect("json");
        assert!(ChannelPacket::decode(&body).is_err());
    }

    #[test]
    fn combinations_are_normalized_as_a_full_replacement_set() {
        let normalized = normalize_combinations(vec![vec![33, 32, 33], vec![31], vec![32, 33]])
            .expect("normalize");
        assert_eq!(
            normalized,
            vec![
                KeyCombination { keycodes: vec![31] },
                KeyCombination {
                    keycodes: vec![32, 33]
                },
            ]
        );
        assert_eq!(
            normalize_combinations(vec![vec![]]).unwrap_err(),
            Cr2ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn ref_encoding_rejects_uppercase_zero_and_wrong_length() {
        assert!(decode_u128(&encode_u128(1)).is_some());
        assert!(decode_u128("00000000000000000000000000000000").is_none());
        assert!(decode_u128(&encode_u128(0xabcd).to_uppercase()).is_none());
        assert!(decode_u128("01").is_none());
        let seat = Ref::opaque(KIND_SEAT, 1, 1);
        assert!(seat.is_valid(KIND_SEAT));
        assert!(!seat.is_valid(KIND_LOGIN));
    }
}
