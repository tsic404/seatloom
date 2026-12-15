use crate::error::WireError;

/// Little-endian marker for the Seatloom producer protocol.
pub const MAGIC: u32 = 0x534c_4d31;
pub const PROTOCOL_MAJOR: u16 = 1;
pub const PROTOCOL_MINOR: u16 = 0;
pub const HEADER_LEN: usize = 32;
pub const MAX_PAYLOAD: usize = 1024 * 1024;
pub const MAX_FDS: usize = 16;

/// Message kind carried in the fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Kind {
    Hello = 1,
    Welcome = 2,
    Unsupported = 3,
    ActivateProducer = 4,
    ProducerActive = 5,
    GetOutputs = 6,
    Outputs = 7,
    GetCapabilities = 8,
    Capabilities = 9,
    Close = 10,
    CloseAck = 11,
    RegisterBuffer = 12,
    BufferRegistered = 13,
    ReleaseBuffer = 14,
    BufferRetired = 15,
    BufferDestroyed = 16,
    SubmitBuffer = 17,
    Accepted = 18,
    Presented = 19,
    Discarded = 20,
    BufferReusable = 21,
    OutputsChanged = 22,
    CapabilitiesChanged = 23,
    Revoked = 24,
    Error = 25,
    InputEvent = 26,
}

impl Kind {
    pub fn code(self) -> u16 {
        self as u16
    }

    pub fn from_code(code: u16) -> Result<Self, WireError> {
        let kind = match code {
            1 => Kind::Hello,
            2 => Kind::Welcome,
            3 => Kind::Unsupported,
            4 => Kind::ActivateProducer,
            5 => Kind::ProducerActive,
            6 => Kind::GetOutputs,
            7 => Kind::Outputs,
            8 => Kind::GetCapabilities,
            9 => Kind::Capabilities,
            10 => Kind::Close,
            11 => Kind::CloseAck,
            12 => Kind::RegisterBuffer,
            13 => Kind::BufferRegistered,
            14 => Kind::ReleaseBuffer,
            15 => Kind::BufferRetired,
            16 => Kind::BufferDestroyed,
            17 => Kind::SubmitBuffer,
            18 => Kind::Accepted,
            19 => Kind::Presented,
            20 => Kind::Discarded,
            21 => Kind::BufferReusable,
            22 => Kind::OutputsChanged,
            23 => Kind::CapabilitiesChanged,
            24 => Kind::Revoked,
            25 => Kind::Error,
            26 => Kind::InputEvent,
            other => return Err(WireError::UnknownKind(other)),
        };
        Ok(kind)
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Hello => "hello",
            Kind::Welcome => "welcome",
            Kind::Unsupported => "unsupported",
            Kind::ActivateProducer => "activate_producer",
            Kind::ProducerActive => "producer_active",
            Kind::GetOutputs => "get_outputs",
            Kind::Outputs => "outputs",
            Kind::GetCapabilities => "get_capabilities",
            Kind::Capabilities => "capabilities",
            Kind::Close => "close",
            Kind::CloseAck => "close_ack",
            Kind::RegisterBuffer => "register_buffer",
            Kind::BufferRegistered => "buffer_registered",
            Kind::ReleaseBuffer => "release_buffer",
            Kind::BufferRetired => "buffer_retired",
            Kind::BufferDestroyed => "buffer_destroyed",
            Kind::SubmitBuffer => "submit_buffer",
            Kind::Accepted => "accepted",
            Kind::Presented => "presented",
            Kind::Discarded => "discarded",
            Kind::BufferReusable => "buffer_reusable",
            Kind::OutputsChanged => "outputs_changed",
            Kind::CapabilitiesChanged => "capabilities_changed",
            Kind::Revoked => "revoked",
            Kind::Error => "error",
            Kind::InputEvent => "input_event",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let kind = match name {
            "hello" => Kind::Hello,
            "welcome" => Kind::Welcome,
            "unsupported" => Kind::Unsupported,
            "activate_producer" => Kind::ActivateProducer,
            "producer_active" => Kind::ProducerActive,
            "get_outputs" => Kind::GetOutputs,
            "outputs" => Kind::Outputs,
            "get_capabilities" => Kind::GetCapabilities,
            "capabilities" => Kind::Capabilities,
            "close" => Kind::Close,
            "close_ack" => Kind::CloseAck,
            "register_buffer" => Kind::RegisterBuffer,
            "buffer_registered" => Kind::BufferRegistered,
            "release_buffer" => Kind::ReleaseBuffer,
            "buffer_retired" => Kind::BufferRetired,
            "buffer_destroyed" => Kind::BufferDestroyed,
            "submit_buffer" => Kind::SubmitBuffer,
            "accepted" => Kind::Accepted,
            "presented" => Kind::Presented,
            "discarded" => Kind::Discarded,
            "buffer_reusable" => Kind::BufferReusable,
            "outputs_changed" => Kind::OutputsChanged,
            "capabilities_changed" => Kind::CapabilitiesChanged,
            "revoked" => Kind::Revoked,
            "error" => Kind::Error,
            "input_event" => Kind::InputEvent,
            _ => return None,
        };
        Some(kind)
    }

    /// Requests are client-to-daemon messages that carry a non-zero request ID.
    pub fn is_request(self) -> bool {
        matches!(
            self,
            Kind::Hello
                | Kind::ActivateProducer
                | Kind::GetOutputs
                | Kind::GetCapabilities
                | Kind::Close
                | Kind::RegisterBuffer
                | Kind::ReleaseBuffer
                | Kind::SubmitBuffer
        )
    }

    /// Asynchronous events carry a payload `event_id` and a `request_complete`
    /// flag where the request association applies.
    pub fn is_event(self) -> bool {
        matches!(
            self,
            Kind::Accepted
                | Kind::Presented
                | Kind::Discarded
                | Kind::BufferReusable
                | Kind::BufferRetired
                | Kind::BufferDestroyed
                | Kind::OutputsChanged
                | Kind::CapabilitiesChanged
                | Kind::Revoked
                | Kind::InputEvent
        )
    }
}

/// Fixed 32-byte record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub major: u16,
    pub minor: u16,
    pub kind: Kind,
    pub flags: u16,
    pub payload_bytes: u32,
    pub fd_count: u16,
    pub request_id: u64,
    pub generation: u32,
}

impl Header {
    pub fn new(
        kind: Kind,
        request_id: u64,
        generation: u32,
        payload_bytes: usize,
        fd_count: usize,
    ) -> Self {
        Header {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR,
            kind,
            flags: 0,
            payload_bytes: payload_bytes as u32,
            fd_count: fd_count as u16,
            request_id,
            generation,
        }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC.to_le_bytes());
        out[4..6].copy_from_slice(&self.major.to_le_bytes());
        out[6..8].copy_from_slice(&self.minor.to_le_bytes());
        out[8..10].copy_from_slice(&self.kind.code().to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_bytes.to_le_bytes());
        out[16..18].copy_from_slice(&self.fd_count.to_le_bytes());
        // out[18..20] reserved, stays zero
        out[20..28].copy_from_slice(&self.request_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.generation.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < HEADER_LEN {
            return Err(WireError::Truncated);
        }
        let magic = u32::from_le_bytes(bytes[0..4].try_into().expect("slice length"));
        if magic != MAGIC {
            return Err(WireError::BadMagic);
        }
        let major = u16::from_le_bytes(bytes[4..6].try_into().expect("slice length"));
        let minor = u16::from_le_bytes(bytes[6..8].try_into().expect("slice length"));
        let kind = Kind::from_code(u16::from_le_bytes(
            bytes[8..10].try_into().expect("slice length"),
        ))?;
        let flags = u16::from_le_bytes(bytes[10..12].try_into().expect("slice length"));
        if flags != 0 {
            return Err(WireError::UnknownFlags);
        }
        let payload_bytes = u32::from_le_bytes(bytes[12..16].try_into().expect("slice length"));
        let fd_count = u16::from_le_bytes(bytes[16..18].try_into().expect("slice length"));
        let reserved = u16::from_le_bytes(bytes[18..20].try_into().expect("slice length"));
        if reserved != 0 {
            return Err(WireError::ReservedNonzero);
        }
        if payload_bytes as usize > MAX_PAYLOAD {
            return Err(WireError::PayloadTooLarge);
        }
        if fd_count as usize > MAX_FDS {
            return Err(WireError::TooManyFds);
        }
        if major != PROTOCOL_MAJOR {
            return Err(WireError::UnsupportedMajor(major));
        }
        Ok(Header {
            major,
            minor,
            kind,
            flags,
            payload_bytes,
            fd_count,
            request_id: u64::from_le_bytes(bytes[20..28].try_into().expect("slice length")),
            generation: u32::from_le_bytes(bytes[28..32].try_into().expect("slice length")),
        })
    }
}

/// Split a record into its header and payload, rejecting a record whose length
/// disagrees with the header or whose FD count disagrees with the received
/// descriptors.
pub fn parse_record(bytes: &[u8], received_fds: usize) -> Result<(Header, &[u8]), WireError> {
    let header = Header::decode(bytes)?;
    let expected = HEADER_LEN + header.payload_bytes as usize;
    if bytes.len() < expected {
        return Err(WireError::Truncated);
    }
    if bytes.len() > expected {
        return Err(WireError::TrailingBytes);
    }
    if header.fd_count as usize != received_fds {
        return Err(WireError::FdCountMismatch);
    }
    Ok((header, &bytes[HEADER_LEN..]))
}
