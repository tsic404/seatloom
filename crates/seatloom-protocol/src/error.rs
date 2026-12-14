use thiserror::Error;

/// A protocol encoding or decoding failure.
///
/// Every variant has a stable string code used by the conformance fixtures and
/// by the daemon's diagnostics. The code never carries payload content.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("truncated message")]
    Truncated,
    #[error("fd count does not match received descriptors")]
    FdCountMismatch,
    #[error("bad magic")]
    BadMagic,
    #[error("reserved field is nonzero")]
    ReservedNonzero,
    #[error("unknown header flags")]
    UnknownFlags,
    #[error("unknown message kind {0}")]
    UnknownKind(u16),
    #[error("unsupported major version {0}")]
    UnsupportedMajor(u16),
    #[error("payload exceeds the protocol limit")]
    PayloadTooLarge,
    #[error("fd count exceeds the protocol limit")]
    TooManyFds,
    #[error("trailing bytes after payload")]
    TrailingBytes,
    #[error("unknown TLV type {0}")]
    UnknownType(u8),
    #[error("unknown required tag {0}")]
    UnknownRequiredTag(u16),
    #[error("duplicate tag {0}")]
    DuplicateTag(u16),
    #[error("wrong type for tag {0}")]
    WrongType(u16),
    #[error("missing required field {0}")]
    MissingField(u16),
    #[error("invalid value")]
    InvalidValue,
    #[error("bad utf8")]
    BadUtf8,
    #[error("field too long")]
    TooLong,
    #[error("nested TLV depth exceeded")]
    DepthExceeded,
    #[error("too many list items")]
    TooManyItems,
    #[error("invalid version range")]
    InvalidVersionRange,
    #[error("malformed hello payload")]
    MalformedHello,
    #[error("unknown error code {0}")]
    UnknownErrorCode(u16),
    #[error("unknown discard reason {0}")]
    UnknownDiscardReason(u16),
    #[error("unknown reuse reason {0}")]
    UnknownReuseReason(u16),
}

impl WireError {
    /// Stable, content-free code for fixtures and diagnostics.
    pub fn code(&self) -> &'static str {
        match self {
            WireError::Truncated => "truncated",
            WireError::BadMagic => "bad_magic",
            WireError::ReservedNonzero => "reserved_nonzero",
            WireError::UnknownFlags => "unknown_flags",
            WireError::UnknownKind(_) => "unknown_kind",
            WireError::UnsupportedMajor(_) => "unsupported_major",
            WireError::PayloadTooLarge => "payload_too_large",
            WireError::TooManyFds => "too_many_fds",
            WireError::TrailingBytes => "trailing_bytes",
            WireError::UnknownType(_) => "unknown_type",
            WireError::UnknownRequiredTag(_) => "unknown_required_tag",
            WireError::DuplicateTag(_) => "duplicate_tag",
            WireError::WrongType(_) => "wrong_type",
            WireError::MissingField(_) => "missing_field",
            WireError::InvalidValue => "invalid_value",
            WireError::BadUtf8 => "bad_utf8",
            WireError::TooLong => "too_long",
            WireError::DepthExceeded => "depth_exceeded",
            WireError::TooManyItems => "too_many_items",
            WireError::InvalidVersionRange => "invalid_version_range",
            WireError::MalformedHello => "malformed_hello",
            WireError::UnknownErrorCode(_) => "unknown_error_code",
            WireError::UnknownDiscardReason(_) => "unknown_discard_reason",
            WireError::UnknownReuseReason(_) => "unknown_reuse_reason",
            WireError::FdCountMismatch => "fd_count_mismatch",
        }
    }
}
