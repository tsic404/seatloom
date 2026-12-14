use seatloom_protocol::Reason;
use thiserror::Error;

/// SDK status values. Wire reasons map one-to-one; `Disconnected`, `Timeout`
/// and `Io` are local states.
#[derive(Debug, Error)]
pub enum SdkError {
    #[error("invalid argument or protocol state")]
    Invalid,
    #[error("unsupported by the negotiated protocol")]
    Unsupported,
    #[error("resource or authorization unavailable")]
    Unavailable,
    #[error("fence or resource not ready")]
    NotReady,
    #[error("full snapshot required")]
    ResyncRequired,
    #[error("request queue is full")]
    Backpressure,
    #[error("budget exceeded")]
    BudgetExceeded,
    #[error("acquire fence timed out")]
    FenceTimeout,
    #[error("device lost")]
    DeviceLost,
    #[error("conflict with an in-flight request or object")]
    Conflict,
    #[error("connection or object is busy")]
    Busy,
    #[error("effect compilation failed")]
    CompileFailed,
    #[error("connection is disconnected")]
    Disconnected,
    #[error("request timed out")]
    Timeout,
    #[error("transport error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol violation: {0}")]
    Protocol(String),
}

impl SdkError {
    /// Map a wire reason to the SDK status. Unknown optional reasons map to
    /// `Unsupported`.
    pub fn from_reason(reason: Reason) -> SdkError {
        match reason {
            Reason::Invalid => SdkError::Invalid,
            Reason::Unsupported => SdkError::Unsupported,
            Reason::Unavailable => SdkError::Unavailable,
            Reason::NotReady => SdkError::NotReady,
            Reason::ResyncRequired => SdkError::ResyncRequired,
            Reason::Backpressure => SdkError::Backpressure,
            Reason::BudgetExceeded => SdkError::BudgetExceeded,
            Reason::FenceTimeout => SdkError::FenceTimeout,
            Reason::DeviceLost => SdkError::DeviceLost,
            Reason::Conflict => SdkError::Conflict,
            Reason::Busy => SdkError::Busy,
            Reason::CompileFailed => SdkError::CompileFailed,
        }
    }
}
