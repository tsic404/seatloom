//! Seatloom platform client boundary for C-36.
//!
//! `libseatloom` is the C-R2 client a login's current Host uses to read the
//! system seat control view and to complete the private keyboard channel
//! handshake. It is never an authority: it only carries server-proven
//! contexts and descriptors and verifies the fixed peer on its own end.

pub mod channel;
pub mod client;
pub mod process;

pub use channel::{BindRejectReason, ChannelError, HostInputChannel, HostLaunchContext};
pub use client::{ClientError, HostControlClient, OpenedHostInputChannel};
pub use process::ProcessInstance;
