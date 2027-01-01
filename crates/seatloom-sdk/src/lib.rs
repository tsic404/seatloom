//! Seatloom compositor SDK: a safe Rust client for the producer protocol.
//!
//! The SDK owns local connections, request IDs, event queues and FD copies; it
//! never owns server authorization or invents release/presentation events.

pub mod client;
pub mod error;
pub mod event;
#[cfg(feature = "extension-author")]
pub mod extension_author;
pub mod transport;

pub use client::{BufferHandle, Client, ConnectOptions, EventMode};
pub use error::SdkError;
pub use event::{Event, EventKind};
