//! Seatloom producer protocol wire format.
//!
//! The protocol is a record-oriented local transport: one header plus one TLV
//! payload per `AF_UNIX` `SOCK_SEQPACKET` record, with ancillary file
//! descriptors passed through `SCM_RIGHTS`. Message kinds are the producer
//! protocol requests, responses and asynchronous events. This crate is the
//! single source of truth for that encoding; the daemon and the SDK both use
//! it.
//!
//! Wire protocol status: the message catalog follows the C-107–C-109 draft
//! anchored at `tsic/lume-design@12f78c2d259b07933aaa653c95045e824461e465`.
//! It is not publicly announced; recheck the encoding against the merged
//! specification before claiming public compatibility.

pub mod error;
pub mod fence;
pub mod fixtures;
pub mod header;
pub mod message;
pub mod pixel;
pub mod tlv;
pub mod worker;

pub use error::WireError;
pub use header::{
    parse_record, Header, Kind, HEADER_LEN, MAGIC, MAX_FDS, MAX_PAYLOAD, PROTOCOL_MAJOR,
    PROTOCOL_MINOR,
};
pub use message::*;
pub use pixel::{pixel_bytes_digest, pixel_content_digest};
pub use tlv::{Tlv, TlvReader, TlvWriter, Value};
pub use worker::*;
