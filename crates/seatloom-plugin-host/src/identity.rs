//! Opaque references, generations and validated identifiers.
//!
//! Extensions only ever see opaque handles and validated identifiers. Protocol
//! raw IDs, device nodes and window-tree nodes never cross the host boundary.

use std::fmt;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentifierError {
    #[error("identifier length is outside 1..=64 bytes")]
    Length,
    #[error("identifier contains a character outside [a-z0-9._-]")]
    Character,
}

macro_rules! opaque_ref {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(u64);

        impl $name {
            /// Zero is reserved for "absent" and is rejected on construction.
            pub const fn from_raw(raw: u64) -> Option<Self> {
                if raw == 0 {
                    None
                } else {
                    Some(Self(raw))
                }
            }

            pub const fn raw(self) -> u64 {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_u64(self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = u64::deserialize(deserializer)?;
                Self::from_raw(raw).ok_or_else(|| D::Error::custom("reference must not be zero"))
            }
        }
    };
}

macro_rules! identifier {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, IdentifierError> {
                let text = text.into();
                if text.is_empty() || text.len() > 64 {
                    return Err(IdentifierError::Length);
                }
                let valid = text.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'-' | b'_')
                });
                if !valid {
                    return Err(IdentifierError::Character);
                }
                Ok(Self(text))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::new(text).map_err(D::Error::custom)
            }
        }
    };
}

opaque_ref!(
    /// Opaque session reference issued by the compositor for this connection.
    SessionReference
);
opaque_ref!(
    /// Generation of the compositor-verified session binding.
    SessionGeneration
);
opaque_ref!(
    /// Generation of the restricted compositor-host channel.
    ConnectionGeneration
);
opaque_ref!(
    /// Opaque per-session instance reference assigned by the host.
    InstanceReference
);
opaque_ref!(
    /// Generation of one instance; credentials and results bind to it.
    InstanceGeneration
);
opaque_ref!(
    /// Revision of the accepted instance configuration.
    ConfigRevision
);
opaque_ref!(
    /// Generation of the accepted instance configuration; a switch bumps it.
    ConfigGeneration
);
opaque_ref!(
    /// Request correlation identifier chosen by the compositor.
    RequestId
);
opaque_ref!(
    /// Monotonic revision of one invocation request.
    RequestRevision
);
opaque_ref!(
    /// Revision of a published session view snapshot.
    SnapshotRevision
);
opaque_ref!(
    /// Generation of a capability projection; revocation invalidates it.
    CapabilityGeneration
);
opaque_ref!(
    /// Opaque Window/Surface reference owned by the compositor.
    ObjectReference
);
opaque_ref!(
    /// Generation of one Window/Surface object.
    ObjectGeneration
);
opaque_ref!(
    /// Opaque reference to the output view associated with this session.
    OutputViewReference
);
opaque_ref!(
    /// Opaque reference to the bound compositor target.
    TargetReference
);
opaque_ref!(
    /// Generation of the bound target.
    TargetGeneration
);
opaque_ref!(
    /// Identifier of a held pixel read ticket.
    ReadTicketId
);

identifier!(
    /// Package identity kept in the install registration.
    PackageId
);
identifier!(
    /// Entry identity inside a package manifest.
    EntryId
);
identifier!(
    /// Capability identity used by negotiation and manifests.
    CapabilityId
);
identifier!(
    /// Action identity permitted by a capability projection.
    ActionId
);
identifier!(
    /// Declared purpose of a capability projection or pixel grant.
    Purpose
);
identifier!(
    /// Declared node name inside an effect graph.
    NodeName
);
identifier!(
    /// Declared parameter name inside an entry schema.
    ParamName
);
identifier!(
    /// Monotonic clock identity carried by deadlines.
    ClockId
);

/// Reading of the shared monotonic clock, in opaque ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MonotonicTick(pub u64);

impl MonotonicTick {
    pub const ZERO: Self = Self(0);

    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, delta: u64) -> Option<Self> {
        self.0.checked_add(delta).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_is_reserved_for_opaque_references() {
        assert!(SessionReference::from_raw(0).is_none());
        let reference = SessionReference::from_raw(7).expect("non-zero");
        assert_eq!(reference.raw(), 7);
        assert_eq!(format!("{reference:?}"), "SessionReference(7)");
        let encoded = serde_json::to_string(&reference).expect("encode");
        assert_eq!(encoded, "7");
        let decoded: SessionReference = serde_json::from_str("7").expect("decode");
        assert_eq!(decoded, reference);
        assert!(serde_json::from_str::<SessionReference>("0").is_err());
    }

    #[test]
    fn identifiers_validate_length_and_characters() {
        assert_eq!(CapabilityId::new(""), Err(IdentifierError::Length));
        assert_eq!(
            CapabilityId::new("a".repeat(65)),
            Err(IdentifierError::Length)
        );
        assert_eq!(CapabilityId::new("Upper"), Err(IdentifierError::Character));
        let id = CapabilityId::new("focus-border.v1").expect("valid");
        assert_eq!(id.as_str(), "focus-border.v1");
        assert_eq!(format!("{id}"), "focus-border.v1");
        assert_eq!(format!("{id:?}"), "CapabilityId(focus-border.v1)");
        let encoded = serde_json::to_string(&id).expect("encode");
        let decoded: CapabilityId = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, id);
        assert!(serde_json::from_str::<CapabilityId>("\"Bad!\"").is_err());
    }

    #[test]
    fn monotonic_ticks_order_and_checked_add() {
        assert_eq!(MonotonicTick::ZERO.raw(), 0);
        let tick = MonotonicTick::new(10).checked_add(5).expect("no overflow");
        assert_eq!(tick.raw(), 15);
        assert!(MonotonicTick::new(u64::MAX).checked_add(1).is_none());
        assert!(MonotonicTick::new(1) < MonotonicTick::new(2));
    }
}
