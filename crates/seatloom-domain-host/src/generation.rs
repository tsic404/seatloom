use std::fmt;

use serde::de::Error as DeError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

fn encode_hex(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex(text: &str) -> Result<[u8; 16], String> {
    let raw = text.as_bytes();
    if raw.len() != 32 {
        return Err("expected 32 hex characters".to_string());
    }
    let mut bytes = [0u8; 16];
    for (index, slot) in bytes.iter_mut().enumerate() {
        let high = hex_nibble(raw[index * 2])?;
        let low = hex_nibble(raw[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Ok(bytes)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid hex character".to_string()),
    }
}

macro_rules! opaque_identifier {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        ///
        /// Zero is reserved for "absent" and is rejected on construction,
        /// deserialization and decoding.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            pub const ZERO: Self = Self([0u8; 16]);

            /// Construct from raw bytes, rejecting the all-zero value.
            pub fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
                if bytes == [0u8; 16] {
                    None
                } else {
                    Some(Self(bytes))
                }
            }

            /// Raw bytes as stored.
            pub fn as_bytes(&self) -> [u8; 16] {
                self.0
            }

            /// Draw a fresh non-zero 128-bit value.
            pub fn random() -> Self {
                use rand::RngCore;
                loop {
                    let mut bytes = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut bytes);
                    if bytes != [0u8; 16] {
                        return Self(bytes);
                    }
                }
            }

            pub fn is_zero(&self) -> bool {
                self.0 == [0u8; 16]
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), encode_hex(&self.0))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&encode_hex(&self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&encode_hex(&self.0))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                let bytes = decode_hex(&text).map_err(D::Error::custom)?;
                Self::from_bytes(bytes)
                    .ok_or_else(|| D::Error::custom("identifier must not be zero"))
            }
        }
    };
}

opaque_identifier!(
    HostGeneration,
    "Opaque 128-bit generation of one supervised domain host instance."
);
opaque_identifier!(
    LaunchId,
    "Session-assigned 128-bit launch identifier, never reused within a login generation."
);
opaque_identifier!(
    LaunchSlot,
    "One-time 128-bit registration reference issued by a prepared launch."
);
opaque_identifier!(
    EndpointRef,
    "Opaque 128-bit reference of one protocol endpoint instance."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_is_rejected() {
        assert!(HostGeneration::from_bytes([0u8; 16]).is_none());
        assert!(LaunchId::from_bytes([0u8; 16]).is_none());
        assert!(LaunchSlot::from_bytes([0u8; 16]).is_none());
        assert!(EndpointRef::from_bytes([0u8; 16]).is_none());
    }

    #[test]
    fn json_round_trip_preserves_bytes() {
        let value = HostGeneration::random();
        let text = serde_json::to_string(&value).expect("serialize");
        assert_eq!(text.len(), 34);
        let parsed: HostGeneration = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(parsed, value);
    }

    #[test]
    fn json_rejects_zero_and_bad_text() {
        let zero = format!("\"{}\"", "0".repeat(32));
        assert!(serde_json::from_str::<LaunchId>(&zero).is_err());
        assert!(serde_json::from_str::<LaunchSlot>("\"abc\"").is_err());
        assert!(
            serde_json::from_str::<HostGeneration>("\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"").is_err()
        );
    }

    #[test]
    fn display_is_hex() {
        let bytes = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let id = HostGeneration::from_bytes(bytes).expect("nonzero");
        assert_eq!(id.to_string(), "000102030405060708090a0b0c0d0e0f");
        assert!(!id.is_zero());
    }
}
