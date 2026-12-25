//! One-time producer registration credentials.
//!
//! A credential is an opaque byte string of at most 4096 bytes. It binds the
//! verified login instance/generation, the process instance/generation proven
//! by the service manager, the producer role/purpose, the target domain and
//! seat, the renderer generation current at issuance, the issuer generation,
//! the issuance/expiry times and a single-use nonce. The authority signs it
//! with a key no user process holds; user processes only carry the bytes.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

pub const CREDENTIAL_MAGIC: [u8; 4] = *b"SLCR";
pub const CREDENTIAL_VERSION: u8 = 2;
/// Body bytes plus the 32-byte MAC tag.
pub const CREDENTIAL_LEN: usize = 129;
pub const MAX_CREDENTIAL_LEN: usize = 4096;
pub const MAX_CREDENTIAL_TTL_NS: u64 = 30_000_000_000;

/// Role value for a compositor or third-party producer supplying a Domain
/// output.
pub const ROLE_COMPOSITOR: u16 = 1;
/// Purpose value for a graphical desktop session producer.
pub const PURPOSE_DESKTOP: u16 = 1;

/// Byte offsets of the signed fields inside a credential body.
mod offsets {
    pub const ISSUE: usize = 5;
    pub const LOGIN: usize = 9;
    pub const LOGIN_GEN: usize = 17;
    pub const PID: usize = 21;
    pub const START: usize = 25;
    pub const UID: usize = 33;
    pub const ROLE: usize = 37;
    pub const PURPOSE: usize = 39;
    pub const DOMAIN: usize = 41;
    pub const SEAT: usize = 49;
    pub const ISSUED: usize = 57;
    pub const EXPIRES: usize = 65;
    pub const NONCE: usize = 73;
    pub const RENDERER_GEN: usize = 89;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialClaims {
    pub issuer_generation: u32,
    pub login_instance: u64,
    pub login_generation: u32,
    pub process_pid: u32,
    pub process_start_time: u64,
    pub uid: u32,
    pub role: u16,
    pub purpose: u16,
    pub domain: u64,
    pub seat: u64,
    pub issued_at_ns: u64,
    pub expires_at_ns: u64,
    pub nonce: [u8; 16],
    /// Renderer generation in force when the credential was issued. The
    /// producer is bound to this value at activation; it is never filled
    /// from the domain's current ledger map.
    pub renderer_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CredentialError {
    #[error("malformed credential")]
    Malformed,
    #[error("credential signature is invalid")]
    BadSignature,
}

/// Signs and verifies registration credentials.
#[derive(Clone)]
pub struct CredentialSigner {
    key: [u8; 32],
    issuer_generation: u32,
}

impl CredentialSigner {
    pub fn new(key: [u8; 32], issuer_generation: u32) -> Self {
        CredentialSigner {
            key,
            issuer_generation,
        }
    }

    pub fn random(issuer_generation: u32) -> Self {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        CredentialSigner {
            key,
            issuer_generation,
        }
    }

    pub fn issuer_generation(&self) -> u32 {
        self.issuer_generation
    }

    pub fn issue(&self, claims: &CredentialClaims) -> Result<Vec<u8>, CredentialError> {
        if claims.expires_at_ns < claims.issued_at_ns
            || claims.expires_at_ns - claims.issued_at_ns > MAX_CREDENTIAL_TTL_NS
        {
            return Err(CredentialError::Malformed);
        }
        let mut bytes = Vec::with_capacity(CREDENTIAL_LEN);
        bytes.extend_from_slice(&CREDENTIAL_MAGIC);
        bytes.push(CREDENTIAL_VERSION);
        bytes.extend_from_slice(&claims.issuer_generation.to_le_bytes());
        bytes.extend_from_slice(&claims.login_instance.to_le_bytes());
        bytes.extend_from_slice(&claims.login_generation.to_le_bytes());
        bytes.extend_from_slice(&claims.process_pid.to_le_bytes());
        bytes.extend_from_slice(&claims.process_start_time.to_le_bytes());
        bytes.extend_from_slice(&claims.uid.to_le_bytes());
        bytes.extend_from_slice(&claims.role.to_le_bytes());
        bytes.extend_from_slice(&claims.purpose.to_le_bytes());
        bytes.extend_from_slice(&claims.domain.to_le_bytes());
        bytes.extend_from_slice(&claims.seat.to_le_bytes());
        bytes.extend_from_slice(&claims.issued_at_ns.to_le_bytes());
        bytes.extend_from_slice(&claims.expires_at_ns.to_le_bytes());
        bytes.extend_from_slice(&claims.nonce);
        bytes.extend_from_slice(&claims.renderer_generation.to_le_bytes());
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(&bytes);
        bytes.extend_from_slice(&mac.finalize().into_bytes());
        debug_assert_eq!(bytes.len(), CREDENTIAL_LEN);
        Ok(bytes)
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<CredentialClaims, CredentialError> {
        if bytes.len() != CREDENTIAL_LEN {
            return Err(CredentialError::Malformed);
        }
        let (body, tag) = bytes.split_at(CREDENTIAL_LEN - 32);
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(body);
        mac.verify_slice(tag)
            .map_err(|_| CredentialError::BadSignature)?;
        if body[0..4] != CREDENTIAL_MAGIC || body[4] != CREDENTIAL_VERSION {
            return Err(CredentialError::Malformed);
        }
        let claims = CredentialClaims {
            issuer_generation: u32::from_le_bytes(
                body[offsets::ISSUE..offsets::LOGIN]
                    .try_into()
                    .expect("checked length"),
            ),
            login_instance: u64::from_le_bytes(
                body[offsets::LOGIN..offsets::LOGIN_GEN]
                    .try_into()
                    .expect("checked length"),
            ),
            login_generation: u32::from_le_bytes(
                body[offsets::LOGIN_GEN..offsets::PID]
                    .try_into()
                    .expect("checked length"),
            ),
            process_pid: u32::from_le_bytes(
                body[offsets::PID..offsets::START]
                    .try_into()
                    .expect("checked length"),
            ),
            process_start_time: u64::from_le_bytes(
                body[offsets::START..offsets::UID]
                    .try_into()
                    .expect("checked length"),
            ),
            uid: u32::from_le_bytes(
                body[offsets::UID..offsets::ROLE]
                    .try_into()
                    .expect("checked length"),
            ),
            role: u16::from_le_bytes(
                body[offsets::ROLE..offsets::PURPOSE]
                    .try_into()
                    .expect("checked length"),
            ),
            purpose: u16::from_le_bytes(
                body[offsets::PURPOSE..offsets::DOMAIN]
                    .try_into()
                    .expect("checked length"),
            ),
            domain: u64::from_le_bytes(
                body[offsets::DOMAIN..offsets::SEAT]
                    .try_into()
                    .expect("checked length"),
            ),
            seat: u64::from_le_bytes(
                body[offsets::SEAT..offsets::ISSUED]
                    .try_into()
                    .expect("checked length"),
            ),
            issued_at_ns: u64::from_le_bytes(
                body[offsets::ISSUED..offsets::EXPIRES]
                    .try_into()
                    .expect("checked length"),
            ),
            expires_at_ns: u64::from_le_bytes(
                body[offsets::EXPIRES..offsets::NONCE]
                    .try_into()
                    .expect("checked length"),
            ),
            nonce: body[offsets::NONCE..offsets::NONCE + 16]
                .try_into()
                .expect("checked length"),
            renderer_generation: u64::from_le_bytes(
                body[offsets::RENDERER_GEN..offsets::RENDERER_GEN + 8]
                    .try_into()
                    .expect("checked length"),
            ),
        };
        Ok(claims)
    }
}
