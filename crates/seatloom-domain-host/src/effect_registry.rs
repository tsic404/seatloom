//! Package registration, protected supervisor state and distribution index
//! verification (C-R10-P2, C-R10-P3, C-R10-P6).
//!
//! The host keeps the active catalog and receipt references, but the session
//! supervisor is the sole owner of accepted package identities, withdrawal
//! tombstones and version high-water marks. Registration commits to the host
//! catalog only after the supervisor's compare-update succeeds, and withdrawal
//! seals the host catalog before requesting the supervisor tombstone.

use std::collections::{BTreeMap, BTreeSet};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::effect_catalog::{CatalogOrigin, EffectCatalog};
use crate::effect_package::{
    is_lower_hex_32, parse_package, OriginClass, Package, PackageDigest, PackageVersion,
};
use crate::effect_policy::{PinState, PreferenceEntry};
use crate::render_projection::BackendFamily;
use crate::strict_json::JsonValue;

pub const VALIDATION_RECEIPT_TTL_SECS: u64 = 30;
pub const RELEASE_INDEX_FORMAT: u32 = 1;
pub const MAX_RELEASE_INDEX_BYTES: usize = 256 * 1024;
pub const MAX_RELEASES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryReason {
    InvalidManifest,
    IncompatibleVersion,
    UntrustedOrigin,
    OriginMismatch,
    DigestMismatch,
    ValidationFailed,
    ReceiptExpired,
    ReceiptConsumed,
    ReceiptUnknown,
    AlreadyRegistered,
    DowngradeDenied,
    Withdrawn,
    NotRegistered,
    StaleRevision,
    PersistenceFailed,
    Quarantined,
    TierClosed,
    BindingMismatch,
    StateCorrupt,
    StaleIndex,
    InvalidIndex,
    InputDenied,
}

impl RegistryReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            RegistryReason::InvalidManifest => "invalid_manifest",
            RegistryReason::IncompatibleVersion => "incompatible_version",
            RegistryReason::UntrustedOrigin => "untrusted_origin",
            RegistryReason::OriginMismatch => "origin_mismatch",
            RegistryReason::DigestMismatch => "digest_mismatch",
            RegistryReason::ValidationFailed => "validation_failed",
            RegistryReason::ReceiptExpired => "receipt_expired",
            RegistryReason::ReceiptConsumed => "receipt_consumed",
            RegistryReason::ReceiptUnknown => "receipt_unknown",
            RegistryReason::AlreadyRegistered => "already_registered",
            RegistryReason::DowngradeDenied => "downgrade_denied",
            RegistryReason::Withdrawn => "withdrawn",
            RegistryReason::NotRegistered => "not_registered",
            RegistryReason::StaleRevision => "stale_revision",
            RegistryReason::PersistenceFailed => "persistence_failed",
            RegistryReason::Quarantined => "quarantined",
            RegistryReason::TierClosed => "tier_closed",
            RegistryReason::BindingMismatch => "binding_mismatch",
            RegistryReason::StateCorrupt => "state_corrupt",
            RegistryReason::StaleIndex => "stale_index",
            RegistryReason::InvalidIndex => "invalid_index",
            RegistryReason::InputDenied => "input_denied",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageState {
    Validation,
    Registered,
    Disabled,
    Withdrawn,
    Quarantined,
}

impl PackageState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PackageState::Validation => "validation",
            PackageState::Registered => "registered",
            PackageState::Disabled => "disabled",
            PackageState::Withdrawn => "withdrawn",
            PackageState::Quarantined => "quarantined",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageIdentity {
    pub id: String,
    pub version: PackageVersion,
    pub digest: PackageDigest,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DomainPackageState {
    /// Fully accepted exact identities for this login/domain namespace.
    pub accepted: BTreeSet<(String, PackageVersion, PackageDigest)>,
    /// Highest accepted version per package id (local and distribution).
    pub high_watermark: BTreeMap<String, PackageVersion>,
    /// Terminal withdrawal tombstones by exact identity.
    pub withdrawn: BTreeSet<(String, PackageVersion)>,
    /// Cumulative distribution withdrawal sequence per package id.
    pub distribution_withdraw_watermark: BTreeMap<String, u64>,
    /// Last trusted release index sequence this namespace accepted.
    pub index_sequence: u64,
}

impl DomainPackageState {
    pub fn is_withdrawn(&self, id: &str, version: PackageVersion) -> bool {
        self.withdrawn.contains(&(id.to_string(), version))
    }

    pub fn is_accepted(&self, identity: &PackageIdentity) -> bool {
        self.accepted
            .contains(&(identity.id.clone(), identity.version, identity.digest))
    }

    pub fn high_watermark(&self, id: &str) -> Option<PackageVersion> {
        self.high_watermark.get(id).copied()
    }

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = String::from("seatloom-protected-state-v1\n");
        for (id, version, digest) in &self.accepted {
            out.push_str(&format!("a:{id}:{version}:{}\n", digest.to_hex()));
        }
        for (id, version) in &self.high_watermark {
            out.push_str(&format!("h:{id}:{version}\n"));
        }
        for (id, version) in &self.withdrawn {
            out.push_str(&format!("w:{id}:{version}\n"));
        }
        for (id, sequence) in &self.distribution_withdraw_watermark {
            out.push_str(&format!("d:{id}:{sequence}\n"));
        }
        out.push_str(&format!("s:{}\n", self.index_sequence));
        out.into_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedSnapshot {
    pub login_instance: u64,
    pub domain: u64,
    pub revision: u64,
    pub state: DomainPackageState,
    pub digest: PackageDigest,
}

impl ProtectedSnapshot {
    fn compute_digest(
        login_instance: u64,
        domain: u64,
        revision: u64,
        state: &DomainPackageState,
    ) -> PackageDigest {
        let mut hasher = Sha256::new();
        hasher.update(format!("snapshot:{login_instance}:{domain}:{revision}\n"));
        hasher.update(state.canonical_bytes());
        let result = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&result);
        PackageDigest::from_hex(&hex_encode(&bytes)).expect("sha256 hex")
    }

    pub fn verify_binding(&self, login_instance: u64, domain: u64) -> Result<(), RegistryError> {
        if self.login_instance != login_instance || self.domain != domain {
            return Err(RegistryError::new(
                RegistryReason::BindingMismatch,
                "protected snapshot belongs to another login or domain",
            ));
        }
        let expected =
            Self::compute_digest(self.login_instance, self.domain, self.revision, &self.state);
        if expected != self.digest {
            return Err(RegistryError::new(
                RegistryReason::StateCorrupt,
                "protected snapshot digest does not match its contents",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryError {
    pub reason: RegistryReason,
    pub detail: String,
}

impl RegistryError {
    fn new(reason: RegistryReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason.as_str(), self.detail)
    }
}

impl std::error::Error for RegistryError {}

/// The session supervisor's protected state. In production this lives in the
/// supervisor's storage; here the same compare-update contract is enforced so
/// callers cannot commit a catalog entry before persistence succeeds.
#[derive(Clone, Debug, Default)]
pub struct SupervisorState {
    revision: u64,
    publishers: BTreeMap<(u64, String), String>,
    domains: BTreeMap<(u64, u64), DomainPackageState>,
    persist_failing: bool,
}

impl SupervisorState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn set_persist_failing(&mut self, failing: bool) {
        self.persist_failing = failing;
    }

    /// A managed account gets one fixed publisher id; a client can neither
    /// choose nor preempt it.
    pub fn bind_publisher(
        &mut self,
        login_instance: u64,
        account: &str,
        publisher: &str,
    ) -> Result<String, RegistryError> {
        if !is_lower_hex_32(publisher) {
            return Err(RegistryError::new(
                RegistryReason::InputDenied,
                "publisher must be 32 lowercase hex characters",
            ));
        }
        let key = (login_instance, account.to_string());
        if let Some(existing) = self.publishers.get(&key) {
            if existing != publisher {
                return Err(RegistryError::new(
                    RegistryReason::InputDenied,
                    "publisher binding is fixed for this account",
                ));
            }
            return Ok(existing.clone());
        }
        self.publishers.insert(key, publisher.to_string());
        Ok(publisher.to_string())
    }

    /// GetLocalPublisher: reading the fixed binding never grants registration
    /// or pixel permission.
    pub fn local_publisher(
        &self,
        login_instance: u64,
        account: &str,
    ) -> Result<String, RegistryError> {
        self.publishers
            .get(&(login_instance, account.to_string()))
            .cloned()
            .ok_or_else(|| {
                RegistryError::new(
                    RegistryReason::InputDenied,
                    "account has no supervisor publisher binding",
                )
            })
    }

    pub fn domain_state(&self, login_instance: u64, domain: u64) -> Option<&DomainPackageState> {
        self.domains.get(&(login_instance, domain))
    }

    pub fn snapshot(&self, login_instance: u64, domain: u64) -> ProtectedSnapshot {
        let state = self
            .domains
            .get(&(login_instance, domain))
            .cloned()
            .unwrap_or_default();
        let digest =
            ProtectedSnapshot::compute_digest(login_instance, domain, self.revision, &state);
        ProtectedSnapshot {
            login_instance,
            domain,
            revision: self.revision,
            state,
            digest,
        }
    }

    fn mutate(
        &mut self,
        expected_revision: u64,
        update: impl FnOnce(&mut BTreeMap<(u64, u64), DomainPackageState>),
    ) -> Result<u64, RegistryError> {
        if expected_revision != self.revision {
            return Err(RegistryError::new(
                RegistryReason::StaleRevision,
                format!(
                    "expected supervisor revision {expected_revision}, current is {}",
                    self.revision
                ),
            ));
        }
        if self.persist_failing {
            // An unknown persistence result must never be treated as success.
            return Err(RegistryError::new(
                RegistryReason::PersistenceFailed,
                "supervisor state persistence failed or returned unknown",
            ));
        }
        update(&mut self.domains);
        self.revision += 1;
        Ok(self.revision)
    }

    pub fn accept_identity(
        &mut self,
        login_instance: u64,
        domain: u64,
        expected_revision: u64,
        identity: &PackageIdentity,
    ) -> Result<u64, RegistryError> {
        let identity = identity.clone();
        self.mutate(expected_revision, move |domains| {
            let state = domains.entry((login_instance, domain)).or_default();
            state
                .accepted
                .insert((identity.id.clone(), identity.version, identity.digest));
            let entry = state
                .high_watermark
                .entry(identity.id)
                .or_insert(identity.version);
            if identity.version > *entry {
                *entry = identity.version;
            }
        })
    }

    pub fn withdraw_identity(
        &mut self,
        login_instance: u64,
        domain: u64,
        expected_revision: u64,
        id: &str,
        version: PackageVersion,
    ) -> Result<u64, RegistryError> {
        let id = id.to_string();
        self.mutate(expected_revision, move |domains| {
            let state = domains.entry((login_instance, domain)).or_default();
            state.withdrawn.insert((id, version));
        })
    }

    /// Apply a verified trusted release index atomically. The sequence must
    /// advance, and withdrawal tombstones accumulate even when later releases
    /// are rolled back.
    pub fn apply_release_index(
        &mut self,
        login_instance: u64,
        domain: u64,
        expected_revision: u64,
        index: &ReleaseIndex,
        packages: &BTreeMap<PackageDigest, Vec<u8>>,
    ) -> Result<u64, RegistryError> {
        let current_sequence = self
            .domains
            .get(&(login_instance, domain))
            .map(|state| state.index_sequence)
            .unwrap_or(0);
        if index.sequence <= current_sequence {
            return Err(RegistryError::new(
                RegistryReason::StaleIndex,
                "release index sequence does not advance",
            ));
        }

        // Verify every package before touching protected state so an
        // interrupted update keeps the previous release combination.
        let mut parsed = Vec::new();
        for release in &index.releases {
            let bytes = packages.get(&release.digest).ok_or_else(|| {
                RegistryError::new(
                    RegistryReason::DigestMismatch,
                    format!(
                        "release {} {} has no matching bytes",
                        release.package_id, release.version
                    ),
                )
            })?;
            if PackageDigest::of(bytes) != release.digest {
                return Err(RegistryError::new(
                    RegistryReason::DigestMismatch,
                    "package bytes do not match the release digest",
                ));
            }
            let package = parse_package(bytes).map_err(|failure| {
                RegistryError::new(
                    RegistryReason::InvalidManifest,
                    format!("{}: {}", failure.reason.as_str(), failure.detail),
                )
            })?;
            if package.manifest.origin != OriginClass::Distribution {
                return Err(RegistryError::new(
                    RegistryReason::OriginMismatch,
                    "release package is not a distribution package",
                ));
            }
            if package.manifest.id != release.package_id
                || package.manifest.version != release.version
            {
                return Err(RegistryError::new(
                    RegistryReason::OriginMismatch,
                    "release package identity does not match the index entry",
                ));
            }
            parsed.push(release.clone());
        }

        let index_clone = index.clone();
        self.mutate(expected_revision, move |domains| {
            let state = domains.entry((login_instance, domain)).or_default();
            for release in parsed {
                if state
                    .withdrawn
                    .contains(&(release.package_id.clone(), release.version))
                {
                    continue;
                }
                state.accepted.insert((
                    release.package_id.clone(),
                    release.version,
                    release.digest,
                ));
                let entry = state
                    .high_watermark
                    .entry(release.package_id.clone())
                    .or_insert(release.version);
                if release.version > *entry {
                    *entry = release.version;
                }
            }
            for withdrawal in &index_clone.withdrawn {
                let watermark = state
                    .distribution_withdraw_watermark
                    .entry(withdrawal.package_id.clone())
                    .or_insert(0);
                if withdrawal.sequence > *watermark {
                    *watermark = withdrawal.sequence;
                }
                state
                    .withdrawn
                    .insert((withdrawal.package_id.clone(), withdrawal.version));
            }
            state.index_sequence = index_clone.sequence;
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

pub struct TrustedRoot {
    key: [u8; 32],
}

impl TrustedRoot {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn sign(&self, raw: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac accepts any key size");
        mac.update(raw);
        hex_encode(&mac.finalize().into_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseEntry {
    pub package_id: String,
    pub version: PackageVersion,
    pub digest: PackageDigest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistributionWithdrawal {
    pub package_id: String,
    pub version: PackageVersion,
    pub sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseIndex {
    pub format: u32,
    pub sequence: u64,
    pub releases: Vec<ReleaseEntry>,
    pub withdrawn: Vec<DistributionWithdrawal>,
}

/// Verify the trusted release index signature and shape. An unrooted index or
/// a signature made by an old trusted key fails before any content applies.
pub fn verify_release_index(
    raw: &[u8],
    signature_hex: &str,
    root: &TrustedRoot,
) -> Result<ReleaseIndex, RegistryError> {
    if raw.len() > MAX_RELEASE_INDEX_BYTES {
        return Err(RegistryError::new(
            RegistryReason::InvalidIndex,
            "release index exceeds size limit",
        ));
    }
    let Some(signature) = hex_decode(signature_hex) else {
        return Err(RegistryError::new(
            RegistryReason::UntrustedOrigin,
            "signature is not hex",
        ));
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(&root.key).expect("hmac accepts any key size");
    mac.update(raw);
    if mac.verify_slice(&signature).is_err() {
        return Err(RegistryError::new(
            RegistryReason::UntrustedOrigin,
            "release index signature is not from the trusted root",
        ));
    }
    let value = crate::strict_json::parse_strict(raw).map_err(|error| {
        RegistryError::new(
            RegistryReason::InvalidIndex,
            format!("invalid release index JSON: {}", error.message),
        )
    })?;
    let Some(fields) = value.as_object() else {
        return Err(RegistryError::new(
            RegistryReason::InvalidIndex,
            "release index must be an object",
        ));
    };
    for (key, _) in fields {
        if !matches!(
            key.as_str(),
            "format" | "sequence" | "releases" | "withdrawn"
        ) {
            return Err(RegistryError::new(
                RegistryReason::InvalidIndex,
                format!("unknown release index key {key}"),
            ));
        }
    }
    let get = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    let format = get("format")
        .and_then(JsonValue::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| RegistryError::new(RegistryReason::InvalidIndex, "missing format"))?;
    if format != RELEASE_INDEX_FORMAT {
        return Err(RegistryError::new(
            RegistryReason::IncompatibleVersion,
            format!("unsupported release index format {format}"),
        ));
    }
    let sequence = get("sequence")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| RegistryError::new(RegistryReason::InvalidIndex, "missing sequence"))?;
    let release_values = get("releases")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| RegistryError::new(RegistryReason::InvalidIndex, "missing releases"))?;
    if release_values.len() > MAX_RELEASES {
        return Err(RegistryError::new(
            RegistryReason::InvalidIndex,
            "too many releases",
        ));
    }
    let mut releases = Vec::with_capacity(release_values.len());
    for value in release_values {
        let Some(entry_fields) = value.as_object() else {
            return Err(RegistryError::new(
                RegistryReason::InvalidIndex,
                "release entry must be an object",
            ));
        };
        for (key, _) in entry_fields {
            if !matches!(key.as_str(), "id" | "version" | "digest") {
                return Err(RegistryError::new(
                    RegistryReason::InvalidIndex,
                    format!("unknown release entry key {key}"),
                ));
            }
        }
        let entry_get = |name: &str| {
            entry_fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
        };
        let id = entry_get("id").and_then(JsonValue::as_str).ok_or_else(|| {
            RegistryError::new(RegistryReason::InvalidIndex, "missing release id")
        })?;
        if !id.starts_with("window.") {
            return Err(RegistryError::new(
                RegistryReason::UntrustedOrigin,
                "distribution packages may only occupy window.* ids",
            ));
        }
        let version = entry_get("version")
            .and_then(JsonValue::as_str)
            .and_then(PackageVersion::parse)
            .ok_or_else(|| {
                RegistryError::new(RegistryReason::InvalidIndex, "bad release version")
            })?;
        let digest = entry_get("digest")
            .and_then(JsonValue::as_str)
            .and_then(PackageDigest::from_hex)
            .ok_or_else(|| {
                RegistryError::new(RegistryReason::InvalidIndex, "bad release digest")
            })?;
        releases.push(ReleaseEntry {
            package_id: id.to_string(),
            version,
            digest,
        });
    }
    let mut withdrawn = Vec::new();
    if let Some(withdrawn_values) = get("withdrawn") {
        let Some(items) = withdrawn_values.as_array() else {
            return Err(RegistryError::new(
                RegistryReason::InvalidIndex,
                "withdrawn must be an array",
            ));
        };
        for value in items {
            let Some(entry_fields) = value.as_object() else {
                return Err(RegistryError::new(
                    RegistryReason::InvalidIndex,
                    "withdrawal entry must be an object",
                ));
            };
            for (key, _) in entry_fields {
                if !matches!(key.as_str(), "id" | "version" | "sequence") {
                    return Err(RegistryError::new(
                        RegistryReason::InvalidIndex,
                        format!("unknown withdrawal key {key}"),
                    ));
                }
            }
            let entry_get = |name: &str| {
                entry_fields
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value)
            };
            let id = entry_get("id").and_then(JsonValue::as_str).ok_or_else(|| {
                RegistryError::new(RegistryReason::InvalidIndex, "missing withdrawal id")
            })?;
            if !id.starts_with("window.") {
                return Err(RegistryError::new(
                    RegistryReason::UntrustedOrigin,
                    "distribution withdrawals may only reference window.* ids",
                ));
            }
            let version = entry_get("version")
                .and_then(JsonValue::as_str)
                .and_then(PackageVersion::parse)
                .ok_or_else(|| {
                    RegistryError::new(RegistryReason::InvalidIndex, "bad withdrawal version")
                })?;
            let seq = entry_get("sequence")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| {
                    RegistryError::new(RegistryReason::InvalidIndex, "missing withdrawal sequence")
                })?;
            withdrawn.push(DistributionWithdrawal {
                package_id: id.to_string(),
                version,
                sequence: seq,
            });
        }
    }
    Ok(ReleaseIndex {
        format,
        sequence,
        releases,
        withdrawn,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationReceipt {
    pub token: u64,
    pub identity: PackageIdentity,
    pub publisher: String,
    pub available_backends: Vec<BackendFamily>,
    pub issued_at: u64,
    pub consumed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageRecord {
    pub identity: PackageIdentity,
    pub publisher: String,
    pub state: PackageState,
    pub available_backends: Vec<BackendFamily>,
}

/// Host-side package registry bound to one login/domain namespace.
pub struct PackageRegistry {
    login_instance: u64,
    domain: u64,
    state: DomainPackageState,
    supervisor_revision: u64,
    packages: BTreeMap<(String, PackageVersion), PackageRecord>,
    receipts: BTreeMap<u64, ValidationReceipt>,
    next_token: u64,
    tier_closed: bool,
}

impl PackageRegistry {
    pub fn new(login_instance: u64, domain: u64, supervisor_revision: u64) -> Self {
        Self {
            login_instance,
            domain,
            state: DomainPackageState::default(),
            supervisor_revision,
            packages: BTreeMap::new(),
            receipts: BTreeMap::new(),
            next_token: 1,
            tier_closed: false,
        }
    }

    /// Build the host view from the supervisor's integrity-checked snapshot.
    /// Missing or mismatching snapshot closes the package tier instead of
    /// falling back to an old host or snapshot.
    pub fn from_snapshot(
        snapshot: &ProtectedSnapshot,
        login_instance: u64,
        domain: u64,
    ) -> Result<Self, RegistryError> {
        snapshot.verify_binding(login_instance, domain)?;
        Ok(Self {
            login_instance,
            domain,
            state: snapshot.state.clone(),
            supervisor_revision: snapshot.revision,
            packages: BTreeMap::new(),
            receipts: BTreeMap::new(),
            next_token: 1,
            tier_closed: false,
        })
    }

    pub fn is_tier_closed(&self) -> bool {
        self.tier_closed
    }

    pub fn close_tier(&mut self) {
        self.tier_closed = true;
        for record in self.packages.values_mut() {
            if record.state == PackageState::Registered {
                record.state = PackageState::Quarantined;
            }
        }
    }

    pub fn state(&self) -> &DomainPackageState {
        &self.state
    }

    pub fn supervisor_revision(&self) -> u64 {
        self.supervisor_revision
    }

    pub fn package_state(&self, id: &str, version: PackageVersion) -> Option<PackageState> {
        self.packages
            .get(&(id.to_string(), version))
            .map(|record| record.state)
    }

    pub fn record(&self, id: &str, version: PackageVersion) -> Option<&PackageRecord> {
        self.packages.get(&(id.to_string(), version))
    }

    pub fn records(&self) -> Vec<&PackageRecord> {
        self.packages.values().collect()
    }

    pub fn pin_state(&self, id: &str, version: PackageVersion) -> PinState {
        match self.package_state(id, version) {
            Some(PackageState::Registered) => PinState::Registered,
            Some(PackageState::Disabled) => PinState::Disabled,
            Some(PackageState::Withdrawn) => PinState::Withdrawn,
            _ => {
                if self.state.is_withdrawn(id, version) {
                    PinState::Withdrawn
                } else {
                    PinState::Unregistered
                }
            }
        }
    }

    /// Validate a local package for this managed account. Validation success
    /// never registers the package by itself.
    pub fn validate_local(
        &mut self,
        publisher: &str,
        raw: &[u8],
        now: u64,
        backend_results: &[(BackendFamily, bool)],
    ) -> Result<ValidationReceipt, RegistryError> {
        if self.tier_closed {
            return Err(RegistryError::new(
                RegistryReason::TierClosed,
                "package tier is closed",
            ));
        }
        let package: Package = parse_package(raw).map_err(|failure| {
            RegistryError::new(
                RegistryReason::ValidationFailed,
                format!("{}: {}", failure.reason.as_str(), failure.detail),
            )
        })?;
        if package.manifest.origin != OriginClass::Local {
            return Err(RegistryError::new(
                RegistryReason::OriginMismatch,
                "local registry only accepts origin=local packages",
            ));
        }
        let expected_prefix = format!("user.{publisher}.");
        if !package.manifest.id.starts_with(&expected_prefix) {
            return Err(RegistryError::new(
                RegistryReason::InputDenied,
                "local package id does not carry the current publisher",
            ));
        }
        let available_backends: Vec<BackendFamily> = backend_results
            .iter()
            .filter(|(_, ok)| *ok || backend_results.is_empty())
            .map(|(backend, _)| *backend)
            .collect();
        if !backend_results.is_empty() && available_backends.is_empty() {
            return Err(RegistryError::new(
                RegistryReason::ValidationFailed,
                "every backend tier failed to compile the package",
            ));
        }
        let digest = PackageDigest::of(raw);
        let id = &package.manifest.id;
        let version = package.manifest.version;
        if self.state.is_withdrawn(id, version) {
            return Err(RegistryError::new(
                RegistryReason::Withdrawn,
                "exact package identity was withdrawn",
            ));
        }
        let identity = PackageIdentity {
            id: id.clone(),
            version,
            digest,
        };
        if let Some(high) = self.state.high_watermark(id) {
            if version < high && !self.state.is_accepted(&identity) {
                return Err(RegistryError::new(
                    RegistryReason::DowngradeDenied,
                    format!("version {version} is below accepted high-watermark {high}"),
                ));
            }
            if version == high && !self.state.is_accepted(&identity) {
                return Err(RegistryError::new(
                    RegistryReason::DigestMismatch,
                    "an accepted version cannot be replaced by different bytes",
                ));
            }
        }
        let token = self.next_token;
        self.next_token += 1;
        let receipt = ValidationReceipt {
            token,
            identity,
            publisher: publisher.to_string(),
            available_backends,
            issued_at: now,
            consumed: false,
        };
        self.receipts.insert(token, receipt.clone());
        Ok(receipt)
    }

    /// Register a validated package. The host commits to the supervisor first;
    /// only a successful compare-update commits the catalog entry.
    pub fn register(
        &mut self,
        token: u64,
        now: u64,
        supervisor: &mut SupervisorState,
        catalog: &mut EffectCatalog,
        raw: &[u8],
    ) -> Result<PackageState, RegistryError> {
        if self.tier_closed {
            return Err(RegistryError::new(
                RegistryReason::TierClosed,
                "package tier is closed",
            ));
        }
        let Some(receipt) = self.receipts.get_mut(&token) else {
            return Err(RegistryError::new(
                RegistryReason::ReceiptUnknown,
                "validation receipt does not exist",
            ));
        };
        if receipt.consumed {
            return Err(RegistryError::new(
                RegistryReason::ReceiptConsumed,
                "validation receipt was already consumed",
            ));
        }
        if now > receipt.issued_at + VALIDATION_RECEIPT_TTL_SECS {
            return Err(RegistryError::new(
                RegistryReason::ReceiptExpired,
                "validation receipt expired",
            ));
        }
        receipt.consumed = true;
        let identity = receipt.identity.clone();
        let publisher = receipt.publisher.clone();
        let backends = receipt.available_backends.clone();
        let key = (identity.id.clone(), identity.version);
        if let Some(existing) = self.packages.get(&key) {
            if existing.state == PackageState::Registered && existing.identity == identity {
                // Resubmission of the same exact identity keeps its state.
                return Err(RegistryError::new(
                    RegistryReason::AlreadyRegistered,
                    "package is already registered",
                ));
            }
            if existing.state == PackageState::Withdrawn {
                return Err(RegistryError::new(
                    RegistryReason::Withdrawn,
                    "package was withdrawn",
                ));
            }
        }
        if self.state.is_withdrawn(&identity.id, identity.version) {
            return Err(RegistryError::new(
                RegistryReason::Withdrawn,
                "package was withdrawn",
            ));
        }
        let package = parse_package(raw).map_err(|failure| {
            RegistryError::new(RegistryReason::InvalidManifest, failure.detail)
        })?;
        if PackageDigest::of(raw) != identity.digest {
            return Err(RegistryError::new(
                RegistryReason::DigestMismatch,
                "package bytes changed after validation",
            ));
        }
        let revision = supervisor.accept_identity(
            self.login_instance,
            self.domain,
            self.supervisor_revision,
            &identity,
        )?;
        self.supervisor_revision = revision;
        self.state
            .accepted
            .insert((identity.id.clone(), identity.version, identity.digest));
        let entry = self
            .state
            .high_watermark
            .entry(identity.id.clone())
            .or_insert(identity.version);
        if identity.version > *entry {
            *entry = identity.version;
        }
        catalog
            .register_package(
                &package,
                CatalogOrigin::Local {
                    publisher: publisher.clone(),
                    digest: identity.digest,
                },
                identity.digest,
            )
            .map_err(|error| {
                RegistryError::new(
                    RegistryReason::InvalidManifest,
                    format!("catalog registration failed: {error:?}"),
                )
            })?;
        self.packages.insert(
            key,
            PackageRecord {
                identity,
                publisher,
                state: PackageState::Registered,
                available_backends: backends,
            },
        );
        Ok(PackageState::Registered)
    }

    pub fn disable(
        &mut self,
        id: &str,
        version: PackageVersion,
    ) -> Result<PackageState, RegistryError> {
        let Some(record) = self.packages.get_mut(&(id.to_string(), version)) else {
            return Err(RegistryError::new(
                RegistryReason::NotRegistered,
                "package is not registered",
            ));
        };
        match record.state {
            PackageState::Registered => {
                record.state = PackageState::Disabled;
                Ok(PackageState::Disabled)
            }
            PackageState::Withdrawn => Err(RegistryError::new(
                RegistryReason::Withdrawn,
                "withdrawn package cannot be disabled",
            )),
            other => Ok(other),
        }
    }

    /// Re-enable a disabled package through a fresh validation receipt. The
    /// catalog entry stays in place while disabled, so this path only flips
    /// the exact package record back to registered.
    pub fn enable(
        &mut self,
        token: u64,
        now: u64,
        raw: &[u8],
        catalog: &EffectCatalog,
    ) -> Result<PackageState, RegistryError> {
        if self.tier_closed {
            return Err(RegistryError::new(
                RegistryReason::TierClosed,
                "package tier is closed",
            ));
        }
        let Some(receipt) = self.receipts.get_mut(&token) else {
            return Err(RegistryError::new(
                RegistryReason::ReceiptUnknown,
                "validation receipt does not exist",
            ));
        };
        if receipt.consumed {
            return Err(RegistryError::new(
                RegistryReason::ReceiptConsumed,
                "validation receipt was already consumed",
            ));
        }
        if now > receipt.issued_at + VALIDATION_RECEIPT_TTL_SECS {
            return Err(RegistryError::new(
                RegistryReason::ReceiptExpired,
                "validation receipt expired",
            ));
        }
        let identity = receipt.identity.clone();
        receipt.consumed = true;
        if PackageDigest::of(raw) != identity.digest {
            return Err(RegistryError::new(
                RegistryReason::DigestMismatch,
                "package bytes changed after validation",
            ));
        }
        let key = (identity.id.clone(), identity.version);
        let Some(record) = self.packages.get_mut(&key) else {
            return Err(RegistryError::new(
                RegistryReason::NotRegistered,
                "package is not registered",
            ));
        };
        if record.identity != identity {
            return Err(RegistryError::new(
                RegistryReason::DigestMismatch,
                "validation receipt does not match the package identity",
            ));
        }
        match record.state {
            PackageState::Registered => Ok(PackageState::Registered),
            PackageState::Disabled => {
                if catalog.lookup(&identity.id, identity.version).is_none() {
                    return Err(RegistryError::new(
                        RegistryReason::NotRegistered,
                        "catalog entry is missing",
                    ));
                }
                record.state = PackageState::Registered;
                Ok(PackageState::Registered)
            }
            PackageState::Withdrawn => Err(RegistryError::new(
                RegistryReason::Withdrawn,
                "withdrawn package cannot be enabled",
            )),
            other => Err(RegistryError::new(
                RegistryReason::InputDenied,
                format!("package state {other:?} cannot be enabled"),
            )),
        }
    }

    /// Withdrawal seals the host catalog first. If the supervisor persistence
    /// or tombstone fails, the package stays isolated and quarantined.
    pub fn withdraw(
        &mut self,
        id: &str,
        version: PackageVersion,
        supervisor: &mut SupervisorState,
        catalog: &mut EffectCatalog,
    ) -> Result<PackageState, RegistryError> {
        if self.tier_closed {
            return Err(RegistryError::new(
                RegistryReason::TierClosed,
                "package tier is closed",
            ));
        }
        let key = (id.to_string(), version);
        let Some(record) = self.packages.get(&key) else {
            return Err(RegistryError::new(
                RegistryReason::NotRegistered,
                "package is not registered",
            ));
        };
        if record.state == PackageState::Withdrawn {
            return Err(RegistryError::new(
                RegistryReason::Withdrawn,
                "package is already withdrawn",
            ));
        }
        // Seal local catalog and state before contacting the supervisor.
        catalog.withdraw(id, version);
        self.packages.get_mut(&key).expect("record exists").state = PackageState::Withdrawn;
        let result = supervisor.withdraw_identity(
            self.login_instance,
            self.domain,
            self.supervisor_revision,
            id,
            version,
        );
        match result {
            Ok(revision) => {
                self.supervisor_revision = revision;
                self.state.withdrawn.insert((id.to_string(), version));
                Ok(PackageState::Withdrawn)
            }
            Err(error) => {
                self.packages.get_mut(&key).expect("record exists").state =
                    PackageState::Quarantined;
                self.tier_closed = true;
                Err(error)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct PreferenceMapping {
    pub effect_id: String,
    pub version: PackageVersion,
    pub mapped: bool,
    pub reason: Option<RegistryReason>,
}

/// Map an existing first-party effect preference to a compatible distribution
/// package version declared by the trusted release index. Without a
/// compatible unwithdrawn version the preference is retained and reports
/// incompatible_version.
pub fn map_preference(
    preference: &PreferenceEntry,
    state: &DomainPackageState,
    releases: &[ReleaseEntry],
) -> PreferenceMapping {
    if state.is_withdrawn(&preference.effect_id, preference.version) {
        return PreferenceMapping {
            effect_id: preference.effect_id.clone(),
            version: preference.version,
            mapped: false,
            reason: Some(RegistryReason::IncompatibleVersion),
        };
    }
    let candidate = releases
        .iter()
        .filter(|release| release.package_id == preference.effect_id)
        .filter(|release| release.version.major == preference.version.major)
        .filter(|release| !state.is_withdrawn(&release.package_id, release.version))
        .filter(|release| {
            state
                .accepted
                .contains(&(release.package_id.clone(), release.version, release.digest))
        })
        .map(|release| release.version)
        .max();
    match candidate {
        Some(version) if version >= preference.version => PreferenceMapping {
            effect_id: preference.effect_id.clone(),
            version,
            mapped: true,
            reason: None,
        },
        _ => PreferenceMapping {
            effect_id: preference.effect_id.clone(),
            version: preference.version,
            mapped: false,
            reason: Some(RegistryReason::IncompatibleVersion),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect_policy::PreferenceEntry;

    const PUBLISHER: &str = "7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e";
    const SAMPLE: &str = include_str!("../tests/fixtures/focus-outline-sample.json");

    fn local_package(version: &str) -> Vec<u8> {
        SAMPLE
            .replace(
                "\"version\": \"1.0.0\"",
                &format!("\"version\": \"{version}\""),
            )
            .into_bytes()
    }

    fn distribution_package(version: &str) -> Vec<u8> {
        SAMPLE
            .replace(
                "\"id\": \"user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline\"",
                "\"id\": \"window.demo-blur\"",
            )
            .replace("\"origin\": \"local\"", "\"origin\": \"distribution\"")
            .replace(
                "\"version\": \"1.0.0\"",
                &format!("\"version\": \"{version}\""),
            )
            .into_bytes()
    }

    fn bound_supervisor() -> SupervisorState {
        let mut supervisor = SupervisorState::new();
        supervisor
            .bind_publisher(7, "tsic", PUBLISHER)
            .expect("publisher bind");
        supervisor
    }

    #[test]
    fn publisher_binding_is_fixed_and_reading_grants_no_write() {
        let mut supervisor = bound_supervisor();
        assert_eq!(
            supervisor.local_publisher(7, "tsic").expect("bound"),
            PUBLISHER
        );
        assert_eq!(
            supervisor
                .bind_publisher(7, "tsic", "0123456789abcdef0123456789abcdef")
                .expect_err("preempt must fail")
                .reason,
            RegistryReason::InputDenied
        );
        assert_eq!(
            supervisor
                .local_publisher(7, "other")
                .expect_err("unbound account")
                .reason,
            RegistryReason::InputDenied
        );
        // Reading the publisher does not create an accepted package or catalog
        // entry; a package still needs validation and registration.
        assert!(supervisor.domain_state(7, 1).is_none());
    }

    #[test]
    fn local_validation_is_one_time_and_never_registers_by_itself() {
        let mut supervisor = bound_supervisor();
        let mut registry = PackageRegistry::new(7, 1, supervisor.revision());
        let mut catalog = EffectCatalog::new();
        let bytes = local_package("1.0.0");

        let receipt = registry
            .validate_local(PUBLISHER, &bytes, 100, &[(BackendFamily::OpenGl, true)])
            .expect("valid local package");
        assert!(catalog
            .lookup(&receipt.identity.id, receipt.identity.version)
            .is_none());
        assert_eq!(
            registry.package_state(&receipt.identity.id, receipt.identity.version),
            None
        );
        assert_eq!(
            registry.pin_state(&receipt.identity.id, receipt.identity.version),
            PinState::Unregistered
        );

        assert_eq!(
            registry
                .register(999, 101, &mut supervisor, &mut catalog, &bytes)
                .expect_err("unknown receipt")
                .reason,
            RegistryReason::ReceiptUnknown
        );

        let state = registry
            .register(receipt.token, 101, &mut supervisor, &mut catalog, &bytes)
            .expect("registration");
        assert_eq!(state, PackageState::Registered);
        assert!(catalog
            .lookup(&receipt.identity.id, receipt.identity.version)
            .is_some());
        assert_eq!(
            registry
                .register(receipt.token, 102, &mut supervisor, &mut catalog, &bytes)
                .expect_err("consumed receipt")
                .reason,
            RegistryReason::ReceiptConsumed
        );

        let again = registry
            .validate_local(PUBLISHER, &bytes, 103, &[(BackendFamily::OpenGl, true)])
            .expect("same identity revalidates");
        assert_eq!(
            registry
                .register(again.token, 104, &mut supervisor, &mut catalog, &bytes)
                .expect_err("already registered")
                .reason,
            RegistryReason::AlreadyRegistered
        );
        assert_eq!(
            registry.package_state(&receipt.identity.id, receipt.identity.version),
            Some(PackageState::Registered)
        );

        let stale = registry
            .validate_local(
                PUBLISHER,
                &local_package("2.0.0"),
                200,
                &[(BackendFamily::OpenGl, true)],
            )
            .expect("new version");
        let bytes2 = local_package("2.0.0");
        assert_eq!(
            registry
                .register(stale.token, 231, &mut supervisor, &mut catalog, &bytes2)
                .expect_err("expired receipt")
                .reason,
            RegistryReason::ReceiptExpired
        );
        assert_eq!(
            registry.package_state(&stale.identity.id, stale.identity.version),
            None
        );
    }

    #[test]
    fn all_backend_compile_failure_rejects_validation() {
        let supervisor = bound_supervisor();
        let mut registry = PackageRegistry::new(7, 1, supervisor.revision());
        let catalog = EffectCatalog::new();
        let bytes = local_package("1.0.0");

        assert_eq!(
            registry
                .validate_local(
                    PUBLISHER,
                    &bytes,
                    100,
                    &[
                        (BackendFamily::OpenGl, false),
                        (BackendFamily::CpuSoftware, false)
                    ]
                )
                .expect_err("all tiers failed")
                .reason,
            RegistryReason::ValidationFailed
        );

        let receipt = registry
            .validate_local(
                PUBLISHER,
                &bytes,
                100,
                &[
                    (BackendFamily::OpenGl, false),
                    (BackendFamily::CpuSoftware, true),
                ],
            )
            .expect("one tier still validates");
        assert_eq!(receipt.available_backends, vec![BackendFamily::CpuSoftware]);
        assert!(catalog
            .lookup(&receipt.identity.id, receipt.identity.version)
            .is_none());
    }

    #[test]
    fn version_high_watermark_allows_exact_revalidation_and_blocks_downgrades() {
        let mut supervisor = bound_supervisor();
        let mut registry = PackageRegistry::new(7, 1, supervisor.revision());
        let mut catalog = EffectCatalog::new();
        let v1 = local_package("1.0.0");
        let v2 = local_package("2.0.0");

        let receipt1 = registry
            .validate_local(PUBLISHER, &v1, 100, &[(BackendFamily::OpenGl, true)])
            .expect("v1");
        registry
            .register(receipt1.token, 100, &mut supervisor, &mut catalog, &v1)
            .expect("register v1");
        let id = receipt1.identity.id.clone();

        assert_eq!(
            registry
                .validate_local(
                    PUBLISHER,
                    &local_package("0.9.0"),
                    100,
                    &[(BackendFamily::OpenGl, true)]
                )
                .expect_err("downgrade")
                .reason,
            RegistryReason::DowngradeDenied
        );

        let receipt2 = registry
            .validate_local(PUBLISHER, &v2, 100, &[(BackendFamily::OpenGl, true)])
            .expect("v2");
        registry
            .register(receipt2.token, 100, &mut supervisor, &mut catalog, &v2)
            .expect("register v2");
        assert_eq!(
            supervisor.domain_state(7, 1).unwrap().high_watermark(&id),
            Some(PackageVersion::parse("2.0.0").unwrap())
        );

        // An exact accepted identity can still be revalidated below the
        // high-watermark, while another lower version cannot.
        registry
            .validate_local(PUBLISHER, &v1, 100, &[(BackendFamily::OpenGl, true)])
            .expect("exact accepted identity revalidates");
        assert_eq!(
            registry
                .validate_local(
                    PUBLISHER,
                    &local_package("1.5.0"),
                    100,
                    &[(BackendFamily::OpenGl, true)]
                )
                .expect_err("unaccepted lower version")
                .reason,
            RegistryReason::DowngradeDenied
        );

        // Replacing the exact bytes of an accepted version is refused.
        let tampered = String::from_utf8(v2.clone())
            .unwrap()
            .replace("\"width_dp\": {\"type\": \"number\", \"unit\": \"dp\", \"min\": 0, \"max\": 4, \"default\": 1}", "\"width_dp\": {\"type\": \"number\", \"unit\": \"dp\", \"min\": 0, \"max\": 4, \"default\": 2}")
            .into_bytes();
        assert_eq!(
            registry
                .validate_local(PUBLISHER, &tampered, 100, &[(BackendFamily::OpenGl, true)])
                .expect_err("same version, different bytes")
                .reason,
            RegistryReason::DigestMismatch
        );
    }

    #[test]
    fn withdrawal_seals_first_and_quarantines_when_supervisor_fails() {
        let mut supervisor = bound_supervisor();
        let mut registry = PackageRegistry::new(7, 1, supervisor.revision());
        let mut catalog = EffectCatalog::new();
        let bytes = local_package("1.0.0");
        let receipt = registry
            .validate_local(PUBLISHER, &bytes, 100, &[(BackendFamily::OpenGl, true)])
            .expect("validate");
        let id = receipt.identity.id.clone();
        let version = receipt.identity.version;
        registry
            .register(receipt.token, 100, &mut supervisor, &mut catalog, &bytes)
            .expect("register");

        supervisor.set_persist_failing(true);
        assert_eq!(
            registry
                .withdraw(&id, version, &mut supervisor, &mut catalog)
                .expect_err("persistence failure")
                .reason,
            RegistryReason::PersistenceFailed
        );
        assert!(catalog.lookup(&id, version).is_none());
        assert_eq!(
            registry.package_state(&id, version),
            Some(PackageState::Quarantined)
        );
        assert!(registry.is_tier_closed());
        assert_eq!(
            registry
                .validate_local(
                    PUBLISHER,
                    &local_package("2.0.0"),
                    100,
                    &[(BackendFamily::OpenGl, true)]
                )
                .expect_err("closed tier refuses new validation")
                .reason,
            RegistryReason::TierClosed
        );

        // A healthy supervisor records the tombstone and the identity can
        // never be registered again from the same or older bytes.
        let mut supervisor = bound_supervisor();
        let mut registry = PackageRegistry::new(7, 1, supervisor.revision());
        let mut catalog = EffectCatalog::new();
        let receipt = registry
            .validate_local(PUBLISHER, &bytes, 100, &[(BackendFamily::OpenGl, true)])
            .expect("validate");
        let id = receipt.identity.id.clone();
        let version = receipt.identity.version;
        registry
            .register(receipt.token, 100, &mut supervisor, &mut catalog, &bytes)
            .expect("register");
        assert_eq!(
            registry
                .withdraw(&id, version, &mut supervisor, &mut catalog)
                .expect("withdraw"),
            PackageState::Withdrawn
        );
        assert!(catalog.lookup(&id, version).is_none());
        assert!(supervisor
            .domain_state(7, 1)
            .unwrap()
            .is_withdrawn(&id, version));
        assert_eq!(
            registry
                .validate_local(PUBLISHER, &bytes, 100, &[(BackendFamily::OpenGl, true)])
                .expect_err("withdrawn exact identity")
                .reason,
            RegistryReason::Withdrawn
        );
    }

    #[test]
    fn host_snapshot_rebuilds_blocks_and_closes_other_domains() {
        let mut supervisor = bound_supervisor();
        let mut registry = PackageRegistry::new(7, 1, supervisor.revision());
        let mut catalog = EffectCatalog::new();
        let bytes = local_package("1.0.0");
        let receipt = registry
            .validate_local(PUBLISHER, &bytes, 100, &[(BackendFamily::OpenGl, true)])
            .expect("validate");
        let id = receipt.identity.id.clone();
        let version = receipt.identity.version;
        registry
            .register(receipt.token, 100, &mut supervisor, &mut catalog, &bytes)
            .expect("register");

        let snapshot = supervisor.snapshot(7, 1);
        snapshot
            .verify_binding(7, 1)
            .expect("own snapshot verifies");
        assert_eq!(
            snapshot
                .verify_binding(7, 2)
                .expect_err("other domain")
                .reason,
            RegistryReason::BindingMismatch
        );
        assert_eq!(
            snapshot
                .verify_binding(8, 1)
                .expect_err("other login")
                .reason,
            RegistryReason::BindingMismatch
        );

        let rebuilt = PackageRegistry::from_snapshot(&snapshot, 7, 1).expect("own snapshot loads");
        assert!(rebuilt.state().is_accepted(&receipt.identity));
        assert!(!rebuilt.state().is_withdrawn(&id, version));
        assert_eq!(
            rebuilt.package_state(&id, version),
            None,
            "catalog entries and receipts are rebuilt, not inherited"
        );
        assert!(
            PackageRegistry::from_snapshot(&snapshot, 7, 2)
                .err()
                .expect("other domain cannot load")
                .reason
                == RegistryReason::BindingMismatch
        );

        let mut corrupt = snapshot.clone();
        corrupt.state.withdrawn.insert((id.clone(), version));
        assert_eq!(
            corrupt
                .verify_binding(7, 1)
                .expect_err("tampered snapshot")
                .reason,
            RegistryReason::StateCorrupt
        );
    }

    fn release_index_json(
        sequence: u64,
        releases: &[(&str, &str, PackageDigest)],
        withdrawn: &[(&str, &str, u64)],
    ) -> Vec<u8> {
        let release_items = releases
            .iter()
            .map(|(id, version, digest)| {
                format!(
                    r#"{{"id":"{id}","version":"{version}","digest":"{}"}}"#,
                    digest.to_hex()
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let withdrawal_items = withdrawn
            .iter()
            .map(|(id, version, seq)| {
                format!(r#"{{"id":"{id}","version":"{version}","sequence":{seq}}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"format":1,"sequence":{sequence},"releases":[{release_items}],"withdrawn":[{withdrawal_items}]}}"#
        )
        .into_bytes()
    }

    #[test]
    fn distribution_index_enforces_signature_and_keeps_withdrawals_on_rollback() {
        let mut supervisor = bound_supervisor();
        let root = TrustedRoot::new([0x42; 32]);
        let other_root = TrustedRoot::new([0x24; 32]);

        let v1 = distribution_package("1.0.0");
        let v2 = distribution_package("2.0.0");
        let d1 = PackageDigest::of(&v1);
        let d2 = PackageDigest::of(&v2);
        let mut packages = BTreeMap::new();
        packages.insert(d1, v1.clone());
        packages.insert(d2, v2.clone());

        let index_a = release_index_json(1, &[("window.demo-blur", "1.0.0", d1)], &[]);
        let signature = root.sign(&index_a);
        assert_eq!(
            verify_release_index(&index_a, &other_root.sign(&index_a), &root)
                .expect_err("unrooted index")
                .reason,
            RegistryReason::UntrustedOrigin
        );
        let verified = verify_release_index(&index_a, &signature, &root).expect("trusted index");
        assert_eq!(verified.sequence, 1);
        let revision = supervisor
            .apply_release_index(7, 1, supervisor.revision(), &verified, &packages)
            .expect("apply A");
        let state = supervisor.domain_state(7, 1).unwrap();
        assert!(state.accepted.contains(&(
            "window.demo-blur".to_string(),
            PackageVersion::parse("1.0.0").unwrap(),
            d1
        )));

        assert_eq!(
            supervisor
                .apply_release_index(7, 1, supervisor.revision(), &verified, &packages)
                .expect_err("stale sequence")
                .reason,
            RegistryReason::StaleIndex
        );

        // Tampered package bytes fail before state changes.
        let mut tampered = packages.clone();
        let mut bad = v2.clone();
        bad[10] ^= 0x01;
        tampered.insert(d2, bad);
        let index_b = release_index_json(
            2,
            &[
                ("window.demo-blur", "1.0.0", d1),
                ("window.demo-blur", "2.0.0", d2),
            ],
            &[("window.demo-blur", "1.0.0", 2)],
        );
        let verified_b = verify_release_index(&index_b, &root.sign(&index_b), &root).expect("B");
        assert_eq!(
            supervisor
                .apply_release_index(7, 1, supervisor.revision(), &verified_b, &tampered)
                .expect_err("tampered bytes")
                .reason,
            RegistryReason::DigestMismatch
        );
        assert_eq!(supervisor.domain_state(7, 1).unwrap().index_sequence, 1);

        let revision = supervisor
            .apply_release_index(7, 1, revision, &verified_b, &packages)
            .expect("apply B");
        let state = supervisor.domain_state(7, 1).unwrap();
        assert!(state.is_withdrawn("window.demo-blur", PackageVersion::parse("1.0.0").unwrap()));
        assert_eq!(
            state
                .distribution_withdraw_watermark
                .get("window.demo-blur"),
            Some(&2)
        );

        // Rolling back the release set keeps B's withdrawal tombstone:
        // preference 1.0.0 stays unmapped and reports incompatible_version.
        let index_c = release_index_json(
            3,
            &[
                ("window.demo-blur", "1.0.0", d1),
                ("window.demo-blur", "2.0.0", d2),
            ],
            &[("window.demo-blur", "1.0.0", 2)],
        );
        let verified_c = verify_release_index(&index_c, &root.sign(&index_c), &root).expect("C");
        let revision = supervisor
            .apply_release_index(7, 1, revision, &verified_c, &packages)
            .expect("apply C");
        let state = supervisor.domain_state(7, 1).unwrap();
        assert!(state.is_withdrawn("window.demo-blur", PackageVersion::parse("1.0.0").unwrap()));
        let preference = PreferenceEntry {
            effect_id: "window.demo-blur".to_string(),
            version: PackageVersion::parse("1.0.0").unwrap(),
            params: BTreeMap::new(),
        };
        let mapping = map_preference(&preference, state, &verified_c.releases);
        assert!(!mapping.mapped);
        assert_eq!(mapping.reason, Some(RegistryReason::IncompatibleVersion));
        assert_eq!(mapping.version, preference.version);

        // A distribution package file cannot claim local origin, and an id
        // outside window.* is rejected as untrusted.
        let local_file = SAMPLE
            .replace(
                "\"id\": \"user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.focus-outline\"",
                "\"id\": \"window.demo-blur\"",
            )
            .into_bytes();
        let d_local = PackageDigest::of(&local_file);
        let mut mixed = BTreeMap::new();
        mixed.insert(d_local, local_file);
        let index_mixed = release_index_json(4, &[("window.demo-blur", "1.0.0", d_local)], &[]);
        let verified_mixed =
            verify_release_index(&index_mixed, &root.sign(&index_mixed), &root).expect("mixed");
        assert_eq!(
            supervisor
                .apply_release_index(7, 1, revision, &verified_mixed, &mixed)
                .expect_err("origin mismatch")
                .reason,
            RegistryReason::OriginMismatch
        );
        let bad_id = release_index_json(
            5,
            &[("user.7c2e7c2e7c2e7c2e7c2e7c2e7c2e7c2e.blur", "1.0.0", d1)],
            &[],
        );
        assert_eq!(
            verify_release_index(&bad_id, &root.sign(&bad_id), &root)
                .expect_err("non-window id")
                .reason,
            RegistryReason::UntrustedOrigin
        );
    }

    #[test]
    fn preference_maps_only_to_compatible_accepted_package() {
        let mut supervisor = bound_supervisor();
        let root = TrustedRoot::new([0x7a; 32]);
        let v1 = distribution_package("1.0.0");
        let v2 = distribution_package("2.0.0");
        let d1 = PackageDigest::of(&v1);
        let d2 = PackageDigest::of(&v2);
        let mut packages = BTreeMap::new();
        packages.insert(d1, v1.clone());
        packages.insert(d2, v2.clone());
        let index = release_index_json(
            1,
            &[
                ("window.demo-blur", "1.0.0", d1),
                ("window.demo-blur", "2.0.0", d2),
            ],
            &[],
        );
        let verified = verify_release_index(&index, &root.sign(&index), &root).expect("index");
        supervisor
            .apply_release_index(7, 1, supervisor.revision(), &verified, &packages)
            .expect("apply");
        let state = supervisor.domain_state(7, 1).unwrap();

        let preference = PreferenceEntry {
            effect_id: "window.demo-blur".to_string(),
            version: PackageVersion::parse("1.0.0").unwrap(),
            params: BTreeMap::new(),
        };
        let mapping = map_preference(&preference, state, &verified.releases);
        assert!(mapping.mapped);
        assert_eq!(mapping.version, PackageVersion::parse("1.0.0").unwrap());
        assert_eq!(mapping.reason, None);

        let newer = PreferenceEntry {
            effect_id: "window.demo-blur".to_string(),
            version: PackageVersion::parse("2.0.0").unwrap(),
            params: BTreeMap::new(),
        };
        let mapping = map_preference(&newer, state, &verified.releases);
        assert!(mapping.mapped);
        assert_eq!(mapping.version, PackageVersion::parse("2.0.0").unwrap());

        let missing = PreferenceEntry {
            effect_id: "window.unknown".to_string(),
            version: PackageVersion::parse("1.0.0").unwrap(),
            params: BTreeMap::new(),
        };
        let mapping = map_preference(&missing, state, &verified.releases);
        assert!(!mapping.mapped);
        assert_eq!(mapping.reason, Some(RegistryReason::IncompatibleVersion));
        assert_eq!(mapping.version, missing.version);
    }
}
