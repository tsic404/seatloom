//! X07 desktop-bridge admission and in-domain task gate.
//!
//! The bridge is assembled by the X11 adapter of the domain host. It uses the
//! same `libxserver` instance as an ordinary authenticated X client and the
//! Wayland adapter's commit/cancel endpoint, so the system control plane never
//! sees offers, tasks or payloads. This module owns the three-state admission
//! (`disabled`, `unavailable`, `ready`) and the ordered task/revocation gate
//! required before any cross-protocol selection or drop data is moved.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// ABI v2 `core_modern` profile bit.
pub const PROFILE_CORE_MODERN: u32 = 1 << 0;
/// ABI v2 `present_software` profile bit.
pub const PROFILE_PRESENT_SOFTWARE: u32 = 1 << 3;
/// ABI v2 `xi2_modern` profile bit.
pub const PROFILE_XI2_MODERN: u32 = 1 << 6;
/// Minimum mask for a complete X07 assembly: bits 0 and 3.
pub const REQUIRED_PROFILE_MASK: u32 = PROFILE_CORE_MODERN | PROFILE_PRESENT_SOFTWARE;
/// Alias used in the design wording (`enabled_profiles` mask `0x9`).
pub const X07_REQUIRED_PROFILE_MASK: u32 = REQUIRED_PROFILE_MASK;

pub const IDLE_TIMEOUT_NS: u64 = 30_000_000_000;
pub const TOTAL_TIMEOUT_NS: u64 = 120_000_000_000;
pub const MAX_DIRECT_BYTES: u64 = 262_144;
pub const MAX_TASK_BYTES: u64 = 67_108_864;
pub const MAX_CHUNK_BYTES: u64 = 65_536;

/// The `x07` boolean is host configuration, defaulting to `false`, never an X
/// profile or an application environment variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BridgeSettings {
    pub enabled: bool,
}

/// Facts probed from the in-domain `libxserver` instance. The host must not
/// borrow a v1 instance or a second X instance to cover missing profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LibraryCapabilities {
    pub library_present: bool,
    pub abi_major: u32,
    pub supported_profiles: u32,
    pub submit_host_input_v2: bool,
    pub set_host_keymap_v2: bool,
    /// The library exports the three ABI v2 connection-attribution entries
    /// and the lease return entry, so X11 window facts may be attributed.
    #[serde(default)]
    pub origin_attribution_v2: bool,
}

impl LibraryCapabilities {
    pub const fn complete_v2() -> Self {
        LibraryCapabilities {
            library_present: true,
            abi_major: 2,
            supported_profiles: REQUIRED_PROFILE_MASK,
            submit_host_input_v2: true,
            set_host_keymap_v2: true,
            origin_attribution_v2: true,
        }
    }

    pub const fn complete_v2_with_xi2() -> Self {
        LibraryCapabilities {
            supported_profiles: REQUIRED_PROFILE_MASK | PROFILE_XI2_MODERN,
            ..Self::complete_v2()
        }
    }

    pub const fn announces_xi2(self) -> bool {
        self.supported_profiles & PROFILE_XI2_MODERN != 0
            && self.submit_host_input_v2
            && self.set_host_keymap_v2
    }
}

/// Current-binding facts the bridge needs before it can become `ready`.
/// `ready` never authorizes a single task; each task still needs an explicit
/// grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BridgePrerequisites {
    pub x11_client_authenticated: bool,
    pub xwire_register_subscribe: bool,
    pub wayland_commit_cancel_ready: bool,
    pub seat_authorization_current: bool,
    pub revocation_notification: bool,
    pub xim_source: bool,
    pub settings_source: bool,
    pub file_grant_entry: bool,
}

impl BridgePrerequisites {
    pub const fn all_current() -> Self {
        BridgePrerequisites {
            x11_client_authenticated: true,
            xwire_register_subscribe: true,
            wayland_commit_cancel_ready: true,
            seat_authorization_current: true,
            revocation_notification: true,
            xim_source: true,
            settings_source: true,
            file_grant_entry: true,
        }
    }

    fn first_missing(&self) -> Option<&'static str> {
        if !self.x11_client_authenticated || !self.xwire_register_subscribe {
            return Some("xwire_unavailable");
        }
        if !self.wayland_commit_cancel_ready {
            return Some("wayland_endpoint_unavailable");
        }
        if !self.seat_authorization_current || !self.revocation_notification {
            return Some("seat_authorization_missing");
        }
        if !self.xim_source {
            return Some("xim_source_missing");
        }
        if !self.settings_source {
            return Some("settings_source_missing");
        }
        if !self.file_grant_entry {
            return Some("file_grant_entry_missing");
        }
        None
    }
}

/// Same-version evidence required before the X07 contract may be announced.
/// Runtime readiness (every current binding present) is separate from formal
/// announcement, and neither subsumes the X05/X11 profile announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BridgeAnnouncement {
    pub library_v2_instance_created: bool,
    pub host_bridge_barrier_proven: bool,
}

impl BridgeAnnouncement {
    pub const fn proven() -> Self {
        BridgeAnnouncement {
            library_v2_instance_created: true,
            host_bridge_barrier_proven: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeState {
    Disabled,
    Unavailable,
    Ready,
}

impl BridgeState {
    pub fn as_str(self) -> &'static str {
        match self {
            BridgeState::Disabled => "disabled",
            BridgeState::Unavailable => "unavailable",
            BridgeState::Ready => "ready",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeStatus {
    pub state: BridgeState,
    pub reason: Option<String>,
    pub announces_x07: bool,
    pub announces_xi2_modern: bool,
}

impl BridgeStatus {
    fn disabled() -> Self {
        BridgeStatus {
            state: BridgeState::Disabled,
            reason: None,
            announces_x07: false,
            announces_xi2_modern: false,
        }
    }

    pub fn unavailable(reason: &str) -> Self {
        BridgeStatus {
            state: BridgeState::Unavailable,
            reason: Some(reason.to_string()),
            announces_x07: false,
            announces_xi2_modern: false,
        }
    }

    pub fn ready(announces_xi2_modern: bool, announcement: BridgeAnnouncement) -> Self {
        BridgeStatus {
            state: BridgeState::Ready,
            reason: None,
            announces_x07: announcement.library_v2_instance_created
                && announcement.host_bridge_barrier_proven,
            announces_xi2_modern,
        }
    }
}

/// Complete admission input for the triple-state bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct X07 {
    pub settings: BridgeSettings,
    pub capabilities: LibraryCapabilities,
    pub prerequisites: BridgePrerequisites,
    #[serde(default)]
    pub announcement: BridgeAnnouncement,
}

impl X07 {
    pub fn evaluate(&self) -> BridgeStatus {
        if !self.settings.enabled {
            return BridgeStatus::disabled();
        }
        if !self.capabilities.library_present {
            return BridgeStatus::unavailable("library_unavailable");
        }
        if self.capabilities.abi_major != 2 {
            return BridgeStatus::unavailable("abi_unsupported");
        }
        if self.capabilities.supported_profiles & REQUIRED_PROFILE_MASK != REQUIRED_PROFILE_MASK {
            return BridgeStatus::unavailable("profiles_missing");
        }
        // Missing host input/keymap symbols are reported as `unsupported` and
        // never announce `xi2_modern`; borrowing a removed entry point is not
        // an alternative.
        if !self.capabilities.submit_host_input_v2 || !self.capabilities.set_host_keymap_v2 {
            return BridgeStatus::unavailable("unsupported");
        }
        if let Some(reason) = self.prerequisites.first_missing() {
            return BridgeStatus::unavailable(reason);
        }
        BridgeStatus::ready(self.capabilities.announces_xi2(), self.announcement)
    }
}

/// Selection class carried by a bridge offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionKind {
    Primary,
    Clipboard,
    Dnd,
}

/// Key of one offer. The bridge mirrors only its own local objects; no private
/// identifier is pushed into MIME types, X properties or client messages.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OfferKey {
    pub login: u64,
    pub seat: u64,
    pub domain: u64,
    pub audience: u64,
    pub endpoint_generation: u64,
    pub selection: SelectionKind,
}

/// Identifier of one bridge transfer: `(instance generation, sequence)`.
/// Both components are non-zero and never wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransferId {
    pub bridge_generation: u64,
    pub sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub key: OfferKey,
    pub ownership_generation: u64,
    pub formats: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferPurpose {
    Selection,
    Drop,
}

/// Explicit per-task grant. Every field is required; there is no default
/// audience and no value derived from an X atom, cookie or focus alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub login: u64,
    pub seat: u64,
    pub domain: u64,
    pub audience: u64,
    pub purpose: TransferPurpose,
    pub permissions: GrantPermissions,
    pub source_endpoint_generation: u64,
    pub target_endpoint_generation: u64,
    pub offer_generation: u64,
    pub format: String,
    pub authorization_generation: u64,
    pub expires_mono_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDecision {
    Granted,
    Denied,
}

/// Each permission is decided separately and has no default. Positive terms
/// must be explicit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantPermissions {
    pub metadata: PermissionDecision,
    pub source_read: PermissionDecision,
    pub broker: PermissionDecision,
    pub target_write: PermissionDecision,
}

impl GrantPermissions {
    pub const fn all_granted() -> Self {
        GrantPermissions {
            metadata: PermissionDecision::Granted,
            source_read: PermissionDecision::Granted,
            broker: PermissionDecision::Granted,
            target_write: PermissionDecision::Granted,
        }
    }

    pub fn all_granted_now(&self) -> bool {
        self.metadata == PermissionDecision::Granted
            && self.source_read == PermissionDecision::Granted
            && self.broker == PermissionDecision::Granted
            && self.target_write == PermissionDecision::Granted
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelReason {
    Denied,
    Revoked,
    OwnerChanged,
    PeerEof,
    TotalTimeout,
    IdleTimeout,
    InvalidData,
    ResourceLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResult {
    pub completed: bool,
    pub reason: Option<CancelReason>,
    pub delivered_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Requested,
    Granted,
    Transferring,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeTask {
    pub id: TransferId,
    pub offer: Offer,
    pub target_endpoint_generation: u64,
    pub format: String,
    pub purpose: TransferPurpose,
    pub drag_generation: Option<u64>,
    pub grant: Option<Grant>,
    pub received_bytes: u64,
    pub delivered_bytes: u64,
    pub source_complete: bool,
    pub created_mono_ns: u64,
    pub idle_deadline_ns: u64,
    pub total_deadline_ns: u64,
    pub state: TaskState,
    pub result: Option<TransferResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BridgeError {
    #[error("bridge generation must be non-zero")]
    ZeroGeneration,
    #[error("bridge transfer sequence exhausted")]
    SequenceExhausted,
    #[error("offer generation exhausted")]
    OwnershipExhausted,
    #[error("offer is not current")]
    OfferNotCurrent,
    #[error("transfer is unknown")]
    UnknownTransfer,
    #[error("transfer is no longer active")]
    TransferInactive,
    #[error("transfer has no grant")]
    NotGranted,
    #[error("grant does not match the task binding")]
    GrantMismatch,
    #[error("grant is already expired")]
    GrantExpired,
    #[error("no authenticated target is bound")]
    TargetUnavailable,
    #[error("chunk exceeds the bridge block limit")]
    ChunkTooLarge,
    #[error("drop requests require a drag generation")]
    MissingDragGeneration,
    #[error("offer metadata permission was not granted")]
    MetadataNotGranted,
    #[error("endpoint generation must be non-zero")]
    ZeroEndpointGeneration,
    #[error("grant permission was denied")]
    PermissionDenied,
    #[error("source is not complete")]
    SourceIncomplete,
    #[error("destination write exceeds the proven source")]
    WriteExceedsSource,
    #[error("transfer finished before the complete source was delivered")]
    TransferIncomplete,
    #[error("source length did not match the received bytes")]
    InvalidSourceLength,
}

/// One bridge instance. It owns offers, tasks, transfer IDs and terminal
/// results; it never owns system permission.
#[derive(Debug)]
pub struct BridgeInstance {
    generation: u64,
    next_transfer: u64,
    next_ownership: u64,
    offers: HashMap<OfferKey, Offer>,
    tasks: HashMap<TransferId, BridgeTask>,
}

/// Ordered effect emitted by the host-owned bridge runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeEffect {
    /// The single terminal settlement of one transfer.
    Settled {
        id: TransferId,
        result: TransferResult,
    },
}

/// Real destination write used by the host barrier. The bridge validates the
/// current generation and authorization immediately before calling this.
pub trait TargetSink {
    fn write(&mut self, id: TransferId, data: &[u8]) -> Result<(), BridgeError>;
}

/// Host-process-only X07 task runtime. The system control plane never sees
/// offers, grants or payload bytes; this runtime owns them, emits destination
/// writes only after the complete source is proven, announces each terminal
/// settlement once, and advances every deadline without client traffic.
#[derive(Debug)]
pub struct HostBridge {
    instance: BridgeInstance,
    source_chunks: HashMap<TransferId, Vec<Vec<u8>>>,
    pending_writes: HashMap<TransferId, VecDeque<Vec<u8>>>,
    announced: HashSet<TransferId>,
    effects: VecDeque<BridgeEffect>,
}

impl HostBridge {
    pub fn new(generation: u64) -> Result<Self, BridgeError> {
        Ok(HostBridge {
            instance: BridgeInstance::new(generation)?,
            source_chunks: HashMap::new(),
            pending_writes: HashMap::new(),
            announced: HashSet::new(),
            effects: VecDeque::new(),
        })
    }

    pub fn generation(&self) -> u64 {
        self.instance.generation()
    }

    pub fn publish_offer(
        &mut self,
        key: OfferKey,
        formats: Vec<String>,
        metadata: PermissionDecision,
        now_mono_ns: u64,
    ) -> Result<Offer, BridgeError> {
        let offer = self
            .instance
            .publish_offer(key, formats, metadata, now_mono_ns)?;
        self.collect_settlements();
        Ok(offer)
    }

    pub fn request(
        &mut self,
        key: &OfferKey,
        target_endpoint_generation: u64,
        format: impl Into<String>,
        purpose: TransferPurpose,
        drag_generation: Option<u64>,
        now_mono_ns: u64,
    ) -> Result<TransferId, BridgeError> {
        let id = self.instance.request(
            key,
            target_endpoint_generation,
            format,
            purpose,
            drag_generation,
            now_mono_ns,
        )?;
        self.collect_settlements();
        Ok(id)
    }

    pub fn grant(
        &mut self,
        id: TransferId,
        grant: Grant,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.instance.grant(id, grant, now_mono_ns)?;
        self.collect_settlements();
        Ok(())
    }

    /// Accept one source chunk into the host buffer. No destination write is
    /// emitted until `source_end` proves the complete source.
    pub fn source_chunk(
        &mut self,
        id: TransferId,
        data: &[u8],
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.instance
            .source_chunk(id, data.len() as u64, now_mono_ns)?;
        self.source_chunks
            .entry(id)
            .or_default()
            .push(data.to_vec());
        self.collect_settlements();
        Ok(())
    }

    /// Prove the source length, then emit the buffered chunks as ordered
    /// destination writes.
    pub fn source_end(
        &mut self,
        id: TransferId,
        total_bytes: u64,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.instance.source_end(id, total_bytes, now_mono_ns)?;
        if let Some(chunks) = self.source_chunks.remove(&id) {
            let queue = self.pending_writes.entry(id).or_default();
            for chunk in chunks {
                queue.push_back(chunk);
            }
        }
        self.collect_settlements();
        Ok(())
    }

    /// Validate current generation and authorization, perform exactly one
    /// bounded destination write, and count it only after the sink confirms.
    /// Queued data for inactive, revoked, replaced or expired tasks is
    /// discarded before it can leave the host.
    pub fn deliver_next<S: TargetSink>(
        &mut self,
        now_mono_ns: u64,
        sink: &mut S,
    ) -> Result<Option<TransferId>, BridgeError> {
        self.instance.expire(now_mono_ns);
        self.prune_pending();
        let mut ids: Vec<TransferId> = self.pending_writes.keys().copied().collect();
        ids.sort();
        for id in ids {
            let Some(chunk) = self
                .pending_writes
                .get(&id)
                .and_then(|queue| queue.front())
                .cloned()
            else {
                continue;
            };
            let bytes = chunk.len() as u64;
            match self.instance.validate_write(id, bytes, now_mono_ns) {
                Ok(()) => {}
                Err(BridgeError::TransferInactive | BridgeError::OfferNotCurrent) => {
                    self.pending_writes.remove(&id);
                    continue;
                }
                Err(error) => return Err(error),
            }
            if let Err(error) = sink.write(id, &chunk) {
                self.instance.cancel(id, CancelReason::Denied, now_mono_ns);
                self.pending_writes.remove(&id);
                self.collect_settlements();
                return Err(error);
            }
            self.instance.write_target(id, bytes, now_mono_ns)?;
            if let Some(queue) = self.pending_writes.get_mut(&id) {
                queue.pop_front();
            }
            if self
                .pending_writes
                .get(&id)
                .is_some_and(|queue| queue.is_empty())
            {
                self.pending_writes.remove(&id);
            }
            self.collect_settlements();
            return Ok(Some(id));
        }
        self.collect_settlements();
        Ok(None)
    }

    /// Count one destination write that the host completed in order.
    pub fn write_target(
        &mut self,
        id: TransferId,
        bytes: u64,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.instance.write_target(id, bytes, now_mono_ns)?;
        self.collect_settlements();
        Ok(())
    }

    pub fn finish(&mut self, id: TransferId, now_mono_ns: u64) -> Result<(), BridgeError> {
        self.instance.finish(id, now_mono_ns)?;
        self.collect_settlements();
        Ok(())
    }

    pub fn revoke(
        &mut self,
        login: u64,
        seat: u64,
        domain: u64,
        now_mono_ns: u64,
    ) -> Vec<TransferId> {
        let revoked = self.instance.revoke(login, seat, domain, now_mono_ns);
        self.source_chunks.retain(|id, _| !revoked.contains(id));
        self.prune_pending();
        self.collect_settlements();
        revoked
    }

    /// Advance every deadline and announce newly settled transfers once.
    pub fn tick(&mut self, now_mono_ns: u64) {
        self.instance.expire(now_mono_ns);
        self.prune_pending();
        self.collect_settlements();
    }

    pub fn drain_effects(&mut self) -> Vec<BridgeEffect> {
        self.effects.drain(..).collect()
    }

    pub fn task(&self, id: TransferId) -> Option<&BridgeTask> {
        self.instance.task(id)
    }

    pub fn result(&self, id: TransferId) -> Option<&TransferResult> {
        self.instance.result(id)
    }

    fn collect_settlements(&mut self) {
        self.prune_pending();
        let mut settled: Vec<(TransferId, TransferResult)> = self
            .instance
            .tasks
            .iter()
            .filter(|(id, task)| !self.announced.contains(id) && task.result.is_some())
            .map(|(id, task)| (*id, task.result.clone().expect("checked")))
            .collect();
        settled.sort_by_key(|(id, _)| (id.bridge_generation, id.sequence));
        for (id, result) in settled {
            self.announced.insert(id);
            self.effects.push_back(BridgeEffect::Settled { id, result });
        }
    }

    fn prune_pending(&mut self) {
        let instance = &self.instance;
        self.pending_writes.retain(|id, _| {
            instance
                .task(*id)
                .is_some_and(|task| task.is_active() && task.source_complete)
        });
    }
}

impl BridgeInstance {
    pub fn new(generation: u64) -> Result<Self, BridgeError> {
        if generation == 0 {
            return Err(BridgeError::ZeroGeneration);
        }
        Ok(BridgeInstance {
            generation,
            next_transfer: 1,
            next_ownership: 1,
            offers: HashMap::new(),
            tasks: HashMap::new(),
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Publish an offer and invalidate any older offer of the same selection
    /// class for the same login/seat/domain/audience.
    pub fn publish_offer(
        &mut self,
        key: OfferKey,
        formats: Vec<String>,
        metadata: PermissionDecision,
        now_mono_ns: u64,
    ) -> Result<Offer, BridgeError> {
        if metadata != PermissionDecision::Granted {
            return Err(BridgeError::MetadataNotGranted);
        }
        if key.endpoint_generation == 0 {
            return Err(BridgeError::ZeroEndpointGeneration);
        }
        let ownership_generation = self.next_ownership;
        self.next_ownership = self
            .next_ownership
            .checked_add(1)
            .ok_or(BridgeError::OwnershipExhausted)?;
        let stale: Vec<TransferId> = self
            .tasks
            .iter()
            .filter(|(_, task)| {
                task.offer.key.selection == key.selection
                    && task.offer.key.login == key.login
                    && task.offer.key.seat == key.seat
                    && task.offer.key.domain == key.domain
                    && task.is_active()
            })
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.cancel(id, CancelReason::OwnerChanged, now_mono_ns);
        }
        self.offers.retain(|existing, _| {
            existing.selection != key.selection
                || existing.login != key.login
                || existing.seat != key.seat
                || existing.domain != key.domain
        });
        let offer = Offer {
            key: key.clone(),
            ownership_generation,
            formats,
        };
        self.offers.insert(key, offer.clone());
        Ok(offer)
    }

    pub fn current_offer(&self, key: &OfferKey) -> Option<&Offer> {
        self.offers.get(key)
    }

    /// Request a transfer against the current offer. Acceptance or immediate
    /// rejection always returns the allocated transfer ID.
    pub fn request(
        &mut self,
        key: &OfferKey,
        target_endpoint_generation: u64,
        format: impl Into<String>,
        purpose: TransferPurpose,
        drag_generation: Option<u64>,
        now_mono_ns: u64,
    ) -> Result<TransferId, BridgeError> {
        if purpose == TransferPurpose::Drop && drag_generation.is_none() {
            return Err(BridgeError::MissingDragGeneration);
        }
        if target_endpoint_generation == 0 {
            return Err(BridgeError::ZeroEndpointGeneration);
        }
        let offer = self
            .offers
            .get(key)
            .cloned()
            .ok_or(BridgeError::OfferNotCurrent)?;
        let sequence = self.next_transfer;
        self.next_transfer = sequence
            .checked_add(1)
            .ok_or(BridgeError::SequenceExhausted)?;
        let id = TransferId {
            bridge_generation: self.generation,
            sequence,
        };
        let task = BridgeTask {
            id,
            offer,
            target_endpoint_generation,
            format: format.into(),
            purpose,
            drag_generation,
            grant: None,
            received_bytes: 0,
            delivered_bytes: 0,
            source_complete: false,
            created_mono_ns: now_mono_ns,
            idle_deadline_ns: now_mono_ns.saturating_add(IDLE_TIMEOUT_NS),
            total_deadline_ns: now_mono_ns.saturating_add(TOTAL_TIMEOUT_NS),
            state: TaskState::Requested,
            result: None,
        };
        self.tasks.insert(id, task);
        Ok(id)
    }

    /// Apply an explicit grant after re-checking the offer generation and
    /// authorization deadline.
    pub fn grant(
        &mut self,
        id: TransferId,
        grant: Grant,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.expire(now_mono_ns);
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(BridgeError::UnknownTransfer)?;
        match task.state {
            TaskState::Requested => {}
            _ => return Err(BridgeError::TransferInactive),
        }
        let offer = &task.offer;
        let matches = grant.login == offer.key.login
            && grant.seat == offer.key.seat
            && grant.domain == offer.key.domain
            && grant.audience == offer.key.audience
            && grant.purpose == task.purpose
            && grant.offer_generation == offer.ownership_generation
            && grant.source_endpoint_generation == offer.key.endpoint_generation
            && grant.target_endpoint_generation == task.target_endpoint_generation
            && grant.format == task.format
            && grant.authorization_generation != 0
            && grant.source_endpoint_generation != 0
            && grant.target_endpoint_generation != 0;
        if !matches {
            return Err(BridgeError::GrantMismatch);
        }
        if now_mono_ns >= grant.expires_mono_ns {
            return Err(BridgeError::GrantExpired);
        }
        if !grant.permissions.all_granted_now() {
            task.cancel(CancelReason::Denied);
            return Err(BridgeError::PermissionDenied);
        }
        task.grant = Some(grant);
        task.state = TaskState::Granted;
        Ok(())
    }

    /// Accept one bounded source chunk. The destination cannot be opened
    /// until a matching `source_end` proves the complete source.
    pub fn source_chunk(
        &mut self,
        id: TransferId,
        bytes: u64,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.expire(now_mono_ns);
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(BridgeError::UnknownTransfer)?;
        if !task.is_active() {
            return Err(BridgeError::TransferInactive);
        }
        if task.grant.is_none() {
            return Err(BridgeError::NotGranted);
        }
        if task.source_complete {
            task.cancel(CancelReason::InvalidData);
            return Err(BridgeError::TransferInactive);
        }
        if bytes > MAX_CHUNK_BYTES {
            task.cancel(CancelReason::ResourceLimit);
            return Err(BridgeError::ChunkTooLarge);
        }
        if !offer_still_current(&self.offers, task) {
            task.cancel(CancelReason::OwnerChanged);
            return Err(BridgeError::OfferNotCurrent);
        }
        let next_received = task.received_bytes.saturating_add(bytes);
        if next_received > MAX_TASK_BYTES {
            task.cancel(CancelReason::ResourceLimit);
            return Ok(());
        }
        task.received_bytes = next_received;
        task.state = TaskState::Transferring;
        if bytes > 0 {
            task.idle_deadline_ns = now_mono_ns.saturating_add(IDLE_TIMEOUT_NS);
        }
        Ok(())
    }

    /// Prove the source length. A short or oversized source settles the
    /// original task once and can never open the destination.
    pub fn source_end(
        &mut self,
        id: TransferId,
        total_bytes: u64,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.expire(now_mono_ns);
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(BridgeError::UnknownTransfer)?;
        if !task.is_active() {
            return Err(BridgeError::TransferInactive);
        }
        if task.grant.is_none() {
            return Err(BridgeError::NotGranted);
        }
        if total_bytes == 0 || total_bytes > MAX_TASK_BYTES {
            task.cancel(if total_bytes > MAX_TASK_BYTES {
                CancelReason::ResourceLimit
            } else {
                CancelReason::InvalidData
            });
            return Err(if total_bytes > MAX_TASK_BYTES {
                BridgeError::ChunkTooLarge
            } else {
                BridgeError::InvalidSourceLength
            });
        }
        if total_bytes != task.received_bytes {
            task.cancel(if total_bytes > task.received_bytes {
                CancelReason::PeerEof
            } else {
                CancelReason::InvalidData
            });
            return Err(BridgeError::InvalidSourceLength);
        }
        if !offer_still_current(&self.offers, task) {
            task.cancel(CancelReason::OwnerChanged);
            return Err(BridgeError::OfferNotCurrent);
        }
        task.source_complete = true;
        task.state = TaskState::Transferring;
        Ok(())
    }

    /// Write a bounded destination chunk after the complete source has been
    /// proven. The current offer, grant and permission are rechecked before
    /// any byte is counted.
    pub fn validate_write(
        &self,
        id: TransferId,
        bytes: u64,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        let task = self.tasks.get(&id).ok_or(BridgeError::UnknownTransfer)?;
        if !task.is_active() {
            return Err(BridgeError::TransferInactive);
        }
        let Some(grant) = &task.grant else {
            return Err(BridgeError::NotGranted);
        };
        if now_mono_ns >= grant.expires_mono_ns {
            return Err(BridgeError::GrantExpired);
        }
        if !grant.permissions.all_granted_now() {
            return Err(BridgeError::PermissionDenied);
        }
        if !task.source_complete {
            return Err(BridgeError::SourceIncomplete);
        }
        if !offer_still_current(&self.offers, task) {
            return Err(BridgeError::OfferNotCurrent);
        }
        if bytes > MAX_CHUNK_BYTES {
            return Err(BridgeError::ChunkTooLarge);
        }
        let remaining = task.received_bytes.saturating_sub(task.delivered_bytes);
        if bytes > remaining {
            return Err(BridgeError::WriteExceedsSource);
        }
        Ok(())
    }

    pub fn write_target(
        &mut self,
        id: TransferId,
        bytes: u64,
        now_mono_ns: u64,
    ) -> Result<(), BridgeError> {
        self.expire(now_mono_ns);
        self.validate_write(id, bytes, now_mono_ns)?;
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(BridgeError::UnknownTransfer)?;
        task.delivered_bytes = task.delivered_bytes.saturating_add(bytes);
        if bytes > 0 {
            task.idle_deadline_ns = now_mono_ns.saturating_add(IDLE_TIMEOUT_NS);
        }
        Ok(())
    }

    /// Finish a transfer after the complete source has been proven and fully
    /// delivered.
    pub fn finish(&mut self, id: TransferId, now_mono_ns: u64) -> Result<(), BridgeError> {
        self.expire(now_mono_ns);
        let task = self
            .tasks
            .get_mut(&id)
            .ok_or(BridgeError::UnknownTransfer)?;
        if task.state != TaskState::Transferring {
            return Err(BridgeError::TransferInactive);
        }
        if !task.source_complete {
            return Err(BridgeError::SourceIncomplete);
        }
        if task.delivered_bytes != task.received_bytes {
            return Err(BridgeError::TransferIncomplete);
        }
        task.result = Some(TransferResult {
            completed: true,
            reason: None,
            delivered_bytes: task.delivered_bytes,
        });
        task.state = TaskState::Completed;
        Ok(())
    }

    /// Cancel an active transfer. Repeated or late cancellation never
    /// overwrites the single terminal result.
    pub fn cancel(
        &mut self,
        id: TransferId,
        reason: CancelReason,
        _now_mono_ns: u64,
    ) -> Option<TransferResult> {
        let task = self.tasks.get_mut(&id)?;
        if !task.is_active() {
            return None;
        }
        task.cancel(reason);
        task.result.clone()
    }

    /// Revoke every active task bound to the given login/seat/domain.
    pub fn revoke(
        &mut self,
        login: u64,
        seat: u64,
        domain: u64,
        now_mono_ns: u64,
    ) -> Vec<TransferId> {
        let revoked: Vec<TransferId> = self
            .tasks
            .iter()
            .filter(|(_, task)| {
                task.is_active()
                    && task.offer.key.login == login
                    && task.offer.key.seat == seat
                    && task.offer.key.domain == domain
            })
            .map(|(id, _)| *id)
            .collect();
        for id in &revoked {
            self.cancel(*id, CancelReason::Revoked, now_mono_ns);
        }
        self.offers
            .retain(|key, _| !(key.login == login && key.seat == seat && key.domain == domain));
        revoked
    }

    /// Advance timers without waiting for a client request. The caller must
    /// process revocations and generation changes before calling this.
    pub fn expire(&mut self, now_mono_ns: u64) {
        let due: Vec<(TransferId, CancelReason)> = self
            .tasks
            .iter()
            .filter(|(_, task)| task.is_active())
            .filter_map(|(id, task)| {
                if task
                    .grant
                    .as_ref()
                    .is_some_and(|grant| now_mono_ns >= grant.expires_mono_ns)
                {
                    Some((*id, CancelReason::Revoked))
                } else if now_mono_ns >= task.total_deadline_ns {
                    Some((*id, CancelReason::TotalTimeout))
                } else if now_mono_ns >= task.idle_deadline_ns {
                    Some((*id, CancelReason::IdleTimeout))
                } else {
                    None
                }
            })
            .collect();
        for (id, reason) in due {
            self.cancel(id, reason, now_mono_ns);
        }
    }

    pub fn task(&self, id: TransferId) -> Option<&BridgeTask> {
        self.tasks.get(&id)
    }

    pub fn result(&self, id: TransferId) -> Option<&TransferResult> {
        self.tasks.get(&id).and_then(|task| task.result.as_ref())
    }
}

fn offer_still_current(offers: &HashMap<OfferKey, Offer>, task: &BridgeTask) -> bool {
    offers
        .get(&task.offer.key)
        .is_some_and(|offer| offer.ownership_generation == task.offer.ownership_generation)
}

impl BridgeTask {
    pub fn is_active(&self) -> bool {
        matches!(
            self.state,
            TaskState::Requested | TaskState::Granted | TaskState::Transferring
        )
    }

    fn cancel(&mut self, reason: CancelReason) {
        if !self.is_active() {
            return;
        }
        self.result = Some(TransferResult {
            completed: false,
            reason: Some(reason),
            delivered_bytes: self.delivered_bytes,
        });
        self.state = TaskState::Cancelled;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct RecordingSink {
        writes: Vec<(TransferId, Vec<u8>)>,
    }

    impl TargetSink for RecordingSink {
        fn write(&mut self, id: TransferId, data: &[u8]) -> Result<(), BridgeError> {
            self.writes.push((id, data.to_vec()));
            Ok(())
        }
    }

    fn complete_x07() -> X07 {
        X07 {
            settings: BridgeSettings { enabled: true },
            capabilities: LibraryCapabilities::complete_v2_with_xi2(),
            prerequisites: BridgePrerequisites::all_current(),
            announcement: BridgeAnnouncement::proven(),
        }
    }

    fn offer_key() -> OfferKey {
        OfferKey {
            login: 1,
            seat: 2,
            domain: 3,
            audience: 4,
            endpoint_generation: 5,
            selection: SelectionKind::Clipboard,
        }
    }

    fn publish(bridge: &mut BridgeInstance, now: u64) -> Offer {
        bridge
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                now,
            )
            .expect("offer")
    }

    fn grant_for(offer: &Offer, task: &BridgeTask, now: u64) -> Grant {
        Grant {
            login: offer.key.login,
            seat: offer.key.seat,
            domain: offer.key.domain,
            audience: offer.key.audience,
            purpose: task.purpose,
            permissions: GrantPermissions::all_granted(),
            source_endpoint_generation: offer.key.endpoint_generation,
            target_endpoint_generation: task.target_endpoint_generation,
            offer_generation: offer.ownership_generation,
            format: task.format.clone(),
            authorization_generation: 9,
            expires_mono_ns: now + 5_000_000_000,
        }
    }

    fn granted_task(bridge: &mut BridgeInstance, now: u64) -> (Offer, TransferId) {
        let offer = publish(bridge, now);
        let id = bridge
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                now,
            )
            .expect("task");
        let task = bridge.task(id).expect("task").clone();
        bridge
            .grant(id, grant_for(&offer, &task, now), now)
            .expect("grant");
        (offer, id)
    }

    #[test]
    fn disabled_is_not_unavailable() {
        let mut x07 = complete_x07();
        x07.settings.enabled = false;
        let status = x07.evaluate();
        assert_eq!(status.state, BridgeState::Disabled);
        assert!(status.reason.is_none());
        assert!(!status.announces_x07);
        assert!(!status.announces_xi2_modern);
    }

    #[test]
    fn missing_command_symbols_report_unsupported() {
        let mut x07 = complete_x07();
        x07.capabilities.submit_host_input_v2 = false;
        let status = x07.evaluate();
        assert_eq!(status.state, BridgeState::Unavailable);
        assert_eq!(status.reason.as_deref(), Some("unsupported"));
        assert!(!status.announces_xi2_modern);
    }

    #[test]
    fn requires_both_profile_bits_and_abi_two() {
        let mut x07 = complete_x07();
        x07.capabilities.supported_profiles = PROFILE_CORE_MODERN;
        assert_eq!(x07.evaluate().reason.as_deref(), Some("profiles_missing"));
        x07.capabilities.supported_profiles = REQUIRED_PROFILE_MASK;
        x07.capabilities.abi_major = 1;
        assert_eq!(x07.evaluate().reason.as_deref(), Some("abi_unsupported"));
    }

    #[test]
    fn ready_requires_every_current_binding() {
        let mut x07 = complete_x07();
        x07.prerequisites.file_grant_entry = false;
        assert_eq!(
            x07.evaluate().reason.as_deref(),
            Some("file_grant_entry_missing")
        );
        x07.prerequisites.file_grant_entry = true;
        let status = x07.evaluate();
        assert_eq!(status.state, BridgeState::Ready);
        assert!(status.announces_x07);
        assert!(status.announces_xi2_modern);
    }

    #[test]
    fn runtime_ready_without_two_layer_evidence_stays_unannounced() {
        let mut x07 = complete_x07();
        x07.announcement.host_bridge_barrier_proven = false;
        let status = x07.evaluate();
        assert_eq!(status.state, BridgeState::Ready);
        assert!(!status.announces_x07);
        x07.announcement.host_bridge_barrier_proven = true;
        x07.announcement.library_v2_instance_created = false;
        assert!(!x07.evaluate().announces_x07);
    }

    #[test]
    fn core_and_present_profiles_do_not_announce_xi2() {
        let mut x07 = complete_x07();
        x07.capabilities = LibraryCapabilities::complete_v2();
        let status = x07.evaluate();
        assert_eq!(status.state, BridgeState::Ready);
        assert!(status.announces_x07);
        assert!(!status.announces_xi2_modern);
    }

    #[test]
    fn transfer_requires_explicit_matching_grant() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let offer = publish(&mut bridge, 1_000);
        let id = bridge
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                2_000,
            )
            .expect("task");
        assert_eq!(
            bridge.source_chunk(id, 10, 3_000).unwrap_err(),
            BridgeError::NotGranted
        );
        let task = bridge.task(id).expect("task").clone();
        let mut grant = grant_for(&offer, &task, 3_000);
        grant.domain = 99;
        assert_eq!(
            bridge.grant(id, grant, 3_000).unwrap_err(),
            BridgeError::GrantMismatch
        );
        let valid = grant_for(&offer, &task, 3_000);
        bridge.grant(id, valid, 3_000).expect("grant");
        bridge.source_chunk(id, 100, 4_000).expect("chunk");
        assert_eq!(
            bridge.write_target(id, 10, 4_100).unwrap_err(),
            BridgeError::SourceIncomplete
        );
        bridge.source_end(id, 100, 4_200).expect("source end");
        bridge.write_target(id, 100, 4_300).expect("write");
        bridge.finish(id, 4_500).expect("finish");
        let result = bridge.result(id).expect("result");
        assert!(result.completed);
        assert_eq!(result.delivered_bytes, 100);
    }

    #[test]
    fn grant_must_match_source_offer_and_purpose() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let offer = publish(&mut bridge, 1_000);
        let id = bridge
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                2_000,
            )
            .expect("task");
        let task = bridge.task(id).expect("task").clone();
        let mut wrong_source = grant_for(&offer, &task, 2_000);
        wrong_source.source_endpoint_generation += 1;
        assert_eq!(
            bridge.grant(id, wrong_source, 2_000).unwrap_err(),
            BridgeError::GrantMismatch
        );
        let mut wrong_purpose = grant_for(&offer, &task, 2_000);
        wrong_purpose.purpose = TransferPurpose::Drop;
        assert_eq!(
            bridge.grant(id, wrong_purpose, 2_000).unwrap_err(),
            BridgeError::GrantMismatch
        );
        let mut denied = grant_for(&offer, &task, 2_000);
        denied.permissions.target_write = PermissionDecision::Denied;
        assert_eq!(
            bridge.grant(id, denied, 2_000).unwrap_err(),
            BridgeError::PermissionDenied
        );
        assert_eq!(
            bridge.result(id).and_then(|result| result.reason),
            Some(CancelReason::Denied)
        );
    }

    #[test]
    fn source_length_mismatch_cancels_and_blocks_destination() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let (_, id) = granted_task(&mut bridge, 1_000);
        bridge.source_chunk(id, 10, 1_100).expect("chunk");
        assert_eq!(
            bridge.source_end(id, 11, 1_200).unwrap_err(),
            BridgeError::InvalidSourceLength
        );
        assert_eq!(
            bridge.result(id).and_then(|result| result.reason),
            Some(CancelReason::PeerEof)
        );
        assert_eq!(
            bridge.write_target(id, 1, 1_300).unwrap_err(),
            BridgeError::TransferInactive
        );
        assert_eq!(
            bridge.result(id).expect("result").delivered_bytes,
            0,
            "no destination byte may be counted after source failure"
        );
    }

    #[test]
    fn new_offer_and_revoke_cancel_active_tasks_once() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let (offer, id) = granted_task(&mut bridge, 1_000);
        let revoked = bridge.revoke(1, 2, 3, 3_000);
        assert_eq!(revoked, vec![id]);
        assert_eq!(
            bridge.result(id).and_then(|result| result.reason),
            Some(CancelReason::Revoked)
        );
        assert!(bridge.current_offer(&offer_key()).is_none());
        assert!(bridge.cancel(id, CancelReason::PeerEof, 4_000).is_none());
        let _ = offer;
        // Publishing a replacement offer cancels remaining tasks.
        let offer2 = publish(&mut bridge, 5_000);
        let id2 = bridge
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                5_100,
            )
            .expect("task");
        bridge
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                6_000,
            )
            .expect("replacement");
        assert_eq!(
            bridge.result(id2).and_then(|result| result.reason),
            Some(CancelReason::OwnerChanged)
        );
        assert_ne!(offer.ownership_generation, offer2.ownership_generation);
    }

    #[test]
    fn expired_grant_blocks_write_and_settles_once() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let (offer, id) = granted_task(&mut bridge, 0);
        bridge.source_chunk(id, 10, 1).expect("chunk");
        bridge.source_end(id, 10, 2).expect("source end");
        let task = bridge.task(id).expect("task").clone();
        let grant = grant_for(&offer, &task, 0);
        bridge.expire(grant.expires_mono_ns);
        assert_eq!(
            bridge
                .write_target(id, 10, grant.expires_mono_ns)
                .unwrap_err(),
            BridgeError::TransferInactive
        );
        assert_eq!(
            bridge.result(id).and_then(|result| result.reason),
            Some(CancelReason::Revoked)
        );
        assert!(bridge
            .cancel(id, CancelReason::PeerEof, 9_000_000_000)
            .is_none());
    }

    #[test]
    fn timeouts_settle_without_client_traffic() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let offer = publish(&mut bridge, 0);
        let idle = bridge
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("idle task");
        let total = bridge
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("task");
        for id in [idle, total] {
            let task = bridge.task(id).expect("task").clone();
            let mut long_grant = grant_for(&offer, &task, 0);
            long_grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 10;
            bridge.grant(id, long_grant, 0).expect("grant");
        }
        // Keep both tasks alive with accepted source bytes until just before
        // the total deadline.
        let mut now = 0;
        for _ in 0..3 {
            now += 29_000_000_000;
            bridge.source_chunk(idle, 1, now).expect("idle progress");
            bridge.source_chunk(total, 1, now).expect("total progress");
        }
        assert!(bridge.task(idle).expect("task").is_active());
        bridge.expire(now + IDLE_TIMEOUT_NS - 1);
        assert!(bridge.result(idle).is_none());
        // Keep the total-deadline task alive past the idle deadline.
        bridge
            .source_chunk(total, 1, TOTAL_TIMEOUT_NS - 4_000_000_000)
            .expect("total progress");
        bridge.expire(now + IDLE_TIMEOUT_NS);
        assert_eq!(
            bridge.result(idle).and_then(|result| result.reason),
            Some(CancelReason::IdleTimeout)
        );
        bridge.expire(TOTAL_TIMEOUT_NS);
        assert_eq!(
            bridge.result(total).and_then(|result| result.reason),
            Some(CancelReason::TotalTimeout)
        );
    }

    #[test]
    fn oversized_chunk_and_sequence_exhaustion_are_rejected() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let offer = bridge
            .publish_offer(
                offer_key(),
                vec!["image/png".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let id = bridge
            .request(
                &offer_key(),
                8,
                "image/png",
                TransferPurpose::Drop,
                Some(11),
                0,
            )
            .expect("task");
        let task = bridge.task(id).expect("task").clone();
        bridge
            .grant(id, grant_for(&offer, &task, 0), 0)
            .expect("grant");
        assert_eq!(
            bridge.source_chunk(id, MAX_CHUNK_BYTES + 1, 1).unwrap_err(),
            BridgeError::ChunkTooLarge
        );
        assert_eq!(
            bridge.result(id).and_then(|result| result.reason),
            Some(CancelReason::ResourceLimit)
        );
        let zero = BridgeInstance::new(0);
        assert!(matches!(zero, Err(BridgeError::ZeroGeneration)));
        bridge.next_transfer = u64::MAX;
        let err = bridge
            .request(
                &offer_key(),
                8,
                "image/png",
                TransferPurpose::Drop,
                Some(11),
                2,
            )
            .unwrap_err();
        assert_eq!(err, BridgeError::SequenceExhausted);
    }

    #[test]
    fn drop_requests_require_a_drag_generation() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        bridge
            .publish_offer(
                OfferKey {
                    selection: SelectionKind::Dnd,
                    ..offer_key()
                },
                vec!["image/png".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let err = bridge
            .request(
                &OfferKey {
                    selection: SelectionKind::Dnd,
                    ..offer_key()
                },
                8,
                "image/png",
                TransferPurpose::Drop,
                None,
                1,
            )
            .unwrap_err();
        assert_eq!(err, BridgeError::MissingDragGeneration);
    }

    #[test]
    fn zero_endpoint_and_denied_metadata_are_rejected() {
        let mut bridge = BridgeInstance::new(7).expect("generation");
        let mut key = offer_key();
        key.endpoint_generation = 0;
        assert_eq!(
            bridge
                .publish_offer(key, vec![], PermissionDecision::Granted, 0)
                .unwrap_err(),
            BridgeError::ZeroEndpointGeneration
        );
        assert_eq!(
            bridge
                .publish_offer(offer_key(), vec![], PermissionDecision::Denied, 0)
                .unwrap_err(),
            BridgeError::MetadataNotGranted
        );
        let offer = publish(&mut bridge, 0);
        assert_eq!(
            bridge
                .request(
                    &OfferKey {
                        selection: SelectionKind::Clipboard,
                        ..offer.key
                    },
                    0,
                    "text/plain;charset=utf-8",
                    TransferPurpose::Selection,
                    None,
                    0
                )
                .unwrap_err(),
            BridgeError::ZeroEndpointGeneration
        );
    }

    #[test]
    fn host_bridge_emits_ordered_writes_only_after_complete_source_and_settles_once() {
        let mut host = HostBridge::new(11).expect("bridge");
        let offer = host
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let id = host
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("request");
        let task = host.task(id).expect("task").clone();
        let mut grant = grant_for(&offer, &task, 0);
        grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
        host.grant(id, grant, 0).expect("grant");
        host.source_chunk(id, b"abc", 10).expect("first chunk");
        host.source_chunk(id, b"de", 20).expect("second chunk");
        assert!(
            host.drain_effects().is_empty(),
            "no destination write before the source is proven"
        );
        host.source_end(id, 5, 30).expect("source end");
        assert!(
            host.drain_effects().is_empty(),
            "complete source is not an outbound write by itself"
        );
        let mut sink = RecordingSink::default();
        assert_eq!(host.deliver_next(40, &mut sink), Ok(Some(id)));
        assert_eq!(host.deliver_next(50, &mut sink), Ok(Some(id)));
        assert_eq!(host.deliver_next(60, &mut sink), Ok(None));
        assert_eq!(
            sink.writes,
            vec![(id, b"abc".to_vec()), (id, b"de".to_vec())]
        );
        host.finish(id, 60).expect("finish");
        let effects = host.drain_effects();
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            BridgeEffect::Settled { id: settled, result }
                if *settled == id && result.completed && result.delivered_bytes == 5
        ));
        // A later timer tick never re-announces the terminal result.
        host.tick(TOTAL_TIMEOUT_NS + 1);
        assert!(host.drain_effects().is_empty());
    }

    #[test]
    fn queued_writes_are_cleared_at_the_revocation_and_owner_change_instants() {
        for mode in ["revoke", "owner_change"] {
            let mut host = HostBridge::new(13).expect("bridge");
            let offer = host
                .publish_offer(
                    offer_key(),
                    vec!["text/plain;charset=utf-8".into()],
                    PermissionDecision::Granted,
                    0,
                )
                .expect("offer");
            let id = host
                .request(
                    &offer_key(),
                    8,
                    "text/plain;charset=utf-8",
                    TransferPurpose::Selection,
                    None,
                    0,
                )
                .expect("request");
            let task = host.task(id).expect("task").clone();
            let mut grant = grant_for(&offer, &task, 0);
            grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
            host.grant(id, grant, 0).expect("grant");
            host.source_chunk(id, b"queued", 10).expect("chunk");
            host.source_end(id, 6, 20).expect("source end");
            assert!(
                !host.pending_writes.is_empty(),
                "{mode} must queue the proven source before the event"
            );

            let event_at = 30;
            assert!(event_at < TOTAL_TIMEOUT_NS);
            let expected_reason = match mode {
                "revoke" => {
                    let revoked =
                        host.revoke(offer.key.login, offer.key.seat, offer.key.domain, event_at);
                    assert_eq!(revoked, vec![id]);
                    CancelReason::Revoked
                }
                "owner_change" => {
                    host.publish_offer(
                        offer_key(),
                        vec!["text/plain;charset=utf-8".into()],
                        PermissionDecision::Granted,
                        event_at,
                    )
                    .expect("replacement offer");
                    CancelReason::OwnerChanged
                }
                _ => unreachable!(),
            };

            // Observed at the event instant, before any timeout or fallback
            // write gate runs.
            assert!(
                host.pending_writes.is_empty(),
                "{mode} must clear the queue at the event instant"
            );
            let effects = host.drain_effects();
            assert_eq!(
                effects.len(),
                1,
                "{mode} must settle exactly once at the event instant"
            );
            assert!(
                matches!(
                    &effects[0],
                    BridgeEffect::Settled { id: settled, result }
                        if *settled == id
                            && !result.completed
                            && result.reason == Some(expected_reason)
                ),
                "{mode} must report the exact terminal reason: {effects:?}"
            );
            let mut sink = RecordingSink::default();
            assert_eq!(host.deliver_next(event_at + 1, &mut sink), Ok(None));
            assert!(
                sink.writes.is_empty(),
                "{mode} must not emit outbound bytes"
            );
            host.tick(event_at + 2);
            host.tick(event_at + 3);
            assert!(
                host.drain_effects().is_empty(),
                "{mode} must not settle a second time"
            );
            assert_eq!(
                host.result(id).and_then(|result| result.reason),
                Some(expected_reason)
            );
        }
    }

    #[test]
    fn total_timeout_settles_at_the_deadline_and_clears_the_queue() {
        let mut host = HostBridge::new(15).expect("bridge");
        let offer = host
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let id = host
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("request");
        let task = host.task(id).expect("task").clone();
        let mut grant = grant_for(&offer, &task, 0);
        grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
        host.grant(id, grant, 0).expect("grant");
        let mut chunk_at = 0;
        while chunk_at < TOTAL_TIMEOUT_NS - IDLE_TIMEOUT_NS {
            host.source_chunk(id, b"x", chunk_at).expect("chunk");
            chunk_at += 20_000_000_000;
        }
        host.source_chunk(id, b"x", chunk_at).expect("chunk");
        host.source_end(id, 6, chunk_at + 5).expect("source end");

        host.tick(TOTAL_TIMEOUT_NS - 1);
        assert!(
            host.drain_effects().is_empty(),
            "not due before the deadline"
        );
        assert!(
            !host.pending_writes.is_empty(),
            "queued bytes remain before the deadline"
        );
        assert!(host.task(id).is_some_and(|task| task.is_active()));

        host.tick(TOTAL_TIMEOUT_NS);
        assert!(
            host.pending_writes.is_empty(),
            "the deadline sweep clears queued bytes"
        );
        let effects = host.drain_effects();
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            BridgeEffect::Settled { id: settled, result }
                if *settled == id
                    && !result.completed
                    && result.reason == Some(CancelReason::TotalTimeout)
        ));
        let mut sink = RecordingSink::default();
        assert_eq!(host.deliver_next(TOTAL_TIMEOUT_NS + 1, &mut sink), Ok(None));
        assert!(sink.writes.is_empty());
        host.tick(TOTAL_TIMEOUT_NS + 2);
        assert!(host.drain_effects().is_empty(), "timeout settles once");
    }

    #[test]
    fn current_grant_emits_one_bounded_write_and_completes_once() {
        let mut host = HostBridge::new(16).expect("bridge");
        let offer = host
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let id = host
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("request");
        let task = host.task(id).expect("task").clone();
        let mut grant = grant_for(&offer, &task, 0);
        grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
        host.grant(id, grant, 0).expect("grant");
        host.source_chunk(id, b"hello", 10).expect("chunk");
        host.source_end(id, 5, 20).expect("source end");
        let mut sink = RecordingSink::default();
        assert_eq!(host.deliver_next(30, &mut sink), Ok(Some(id)));
        assert_eq!(sink.writes, vec![(id, b"hello".to_vec())]);
        assert_eq!(host.deliver_next(31, &mut sink), Ok(None));
        assert_eq!(sink.writes.len(), 1);
        host.finish(id, 32).expect("finish");
        let effects = host.drain_effects();
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            BridgeEffect::Settled { id: settled, result }
                if *settled == id && result.completed && result.delivered_bytes == 5
        ));
    }

    #[test]
    fn write_gate_refuses_expired_grant_and_oversized_delivery_before_any_byte() {
        // The grant expiry check fires on the write path while the task is
        // still active and data is queued: this is the write gate, not the
        // expiry sweep.
        let mut host = HostBridge::new(14).expect("bridge");
        let offer = host
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let id = host
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("request");
        let task = host.task(id).expect("task").clone();
        let mut grant = grant_for(&offer, &task, 0);
        grant.expires_mono_ns = 100;
        host.grant(id, grant, 0).expect("grant");
        host.source_chunk(id, b"queued", 10).expect("chunk");
        host.source_end(id, 6, 20).expect("source end");
        assert_eq!(
            host.instance.validate_write(id, 6, 99),
            Ok(()),
            "just before expiry the same check passes"
        );
        assert_eq!(
            host.instance.validate_write(id, 6, 100),
            Err(BridgeError::GrantExpired),
            "the write gate must refuse an expired grant while the task is active"
        );
        let mut sink = RecordingSink::default();
        assert_eq!(host.deliver_next(100, &mut sink), Ok(None));
        assert!(sink.writes.is_empty(), "an expired grant emits no bytes");
        let effects = host.drain_effects();
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            BridgeEffect::Settled { id: settled, result }
                if *settled == id && result.reason == Some(CancelReason::Revoked)
        ));

        // A queued write larger than the still-undelivered source is refused
        // by the write gate before the sink sees any byte, even though the
        // task is active and the grant is current.
        let mut host = HostBridge::new(17).expect("bridge");
        let offer = host
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let id = host
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("request");
        let task = host.task(id).expect("task").clone();
        let mut grant = grant_for(&offer, &task, 0);
        grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
        host.grant(id, grant, 0).expect("grant");
        host.source_chunk(id, b"queued", 10).expect("chunk");
        host.source_end(id, 6, 20).expect("source end");
        host.write_target(id, 5, 30).expect("partial delivery");
        let mut sink = RecordingSink::default();
        assert_eq!(
            host.deliver_next(31, &mut sink),
            Err(BridgeError::WriteExceedsSource)
        );
        assert!(sink.writes.is_empty());
    }

    #[test]
    fn host_bridge_tick_and_revoke_announce_each_terminal_result_once() {
        let mut host = HostBridge::new(12).expect("bridge");
        let offer = host
            .publish_offer(
                offer_key(),
                vec!["text/plain;charset=utf-8".into()],
                PermissionDecision::Granted,
                0,
            )
            .expect("offer");
        let idle = host
            .request(
                &offer_key(),
                8,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                0,
            )
            .expect("idle task");
        let idle_task = host.task(idle).expect("task").clone();
        let mut idle_grant = grant_for(&offer, &idle_task, 0);
        idle_grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
        host.grant(idle, idle_grant, 0).expect("idle grant");
        host.source_chunk(idle, b"x", 0).expect("idle chunk");
        host.tick(IDLE_TIMEOUT_NS);
        let effects = host.drain_effects();
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            BridgeEffect::Settled { id, result }
                if *id == idle && result.reason == Some(CancelReason::IdleTimeout)
        ));
        host.tick(IDLE_TIMEOUT_NS + 1);
        assert!(host.drain_effects().is_empty());

        let revoked = host
            .request(
                &offer_key(),
                9,
                "text/plain;charset=utf-8",
                TransferPurpose::Selection,
                None,
                IDLE_TIMEOUT_NS + 2,
            )
            .expect("revoked task");
        let revoked_task = host.task(revoked).expect("task").clone();
        let mut revoked_grant = grant_for(&offer, &revoked_task, IDLE_TIMEOUT_NS + 2);
        revoked_grant.expires_mono_ns = TOTAL_TIMEOUT_NS + 1;
        host.grant(revoked, revoked_grant, IDLE_TIMEOUT_NS + 2)
            .expect("revoked grant");
        let revoked_ids = host.revoke(
            offer.key.login,
            offer.key.seat,
            offer.key.domain,
            IDLE_TIMEOUT_NS + 3,
        );
        assert_eq!(revoked_ids, vec![revoked]);
        let effects = host.drain_effects();
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            &effects[0],
            BridgeEffect::Settled { id, result }
                if *id == revoked && result.reason == Some(CancelReason::Revoked)
        ));
        host.revoke(
            offer.key.login,
            offer.key.seat,
            offer.key.domain,
            IDLE_TIMEOUT_NS + 4,
        );
        assert!(host.drain_effects().is_empty());
    }
}
