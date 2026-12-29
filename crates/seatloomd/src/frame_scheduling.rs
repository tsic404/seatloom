//! System-side scene acceptance, frame planning, arbitration and ticket
//! settlement (C-US1-C-US6, C-PD4-C-PD6).
//!
//! The model is deterministic: the caller drives the monotonic clock, device
//! profiles, completion events and KMS outcomes. Nothing here opens a device,
//! submits an ioctl or presents a pixel; every path decision, admission and
//! ticket transition is explicit so unit tests can observe each layer apart.

use std::collections::{BTreeMap, BTreeSet};

use seatloom_protocol::Reason;
use serde::Serialize;

use crate::gpu_workers::{DomainId, GpuId, OutputId, SeatId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub fn contains(self, other: Rect) -> bool {
        other.x >= self.x
            && other.y >= self.y
            && other.x.saturating_add(other.width) <= self.x.saturating_add(self.width)
            && other.y.saturating_add(other.height) <= self.y.saturating_add(self.height)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scene {
    pub layers: Vec<u32>,
    pub damage: Vec<Rect>,
    pub animated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptionDefects {
    pub bad_stride: bool,
    pub duplicate_node: bool,
    pub stale_clip: bool,
    pub unknown_damage: bool,
    pub cross_domain_handle: bool,
}

impl DescriptionDefects {
    pub fn none() -> Self {
        DescriptionDefects {
            bad_stride: false,
            duplicate_node: false,
            stale_clip: false,
            unknown_damage: false,
            cross_domain_handle: false,
        }
    }

    fn invalid_reason(self) -> Option<Reason> {
        if self.duplicate_node || self.bad_stride {
            Some(Reason::Invalid)
        } else if self.stale_clip || self.unknown_damage {
            Some(Reason::ResyncRequired)
        } else if self.cross_domain_handle {
            Some(Reason::Unavailable)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SceneRejection {
    ResyncRequired,
    Invalid,
    Unavailable,
    BudgetExceeded,
    Conflict,
}

impl SceneRejection {
    pub fn reason(self) -> Reason {
        match self {
            SceneRejection::ResyncRequired => Reason::ResyncRequired,
            SceneRejection::Invalid => Reason::Invalid,
            SceneRejection::Unavailable => Reason::Unavailable,
            SceneRejection::BudgetExceeded => Reason::BudgetExceeded,
            SceneRejection::Conflict => Reason::Conflict,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneMessage {
    pub domain: DomainId,
    pub output: OutputId,
    pub host_generation: u64,
    /// `None` means a full snapshot, `Some(n)` a delta against `n`.
    pub base_revision: Option<u64>,
    pub revision: u64,
    pub description_bytes: u64,
    pub scene: Scene,
    pub defects: DescriptionDefects,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedScene {
    pub domain: DomainId,
    pub output: OutputId,
    pub host_generation: u64,
    pub host_binding_generation: u64,
    pub revision: u64,
    pub scene: Scene,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SceneBaseline {
    pub host_generation: u64,
    pub host_binding_generation: u64,
    pub revision: u64,
    pub scene: Scene,
}

/// Per-binding projection state. A binding is `(Domain, Output, Host
/// generation, Host binding generation)`; a new binding accepts its first
/// full snapshot at any revision, including revision 1 after an older binding
/// reached 10.
pub struct SceneProjection {
    description_budget_bytes: u64,
    baselines: BTreeMap<(DomainId, OutputId), SceneBaseline>,
    bindings: BTreeMap<(DomainId, OutputId), u64>,
    executing: BTreeMap<(DomainId, OutputId), u64>,
    pending: BTreeMap<(DomainId, OutputId), u64>,
    confirmed: BTreeMap<(DomainId, OutputId), ConfirmedScene>,
    quality: BTreeMap<(DomainId, OutputId), u64>,
}

impl SceneProjection {
    pub fn new(description_budget_bytes: u64) -> Self {
        SceneProjection {
            description_budget_bytes,
            baselines: BTreeMap::new(),
            bindings: BTreeMap::new(),
            executing: BTreeMap::new(),
            pending: BTreeMap::new(),
            confirmed: BTreeMap::new(),
            quality: BTreeMap::new(),
        }
    }

    /// Bind a new Host/renderer generation for this Domain and Output. The
    /// old baseline belongs to the old binding and is never inherited.
    pub fn bind(&mut self, domain: DomainId, output: OutputId, host_generation: u64) -> u64 {
        let binding = self.bindings.entry((domain, output)).or_insert(0);
        *binding += 1;
        let generation = *binding;
        self.baselines.remove(&(domain, output));
        self.executing.remove(&(domain, output));
        self.pending.remove(&(domain, output));
        self.confirmed.remove(&(domain, output));
        self.quality.remove(&(domain, output));
        let _ = host_generation;
        generation
    }

    pub fn baseline(&self, domain: DomainId, output: OutputId) -> Option<&SceneBaseline> {
        self.baselines.get(&(domain, output))
    }

    pub fn submit(&mut self, message: SceneMessage) -> Result<ConfirmedScene, SceneRejection> {
        let key = (message.domain, message.output);
        let Some(&binding_generation) = self.bindings.get(&key) else {
            return Err(SceneRejection::Unavailable);
        };
        if let Some(reason) = message.defects.invalid_reason() {
            return Err(match reason {
                Reason::Invalid => SceneRejection::Invalid,
                Reason::Unavailable => SceneRejection::Unavailable,
                _ => SceneRejection::ResyncRequired,
            });
        }
        if message.description_bytes > self.description_budget_bytes {
            return Err(SceneRejection::BudgetExceeded);
        }
        let existing = self.baselines.get(&key);
        if existing.is_some_and(|baseline| baseline.host_generation != message.host_generation) {
            return Err(SceneRejection::Unavailable);
        }
        let baseline_matches = existing.is_some_and(|baseline| {
            baseline.host_generation == message.host_generation
                && baseline.host_binding_generation == binding_generation
        });
        match (message.base_revision, existing) {
            (None, _) => {}
            (Some(base), Some(baseline)) if baseline_matches && baseline.revision == base => {}
            (Some(_), _) => return Err(SceneRejection::ResyncRequired),
        }
        if let Some(baseline) = existing.filter(|_| baseline_matches) {
            if message.revision <= baseline.revision {
                return Err(SceneRejection::Conflict);
            }
        }
        let scene = match (message.base_revision, existing) {
            (Some(_), Some(baseline)) => {
                let mut scene = baseline.scene.clone();
                scene.layers = message.scene.layers;
                scene.damage = message.scene.damage;
                scene.animated = message.scene.animated;
                scene
            }
            _ => message.scene,
        };
        self.baselines.insert(
            key,
            SceneBaseline {
                host_generation: message.host_generation,
                host_binding_generation: binding_generation,
                revision: message.revision,
                scene: scene.clone(),
            },
        );
        let confirmed = ConfirmedScene {
            domain: message.domain,
            output: message.output,
            host_generation: message.host_generation,
            host_binding_generation: binding_generation,
            revision: message.revision,
            scene: scene.clone(),
        };
        self.confirmed.insert(key, confirmed.clone());
        if !scene.animated {
            self.quality.remove(&key);
        }
        Ok(confirmed)
    }

    pub fn confirmed(&self, domain: DomainId, output: OutputId) -> Option<&ConfirmedScene> {
        self.confirmed.get(&(domain, output))
    }

    /// Decide the frame queue disposition for a confirmed revision. Only one
    /// frame executes; at most one newer revision waits and it replaces an
    /// older pending frame, never the executing one.
    pub fn submit_frame(
        &mut self,
        domain: DomainId,
        output: OutputId,
        revision: u64,
    ) -> FrameDisposition {
        let key = (domain, output);
        if self.confirmed.get(&key).map(|scene| scene.revision) != Some(revision) {
            return FrameDisposition::Rejected(SceneRejection::Unavailable);
        }
        if let Some(&executing) = self.executing.get(&key) {
            if revision <= executing {
                return FrameDisposition::Rejected(SceneRejection::Conflict);
            }
            match self.pending.get(&key).copied() {
                Some(pending) if revision <= pending => {
                    FrameDisposition::Rejected(SceneRejection::Conflict)
                }
                Some(pending) => {
                    self.pending.insert(key, revision);
                    FrameDisposition::ReplacedPending {
                        replaced: pending,
                        pending: revision,
                    }
                }
                None => {
                    self.pending.insert(key, revision);
                    FrameDisposition::QueuedPending
                }
            }
        } else {
            self.executing.insert(key, revision);
            FrameDisposition::Executing
        }
    }

    pub fn executing(&self, domain: DomainId, output: OutputId) -> Option<u64> {
        self.executing.get(&(domain, output)).copied()
    }

    pub fn pending(&self, domain: DomainId, output: OutputId) -> Option<u64> {
        self.pending.get(&(domain, output)).copied()
    }

    /// Finish the executing frame. A newer pending revision starts next and
    /// an older duplicate is never promoted.
    pub fn finish_executing(&mut self, domain: DomainId, output: OutputId) -> Option<u64> {
        let key = (domain, output);
        let finished = self.executing.remove(&key)?;
        if let Some(pending) = self.pending.remove(&key) {
            self.executing.insert(key, pending);
        }
        Some(finished)
    }

    pub fn sample_ready(
        &mut self,
        domain: DomainId,
        output: OutputId,
        time_ns: u64,
    ) -> Option<SampleReady> {
        let key = (domain, output);
        let confirmed = self.confirmed.get(&key)?;
        if !confirmed.scene.animated {
            return None;
        }
        if self.quality.get(&key).copied() == Some(confirmed.revision) {
            return None;
        }
        self.quality.insert(key, confirmed.revision);
        Some(SampleReady {
            output,
            revision: confirmed.revision,
            time_ns,
        })
    }

    pub fn route_input(&self, route: InputRoute) -> Option<InputDispatch> {
        let key = (route.domain, route.output);
        let confirmed = self.confirmed.get(&key)?;
        if route.revision != confirmed.revision
            || route.host_generation != confirmed.host_generation
            || route.host_binding_generation != confirmed.host_binding_generation
        {
            return None;
        }
        let presented = route.presented?;
        if !presented.actually_presented || presented.revision != confirmed.revision {
            return None;
        }
        if presented.host_geometry_revision != route.host_geometry_revision {
            return None;
        }
        if confirmed.scene.animated {
            let sample = route.sample?;
            if sample.revision != confirmed.revision || sample.time_ns != presented.sample_time_ns {
                return None;
            }
        }
        if !route.hit_inside_window {
            return None;
        }
        Some(InputDispatch {
            domain: route.domain,
            output: route.output,
            revision: confirmed.revision,
            window: route.window,
        })
    }

    pub fn revoke_output(&mut self, domain: DomainId, output: OutputId) {
        let key = (domain, output);
        self.executing.remove(&key);
        self.pending.remove(&key);
        self.confirmed.remove(&key);
        self.quality.remove(&key);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameDisposition {
    Executing,
    QueuedPending,
    ReplacedPending { replaced: u64, pending: u64 },
    Rejected(SceneRejection),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleReady {
    pub output: OutputId,
    pub revision: u64,
    pub time_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedFrame {
    pub actually_presented: bool,
    pub revision: u64,
    pub host_geometry_revision: u64,
    pub sample_time_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputRoute {
    pub domain: DomainId,
    pub output: OutputId,
    pub revision: u64,
    pub host_generation: u64,
    pub host_binding_generation: u64,
    pub host_geometry_revision: u64,
    pub window: u64,
    pub hit_inside_window: bool,
    pub presented: Option<PresentedFrame>,
    pub sample: Option<SampleReady>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputDispatch {
    pub domain: DomainId,
    pub output: OutputId,
    pub revision: u64,
    pub window: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotError {
    BudgetExceeded,
    Invalid,
    Unavailable,
    Conflict,
    Quarantined,
}

impl SlotError {
    pub fn reason(self) -> Reason {
        match self {
            SlotError::BudgetExceeded => Reason::BudgetExceeded,
            SlotError::Invalid => Reason::Invalid,
            SlotError::Unavailable => Reason::Unavailable,
            SlotError::Conflict => Reason::Conflict,
            SlotError::Quarantined => Reason::Unavailable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotPublish {
    pub seat: SeatId,
    pub domain: DomainId,
    pub slot_index: u32,
    pub binding_generation: u64,
    pub revision: u64,
    pub bytes: u64,
    pub trusted: bool,
}

impl From<(SeatId, DomainId, u32, u64, u64, u64, bool)> for SlotPublish {
    fn from(value: (SeatId, DomainId, u32, u64, u64, u64, bool)) -> Self {
        SlotPublish {
            seat: value.0,
            domain: value.1,
            slot_index: value.2,
            binding_generation: value.3,
            revision: value.4,
            bytes: value.5,
            trusted: value.6,
        }
    }
}

type SlotUsage = (
    u64,
    BTreeMap<SeatId, u64>,
    BTreeMap<DomainId, u64>,
    BTreeMap<SeatId, u64>,
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotBudgets {
    pub global_bytes: u64,
    pub seat_bytes: u64,
    pub domain_bytes: u64,
    /// Reserved per-Seat pool for trusted descriptions. It is checked
    /// separately from the ordinary global/Seat/Domain budgets so ordinary
    /// submissions cannot consume trusted capacity.
    pub trusted_seat_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRef {
    pub slot_id: u64,
    pub instance: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRecord {
    pub id: u64,
    pub slot_index: u32,
    pub seat: SeatId,
    pub domain: DomainId,
    pub binding_generation: u64,
    pub revision: u64,
    pub bytes: u64,
    pub instance: u64,
    pub published: bool,
    pub immutable: bool,
    pub trusted: bool,
    pub readers: BTreeSet<u64>,
    pub quarantined: bool,
    pub quarantine_proven: bool,
}

#[derive(Debug, Clone)]
pub struct SlotLedger {
    budgets: SlotBudgets,
    max_slots: u32,
    used_global: u64,
    used_seat: BTreeMap<SeatId, u64>,
    used_domain: BTreeMap<DomainId, u64>,
    used_trusted: BTreeMap<SeatId, u64>,
    slots: BTreeMap<u64, SlotRecord>,
    by_channel: BTreeMap<(DomainId, u32), u64>,
    next_id: u64,
    next_instance: u64,
    consumed: BTreeMap<u64, BTreeSet<u64>>,
}

impl SlotLedger {
    pub fn new(budgets: SlotBudgets, max_slots: u32) -> Self {
        SlotLedger {
            budgets,
            max_slots,
            used_global: 0,
            used_seat: BTreeMap::new(),
            used_domain: BTreeMap::new(),
            used_trusted: BTreeMap::new(),
            slots: BTreeMap::new(),
            by_channel: BTreeMap::new(),
            next_id: 1,
            next_instance: 1,
            consumed: BTreeMap::new(),
        }
    }

    fn release_accounting(&mut self, record: &SlotRecord) {
        if record.trusted {
            let used = self.used_trusted.entry(record.seat).or_insert(0);
            *used = used.saturating_sub(record.bytes);
        } else {
            self.used_global = self.used_global.saturating_sub(record.bytes);
            let seat = self.used_seat.entry(record.seat).or_insert(0);
            *seat = seat.saturating_sub(record.bytes);
            let domain = self.used_domain.entry(record.domain).or_insert(0);
            *domain = domain.saturating_sub(record.bytes);
        }
    }

    pub fn publish(&mut self, request: impl Into<SlotPublish>) -> Result<SlotRef, SlotError> {
        let request: SlotPublish = request.into();
        let SlotPublish {
            seat,
            domain,
            slot_index,
            binding_generation,
            revision,
            bytes,
            trusted,
        } = request;
        if slot_index >= self.max_slots || bytes == 0 {
            return Err(SlotError::Invalid);
        }
        let mut reuse: Option<SlotRecord> = None;
        if let Some(existing_id) = self.by_channel.get(&(domain, slot_index)).copied() {
            if let Some(existing) = self.slots.get(&existing_id) {
                if existing.binding_generation != binding_generation {
                    return Err(SlotError::Unavailable);
                }
                if existing.quarantined || !existing.readers.is_empty() {
                    return Err(SlotError::BudgetExceeded);
                }
                if existing.revision >= revision {
                    return Err(SlotError::Conflict);
                }
                reuse = Some(existing.clone());
            }
        }
        let old_trusted = reuse
            .as_ref()
            .filter(|record| record.trusted)
            .map(|record| record.bytes)
            .unwrap_or(0);
        let old_ordinary = reuse
            .as_ref()
            .filter(|record| !record.trusted)
            .map(|record| record.bytes)
            .unwrap_or(0);
        if trusted {
            let used = self.used_trusted.get(&seat).copied().unwrap_or(0);
            if used.saturating_sub(old_trusted).saturating_add(bytes)
                > self.budgets.trusted_seat_bytes
            {
                return Err(SlotError::BudgetExceeded);
            }
        } else {
            let seat_used = self.used_seat.get(&seat).copied().unwrap_or(0);
            let domain_used = self.used_domain.get(&domain).copied().unwrap_or(0);
            if self
                .used_global
                .saturating_sub(old_ordinary)
                .saturating_add(bytes)
                > self.budgets.global_bytes
                || seat_used.saturating_sub(old_ordinary).saturating_add(bytes)
                    > self.budgets.seat_bytes
                || domain_used
                    .saturating_sub(old_ordinary)
                    .saturating_add(bytes)
                    > self.budgets.domain_bytes
            {
                return Err(SlotError::BudgetExceeded);
            }
        }
        let instance = self.next_instance;
        self.next_instance += 1;
        let id = if let Some(old) = reuse {
            self.release_accounting(&old);
            old.id
        } else {
            let id = self.next_id;
            self.next_id += 1;
            id
        };
        let record = SlotRecord {
            id,
            slot_index,
            seat,
            domain,
            binding_generation,
            revision,
            bytes,
            instance,
            published: true,
            immutable: true,
            trusted,
            readers: BTreeSet::new(),
            quarantined: false,
            quarantine_proven: false,
        };
        if trusted {
            *self.used_trusted.entry(seat).or_insert(0) += bytes;
        } else {
            self.used_global += bytes;
            *self.used_seat.entry(seat).or_insert(0) += bytes;
            *self.used_domain.entry(domain).or_insert(0) += bytes;
        }
        self.by_channel.insert((domain, slot_index), id);
        self.slots.insert(id, record);
        Ok(SlotRef {
            slot_id: id,
            instance,
        })
    }

    /// Published descriptions are immutable: there is deliberately no in-place
    /// edit path, and a caller attempting one gets `Invalid`.
    pub fn modify(&mut self, _slot_id: u64, _revision: u64) -> Result<(), SlotError> {
        Err(SlotError::Invalid)
    }

    pub fn acquire_reader(&mut self, slot_id: u64, reader: u64) -> Result<SlotRef, SlotError> {
        let record = self.slots.get_mut(&slot_id).ok_or(SlotError::Unavailable)?;
        if record.quarantined || !record.published {
            return Err(SlotError::Quarantined);
        }
        record.readers.insert(reader);
        let reference = SlotRef {
            slot_id,
            instance: record.instance,
        };
        self.consumed
            .entry(slot_id)
            .or_default()
            .insert(record.instance);
        Ok(reference)
    }

    pub fn replay_instance(&self, slot_id: u64, instance: u64) -> Result<SlotRef, SlotError> {
        let record = self.slots.get(&slot_id).ok_or(SlotError::Unavailable)?;
        if record.quarantined || instance != record.instance {
            return Err(SlotError::Unavailable);
        }
        if self
            .consumed
            .get(&slot_id)
            .is_some_and(|instances| instances.contains(&instance))
        {
            return Err(SlotError::Unavailable);
        }
        Ok(SlotRef { slot_id, instance })
    }

    pub fn release_reader(&mut self, slot_id: u64, reader: u64) -> bool {
        self.slots
            .get_mut(&slot_id)
            .is_some_and(|record| record.readers.remove(&reader))
    }

    pub fn report_unknown_reader(&mut self, slot_id: u64) -> Result<(), SlotError> {
        let record = self.slots.get_mut(&slot_id).ok_or(SlotError::Unavailable)?;
        record.quarantined = true;
        record.quarantine_proven = false;
        Ok(())
    }

    pub fn prove_quarantine(&mut self, slot_id: u64) -> Result<(), SlotError> {
        let record = self.slots.get_mut(&slot_id).ok_or(SlotError::Unavailable)?;
        if !record.quarantined {
            return Err(SlotError::Conflict);
        }
        record.quarantine_proven = true;
        Ok(())
    }

    pub fn release_slot(&mut self, slot_id: u64, domain: DomainId) -> Result<(), SlotError> {
        let record = self.slots.get(&slot_id).ok_or(SlotError::Unavailable)?;
        if record.domain != domain {
            return Err(SlotError::Unavailable);
        }
        if !record.readers.is_empty() {
            return Err(SlotError::Conflict);
        }
        if record.quarantined && !record.quarantine_proven {
            return Err(SlotError::Quarantined);
        }
        let removed = self.slots.remove(&slot_id).ok_or(SlotError::Unavailable)?;
        self.release_accounting(&removed);
        if self.by_channel.get(&(domain, removed.slot_index)) == Some(&slot_id) {
            self.by_channel.remove(&(domain, removed.slot_index));
        }
        Ok(())
    }

    pub fn slot(&self, slot_id: u64) -> Option<&SlotRecord> {
        self.slots.get(&slot_id)
    }

    pub fn used_bytes(&self) -> SlotUsage {
        (
            self.used_global,
            self.used_seat.clone(),
            self.used_domain.clone(),
            self.used_trusted.clone(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProfileKey {
    pub gpu: GpuId,
    pub api: String,
    pub format: String,
    pub sync: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProfile {
    pub key: ProfileKey,
    pub profile_version: u32,
    pub evidence_digest: String,
    pub validated_at_ns: u64,
    pub submit_reserve_ns: u64,
    pub verified_cost_bound_ns: u64,
    pub target_ns: u64,
    pub max_queue_depth: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionError {
    MissingProfile,
    MissingProfileVersion,
    MissingEvidence,
    MissingReserve,
    MissingCostBound,
    DeadlineMissed,
    QueueFull,
}

impl AdmissionError {
    pub fn reason(self) -> Reason {
        match self {
            AdmissionError::DeadlineMissed => Reason::Unavailable,
            AdmissionError::QueueFull => Reason::Backpressure,
            _ => Reason::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub latest_start_ns: u64,
    pub submit_reserve_ns: u64,
    pub cost_upper_bound_ns: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceProfileTable {
    profiles: BTreeMap<ProfileKey, DeviceProfile>,
}

impl DeviceProfileTable {
    pub fn new() -> Self {
        DeviceProfileTable::default()
    }

    pub fn insert(&mut self, profile: DeviceProfile) {
        self.profiles.insert(profile.key.clone(), profile);
    }

    pub fn remove_gpu(&mut self, gpu: GpuId) {
        self.profiles.retain(|key, _| key.gpu != gpu);
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// Admit a task only from a validated profile row. Host/Worker claimed cost
    /// values are accepted for diagnostics but never used for the deadline.
    pub fn admit(
        &self,
        key: &ProfileKey,
        ready_ns: u64,
        queue_depth: u32,
        claimed_cost_ns: Option<u64>,
    ) -> Result<Admission, AdmissionError> {
        self.admit_at(key, ready_ns, queue_depth, None, claimed_cost_ns)
    }

    /// Admit a producer submission using a time base relative to its frame
    /// target. `ready_ns` is elapsed time within the target period, never the
    /// process uptime carried by the monotonic clock. An immediate submission
    /// without a present-time hint starts a fresh period at offset zero. A
    /// present-time hint is an absolute target instant: submission phase is
    /// the period offset remaining before that target, and a target already
    /// in the past is a deadline miss.
    pub fn admit_submission(
        &self,
        key: &ProfileKey,
        now_ns: u64,
        desired_present_time_ns: Option<u64>,
        queue_depth: u32,
        claimed_cost_ns: Option<u64>,
    ) -> Result<Admission, AdmissionError> {
        let profile = self.validated_profile(key)?;
        let ready_ns = match desired_present_time_ns {
            None => 0,
            Some(target_ns) if target_ns > now_ns => {
                profile.target_ns.saturating_sub(target_ns - now_ns)
            }
            Some(_) => profile.target_ns,
        };
        self.admit_at(key, ready_ns, queue_depth, None, claimed_cost_ns)
    }

    /// Validate one target against the same profile row, replacing only the
    /// profile's nominal refresh target with a per-frame target.
    pub fn admit_at(
        &self,
        key: &ProfileKey,
        ready_ns: u64,
        queue_depth: u32,
        target_override_ns: Option<u64>,
        claimed_cost_ns: Option<u64>,
    ) -> Result<Admission, AdmissionError> {
        let _ = claimed_cost_ns;
        let profile = self.validated_profile(key)?;
        if queue_depth >= profile.max_queue_depth {
            return Err(AdmissionError::QueueFull);
        }
        let target_ns = target_override_ns.unwrap_or(profile.target_ns);
        let latest_start_ns = profile
            .target_ns
            .min(target_ns)
            .saturating_sub(profile.submit_reserve_ns)
            .saturating_sub(profile.verified_cost_bound_ns);
        if ready_ns > latest_start_ns {
            return Err(AdmissionError::DeadlineMissed);
        }
        Ok(Admission {
            latest_start_ns,
            submit_reserve_ns: profile.submit_reserve_ns,
            cost_upper_bound_ns: profile.verified_cost_bound_ns,
        })
    }

    fn validated_profile(&self, key: &ProfileKey) -> Result<&DeviceProfile, AdmissionError> {
        let profile = self
            .profiles
            .get(key)
            .ok_or(AdmissionError::MissingProfile)?;
        if profile.profile_version == 0 {
            return Err(AdmissionError::MissingProfileVersion);
        }
        if profile.evidence_digest.is_empty() || profile.validated_at_ns == 0 {
            return Err(AdmissionError::MissingEvidence);
        }
        if profile.submit_reserve_ns == 0 {
            return Err(AdmissionError::MissingReserve);
        }
        if profile.verified_cost_bound_ns == 0 {
            return Err(AdmissionError::MissingCostBound);
        }
        Ok(profile)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskStage {
    Admitted,
    Planned,
    Ready,
    Dispatched,
    Started,
    Finished,
    Candidate,
    Committed,
    Flipped,
    Displayed,
    Discarded,
    Cancelled,
    Failed,
}

impl TaskStage {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TaskStage::Displayed | TaskStage::Discarded | TaskStage::Cancelled | TaskStage::Failed
        )
    }

    fn index(self) -> usize {
        match self {
            TaskStage::Admitted => 0,
            TaskStage::Planned => 1,
            TaskStage::Ready => 2,
            TaskStage::Dispatched => 3,
            TaskStage::Started => 4,
            TaskStage::Finished => 5,
            TaskStage::Candidate => 6,
            TaskStage::Committed => 7,
            TaskStage::Flipped => 8,
            TaskStage::Displayed => 9,
            TaskStage::Discarded => 9,
            TaskStage::Cancelled => 9,
            TaskStage::Failed => 9,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTransition {
    pub from: TaskStage,
    pub to: TaskStage,
    pub skipped: Vec<TaskStage>,
    pub reason: Option<String>,
    pub time_ns: u64,
}

#[derive(Debug, Clone)]
pub struct TaskRecord {
    pub id: u64,
    pub stage: TaskStage,
    pub transitions: Vec<TaskTransition>,
}

impl TaskRecord {
    pub fn new(id: u64, time_ns: u64) -> Self {
        TaskRecord {
            id,
            stage: TaskStage::Admitted,
            transitions: vec![TaskTransition {
                from: TaskStage::Admitted,
                to: TaskStage::Admitted,
                skipped: Vec::new(),
                reason: None,
                time_ns,
            }],
        }
    }

    pub fn advance(
        &mut self,
        to: TaskStage,
        time_ns: u64,
        reason: Option<String>,
    ) -> Result<&TaskTransition, Reason> {
        if self.stage.is_terminal() || to.index() < self.stage.index() {
            return Err(Reason::Conflict);
        }
        if to == TaskStage::Failed && reason.as_deref().map(str::is_empty).unwrap_or(true) {
            return Err(Reason::Invalid);
        }
        if to.is_terminal() && reason.is_none() {
            return Err(Reason::Invalid);
        }
        let ordered = [
            TaskStage::Admitted,
            TaskStage::Planned,
            TaskStage::Ready,
            TaskStage::Dispatched,
            TaskStage::Started,
            TaskStage::Finished,
            TaskStage::Candidate,
            TaskStage::Committed,
            TaskStage::Flipped,
        ];
        let skipped = ordered
            .iter()
            .copied()
            .filter(|stage| stage.index() > self.stage.index() && stage.index() < to.index())
            .collect();
        let transition = TaskTransition {
            from: self.stage,
            to,
            skipped,
            reason,
            time_ns,
        };
        self.stage = to;
        self.transitions.push(transition);
        Ok(self.transitions.last().expect("transition just pushed"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    pub seat: SeatId,
    pub domain: DomainId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBatch {
    pub batch_id: u64,
    pub member: Member,
    pub gpu: GpuId,
    pub output: OutputId,
    pub frame: u64,
    pub topology: u64,
    pub revision: u64,
    pub ready_ns: u64,
    pub latest_start_ns: u64,
    pub trusted: bool,
}

#[derive(Debug, Clone)]
pub struct FrameArbiter {
    now_ns: u64,
    in_flight: BTreeMap<GpuId, u64>,
    last_dispatch_ns: BTreeMap<Member, u64>,
    round_members: Option<BTreeSet<Member>>,
}

impl FrameArbiter {
    pub fn new() -> Self {
        FrameArbiter {
            now_ns: 0,
            in_flight: BTreeMap::new(),
            last_dispatch_ns: BTreeMap::new(),
            round_members: None,
        }
    }

    pub fn set_now(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
    }

    /// Freeze the members eligible for the current round. A member that
    /// appears afterwards waits for the next round instead of queue-jumping.
    pub fn begin_round(&mut self, members: impl IntoIterator<Item = Member>) {
        self.round_members = Some(members.into_iter().collect());
    }

    pub fn round_members(&self) -> Option<&BTreeSet<Member>> {
        self.round_members.as_ref()
    }

    fn wait_key(&self, member: Member) -> (u8, u64, SeatId, DomainId) {
        match self.last_dispatch_ns.get(&member) {
            None => (0, 0, member.seat, member.domain),
            Some(time) => (1, *time, member.seat, member.domain),
        }
    }

    fn best_in_scope<'a>(
        &self,
        batches: &'a [FrameBatch],
        filter: impl Fn(&FrameBatch) -> bool,
    ) -> Option<&'a FrameBatch> {
        batches
            .iter()
            .filter(|batch| filter(batch))
            .min_by_key(|batch| {
                (
                    batch.latest_start_ns,
                    batch.output,
                    batch.frame,
                    batch.topology,
                    batch.batch_id,
                )
            })
    }

    pub fn arbitrate(&mut self, candidates: &[FrameBatch]) -> Option<FrameBatch> {
        let now = self.now_ns;
        let eligible: Vec<&FrameBatch> = candidates
            .iter()
            .filter(|batch| {
                now <= batch.latest_start_ns
                    && batch.ready_ns <= now
                    && !self.in_flight.contains_key(&batch.gpu)
                    && self
                        .round_members
                        .as_ref()
                        .is_none_or(|members| members.contains(&batch.member))
            })
            .collect();
        if eligible.is_empty() {
            return None;
        }
        let trusted: Vec<FrameBatch> = eligible
            .iter()
            .filter(|batch| batch.trusted)
            .map(|batch| (*batch).clone())
            .collect();
        let chosen = if !trusted.is_empty() {
            let unordered: Vec<FrameBatch> = trusted.clone();
            let members: BTreeSet<Member> = unordered.iter().map(|b| b.member).collect();
            let seat = members
                .iter()
                .min_by_key(|member| self.wait_key(**member))
                .map(|member| member.seat)
                .expect("trusted batch has a member");
            let domain = members
                .iter()
                .filter(|member| member.seat == seat)
                .min_by_key(|member| self.wait_key(**member))
                .map(|member| member.domain)
                .expect("seat has a member");
            self.best_in_scope(&trusted, |batch| {
                batch.member.seat == seat && batch.member.domain == domain
            })
            .cloned()?
        } else {
            let cloneable: Vec<FrameBatch> = eligible.iter().map(|b| (*b).clone()).collect();
            let members: BTreeSet<Member> = cloneable.iter().map(|b| b.member).collect();
            let seat = members
                .iter()
                .min_by_key(|member| self.wait_key(**member))
                .map(|member| member.seat)
                .expect("candidate has a member");
            let domain = members
                .iter()
                .filter(|member| member.seat == seat)
                .min_by_key(|member| self.wait_key(**member))
                .map(|member| member.domain)
                .expect("seat has a member");
            self.best_in_scope(&cloneable, |batch| {
                batch.member.seat == seat && batch.member.domain == domain
            })
            .cloned()?
        };
        self.in_flight.insert(chosen.gpu, chosen.batch_id);
        self.last_dispatch_ns.insert(chosen.member, now);
        Some(chosen)
    }

    pub fn finish(&mut self, gpu: GpuId, now_ns: u64) -> Option<u64> {
        self.now_ns = now_ns;
        self.in_flight.remove(&gpu)
    }

    pub fn in_flight(&self, gpu: GpuId) -> Option<u64> {
        self.in_flight.get(&gpu).copied()
    }
}

impl Default for FrameArbiter {
    fn default() -> Self {
        FrameArbiter::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRejection {
    Revoked,
    StaleAuthority,
    BarrierClosed,
}

impl AdmissionRejection {
    pub fn reason(self) -> Reason {
        match self {
            AdmissionRejection::Revoked | AdmissionRejection::BarrierClosed => Reason::Unavailable,
            AdmissionRejection::StaleAuthority => Reason::Conflict,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionTicket {
    pub seq: u64,
    pub domain: DomainId,
    pub gpu: GpuId,
    pub gpu_generation: u64,
    pub worker_generation: u64,
    pub authority_generation: u64,
    pub settled: bool,
    pub barrier_seq: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedRoute {
    pub domain: DomainId,
    pub output: OutputId,
    pub revision: u64,
    pub authority_generation: u64,
    pub gpu_generation: u64,
    pub expected_gpu_generation: u64,
    pub worker_generation: u64,
    pub expected_worker_generation: u64,
    pub host_binding_generation: u64,
    pub expected_binding_generation: u64,
    pub full_frame: bool,
    pub actually_presented: bool,
    pub route_matches: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    Applied,
    SettledOldDebt,
    Rejected,
}

/// Admission gate whose single sequence is shared by the revocation barrier.
/// A ticket taken before the barrier is old debt: it can only settle its own
/// ledger entry and can never create a new candidate or reopen input.
#[derive(Debug, Clone)]
pub struct DeviceQueue {
    next_seq: u64,
    authority_generation: u64,
    barriers: BTreeMap<DomainId, DomainBarrier>,
    tickets: BTreeMap<u64, AdmissionTicket>,
    input_open: BTreeSet<DomainId>,
    presented_route: BTreeMap<(DomainId, OutputId), (u64, u64, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DomainBarrier {
    seq: u64,
    worker_generation: u64,
    gpu_generation: u64,
}

impl DeviceQueue {
    pub fn new() -> Self {
        DeviceQueue {
            next_seq: 1,
            authority_generation: 1,
            barriers: BTreeMap::new(),
            tickets: BTreeMap::new(),
            input_open: BTreeSet::new(),
            presented_route: BTreeMap::new(),
        }
    }

    pub fn next_sequence(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    pub fn barrier_seq(&self, domain: DomainId) -> Option<u64> {
        self.barriers.get(&domain).map(|barrier| barrier.seq)
    }

    pub fn admit(
        &mut self,
        domain: DomainId,
        gpu: GpuId,
        gpu_generation: u64,
        worker_generation: u64,
    ) -> Result<AdmissionTicket, AdmissionRejection> {
        if let Some(barrier) = self.barriers.get(&domain) {
            if worker_generation <= barrier.worker_generation
                && gpu_generation <= barrier.gpu_generation
            {
                return Err(AdmissionRejection::BarrierClosed);
            }
        }
        let seq = self.next_sequence();
        let ticket = AdmissionTicket {
            seq,
            domain,
            gpu,
            gpu_generation,
            worker_generation,
            authority_generation: self.authority_generation,
            settled: false,
            barrier_seq: None,
        };
        self.tickets.insert(seq, ticket.clone());
        Ok(ticket)
    }

    /// Advance the shared sequence and close every new admission for the
    /// Domain. Existing ticket sequence numbers remain below this barrier.
    pub fn revoke(&mut self, domain: DomainId, worker_generation: u64, gpu_generation: u64) -> u64 {
        let barrier = self.next_sequence();
        self.barriers.insert(
            domain,
            DomainBarrier {
                seq: barrier,
                worker_generation,
                gpu_generation,
            },
        );
        self.input_open.remove(&domain);
        self.presented_route
            .retain(|(route_domain, _), _| *route_domain != domain);
        for ticket in self.tickets.values_mut() {
            if ticket.domain == domain && ticket.barrier_seq.is_none() {
                ticket.barrier_seq = Some(barrier);
            }
        }
        barrier
    }

    pub fn ticket(&self, seq: u64) -> Option<&AdmissionTicket> {
        self.tickets.get(&seq)
    }

    pub fn input_open(&self, domain: DomainId) -> bool {
        self.input_open.contains(&domain)
    }

    pub fn unsettled_count(&self, domain: DomainId) -> u32 {
        self.tickets
            .values()
            .filter(|ticket| ticket.domain == domain && !ticket.settled)
            .count() as u32
    }

    /// Drop a ticket that never reached the device. Unlike completion this
    /// cannot apply work or reopen input.
    pub fn cancel(&mut self, seq: u64) -> bool {
        let Some(ticket) = self.tickets.get_mut(&seq) else {
            return false;
        };
        if ticket.settled {
            return false;
        }
        ticket.settled = true;
        true
    }

    /// Complete a ticket. A ticket belonging to an older authority generation
    /// or below a revocation barrier cannot become applied or open input.
    pub fn complete(&mut self, seq: u64) -> Completion {
        let Some(ticket) = self.tickets.get(&seq) else {
            return Completion::Rejected;
        };
        if ticket.authority_generation != self.authority_generation {
            return Completion::Rejected;
        }
        let Some(_barrier) = ticket.barrier_seq else {
            let Some(ticket) = self.tickets.get_mut(&seq) else {
                return Completion::Rejected;
            };
            if ticket.settled {
                return Completion::Rejected;
            }
            ticket.settled = true;
            return Completion::Applied;
        };
        if let Some(ticket) = self.tickets.get_mut(&seq) {
            ticket.settled = true;
        }
        Completion::SettledOldDebt
    }

    pub fn late_flip(&mut self, _seq: u64) -> Completion {
        Completion::SettledOldDebt
    }

    /// Only a new-generation full frame that was actually presented and whose
    /// route matches the current binding can reopen ordinary input.
    pub fn present(&mut self, route: PresentedRoute) -> bool {
        if route.authority_generation != self.authority_generation
            || route.gpu_generation != route.expected_gpu_generation
            || route.worker_generation != route.expected_worker_generation
            || route.host_binding_generation != route.expected_binding_generation
            || !route.full_frame
            || !route.actually_presented
            || !route.route_matches
        {
            return false;
        }
        if let Some(barrier) = self.barriers.get(&route.domain) {
            if route.worker_generation <= barrier.worker_generation
                && route.gpu_generation <= barrier.gpu_generation
            {
                return false;
            }
        }
        self.presented_route.insert(
            (route.domain, route.output),
            (
                route.revision,
                route.host_binding_generation,
                route.worker_generation,
            ),
        );
        self.input_open.insert(route.domain);
        true
    }

    /// Daemon restart creates a new authority generation; recovery ledgers can
    /// no longer settle tickets minted before it.
    pub fn restart_authority(&mut self) {
        self.authority_generation += 1;
        self.input_open.clear();
        self.presented_route.clear();
    }

    pub fn authority_generation(&self) -> u64 {
        self.authority_generation
    }

    pub fn recovery_settle(&mut self, seq: u64) -> bool {
        let Some(ticket) = self.tickets.get_mut(&seq) else {
            return false;
        };
        if ticket.authority_generation != self.authority_generation || ticket.settled {
            return false;
        }
        ticket.settled = true;
        true
    }
}

impl Default for DeviceQueue {
    fn default() -> Self {
        DeviceQueue::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ReaderRequest {
    pub buffer: u64,
    pub kind: ReaderKind,
    pub output: Option<OutputId>,
    pub domain: DomainId,
    pub gpu: GpuId,
    pub worker_generation: u64,
    pub authorized: bool,
}

impl
    From<(
        u64,
        ReaderKind,
        Option<OutputId>,
        DomainId,
        GpuId,
        u64,
        bool,
    )> for ReaderRequest
{
    fn from(
        value: (
            u64,
            ReaderKind,
            Option<OutputId>,
            DomainId,
            GpuId,
            u64,
            bool,
        ),
    ) -> Self {
        ReaderRequest {
            buffer: value.0,
            kind: value.1,
            output: value.2,
            domain: value.3,
            gpu: value.4,
            worker_generation: value.5,
            authorized: value.6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum ReaderKind {
    RenderGpu,
    RenderCpu,
    Copy,
    Scanout,
    Capture,
    Thumbnail,
    Screenshot,
    Remote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketEvent {
    GpuDone,
    CpuDone,
    CopyDone,
    KmsFlip,
    OutputRemoved,
    ReaderDone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    NotAuthorized,
    StaleGeneration,
    Quarantined,
    UnknownTicket,
    Conflict,
    Invalid,
    Unavailable,
}

impl ReadError {
    pub fn reason(self) -> Reason {
        match self {
            ReadError::NotAuthorized => Reason::Unavailable,
            ReadError::StaleGeneration => Reason::Conflict,
            ReadError::Quarantined => Reason::Unavailable,
            ReadError::UnknownTicket => Reason::Unavailable,
            ReadError::Conflict => Reason::Conflict,
            ReadError::Invalid => Reason::Invalid,
            ReadError::Unavailable => Reason::Unavailable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadTicket {
    pub id: u64,
    pub buffer: u64,
    pub kind: ReaderKind,
    pub output: Option<OutputId>,
    pub domain: DomainId,
    pub gpu: GpuId,
    pub worker_generation: u64,
    pub settle_event: Option<TicketEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferRecord {
    pub id: u64,
    pub domain: DomainId,
    pub gpu: GpuId,
    pub worker_generation: u64,
    pub content_revision: u64,
    pub quarantined: bool,
    pub quarantine_proven: bool,
    pub reimport_sequence: u64,
    pub tickets: BTreeSet<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct BufferLedger {
    buffers: BTreeMap<u64, BufferRecord>,
    tickets: BTreeMap<u64, ReadTicket>,
    next_ticket: u64,
}

impl BufferLedger {
    pub fn new() -> Self {
        BufferLedger::default()
    }

    pub fn buffer_count(&self) -> usize {
        self.buffers.len()
    }

    pub fn register_buffer(
        &mut self,
        id: u64,
        domain: DomainId,
        gpu: GpuId,
        worker_generation: u64,
        content_revision: u64,
    ) -> Result<(), ReadError> {
        if self.buffers.contains_key(&id) || worker_generation == 0 {
            return Err(ReadError::Invalid);
        }
        self.buffers.insert(
            id,
            BufferRecord {
                id,
                domain,
                gpu,
                worker_generation,
                content_revision,
                quarantined: false,
                quarantine_proven: false,
                reimport_sequence: 0,
                tickets: BTreeSet::new(),
            },
        );
        Ok(())
    }

    pub fn add_reader(&mut self, request: impl Into<ReaderRequest>) -> Result<u64, ReadError> {
        let request: ReaderRequest = request.into();
        let ReaderRequest {
            buffer,
            kind,
            output,
            domain,
            gpu,
            worker_generation,
            authorized,
        } = request;
        let record = self.buffers.get(&buffer).ok_or(ReadError::UnknownTicket)?;
        if record.quarantined && !record.quarantine_proven {
            return Err(ReadError::Quarantined);
        }
        if record.domain != domain {
            return Err(ReadError::NotAuthorized);
        }
        if !authorized {
            return Err(ReadError::NotAuthorized);
        }
        if record.worker_generation != worker_generation {
            return Err(ReadError::StaleGeneration);
        }
        if kind == ReaderKind::Scanout && output.is_none() {
            return Err(ReadError::Invalid);
        }
        let id = self.next_ticket;
        self.next_ticket += 1;
        self.tickets.insert(
            id,
            ReadTicket {
                id,
                buffer,
                kind,
                output,
                domain,
                gpu,
                worker_generation,
                settle_event: None,
            },
        );
        if let Some(record) = self.buffers.get_mut(&buffer) {
            record.tickets.insert(id);
        }
        Ok(id)
    }

    pub fn ticket(&self, id: u64) -> Option<&ReadTicket> {
        self.tickets.get(&id)
    }

    pub fn buffer(&self, id: u64) -> Option<&BufferRecord> {
        self.buffers.get(&id)
    }

    fn event_matches(kind: ReaderKind, event: TicketEvent) -> bool {
        match kind {
            ReaderKind::RenderGpu => event == TicketEvent::GpuDone,
            ReaderKind::RenderCpu => event == TicketEvent::CpuDone,
            ReaderKind::Copy => event == TicketEvent::CopyDone,
            ReaderKind::Scanout => {
                matches!(event, TicketEvent::KmsFlip | TicketEvent::OutputRemoved)
            }
            ReaderKind::Capture
            | ReaderKind::Thumbnail
            | ReaderKind::Screenshot
            | ReaderKind::Remote => event == TicketEvent::ReaderDone,
        }
    }

    /// A ticket can only be settled by its own generation and by an event
    /// matching its reader kind; another reader's completion never settles it.
    pub fn settle_ticket(
        &mut self,
        ticket_id: u64,
        event: TicketEvent,
        by_worker_generation: u64,
        replacement_confirmed: bool,
    ) -> Result<(), ReadError> {
        let ticket = self
            .tickets
            .get_mut(&ticket_id)
            .ok_or(ReadError::UnknownTicket)?;
        if ticket.settle_event.is_some() {
            return Err(ReadError::Conflict);
        }
        if ticket.worker_generation != by_worker_generation {
            return Err(ReadError::StaleGeneration);
        }
        if !Self::event_matches(ticket.kind, event) {
            return Err(ReadError::Conflict);
        }
        if event == TicketEvent::OutputRemoved && !replacement_confirmed {
            return Err(ReadError::Conflict);
        }
        ticket.settle_event = Some(event);
        Ok(())
    }

    /// KMS flip settles only the scanout tickets of that output in that
    /// generation; GPU, copy and capture tickets stay pending.
    pub fn flip_output(&mut self, output: OutputId, worker_generation: u64) -> Vec<u64> {
        let ids: Vec<u64> = self
            .tickets
            .values()
            .filter(|ticket| {
                ticket.kind == ReaderKind::Scanout
                    && ticket.output == Some(output)
                    && ticket.worker_generation == worker_generation
                    && ticket.settle_event.is_none()
            })
            .map(|ticket| ticket.id)
            .collect();
        for id in &ids {
            if let Some(ticket) = self.tickets.get_mut(id) {
                ticket.settle_event = Some(TicketEvent::KmsFlip);
            }
        }
        ids
    }

    /// Removing an output settles its scanout tickets only after a real
    /// replacement or scanout stop is confirmed.
    pub fn remove_output(
        &mut self,
        output: OutputId,
        replacement_confirmed: bool,
        worker_generation: u64,
    ) -> Vec<u64> {
        if !replacement_confirmed {
            return Vec::new();
        }
        let ids: Vec<u64> = self
            .tickets
            .values()
            .filter(|ticket| {
                ticket.kind == ReaderKind::Scanout
                    && ticket.output == Some(output)
                    && ticket.worker_generation == worker_generation
                    && ticket.settle_event.is_none()
            })
            .map(|ticket| ticket.id)
            .collect();
        for id in &ids {
            if let Some(ticket) = self.tickets.get_mut(id) {
                ticket.settle_event = Some(TicketEvent::OutputRemoved);
            }
        }
        ids
    }

    /// An unknown reader cannot be matched to a ticket, so the buffer is
    /// quarantined until a proof shows the reader can no longer access it.
    pub fn report_unknown_reader(&mut self, buffer: u64) -> Result<(), ReadError> {
        let record = self
            .buffers
            .get_mut(&buffer)
            .ok_or(ReadError::UnknownTicket)?;
        record.quarantined = true;
        record.quarantine_proven = false;
        Ok(())
    }

    pub fn prove_quarantine(&mut self, buffer: u64) -> Result<(), ReadError> {
        let record = self
            .buffers
            .get_mut(&buffer)
            .ok_or(ReadError::UnknownTicket)?;
        if !record.quarantined {
            return Err(ReadError::Conflict);
        }
        record.quarantine_proven = true;
        Ok(())
    }

    pub fn reusable(&self, buffer: u64) -> bool {
        let Some(record) = self.buffers.get(&buffer) else {
            return false;
        };
        if record.quarantined {
            return record.quarantine_proven;
        }
        record.tickets.iter().all(|id| {
            self.tickets
                .get(id)
                .is_some_and(|ticket| ticket.settle_event.is_some())
        })
    }

    /// A worker generation change keeps the ledger and its old tickets. The
    /// new generation must re-import the current descriptor, content revision,
    /// acquire state and authorization; stale or quarantined buffers never
    /// rebind.
    pub fn reimport(
        &mut self,
        buffer: u64,
        new_worker_generation: u64,
        fd_valid: bool,
        content_revision: u64,
        acquire_valid: bool,
        authorization_current: bool,
    ) -> Result<u64, ReadError> {
        let record = self
            .buffers
            .get_mut(&buffer)
            .ok_or(ReadError::UnknownTicket)?;
        if record.quarantined && !record.quarantine_proven {
            return Err(ReadError::Quarantined);
        }
        if record.quarantined && record.quarantine_proven {
            return Err(ReadError::Quarantined);
        }
        if !fd_valid {
            return Err(ReadError::Invalid);
        }
        if content_revision != record.content_revision {
            return Err(ReadError::Conflict);
        }
        if !acquire_valid || !authorization_current {
            return Err(ReadError::Unavailable);
        }
        if new_worker_generation <= record.worker_generation {
            return Err(ReadError::StaleGeneration);
        }
        record.worker_generation = new_worker_generation;
        record.reimport_sequence += 1;
        Ok(record.reimport_sequence)
    }

    /// True when a task may still produce a new candidate for this buffer.
    /// Source generation changes invalidate old tasks instead of producing a
    /// new candidate under the old copy or sampling direction.
    pub fn candidate_valid(
        &self,
        buffer: u64,
        task_worker_generation: u64,
        task_content_revision: u64,
        fd_valid: bool,
        acquire_valid: bool,
        authorization_current: bool,
    ) -> bool {
        let Some(record) = self.buffers.get(&buffer) else {
            return false;
        };
        !record.quarantined
            && fd_valid
            && acquire_valid
            && authorization_current
            && record.worker_generation == task_worker_generation
            && record.content_revision == task_content_revision
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectTarget {
    pub domain: DomainId,
    pub output: OutputId,
    pub frame: u64,
    pub trusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleSource {
    Background,
    Temp {
        id: u64,
        domain: DomainId,
        output: OutputId,
        frame: u64,
    },
    History {
        authorized: bool,
    },
    Cache {
        authorized: bool,
    },
    ExternalImage,
    UserShader,
    ExternalBinary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectSample {
    pub source: SampleSource,
    pub region: Rect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectNode {
    pub id: u64,
    pub domain: DomainId,
    pub output: OutputId,
    pub frame: u64,
    pub allowed_region: Rect,
    pub writes_temp: Option<(u64, Rect)>,
    pub samples: Vec<EffectSample>,
    pub degraded: bool,
    pub declared_degradation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectError {
    Cycle,
    UninitializedTemp,
    OutOfScope,
    OutOfRange,
    UnauthorizedHistory,
    ForbiddenCode,
    UndeclaredDegradation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectValidation {
    pub degraded: Option<String>,
}

fn visit_effect_nodes(
    edges: &[Vec<usize>],
    node: usize,
    state: &mut [u8],
) -> Result<(), EffectError> {
    if state[node] == 1 {
        return Err(EffectError::Cycle);
    }
    if state[node] == 2 {
        return Ok(());
    }
    state[node] = 1;
    for &next in &edges[node] {
        visit_effect_nodes(edges, next, state)?;
    }
    state[node] = 2;
    Ok(())
}

/// Validate an effect DAG for one Domain/Output/frame. Background sampling is
/// confined to the declared target region and only declared degradations are
/// accepted.
pub fn validate_effect_graph(
    target: EffectTarget,
    allowed: Rect,
    nodes: &[EffectNode],
) -> Result<EffectValidation, EffectError> {
    let mut writers: BTreeMap<u64, (usize, Rect)> = BTreeMap::new();
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for (index, node) in nodes.iter().enumerate() {
        if node.domain != target.domain
            || node.output != target.output
            || node.frame != target.frame
        {
            return Err(EffectError::OutOfScope);
        }
        if !allowed.contains(node.allowed_region) {
            return Err(EffectError::OutOfRange);
        }
        if node.degraded && node.declared_degradation.is_none() {
            return Err(EffectError::UndeclaredDegradation);
        }
        if let Some((temp_id, region)) = node.writes_temp {
            if !node.allowed_region.contains(region) {
                return Err(EffectError::OutOfRange);
            }
            if writers.insert(temp_id, (index, region)).is_some() {
                return Err(EffectError::OutOfScope);
            }
        }
        for sample in &node.samples {
            if !node.allowed_region.contains(sample.region) {
                return Err(EffectError::OutOfRange);
            }
            match &sample.source {
                SampleSource::Background => {}
                SampleSource::Temp {
                    id,
                    domain,
                    output,
                    frame,
                } => {
                    if *domain != target.domain
                        || *output != target.output
                        || *frame != target.frame
                    {
                        return Err(EffectError::OutOfScope);
                    }
                    if let Some((writer, _)) = writers.get(id) {
                        if *writer == index {
                            return Err(EffectError::Cycle);
                        }
                    }
                    // Edges are added after all writers are known.
                    let _ = id;
                }
                SampleSource::History { authorized } | SampleSource::Cache { authorized } => {
                    if !*authorized || target.trusted {
                        return Err(EffectError::UnauthorizedHistory);
                    }
                }
                SampleSource::ExternalImage => return Err(EffectError::OutOfScope),
                SampleSource::UserShader | SampleSource::ExternalBinary => {
                    return Err(EffectError::ForbiddenCode);
                }
            }
        }
    }
    for (index, node) in nodes.iter().enumerate() {
        for sample in &node.samples {
            if let SampleSource::Temp {
                id,
                domain,
                output,
                frame,
            } = &sample.source
            {
                let Some((writer, region)) = writers.get(id).copied() else {
                    return Err(EffectError::UninitializedTemp);
                };
                if writer == index {
                    return Err(EffectError::Cycle);
                }
                let _ = (domain, output, frame);
                if !region.contains(sample.region) {
                    return Err(EffectError::OutOfRange);
                }
                edges[writer].push(index);
            }
        }
    }
    let mut state = vec![0u8; nodes.len()];
    for index in 0..nodes.len() {
        visit_effect_nodes(&edges, index, &mut state)?;
    }
    for (index, node) in nodes.iter().enumerate() {
        for sample in &node.samples {
            if let SampleSource::Temp { id, .. } = &sample.source {
                if writers.get(id).is_some_and(|(writer, _)| *writer > index) {
                    return Err(EffectError::UninitializedTemp);
                }
            }
        }
    }
    let degraded = nodes
        .iter()
        .find(|node| node.degraded)
        .and_then(|node| node.declared_degradation.clone());
    Ok(EffectValidation { degraded })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectOutcome {
    Applied,
    SettledOldTicketOnly,
}

#[derive(Debug, Clone)]
pub struct EffectExecution {
    pub target: EffectTarget,
    pub nodes: Vec<EffectNode>,
    pub revoked: bool,
    pub applied: BTreeSet<u64>,
    pub settled_old: BTreeSet<u64>,
}

impl EffectExecution {
    pub fn new(
        target: EffectTarget,
        allowed: Rect,
        nodes: Vec<EffectNode>,
    ) -> Result<Self, EffectError> {
        let validation = validate_effect_graph(target, allowed, &nodes)?;
        let _ = validation;
        Ok(EffectExecution {
            target,
            nodes,
            revoked: false,
            applied: BTreeSet::new(),
            settled_old: BTreeSet::new(),
        })
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// A late result completing after revocation can only settle its old
    /// ticket; it never becomes applied or creates a new candidate.
    pub fn complete_node(&mut self, node_id: u64) -> EffectOutcome {
        if self.revoked {
            self.settled_old.insert(node_id);
            EffectOutcome::SettledOldTicketOnly
        } else {
            self.applied.insert(node_id);
            EffectOutcome::Applied
        }
    }

    pub fn candidates(&self) -> &BTreeSet<u64> {
        &self.applied
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentationPath {
    DirectScanout,
    PlaneOverlay,
    FullComposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathConditions {
    pub fullscreen: bool,
    pub format_modifier_ok: bool,
    pub transform_ok: bool,
    pub color_ok: bool,
    pub occluded: bool,
    pub trusted_overlay: bool,
    pub pixel_effects: bool,
    pub import_sync_ok: bool,
    pub cross_gpu: bool,
    pub copy_tickets_valid: bool,
    pub protected_producer: bool,
    pub protected_plane_safe: bool,
    pub locked_screen: bool,
    pub old_ordinary_visible: bool,
}

pub fn choose_path(conditions: PathConditions) -> Result<PresentationPath, Reason> {
    if conditions.locked_screen && conditions.old_ordinary_visible {
        return Err(Reason::Conflict);
    }
    if conditions.protected_producer && !conditions.protected_plane_safe {
        return Err(Reason::Unavailable);
    }
    if conditions.cross_gpu && !conditions.import_sync_ok && !conditions.copy_tickets_valid {
        return Err(Reason::Unavailable);
    }
    let plane_compatible = conditions.format_modifier_ok
        && conditions.transform_ok
        && conditions.color_ok
        && !conditions.pixel_effects
        && !conditions.trusted_overlay;
    if plane_compatible
        && conditions.fullscreen
        && !conditions.occluded
        && (conditions.import_sync_ok || !conditions.cross_gpu)
    {
        return Ok(PresentationPath::DirectScanout);
    }
    if plane_compatible && (conditions.import_sync_ok || !conditions.cross_gpu) {
        return Ok(PresentationPath::PlaneOverlay);
    }
    Ok(PresentationPath::FullComposition)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsResult {
    TestOnlySuccess,
    CommitSuccess,
    FailedBeforeCommit,
    UnknownAfterSubmit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    Presented { path: PresentationPath },
    FellBack { path: PresentationPath },
    Quarantined { release_blocked: bool },
}

impl GateOutcome {
    pub fn retry_allowed(self) -> bool {
        !matches!(self, GateOutcome::Quarantined { .. })
    }

    pub fn release_allowed(self) -> bool {
        matches!(self, GateOutcome::Presented { .. })
    }
}

#[derive(Debug, Clone)]
pub struct PresentationGate {
    quarantined: bool,
    attempts: u32,
}

impl PresentationGate {
    pub fn new() -> Self {
        PresentationGate {
            quarantined: false,
            attempts: 0,
        }
    }

    /// Apply one KMS attempt for the chosen path. A rejection before commit
    /// safely falls back to full composition in the current generation; an
    /// uncertain result quarantines and forbids blind retry or buffer release.
    pub fn attempt(&mut self, candidate: PresentationPath, result: KmsResult) -> GateOutcome {
        if self.quarantined {
            return GateOutcome::Quarantined {
                release_blocked: true,
            };
        }
        self.attempts += 1;
        match result {
            KmsResult::TestOnlySuccess | KmsResult::CommitSuccess => {
                GateOutcome::Presented { path: candidate }
            }
            KmsResult::FailedBeforeCommit => GateOutcome::FellBack {
                path: PresentationPath::FullComposition,
            },
            KmsResult::UnknownAfterSubmit => {
                self.quarantined = true;
                GateOutcome::Quarantined {
                    release_blocked: true,
                }
            }
        }
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn quarantined(&self) -> bool {
        self.quarantined
    }
}

impl Default for PresentationGate {
    fn default() -> Self {
        PresentationGate::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SampleKind {
    Frame,
    Admission,
    Dispatch,
    Path,
    Revocation,
    Commit,
    LastRead,
}

impl SampleKind {
    pub fn is_safety(self) -> bool {
        matches!(
            self,
            SampleKind::Revocation | SampleKind::Commit | SampleKind::LastRead
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    Known(u64),
    Unknown,
}

impl Serialize for Evidence {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Evidence::Known(value) => serializer.serialize_u64(*value),
            Evidence::Unknown => serializer.serialize_str("unknown"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReaderSettlement {
    pub reader: String,
    pub settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiagnosticSample {
    pub kind: SampleKind,
    pub subject: Option<String>,
    pub output: Option<OutputId>,
    pub device_generation: Evidence,
    pub revision: Evidence,
    pub task_seq: Evidence,
    pub path: Option<String>,
    pub failure_stage: Option<String>,
    pub time_ns: u64,
    pub reserved_ns: Evidence,
    pub actual_ns: Evidence,
    pub readers: Vec<ReaderSettlement>,
}

impl DiagnosticSample {
    pub fn empty(kind: SampleKind, time_ns: u64) -> Self {
        DiagnosticSample {
            kind,
            subject: None,
            output: None,
            device_generation: Evidence::Unknown,
            revision: Evidence::Unknown,
            task_seq: Evidence::Unknown,
            path: None,
            failure_stage: None,
            time_ns,
            reserved_ns: Evidence::Unknown,
            actual_ns: Evidence::Unknown,
            readers: Vec::new(),
        }
    }

    pub fn failure_stage_label(&self) -> &str {
        self.failure_stage.as_deref().unwrap_or("unknown")
    }

    pub fn path_label(&self) -> &str {
        self.path.as_deref().unwrap_or("unknown")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticGap {
    pub time_ns: u64,
    pub dropped_kind: SampleKind,
}

#[derive(Debug, Clone)]
pub struct DiagnosticLog {
    capacity: usize,
    entries: Vec<DiagnosticSample>,
    gaps: Vec<DiagnosticGap>,
}

impl DiagnosticLog {
    pub fn new(capacity: usize) -> Self {
        DiagnosticLog {
            capacity: capacity.max(1),
            entries: Vec::new(),
            gaps: Vec::new(),
        }
    }

    /// Bounded log for non-safety samples. Congestion drops ordinary samples
    /// and records the gap, but revocation, commit and last-read samples are
    /// never discarded.
    pub fn push(&mut self, sample: DiagnosticSample) -> bool {
        if self.entries.len() >= self.capacity {
            if let Some(index) = self
                .entries
                .iter()
                .position(|entry| !entry.kind.is_safety())
            {
                let removed = self.entries.remove(index);
                self.gaps.push(DiagnosticGap {
                    time_ns: removed.time_ns,
                    dropped_kind: removed.kind,
                });
            } else if !sample.kind.is_safety() {
                self.gaps.push(DiagnosticGap {
                    time_ns: sample.time_ns,
                    dropped_kind: sample.kind,
                });
                return false;
            }
        }
        self.entries.push(sample);
        true
    }

    pub fn entries(&self) -> &[DiagnosticSample] {
        &self.entries
    }

    pub fn gaps(&self) -> &[DiagnosticGap] {
        &self.gaps
    }

    pub fn safety_retained(&self, kind: SampleKind) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.kind == kind)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scene(layers: &[u32], animated: bool) -> Scene {
        Scene {
            layers: layers.to_vec(),
            damage: Vec::new(),
            animated,
        }
    }

    fn message(
        domain: DomainId,
        output: OutputId,
        host_generation: u64,
        base: Option<u64>,
        revision: u64,
        layers: &[u32],
    ) -> SceneMessage {
        SceneMessage {
            domain,
            output,
            host_generation,
            base_revision: base,
            revision,
            description_bytes: 64,
            scene: scene(layers, false),
            defects: DescriptionDefects::none(),
        }
    }

    #[test]
    fn binding_revisions_require_matching_baseline_and_reset_on_new_binding() {
        let mut projection = SceneProjection::new(256);
        assert_eq!(projection.bind(1, 10, 1), 1);
        let full_ten = projection
            .submit(message(1, 10, 1, None, 10, &[1, 2, 3]))
            .expect("full baseline accepted");
        assert_eq!(full_ten.revision, 10);
        let delta_eleven = projection
            .submit(message(1, 10, 1, Some(10), 11, &[1, 2, 3, 4]))
            .expect("delta against matching baseline accepted");
        assert_eq!(delta_eleven.scene.layers, vec![1, 2, 3, 4]);

        let bad_base = projection
            .submit(message(1, 10, 1, Some(9), 12, &[1]))
            .expect_err("stale base is rejected");
        assert_eq!(bad_base, SceneRejection::ResyncRequired);
        assert_eq!(projection.baseline(1, 10).map(|b| b.revision), Some(11));

        let mut bad_stride = message(1, 10, 1, Some(11), 12, &[1]);
        bad_stride.defects.bad_stride = true;
        assert_eq!(projection.submit(bad_stride), Err(SceneRejection::Invalid));
        let mut stale_clip = message(1, 10, 1, Some(11), 12, &[1]);
        stale_clip.defects.stale_clip = true;
        assert_eq!(
            projection.submit(stale_clip),
            Err(SceneRejection::ResyncRequired)
        );
        let mut cross_domain = message(1, 10, 1, Some(11), 12, &[1]);
        cross_domain.defects.cross_domain_handle = true;
        assert_eq!(
            projection.submit(cross_domain),
            Err(SceneRejection::Unavailable)
        );
        let mut oversized = message(1, 10, 1, Some(11), 12, &[1]);
        oversized.description_bytes = 512;
        assert_eq!(
            projection.submit(oversized),
            Err(SceneRejection::BudgetExceeded)
        );
        assert_eq!(projection.baseline(1, 10).map(|b| b.revision), Some(11));

        assert_eq!(
            projection.submit(message(1, 10, 1, None, 11, &[9])),
            Err(SceneRejection::Conflict)
        );
        assert_eq!(
            projection.submit(message(1, 10, 2, None, 11, &[9])),
            Err(SceneRejection::Unavailable)
        );

        assert_eq!(projection.bind(1, 10, 2), 2);
        assert_eq!(
            projection.submit(message(1, 10, 2, Some(11), 12, &[1])),
            Err(SceneRejection::ResyncRequired)
        );
        let fresh = projection
            .submit(message(1, 10, 2, None, 1, &[7]))
            .expect("new binding starts at revision 1");
        assert_eq!(fresh.host_binding_generation, 2);
        assert_eq!(fresh.revision, 1);
        assert_eq!(
            projection
                .submit(message(1, 10, 2, Some(1), 2, &[8]))
                .map(|s| s.revision),
            Ok(2)
        );
        assert_eq!(
            projection
                .submit(message(1, 10, 2, None, 11, &[8]))
                .map(|s| s.revision),
            Ok(11)
        );
        assert_eq!(
            projection.submit(message(1, 10, 2, None, 10, &[8])),
            Err(SceneRejection::Conflict)
        );
    }

    #[test]
    fn frame_queue_keeps_one_executing_and_latest_pending() {
        let mut projection = SceneProjection::new(256);
        projection.bind(1, 10, 1);
        projection.bind(1, 20, 1);
        projection
            .submit(message(1, 10, 1, None, 10, &[1]))
            .expect("frame baseline");
        assert_eq!(
            projection.submit_frame(1, 10, 10),
            FrameDisposition::Executing
        );
        assert_eq!(
            projection.submit_frame(1, 10, 10),
            FrameDisposition::Rejected(SceneRejection::Conflict)
        );
        assert_eq!(projection.executing(1, 10), Some(10));

        projection
            .submit(message(1, 10, 1, Some(10), 11, &[2]))
            .expect("revision 11");
        assert_eq!(
            projection.submit_frame(1, 10, 11),
            FrameDisposition::QueuedPending
        );
        projection
            .submit(message(1, 10, 1, Some(11), 12, &[3]))
            .expect("revision 12");
        assert_eq!(
            projection.submit_frame(1, 10, 12),
            FrameDisposition::ReplacedPending {
                replaced: 11,
                pending: 12
            }
        );
        assert_eq!(projection.executing(1, 10), Some(10));
        assert_eq!(projection.pending(1, 10), Some(12));
        assert_eq!(projection.finish_executing(1, 10), Some(10));
        assert_eq!(projection.executing(1, 10), Some(12));
        assert_eq!(projection.pending(1, 10), None);

        assert_eq!(
            projection.submit_frame(1, 20, 99),
            FrameDisposition::Rejected(SceneRejection::Unavailable)
        );
    }

    #[test]
    fn sample_ready_and_input_routing_follow_presented_frame() {
        let mut projection = SceneProjection::new(256);
        projection.bind(1, 10, 1);
        let mut animated = message(1, 10, 1, None, 1, &[1]);
        animated.scene.animated = true;
        projection.submit(animated).expect("animated scene");
        let sample = projection
            .sample_ready(1, 10, 500)
            .expect("one sample point");
        assert_eq!(sample.revision, 1);
        assert_eq!(sample.time_ns, 500);
        assert_eq!(projection.sample_ready(1, 10, 600), None);

        let route = InputRoute {
            domain: 1,
            output: 10,
            revision: 1,
            host_generation: 1,
            host_binding_generation: 1,
            host_geometry_revision: 4,
            window: 77,
            hit_inside_window: true,
            presented: Some(PresentedFrame {
                actually_presented: true,
                revision: 1,
                host_geometry_revision: 4,
                sample_time_ns: 500,
            }),
            sample: Some(sample),
        };
        assert_eq!(
            projection
                .route_input(route)
                .map(|dispatch| dispatch.window),
            Some(77)
        );
        let mut wrong_sample = route;
        wrong_sample.sample = Some(SampleReady {
            output: 10,
            revision: 1,
            time_ns: 999,
        });
        assert_eq!(projection.route_input(wrong_sample), None);
        let mut unpresented = route;
        unpresented.presented = Some(PresentedFrame {
            actually_presented: false,
            revision: 1,
            host_geometry_revision: 4,
            sample_time_ns: 500,
        });
        assert_eq!(projection.route_input(unpresented), None);
        let mut stale_geometry = route;
        stale_geometry.host_geometry_revision = 3;
        assert_eq!(projection.route_input(stale_geometry), None);

        projection.bind(1, 20, 1);
        projection
            .submit(message(1, 20, 1, None, 1, &[1]))
            .expect("static scene");
        assert_eq!(projection.sample_ready(1, 20, 1000), None);
        let static_route = InputRoute {
            domain: 1,
            output: 20,
            revision: 1,
            host_generation: 1,
            host_binding_generation: 1,
            host_geometry_revision: 1,
            window: 5,
            hit_inside_window: true,
            presented: Some(PresentedFrame {
                actually_presented: true,
                revision: 1,
                host_geometry_revision: 1,
                sample_time_ns: 0,
            }),
            sample: None,
        };
        assert!(projection.route_input(static_route).is_some());
        let mut unshown = static_route;
        unshown.presented = None;
        assert_eq!(projection.route_input(unshown), None);
    }

    #[test]
    fn description_slots_respect_budgets_immutability_and_quarantine() {
        let budgets = SlotBudgets {
            global_bytes: 200,
            seat_bytes: 120,
            domain_bytes: 40,
            trusted_seat_bytes: 30,
        };
        let mut ledger = SlotLedger::new(budgets, 4);
        let first = ledger
            .publish((1, 1, 0, 1, 1, 30, false))
            .expect("first ordinary slot");
        assert_eq!(
            ledger.acquire_reader(first.slot_id, 7).map(|r| r.instance),
            Ok(first.instance)
        );
        assert_eq!(
            ledger.publish((1, 1, 0, 2, 2, 5, false)),
            Err(SlotError::Unavailable)
        );
        assert_eq!(
            ledger.publish((1, 1, 0, 1, 2, 30, false)),
            Err(SlotError::BudgetExceeded)
        );
        assert_eq!(ledger.modify(first.slot_id, 2), Err(SlotError::Invalid));
        assert_eq!(
            ledger.publish((1, 1, 9, 1, 2, 10, false)),
            Err(SlotError::Invalid)
        );
        assert_eq!(
            ledger.publish((1, 1, 1, 1, 1, 25, false)),
            Err(SlotError::BudgetExceeded)
        );

        let trusted = ledger
            .publish((1, 100, 0, 3, 1, 30, true))
            .expect("trusted pool accepted");
        assert!(trusted.slot_id > first.slot_id);
        assert_eq!(
            ledger.publish((1, 100, 1, 3, 2, 10, true)),
            Err(SlotError::BudgetExceeded)
        );
        assert_eq!(
            ledger.publish((1, 2, 1, 7, 1, 45, false)),
            Err(SlotError::BudgetExceeded)
        );
        assert!(ledger.publish((1, 2, 1, 7, 1, 30, false)).is_ok());

        let new_slot = ledger
            .publish((1, 1, 0, 1, 3, 30, false))
            .expect_err("reader still holds slot");
        assert_eq!(new_slot, SlotError::BudgetExceeded);
        assert_eq!(
            ledger.replay_instance(first.slot_id, first.instance),
            Err(SlotError::Unavailable)
        );
        assert!(ledger.release_reader(first.slot_id, 7));
        let next = ledger
            .publish((1, 1, 0, 1, 4, 30, false))
            .expect("released slot re-published");
        assert!(next.instance > first.instance);
        assert_eq!(
            ledger.replay_instance(first.slot_id, first.instance),
            Err(SlotError::Unavailable)
        );
        let acquired = ledger
            .acquire_reader(next.slot_id, 9)
            .expect("next instance");
        assert_eq!(
            ledger.replay_instance(next.slot_id, acquired.instance),
            Err(SlotError::Unavailable)
        );
        assert_eq!(
            ledger.release_slot(next.slot_id, 1),
            Err(SlotError::Conflict)
        );
        assert_eq!(
            ledger.release_slot(next.slot_id, 2),
            Err(SlotError::Unavailable)
        );
        assert!(ledger.release_reader(next.slot_id, 9));
        ledger
            .report_unknown_reader(next.slot_id)
            .expect("unknown reader quarantines");
        assert_eq!(
            ledger.release_slot(next.slot_id, 1),
            Err(SlotError::Quarantined)
        );
        ledger
            .prove_quarantine(next.slot_id)
            .expect("quarantine proof");
        ledger
            .release_slot(next.slot_id, 1)
            .expect("release after proof");
        assert!(ledger.publish((1, 1, 0, 2, 1, 5, false)).is_ok());
        let (global, _, _, trusted_used) = ledger.used_bytes();
        assert_eq!(trusted_used.get(&1).copied(), Some(30));
        assert!(global <= 200);
    }

    fn profile() -> DeviceProfile {
        DeviceProfile {
            key: ProfileKey {
                gpu: 1,
                api: "vulkan".into(),
                format: "argb8888".into(),
                sync: "implicit".into(),
            },
            profile_version: 3,
            evidence_digest: "sha256:abc".into(),
            validated_at_ns: 100,
            submit_reserve_ns: 2_000_000,
            verified_cost_bound_ns: 4_000_000,
            target_ns: 16_000_000,
            max_queue_depth: 8,
        }
    }

    #[test]
    fn device_profile_admission_uses_verified_bound_and_ignores_claimed_cost() {
        let mut table = DeviceProfileTable::new();
        let base = profile();
        let key = base.key.clone();
        table.insert(base.clone());
        let admission = table
            .admit(&key, 9_000_000, 0, Some(1_000_000))
            .expect("ready before latest start");
        assert_eq!(admission.latest_start_ns, 10_000_000);
        assert!(table.admit(&key, 10_000_000, 0, Some(1_000_000)).is_ok());
        assert_eq!(
            table.admit(&key, 12_000_000, 0, Some(1_000_000)),
            Err(AdmissionError::DeadlineMissed)
        );
        assert_eq!(
            table.admit(&key, 1, 8, None),
            Err(AdmissionError::QueueFull)
        );

        let uptime_ns = 20_000_000_000;
        let immediate = table
            .admit_submission(&key, uptime_ns, None, 0, Some(1_000_000))
            .expect("immediate frame uses a target-relative clock, not process uptime");
        assert_eq!(immediate.latest_start_ns, 10_000_000);
        assert!(
            table
                .admit_submission(&key, uptime_ns, Some(uptime_ns + 7_000_000), 0, None)
                .is_ok(),
            "ready 9ms into the 16ms target period is before latest start"
        );
        assert_eq!(
            table.admit_submission(&key, uptime_ns, Some(uptime_ns + 4_000_000), 0, None),
            Err(AdmissionError::DeadlineMissed),
            "ready 12ms into the 16ms target period is past latest start"
        );
        assert_eq!(
            table.admit_submission(&key, uptime_ns, Some(uptime_ns), 0, None),
            Err(AdmissionError::DeadlineMissed),
            "a target already in the past is a deadline miss"
        );

        let missing = ProfileKey {
            gpu: 2,
            ..key.clone()
        };
        assert_eq!(
            table.admit(&missing, 0, 0, None),
            Err(AdmissionError::MissingProfile)
        );

        let mut no_version = base.clone();
        no_version.profile_version = 0;
        let mut one = DeviceProfileTable::new();
        one.insert(no_version);
        assert_eq!(
            one.admit(&key, 0, 0, None),
            Err(AdmissionError::MissingProfileVersion)
        );

        let mut no_evidence = base.clone();
        no_evidence.evidence_digest.clear();
        let mut one = DeviceProfileTable::new();
        one.insert(no_evidence);
        assert_eq!(
            one.admit(&key, 0, 0, None),
            Err(AdmissionError::MissingEvidence)
        );

        let mut no_reserve = base.clone();
        no_reserve.submit_reserve_ns = 0;
        let mut one = DeviceProfileTable::new();
        one.insert(no_reserve);
        assert_eq!(
            one.admit(&key, 0, 0, None),
            Err(AdmissionError::MissingReserve)
        );

        let mut no_bound = base.clone();
        no_bound.verified_cost_bound_ns = 0;
        let mut one = DeviceProfileTable::new();
        one.insert(no_bound);
        assert_eq!(
            one.admit(&key, 0, 0, None),
            Err(AdmissionError::MissingCostBound)
        );

        let mut task = TaskRecord::new(5, 0);
        let transition = task
            .advance(TaskStage::Ready, 5, None)
            .expect("explicit skipped stage");
        assert_eq!(transition.skipped, vec![TaskStage::Planned]);
        task.advance(TaskStage::Flipped, 8, None).expect("flipped");
        assert_eq!(
            task.advance(TaskStage::Displayed, 9, None),
            Err(Reason::Invalid)
        );
        task.advance(TaskStage::Displayed, 9, Some("presented".into()))
            .expect("terminal needs reason");
        assert_eq!(
            task.advance(TaskStage::Planned, 10, None),
            Err(Reason::Conflict)
        );

        let mut failed = TaskRecord::new(6, 0);
        assert_eq!(
            failed.advance(TaskStage::Failed, 1, None),
            Err(Reason::Invalid)
        );
        assert!(failed
            .advance(TaskStage::Failed, 1, Some("device lost".into()))
            .is_ok());
    }

    fn batch(id: u64, member: Member, latest_start: u64) -> FrameBatch {
        FrameBatch {
            batch_id: id,
            member,
            gpu: 1,
            output: 10,
            frame: id,
            topology: 1,
            revision: id,
            ready_ns: 0,
            latest_start_ns: latest_start,
            trusted: false,
        }
    }

    #[test]
    fn arbitration_rotates_longest_wait_and_reserves_trusted_window() {
        let a = Member { seat: 1, domain: 1 };
        let b = Member { seat: 1, domain: 2 };
        let mut arbiter = FrameArbiter::new();
        arbiter.begin_round([a, b]);
        let batches = vec![batch(1, a, 10_000), batch(2, b, 12_000)];
        arbiter.set_now(0);
        let first = arbiter.arbitrate(&batches).expect("first dispatch");
        assert_eq!(first.member, a);
        assert_eq!(arbiter.in_flight(1), Some(1));
        assert_eq!(arbiter.arbitrate(&batches), None, "scope has one in-flight");
        arbiter.finish(1, 1);
        let second = arbiter.arbitrate(&batches).expect("second dispatch");
        assert_eq!(second.member, b);
        arbiter.finish(1, 2);
        let third = arbiter.arbitrate(&batches).expect("round robin back to a");
        assert_eq!(third.member, a);
        arbiter.finish(1, 3);

        let mut trusted = batch(3, a, 20_000);
        trusted.trusted = true;
        let mut long_waiting_b = batch(4, b, 30_000);
        long_waiting_b.frame = 4;
        let mut fresh = FrameArbiter::new();
        fresh.begin_round([a, b]);
        fresh.set_now(5);
        let chosen = fresh
            .arbitrate(&[trusted.clone(), long_waiting_b.clone()])
            .expect("trusted candidate");
        assert!(chosen.trusted);
        fresh.finish(1, 6);
        let next = fresh.arbitrate(&[long_waiting_b]).expect("ordinary next");
        assert!(!next.trusted);
        fresh.finish(1, 7);

        let mut expired = batch(5, a, 12_000);
        expired.ready_ns = 0;
        let mut late = FrameArbiter::new();
        late.begin_round([a, b]);
        late.set_now(13_000);
        assert_eq!(late.arbitrate(&[expired]), None, "expired frame is dropped");
        let allowed = batch(6, b, 16_000);
        assert_eq!(late.arbitrate(&[allowed]).map(|b| b.batch_id), Some(6));

        let mut round = FrameArbiter::new();
        round.begin_round([a]);
        let joined_late = Member { seat: 2, domain: 3 };
        let joined = vec![batch(7, a, 100), batch(8, joined_late, 100)];
        round.set_now(1);
        assert_eq!(round.arbitrate(&joined).map(|b| b.member), Some(a));
        round.finish(1, 2);
        round.begin_round([a, joined_late]);
        assert_eq!(
            round.arbitrate(&joined).map(|b| b.member),
            Some(joined_late)
        );

        let mut tie = FrameArbiter::new();
        tie.begin_round([a, b]);
        tie.set_now(1);
        let earlier_deadline = batch(9, a, 5_000);
        let later_deadline = batch(10, a, 10_000);
        assert_eq!(
            tie.arbitrate(&[later_deadline, earlier_deadline])
                .map(|b| b.batch_id),
            Some(9),
            "within one domain the earliest latest-start is dispatched first"
        );
    }

    #[test]
    fn revocation_barrier_blocks_old_generation_and_late_results() {
        let mut queue = DeviceQueue::new();
        let before = queue.admit(1, 1, 1, 1).expect("admitted before barrier");
        let barrier = queue.revoke(1, 1, 1);
        assert!(before.seq < barrier);
        assert_eq!(queue.barrier_seq(1), Some(barrier));
        assert_eq!(
            queue.admit(1, 1, 1, 1),
            Err(AdmissionRejection::BarrierClosed)
        );
        assert_eq!(queue.complete(before.seq), Completion::SettledOldDebt);
        assert_eq!(queue.late_flip(before.seq), Completion::SettledOldDebt);
        assert!(!queue.input_open(1));

        let old_route = PresentedRoute {
            domain: 1,
            output: 10,
            revision: 1,
            authority_generation: queue.authority_generation(),
            gpu_generation: 1,
            expected_gpu_generation: 1,
            worker_generation: 1,
            expected_worker_generation: 1,
            host_binding_generation: 2,
            expected_binding_generation: 2,
            full_frame: true,
            actually_presented: true,
            route_matches: true,
        };
        assert!(!queue.present(old_route));
        assert_eq!(queue.admit(1, 1, 1, 2).map(|t| t.worker_generation), Ok(2));
        let new_route = PresentedRoute {
            worker_generation: 2,
            expected_worker_generation: 2,
            revision: 1,
            ..old_route
        };
        assert!(queue.present(new_route));
        assert!(queue.input_open(1));
        queue.restart_authority();
        assert!(!queue.input_open(1));
        assert_eq!(queue.complete(before.seq), Completion::Rejected);
        assert!(!queue.recovery_settle(before.seq));
        let fresh = queue.admit(1, 1, 2, 2).expect("new authority admits");
        assert_eq!(queue.complete(fresh.seq), Completion::Applied);
    }

    #[test]
    fn read_tickets_settle_independently_and_unknown_reader_quarantines() {
        let mut ledger = BufferLedger::new();
        ledger.register_buffer(100, 1, 1, 1, 5).expect("buffer");
        let gpu = ledger
            .add_reader((100, ReaderKind::RenderGpu, None, 1, 1, 1, true))
            .expect("gpu ticket");
        let copy = ledger
            .add_reader((100, ReaderKind::Copy, None, 1, 1, 1, true))
            .expect("copy ticket");
        let scan_a = ledger
            .add_reader((100, ReaderKind::Scanout, Some(10), 1, 1, 1, true))
            .expect("scanout a");
        let scan_b = ledger
            .add_reader((100, ReaderKind::Scanout, Some(20), 1, 1, 1, true))
            .expect("scanout b");
        let capture = ledger
            .add_reader((100, ReaderKind::Capture, None, 1, 1, 1, true))
            .expect("capture");
        let thumbnail = ledger
            .add_reader((100, ReaderKind::Thumbnail, None, 1, 1, 1, true))
            .expect("thumbnail");
        assert_eq!(
            ledger.add_reader((100, ReaderKind::Thumbnail, None, 1, 1, 1, false)),
            Err(ReadError::NotAuthorized)
        );
        assert_eq!(
            ledger.add_reader((100, ReaderKind::Remote, None, 2, 1, 1, true)),
            Err(ReadError::NotAuthorized)
        );
        assert!(!ledger.reusable(100));
        assert_eq!(
            ledger.settle_ticket(gpu, TicketEvent::CopyDone, 1, false),
            Err(ReadError::Conflict)
        );
        ledger
            .settle_ticket(gpu, TicketEvent::GpuDone, 1, false)
            .expect("gpu done");
        assert!(!ledger.reusable(100));
        ledger
            .settle_ticket(copy, TicketEvent::CopyDone, 1, false)
            .expect("copy done");
        assert_eq!(ledger.flip_output(10, 1), vec![scan_a]);
        assert_eq!(ledger.ticket(scan_b).and_then(|t| t.settle_event), None);
        assert!(ledger.remove_output(20, false, 1).is_empty());
        assert_eq!(ledger.remove_output(20, true, 1), vec![scan_b]);
        assert_eq!(
            ledger.settle_ticket(capture, TicketEvent::ReaderDone, 2, false),
            Err(ReadError::StaleGeneration)
        );
        ledger
            .settle_ticket(capture, TicketEvent::ReaderDone, 1, false)
            .expect("capture done");
        assert!(!ledger.reusable(100));
        ledger
            .settle_ticket(thumbnail, TicketEvent::ReaderDone, 1, false)
            .expect("thumbnail done");
        assert!(ledger.reusable(100));

        ledger.register_buffer(101, 1, 1, 1, 1).expect("buffer 2");
        let _pending = ledger
            .add_reader((101, ReaderKind::RenderGpu, None, 1, 1, 1, true))
            .expect("pending reader");
        ledger.report_unknown_reader(101).expect("unknown reader");
        assert!(!ledger.reusable(101));
        ledger.prove_quarantine(101).expect("proof");
        assert!(ledger.reusable(101));

        ledger.register_buffer(102, 1, 1, 1, 1).expect("source");
        ledger.register_buffer(103, 1, 2, 1, 1).expect("target");
        let source_copy = ledger
            .add_reader((102, ReaderKind::Copy, None, 1, 1, 1, true))
            .expect("source copy");
        let source_sample = ledger
            .add_reader((102, ReaderKind::RenderGpu, None, 1, 1, 1, true))
            .expect("source sample");
        let _target_write = ledger
            .add_reader((103, ReaderKind::RenderGpu, None, 1, 2, 1, true))
            .expect("target write");
        ledger
            .settle_ticket(source_copy, TicketEvent::CopyDone, 1, false)
            .expect("copy settled");
        assert!(!ledger.reusable(102), "sampling ticket still reads source");
        assert_eq!(
            ledger.ticket(source_sample).and_then(|t| t.settle_event),
            None
        );
    }

    #[test]
    fn buffer_reimport_preserves_old_tickets_and_rejects_stale_or_quarantined() {
        let mut ledger = BufferLedger::new();
        ledger.register_buffer(200, 1, 1, 1, 5).expect("buffer");
        let old = ledger
            .add_reader((200, ReaderKind::RenderGpu, None, 1, 1, 1, true))
            .expect("old ticket");
        ledger
            .reimport(200, 2, true, 5, true, true)
            .expect("reimport current state");
        assert_eq!(ledger.ticket(old).map(|t| t.worker_generation), Some(1));
        ledger
            .settle_ticket(old, TicketEvent::GpuDone, 1, false)
            .expect("old debt settles on old generation");
        let fresh = ledger
            .add_reader((200, ReaderKind::RenderGpu, None, 1, 1, 2, true))
            .expect("new generation ticket");
        assert_eq!(
            ledger.settle_ticket(fresh, TicketEvent::GpuDone, 1, false),
            Err(ReadError::StaleGeneration)
        );
        assert_eq!(
            ledger.add_reader((200, ReaderKind::RenderGpu, None, 1, 1, 1, true)),
            Err(ReadError::StaleGeneration)
        );
        assert_eq!(
            ledger.reimport(200, 2, true, 5, true, true),
            Err(ReadError::StaleGeneration)
        );
        assert_eq!(
            ledger.reimport(200, 3, false, 5, true, true),
            Err(ReadError::Invalid)
        );
        assert_eq!(
            ledger.reimport(200, 3, true, 6, true, true),
            Err(ReadError::Conflict)
        );
        assert_eq!(
            ledger.reimport(200, 3, true, 5, false, true),
            Err(ReadError::Unavailable)
        );
        assert!(!ledger.candidate_valid(200, 1, 5, true, true, true));
        assert!(ledger.candidate_valid(200, 2, 5, true, true, true));
        ledger.report_unknown_reader(200).expect("quarantine");
        assert_eq!(
            ledger.reimport(200, 3, true, 5, true, true),
            Err(ReadError::Quarantined)
        );
        ledger.prove_quarantine(200).expect("proven");
        assert_eq!(
            ledger.reimport(200, 3, true, 5, true, true),
            Err(ReadError::Quarantined)
        );
        assert!(!ledger.candidate_valid(200, 2, 5, true, true, true));
    }

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn base_node(id: u64) -> EffectNode {
        EffectNode {
            id,
            domain: 1,
            output: 10,
            frame: 1,
            allowed_region: rect(0, 0, 50, 50),
            writes_temp: None,
            samples: vec![EffectSample {
                source: SampleSource::Background,
                region: rect(0, 0, 50, 50),
            }],
            degraded: false,
            declared_degradation: None,
        }
    }

    #[test]
    fn effect_graph_rejects_unsafe_nodes_and_declared_degradation() {
        let target = EffectTarget {
            domain: 1,
            output: 10,
            frame: 1,
            trusted: false,
        };
        let allowed = rect(0, 0, 100, 100);
        let mut first = base_node(1);
        first.writes_temp = Some((10, rect(0, 0, 25, 25)));
        let mut second = base_node(2);
        second.samples = vec![
            EffectSample {
                source: SampleSource::Temp {
                    id: 10,
                    domain: 1,
                    output: 10,
                    frame: 1,
                },
                region: rect(0, 0, 20, 20),
            },
            EffectSample {
                source: SampleSource::History { authorized: true },
                region: rect(20, 20, 10, 10),
            },
        ];
        second.degraded = true;
        second.declared_degradation = Some("bilinear".into());
        let validation = validate_effect_graph(target, allowed, &[first.clone(), second.clone()])
            .expect("valid graph");
        assert_eq!(validation.degraded.as_deref(), Some("bilinear"));

        let mut out_of_range = first.clone();
        out_of_range.allowed_region = rect(0, 0, 120, 50);
        assert_eq!(
            validate_effect_graph(target, allowed, &[out_of_range]),
            Err(EffectError::OutOfRange)
        );
        let mut outside_sample = first.clone();
        outside_sample.samples[0].region = rect(60, 60, 10, 10);
        assert_eq!(
            validate_effect_graph(target, allowed, &[outside_sample]),
            Err(EffectError::OutOfRange)
        );
        let mut cross_domain = first.clone();
        cross_domain.domain = 2;
        assert_eq!(
            validate_effect_graph(target, allowed, &[cross_domain]),
            Err(EffectError::OutOfScope)
        );
        let mut external = first.clone();
        external.samples = vec![EffectSample {
            source: SampleSource::ExternalImage,
            region: rect(0, 0, 10, 10),
        }];
        assert_eq!(
            validate_effect_graph(target, allowed, &[external]),
            Err(EffectError::OutOfScope)
        );
        let mut history = first.clone();
        history.samples = vec![EffectSample {
            source: SampleSource::History { authorized: false },
            region: rect(0, 0, 10, 10),
        }];
        assert_eq!(
            validate_effect_graph(target, allowed, &[history.clone()]),
            Err(EffectError::UnauthorizedHistory)
        );
        assert_eq!(
            validate_effect_graph(
                EffectTarget {
                    trusted: true,
                    ..target
                },
                allowed,
                &[history]
            ),
            Err(EffectError::UnauthorizedHistory)
        );
        let mut shader = first.clone();
        shader.samples = vec![EffectSample {
            source: SampleSource::UserShader,
            region: rect(0, 0, 10, 10),
        }];
        assert_eq!(
            validate_effect_graph(target, allowed, &[shader]),
            Err(EffectError::ForbiddenCode)
        );
        let mut binary = first.clone();
        binary.samples = vec![EffectSample {
            source: SampleSource::ExternalBinary,
            region: rect(0, 0, 10, 10),
        }];
        assert_eq!(
            validate_effect_graph(target, allowed, &[binary]),
            Err(EffectError::ForbiddenCode)
        );
        let mut undeclared = first.clone();
        undeclared.degraded = true;
        assert_eq!(
            validate_effect_graph(target, allowed, &[undeclared]),
            Err(EffectError::UndeclaredDegradation)
        );
        let uninitialized = base_node(3);
        let mut reader = base_node(4);
        reader.samples = vec![EffectSample {
            source: SampleSource::Temp {
                id: 99,
                domain: 1,
                output: 10,
                frame: 1,
            },
            region: rect(0, 0, 10, 10),
        }];
        let _ = uninitialized;
        assert_eq!(
            validate_effect_graph(target, allowed, &[reader]),
            Err(EffectError::UninitializedTemp)
        );
        let mut cycle_a = base_node(5);
        cycle_a.writes_temp = Some((20, rect(0, 0, 20, 20)));
        cycle_a.samples = vec![EffectSample {
            source: SampleSource::Temp {
                id: 21,
                domain: 1,
                output: 10,
                frame: 1,
            },
            region: rect(0, 0, 10, 10),
        }];
        let mut cycle_b = base_node(6);
        cycle_b.writes_temp = Some((21, rect(0, 0, 20, 20)));
        cycle_b.samples = vec![EffectSample {
            source: SampleSource::Temp {
                id: 20,
                domain: 1,
                output: 10,
                frame: 1,
            },
            region: rect(0, 0, 10, 10),
        }];
        assert_eq!(
            validate_effect_graph(target, allowed, &[cycle_a, cycle_b]),
            Err(EffectError::Cycle)
        );

        let mut execution =
            EffectExecution::new(target, allowed, vec![first.clone(), second.clone()])
                .expect("execution graph");
        assert_eq!(execution.complete_node(2), EffectOutcome::Applied);
        assert!(execution.candidates().contains(&2));
        execution.revoke();
        assert_eq!(
            execution.complete_node(1),
            EffectOutcome::SettledOldTicketOnly
        );
        assert!(!execution.candidates().contains(&1));
        assert!(execution.candidates().contains(&2));
    }

    fn direct_conditions() -> PathConditions {
        PathConditions {
            fullscreen: true,
            format_modifier_ok: true,
            transform_ok: true,
            color_ok: true,
            occluded: false,
            trusted_overlay: false,
            pixel_effects: false,
            import_sync_ok: true,
            cross_gpu: false,
            copy_tickets_valid: true,
            protected_producer: false,
            protected_plane_safe: false,
            locked_screen: false,
            old_ordinary_visible: false,
        }
    }

    #[test]
    fn path_selection_and_kms_fallback_avoid_blind_retry() {
        assert_eq!(
            choose_path(direct_conditions()),
            Ok(PresentationPath::DirectScanout)
        );
        let mut occluded = direct_conditions();
        occluded.occluded = true;
        assert_eq!(choose_path(occluded), Ok(PresentationPath::PlaneOverlay));
        let mut effects = direct_conditions();
        effects.pixel_effects = true;
        assert_eq!(choose_path(effects), Ok(PresentationPath::FullComposition));
        let mut format = direct_conditions();
        format.format_modifier_ok = false;
        assert_eq!(choose_path(format), Ok(PresentationPath::FullComposition));
        let mut trusted_overlay = direct_conditions();
        trusted_overlay.trusted_overlay = true;
        assert_eq!(
            choose_path(trusted_overlay),
            Ok(PresentationPath::FullComposition)
        );
        let mut cross_gpu = direct_conditions();
        cross_gpu.cross_gpu = true;
        cross_gpu.import_sync_ok = false;
        cross_gpu.copy_tickets_valid = false;
        assert_eq!(choose_path(cross_gpu), Err(Reason::Unavailable));
        let mut copy_valid = direct_conditions();
        copy_valid.cross_gpu = true;
        copy_valid.import_sync_ok = false;
        assert_eq!(
            choose_path(copy_valid),
            Ok(PresentationPath::FullComposition)
        );
        let mut protected = direct_conditions();
        protected.protected_producer = true;
        protected.protected_plane_safe = false;
        assert_eq!(choose_path(protected), Err(Reason::Unavailable));
        let mut protected_safe = direct_conditions();
        protected_safe.protected_producer = true;
        protected_safe.protected_plane_safe = true;
        assert_eq!(
            choose_path(protected_safe),
            Ok(PresentationPath::DirectScanout)
        );
        let mut locked = direct_conditions();
        locked.locked_screen = true;
        locked.old_ordinary_visible = true;
        assert_eq!(choose_path(locked), Err(Reason::Conflict));

        let mut gate = PresentationGate::new();
        assert_eq!(
            gate.attempt(PresentationPath::DirectScanout, KmsResult::TestOnlySuccess),
            GateOutcome::Presented {
                path: PresentationPath::DirectScanout
            }
        );
        assert_eq!(
            gate.attempt(
                PresentationPath::DirectScanout,
                KmsResult::FailedBeforeCommit
            ),
            GateOutcome::FellBack {
                path: PresentationPath::FullComposition
            }
        );
        let mut uncertain = PresentationGate::new();
        let outcome = uncertain.attempt(
            PresentationPath::DirectScanout,
            KmsResult::UnknownAfterSubmit,
        );
        assert_eq!(
            outcome,
            GateOutcome::Quarantined {
                release_blocked: true
            }
        );
        assert!(!outcome.retry_allowed());
        assert!(!outcome.release_allowed());
        assert_eq!(
            uncertain.attempt(PresentationPath::DirectScanout, KmsResult::CommitSuccess),
            GateOutcome::Quarantined {
                release_blocked: true
            }
        );
        assert_eq!(
            uncertain.attempts(),
            1,
            "no blind retry after unknown result"
        );
        assert!(uncertain.quarantined());
    }

    #[test]
    fn diagnostic_log_bounds_ordinary_samples_and_keeps_safety_records() {
        let mut log = DiagnosticLog::new(3);
        assert!(log.push(DiagnosticSample::empty(SampleKind::Frame, 1)));
        assert!(log.push(DiagnosticSample::empty(SampleKind::Admission, 2)));
        assert!(log.push(DiagnosticSample::empty(SampleKind::Dispatch, 3)));
        assert!(log.push(DiagnosticSample::empty(SampleKind::Revocation, 4)));
        assert_eq!(log.entries().len(), 3);
        assert_eq!(log.gaps().len(), 1);
        assert_eq!(log.gaps()[0].dropped_kind, SampleKind::Frame);
        assert!(log.push(DiagnosticSample::empty(SampleKind::Commit, 5)));
        assert!(log.push(DiagnosticSample::empty(SampleKind::LastRead, 6)));
        assert_eq!(log.safety_retained(SampleKind::Revocation), 1);
        assert_eq!(log.safety_retained(SampleKind::Commit), 1);
        assert_eq!(log.safety_retained(SampleKind::LastRead), 1);
        assert!(!log.push(DiagnosticSample::empty(SampleKind::Frame, 7)));
        assert_eq!(log.gaps().len(), 4);
        assert_eq!(log.entries().len(), 3);

        let sample = DiagnosticSample::empty(SampleKind::Frame, 42);
        assert_eq!(sample.failure_stage_label(), "unknown");
        assert_eq!(sample.path_label(), "unknown");
        let value = serde_json::to_value(&sample).expect("serializable diagnostics");
        assert_eq!(value["device_generation"], "unknown");
        assert_eq!(value["revision"], "unknown");
        let mut known = DiagnosticSample::empty(SampleKind::Commit, 43);
        known.device_generation = Evidence::Known(7);
        known.reserved_ns = Evidence::Known(2_000_000);
        known.actual_ns = Evidence::Known(1_500_000);
        known.readers = vec![ReaderSettlement {
            reader: "gpu".into(),
            settled: true,
        }];
        let value = serde_json::to_value(&known).expect("known diagnostics");
        assert_eq!(value["device_generation"], 7);
        assert_eq!(value["reserved_ns"], 2_000_000);
        assert_eq!(value["readers"][0]["settled"], true);
    }
}
