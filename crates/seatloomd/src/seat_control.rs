//! C-36 system C-R2 user endpoint: current seat control view and Host
//! private keyboard channel.
//!
//! `seatloomd` is the authority for the seat input route, keymap version,
//! system reserved combinations and the Host input channel. The endpoint
//! authenticates the kernel peer against the current Host record, serves the
//! read-only `GetCurrentSeatControlView` snapshot and creates the single
//! `AF_UNIX` `SOCK_SEQPACKET` channel pair for `OpenHostInputChannel`.
//! `libseatloom` is only the Host's client and never an authority.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::socket::{
    getsockopt, recvmsg, sendmsg, setsockopt, shutdown, socketpair, sockopt, AddressFamily,
    ControlMessage, ControlMessageOwned, MsgFlags, Shutdown, SockFlag, SockType,
};
use nix::time::{clock_gettime, ClockId};
use seatloom_core::lifecycle::SeatState as LifecycleSeatState;
use seatloom_core::Engine;
use seatloom_domain_host::{
    ControlChannel, ControlPeer, DomainHostService, HostGeneration, HostScope, LaunchError,
};
use seatloom_protocol::cr2::{
    decode_strict, encode_u128, hex_bytes, normalize_combinations, BindAckPacket, BindPacket,
    ChannelPacket, Context, Cr2ErrorCode, Cr2ReplyEnvelope, GetCurrentSeatControlViewRequest,
    HostInputChannelDescriptor, KeyCombination, KeyEventPacket, NegotiateRequest, NegotiateResult,
    OpenHostInputChannelRequest, OpenHostInputChannelResult, Ref, ReserveRequestIdRequest,
    ReserveRequestIdResult, SeatControlView, CHANNEL_VERSION, CONTROL_MAJOR, CONTROL_MINOR,
    KIND_DOMAIN, KIND_HOST_GENERATION, KIND_HOST_INSTANCE, KIND_INPUT_ROUTE_GENERATION,
    KIND_KEYMAP_VERSION, KIND_LOGIN, KIND_RESERVED_SET_GENERATION, KIND_SEAT, MAX_CHANNEL_PACKET,
    OPERATION_KEY_EVENT,
};
use serde_json::Value;

use crate::domain::SharedDomainHosts;
use crate::proc::verify_process_instance;
use crate::server::ControlShared;

const MAX_USER_FRAME: usize = 64 * 1024;
const REQUEST_ID_TTL: Duration = Duration::from_secs(30);
// C-R2-L retains a terminal receipt for ten minutes; a replay inside that
// window returns the stored result without a descriptor.
const RECEIPT_TTL: Duration = Duration::from_secs(600);
const MAX_OUTSTANDING_REQUESTS: usize = 64;

#[cfg(test)]
mod test_hooks {
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Mutex;

    pub(super) struct Gate {
        entered: Sender<()>,
        release: Receiver<()>,
    }

    pub(super) static OPEN_COMMIT: Mutex<Option<Gate>> = Mutex::new(None);
    pub(super) static VIEW_SNAPSHOT: Mutex<Option<Gate>> = Mutex::new(None);
    pub(super) static SERIAL: Mutex<()> = Mutex::new(());

    pub(super) fn install(slot: &'static Mutex<Option<Gate>>) -> (Receiver<()>, Sender<()>) {
        let (entered_tx, entered_rx) = channel();
        let (release_tx, release_rx) = channel();
        *slot.lock().expect("gate slot") = Some(Gate {
            entered: entered_tx,
            release: release_rx,
        });
        (entered_rx, release_tx)
    }

    pub(super) fn wait(slot: &'static Mutex<Option<Gate>>) {
        let gate = slot.lock().expect("gate slot").take();
        if let Some(gate) = gate {
            let _ = gate.entered.send(());
            let _ = gate.release.recv();
        }
    }
}

/// Published view state and open Host channels, shared by the daemon handle,
/// the input delivery path and every C-R2 user connection.
#[derive(Clone)]
pub struct SeatControlHandle {
    inner: Arc<SeatControlInner>,
}

struct SeatControlInner {
    state: Mutex<SeatControlState>,
}

struct SeatControlState {
    authority_generation: u64,
    seats: HashMap<u64, SeatState>,
    channels: HashMap<String, ChannelEntry>,
    issued_channel_ids: HashSet<String>,
}

struct SeatState {
    keymap_version: u64,
    reserved_set_generation: u64,
    combinations: Vec<KeyCombination>,
    revision: u64,
    last_fingerprint: Option<Fingerprint>,
}

impl SeatState {
    fn new() -> Self {
        Self {
            keymap_version: 1,
            reserved_set_generation: 1,
            combinations: Vec::new(),
            revision: 0,
            last_fingerprint: None,
        }
    }

    fn refresh(&mut self, fingerprint: Fingerprint) -> u64 {
        if self.last_fingerprint.as_ref() != Some(&fingerprint) {
            self.revision = self.revision.saturating_add(1);
            self.last_fingerprint = Some(fingerprint);
        }
        self.revision
    }
}

/// All binding generations plus reserved content that a revision covers.
#[derive(Clone, PartialEq, Eq)]
struct Fingerprint {
    seat_generation: u32,
    route_generation: u32,
    keymap_version: u64,
    reserved_set_generation: u64,
    combinations: Vec<KeyCombination>,
}

struct ChannelEntry {
    binding: ChannelBinding,
    fd: Arc<OwnedFd>,
    open: bool,
    next_sequence: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct ChannelBinding {
    login: Ref,
    domain: Ref,
    host_instance: Ref,
    host_generation: Ref,
    seat: Ref,
    input_route_generation: Ref,
    keymap_version: Ref,
    reserved_set_generation: Ref,
    seat_id: u64,
    domain_id: u64,
    host_pid: u32,
    host_start_time: u64,
    host_uid: u32,
}

#[derive(Clone)]
struct HostAccess {
    domain: u64,
    host_generation: HostGeneration,
    instance_generation: u64,
    scope: HostScope,
    domain_authority_generation: u32,
    host_process: (u32, u64, u32),
}

#[derive(Clone, Copy)]
struct BindingSnapshot {
    seat_id: u64,
    seat_generation: u32,
    route_generation: u32,
}

struct EngineSnapshot {
    lifecycle_state: LifecycleSeatState,
    login_authorized: bool,
    seat_id: u64,
    seat_generation: u32,
    route_generation: u32,
    ordinary_route_ready: bool,
}

impl EngineSnapshot {
    fn binding(&self) -> BindingSnapshot {
        BindingSnapshot {
            seat_id: self.seat_id,
            seat_generation: self.seat_generation,
            route_generation: self.route_generation,
        }
    }
}

#[derive(Clone, Copy)]
struct ConnPeer {
    pid: u32,
    start_time: u64,
    uid: u32,
}

impl ConnPeer {
    fn control_peer(self) -> ControlPeer {
        ControlPeer {
            channel: ControlChannel::Host,
            pid: self.pid,
            start_time: self.start_time,
            uid: self.uid,
        }
    }
}

struct RequestRecord {
    issued: Instant,
    used: Option<UsedRequest>,
}

struct UsedRequest {
    params: Value,
    reply: Cr2ReplyEnvelope,
    used_at: Instant,
}

struct UserConnection {
    peer: Option<ConnPeer>,
    negotiated: bool,
    requests: HashMap<String, RequestRecord>,
}

impl RequestRecord {
    fn expired(&self, now: Instant) -> bool {
        match &self.used {
            Some(used) => now.saturating_duration_since(used.used_at) > RECEIPT_TTL,
            None => now.saturating_duration_since(self.issued) > REQUEST_ID_TTL,
        }
    }
}

enum OpenLedger {
    Fresh,
    Replay(Cr2ReplyEnvelope),
}

impl UserConnection {
    fn prune_expired_requests(&mut self, now: Instant) {
        self.requests.retain(|_, record| !record.expired(now));
    }

    fn reserve_request_id(&mut self, now: Instant) -> Result<String, Cr2ErrorCode> {
        self.prune_expired_requests(now);
        if self.requests.len() >= MAX_OUTSTANDING_REQUESTS {
            return Err(Cr2ErrorCode::ResourceLimit);
        }
        let request_id = fresh_request_id();
        self.requests.insert(
            request_id.clone(),
            RequestRecord {
                issued: now,
                used: None,
            },
        );
        Ok(request_id)
    }
}

fn open_ledger_decision(
    connection: &mut UserConnection,
    request_id: &str,
    raw_request: &Value,
    now: Instant,
) -> Result<OpenLedger, Cr2ReplyEnvelope> {
    let Some(record) = connection.requests.get(request_id) else {
        return Err(Cr2ReplyEnvelope::error(Cr2ErrorCode::RequestExpired));
    };
    if record.expired(now) {
        connection.requests.remove(request_id);
        return Err(Cr2ReplyEnvelope::error(Cr2ErrorCode::RequestExpired));
    }
    if let Some(used) = &record.used {
        if used.params == *raw_request {
            // Same parameters replay the historical receipt; a descriptor
            // is never re-issued for an already consumed request ID.
            return Ok(OpenLedger::Replay(used.reply.clone()));
        }
        return Err(Cr2ReplyEnvelope::error(Cr2ErrorCode::Conflict));
    }
    Ok(OpenLedger::Fresh)
}

impl SeatControlHandle {
    /// New authority handle with a fresh, non-reused authority generation.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SeatControlInner {
                state: Mutex::new(SeatControlState {
                    authority_generation: fresh_u64(),
                    seats: HashMap::new(),
                    channels: HashMap::new(),
                    issued_channel_ids: HashSet::new(),
                }),
            }),
        }
    }

    /// The endpoint's C-R2 `authority_generation`; unique per daemon
    /// authority instance so revisions are not reused across a restart.
    pub fn authority_generation(&self) -> u64 {
        self.inner
            .state
            .lock()
            .expect("seat control lock")
            .authority_generation
    }

    /// Publish a new current keymap version for the seat. Old channels bound
    /// to the previous version close immediately and wait for a new handshake.
    pub fn publish_keymap_version(
        &self,
        seat_id: u64,
        keymap_version: u64,
    ) -> Result<(), Cr2ErrorCode> {
        if seat_id == 0 || keymap_version == 0 {
            return Err(Cr2ErrorCode::InvalidArgument);
        }
        let mut state = self.inner.state.lock().expect("seat control lock");
        state
            .seats
            .entry(seat_id)
            .or_insert_with(SeatState::new)
            .keymap_version = keymap_version;
        close_seat_channels(&mut state, seat_id);
        Ok(())
    }

    /// Publish a new system reserved-set generation and its complete
    /// replacement combination set for the seat.
    pub fn publish_reserved_set(
        &self,
        seat_id: u64,
        reserved_set_generation: u64,
        combinations: Vec<Vec<u32>>,
    ) -> Result<(), Cr2ErrorCode> {
        if seat_id == 0 || reserved_set_generation == 0 {
            return Err(Cr2ErrorCode::InvalidArgument);
        }
        let normalized = normalize_combinations(combinations)?;
        let mut state = self.inner.state.lock().expect("seat control lock");
        let seat = state.seats.entry(seat_id).or_insert_with(SeatState::new);
        seat.reserved_set_generation = reserved_set_generation;
        seat.combinations = normalized;
        close_seat_channels(&mut state, seat_id);
        Ok(())
    }

    /// True while one channel with this ID remains open on the system end.
    pub fn is_channel_open(&self, channel_id: &str) -> bool {
        let state = self.inner.state.lock().expect("seat control lock");
        state
            .channels
            .get(channel_id)
            .is_some_and(|entry| entry.open)
    }

    /// Number of live channel entries, including ones still awaiting their
    /// Host `bind_ack`.
    pub fn channel_count(&self) -> usize {
        let state = self.inner.state.lock().expect("seat control lock");
        state.channels.len()
    }

    /// Current revision for one seat without touching the view wiring.
    pub fn revision(&self, seat_id: u64) -> u64 {
        let state = self.inner.state.lock().expect("seat control lock");
        state.seats.get(&seat_id).map_or(0, |seat| seat.revision)
    }

    /// Close every channel bound to an old host generation of `domain`.
    pub(crate) fn retain_host_generation(&self, domain: u64, generation: HostGeneration) {
        let keep = host_generation_ref(domain, generation);
        let mut state = self.inner.state.lock().expect("seat control lock");
        let ids: Vec<String> = state
            .channels
            .iter()
            .filter(|(_, entry)| {
                entry.binding.domain_id == domain && entry.binding.host_generation != keep
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            close_channel_locked(&mut state, &id);
        }
    }

    /// Close every channel of a domain whose Host is retiring.
    pub(crate) fn close_domain(&self, domain: u64) {
        let mut state = self.inner.state.lock().expect("seat control lock");
        let ids: Vec<String> = state
            .channels
            .iter()
            .filter(|(_, entry)| entry.binding.domain_id == domain)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            close_channel_locked(&mut state, &id);
        }
    }

    /// Close channels whose Host control lane reached EOF.
    pub(crate) fn close_host_process(&self, pid: u32, start_time: u64, uid: u32) {
        let mut state = self.inner.state.lock().expect("seat control lock");
        let ids: Vec<String> = state
            .channels
            .iter()
            .filter(|(_, entry)| {
                entry.binding.host_pid == pid
                    && entry.binding.host_start_time == start_time
                    && entry.binding.host_uid == uid
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            close_channel_locked(&mut state, &id);
        }
    }

    /// Close all channels when the daemon stops.
    pub(crate) fn close_all(&self) {
        let mut state = self.inner.state.lock().expect("seat control lock");
        let ids: Vec<String> = state.channels.keys().cloned().collect();
        for id in ids {
            close_channel_locked(&mut state, &id);
        }
    }

    fn view_for(
        &self,
        context: Context,
        seat: Ref,
        access: &HostAccess,
        snapshot: &EngineSnapshot,
    ) -> SeatControlView {
        let seat_id = snapshot.seat_id;
        let mut state = self.inner.state.lock().expect("seat control lock");
        let (keymap_version, reserved_set_generation, combinations, revision) = {
            let seat_state = state.seats.entry(seat_id).or_insert_with(SeatState::new);
            let fingerprint = Fingerprint {
                seat_generation: snapshot.seat_generation,
                route_generation: snapshot.route_generation,
                keymap_version: seat_state.keymap_version,
                reserved_set_generation: seat_state.reserved_set_generation,
                combinations: seat_state.combinations.clone(),
            };
            let revision = seat_state.refresh(fingerprint);
            (
                seat_state.keymap_version,
                seat_state.reserved_set_generation,
                seat_state.combinations.clone(),
                revision,
            )
        };
        let _ = access;
        reconcile_seat_channels(
            &mut state,
            snapshot.binding(),
            keymap_version,
            reserved_set_generation,
        );
        SeatControlView {
            context,
            seat,
            input_route_generation: route_ref(seat_id, snapshot.route_generation),
            keymap_version: keymap_ref(seat_id, keymap_version),
            reserved_set_generation: reserved_ref(seat_id, reserved_set_generation),
            combinations,
            revision,
        }
    }

    /// Deliver one routed ordinary keyboard event to the single open channel
    /// of the matching current binding. Any channel whose binding generation
    /// no longer matches is closed first and receives nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_key_event(
        &self,
        engine: &Arc<Mutex<Engine>>,
        domain_hosts: &SharedDomainHosts,
        seat_id: u64,
        domain: u64,
        route_generation: u32,
        keycode: u32,
        pressed: bool,
        time_monotonic_ns: u64,
    ) {
        // Keep the Engine, Host ledger and seat state in one order so the
        // routed generation and channel binding are observed together.
        let Ok(engine_guard) = engine.lock() else {
            return;
        };
        let Ok(hosts) = domain_hosts.lock() else {
            return;
        };
        let Some(record) = hosts.current_host(domain) else {
            drop(hosts);
            drop(engine_guard);
            self.close_domain(domain);
            return;
        };
        let Some(process) = record.process else {
            return;
        };
        let binding_snapshot = BindingSnapshot {
            seat_id: engine_guard.seat_id(),
            seat_generation: engine_guard.system().lifecycle().seat_generation(),
            route_generation: engine_guard.system().route_generation(),
        };
        if binding_snapshot.seat_id != seat_id {
            return;
        }
        let access = HostAccess {
            domain,
            host_generation: record.generation,
            instance_generation: record.instance_generation,
            scope: record.scope,
            domain_authority_generation: hosts.authority_view(domain).authority_generation,
            host_process: (process.pid, process.start_time, process.uid),
        };
        let context = build_context(
            &access,
            binding_snapshot.seat_id,
            binding_snapshot.seat_generation,
        );
        let mut state = self.inner.state.lock().expect("seat control lock");
        let (keymap_version, reserved_set_generation) = {
            let seat_state = state
                .seats
                .entry(binding_snapshot.seat_id)
                .or_insert_with(SeatState::new);
            let fingerprint = Fingerprint {
                seat_generation: binding_snapshot.seat_generation,
                route_generation: binding_snapshot.route_generation,
                keymap_version: seat_state.keymap_version,
                reserved_set_generation: seat_state.reserved_set_generation,
                combinations: seat_state.combinations.clone(),
            };
            seat_state.refresh(fingerprint);
            (
                seat_state.keymap_version,
                seat_state.reserved_set_generation,
            )
        };
        reconcile_seat_channels(
            &mut state,
            binding_snapshot,
            keymap_version,
            reserved_set_generation,
        );
        let current = build_channel_binding(
            &access,
            &context,
            binding_snapshot,
            keymap_version,
            reserved_set_generation,
        );
        let _ = deliver_key_to_channel(
            &mut state,
            &current,
            binding_snapshot,
            route_generation,
            keycode,
            pressed,
            time_monotonic_ns,
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyDeliveryOutcome {
    Delivered { channel_id: String, sequence: u64 },
    DroppedStaleGeneration,
    DroppedNoOpenChannel,
    ClosedOnSendFailure,
}

#[allow(clippy::too_many_arguments)]
fn deliver_key_to_channel(
    state: &mut SeatControlState,
    current: &ChannelBinding,
    snapshot: BindingSnapshot,
    event_route_generation: u32,
    keycode: u32,
    pressed: bool,
    time_monotonic_ns: u64,
) -> KeyDeliveryOutcome {
    let (keymap_version, reserved_set_generation) = {
        let seat_state = state
            .seats
            .entry(snapshot.seat_id)
            .or_insert_with(SeatState::new);
        let fingerprint = Fingerprint {
            seat_generation: snapshot.seat_generation,
            route_generation: snapshot.route_generation,
            keymap_version: seat_state.keymap_version,
            reserved_set_generation: seat_state.reserved_set_generation,
            combinations: seat_state.combinations.clone(),
        };
        seat_state.refresh(fingerprint);
        (
            seat_state.keymap_version,
            seat_state.reserved_set_generation,
        )
    };
    reconcile_seat_channels(state, snapshot, keymap_version, reserved_set_generation);
    close_domain_mismatched_channels(state, current.domain_id, current);
    // Events carrying an old generation after a route/seat change are
    // dropped; ordinary input stays closed until the new-gen handshake.
    if event_route_generation != snapshot.route_generation {
        return KeyDeliveryOutcome::DroppedStaleGeneration;
    }
    let Some((channel_id, next_sequence)) = state
        .channels
        .iter()
        .find(|(_, entry)| entry.binding == *current && entry.open)
        .map(|(id, entry)| (id.clone(), entry.next_sequence))
    else {
        return KeyDeliveryOutcome::DroppedNoOpenChannel;
    };
    let Some(entry) = state.channels.get_mut(&channel_id) else {
        return KeyDeliveryOutcome::DroppedNoOpenChannel;
    };
    let event = ChannelPacket::KeyEvent(KeyEventPacket {
        version: CHANNEL_VERSION,
        operation: OPERATION_KEY_EVENT.to_string(),
        channel_id: channel_id.clone(),
        seat: current.seat.clone(),
        input_route_generation: current.input_route_generation.clone(),
        keymap_version: current.keymap_version.clone(),
        reserved_set_generation: current.reserved_set_generation.clone(),
        sequence: entry.next_sequence,
        keycode,
        state: if pressed {
            "pressed".to_string()
        } else {
            "released".to_string()
        },
        time_monotonic_ns,
    });
    let sent = send_channel_packet(entry.fd.as_raw_fd(), &event).is_ok();
    if !sent || entry.next_sequence == u64::MAX {
        close_channel_locked(state, &channel_id);
        KeyDeliveryOutcome::ClosedOnSendFailure
    } else {
        entry.next_sequence += 1;
        KeyDeliveryOutcome::Delivered {
            channel_id,
            sequence: next_sequence,
        }
    }
}

impl Default for SeatControlHandle {
    fn default() -> Self {
        Self::new()
    }
}

fn close_channel_locked(state: &mut SeatControlState, channel_id: &str) {
    if let Some(entry) = state.channels.remove(channel_id) {
        let _ = shutdown(entry.fd.as_raw_fd(), Shutdown::Both);
    }
}

fn close_seat_channels(state: &mut SeatControlState, seat_id: u64) {
    let ids: Vec<String> = state
        .channels
        .iter()
        .filter(|(_, entry)| entry.binding.seat_id == seat_id)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        close_channel_locked(state, &id);
    }
}

/// Close every channel whose seat-binding generation no longer matches the
/// current snapshot. Channels of other Domains on the same Seat stay open as
/// long as the shared seat/route/keymap/reserved generations still match.
fn reconcile_seat_channels(
    state: &mut SeatControlState,
    snapshot: BindingSnapshot,
    keymap_version: u64,
    reserved_set_generation: u64,
) {
    let seat_ref = Ref::opaque(
        KIND_SEAT,
        u128::from(snapshot.seat_id),
        u128::from(snapshot.seat_generation),
    );
    let route = route_ref(snapshot.seat_id, snapshot.route_generation);
    let keymap = keymap_ref(snapshot.seat_id, keymap_version);
    let reserved = reserved_ref(snapshot.seat_id, reserved_set_generation);
    let ids: Vec<String> = state
        .channels
        .iter()
        .filter(|(_, entry)| {
            entry.binding.seat_id == snapshot.seat_id
                && (entry.binding.seat != seat_ref
                    || entry.binding.input_route_generation != route
                    || entry.binding.keymap_version != keymap
                    || entry.binding.reserved_set_generation != reserved)
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        close_channel_locked(state, &id);
    }
}

fn close_domain_seat_channels(state: &mut SeatControlState, seat_id: u64, domain: u64) {
    let ids: Vec<String> = state
        .channels
        .iter()
        .filter(|(_, entry)| entry.binding.seat_id == seat_id && entry.binding.domain_id == domain)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        close_channel_locked(state, &id);
    }
}

fn close_domain_mismatched_channels(
    state: &mut SeatControlState,
    domain: u64,
    current: &ChannelBinding,
) {
    let ids: Vec<String> = state
        .channels
        .iter()
        .filter(|(_, entry)| entry.binding.domain_id == domain && &entry.binding != current)
        .map(|(id, _)| id.clone())
        .collect();
    for id in ids {
        close_channel_locked(state, &id);
    }
}

fn fresh_u64() -> u64 {
    loop {
        let value = rand::random::<u64>();
        if value != 0 {
            return value;
        }
    }
}

fn fresh_channel_id(state: &mut SeatControlState) -> String {
    loop {
        let mut bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
        if bytes == [0u8; 16] {
            continue;
        }
        let id = hex_bytes(&bytes);
        if state.issued_channel_ids.insert(id.clone()) {
            return id;
        }
    }
}

pub(crate) fn monotonic_ns() -> u64 {
    match clock_gettime(ClockId::CLOCK_MONOTONIC) {
        Ok(now) => u64::try_from(now.tv_sec())
            .ok()
            .and_then(|sec| sec.checked_mul(1_000_000_000))
            .and_then(|sec| sec.checked_add(u64::try_from(now.tv_nsec()).unwrap_or(0)))
            .unwrap_or(0),
        Err(_) => 0,
    }
}

fn host_instance_ref(domain: u64, instance_generation: u64) -> Ref {
    Ref::opaque(
        KIND_HOST_INSTANCE,
        u128::from(domain),
        u128::from(instance_generation),
    )
}

fn host_generation_ref(domain: u64, generation: HostGeneration) -> Ref {
    Ref::opaque_with_generation(
        KIND_HOST_GENERATION,
        u128::from(domain),
        &hex_bytes(&generation.as_bytes()),
    )
}

fn route_ref(seat_id: u64, route_generation: u32) -> Ref {
    Ref::opaque(
        KIND_INPUT_ROUTE_GENERATION,
        u128::from(seat_id),
        u128::from(route_generation),
    )
}

fn keymap_ref(seat_id: u64, keymap_version: u64) -> Ref {
    Ref::opaque(
        KIND_KEYMAP_VERSION,
        u128::from(seat_id),
        u128::from(keymap_version),
    )
}

fn reserved_ref(seat_id: u64, reserved_set_generation: u64) -> Ref {
    Ref::opaque(
        KIND_RESERVED_SET_GENERATION,
        u128::from(seat_id),
        u128::from(reserved_set_generation),
    )
}

fn build_context(access: &HostAccess, seat_id: u64, seat_generation: u32) -> Context {
    let domain_generation = if access.domain_authority_generation == 0 {
        1
    } else {
        access.domain_authority_generation
    };
    Context {
        login: Ref::opaque(
            KIND_LOGIN,
            u128::from(access.scope.login_instance),
            u128::from(access.scope.login_generation),
        ),
        domain: Ref::opaque(
            KIND_DOMAIN,
            u128::from(access.scope.domain),
            u128::from(domain_generation),
        ),
        seat: Ref::opaque(KIND_SEAT, u128::from(seat_id), u128::from(seat_generation)),
        attachment_generation: encode_u128(u128::from(access.instance_generation)),
        scope: None,
    }
}

fn build_channel_binding(
    access: &HostAccess,
    context: &Context,
    snapshot: BindingSnapshot,
    keymap_version: u64,
    reserved_set_generation: u64,
) -> ChannelBinding {
    ChannelBinding {
        login: context.login.clone(),
        domain: context.domain.clone(),
        host_instance: host_instance_ref(access.domain, access.instance_generation),
        host_generation: host_generation_ref(access.domain, access.host_generation),
        seat: context.seat.clone(),
        input_route_generation: route_ref(snapshot.seat_id, snapshot.route_generation),
        keymap_version: keymap_ref(snapshot.seat_id, keymap_version),
        reserved_set_generation: reserved_ref(snapshot.seat_id, reserved_set_generation),
        seat_id: snapshot.seat_id,
        domain_id: access.domain,
        host_pid: access.host_process.0,
        host_start_time: access.host_process.1,
        host_uid: access.host_process.2,
    }
}

fn map_launch_error(error: LaunchError) -> Cr2ErrorCode {
    match error {
        LaunchError::Unauthenticated => Cr2ErrorCode::Unauthenticated,
        LaunchError::NotReady => Cr2ErrorCode::NotReady,
        LaunchError::NotAuthorized => Cr2ErrorCode::NotAuthorized,
        LaunchError::NotAvailable => Cr2ErrorCode::NotAvailable,
        LaunchError::AuthorityUnavailable => Cr2ErrorCode::AuthorityUnavailable,
        LaunchError::StaleGeneration => Cr2ErrorCode::StaleGeneration,
        LaunchError::Invalid => Cr2ErrorCode::InvalidArgument,
        LaunchError::Conflict => Cr2ErrorCode::Conflict,
        LaunchError::Expired => Cr2ErrorCode::Expired,
        LaunchError::RecoveryExhausted => Cr2ErrorCode::AuthorityUnavailable,
    }
}

fn host_access_from_guard(
    guard: &DomainHostService,
    control_peer: ControlPeer,
    host_process: (u32, u64, u32),
) -> Result<HostAccess, Cr2ErrorCode> {
    let (domain, _) = guard
        .host_for_peer(control_peer)
        .ok_or(Cr2ErrorCode::Unauthenticated)?;
    let binding = guard
        .host_binding(control_peer, domain)
        .map_err(map_launch_error)?;
    Ok(HostAccess {
        domain,
        host_generation: binding.host_generation,
        instance_generation: binding.instance_generation,
        scope: binding.scope,
        domain_authority_generation: guard.authority_view(domain).authority_generation,
        host_process,
    })
}

fn resolve_host(
    domain_hosts: &SharedDomainHosts,
    peer: ConnPeer,
) -> Result<HostAccess, Cr2ErrorCode> {
    let guard = domain_hosts
        .lock()
        .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    host_access_from_guard(
        &guard,
        peer.control_peer(),
        (peer.pid, peer.start_time, peer.uid),
    )
}

fn engine_snapshot_from(guard: &Engine, scope: &HostScope) -> EngineSnapshot {
    let system = guard.system();
    EngineSnapshot {
        lifecycle_state: system.lifecycle().state(),
        login_authorized: guard.login_is_authorized(scope.login_instance, scope.domain),
        seat_id: guard.seat_id(),
        seat_generation: system.lifecycle().seat_generation(),
        route_generation: system.route_generation(),
        ordinary_route_ready: !system.is_normal_input_sealed()
            && system.active_route_producer().is_some(),
    }
}

fn validate_seat_binding(
    access: &HostAccess,
    snapshot: &EngineSnapshot,
    seat: &Ref,
) -> Result<(), Cr2ErrorCode> {
    if matches!(
        snapshot.lifecycle_state,
        LifecycleSeatState::Paused | LifecycleSeatState::Quarantined
    ) {
        return Err(Cr2ErrorCode::AuthorityUnavailable);
    }
    let Some(target_seat) = seat.numeric_id() else {
        return Err(Cr2ErrorCode::InvalidArgument);
    };
    if target_seat != u128::from(access.scope.seat) || access.scope.seat != snapshot.seat_id {
        return Err(Cr2ErrorCode::NotAvailable);
    }
    let Some(requested_generation) = seat.numeric_generation() else {
        return Err(Cr2ErrorCode::InvalidArgument);
    };
    if requested_generation != u128::from(snapshot.seat_generation) {
        return Err(Cr2ErrorCode::StaleGeneration);
    }
    if !snapshot.login_authorized {
        return Err(Cr2ErrorCode::NotAuthorized);
    }
    Ok(())
}

fn get_current_seat_control_view(
    shared: &ControlShared,
    peer: ConnPeer,
    seat: &Ref,
) -> Result<SeatControlView, Cr2ErrorCode> {
    let engine = shared
        .engine
        .lock()
        .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    let hosts = shared
        .domain_hosts
        .lock()
        .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    let access = host_access_from_guard(
        &hosts,
        peer.control_peer(),
        (peer.pid, peer.start_time, peer.uid),
    )?;
    let snapshot = engine_snapshot_from(&engine, &access.scope);
    validate_seat_binding(&access, &snapshot, seat)?;
    if !snapshot.ordinary_route_ready {
        return Err(Cr2ErrorCode::NotReady);
    }
    #[cfg(test)]
    test_hooks::wait(&test_hooks::VIEW_SNAPSHOT);
    let context = build_context(&access, snapshot.seat_id, snapshot.seat_generation);
    Ok(shared
        .seat_control
        .view_for(context, seat.clone(), &access, &snapshot))
}

fn context_mismatch(requested: &Context, current: &Context) -> Option<Cr2ErrorCode> {
    if requested.login.kind != current.login.kind
        || requested.login.id != current.login.id
        || requested.domain.kind != current.domain.kind
        || requested.domain.id != current.domain.id
        || requested.seat.kind != current.seat.kind
        || requested.seat.id != current.seat.id
    {
        return Some(Cr2ErrorCode::NotAuthorized);
    }
    if requested != current {
        return Some(Cr2ErrorCode::StaleGeneration);
    }
    None
}

fn open_host_input_channel(
    shared: &ControlShared,
    connection: &mut UserConnection,
    peer: ConnPeer,
    raw_request: &Value,
    request: OpenHostInputChannelRequest,
) -> (Cr2ReplyEnvelope, Option<OwnedFd>) {
    // Step 2: authenticate the peer against the current Host record.
    if let Err(code) = resolve_host(&shared.domain_hosts, peer) {
        return (Cr2ReplyEnvelope::error(code), None);
    }
    // Step 3: request ID ledger (issued / expired / replay / conflict).
    let request_id = request.meta.request_id.clone();
    let now = Instant::now();
    match open_ledger_decision(connection, &request_id, raw_request, now) {
        Ok(OpenLedger::Fresh) => {}
        Ok(OpenLedger::Replay(reply)) => return (reply, None),
        Err(reply) => return (reply, None),
    }

    let outcome = prepare_channel(shared, peer, &request);
    let used_at = Instant::now();
    let reply = match outcome {
        Ok((result, host_fd)) => {
            if let Some(record) = connection.requests.get_mut(&request_id) {
                record.used = Some(UsedRequest {
                    params: raw_request.clone(),
                    reply: Cr2ReplyEnvelope::ok(&result),
                    used_at,
                });
            }
            return (Cr2ReplyEnvelope::ok(&result), Some(host_fd));
        }
        Err(code) => Cr2ReplyEnvelope::error(code),
    };
    if let Some(record) = connection.requests.get_mut(&request_id) {
        record.used = Some(UsedRequest {
            params: raw_request.clone(),
            reply: reply.clone(),
            used_at,
        });
    }
    (reply, None)
}

fn prepare_channel(
    shared: &ControlShared,
    peer: ConnPeer,
    request: &OpenHostInputChannelRequest,
) -> Result<(OpenHostInputChannelResult, OwnedFd), Cr2ErrorCode> {
    let engine = shared
        .engine
        .lock()
        .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    let hosts = shared
        .domain_hosts
        .lock()
        .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    let access = host_access_from_guard(
        &hosts,
        peer.control_peer(),
        (peer.pid, peer.start_time, peer.uid),
    )?;
    let snapshot = engine_snapshot_from(&engine, &access.scope);
    // One critical section spans snapshot validation, revision check and
    // channel installation, so a concurrent generation publish either wins
    // before this commit or closes the newly installed channel afterwards.
    let mut state = shared
        .seat_control
        .inner
        .state
        .lock()
        .expect("seat control lock");
    if request.meta.authority_generation != state.authority_generation {
        return Err(Cr2ErrorCode::StaleGeneration);
    }
    validate_seat_binding(&access, &snapshot, &request.seat)?;
    let current_context = build_context(&access, snapshot.seat_id, snapshot.seat_generation);
    if let Some(code) = context_mismatch(&request.meta.context, &current_context) {
        return Err(code);
    }
    if !snapshot.ordinary_route_ready {
        return Err(Cr2ErrorCode::NotReady);
    }

    let (keymap_version, reserved_set_generation, revision) = {
        let seat_state = state
            .seats
            .entry(snapshot.seat_id)
            .or_insert_with(SeatState::new);
        let fingerprint = Fingerprint {
            seat_generation: snapshot.seat_generation,
            route_generation: snapshot.route_generation,
            keymap_version: seat_state.keymap_version,
            reserved_set_generation: seat_state.reserved_set_generation,
            combinations: seat_state.combinations.clone(),
        };
        let revision = seat_state.refresh(fingerprint);
        (
            seat_state.keymap_version,
            seat_state.reserved_set_generation,
            revision,
        )
    };
    if request.meta.expected_revision != revision {
        return Err(Cr2ErrorCode::StaleRevision);
    }
    #[cfg(test)]
    test_hooks::wait(&test_hooks::OPEN_COMMIT);
    let binding = build_channel_binding(
        &access,
        &current_context,
        snapshot.binding(),
        keymap_version,
        reserved_set_generation,
    );
    let (system_end, host_end) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    setsockopt(&system_end, sockopt::PassCred, &true)
        .map_err(|_| Cr2ErrorCode::AuthorityUnavailable)?;
    let channel_id = fresh_channel_id(&mut state);
    // One live channel per (seat, Domain); a re-open replaces the old one.
    close_domain_seat_channels(&mut state, snapshot.seat_id, access.domain);
    let system_end = Arc::new(system_end);
    state.channels.insert(
        channel_id.clone(),
        ChannelEntry {
            binding: binding.clone(),
            fd: system_end.clone(),
            open: false,
            next_sequence: 1,
        },
    );
    let bind_packet = ChannelPacket::Bind(BindPacket {
        version: CHANNEL_VERSION,
        operation: "bind".to_string(),
        channel_id: channel_id.clone(),
        login: binding.login.clone(),
        domain: binding.domain.clone(),
        host_instance: binding.host_instance.clone(),
        host_generation: binding.host_generation.clone(),
        seat: binding.seat.clone(),
        input_route_generation: binding.input_route_generation.clone(),
        keymap_version: binding.keymap_version.clone(),
        reserved_set_generation: binding.reserved_set_generation.clone(),
        first_sequence: 1,
    });
    if send_channel_packet(system_end.as_raw_fd(), &bind_packet).is_err() {
        close_channel_locked(&mut state, &channel_id);
        return Err(Cr2ErrorCode::AuthorityUnavailable);
    }
    let shared_for_thread = shared.clone();
    let channel_for_thread = channel_id.clone();
    let binding_for_thread = binding.clone();
    let system_for_thread = system_end.clone();
    let host_process = (peer.pid, peer.start_time, peer.uid);
    let spawned = thread::Builder::new()
        .name("seatloomd-host-input-channel".to_string())
        .spawn(move || {
            channel_ack_loop(
                shared_for_thread,
                channel_for_thread,
                binding_for_thread,
                system_for_thread,
                host_process,
            )
        });
    if spawned.is_err() {
        close_channel_locked(&mut state, &channel_id);
        return Err(Cr2ErrorCode::AuthorityUnavailable);
    }

    let result = OpenHostInputChannelResult {
        channel_id: channel_id.clone(),
        host_instance: binding.host_instance.clone(),
        host_generation: binding.host_generation.clone(),
        seat: binding.seat.clone(),
        input_route_generation: binding.input_route_generation.clone(),
        keymap_version: binding.keymap_version.clone(),
        reserved_set_generation: binding.reserved_set_generation.clone(),
        first_sequence: 1,
        descriptor: HostInputChannelDescriptor::for_channel(
            &channel_id,
            &binding.seat,
            &binding.host_generation,
            &binding.input_route_generation,
        ),
    };
    Ok((result, host_end))
}

fn channel_ack_loop(
    shared: ControlShared,
    channel_id: String,
    binding: ChannelBinding,
    system_end: Arc<OwnedFd>,
    host_process: (u32, u64, u32),
) {
    let (pid, start_time, uid) = host_process;
    let packet = match recv_channel_message(system_end.as_raw_fd()) {
        Ok(Some((body, credentials))) => {
            if !credentials.iter().any(|(cred_pid, cred_uid)| {
                *cred_pid == pid
                    && *cred_uid == uid
                    && verify_process_instance(pid, start_time, uid)
            }) {
                shared.seat_control.close_channel(&channel_id);
                return;
            }
            match ChannelPacket::decode(&body) {
                Ok(packet) => packet,
                Err(_) => {
                    shared.seat_control.close_channel(&channel_id);
                    return;
                }
            }
        }
        _ => {
            shared.seat_control.close_channel(&channel_id);
            return;
        }
    };
    let ChannelPacket::BindAck(ack) = packet else {
        shared.seat_control.close_channel(&channel_id);
        return;
    };
    if !bind_ack_matches(&ack, &channel_id, &binding) {
        shared.seat_control.close_channel(&channel_id);
        return;
    }
    if ack.result != "accepted" {
        shared.seat_control.close_channel(&channel_id);
        return;
    }
    if !open_after_bind_ack(&shared, &channel_id, &binding, host_process) {
        shared.seat_control.close_channel(&channel_id);
        return;
    }
    // The Host must not send anything after bind_ack; EOF or any further
    // packet closes the channel.
    match recv_channel_message(system_end.as_raw_fd()) {
        Ok(Some(_)) | Ok(None) | Err(_) => {
            shared.seat_control.close_channel(&channel_id);
        }
    }
}

fn open_after_bind_ack(
    shared: &ControlShared,
    channel_id: &str,
    binding: &ChannelBinding,
    host_process: (u32, u64, u32),
) -> bool {
    let (pid, start_time, uid) = host_process;
    let Ok(engine) = shared.engine.lock() else {
        return false;
    };
    let Ok(hosts) = shared.domain_hosts.lock() else {
        return false;
    };
    let peer = ControlPeer {
        channel: ControlChannel::Host,
        pid,
        start_time,
        uid,
    };
    let Ok(current_access) = host_access_from_guard(&hosts, peer, host_process) else {
        return false;
    };
    let current_snapshot = engine_snapshot_from(&engine, &current_access.scope);
    if !current_snapshot.login_authorized
        || !current_snapshot.ordinary_route_ready
        || matches!(
            current_snapshot.lifecycle_state,
            LifecycleSeatState::Paused | LifecycleSeatState::Quarantined
        )
    {
        return false;
    }
    let current_context = build_context(
        &current_access,
        current_snapshot.seat_id,
        current_snapshot.seat_generation,
    );
    let mut state = shared
        .seat_control
        .inner
        .state
        .lock()
        .expect("seat control lock");
    let (keymap_version, reserved_set_generation) = {
        let seat_state = state
            .seats
            .entry(current_snapshot.seat_id)
            .or_insert_with(SeatState::new);
        let fingerprint = Fingerprint {
            seat_generation: current_snapshot.seat_generation,
            route_generation: current_snapshot.route_generation,
            keymap_version: seat_state.keymap_version,
            reserved_set_generation: seat_state.reserved_set_generation,
            combinations: seat_state.combinations.clone(),
        };
        seat_state.refresh(fingerprint);
        (
            seat_state.keymap_version,
            seat_state.reserved_set_generation,
        )
    };
    let current = build_channel_binding(
        &current_access,
        &current_context,
        current_snapshot.binding(),
        keymap_version,
        reserved_set_generation,
    );
    reconcile_seat_channels(
        &mut state,
        current_snapshot.binding(),
        keymap_version,
        reserved_set_generation,
    );
    match state.channels.get_mut(channel_id) {
        Some(entry) if entry.binding == *binding && *binding == current => {
            entry.open = true;
            entry.next_sequence = 1;
            true
        }
        _ => false,
    }
}

fn bind_ack_matches(ack: &BindAckPacket, channel_id: &str, binding: &ChannelBinding) -> bool {
    ack.channel_id == channel_id
        && ack.host_instance == binding.host_instance
        && ack.host_generation == binding.host_generation
        && ack.input_route_generation == binding.input_route_generation
}

impl SeatControlHandle {
    fn close_channel(&self, channel_id: &str) {
        let mut state = self.inner.state.lock().expect("seat control lock");
        close_channel_locked(&mut state, channel_id);
    }
}

fn send_channel_packet(fd: RawFd, packet: &ChannelPacket) -> io::Result<()> {
    let bytes = packet
        .encode()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let iov = [io::IoSlice::new(&bytes)];
    loop {
        // Never block the input path or revocation on a paused Host reader;
        // backpressure fails the channel and the Host must reopen it.
        match sendmsg::<()>(
            fd,
            &iov,
            &[],
            MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
            None,
        ) {
            Ok(sent) if sent == bytes.len() => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short channel packet send",
                ))
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(errno) => return Err(io::Error::from_raw_os_error(errno as i32)),
        }
    }
}

type ChannelFrame = (Vec<u8>, Vec<(u32, u32)>);

fn recv_channel_message(fd: RawFd) -> io::Result<Option<ChannelFrame>> {
    let mut buffer = vec![0u8; MAX_CHANNEL_PACKET + 1];
    let (bytes, flags, credentials) = {
        let mut iov = [io::IoSliceMut::new(&mut buffer)];
        let mut cmsg_buf = nix::cmsg_space!([RawFd; 2], nix::libc::ucred);
        let message = loop {
            match recvmsg::<()>(
                fd,
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::MSG_CMSG_CLOEXEC,
            ) {
                Ok(message) => break message,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(errno) => return Err(io::Error::from_raw_os_error(errno as i32)),
            }
        };
        let bytes = message.bytes;
        let flags = message.flags;
        let mut credentials = Vec::new();
        for cmsg in message
            .cmsgs()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?
        {
            match cmsg {
                ControlMessageOwned::ScmCredentials(cred) => {
                    credentials.push((cred.pid() as u32, cred.uid()));
                }
                ControlMessageOwned::ScmRights(fds) => {
                    for raw in fds {
                        // SAFETY: received descriptors are owned and closed here.
                        let _ = unsafe { OwnedFd::from_raw_fd(raw) };
                    }
                }
                _ => {}
            }
        }
        (bytes, flags, credentials)
    };
    if bytes == 0 {
        return Ok(None);
    }
    if flags.contains(MsgFlags::MSG_TRUNC) || bytes > MAX_CHANNEL_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "channel packet exceeds limit",
        ));
    }
    let chunk = buffer[..bytes.min(buffer.len())].to_vec();
    Ok(Some((chunk, credentials)))
}

impl SeatControlHandle {
    fn reconcile_snapshot(&self, seat_id: u64, seat_generation: u32, route_generation: u32) {
        let mut state = self.inner.state.lock().expect("seat control lock");
        let (keymap_version, reserved_set_generation) = match state.seats.get(&seat_id) {
            Some(seat) => (seat.keymap_version, seat.reserved_set_generation),
            None => (1, 1),
        };
        reconcile_seat_channels(
            &mut state,
            BindingSnapshot {
                seat_id,
                seat_generation,
                route_generation,
            },
            keymap_version,
            reserved_set_generation,
        );
    }

    fn has_channels(&self) -> bool {
        !self
            .inner
            .state
            .lock()
            .expect("seat control lock")
            .channels
            .is_empty()
    }
}

/// Close channels whose seat, route, keymap or reserved-set generation no
/// longer matches the live Engine snapshot. Route generation lives in the
/// Engine, so this watcher is what makes a route change reach the Host even
/// when no further input event is routed.
pub(crate) fn monitor_channels(
    engine: Arc<Mutex<Engine>>,
    seat_control: SeatControlHandle,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        if seat_control.has_channels() {
            if let Ok(guard) = engine.lock() {
                let seat_id = guard.seat_id();
                let seat_generation = guard.system().lifecycle().seat_generation();
                let route_generation = guard.system().route_generation();
                seat_control.reconcile_snapshot(seat_id, seat_generation, route_generation);
                drop(guard);
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Accept loop for the system C-R2 user endpoint.
pub(crate) fn accept_user_control(
    listener: UnixListener,
    shared: ControlShared,
    shutdown: Arc<AtomicBool>,
) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let shared = shared.clone();
                let _ = thread::Builder::new()
                    .name("seatloomd-user-control".to_string())
                    .spawn(move || user_control_connection(stream, shared));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
}

fn user_control_connection(stream: UnixStream, shared: ControlShared) {
    let peer = getsockopt(&stream, sockopt::PeerCredentials)
        .ok()
        .and_then(|credentials| {
            let pid = u32::try_from(credentials.pid()).ok()?;
            let uid = credentials.uid();
            let start_time = crate::proc::process_start_time(pid)?;
            if !verify_process_instance(pid, start_time, uid) {
                return None;
            }
            Some(ConnPeer {
                pid,
                start_time,
                uid,
            })
        });
    if setsockopt(&stream, sockopt::PassCred, &true).is_err() {
        return;
    }
    let mut connection = UserConnection {
        peer,
        negotiated: false,
        requests: HashMap::new(),
    };
    loop {
        let frame = match recv_user_frame(&stream) {
            Ok(Some(frame)) => frame,
            Ok(None) => return,
            Err(()) => return,
        };
        let credentials_ok = connection.peer.is_some_and(|peer| {
            !frame.credentials.is_empty()
                && frame
                    .credentials
                    .iter()
                    .all(|(pid, uid)| *pid == peer.pid && *uid == peer.uid)
        });
        let (reply, fd) = handle_user_frame(&shared, &mut connection, &frame.body, credentials_ok);
        if write_user_reply(&stream, &reply, fd.as_ref()).is_err() {
            return;
        }
    }
}

struct ReceivedFrame {
    body: Vec<u8>,
    credentials: Vec<(u32, u32)>,
}

fn recv_user_frame(stream: &UnixStream) -> Result<Option<ReceivedFrame>, ()> {
    let raw = stream.as_raw_fd();
    let mut data: Vec<u8> = Vec::new();
    let mut credentials: Vec<(u32, u32)> = Vec::new();
    loop {
        let total = if data.len() >= 4 {
            let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
            if len > MAX_USER_FRAME {
                return Err(());
            }
            let total = 4 + len;
            if data.len() == total {
                return Ok(Some(ReceivedFrame {
                    body: data[4..].to_vec(),
                    credentials,
                }));
            }
            if data.len() > total {
                return Err(());
            }
            Some(total)
        } else {
            None
        };
        let remaining = total.unwrap_or(4) - data.len();
        let mut buffer = [0u8; 4096];
        let chunk_len = remaining.min(buffer.len());
        let (bytes, flags, chunk_credentials, fds) = {
            let mut iov = [io::IoSliceMut::new(&mut buffer[..chunk_len])];
            let mut cmsg_buf = nix::cmsg_space!([RawFd; 4], nix::libc::ucred);
            let message = loop {
                match recvmsg::<()>(
                    raw,
                    &mut iov,
                    Some(&mut cmsg_buf),
                    MsgFlags::MSG_CMSG_CLOEXEC,
                ) {
                    Ok(message) => break message,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => return Err(()),
                }
            };
            let bytes = message.bytes;
            let flags = message.flags;
            let mut chunk_credentials = Vec::new();
            let mut fds = Vec::new();
            for cmsg in message.cmsgs().map_err(|_| ())? {
                match cmsg {
                    ControlMessageOwned::ScmCredentials(cred) => {
                        if let Ok(pid) = u32::try_from(cred.pid()) {
                            chunk_credentials.push((pid, cred.uid()));
                        }
                    }
                    ControlMessageOwned::ScmRights(list) => {
                        for raw_fd in list {
                            // SAFETY: received descriptors are owned and dropped.
                            fds.push(unsafe { OwnedFd::from_raw_fd(raw_fd) });
                        }
                    }
                    _ => {}
                }
            }
            (bytes, flags, chunk_credentials, fds)
        };
        // Request frames never carry descriptors.
        drop(fds);
        if bytes == 0 {
            if data.is_empty() {
                return Ok(None);
            }
            return Err(());
        }
        if flags.contains(MsgFlags::MSG_TRUNC) || flags.contains(MsgFlags::MSG_CTRUNC) {
            return Err(());
        }
        let chunk = buffer[..bytes.min(buffer.len())].to_vec();
        credentials.extend(chunk_credentials);
        data.extend_from_slice(&chunk);
    }
}

fn write_user_reply(
    stream: &UnixStream,
    reply: &Cr2ReplyEnvelope,
    fd: Option<&OwnedFd>,
) -> io::Result<()> {
    let body = serde_json::to_vec(reply)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if body.len() > MAX_USER_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "C-R2 reply too large",
        ));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    let mut sent = 0;
    while sent < frame.len() {
        let iov = [io::IoSlice::new(&frame[sent..])];
        let fd_array = fd.map(|fd| [fd.as_raw_fd()]);
        let cmsg = fd_array
            .as_ref()
            .filter(|_| sent == 0)
            .map(|fds| ControlMessage::ScmRights(fds));
        let cmsgs: &[ControlMessage] = match &cmsg {
            Some(message) => std::slice::from_ref(message),
            None => &[],
        };
        match sendmsg::<()>(
            stream.as_raw_fd(),
            &iov,
            cmsgs,
            MsgFlags::MSG_NOSIGNAL,
            None,
        ) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "C-R2 reply send returned zero",
                ))
            }
            Ok(n) => sent += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(errno) => return Err(io::Error::from_raw_os_error(errno as i32)),
        }
    }
    Ok(())
}

fn handle_user_frame(
    shared: &ControlShared,
    connection: &mut UserConnection,
    body: &[u8],
    credentials_ok: bool,
) -> (Cr2ReplyEnvelope, Option<OwnedFd>) {
    // Step 1: strict shape and protocol checks, independent of auth.
    let raw: Value = match decode_strict(body) {
        Ok(value) => value,
        Err(_) => return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None),
    };
    let Some(object) = raw.as_object() else {
        return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None);
    };
    let Some(op) = object.get("op").and_then(Value::as_str) else {
        return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None);
    };
    if op == "negotiate" {
        let Ok(request) = decode_strict::<NegotiateRequest>(body) else {
            return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None);
        };
        if request.major != CONTROL_MAJOR {
            return (Cr2ReplyEnvelope::protocol_mismatch(), None);
        }
        connection.negotiated = true;
        let result = NegotiateResult {
            major: CONTROL_MAJOR,
            minor: CONTROL_MINOR,
            authority_generation: shared.seat_control.authority_generation(),
        };
        return (Cr2ReplyEnvelope::ok(&result), None);
    }
    // Requests are parsed once per frame and matched immediately; boxing would
    // only add an allocation on this short-lived path.
    #[allow(clippy::large_enum_variant)]
    enum Parsed {
        Reserve,
        View(GetCurrentSeatControlViewRequest),
        Open(OpenHostInputChannelRequest),
    }
    let parsed = match op {
        "reserve_request_id" => {
            if decode_strict::<ReserveRequestIdRequest>(body).is_err() {
                return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None);
            }
            Parsed::Reserve
        }
        "get_current_seat_control_view" => {
            match decode_strict::<GetCurrentSeatControlViewRequest>(body) {
                Ok(request) => {
                    if !request.seat.is_valid(KIND_SEAT) {
                        return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None);
                    }
                    Parsed::View(request)
                }
                Err(_) => return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None),
            }
        }
        "open_host_input_channel" => match decode_strict::<OpenHostInputChannelRequest>(body) {
            Ok(request) => {
                if !request.seat.is_valid(KIND_SEAT) || !request.meta.is_valid_shape() {
                    return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None);
                }
                Parsed::Open(request)
            }
            Err(_) => return (Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument), None),
        },
        _ => return (Cr2ReplyEnvelope::error(Cr2ErrorCode::Unsupported), None),
    };
    if !connection.negotiated {
        return (Cr2ReplyEnvelope::protocol_mismatch(), None);
    }
    if !credentials_ok {
        return (Cr2ReplyEnvelope::error(Cr2ErrorCode::Unauthenticated), None);
    }
    let Some(peer) = connection.peer else {
        return (Cr2ReplyEnvelope::error(Cr2ErrorCode::Unauthenticated), None);
    };
    match parsed {
        Parsed::Reserve => {
            if let Err(code) = resolve_host(&shared.domain_hosts, peer) {
                return (Cr2ReplyEnvelope::error(code), None);
            }
            let request_id = match connection.reserve_request_id(Instant::now()) {
                Ok(request_id) => request_id,
                Err(code) => return (Cr2ReplyEnvelope::error(code), None),
            };
            let result = ReserveRequestIdResult { request_id };
            (Cr2ReplyEnvelope::ok(&result), None)
        }
        Parsed::View(request) => match get_current_seat_control_view(shared, peer, &request.seat) {
            Ok(view) => (Cr2ReplyEnvelope::ok(&view), None),
            Err(code) => (Cr2ReplyEnvelope::error(code), None),
        },
        Parsed::Open(request) => open_host_input_channel(shared, connection, peer, &raw, request),
    }
}

fn fresh_request_id() -> String {
    loop {
        let mut bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
        if bytes != [0u8; 16] {
            return hex_bytes(&bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process;
    use std::sync::mpsc;

    use libseatloom::channel::recv_packet_timeout;
    use libseatloom::{HostControlClient, ProcessInstance};
    use nix::unistd::getuid;
    use seatloom_core::{OutputConfig, SeatConfig};
    use seatloom_domain_host::SupervisorBinding;
    use seatloom_protocol::cr2::{
        Meta, CONTROL_MAJOR, KIND_INPUT_ROUTE_GENERATION, KIND_KEYMAP_VERSION, KIND_SEAT,
    };
    use serde_json::json;
    use tempfile::TempDir;

    use crate::control::{read_response, write_request, ControlRequest, ControlResponse};
    use crate::domain::SUPERVISOR_GENERATION;
    use crate::proc::{process_group, process_start_time};
    use crate::{start, DaemonConfig, DaemonHandle};

    struct Fixture {
        _dir: TempDir,
        handle: DaemonHandle,
        supervisor: UnixStream,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))
            .expect("runtime dir mode");
        let seat = SeatConfig {
            seat_id: 1,
            outputs: vec![OutputConfig::standard("primary", 320, 240)],
        };
        let handle = start(DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat,
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid: process::id(),
                start_time: process_start_time(process::id()).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        })
        .expect("daemon starts");
        let mut supervisor =
            UnixStream::connect(handle.control_path()).expect("supervisor connect");
        let response = control_call(
            &mut supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        );
        assert!(matches!(response, ControlResponse::Ok { .. }));
        Fixture {
            _dir: dir,
            handle,
            supervisor,
        }
    }

    fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
        write_request(stream, &request).expect("write request");
        read_response(stream)
            .expect("read response")
            .expect("response")
    }

    fn host_ready_fixture() -> Fixture {
        let mut fixture = fixture();
        let response = control_call(
            &mut fixture.supervisor,
            ControlRequest::GrantLogin {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            },
        );
        assert!(matches!(response, ControlResponse::Ok { .. }));
        let pid = process::id();
        let response = control_call(
            &mut fixture.supervisor,
            ControlRequest::StartDomainHost {
                domain: 1,
                process_pid: pid,
                process_start_time: process_start_time(pid).expect("host start"),
                process_uid: getuid().as_raw(),
                supervised_instance: process_group(pid).expect("process group"),
            },
        );
        assert!(matches!(response, ControlResponse::Host { .. }));
        fixture
            .handle
            .engine()
            .lock()
            .expect("engine lock")
            .system_mut()
            .reopen_normal_route(1, 7, 1);
        fixture
    }

    fn seat_ref(handle: &DaemonHandle) -> Ref {
        let generation = handle
            .engine()
            .lock()
            .expect("engine lock")
            .system()
            .lifecycle()
            .seat_generation();
        Ref::opaque(KIND_SEAT, 1, u128::from(generation))
    }

    fn route_generation(handle: &DaemonHandle) -> u32 {
        handle
            .engine()
            .lock()
            .expect("engine lock")
            .system()
            .route_generation()
    }

    fn negotiated_client(path: &std::path::Path) -> HostControlClient {
        let mut client = HostControlClient::connect(path).expect("connect user endpoint");
        client.negotiate(CONTROL_MAJOR).expect("negotiate major 1");
        client
    }

    fn test_channel_binding(
        domain: u64,
        login_instance: u64,
        instance_generation: u64,
        snapshot: BindingSnapshot,
    ) -> ChannelBinding {
        let uid = getuid().as_raw();
        let access = HostAccess {
            domain,
            host_generation: HostGeneration::random(),
            instance_generation,
            scope: HostScope {
                login_instance,
                login_generation: 1,
                domain,
                seat: snapshot.seat_id,
                uid,
            },
            domain_authority_generation: 1,
            host_process: (
                process::id(),
                process_start_time(process::id()).expect("process start"),
                uid,
            ),
        };
        let context = build_context(&access, snapshot.seat_id, snapshot.seat_generation);
        build_channel_binding(&access, &context, snapshot, 1, 1)
    }

    fn install_test_channel(
        state: &mut SeatControlState,
        channel_id: &str,
        binding: ChannelBinding,
    ) -> OwnedFd {
        let (system_end, host_end) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .expect("socketpair");
        setsockopt(&host_end, sockopt::PassCred, &true).expect("SO_PASSCRED");
        state.channels.insert(
            channel_id.to_string(),
            ChannelEntry {
                binding,
                fd: Arc::new(system_end),
                open: true,
                next_sequence: 1,
            },
        );
        host_end
    }

    fn recv_key(fd: &OwnedFd) -> Option<KeyEventPacket> {
        let system =
            ProcessInstance::capture(process::id(), getuid().as_raw()).expect("process instance");
        match recv_packet_timeout(fd.as_raw_fd(), &system, Duration::from_millis(80)) {
            Ok(Some(ChannelPacket::KeyEvent(event))) => Some(event),
            Ok(None) => None,
            Ok(Some(other)) => panic!("unexpected channel packet: {other:?}"),
            Err(error) => panic!("channel receive failed: {error:?}"),
        }
    }

    #[test]
    fn expired_request_ids_are_reclaimed_without_evicting_valid_receipts() {
        let start = Instant::now();
        let mut connection = UserConnection {
            peer: None,
            negotiated: true,
            requests: HashMap::new(),
        };
        for _ in 0..MAX_OUTSTANDING_REQUESTS {
            connection.reserve_request_id(start).expect("reserve");
        }
        assert_eq!(
            connection.reserve_request_id(start),
            Err(Cr2ErrorCode::ResourceLimit)
        );
        // An unused request ID is still live at the exact 30s boundary.
        assert_eq!(
            connection.reserve_request_id(start + REQUEST_ID_TTL),
            Err(Cr2ErrorCode::ResourceLimit)
        );
        let fresh = connection
            .reserve_request_id(start + REQUEST_ID_TTL + Duration::from_nanos(1))
            .expect("expired reservations are reclaimed");
        assert_eq!(connection.requests.len(), 1);
        assert!(connection.requests.contains_key(&fresh));
    }

    #[test]
    fn terminal_receipts_are_kept_ten_minutes_and_replay_without_reissue() {
        let start = Instant::now();
        let used_at = start + Duration::from_secs(1);
        let retention = Duration::from_secs(600);
        let params = json!({"op": "open_host_input_channel", "seat": "seat"});
        let reply = Cr2ReplyEnvelope::error(Cr2ErrorCode::InvalidArgument);
        let mut connection = UserConnection {
            peer: None,
            negotiated: true,
            requests: HashMap::new(),
        };
        connection.requests.insert(
            "id".to_string(),
            RequestRecord {
                issued: start,
                used: Some(UsedRequest {
                    params: params.clone(),
                    reply: reply.clone(),
                    used_at,
                }),
            },
        );
        match open_ledger_decision(&mut connection, "id", &params, used_at + retention) {
            Ok(OpenLedger::Replay(stored)) => {
                assert_eq!(stored.error, reply.error);
                assert!(stored.ok.is_none());
            }
            _ => panic!("receipt must remain replayable through the ten-minute window"),
        }
        match open_ledger_decision(
            &mut connection,
            "id",
            &json!({"op": "different"}),
            used_at + Duration::from_secs(2),
        ) {
            Err(error) => assert_eq!(
                error.error.as_ref().map(|body| body.code.as_str()),
                Some("conflict")
            ),
            Ok(_) => panic!("different parameters must not replay a receipt"),
        }
        assert_eq!(connection.requests.len(), 1);
        match open_ledger_decision(
            &mut connection,
            "id",
            &params,
            used_at + retention + Duration::from_nanos(1),
        ) {
            Err(error) => assert_eq!(
                error.error.as_ref().map(|body| body.code.as_str()),
                Some("request_expired")
            ),
            Ok(_) => panic!("expired receipt must be refused"),
        }
        assert!(connection.requests.is_empty());

        let mut connection = UserConnection {
            peer: None,
            negotiated: true,
            requests: HashMap::new(),
        };
        for index in 0..MAX_OUTSTANDING_REQUESTS {
            connection.requests.insert(
                format!("id-{index}"),
                RequestRecord {
                    issued: start,
                    used: Some(UsedRequest {
                        params: json!({}),
                        reply: reply.clone(),
                        used_at: start,
                    }),
                },
            );
        }
        // Valid terminal receipts still count against the connection quota.
        assert_eq!(
            connection.reserve_request_id(start + retention),
            Err(Cr2ErrorCode::ResourceLimit)
        );
        connection
            .reserve_request_id(start + retention + Duration::from_nanos(1))
            .expect("expired receipts are reclaimed");
        assert_eq!(connection.requests.len(), 1);
    }

    #[test]
    fn shared_channel_selection_uses_binding_and_drops_old_generation_events() {
        let handle = SeatControlHandle::new();
        let channel_a_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let channel_b_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let channel_b_only_id = "cccccccccccccccccccccccccccccccc";
        let channel_new_id = "dddddddddddddddddddddddddddddddd";
        let snapshot = BindingSnapshot {
            seat_id: 1,
            seat_generation: 1,
            route_generation: 2,
        };
        let binding_a = test_channel_binding(1, 1, 11, snapshot);
        let binding_b = test_channel_binding(2, 2, 12, snapshot);
        let mut state = handle.inner.state.lock().expect("seat control lock");
        let host_a = install_test_channel(&mut state, channel_a_id, binding_a.clone());
        let host_b = install_test_channel(&mut state, channel_b_id, binding_b.clone());
        let outcome = deliver_key_to_channel(&mut state, &binding_a, snapshot, 2, 30, true, 1_000);
        assert_eq!(
            outcome,
            KeyDeliveryOutcome::Delivered {
                channel_id: channel_a_id.to_string(),
                sequence: 1,
            }
        );
        drop(state);
        let event_a = recv_key(&host_a).expect("A receives its key event");
        assert_eq!(event_a.channel_id, channel_a_id);
        assert_eq!(event_a.seat, binding_a.seat);
        assert_eq!(
            event_a.input_route_generation,
            binding_a.input_route_generation
        );
        assert_eq!(event_a.keymap_version, binding_a.keymap_version);
        assert_eq!(
            event_a.reserved_set_generation,
            binding_a.reserved_set_generation
        );
        assert_eq!(
            (event_a.sequence, event_a.keycode, event_a.state.as_str()),
            (1, 30, "pressed")
        );
        assert!(recv_key(&host_b).is_none(), "B must not receive A's event");

        let mut state = handle.inner.state.lock().expect("seat control lock");
        let outcome = deliver_key_to_channel(&mut state, &binding_b, snapshot, 2, 31, false, 2_000);
        assert_eq!(
            outcome,
            KeyDeliveryOutcome::Delivered {
                channel_id: channel_b_id.to_string(),
                sequence: 1,
            }
        );
        drop(state);
        let event_b = recv_key(&host_b).expect("B receives its key event");
        assert_eq!(event_b.channel_id, channel_b_id);
        assert_eq!(
            (event_b.sequence, event_b.keycode, event_b.state.as_str()),
            (1, 31, "released")
        );
        assert!(recv_key(&host_a).is_none(), "A must not receive B's event");

        let mut state = handle.inner.state.lock().expect("seat control lock");
        state.channels.clear();
        let host_only_b = install_test_channel(&mut state, channel_b_only_id, binding_b.clone());
        let outcome = deliver_key_to_channel(&mut state, &binding_a, snapshot, 2, 32, true, 3_000);
        assert_eq!(outcome, KeyDeliveryOutcome::DroppedNoOpenChannel);
        assert!(state
            .channels
            .get(channel_b_only_id)
            .is_some_and(|entry| entry.open));
        drop(state);
        assert!(
            recv_key(&host_only_b).is_none(),
            "A's key must not be misrouted to B's open channel"
        );

        let new_snapshot = BindingSnapshot {
            seat_id: 1,
            seat_generation: 1,
            route_generation: 3,
        };
        let binding_new = test_channel_binding(1, 1, 11, new_snapshot);
        let mut state = handle.inner.state.lock().expect("seat control lock");
        state.channels.clear();
        let host_new = install_test_channel(&mut state, channel_new_id, binding_new.clone());
        let outcome =
            deliver_key_to_channel(&mut state, &binding_new, new_snapshot, 2, 33, true, 4_000);
        assert_eq!(outcome, KeyDeliveryOutcome::DroppedStaleGeneration);
        assert!(state
            .channels
            .get(channel_new_id)
            .is_some_and(|entry| entry.open));
        drop(state);
        assert!(
            recv_key(&host_new).is_none(),
            "old-generation key must not enter the open new channel"
        );

        let mut state = handle.inner.state.lock().expect("seat control lock");
        let outcome =
            deliver_key_to_channel(&mut state, &binding_new, new_snapshot, 3, 34, true, 5_000);
        assert_eq!(
            outcome,
            KeyDeliveryOutcome::Delivered {
                channel_id: channel_new_id.to_string(),
                sequence: 1,
            }
        );
        drop(state);
        let event_new = recv_key(&host_new).expect("new channel receives current key");
        assert_eq!(event_new.channel_id, channel_new_id);
        assert_eq!(event_new.sequence, 1);
        assert_eq!(
            event_new.input_route_generation,
            binding_new.input_route_generation
        );
    }

    #[test]
    fn view_snapshot_is_serialized_with_route_generation_changes() {
        let _serial = test_hooks::SERIAL.lock().expect("test hook serial lock");
        let fixture = host_ready_fixture();
        let seat = seat_ref(&fixture.handle);
        let mut client = negotiated_client(&fixture.handle.user_control_path());
        let old_route = route_generation(&fixture.handle);
        let old_view = client
            .get_current_seat_control_view(&seat)
            .expect("initial view");

        let (entered_rx, release_tx) = test_hooks::install(&test_hooks::VIEW_SNAPSHOT);
        let user_path = fixture.handle.user_control_path();
        let seat_for_view = seat.clone();
        let view_thread = std::thread::spawn(move || {
            let mut client = negotiated_client(&user_path);
            client.get_current_seat_control_view(&seat_for_view)
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("view paused after snapshot");

        let engine = fixture.handle.engine();
        let (route_tx, route_rx) = mpsc::channel();
        let route_thread = std::thread::spawn(move || {
            let mut guard = engine.lock().expect("engine lock");
            guard.system_mut().seal_domain_route(1);
            guard.system_mut().reopen_normal_route(1, 7, 1);
            drop(guard);
            let _ = route_tx.send(());
        });
        assert!(matches!(
            route_rx.recv_timeout(Duration::from_millis(150)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        fixture
            .handle
            .seat_control()
            .publish_keymap_version(1, 2)
            .expect("publish keymap while view is paused");
        release_tx.send(()).expect("release view");

        let view = view_thread
            .join()
            .expect("view thread")
            .expect("view succeeds");
        route_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("route change completes after view");
        route_thread.join().expect("route thread");
        assert_eq!(view.input_route_generation, old_view.input_route_generation);
        assert_eq!(
            view.input_route_generation,
            Ref::opaque(KIND_INPUT_ROUTE_GENERATION, 1, u128::from(old_route))
        );
        assert_eq!(view.keymap_version, Ref::opaque(KIND_KEYMAP_VERSION, 1, 2));
        assert!(view.revision > old_view.revision);

        let next = client
            .get_current_seat_control_view(&seat)
            .expect("next view");
        assert_ne!(next.input_route_generation, view.input_route_generation);
        assert_eq!(next.keymap_version, view.keymap_version);
    }

    #[test]
    fn stale_open_cannot_install_after_a_generation_publish() {
        let _serial = test_hooks::SERIAL.lock().expect("test hook serial lock");
        let fixture = host_ready_fixture();
        let seat = seat_ref(&fixture.handle);
        let mut client = negotiated_client(&fixture.handle.user_control_path());
        let view = client.get_current_seat_control_view(&seat).expect("view");
        let request_id = client.reserve_request_id().expect("reserve");
        let meta = Meta {
            request_id,
            authority_generation: client
                .negotiated()
                .expect("negotiated")
                .authority_generation,
            context: view.context.clone(),
            expected_revision: view.revision,
        };

        let (entered_rx, release_tx) = test_hooks::install(&test_hooks::OPEN_COMMIT);
        let seat_for_open = seat.clone();
        let open_thread =
            std::thread::spawn(move || client.open_host_input_channel(&meta, &seat_for_open));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("open paused after validation");

        let control = fixture.handle.seat_control();
        let (publish_tx, publish_rx) = mpsc::channel();
        let publish_thread = std::thread::spawn(move || {
            let result = control.publish_keymap_version(1, 2);
            let _ = publish_tx.send(result);
        });
        assert!(
            matches!(
                publish_rx.recv_timeout(Duration::from_millis(150)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ),
            "a generation publish must wait for the channel commit"
        );
        release_tx.send(()).expect("release open");
        let opened = open_thread
            .join()
            .expect("open thread")
            .expect("open result");
        publish_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("publish completes after commit")
            .expect("publish succeeds");
        publish_thread.join().expect("publish thread");
        assert_eq!(opened.result.keymap_version, view.keymap_version);
        assert_eq!(
            fixture.handle.seat_control().channel_count(),
            0,
            "the generation publish must close the committed channel"
        );
        assert!(!fixture
            .handle
            .seat_control()
            .is_channel_open(&opened.result.channel_id));
        let mut next_client = negotiated_client(&fixture.handle.user_control_path());
        let next = next_client
            .get_current_seat_control_view(&seat)
            .expect("next view");
        assert_eq!(next.keymap_version, Ref::opaque(KIND_KEYMAP_VERSION, 1, 2));
        assert!(next.revision > view.revision);
    }
}
