use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::fcntl::{fcntl, FcntlArg};
use seatloom_protocol::{
    encode_record, parse_record, ActivateProducer, BufferDescriptor, BufferRegistered,
    Capabilities, Hello, Message, Outputs, ProducerActive, ReleaseBuffer, SubmitBuffer,
    VersionRange, Welcome,
};

use crate::error::SdkError;
use crate::event::Event;
use crate::transport::SeqPacket;

const MAX_OUTSTANDING_REQUESTS: usize = 64;
const STATE_CONNECTED: u64 = 0;
const STATE_DISCONNECTED: u64 = 1;
const STATE_CLOSED: u64 = 2;

/// Event delivery mode chosen at connect time. The two modes are mutually
/// exclusive.
#[derive(Clone)]
pub enum EventMode {
    /// Events are queued for a single consumer calling `next_event`.
    Queue,
    /// A dispatcher invokes the callback in `event_id` order.
    Callback(Arc<dyn Fn(Event) + Send + Sync>),
}

impl std::fmt::Debug for EventMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EventMode::Queue => f.write_str("Queue"),
            EventMode::Callback(_) => f.write_str("Callback"),
        }
    }
}

/// Connection options. The registration credential is consumed and erased by
/// `Client::connect`.
pub struct ConnectOptions {
    pub endpoint: PathBuf,
    pub credential: Vec<u8>,
    pub version: VersionRange,
    pub required_capabilities: Vec<String>,
    pub optional_capabilities: Vec<String>,
    pub event_mode: EventMode,
    pub request_timeout: Duration,
}

impl ConnectOptions {
    pub fn new(endpoint: impl Into<PathBuf>, credential: Vec<u8>) -> Self {
        ConnectOptions {
            endpoint: endpoint.into(),
            credential,
            version: VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            },
            required_capabilities: vec!["buffer.v1".to_string()],
            optional_capabilities: vec!["input.v1".to_string()],
            event_mode: EventMode::Queue,
            request_timeout: Duration::from_secs(5),
        }
    }
}

/// A registered buffer reference held by the SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferHandle {
    pub id: u64,
    pub generation: u32,
}

enum Pending {
    Response(Sender<Result<Message, SdkError>>),
    Async,
}

struct SecretVec(Vec<u8>);

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

struct Inner {
    transport: SeqPacket,
    next_request: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
    outstanding: AtomicU64,
    queue: Mutex<VecDeque<Event>>,
    queue_cv: Condvar,
    event_mode: EventMode,
    last_event_id: AtomicU64,
    state: AtomicU64,
    registered_buffers: AtomicU64,
    callbacks_in_flight: AtomicU64,
    generation: AtomicU64,
    timeout: Duration,
    producer: ProducerActive,
    version: (u16, u16),
    /// Effective capability set for this connection. `WELCOME` seeds it and
    /// `CAPABILITIES_CHANGED`/`CAPABILITIES` refresh it, so a producer can
    /// always read whether a negotiated tier such as `input.v1` is still in
    /// force instead of trusting a stale handshake snapshot.
    /// Effective capability set and its connection-scoped generation. One lock
    /// keeps the pair consistent for readers.
    capabilities: RwLock<(u32, Vec<String>)>,
    /// Events that arrived while the activation reply was still in flight.
    /// They are replayed by the reader thread, in arrival order, so a
    /// capability change is never lost and never ordered before the reader
    /// can deliver it.
    early: Mutex<Vec<(Message, u64)>>,
}

impl Inner {
    fn allocate_request(&self) -> u64 {
        self.next_request.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn connected(&self) -> bool {
        self.state.load(Ordering::SeqCst) == STATE_CONNECTED
    }

    fn send_message(
        &self,
        message: &Message,
        request_id: u64,
        fds: &[OwnedFd],
    ) -> Result<(), SdkError> {
        let bytes = encode_record(
            message,
            request_id,
            self.generation.load(Ordering::SeqCst) as u32,
            fds.len(),
        )
        .map_err(|err| SdkError::Protocol(err.code().to_string()))?;
        self.transport.send(&bytes, fds).map_err(SdkError::Io)
    }

    fn request_sync(&self, message: Message) -> Result<Message, SdkError> {
        self.request_sync_with_fds(message, &[])
    }

    fn request_sync_with_fds(
        &self,
        message: Message,
        fds: &[OwnedFd],
    ) -> Result<Message, SdkError> {
        if !self.connected() {
            return Err(SdkError::Disconnected);
        }
        let request_id = self.allocate_request();
        let (sender, receiver) = mpsc::channel();
        self.pending
            .lock()
            .expect("pending lock")
            .insert(request_id, Pending::Response(sender));
        if let Err(err) = self.send_message(&message, request_id, fds) {
            self.pending
                .lock()
                .expect("pending lock")
                .remove(&request_id);
            return Err(err);
        }
        match receiver.recv_timeout(self.timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.pending
                    .lock()
                    .expect("pending lock")
                    .remove(&request_id);
                Err(SdkError::Timeout)
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(SdkError::Disconnected),
        }
    }

    fn begin_async(&self, message: &Message, fds: &[OwnedFd]) -> Result<u64, SdkError> {
        if !self.connected() {
            return Err(SdkError::Disconnected);
        }
        loop {
            let current = self.outstanding.load(Ordering::SeqCst);
            if current >= MAX_OUTSTANDING_REQUESTS as u64 {
                return Err(SdkError::Backpressure);
            }
            if self
                .outstanding
                .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
        }
        let request_id = self.allocate_request();
        self.pending
            .lock()
            .expect("pending lock")
            .insert(request_id, Pending::Async);
        if let Err(err) = self.send_message(message, request_id, fds) {
            self.pending
                .lock()
                .expect("pending lock")
                .remove(&request_id);
            self.outstanding.fetch_sub(1, Ordering::SeqCst);
            return Err(err);
        }
        Ok(request_id)
    }

    fn handle_record(&self, bytes: &[u8], fds: Vec<OwnedFd>) -> Result<(), SdkError> {
        let (header, payload) = parse_record(bytes, fds.len())
            .map_err(|err| SdkError::Protocol(err.code().to_string()))?;
        drop(fds);
        let message = Message::decode_payload(header.kind, payload)
            .map_err(|err| SdkError::Protocol(err.code().to_string()))?;
        if header.generation != 0 {
            self.generation
                .store(header.generation as u64, Ordering::SeqCst);
        }
        self.route_message(message, header.request_id);
        Ok(())
    }

    fn route_message(&self, message: Message, request_id: u64) {
        // Refresh the cached effective set before delivering anything that can
        // observe it, so a producer reacting to the change never reads the
        // WELCOME snapshot. The update is monotonic: a reply snapshotted before
        // a change can arrive after its event, and must not roll the set back.
        match &message {
            Message::Capabilities(caps) => {
                self.adopt_capabilities(caps.negotiated_generation, &caps.capabilities);
            }
            Message::CapabilitiesChanged(changed) => {
                self.adopt_capabilities(changed.negotiated_generation, &changed.capabilities);
            }
            _ => {}
        }
        match &message {
            Message::Error(error) => {
                if request_id == 0 {
                    self.mark_disconnected();
                    return;
                }
                let is_response = matches!(
                    self.pending.lock().expect("pending lock").get(&request_id),
                    Some(Pending::Response(_))
                );
                if is_response {
                    if let Some(Pending::Response(sender)) = self
                        .pending
                        .lock()
                        .expect("pending lock")
                        .remove(&request_id)
                    {
                        let _ = sender.send(Err(SdkError::from_reason(error.reason)));
                    }
                    return;
                }
                match Event::from_message(&message, request_id) {
                    Some(event) => self.deliver_event(event),
                    None => self.complete_request(request_id, false),
                }
            }
            Message::Welcome(_)
            | Message::ProducerActive(_)
            | Message::Outputs(_)
            | Message::Capabilities(_)
            | Message::BufferRegistered(_)
            | Message::CloseAck => {
                if let Some(Pending::Response(sender)) = self
                    .pending
                    .lock()
                    .expect("pending lock")
                    .remove(&request_id)
                {
                    let _ = sender.send(Ok(message));
                }
            }
            Message::Unsupported(unsupported) => {
                if let Some(Pending::Response(sender)) = self
                    .pending
                    .lock()
                    .expect("pending lock")
                    .remove(&request_id)
                {
                    let _ = sender.send(Err(SdkError::from_reason(unsupported.reason)));
                }
            }
            _ => {
                if let Some(event) = Event::from_message(&message, request_id) {
                    if event.event_id != 0 {
                        let mut last = self.last_event_id.load(Ordering::SeqCst);
                        loop {
                            if event.event_id <= last {
                                return;
                            }
                            match self.last_event_id.compare_exchange(
                                last,
                                event.event_id,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            ) {
                                Ok(_) => break,
                                Err(current) => last = current,
                            }
                        }
                    }
                    self.deliver_event(event);
                }
            }
        }
    }

    fn adopt_capabilities(&self, generation: u32, capabilities: &[String]) {
        let mut cached = self.capabilities.write().expect("capabilities lock");
        let (cached_generation, cached_set) = &mut *cached;
        adopt(cached_generation, cached_set, generation, capabilities);
    }

    fn deliver_event(&self, event: Event) {
        match &self.event_mode {
            EventMode::Queue => {
                self.queue.lock().expect("queue lock").push_back(event);
                self.queue_cv.notify_one();
            }
            EventMode::Callback(callback) => {
                let completes = event_completes(&event);
                let destroyed =
                    matches!(event.kind, crate::event::EventKind::BufferDestroyed { .. });
                let request_id = event.request_id;
                self.callbacks_in_flight.fetch_add(1, Ordering::SeqCst);
                callback(event);
                self.callbacks_in_flight.fetch_sub(1, Ordering::SeqCst);
                if completes {
                    self.complete_request(request_id, destroyed);
                }
            }
        }
    }

    /// Complete an async request and its accounting. In queue mode this runs
    /// only when the completing event is popped from the queue, so a caller
    /// cannot skip consuming it through `request_pending`.
    fn complete_request(&self, request_id: u64, destroyed: bool) {
        if matches!(
            self.pending
                .lock()
                .expect("pending lock")
                .remove(&request_id),
            Some(Pending::Async)
        ) {
            decrement_counter(&self.outstanding);
        }
        if destroyed {
            decrement_counter(&self.registered_buffers);
        }
    }

    fn mark_disconnected(&self) {
        let _ = self.state.compare_exchange(
            STATE_CONNECTED,
            STATE_DISCONNECTED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        let pending: Vec<(u64, Pending)> =
            self.pending.lock().expect("pending lock").drain().collect();
        for (_, entry) in pending {
            if let Pending::Response(sender) = entry {
                let _ = sender.send(Err(SdkError::Disconnected));
            }
        }
        self.outstanding.store(0, Ordering::SeqCst);
        self.queue_cv.notify_all();
    }
}

/// An `ERROR` event always settles its request; protocol events only do so
/// when their `request_complete` flag is set.
fn event_completes(event: &Event) -> bool {
    matches!(event.kind, crate::event::EventKind::Error { .. }) || event.request_complete()
}

fn decrement_counter(counter: &AtomicU64) {
    loop {
        let current = counter.load(Ordering::SeqCst);
        if current == 0 {
            return;
        }
        if counter
            .compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return;
        }
    }
}

/// Apply a capability update.
///
/// "No set and no generation" is the only encoding of "the peer provides no
/// information" (a 1.0 peer sends neither field): keep the negotiated set.
/// An empty set that carries a generation is a real state — every announced
/// tier can be withdrawn from a connection that negotiated nothing else — so it
/// is applied. A set that is provably older never replaces a newer one.
fn adopt(
    cached_generation: &mut u32,
    cached: &mut Vec<String>,
    incoming_generation: u32,
    incoming: &[String],
) {
    if incoming.is_empty() && incoming_generation == 0 {
        return;
    }
    let fresh = incoming_generation == 0 || incoming_generation >= *cached_generation;
    if !fresh {
        return;
    }
    *cached_generation = (*cached_generation).max(incoming_generation);
    *cached = incoming.to_vec();
}

fn reader_loop(inner: Arc<Inner>) {
    let early = std::mem::take(&mut *inner.early.lock().expect("early lock"));
    for (message, request_id) in early {
        inner.route_message(message, request_id);
    }
    loop {
        match inner.transport.recv() {
            Ok(Some((bytes, fds))) => {
                if inner.handle_record(&bytes, fds).is_err() {
                    inner.mark_disconnected();
                    return;
                }
            }
            Ok(None) => {
                inner.mark_disconnected();
                return;
            }
            Err(_) => {
                inner.mark_disconnected();
                return;
            }
        }
    }
}

fn recv_handshake(transport: &SeqPacket) -> Result<(seatloom_protocol::Header, Message), SdkError> {
    let Some((bytes, fds)) = transport.recv()? else {
        return Err(SdkError::Disconnected);
    };
    let (header, payload) = parse_record(&bytes, fds.len())
        .map_err(|err| SdkError::Protocol(err.code().to_string()))?;
    drop(fds);
    let message = Message::decode_payload(header.kind, payload)
        .map_err(|err| SdkError::Protocol(err.code().to_string()))?;
    Ok((header, message))
}

fn send_handshake(
    transport: &SeqPacket,
    message: &Message,
    request_id: u64,
    generation: u32,
) -> Result<(), SdkError> {
    let bytes = encode_record(message, request_id, generation, 0)
        .map_err(|err| SdkError::Protocol(err.code().to_string()))?;
    transport.send(&bytes, &[]).map_err(SdkError::Io)
}

/// A Seatloom producer SDK client. One context serializes control messages on
/// its connection; all methods are safe to call from multiple threads.
pub struct Client {
    inner: Arc<Inner>,
    reader: Mutex<Option<JoinHandle<()>>>,
}

impl Client {
    /// Negotiate, activate with the one-time credential, and start event
    /// delivery. The credential is erased after the activation request is
    /// sent.
    pub fn connect(mut options: ConnectOptions) -> Result<Client, SdkError> {
        if options.version.minor_min > options.version.minor_max {
            return Err(SdkError::Invalid);
        }
        let transport = SeqPacket::connect(&options.endpoint).map_err(SdkError::Io)?;
        let hello = Message::Hello(Hello {
            versions: vec![options.version],
            required: options.required_capabilities.clone(),
            optional: options.optional_capabilities.clone(),
        });
        send_handshake(&transport, &hello, 1, 0)?;
        let (welcome_header, response) = recv_handshake(&transport)?;
        let (version, capabilities, capability_generation) = match response {
            Message::Welcome(Welcome {
                version_major,
                version_minor,
                capabilities,
                capability_generation,
            }) => (
                (version_major, version_minor),
                capabilities,
                capability_generation,
            ),
            Message::Unsupported(unsupported) => {
                return Err(SdkError::from_reason(unsupported.reason))
            }
            Message::Error(error) => return Err(SdkError::from_reason(error.reason)),
            other => {
                return Err(SdkError::Protocol(format!(
                    "unexpected handshake reply {}",
                    other.kind().name()
                )))
            }
        };
        let generation = welcome_header.generation;
        let secret = SecretVec(std::mem::take(&mut options.credential));
        let mut activate = Message::ActivateProducer(ActivateProducer {
            credential: secret.0.clone(),
        });
        let encoded = match encode_record(&activate, 2, generation, 0) {
            Ok(bytes) => SecretVec(bytes),
            Err(err) => {
                if let Message::ActivateProducer(payload) = &mut activate {
                    payload.credential.fill(0);
                }
                return Err(SdkError::Protocol(err.code().to_string()));
            }
        };
        if let Message::ActivateProducer(payload) = &mut activate {
            payload.credential.fill(0);
        }
        drop(activate);
        let send_result = transport.send(&encoded.0, &[]).map_err(SdkError::Io);
        drop(encoded);
        send_result?;
        // The activation reply can be preceded by an asynchronous event, for
        // example a capability change that landed between HELLO and ACTIVATE.
        // Buffer those instead of failing the handshake and replay them once
        // the reader is running.
        let mut early = Vec::new();
        let producer = loop {
            let (_, response) = recv_handshake(&transport)?;
            match response {
                Message::ProducerActive(active) => break active,
                Message::Error(error) => return Err(SdkError::from_reason(error.reason)),
                Message::Unsupported(unsupported) => {
                    return Err(SdkError::from_reason(unsupported.reason))
                }
                other => {
                    if Event::from_message(&other, 0).is_some() {
                        early.push((other, 0));
                        continue;
                    }
                    return Err(SdkError::Protocol(format!(
                        "unexpected activation reply {}",
                        other.kind().name()
                    )));
                }
            }
        };
        // Settle the cached set from any capability message that arrived before
        // the activation reply, so `connect` returns an already-current view.
        let mut negotiated_capabilities = capabilities;
        let mut negotiated_generation = capability_generation;
        for (message, _) in &early {
            match message {
                Message::Capabilities(caps) => adopt(
                    &mut negotiated_generation,
                    &mut negotiated_capabilities,
                    caps.negotiated_generation,
                    &caps.capabilities,
                ),
                Message::CapabilitiesChanged(changed) => adopt(
                    &mut negotiated_generation,
                    &mut negotiated_capabilities,
                    changed.negotiated_generation,
                    &changed.capabilities,
                ),
                _ => {}
            }
        }
        let inner = Arc::new(Inner {
            transport,
            next_request: AtomicU64::new(2),
            pending: Mutex::new(HashMap::new()),
            outstanding: AtomicU64::new(0),
            queue: Mutex::new(VecDeque::new()),
            queue_cv: Condvar::new(),
            event_mode: options.event_mode,
            last_event_id: AtomicU64::new(0),
            state: AtomicU64::new(STATE_CONNECTED),
            registered_buffers: AtomicU64::new(0),
            callbacks_in_flight: AtomicU64::new(0),
            generation: AtomicU64::new(generation as u64),
            timeout: options.request_timeout,
            producer,
            version,
            capabilities: RwLock::new((negotiated_generation, negotiated_capabilities)),
            early: Mutex::new(early),
        });
        let reader_inner = inner.clone();
        let reader = thread::Builder::new()
            .name("seatloom-sdk-reader".to_string())
            .spawn(move || reader_loop(reader_inner))
            .map_err(SdkError::Io)?;
        Ok(Client {
            inner,
            reader: Mutex::new(Some(reader)),
        })
    }

    pub fn producer(&self) -> &ProducerActive {
        &self.inner.producer
    }

    pub fn version(&self) -> (u16, u16) {
        self.inner.version
    }

    pub fn negotiated_capabilities(&self) -> Vec<String> {
        self.inner
            .capabilities
            .read()
            .expect("capabilities lock")
            .1
            .clone()
    }

    pub fn capability_generation(&self) -> u32 {
        self.inner.capabilities.read().expect("capabilities lock").0
    }

    pub fn is_disconnected(&self) -> bool {
        self.inner.state.load(Ordering::SeqCst) == STATE_DISCONNECTED
    }

    pub fn is_closed(&self) -> bool {
        self.inner.state.load(Ordering::SeqCst) == STATE_CLOSED
    }

    pub fn request_pending(&self, request_id: u64) -> bool {
        self.inner
            .pending
            .lock()
            .expect("pending lock")
            .contains_key(&request_id)
    }

    pub fn outputs(&self) -> Result<Outputs, SdkError> {
        match self.inner.request_sync(Message::GetOutputs)? {
            Message::Outputs(outputs) => Ok(outputs),
            other => Err(SdkError::Protocol(format!(
                "expected outputs, got {}",
                other.kind().name()
            ))),
        }
    }

    pub fn capabilities(
        &self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<Capabilities, SdkError> {
        let message = Message::GetCapabilities(seatloom_protocol::GetCapabilities {
            output_id,
            output_generation,
        });
        match self.inner.request_sync(message)? {
            Message::Capabilities(capabilities) => Ok(capabilities),
            other => Err(SdkError::Protocol(format!(
                "expected capabilities, got {}",
                other.kind().name()
            ))),
        }
    }

    /// Import a buffer descriptor and its file descriptors. The caller keeps
    /// its descriptors; the SDK duplicates them for the message and closes its
    /// copies once the request completes.
    pub fn register_buffer(
        &self,
        descriptor: &BufferDescriptor,
        fds: &[BorrowedFd<'_>],
    ) -> Result<BufferHandle, SdkError> {
        let mut dups = Vec::with_capacity(fds.len());
        for fd in fds {
            let dup = fcntl(fd.as_raw_fd(), FcntlArg::F_DUPFD_CLOEXEC(3))
                .map_err(|errno| SdkError::Io(io::Error::from_raw_os_error(errno as i32)))?;
            // SAFETY: fcntl returned a fresh descriptor owned by this process.
            dups.push(unsafe { OwnedFd::from_raw_fd(dup) });
        }
        let message = Message::RegisterBuffer(descriptor.clone());
        let result = self.inner.request_sync_with_fds(message, &dups);
        drop(dups);
        match result? {
            Message::BufferRegistered(BufferRegistered {
                buffer_id,
                buffer_generation,
            }) => {
                self.inner.registered_buffers.fetch_add(1, Ordering::SeqCst);
                Ok(BufferHandle {
                    id: buffer_id,
                    generation: buffer_generation,
                })
            }
            other => Err(SdkError::Protocol(format!(
                "expected buffer registered, got {}",
                other.kind().name()
            ))),
        }
    }

    /// Submit a Buffer frame. Returns the request ID immediately; completion
    /// arrives through events. The 65th outstanding request fails locally with
    /// `Backpressure` without sending a message.
    pub fn submit(
        &self,
        submission: SubmitBuffer,
        acquire_fence: BorrowedFd<'_>,
    ) -> Result<u64, SdkError> {
        let dup = fcntl(acquire_fence.as_raw_fd(), FcntlArg::F_DUPFD_CLOEXEC(3))
            .map_err(|errno| SdkError::Io(io::Error::from_raw_os_error(errno as i32)))?;
        // SAFETY: fcntl returned a fresh descriptor owned by this process.
        let dup = unsafe { OwnedFd::from_raw_fd(dup) };
        let message = Message::SubmitBuffer(submission);
        let result = self.inner.begin_async(&message, std::slice::from_ref(&dup));
        drop(dup);
        result
    }

    /// Retire a buffer. Completion arrives as `BufferDestroyed`.
    pub fn release_buffer(&self, buffer: &BufferHandle) -> Result<u64, SdkError> {
        let message = Message::ReleaseBuffer(ReleaseBuffer {
            buffer_id: buffer.id,
            buffer_generation: buffer.generation,
        });
        self.inner.begin_async(&message, &[])
    }

    /// Pop the next queued event in `event_id` order. Queue mode only.
    pub fn next_event(&self, timeout: Option<Duration>) -> Result<Event, SdkError> {
        if !matches!(self.inner.event_mode, EventMode::Queue) {
            return Err(SdkError::Invalid);
        }
        let deadline = timeout.map(|duration| Instant::now() + duration);
        let mut queue = self.inner.queue.lock().expect("queue lock");
        loop {
            if let Some(event) = queue.pop_front() {
                let completes = event_completes(&event);
                let destroyed =
                    matches!(event.kind, crate::event::EventKind::BufferDestroyed { .. });
                let request_id = event.request_id;
                drop(queue);
                if completes {
                    self.inner.complete_request(request_id, destroyed);
                }
                return Ok(event);
            }
            if self.inner.state.load(Ordering::SeqCst) != STATE_CONNECTED {
                return Err(SdkError::Disconnected);
            }
            match deadline {
                Some(deadline) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(SdkError::Timeout);
                    }
                    let (guard, _) = self
                        .inner
                        .queue_cv
                        .wait_timeout(queue, deadline - now)
                        .expect("queue condvar");
                    queue = guard;
                }
                None => {
                    queue = self.inner.queue_cv.wait(queue).expect("queue condvar");
                }
            }
        }
    }

    /// Close the connection. Returns `Busy` and keeps the connection usable
    /// while requests are pending, events are unread (queue mode), or buffers
    /// remain registered.
    pub fn disconnect(&self) -> Result<(), SdkError> {
        let pending_non_empty = !self.inner.pending.lock().expect("pending lock").is_empty();
        let unread_events = matches!(self.inner.event_mode, EventMode::Queue)
            && !self.inner.queue.lock().expect("queue lock").is_empty();
        if pending_non_empty
            || unread_events
            || self.inner.outstanding.load(Ordering::SeqCst) > 0
            || self.inner.registered_buffers.load(Ordering::SeqCst) > 0
            || self.inner.callbacks_in_flight.load(Ordering::SeqCst) > 0
        {
            return Err(SdkError::Busy);
        }
        match self.inner.request_sync(Message::Close)? {
            Message::CloseAck => {}
            Message::Error(error) => return Err(SdkError::from_reason(error.reason)),
            other => {
                return Err(SdkError::Protocol(format!(
                    "expected close ack, got {}",
                    other.kind().name()
                )))
            }
        }
        self.inner.state.store(STATE_CLOSED, Ordering::SeqCst);
        self.inner.transport.shutdown();
        self.join_reader();
        Ok(())
    }

    /// Reconnect after an unexpected disconnect. The old connection's object
    /// generations terminate; callers must re-import resources and submit a
    /// full snapshot.
    pub fn reconnect(&self, options: ConnectOptions) -> Result<Client, SdkError> {
        if self.inner.state.load(Ordering::SeqCst) != STATE_DISCONNECTED {
            return Err(SdkError::Invalid);
        }
        Client::connect(options)
    }

    fn join_reader(&self) {
        let handle = self.reader.lock().expect("reader lock").take();
        if let Some(handle) = handle {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if self.inner.connected() {
            self.inner.state.store(STATE_CLOSED, Ordering::SeqCst);
        }
        self.inner.transport.shutdown();
        self.join_reader();
    }
}
