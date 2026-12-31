//! X11 connection attribution for first-window facts (C-V2-ORIGIN-LAUNCH).
//!
//! The host pairs one issued `(instance_generation, connection_ref)` with the
//! single supervisor-confirmed launch that the real kernel peer proved at
//! accept time. Window facts are then derived only from `window_owner_ref`
//! events on that same instance and generation, after the committed event
//! queue has been drained to `XSV_V2_AGAIN` and the window is still visible
//! under its Surface generation.

use std::collections::{BTreeMap, HashMap};

use thiserror::Error;

use crate::endpoint::Protocol;
use crate::generation::{EndpointRef, HostGeneration, LaunchId};
use crate::host::ProcessIdentity;
use crate::launch::HostAppAccess;
use crate::libxserver::{
    X11ClientRef, X11ClientRefState, X11EventOrigin, X11OriginEvent, X11OriginPayload,
    XserverError, XserverInstance,
};

/// Lease return and reference liveness the attributor needs from the X11
/// instance. Implemented by the real instance and by test doubles.
pub trait X11OriginBackend {
    fn client_ref_state(
        &mut self,
        reference: X11ClientRef,
    ) -> Result<X11ClientRefState, XserverError>;
    fn next_origin_event(&mut self) -> Result<Option<X11OriginEvent>, XserverError>;
    fn settle_lease(&mut self, token: u64, presented: bool) -> Result<(), XserverError>;
}

impl X11OriginBackend for XserverInstance {
    fn client_ref_state(
        &mut self,
        reference: X11ClientRef,
    ) -> Result<X11ClientRefState, XserverError> {
        XserverInstance::client_ref_state(self, reference)
    }

    fn next_origin_event(&mut self) -> Result<Option<X11OriginEvent>, XserverError> {
        XserverInstance::next_origin_event(self)
    }

    fn settle_lease(&mut self, token: u64, presented: bool) -> Result<(), XserverError> {
        XserverInstance::settle_lease(self, token, presented)
    }
}

/// Failure to bind one connection reference to its unique launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OriginError {
    #[error("connection reference is zero")]
    ZeroReference,
    #[error("connection reference is already paired with another launch")]
    ReferenceAlreadyPaired,
}

/// One verified X11 first-window fact ready for the host to report. The lease
/// token settles the delivered FRAME/BUFFER snapshot after the report result
/// is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11WindowObservation {
    pub launch_id: LaunchId,
    pub endpoint: EndpointRef,
    pub owner: ProcessIdentity,
    pub window: u64,
    pub view: u64,
    pub revision: u64,
    pub width: u32,
    pub height: u32,
    pub content_revision: u64,
    pub content_digest: u64,
    pub lease_token: Option<u64>,
}

/// A verified X11 window that was hidden, destroyed or lost with its
/// connection. The host retires the corresponding domain window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11WindowRemoval {
    pub launch_id: LaunchId,
    pub endpoint: EndpointRef,
    pub owner: ProcessIdentity,
    pub window: u64,
    pub view: u64,
}

#[derive(Debug, Clone, Copy)]
struct ActiveConnection {
    launch_id: LaunchId,
    process: ProcessIdentity,
    endpoint: EndpointRef,
    reference: X11ClientRef,
    live: bool,
}

#[derive(Debug, Clone)]
struct PendingFact {
    token: Option<u64>,
    launch_id: LaunchId,
    owner: ProcessIdentity,
    window: u64,
    view: u64,
    revision: u64,
    width: u32,
    height: u32,
    content_revision: u64,
    content_digest: u64,
}

#[derive(Debug)]
struct SurfaceState {
    owner_ref: u64,
    visible: bool,
    width: u32,
    height: u32,
    last_sequence: u64,
    pending: Option<PendingFact>,
}

/// Tracks verified X11 connections and the window artifacts their real
/// `FRAME`/`BUFFER` events produced.
#[derive(Debug)]
pub struct X11OriginAttributor {
    domain: u64,
    host_generation: HostGeneration,
    endpoint: EndpointRef,
    connections: HashMap<u64, ActiveConnection>,
    surfaces: BTreeMap<(u32, u64), SurfaceState>,
    pending_dropped: Vec<u64>,
    window_removals: Vec<X11WindowRemoval>,
}

impl X11OriginAttributor {
    pub fn new(domain: u64, host_generation: HostGeneration, endpoint: EndpointRef) -> Self {
        X11OriginAttributor {
            domain,
            host_generation,
            endpoint,
            connections: HashMap::new(),
            surfaces: BTreeMap::new(),
            pending_dropped: Vec::new(),
            window_removals: Vec::new(),
        }
    }

    /// Pair one issued connection reference with the unique launch the host
    /// proved at accept time. Zero references and rebinding an existing
    /// reference to another launch are refused.
    pub fn pair(
        &mut self,
        launch_id: LaunchId,
        process: ProcessIdentity,
        endpoint: EndpointRef,
        reference: X11ClientRef,
    ) -> Result<(), OriginError> {
        if reference.connection_ref == 0 {
            return Err(OriginError::ZeroReference);
        }
        if let Some(existing) = self.connections.get(&reference.connection_ref) {
            if existing.launch_id != launch_id
                || existing.process != process
                || existing.endpoint != endpoint
                || existing.reference.instance_generation != reference.instance_generation
            {
                return Err(OriginError::ReferenceAlreadyPaired);
            }
            return Ok(());
        }
        self.connections.insert(
            reference.connection_ref,
            ActiveConnection {
                launch_id,
                process,
                endpoint,
                reference,
                live: false,
            },
        );
        Ok(())
    }

    pub fn active_connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Drain committed events to `XSV_V2_AGAIN` and return only those window
    /// facts whose owner connection is still live, still paired with a
    /// current confirmed launch, and whose window survived the whole drain.
    pub fn synchronize<B: X11OriginBackend>(
        &mut self,
        backend: &mut B,
        access: &HostAppAccess,
    ) -> Result<Vec<X11WindowObservation>, XserverError> {
        self.refresh_connections(backend, access)?;
        while let Some(event) = backend.next_origin_event()? {
            self.apply_event(event);
        }
        self.refresh_connections(backend, access)?;
        self.settle_dropped(backend)?;
        Ok(self.take_observations())
    }

    fn refresh_connections<B: X11OriginBackend>(
        &mut self,
        backend: &mut B,
        access: &HostAppAccess,
    ) -> Result<(), XserverError> {
        let access_current = access.domain == self.domain
            && access.host_generation == self.host_generation
            && access
                .endpoints
                .iter()
                .filter(|endpoint| {
                    endpoint.endpoint == self.endpoint && endpoint.protocol == Protocol::X11
                })
                .count()
                == 1;
        let mut states = Vec::with_capacity(self.connections.len());
        for (reference, connection) in &self.connections {
            let launch_active = access_current
                && connection.endpoint == self.endpoint
                && access
                    .launches
                    .iter()
                    .filter(|launch| {
                        launch.launch_id == connection.launch_id
                            && launch.process == connection.process
                            && launch.endpoints.contains(&self.endpoint)
                    })
                    .count()
                    == 1;
            let state = if launch_active {
                backend.client_ref_state(connection.reference)?
            } else {
                X11ClientRefState::Stale
            };
            states.push((*reference, state));
        }
        for (reference, state) in states {
            match state {
                X11ClientRefState::Live => {
                    if let Some(connection) = self.connections.get_mut(&reference) {
                        connection.live = true;
                    }
                }
                X11ClientRefState::SetupPending => {
                    if let Some(connection) = self.connections.get_mut(&reference) {
                        connection.live = false;
                    }
                }
                X11ClientRefState::Stale | X11ClientRefState::Invalid => {
                    self.drop_connection(reference);
                }
            }
        }
        Ok(())
    }

    fn drop_connection(&mut self, reference: u64) {
        let connection = self.connections.remove(&reference);
        let keys: Vec<(u32, u64)> = self
            .surfaces
            .iter()
            .filter(|(_, surface)| surface.owner_ref == reference)
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(surface) = self.surfaces.remove(&key) {
                if let Some(token) = surface.pending.and_then(|pending| pending.token) {
                    self.pending_dropped.push(token);
                }
                if let Some(connection) = connection {
                    if !surface.visible {
                        continue;
                    }
                    self.window_removals.push(X11WindowRemoval {
                        launch_id: connection.launch_id,
                        endpoint: self.endpoint,
                        owner: connection.process,
                        window: u64::from(key.0),
                        view: key.1,
                    });
                }
            }
        }
    }

    fn apply_event(&mut self, event: X11OriginEvent) {
        let lease_token = event.lease_token;
        let origin = event.origin;
        match event.payload {
            X11OriginPayload::SurfaceUpsert {
                xid,
                window_generation,
                width,
                height,
            } => {
                self.apply_upsert(
                    event.instance_generation,
                    origin,
                    xid,
                    window_generation,
                    width,
                    height,
                );
            }
            X11OriginPayload::SurfaceHide {
                xid,
                window_generation,
            } => {
                self.apply_retire(origin, xid, window_generation, false);
            }
            X11OriginPayload::SurfaceDestroy {
                xid,
                window_generation,
            } => {
                self.apply_retire(origin, xid, window_generation, true);
            }
            X11OriginPayload::Frame {
                surface,
                window_generation,
                xid,
                frame_sequence,
                width,
                height,
                stride_bytes,
                content_digest,
            } => {
                self.apply_artifact(ArtifactInput {
                    instance_generation: event.instance_generation,
                    origin,
                    surface,
                    window_generation,
                    xid,
                    frame_sequence,
                    width,
                    height,
                    stride_bytes,
                    content_digest,
                    token: lease_token,
                });
            }
            X11OriginPayload::Buffer {
                surface,
                window_generation,
                xid,
                frame_sequence,
                width,
                height,
                stride_bytes,
                fourcc: _,
                content_digest,
            } => {
                self.apply_artifact(ArtifactInput {
                    instance_generation: event.instance_generation,
                    origin,
                    surface,
                    window_generation,
                    xid,
                    frame_sequence,
                    width,
                    height,
                    stride_bytes,
                    content_digest,
                    token: lease_token,
                });
            }
            X11OriginPayload::Other { .. } => {
                if let Some(token) = lease_token {
                    self.pending_dropped.push(token);
                }
            }
        }
    }

    fn apply_upsert(
        &mut self,
        instance_generation: u64,
        origin: X11EventOrigin,
        xid: u32,
        window_generation: u64,
        width: u32,
        height: u32,
    ) {
        if xid == 0
            || width == 0
            || height == 0
            || origin.window_generation == 0
            || origin.window_owner_ref == 0
            || window_generation != origin.window_generation
        {
            return;
        }
        let Some(connection) = self.connections.get(&origin.window_owner_ref) else {
            return;
        };
        if connection.reference.instance_generation != instance_generation {
            return;
        }
        let key = (xid, window_generation);
        match self.surfaces.get_mut(&key) {
            Some(surface) => {
                if surface.owner_ref != origin.window_owner_ref {
                    return;
                }
                if surface.width != width || surface.height != height {
                    if let Some(token) = surface.pending.take().and_then(|pending| pending.token) {
                        self.pending_dropped.push(token);
                    }
                    surface.last_sequence = 0;
                }
                surface.width = width;
                surface.height = height;
                surface.visible = true;
            }
            None => {
                self.surfaces.insert(
                    key,
                    SurfaceState {
                        owner_ref: origin.window_owner_ref,
                        visible: true,
                        width,
                        height,
                        last_sequence: 0,
                        pending: None,
                    },
                );
            }
        }
    }

    fn apply_retire(
        &mut self,
        origin: X11EventOrigin,
        xid: u32,
        window_generation: u64,
        destroy: bool,
    ) {
        if xid == 0 || window_generation == 0 || origin.window_owner_ref == 0 {
            return;
        }
        let key = (xid, window_generation);
        let matches_owner = self
            .surfaces
            .get(&key)
            .is_some_and(|surface| surface.owner_ref == origin.window_owner_ref);
        if !matches_owner {
            return;
        }
        let removed = if destroy {
            if let Some(surface) = self.surfaces.remove(&key) {
                if let Some(token) = surface.pending.and_then(|pending| pending.token) {
                    self.pending_dropped.push(token);
                }
                surface.visible
            } else {
                false
            }
        } else if let Some(surface) = self.surfaces.get_mut(&key) {
            let was_visible = surface.visible;
            surface.visible = false;
            if let Some(token) = surface.pending.take().and_then(|pending| pending.token) {
                self.pending_dropped.push(token);
            }
            was_visible
        } else {
            false
        };
        if removed {
            if let Some(connection) = self.connections.get(&origin.window_owner_ref) {
                self.window_removals.push(X11WindowRemoval {
                    launch_id: connection.launch_id,
                    endpoint: self.endpoint,
                    owner: connection.process,
                    window: u64::from(xid),
                    view: window_generation,
                });
            }
        }
    }

    pub fn take_window_removals(&mut self) -> Vec<X11WindowRemoval> {
        std::mem::take(&mut self.window_removals)
    }

    fn apply_artifact(&mut self, input: ArtifactInput) {
        let token = input.token;
        let valid = input.surface != 0
            && input.xid != 0
            && input.frame_sequence != 0
            && input.width > 0
            && input.height > 0
            && input.stride_bytes == input.width.saturating_mul(4)
            && input.content_digest.is_some()
            && input.window_generation != 0
            && input.window_generation == input.origin.window_generation
            && input.origin.window_owner_ref != 0;
        let Some((connection, surface)) = (if valid {
            let connection = self.connections.get(&input.origin.window_owner_ref);
            let key = (input.xid, input.window_generation);
            let surface = self.surfaces.get_mut(&key);
            connection.zip(surface)
        } else {
            None
        }) else {
            if let Some(token) = token {
                self.pending_dropped.push(token);
            }
            return;
        };
        if connection.reference.instance_generation != input.instance_generation
            || !connection.live
            || surface.owner_ref != input.origin.window_owner_ref
            || !surface.visible
            || surface.width != input.width
            || surface.height != input.height
            || input.frame_sequence <= surface.last_sequence
        {
            if let Some(token) = token {
                self.pending_dropped.push(token);
            }
            return;
        }
        if let Some(previous) = surface.pending.take() {
            if let Some(token) = previous.token {
                self.pending_dropped.push(token);
            }
        }
        surface.last_sequence = input.frame_sequence;
        surface.pending = Some(PendingFact {
            token,
            launch_id: connection.launch_id,
            owner: connection.process,
            window: u64::from(input.xid),
            view: input.window_generation,
            revision: input.frame_sequence,
            width: input.width,
            height: input.height,
            content_revision: input.frame_sequence,
            content_digest: input.content_digest.expect("validated digest"),
        });
    }

    fn settle_dropped<B: X11OriginBackend>(&mut self, backend: &mut B) -> Result<(), XserverError> {
        for token in std::mem::take(&mut self.pending_dropped) {
            backend.settle_lease(token, false)?;
        }
        Ok(())
    }

    fn take_observations(&mut self) -> Vec<X11WindowObservation> {
        let mut observations = Vec::new();
        for surface in self.surfaces.values_mut() {
            let Some(pending) = surface.pending.take() else {
                continue;
            };
            let Some(connection) = self.connections.get(&surface.owner_ref) else {
                if let Some(token) = pending.token {
                    self.pending_dropped.push(token);
                }
                continue;
            };
            if !connection.live
                || connection.launch_id != pending.launch_id
                || connection.process != pending.owner
            {
                if let Some(token) = pending.token {
                    self.pending_dropped.push(token);
                }
                continue;
            }
            observations.push(X11WindowObservation {
                launch_id: pending.launch_id,
                endpoint: self.endpoint,
                owner: pending.owner,
                window: pending.window,
                view: pending.view,
                revision: pending.revision,
                width: pending.width,
                height: pending.height,
                content_revision: pending.content_revision,
                content_digest: pending.content_digest,
                lease_token: pending.token,
            });
        }
        observations.sort_by_key(|observation| {
            (
                observation.window,
                observation.view,
                observation.revision,
                observation.launch_id,
            )
        });
        observations
    }
}

struct ArtifactInput {
    instance_generation: u64,
    origin: X11EventOrigin,
    surface: u64,
    window_generation: u64,
    xid: u32,
    frame_sequence: u64,
    width: u32,
    height: u32,
    stride_bytes: u32,
    content_digest: Option<u64>,
    token: Option<u64>,
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};

    use super::*;
    use crate::launch::{ConfirmedLaunchAccess, HostEndpointAccess};
    use crate::libxserver::{XserverError, EVENT_TAG_FRAME, EVENT_TAG_SURFACE_UPSERT};

    #[derive(Default)]
    struct FakeBackend {
        states: HashMap<u64, X11ClientRefState>,
        events: VecDeque<X11OriginEvent>,
        settled: Vec<(u64, bool)>,
    }

    impl FakeBackend {
        fn live(mut self, reference: u64) -> Self {
            self.states.insert(reference, X11ClientRefState::Live);
            self
        }

        fn state(mut self, reference: u64, state: X11ClientRefState) -> Self {
            self.states.insert(reference, state);
            self
        }

        fn push(&mut self, event: X11OriginEvent) {
            self.events.push_back(event);
        }
    }

    impl X11OriginBackend for FakeBackend {
        fn client_ref_state(
            &mut self,
            reference: X11ClientRef,
        ) -> Result<X11ClientRefState, XserverError> {
            Ok(self
                .states
                .get(&reference.connection_ref)
                .copied()
                .unwrap_or(X11ClientRefState::Stale))
        }

        fn next_origin_event(&mut self) -> Result<Option<X11OriginEvent>, XserverError> {
            Ok(self.events.pop_front())
        }

        fn settle_lease(&mut self, token: u64, presented: bool) -> Result<(), XserverError> {
            self.settled.push((token, presented));
            Ok(())
        }
    }

    const DOMAIN: u64 = 9;

    fn host_generation() -> HostGeneration {
        HostGeneration::from_bytes([1; 16]).unwrap()
    }

    fn endpoint() -> EndpointRef {
        EndpointRef::from_bytes([2; 16]).unwrap()
    }

    fn launch_id(byte: u8) -> LaunchId {
        LaunchId::from_bytes([byte; 16]).unwrap()
    }

    fn process(pid: u32) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            start_time: 100 + u64::from(pid),
            uid: 1000,
            supervised_instance: 7,
        }
    }

    fn access(launches: Vec<(LaunchId, ProcessIdentity)>) -> HostAppAccess {
        HostAppAccess {
            domain: DOMAIN,
            host_generation: host_generation(),
            endpoints: vec![HostEndpointAccess {
                endpoint: endpoint(),
                protocol: Protocol::X11,
            }],
            launches: launches
                .into_iter()
                .map(|(launch_id, process)| ConfirmedLaunchAccess {
                    launch_id,
                    process,
                    endpoints: vec![endpoint()],
                })
                .collect(),
        }
    }

    fn attributor() -> X11OriginAttributor {
        X11OriginAttributor::new(DOMAIN, host_generation(), endpoint())
    }

    fn origin(owner_ref: u64, window_generation: u64) -> X11EventOrigin {
        X11EventOrigin {
            window_generation,
            window_owner_ref: owner_ref,
            request_client_ref: 0,
        }
    }

    fn upsert(instance_generation: u64, xid: u32, gen: u64, owner_ref: u64) -> X11OriginEvent {
        X11OriginEvent {
            instance_generation,
            tag: EVENT_TAG_SURFACE_UPSERT,
            origin: origin(owner_ref, gen),
            payload: X11OriginPayload::SurfaceUpsert {
                xid,
                window_generation: gen,
                width: 320,
                height: 240,
            },
            lease_token: None,
        }
    }

    fn frame(
        instance_generation: u64,
        xid: u32,
        gen: u64,
        owner_ref: u64,
        sequence: u64,
        token: u64,
    ) -> X11OriginEvent {
        X11OriginEvent {
            instance_generation,
            tag: EVENT_TAG_FRAME,
            origin: origin(owner_ref, gen),
            payload: X11OriginPayload::Frame {
                surface: 77,
                window_generation: gen,
                xid,
                frame_sequence: sequence,
                width: 320,
                height: 240,
                stride_bytes: 1280,
                content_digest: Some(0xfeed),
            },
            lease_token: Some(token),
        }
    }

    fn hide(instance_generation: u64, xid: u32, gen: u64, owner_ref: u64) -> X11OriginEvent {
        X11OriginEvent {
            instance_generation,
            tag: 6,
            origin: origin(owner_ref, gen),
            payload: X11OriginPayload::SurfaceHide {
                xid,
                window_generation: gen,
            },
            lease_token: None,
        }
    }

    fn destroy(instance_generation: u64, xid: u32, gen: u64, owner_ref: u64) -> X11OriginEvent {
        X11OriginEvent {
            instance_generation,
            tag: 7,
            origin: origin(owner_ref, gen),
            payload: X11OriginPayload::SurfaceDestroy {
                xid,
                window_generation: gen,
            },
            lease_token: None,
        }
    }

    #[test]
    fn paired_connection_reports_only_a_visible_frame_it_owns() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 900));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].launch_id, launch);
        assert_eq!(observations[0].owner, owner);
        assert_eq!(observations[0].window, 100);
        assert_eq!(observations[0].view, 7);
        assert_eq!(observations[0].revision, 1);
        assert_eq!(observations[0].content_digest, 0xfeed);
        assert_eq!(observations[0].lease_token, Some(900));
        assert!(backend.settled.is_empty());

        let second = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert!(second.is_empty());
    }

    #[test]
    fn hidden_destroyed_and_revoked_x11_windows_are_reported_for_retirement() {
        let launch = launch_id(1);
        let owner = process(10);
        let paired_access = access(vec![(launch, owner)]);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);

        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 901));
        assert_eq!(
            found
                .synchronize(&mut backend, &paired_access)
                .unwrap()
                .len(),
            1
        );
        assert!(found.take_window_removals().is_empty());

        backend.push(hide(3, 100, 7, 41));
        assert!(found
            .synchronize(&mut backend, &paired_access)
            .unwrap()
            .is_empty());
        let hidden = found.take_window_removals();
        assert_eq!(hidden.len(), 1);
        assert_eq!((hidden[0].window, hidden[0].view), (100, 7));

        backend.push(upsert(3, 101, 8, 41));
        backend.push(frame(3, 101, 8, 41, 1, 902));
        assert_eq!(
            found
                .synchronize(&mut backend, &paired_access)
                .unwrap()
                .len(),
            1
        );
        backend.push(destroy(3, 101, 8, 41));
        assert!(found
            .synchronize(&mut backend, &paired_access)
            .unwrap()
            .is_empty());
        let destroyed = found.take_window_removals();
        assert_eq!(destroyed.len(), 1);
        assert_eq!((destroyed[0].window, destroyed[0].view), (101, 8));

        backend.push(upsert(3, 102, 9, 41));
        backend.push(frame(3, 102, 9, 41, 1, 903));
        assert_eq!(
            found
                .synchronize(&mut backend, &paired_access)
                .unwrap()
                .len(),
            1
        );
        assert!(found
            .synchronize(&mut backend, &access(vec![]))
            .unwrap()
            .is_empty());
        let revoked = found.take_window_removals();
        assert_eq!(revoked.len(), 1);
        assert_eq!((revoked[0].window, revoked[0].view), (102, 9));
    }

    #[test]
    fn two_apps_cannot_cross_prove_each_others_window() {
        let first = launch_id(1);
        let second = launch_id(2);
        let first_process = process(10);
        let second_process = process(11);
        let mut found = attributor();
        found
            .pair(
                first,
                first_process,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        found
            .pair(
                second,
                second_process,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 42,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41).live(42);
        // Window 200 belongs to the second app; the frame carries the first
        // app's owner reference, so neither launch may claim it.
        backend.push(upsert(3, 200, 8, 42));
        backend.push(frame(3, 200, 8, 41, 1, 901));
        let observations = found
            .synchronize(
                &mut backend,
                &access(vec![(first, first_process), (second, second_process)]),
            )
            .unwrap();
        assert!(observations.is_empty());
        assert_eq!(backend.settled, vec![(901, false)]);

        // The second app's own frame proves only the second launch.
        backend.push(frame(3, 200, 8, 42, 2, 902));
        let observations = found
            .synchronize(
                &mut backend,
                &access(vec![(first, first_process), (second, second_process)]),
            )
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].launch_id, second);
    }

    #[test]
    fn window_owner_swap_to_another_connection_leaves_the_swapped_launch_dispatched() {
        let first = launch_id(1);
        let second = launch_id(2);
        let first_process = process(10);
        let second_process = process(11);
        let mut found = attributor();
        found
            .pair(
                first,
                first_process,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        found
            .pair(
                second,
                second_process,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 42,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41).live(42);
        // A window created by the first connection is reported with the
        // second connection's owner reference.
        backend.push(upsert(3, 300, 9, 41));
        backend.push(frame(3, 300, 9, 42, 1, 903));
        let observations = found
            .synchronize(
                &mut backend,
                &access(vec![(first, first_process), (second, second_process)]),
            )
            .unwrap();
        assert!(observations.is_empty());
        assert_eq!(backend.settled, vec![(903, false)]);
    }

    #[test]
    fn setup_pending_reference_does_not_prove_a_window_until_live() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().state(41, X11ClientRefState::SetupPending);
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 904));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert!(observations.is_empty());
        assert_eq!(backend.settled, vec![(904, false)]);

        backend.states.insert(41, X11ClientRefState::Live);
        backend.push(frame(3, 100, 7, 41, 1, 905));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].launch_id, launch);
        assert_eq!(observations[0].lease_token, Some(905));
    }

    #[test]
    fn stale_reference_clears_pairing_and_stops_advancing_queued_frames() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 906));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert_eq!(observations.len(), 1);

        backend.states.insert(41, X11ClientRefState::Stale);
        backend.push(frame(3, 100, 7, 41, 2, 907));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert!(observations.is_empty());
        assert_eq!(found.active_connection_count(), 0);
        assert_eq!(backend.settled, vec![(907, false)]);
    }

    #[test]
    fn wrong_generation_dimensions_or_frame_sequence_is_not_presented() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);
        backend.push(upsert(3, 100, 7, 41));

        let mut mismatched = frame(3, 100, 7, 41, 1, 908);
        mismatched.origin.window_generation = 8;
        backend.push(mismatched);

        let mut wrong_size = frame(3, 100, 7, 41, 2, 909);
        if let X11OriginPayload::Frame { width, .. } = &mut wrong_size.payload {
            *width = 640;
        }
        backend.push(wrong_size);

        backend.push(frame(3, 100, 7, 41, 3, 910));
        backend.push(frame(3, 100, 7, 41, 3, 911));
        backend.push(frame(3, 100, 7, 41, 2, 912));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].revision, 3);
        assert_eq!(observations[0].lease_token, Some(910));
        assert_eq!(
            backend.settled,
            vec![(908, false), (909, false), (911, false), (912, false)]
        );
    }

    #[test]
    fn hide_and_destroy_consume_a_pending_frame_before_it_is_emitted() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 913));
        backend.push(hide(3, 100, 7, 41));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert!(observations.is_empty());
        assert_eq!(backend.settled, vec![(913, false)]);

        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 2, 914));
        backend.push(destroy(3, 100, 7, 41));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert!(observations.is_empty());
        assert_eq!(backend.settled, vec![(913, false), (914, false)]);
    }

    #[test]
    fn reconnect_requires_a_new_reference_and_new_pairing() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 915));
        assert_eq!(
            found
                .synchronize(&mut backend, &access(vec![(launch, owner)]))
                .unwrap()
                .len(),
            1
        );

        backend.states.insert(41, X11ClientRefState::Stale);
        assert!(found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap()
            .is_empty());
        assert_eq!(found.active_connection_count(), 0);

        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 42,
                },
            )
            .unwrap();
        backend.states.insert(42, X11ClientRefState::Live);
        // Old window events from the stale connection cannot prove the new one.
        backend.push(frame(3, 100, 7, 41, 2, 916));
        backend.push(upsert(3, 101, 10, 42));
        backend.push(frame(3, 101, 10, 42, 1, 917));
        let observations = found
            .synchronize(&mut backend, &access(vec![(launch, owner)]))
            .unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].window, 101);
        assert_eq!(observations[0].view, 10);
        assert_eq!(observations[0].lease_token, Some(917));
        assert!(backend.settled.contains(&(916, false)));
    }

    #[test]
    fn pairing_refuses_zero_and_rebinding_a_reference() {
        let first = launch_id(1);
        let second = launch_id(2);
        let owner = process(10);
        let mut found = attributor();
        assert_eq!(
            found.pair(
                first,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 0,
                }
            ),
            Err(OriginError::ZeroReference)
        );
        found
            .pair(
                first,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        assert_eq!(
            found.pair(
                second,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                }
            ),
            Err(OriginError::ReferenceAlreadyPaired)
        );
        // One launch may hold several individually verified connections.
        found
            .pair(
                first,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 42,
                },
            )
            .unwrap();
        assert_eq!(found.active_connection_count(), 2);
    }

    #[test]
    fn revoked_or_non_unique_launch_access_clears_pairing() {
        let launch = launch_id(1);
        let owner = process(10);
        let mut found = attributor();
        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        let mut backend = FakeBackend::default().live(41);
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 918));

        assert!(found
            .synchronize(&mut backend, &access(Vec::new()))
            .unwrap()
            .is_empty());
        assert_eq!(found.active_connection_count(), 0);
        assert_eq!(backend.settled, vec![(918, false)]);

        found
            .pair(
                launch,
                owner,
                endpoint(),
                X11ClientRef {
                    instance_generation: 3,
                    connection_ref: 41,
                },
            )
            .unwrap();
        backend.push(upsert(3, 100, 7, 41));
        backend.push(frame(3, 100, 7, 41, 1, 919));
        let duplicated = access(vec![(launch, owner), (launch, owner)]);
        assert!(found
            .synchronize(&mut backend, &duplicated)
            .unwrap()
            .is_empty());
        assert_eq!(found.active_connection_count(), 0);
        assert!(backend.settled.contains(&(919, false)));
    }
}
