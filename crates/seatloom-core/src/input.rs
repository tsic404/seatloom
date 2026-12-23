//! Input authorization routing.
//!
//! Routing maps an input device to its Seat and then to that Seat's active
//! Domain producer. The system never receives window focus or hit-test
//! results; it only owns the device/seat/authorization/route generations.
//! Lock-screen input takes the trusted challenge path, and stale-generation
//! input is dropped instead of replayed after sealing.

use std::collections::HashMap;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputTrust {
    Ordinary,
    Trusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    Pointer,
    Keyboard,
    Touch,
    Other,
}

/// Touch contact lifecycle. Every touch payload carries its phase and
/// contact slot so receivers can track, end and cancel each contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchPhase {
    Down,
    Motion,
    Up,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum InputPayload {
    Key {
        code: u32,
        pressed: bool,
    },
    Button {
        button: u32,
        pressed: bool,
    },
    /// Relative pointer movement.
    Motion {
        dx: f64,
        dy: f64,
    },
    /// Absolute pointer position in the output coordinate space.
    MotionAbsolute {
        x: f64,
        y: f64,
    },
    Touch {
        contact_id: u32,
        phase: TouchPhase,
        x: f64,
        y: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEvent {
    pub device_id: u64,
    pub device_generation: u32,
    pub seat_id: u64,
    pub seat_generation: u32,
    pub route_generation: u32,
    pub authorization_generation: u32,
    pub trust: InputTrust,
    pub kind: InputKind,
    pub challenge_id: Option<u64>,
    pub challenge_generation: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropReason {
    UnknownDevice,
    StaleDeviceGeneration,
    SeatMismatch,
    StaleSeatGeneration,
    StaleRouteGeneration,
    Sealed,
    NoActiveProducer,
    StaleAuthorization,
    NoTrustedChallenge,
    StaleChallengeGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteTarget {
    DomainProducer {
        seat_id: u64,
        domain: u64,
        producer_id: u64,
        route_generation: u32,
        authorization_generation: u32,
        kind: InputKind,
    },
    TrustedChallenge {
        seat_id: u64,
        challenge_id: u64,
        challenge_generation: u32,
        kind: InputKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Routed(RouteTarget),
    Dropped(DropReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeviceBinding {
    seat_id: u64,
    device_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedChallenge {
    challenge_id: u64,
    challenge_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SeatRoute {
    seat_id: u64,
    seat_generation: u32,
    route_generation: u32,
    authorization_generation: u32,
    active_producer: Option<(u64, u64)>,
    sealed: bool,
    trusted: Option<TrustedChallenge>,
}

#[derive(Debug, Default)]
pub struct InputRouter {
    devices: HashMap<u64, DeviceBinding>,
    seats: HashMap<u64, SeatRoute>,
}

impl InputRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind_device(&mut self, device_id: u64, seat_id: u64, device_generation: u32) {
        self.devices.insert(
            device_id,
            DeviceBinding {
                seat_id,
                device_generation,
            },
        );
    }

    pub fn unbind_device(&mut self, device_id: u64) -> bool {
        self.devices.remove(&device_id).is_some()
    }

    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    fn seat_route_mut(&mut self, seat_id: u64, seat_generation: u32) -> &mut SeatRoute {
        self.seats.entry(seat_id).or_insert(SeatRoute {
            seat_id,
            seat_generation,
            route_generation: 0,
            authorization_generation: 0,
            active_producer: None,
            sealed: true,
            trusted: None,
        })
    }

    /// Open the ordinary route after the Seat reached `desktop`, the producer
    /// is active and the first frame was actually presented.
    pub fn open_normal_route(
        &mut self,
        seat_id: u64,
        seat_generation: u32,
        domain: u64,
        producer_id: u64,
        authorization_generation: u32,
    ) -> u32 {
        let route = self.seat_route_mut(seat_id, seat_generation);
        route.seat_generation = seat_generation;
        route.route_generation += 1;
        route.authorization_generation = authorization_generation;
        route.active_producer = Some((domain, producer_id));
        route.sealed = false;
        route.route_generation
    }

    /// Seal ordinary input immediately. The trusted challenge path remains
    /// independently controlled, and old input events become stale by route
    /// generation rather than being buffered for later.
    pub fn seal_normal(&mut self, seat_id: u64) -> u32 {
        let entry = self.seats.entry(seat_id).or_insert(SeatRoute {
            seat_id,
            seat_generation: 0,
            route_generation: 0,
            authorization_generation: 0,
            active_producer: None,
            sealed: true,
            trusted: None,
        });
        entry.route_generation += 1;
        entry.sealed = true;
        entry.active_producer = None;
        entry.route_generation
    }

    /// Seal ordinary input only when the current route belongs to `domain`.
    /// A renderer loss in another domain must not interrupt this route.
    pub fn seal_domain_route(&mut self, seat_id: u64, domain: u64) -> Option<u32> {
        let entry = self.seats.get_mut(&seat_id)?;
        if entry
            .active_producer
            .is_none_or(|(active, _)| active != domain)
        {
            return None;
        }
        entry.route_generation += 1;
        entry.sealed = true;
        entry.active_producer = None;
        Some(entry.route_generation)
    }

    pub fn seal_all(&mut self, seat_id: u64) -> u32 {
        let entry = self.seats.entry(seat_id).or_insert(SeatRoute {
            seat_id,
            seat_generation: 0,
            route_generation: 0,
            authorization_generation: 0,
            active_producer: None,
            sealed: true,
            trusted: None,
        });
        entry.route_generation += 1;
        entry.sealed = true;
        entry.active_producer = None;
        entry.trusted = None;
        entry.route_generation
    }

    pub fn bind_trusted_challenge(
        &mut self,
        seat_id: u64,
        seat_generation: u32,
        challenge_id: u64,
        challenge_generation: u32,
    ) -> u32 {
        let route = self.seat_route_mut(seat_id, seat_generation);
        route.seat_generation = seat_generation;
        route.route_generation += 1;
        route.trusted = Some(TrustedChallenge {
            challenge_id,
            challenge_generation,
        });
        route.route_generation
    }

    pub fn clear_trusted_challenge(&mut self, seat_id: u64) -> u32 {
        let entry = self.seats.entry(seat_id).or_insert(SeatRoute {
            seat_id,
            seat_generation: 0,
            route_generation: 0,
            authorization_generation: 0,
            active_producer: None,
            sealed: true,
            trusted: None,
        });
        entry.route_generation += 1;
        entry.trusted = None;
        entry.route_generation
    }

    pub fn is_normal_sealed(&self, seat_id: u64) -> bool {
        self.seats
            .get(&seat_id)
            .map(|route| route.sealed)
            .unwrap_or(true)
    }

    pub fn route_generation(&self, seat_id: u64) -> u32 {
        self.seats
            .get(&seat_id)
            .map(|route| route.route_generation)
            .unwrap_or(0)
    }

    /// Current active producer target on the open ordinary route.
    pub fn active_producer(&self, seat_id: u64) -> Option<(u64, u64)> {
        self.seats
            .get(&seat_id)
            .filter(|route| !route.sealed)
            .and_then(|route| route.active_producer)
    }

    /// Current trusted challenge bound on this Seat, if any.
    pub fn active_trusted_challenge(&self, seat_id: u64) -> Option<(u64, u32)> {
        self.seats
            .get(&seat_id)
            .and_then(|route| route.trusted.as_ref())
            .map(|challenge| (challenge.challenge_id, challenge.challenge_generation))
    }

    pub fn route(&self, event: &InputEvent) -> RouteDecision {
        let Some(device) = self.devices.get(&event.device_id) else {
            return RouteDecision::Dropped(DropReason::UnknownDevice);
        };
        if device.device_generation != event.device_generation {
            return RouteDecision::Dropped(DropReason::StaleDeviceGeneration);
        }
        if device.seat_id != event.seat_id {
            return RouteDecision::Dropped(DropReason::SeatMismatch);
        }
        let Some(route) = self.seats.get(&event.seat_id) else {
            return RouteDecision::Dropped(DropReason::Sealed);
        };
        if event.seat_generation != route.seat_generation {
            return RouteDecision::Dropped(DropReason::StaleSeatGeneration);
        }
        if event.route_generation != route.route_generation {
            return RouteDecision::Dropped(DropReason::StaleRouteGeneration);
        }
        match event.trust {
            InputTrust::Ordinary => {
                if route.sealed {
                    return RouteDecision::Dropped(DropReason::Sealed);
                }
                if event.authorization_generation != route.authorization_generation {
                    return RouteDecision::Dropped(DropReason::StaleAuthorization);
                }
                let Some((domain, producer_id)) = route.active_producer else {
                    return RouteDecision::Dropped(DropReason::NoActiveProducer);
                };
                RouteDecision::Routed(RouteTarget::DomainProducer {
                    seat_id: route.seat_id,
                    domain,
                    producer_id,
                    route_generation: route.route_generation,
                    authorization_generation: route.authorization_generation,
                    kind: event.kind,
                })
            }
            InputTrust::Trusted => {
                let Some((challenge_id, challenge_generation)) =
                    event.challenge_id.zip(event.challenge_generation)
                else {
                    return RouteDecision::Dropped(DropReason::NoTrustedChallenge);
                };
                let Some(trusted) = &route.trusted else {
                    return RouteDecision::Dropped(DropReason::NoTrustedChallenge);
                };
                if trusted.challenge_id != challenge_id {
                    return RouteDecision::Dropped(DropReason::NoTrustedChallenge);
                }
                if trusted.challenge_generation != challenge_generation {
                    return RouteDecision::Dropped(DropReason::StaleChallengeGeneration);
                }
                RouteDecision::Routed(RouteTarget::TrustedChallenge {
                    seat_id: route.seat_id,
                    challenge_id,
                    challenge_generation,
                    kind: event.kind,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(device_id: u64, seat_id: u64, route_generation: u32, trust: InputTrust) -> InputEvent {
        InputEvent {
            device_id,
            device_generation: 1,
            seat_id,
            seat_generation: 1,
            route_generation,
            authorization_generation: 3,
            trust,
            kind: InputKind::Keyboard,
            challenge_id: Some(40),
            challenge_generation: Some(2),
        }
    }

    #[test]
    fn device_routes_to_seat_active_domain_producer() {
        let mut router = InputRouter::new();
        router.bind_device(10, 1, 1);
        let route = router.open_normal_route(1, 1, 7, 9, 3);
        assert_eq!(route, 1);
        assert!(!router.is_normal_sealed(1));
        match router.route(&event(10, 1, route, InputTrust::Ordinary)) {
            RouteDecision::Routed(RouteTarget::DomainProducer {
                seat_id,
                domain,
                producer_id,
                authorization_generation,
                kind,
                ..
            }) => {
                assert_eq!(seat_id, 1);
                assert_eq!(domain, 7);
                assert_eq!(producer_id, 9);
                assert_eq!(authorization_generation, 3);
                assert_eq!(kind, InputKind::Keyboard);
            }
            other => panic!("expected producer route, got {other:?}"),
        }
        // The route target carries no window focus or hit-test object.
        let debug = format!(
            "{:?}",
            router.route(&event(10, 1, route, InputTrust::Ordinary))
        );
        assert!(!debug.contains("focus"));
        assert!(!debug.contains("hit"));

        assert_eq!(
            router.route(&event(11, 1, route, InputTrust::Ordinary)),
            RouteDecision::Dropped(DropReason::UnknownDevice)
        );
        let mut stale_device = event(10, 1, route, InputTrust::Ordinary);
        stale_device.device_generation = 0;
        assert_eq!(
            router.route(&stale_device),
            RouteDecision::Dropped(DropReason::StaleDeviceGeneration)
        );
        let wrong_seat = event(10, 2, route, InputTrust::Ordinary);
        assert_eq!(
            router.route(&wrong_seat),
            RouteDecision::Dropped(DropReason::SeatMismatch)
        );
        let mut stale_seat = event(10, 1, route, InputTrust::Ordinary);
        stale_seat.seat_generation = 2;
        assert_eq!(
            router.route(&stale_seat),
            RouteDecision::Dropped(DropReason::StaleSeatGeneration)
        );
        let mut stale_route = event(10, 1, route, InputTrust::Ordinary);
        stale_route.authorization_generation = 2;
        assert_eq!(
            router.route(&stale_route),
            RouteDecision::Dropped(DropReason::StaleAuthorization)
        );
        assert!(router.unbind_device(10));
        assert_eq!(router.device_count(), 0);
        assert!(!router.unbind_device(10));
    }

    #[test]
    fn sealed_input_never_replays_and_trusted_challenge_path_survives() {
        let mut router = InputRouter::new();
        router.bind_device(10, 1, 1);
        let old_route = router.open_normal_route(1, 1, 7, 9, 3);
        router.bind_trusted_challenge(1, 1, 40, 2);
        let locked_route = router.route_generation(1);
        assert_eq!(
            locked_route,
            old_route + 1,
            "binding trusted challenge invalidates old ordinary route"
        );

        let sealed = router.seal_normal(1);
        assert!(router.is_normal_sealed(1));
        assert_eq!(sealed, locked_route + 1);
        let old_input = event(10, 1, old_route, InputTrust::Ordinary);
        assert_eq!(
            router.route(&old_input),
            RouteDecision::Dropped(DropReason::StaleRouteGeneration)
        );
        let current_sealed = event(10, 1, sealed, InputTrust::Ordinary);
        assert_eq!(
            router.route(&current_sealed),
            RouteDecision::Dropped(DropReason::Sealed)
        );

        // Locked input reaches only the trusted challenge path.
        match router.route(&event(10, 1, sealed, InputTrust::Trusted)) {
            RouteDecision::Routed(RouteTarget::TrustedChallenge {
                seat_id,
                challenge_id,
                challenge_generation,
                ..
            }) => {
                assert_eq!(seat_id, 1);
                assert_eq!(challenge_id, 40);
                assert_eq!(challenge_generation, 2);
            }
            other => panic!("expected trusted challenge, got {other:?}"),
        }
        let mut stale_challenge = event(10, 1, sealed, InputTrust::Trusted);
        stale_challenge.challenge_generation = Some(1);
        assert_eq!(
            router.route(&stale_challenge),
            RouteDecision::Dropped(DropReason::StaleChallengeGeneration)
        );
        let mut no_challenge = event(10, 1, sealed, InputTrust::Trusted);
        no_challenge.challenge_id = None;
        assert_eq!(
            router.route(&no_challenge),
            RouteDecision::Dropped(DropReason::NoTrustedChallenge)
        );

        // Reopening the route gives a new generation; events from before the
        // seal remain stale and are not replayed into the new producer.
        let new_route = router.open_normal_route(1, 1, 7, 10, 4);
        assert_eq!(
            router.route(&old_input),
            RouteDecision::Dropped(DropReason::StaleRouteGeneration)
        );
        let mut new_input = event(10, 1, new_route, InputTrust::Ordinary);
        new_input.authorization_generation = 4;
        match router.route(&new_input) {
            RouteDecision::Routed(RouteTarget::DomainProducer { producer_id, .. }) => {
                assert_eq!(producer_id, 10)
            }
            other => panic!("expected new producer, got {other:?}"),
        }
        assert_eq!(router.seal_all(1), new_route + 1);
        assert_eq!(
            router.route(&event(10, 1, new_route + 1, InputTrust::Trusted)),
            RouteDecision::Dropped(DropReason::NoTrustedChallenge)
        );
    }
}
