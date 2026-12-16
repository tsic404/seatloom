use seatloom_protocol::{
    BufferDestroyed, BufferRetired, BufferReusable, CapabilitiesChanged, Discarded, Message,
    OutputsChanged, Presented, Reason, Revoked,
};

/// An asynchronous protocol event delivered to the SDK caller. `event_id` is
/// strictly increasing per connection for protocol events; connection-level
/// errors synthesized from `ERROR` responses carry zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub event_id: u64,
    pub request_id: u64,
    pub kind: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    Accepted {
        frame_id: u64,
        snapshot_id: u64,
        request_complete: bool,
    },
    Presented {
        frame_id: u64,
        snapshot_id: u64,
        output_id: u64,
        output_generation: u32,
        output_frame_id: u64,
        monotonic_time_ns: u64,
        request_complete: bool,
    },
    Discarded {
        frame_id: u64,
        snapshot_id: u64,
        reason: seatloom_protocol::DiscardReason,
        request_complete: bool,
    },
    BufferReusable {
        frame_id: u64,
        snapshot_id: u64,
        buffer_id: u64,
        buffer_generation: u32,
        ticket_id: u64,
        reason: seatloom_protocol::ReuseReason,
        request_complete: bool,
    },
    BufferRetired {
        buffer_id: u64,
        buffer_generation: u32,
        request_complete: bool,
    },
    BufferDestroyed {
        buffer_id: u64,
        buffer_generation: u32,
        request_complete: bool,
    },
    OutputsChanged {
        output_revision: u32,
        authorization_generation: u32,
    },
    CapabilitiesChanged {
        output_id: u64,
        output_generation: u32,
        capability_generation: u32,
        /// Effective capabilities for this connection after the change.
        capabilities: Vec<String>,
    },
    Revoked {
        domain_id: u64,
        authorization_generation: u32,
        barrier_id: u64,
        reason: Reason,
    },
    /// Normalized input routed to this producer by the system compositor.
    Input {
        device_id: u64,
        kind: seatloom_protocol::InputEventKind,
        code: u32,
        pressed: bool,
        x: i32,
        y: i32,
        contact_id: u32,
        phase: seatloom_protocol::TouchPhase,
    },
    /// An asynchronous request failed with a protocol error.
    Error {
        reason: Reason,
        detail: Option<String>,
        request_complete: bool,
    },
}

impl Event {
    pub fn from_message(message: &Message, request_id: u64) -> Option<Event> {
        let event = match message {
            Message::Accepted(accepted) => Event {
                event_id: accepted.event_id,
                request_id,
                kind: EventKind::Accepted {
                    frame_id: accepted.frame_id,
                    snapshot_id: accepted.snapshot_id,
                    request_complete: accepted.request_complete,
                },
            },
            Message::Presented(presented) => Event::from_presented(presented, request_id),
            Message::Discarded(discarded) => Event::from_discarded(discarded, request_id),
            Message::BufferReusable(reusable) => Event::from_reusable(reusable, request_id),
            Message::BufferRetired(retired) => Event::from_retired(retired, request_id),
            Message::BufferDestroyed(destroyed) => Event::from_destroyed(destroyed, request_id),
            Message::OutputsChanged(changed) => Event::from_outputs_changed(changed, request_id),
            Message::CapabilitiesChanged(changed) => {
                Event::from_capabilities_changed(changed, request_id)
            }
            Message::Revoked(revoked) => Event::from_revoked(revoked, request_id),
            Message::InputEvent(input) => Event {
                event_id: input.event_id,
                request_id,
                kind: EventKind::Input {
                    device_id: input.device_id,
                    kind: input.kind,
                    code: input.code,
                    pressed: input.pressed,
                    x: input.x,
                    y: input.y,
                    contact_id: input.contact_id,
                    phase: input.phase,
                },
            },
            Message::Error(error) if request_id != 0 => Event {
                event_id: 0,
                request_id,
                kind: EventKind::Error {
                    reason: error.reason,
                    detail: error.detail.clone(),
                    request_complete: error.request_complete,
                },
            },
            _ => return None,
        };
        Some(event)
    }

    fn from_presented(presented: &Presented, request_id: u64) -> Event {
        Event {
            event_id: presented.event_id,
            request_id,
            kind: EventKind::Presented {
                frame_id: presented.frame_id,
                snapshot_id: presented.snapshot_id,
                output_id: presented.output_id,
                output_generation: presented.output_generation,
                output_frame_id: presented.output_frame_id,
                monotonic_time_ns: presented.monotonic_time_ns,
                request_complete: presented.request_complete,
            },
        }
    }

    fn from_discarded(discarded: &Discarded, request_id: u64) -> Event {
        Event {
            event_id: discarded.event_id,
            request_id,
            kind: EventKind::Discarded {
                frame_id: discarded.frame_id,
                snapshot_id: discarded.snapshot_id,
                reason: discarded.reason,
                request_complete: discarded.request_complete,
            },
        }
    }

    fn from_reusable(reusable: &BufferReusable, request_id: u64) -> Event {
        Event {
            event_id: reusable.event_id,
            request_id,
            kind: EventKind::BufferReusable {
                frame_id: reusable.frame_id,
                snapshot_id: reusable.snapshot_id,
                buffer_id: reusable.buffer_id,
                buffer_generation: reusable.buffer_generation,
                ticket_id: reusable.ticket_id,
                reason: reusable.reason,
                request_complete: reusable.request_complete,
            },
        }
    }

    fn from_retired(retired: &BufferRetired, request_id: u64) -> Event {
        Event {
            event_id: retired.event_id,
            request_id,
            kind: EventKind::BufferRetired {
                buffer_id: retired.buffer_id,
                buffer_generation: retired.buffer_generation,
                request_complete: retired.request_complete,
            },
        }
    }

    fn from_destroyed(destroyed: &BufferDestroyed, request_id: u64) -> Event {
        Event {
            event_id: destroyed.event_id,
            request_id,
            kind: EventKind::BufferDestroyed {
                buffer_id: destroyed.buffer_id,
                buffer_generation: destroyed.buffer_generation,
                request_complete: destroyed.request_complete,
            },
        }
    }

    fn from_outputs_changed(changed: &OutputsChanged, request_id: u64) -> Event {
        Event {
            event_id: changed.event_id,
            request_id,
            kind: EventKind::OutputsChanged {
                output_revision: changed.output_revision,
                authorization_generation: changed.authorization_generation,
            },
        }
    }

    fn from_capabilities_changed(changed: &CapabilitiesChanged, request_id: u64) -> Event {
        Event {
            event_id: changed.event_id,
            request_id,
            kind: EventKind::CapabilitiesChanged {
                output_id: changed.output_id,
                output_generation: changed.output_generation,
                capability_generation: changed.capability_generation,
                capabilities: changed.capabilities.clone(),
            },
        }
    }

    fn from_revoked(revoked: &Revoked, request_id: u64) -> Event {
        Event {
            event_id: revoked.event_id,
            request_id,
            kind: EventKind::Revoked {
                domain_id: revoked.domain_id,
                authorization_generation: revoked.authorization_generation,
                barrier_id: revoked.barrier_id,
                reason: revoked.reason,
            },
        }
    }

    /// Whether this event completes its associated request.
    pub fn request_complete(&self) -> bool {
        match &self.kind {
            EventKind::Accepted { .. } => false,
            EventKind::Presented {
                request_complete, ..
            }
            | EventKind::Discarded {
                request_complete, ..
            }
            | EventKind::BufferReusable {
                request_complete, ..
            }
            | EventKind::BufferRetired {
                request_complete, ..
            }
            | EventKind::BufferDestroyed {
                request_complete, ..
            } => *request_complete,
            EventKind::OutputsChanged { .. }
            | EventKind::CapabilitiesChanged { .. }
            | EventKind::Revoked { .. }
            | EventKind::Input { .. } => false,
            EventKind::Error {
                request_complete, ..
            } => *request_complete,
        }
    }
}
