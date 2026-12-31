//! Optional pixel read path: a separate negotiation, an authorized purpose,
//! a bounded sampling range and a held ticket. Settling a held ticket follows
//! only its original grant and can never act as a new read.

use serde::{Deserialize, Serialize};

use crate::identity::{
    CapabilityGeneration, InstanceGeneration, InstanceReference, MonotonicTick, ObjectGeneration,
    ObjectReference, Purpose, ReadTicketId,
};
use crate::view::LogicalRect;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SamplingRange {
    pub rect: LogicalRect,
}

impl SamplingRange {
    pub fn new(rect: LogicalRect) -> Self {
        Self { rect }
    }

    pub fn rect(&self) -> LogicalRect {
        self.rect
    }

    /// The sampling range stays inside the object rectangle it was granted
    /// against; touching edges is allowed.
    pub fn contained_by(&self, container: LogicalRect) -> bool {
        let right = self.rect.x + self.rect.width;
        let bottom = self.rect.y + self.rect.height;
        let container_right = container.x + container.width;
        let container_bottom = container.y + container.height;
        self.rect.x >= container.x
            && self.rect.y >= container.y
            && right <= container_right
            && bottom <= container_bottom
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ReadTicket {
    pub id: ReadTicketId,
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub object: ObjectReference,
    pub object_generation: ObjectGeneration,
    pub purpose: Purpose,
    pub capability_generation: CapabilityGeneration,
    pub sampling: SamplingRange,
    pub granted_at: MonotonicTick,
    pub expires_at: MonotonicTick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum PixelRejection {
    #[error("instance is unknown")]
    UnknownInstance,
    #[error("instance generation does not match the current activation")]
    WrongGeneration,
    #[error("instance is not active")]
    InstanceNotActive,
    #[error("instance has no active binding")]
    NotBound,
    #[error("pixel read capability was not negotiated")]
    NotNegotiated,
    #[error("pixel read purpose is not authorized by the binding")]
    PurposeNotAuthorized,
    #[error("object is not available for pixel reads")]
    ObjectNotAvailable,
    #[error("sampling range is outside the granted rectangle")]
    SamplingOutOfRange,
    #[error("pixel grant has expired")]
    Expired,
    #[error("object was retired before the read settled")]
    ObjectRetired,
    #[error("read ticket is unknown")]
    UnknownTicket,
    #[error("read ticket was already settled")]
    AlreadySettled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettledRead {
    pub ticket: ReadTicketId,
    pub object: ObjectReference,
    pub object_generation: ObjectGeneration,
    pub purpose: Purpose,
    pub sampling: SamplingRange,
    pub settled_at: MonotonicTick,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ReadTicketOutcome {
    Settled(SettledRead),
    Rejected(PixelRejection),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: f64, y: f64, width: f64, height: f64) -> LogicalRect {
        LogicalRect::new(x, y, width, height).expect("valid rect")
    }

    #[test]
    fn sampling_range_must_stay_inside_the_granted_rectangle() {
        let container = rect(10.0, 20.0, 100.0, 50.0);
        let inside = SamplingRange::new(rect(10.0, 20.0, 100.0, 50.0));
        assert!(inside.contained_by(container));
        let partial = SamplingRange::new(rect(50.0, 30.0, 10.0, 10.0));
        assert!(partial.contained_by(container));
        let past_right = SamplingRange::new(rect(100.0, 20.0, 20.0, 10.0));
        assert!(!past_right.contained_by(container));
        let before_top = SamplingRange::new(rect(10.0, 19.0, 10.0, 10.0));
        assert!(!before_top.contained_by(container));
    }

    #[test]
    fn sampling_range_round_trips_through_serde() {
        let range = SamplingRange::new(rect(1.0, 2.0, 3.0, 4.0));
        let json = serde_json::to_string(&range).expect("serialize");
        let back: SamplingRange = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, range);
        assert_eq!(back.rect(), rect(1.0, 2.0, 3.0, 4.0));
    }

    #[test]
    fn read_ticket_outcome_serializes_settlement_and_rejection() {
        let settled = ReadTicketOutcome::Settled(SettledRead {
            ticket: ReadTicketId::from_raw(4).expect("id"),
            object: ObjectReference::from_raw(9).expect("object"),
            object_generation: ObjectGeneration::from_raw(2).expect("generation"),
            purpose: Purpose::new("preview").expect("purpose"),
            sampling: SamplingRange::new(rect(0.0, 0.0, 2.0, 2.0)),
            settled_at: MonotonicTick::new(12),
        });
        let json = serde_json::to_string(&settled).expect("serialize");
        let back: ReadTicketOutcome = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, settled);
        let rejected = ReadTicketOutcome::Rejected(PixelRejection::Expired);
        let json = serde_json::to_string(&rejected).expect("serialize");
        let back: ReadTicketOutcome = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, rejected);
    }
}
