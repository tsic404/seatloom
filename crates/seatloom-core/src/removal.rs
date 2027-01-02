//! Device-authority Seat removal accounting (C-87-R1–R6).
//!
//! A removed Seat keeps its accounting until every old writer, plane, ticket
//! and device-return obligation is closed. Until then its runtime resources
//! stay retained and old references never become valid targets again.

use serde::{Deserialize, Serialize};

use crate::model::DeliveredEvents;

/// Safety budget from removal acceptance to a proven safe replacement or
/// stop-scan proof (C-87-R3). Crossing it without proof quarantines the
/// affected resources; it never deletes unsettled accounting.
pub const REMOVAL_SAFETY_BUDGET_NS: u64 = 500_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalSource {
    /// Device authority confirmed the Linux Seat disappeared.
    DeviceAuthority,
    /// Authorized logical Seat deletion or full deployment list deletion.
    LogicalDeletion,
}

impl RemovalSource {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "device_authority" | "device_removed" => Some(RemovalSource::DeviceAuthority),
            "logical_deletion" | "logical_delete" => Some(RemovalSource::LogicalDeletion),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalPhase {
    Retiring,
    Quarantined,
    Reclaimed,
}

/// Closure proofs M-2 aggregates from the real writers and planes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalClosureProof {
    pub input_route_closed: bool,
    pub challenge_closed: bool,
    pub old_frame_gate_closed: bool,
    pub capture_egress_closed: bool,
    pub remote_egress_closed: bool,
    pub safe_replacement: bool,
    pub stop_scan_proven: bool,
    pub device_returned: bool,
    pub read_tickets_isolated: bool,
}

impl RemovalClosureProof {
    pub fn complete() -> Self {
        RemovalClosureProof {
            input_route_closed: true,
            challenge_closed: true,
            old_frame_gate_closed: true,
            capture_egress_closed: true,
            remote_egress_closed: true,
            safe_replacement: true,
            stop_scan_proven: true,
            device_returned: true,
            read_tickets_isolated: true,
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.input_route_closed |= other.input_route_closed;
        self.challenge_closed |= other.challenge_closed;
        self.old_frame_gate_closed |= other.old_frame_gate_closed;
        self.capture_egress_closed |= other.capture_egress_closed;
        self.remote_egress_closed |= other.remote_egress_closed;
        self.safe_replacement |= other.safe_replacement;
        self.stop_scan_proven |= other.stop_scan_proven;
        self.device_returned |= other.device_returned;
        self.read_tickets_isolated |= other.read_tickets_isolated;
    }

    /// A safe surface replacement or a stop-scan proof keeps `retiring` past
    /// the safety budget; without either the Seat quarantines.
    pub fn safety_surface_proven(&self) -> bool {
        self.safe_replacement || self.stop_scan_proven
    }

    pub fn writers_closed(&self) -> bool {
        self.input_route_closed
            && self.challenge_closed
            && self.old_frame_gate_closed
            && self.capture_egress_closed
            && self.remote_egress_closed
    }

    pub fn all_obligations_met(&self) -> bool {
        self.writers_closed() && self.safety_surface_proven() && self.device_returned
    }

    /// True when no old read ticket still needs the isolation proof: either
    /// the proof was recorded or the ledger reports every ticket settled.
    fn read_tickets_settled(&self, read_tickets_open: bool) -> bool {
        !read_tickets_open || self.read_tickets_isolated
    }

    /// The closure obligations still missing for the removal to be reclaimed.
    /// `read_tickets_isolated` is only an obligation while an old read ticket
    /// is still open, so the caller passes the ledger's live ticket state
    /// rather than reporting an obligation the Engine already settled.
    pub fn unmet_obligations(&self, read_tickets_open: bool) -> Vec<&'static str> {
        let mut unmet = Vec::new();
        if !self.input_route_closed {
            unmet.push("input_route_closed");
        }
        if !self.challenge_closed {
            unmet.push("challenge_closed");
        }
        if !self.old_frame_gate_closed {
            unmet.push("old_frame_gate_closed");
        }
        if !self.capture_egress_closed {
            unmet.push("capture_egress_closed");
        }
        if !self.remote_egress_closed {
            unmet.push("remote_egress_closed");
        }
        if !self.safety_surface_proven() {
            unmet.push("stop_scan_or_safe_replacement");
        }
        if !self.device_returned {
            unmet.push("device_returned");
        }
        if !self.read_tickets_settled(read_tickets_open) {
            unmet.push("read_tickets_isolated");
        }
        unmet
    }

    /// The last closure milestone proven, in the order obligations close.
    /// `obligations_met` awaits settled read tickets as well, so an open
    /// ticket keeps the stage at the last proven safety milestone.
    pub fn last_proven_stage(&self, phase: RemovalPhase, read_tickets_open: bool) -> &'static str {
        if phase == RemovalPhase::Reclaimed {
            "reclaimed"
        } else if self.all_obligations_met() && self.read_tickets_settled(read_tickets_open) {
            "obligations_met"
        } else if self.safety_surface_proven() {
            "safety_surface_proven"
        } else if self.writers_closed() {
            "writers_closed"
        } else {
            "sealed"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRecord {
    pub seat_id: u64,
    pub seat_generation: u32,
    pub source: RemovalSource,
    pub discovery_instance: Option<u64>,
    pub accepted_at_ns: u64,
    pub deadline_ns: u64,
    pub phase: RemovalPhase,
    pub closure: RemovalClosureProof,
}

impl RemovalRecord {
    pub fn settled(&self) -> bool {
        self.phase == RemovalPhase::Reclaimed
    }

    /// True while this removal still constrains resources it released.
    pub fn constrains_resources(&self) -> bool {
        !self.settled()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalAcceptance {
    Accepted,
    Duplicate,
    Stale,
}

#[derive(Debug, Clone)]
pub struct SeatRemovalOutcome {
    pub acceptance: RemovalAcceptance,
    pub record: RemovalRecord,
    pub deliveries: Vec<DeliveredEvents>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalProgress {
    NotRemoved,
    StaleGeneration,
    Pending(RemovalPhase),
    Reclaimed,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proven_without_ticket_isolation() -> RemovalClosureProof {
        RemovalClosureProof {
            read_tickets_isolated: false,
            ..RemovalClosureProof::complete()
        }
    }

    #[test]
    fn read_ticket_obligation_follows_the_live_ledger_not_only_the_proof_bit() {
        let proof = proven_without_ticket_isolation();
        assert!(proof.unmet_obligations(false).is_empty());
        assert_eq!(
            proof.last_proven_stage(RemovalPhase::Retiring, false),
            "obligations_met"
        );
        assert_eq!(proof.unmet_obligations(true), vec!["read_tickets_isolated"]);
        assert_eq!(
            proof.last_proven_stage(RemovalPhase::Retiring, true),
            "safety_surface_proven"
        );

        let isolated = RemovalClosureProof::complete();
        assert!(isolated.unmet_obligations(true).is_empty());
        assert_eq!(
            isolated.last_proven_stage(RemovalPhase::Retiring, true),
            "obligations_met"
        );
    }
}
