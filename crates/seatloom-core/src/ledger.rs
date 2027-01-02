//! Read-ticket ledger.
//!
//! `ACCEPTED`, `PRESENTED` and `BUFFER_REUSABLE` are separate facts owned by
//! this ledger. A frame is presented only from matching physical flip
//! evidence, and its storage is reusable only after every GPU, copy, scanout
//! and capture reader ticket has settled. Missing evidence keeps a ticket open
//! or quarantined; it never yields an early reuse result.

use std::collections::HashMap;

use serde::Serialize;
use thiserror::Error;

use seatloom_protocol::{DiscardReason, Reason};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsumerKind {
    Gpu,
    Copy,
    Scanout,
    Capture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderEvidence {
    GpuComplete,
    CopyComplete,
    ScanoutComplete,
    CaptureComplete,
}

impl ReaderEvidence {
    pub fn consumer_kind(self) -> ConsumerKind {
        match self {
            ReaderEvidence::GpuComplete => ConsumerKind::Gpu,
            ReaderEvidence::CopyComplete => ConsumerKind::Copy,
            ReaderEvidence::ScanoutComplete => ConsumerKind::Scanout,
            ReaderEvidence::CaptureComplete => ConsumerKind::Capture,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareFlipEvidence {
    pub output_frame_id: u64,
    pub monotonic_time_ns: u64,
    pub output_generation: u32,
    /// Trusted layers the flip actually committed.
    pub layer_ids: Vec<u64>,
    /// Backend commit sequence associated with this flip.
    pub submission_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameMeta {
    pub frame_id: u64,
    pub snapshot_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    pub layout_generation: u32,
    pub producer_generation: u32,
    pub authorization_generation: u32,
    pub device_generation: u32,
    pub buffer_generation: u32,
    /// Trusted layer set approved when the frame's path was selected.
    pub trusted_layer_ids: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketStatus {
    Open,
    InFlight,
    Released,
    Quarantined,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderTicket {
    pub ticket_id: u64,
    pub frame_id: u64,
    pub consumer_kind: ConsumerKind,
    pub output_generation: u32,
    pub status: TicketStatus,
    pub accepted_at_ns: u64,
    pub settled_at_ns: Option<u64>,
}

impl ReaderTicket {
    pub fn is_open(&self) -> bool {
        matches!(self.status, TicketStatus::Open | TicketStatus::InFlight)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameLedger {
    pub meta: FrameMeta,
    pub presented: Option<HardwareFlipEvidence>,
    pub discard_reason: Option<DiscardReason>,
    pub isolated: bool,
    pub tickets: Vec<ReaderTicket>,
}

impl FrameLedger {
    pub fn all_readers_released(&self) -> bool {
        self.tickets
            .iter()
            .all(|ticket| ticket.status == TicketStatus::Released)
    }

    pub fn open_ticket_ids(&self) -> Vec<u64> {
        self.tickets
            .iter()
            .filter(|ticket| ticket.is_open())
            .map(|ticket| ticket.ticket_id)
            .collect()
    }

    pub fn quarantined_ticket_ids(&self) -> Vec<u64> {
        self.tickets
            .iter()
            .filter(|ticket| ticket.status == TicketStatus::Quarantined)
            .map(|ticket| ticket.ticket_id)
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlipOutcome {
    Confirmed,
    Duplicate,
    Rejected(Reason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettleOutcome {
    Settled {
        frame_id: u64,
        consumer_kind: ConsumerKind,
        all_readers_released: bool,
    },
    Duplicate,
    StaleGeneration,
    WrongEvidence,
    Quarantined,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscardOutcome {
    Discarded {
        released_tickets: Vec<u64>,
        all_readers_released: bool,
    },
    AlreadyPresented,
    AlreadyDiscarded,
    Executing,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseOutcome {
    Pending,
    Reusable,
    Isolated,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LedgerError {
    #[error("frame already exists")]
    DuplicateFrame,
    #[error("unknown frame")]
    UnknownFrame,
    #[error("frame no longer accepts readers")]
    FrameClosed,
}

#[derive(Debug, Default)]
pub struct TicketLedger {
    frames: HashMap<u64, FrameLedger>,
    ticket_to_frame: HashMap<u64, u64>,
    next_ticket_id: u64,
}

impl TicketLedger {
    pub fn new() -> Self {
        TicketLedger {
            frames: HashMap::new(),
            ticket_to_frame: HashMap::new(),
            next_ticket_id: 1,
        }
    }

    pub fn accept_frame(
        &mut self,
        meta: FrameMeta,
        readers: &[ConsumerKind],
        now_ns: u64,
    ) -> Result<Vec<ReaderTicket>, LedgerError> {
        if self.frames.contains_key(&meta.frame_id) {
            return Err(LedgerError::DuplicateFrame);
        }
        let mut tickets = Vec::with_capacity(readers.len());
        for kind in readers {
            let ticket_id = self.next_ticket_id;
            self.next_ticket_id += 1;
            let ticket = ReaderTicket {
                ticket_id,
                frame_id: meta.frame_id,
                consumer_kind: *kind,
                output_generation: meta.output_generation,
                status: TicketStatus::Open,
                accepted_at_ns: now_ns,
                settled_at_ns: None,
            };
            self.ticket_to_frame.insert(ticket_id, meta.frame_id);
            tickets.push(ticket.clone());
        }
        self.frames.insert(
            meta.frame_id,
            FrameLedger {
                meta,
                presented: None,
                discard_reason: None,
                isolated: false,
                tickets: tickets.clone(),
            },
        );
        Ok(tickets)
    }

    /// Open an additional reader on an already accepted frame. Used when the
    /// system switches a frame to a path that reads the source storage before
    /// the backend performs that read.
    pub fn add_reader(
        &mut self,
        frame_id: u64,
        kind: ConsumerKind,
        now_ns: u64,
    ) -> Result<ReaderTicket, LedgerError> {
        let output_generation = {
            let frame = self
                .frames
                .get(&frame_id)
                .ok_or(LedgerError::UnknownFrame)?;
            if frame.isolated
                || frame.discard_reason.is_some()
                || frame.presented.is_some()
                || frame
                    .tickets
                    .iter()
                    .any(|ticket| ticket.status == TicketStatus::Released)
            {
                return Err(LedgerError::FrameClosed);
            }
            frame.meta.output_generation
        };
        let ticket_id = self.next_ticket_id;
        self.next_ticket_id += 1;
        let ticket = ReaderTicket {
            ticket_id,
            frame_id,
            consumer_kind: kind,
            output_generation,
            status: TicketStatus::Open,
            accepted_at_ns: now_ns,
            settled_at_ns: None,
        };
        self.frames
            .get_mut(&frame_id)
            .expect("frame checked above")
            .tickets
            .push(ticket.clone());
        self.ticket_to_frame.insert(ticket_id, frame_id);
        Ok(ticket)
    }

    pub fn frame(&self, frame_id: u64) -> Option<&FrameLedger> {
        self.frames.get(&frame_id)
    }

    pub fn ticket(&self, ticket_id: u64) -> Option<&ReaderTicket> {
        let frame_id = self.ticket_to_frame.get(&ticket_id)?;
        self.frames
            .get(frame_id)?
            .tickets
            .iter()
            .find(|ticket| ticket.ticket_id == ticket_id)
    }

    pub fn tickets_for_frame(&self, frame_id: u64) -> Option<&[ReaderTicket]> {
        self.frames
            .get(&frame_id)
            .map(|frame| frame.tickets.as_slice())
    }

    /// Copy readers are settled only when every copy ticket across every
    /// frame is explicitly released. An open, in-flight or quarantined copy
    /// ticket keeps the old generation's copies unsettled.
    pub fn copies_settled(&self) -> bool {
        self.frames.values().all(|frame| {
            frame
                .tickets
                .iter()
                .filter(|ticket| ticket.consumer_kind == ConsumerKind::Copy)
                .all(|ticket| ticket.status == TicketStatus::Released)
        })
    }

    pub fn first_ticket_for_frame(&self, frame_id: u64) -> Option<u64> {
        self.frames
            .get(&frame_id)
            .and_then(|frame| frame.tickets.first())
            .map(|ticket| ticket.ticket_id)
    }

    /// Move a frame's readers from queued/open to in-flight.
    pub fn start_execution(&mut self, frame_id: u64, accepted: bool) -> Result<(), LedgerError> {
        let frame = self
            .frames
            .get_mut(&frame_id)
            .ok_or(LedgerError::UnknownFrame)?;
        if accepted && frame.discard_reason.is_none() && !frame.isolated {
            for ticket in &mut frame.tickets {
                if ticket.status == TicketStatus::Open {
                    ticket.status = TicketStatus::InFlight;
                }
            }
        }
        Ok(())
    }

    pub fn record_flip(
        &mut self,
        frame_id: u64,
        evidence: HardwareFlipEvidence,
        current_output_generation: u32,
    ) -> FlipOutcome {
        let Some(frame) = self.frames.get_mut(&frame_id) else {
            return FlipOutcome::Rejected(Reason::Unavailable);
        };
        if frame.isolated {
            return FlipOutcome::Rejected(Reason::Unavailable);
        }
        if frame.discard_reason.is_some() {
            return FlipOutcome::Rejected(Reason::Conflict);
        }
        if evidence.output_generation != frame.meta.output_generation
            || evidence.output_generation != current_output_generation
        {
            return FlipOutcome::Rejected(Reason::Unavailable);
        }
        if evidence.submission_sequence != frame.meta.snapshot_id
            || evidence.layer_ids != frame.meta.trusted_layer_ids
        {
            return FlipOutcome::Rejected(Reason::Conflict);
        }
        if let Some(previous) = &frame.presented {
            if previous.output_frame_id == evidence.output_frame_id {
                return FlipOutcome::Duplicate;
            }
            return FlipOutcome::Rejected(Reason::Conflict);
        }
        frame.presented = Some(evidence);
        FlipOutcome::Confirmed
    }

    pub fn settle_reader(
        &mut self,
        ticket_id: u64,
        evidence: ReaderEvidence,
        observed_generation: u32,
        now_ns: u64,
    ) -> SettleOutcome {
        let Some(frame_id) = self.ticket_to_frame.get(&ticket_id).copied() else {
            return SettleOutcome::Unknown;
        };
        let Some(frame) = self.frames.get_mut(&frame_id) else {
            return SettleOutcome::Unknown;
        };
        let Some(ticket) = frame
            .tickets
            .iter_mut()
            .find(|ticket| ticket.ticket_id == ticket_id)
        else {
            return SettleOutcome::Unknown;
        };
        match ticket.status {
            TicketStatus::Released => return SettleOutcome::Duplicate,
            TicketStatus::Quarantined => return SettleOutcome::Quarantined,
            TicketStatus::Open | TicketStatus::InFlight => {}
        }
        if observed_generation != ticket.output_generation {
            return SettleOutcome::StaleGeneration;
        }
        if evidence.consumer_kind() != ticket.consumer_kind {
            return SettleOutcome::WrongEvidence;
        }
        let consumer_kind = ticket.consumer_kind;
        ticket.status = TicketStatus::Released;
        ticket.settled_at_ns = Some(now_ns);
        let all_readers_released = frame.all_readers_released();
        SettleOutcome::Settled {
            frame_id,
            consumer_kind,
            all_readers_released,
        }
    }

    /// Discard a queued frame that has not started executing. Open readers
    /// are released (there is no consumer to wait for); in-flight readers are
    /// never released by a discard.
    pub fn discard_unstarted(&mut self, frame_id: u64, reason: DiscardReason) -> DiscardOutcome {
        let Some(frame) = self.frames.get_mut(&frame_id) else {
            return DiscardOutcome::Unknown;
        };
        if frame.presented.is_some() {
            return DiscardOutcome::AlreadyPresented;
        }
        if frame.discard_reason.is_some() {
            return DiscardOutcome::AlreadyDiscarded;
        }
        if frame
            .tickets
            .iter()
            .any(|ticket| ticket.status == TicketStatus::InFlight)
        {
            return DiscardOutcome::Executing;
        }
        frame.discard_reason = Some(reason);
        let mut released_tickets = Vec::new();
        for ticket in &mut frame.tickets {
            if ticket.status == TicketStatus::Open {
                ticket.status = TicketStatus::Released;
                released_tickets.push(ticket.ticket_id);
            }
        }
        DiscardOutcome::Discarded {
            released_tickets,
            all_readers_released: frame.all_readers_released(),
        }
    }

    /// Mark unproven readers as quarantined. Quarantined readers never
    /// settle into reusable storage, even if a late completion arrives.
    pub fn quarantine_frame(&mut self, frame_id: u64) -> Vec<u64> {
        let Some(frame) = self.frames.get_mut(&frame_id) else {
            return Vec::new();
        };
        frame.isolated = true;
        let mut quarantined = Vec::new();
        for ticket in &mut frame.tickets {
            if ticket.is_open() {
                ticket.status = TicketStatus::Quarantined;
                quarantined.push(ticket.ticket_id);
            }
        }
        quarantined
    }

    /// Mark a frame's storage isolated while leaving its reader tickets
    /// intact. Late completions may still settle the original account, but
    /// the storage never becomes reusable.
    pub fn isolate_frame(&mut self, frame_id: u64) -> bool {
        let Some(frame) = self.frames.get_mut(&frame_id) else {
            return false;
        };
        frame.isolated = true;
        true
    }

    /// Quarantine only the scanout reader after actual output stop evidence.
    /// Copy, capture and GPU obligations stay open until their own evidence
    /// arrives, so scanout stop and media closure remain separately provable.
    pub fn quarantine_scanout(&mut self, frame_id: u64) -> Vec<u64> {
        let Some(frame) = self.frames.get_mut(&frame_id) else {
            return Vec::new();
        };
        frame.isolated = true;
        let mut quarantined = Vec::new();
        for ticket in &mut frame.tickets {
            if ticket.consumer_kind == ConsumerKind::Scanout && ticket.is_open() {
                ticket.status = TicketStatus::Quarantined;
                quarantined.push(ticket.ticket_id);
            }
        }
        quarantined
    }

    pub fn reuse_outcome(&self, frame_id: u64) -> ReuseOutcome {
        let Some(frame) = self.frames.get(&frame_id) else {
            return ReuseOutcome::Pending;
        };
        if frame.isolated
            || frame
                .tickets
                .iter()
                .any(|ticket| ticket.status == TicketStatus::Quarantined)
        {
            return ReuseOutcome::Isolated;
        }
        if !frame.all_readers_released() {
            return ReuseOutcome::Pending;
        }
        if frame.presented.is_some() || frame.discard_reason.is_some() {
            ReuseOutcome::Reusable
        } else {
            // Every reader finished but no flip or discard proof exists:
            // keep storage isolated instead of guessing it was shown.
            ReuseOutcome::Isolated
        }
    }

    /// Every frame still held by the ledger. Used when a Seat is removed to
    /// isolate all old storage without discarding its ticket accounting.
    pub fn frame_ids(&self) -> Vec<u64> {
        self.frames.keys().copied().collect()
    }

    /// True while any old reader ticket is still open or in flight. Removal
    /// closure needs every ticket ended or reclaimably isolated.
    pub fn has_open_tickets(&self) -> bool {
        self.frames
            .values()
            .any(|frame| frame.tickets.iter().any(|ticket| ticket.is_open()))
    }

    pub fn remove_frame(&mut self, frame_id: u64) -> Option<FrameLedger> {
        let frame = self.frames.remove(&frame_id)?;
        for ticket in &frame.tickets {
            self.ticket_to_frame.remove(&ticket.ticket_id);
        }
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(frame_id: u64) -> FrameMeta {
        FrameMeta {
            frame_id,
            snapshot_id: 100 + frame_id,
            output_id: 1,
            output_generation: 7,
            layout_generation: 1,
            producer_generation: 3,
            authorization_generation: 5,
            device_generation: 2,
            buffer_generation: 1,
            trusted_layer_ids: Vec::new(),
        }
    }

    fn flip(frame_id: u64, generation: u32, output_frame_id: u64) -> HardwareFlipEvidence {
        HardwareFlipEvidence {
            output_frame_id,
            monotonic_time_ns: 1_000,
            output_generation: generation,
            layer_ids: Vec::new(),
            submission_sequence: 100 + frame_id,
        }
    }

    #[test]
    fn presented_requires_matching_hardware_flip_evidence() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(1), &[ConsumerKind::Scanout], 10)
            .expect("accept");
        assert_eq!(tickets.len(), 1);
        assert_eq!(ledger.first_ticket_for_frame(1), Some(tickets[0].ticket_id));

        // Wrong output generation evidence cannot present the frame.
        assert_eq!(
            ledger.record_flip(1, flip(1, 8, 50), 7),
            FlipOutcome::Rejected(Reason::Unavailable)
        );
        // Stale current output generation also rejects a flip that would
        // otherwise match the frame's recorded generation.
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 50), 8),
            FlipOutcome::Rejected(Reason::Unavailable)
        );
        assert!(ledger.frame(1).expect("frame").presented.is_none());

        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 50), 7),
            FlipOutcome::Confirmed
        );
        assert_eq!(
            ledger.frame(1).expect("frame").presented,
            Some(flip(1, 7, 50))
        );
        // Replaying the same flip is idempotent; a different one conflicts.
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 50), 7),
            FlipOutcome::Duplicate
        );
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 51), 7),
            FlipOutcome::Rejected(Reason::Conflict)
        );
        assert_eq!(
            ledger.record_flip(99, flip(1, 7, 52), 7),
            FlipOutcome::Rejected(Reason::Unavailable)
        );
    }

    #[test]
    fn reusable_waits_for_every_reader_and_matching_evidence() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(
                meta(1),
                &[ConsumerKind::Gpu, ConsumerKind::Copy, ConsumerKind::Scanout],
                10,
            )
            .expect("accept");
        assert_eq!(
            ledger.accept_frame(meta(1), &[ConsumerKind::Scanout], 10),
            Err(LedgerError::DuplicateFrame)
        );
        ledger.start_execution(1, true).expect("executing");
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 80), 7),
            FlipOutcome::Confirmed
        );
        // Presented does not make storage reusable while tickets are open.
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Pending);

        let gpu = tickets[0].ticket_id;
        let copy = tickets[1].ticket_id;
        let scanout = tickets[2].ticket_id;

        // The first settlement releases the GPU ticket.
        assert_eq!(
            ledger.settle_reader(gpu, ReaderEvidence::GpuComplete, 7, 20),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Gpu,
                all_readers_released: false
            }
        );
        // Duplicate settlement is a no-op and does not emit another result.
        assert_eq!(
            ledger.settle_reader(gpu, ReaderEvidence::GpuComplete, 7, 21),
            SettleOutcome::Duplicate
        );
        assert_eq!(
            ledger.settle_reader(copy, ReaderEvidence::CopyComplete, 6, 22),
            SettleOutcome::StaleGeneration
        );
        assert_eq!(
            ledger.settle_reader(copy, ReaderEvidence::ScanoutComplete, 7, 23),
            SettleOutcome::WrongEvidence
        );
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Pending);
        assert_eq!(
            ledger.settle_reader(copy, ReaderEvidence::CopyComplete, 7, 24),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Copy,
                all_readers_released: false
            }
        );
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Pending);
        assert_eq!(
            ledger.settle_reader(scanout, ReaderEvidence::ScanoutComplete, 7, 25),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Scanout,
                all_readers_released: true
            }
        );
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Reusable);
        assert_eq!(
            ledger.settle_reader(9_999, ReaderEvidence::ScanoutComplete, 7, 26),
            SettleOutcome::Unknown
        );
    }

    #[test]
    fn copies_settled_requires_every_copy_reader_to_be_released() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(1), &[ConsumerKind::Copy, ConsumerKind::Scanout], 10)
            .expect("accept");
        assert!(
            !ledger.copies_settled(),
            "an open copy reader leaves the old generation's copies unsettled"
        );
        let copy = tickets[0].ticket_id;
        let scanout = tickets[1].ticket_id;
        // Releasing a different reader does not settle the copy obligation.
        assert!(matches!(
            ledger.settle_reader(scanout, ReaderEvidence::ScanoutComplete, 7, 11),
            SettleOutcome::Settled { .. }
        ));
        assert!(!ledger.copies_settled());
        assert!(matches!(
            ledger.settle_reader(copy, ReaderEvidence::CopyComplete, 7, 12),
            SettleOutcome::Settled { .. }
        ));
        assert!(ledger.copies_settled());
    }

    #[test]
    fn scanout_quarantine_isolates_without_closing_media_settlement() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(1), &[ConsumerKind::Copy, ConsumerKind::Scanout], 10)
            .expect("accept");
        let copy = tickets[0].ticket_id;
        let scanout = tickets[1].ticket_id;
        ledger.start_execution(1, true).expect("executing");
        assert_eq!(
            ledger.quarantine_scanout(1),
            vec![scanout],
            "stop evidence settles only the scanout reader"
        );
        assert!(ledger.frame(1).expect("frame").isolated);
        assert_eq!(
            ledger.settle_reader(copy, ReaderEvidence::CopyComplete, 7, 11),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Copy,
                all_readers_released: false
            },
            "media closure is separate evidence, not inferred from scanout stop"
        );
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Isolated);
    }

    #[test]
    fn stale_generation_completion_only_settles_its_old_ticket() {
        let mut ledger = TicketLedger::new();
        let old = ledger
            .accept_frame(meta(1), &[ConsumerKind::Scanout], 10)
            .expect("accept old");
        let mut new_meta = meta(2);
        new_meta.output_generation = 8;
        let new = ledger
            .accept_frame(new_meta, &[ConsumerKind::Scanout], 11)
            .expect("accept new");

        // Completion carrying the new generation cannot settle the old ticket.
        assert_eq!(
            ledger.settle_reader(old[0].ticket_id, ReaderEvidence::ScanoutComplete, 8, 20),
            SettleOutcome::StaleGeneration
        );
        // Completion carrying its own old generation settles the old ticket.
        assert_eq!(
            ledger.settle_reader(old[0].ticket_id, ReaderEvidence::ScanoutComplete, 7, 21),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Scanout,
                all_readers_released: true
            }
        );
        // Old-generation flip is rejected against the current output.
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 10), 8),
            FlipOutcome::Rejected(Reason::Unavailable)
        );
        // Old frame has all readers released but no presentation proof:
        // isolated, never reusable.
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Isolated);
        assert_eq!(
            ledger.settle_reader(new[0].ticket_id, ReaderEvidence::ScanoutComplete, 7, 22),
            SettleOutcome::StaleGeneration
        );
        assert_eq!(
            ledger.record_flip(2, flip(2, 8, 11), 8),
            FlipOutcome::Confirmed
        );
        assert_eq!(
            ledger.settle_reader(new[0].ticket_id, ReaderEvidence::ScanoutComplete, 8, 23),
            SettleOutcome::Settled {
                frame_id: 2,
                consumer_kind: ConsumerKind::Scanout,
                all_readers_released: true
            }
        );
        assert_eq!(ledger.reuse_outcome(2), ReuseOutcome::Reusable);
    }

    #[test]
    fn discard_releases_only_unstarted_readers() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(1), &[ConsumerKind::Scanout], 10)
            .expect("accept");
        assert_eq!(
            ledger.discard_unstarted(1, DiscardReason::Superseded),
            DiscardOutcome::Discarded {
                released_tickets: vec![tickets[0].ticket_id],
                all_readers_released: true
            }
        );
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Reusable);
        assert_eq!(
            ledger.discard_unstarted(1, DiscardReason::Revoked),
            DiscardOutcome::AlreadyDiscarded
        );
        assert_eq!(
            ledger.discard_unstarted(99, DiscardReason::Revoked),
            DiscardOutcome::Unknown
        );

        ledger
            .accept_frame(
                FrameMeta {
                    frame_id: 2,
                    ..meta(2)
                },
                &[ConsumerKind::Gpu, ConsumerKind::Scanout],
                11,
            )
            .expect("accept two");
        ledger.start_execution(2, true).expect("executing");
        assert_eq!(
            ledger.discard_unstarted(2, DiscardReason::Revoked),
            DiscardOutcome::Executing
        );
        assert_eq!(ledger.frame(2).expect("frame").discard_reason, None);

        ledger
            .accept_frame(
                FrameMeta {
                    frame_id: 3,
                    ..meta(3)
                },
                &[ConsumerKind::Scanout],
                12,
            )
            .expect("accept three");
        assert_eq!(
            ledger.record_flip(3, flip(3, 7, 12), 7),
            FlipOutcome::Confirmed
        );
        assert_eq!(
            ledger.discard_unstarted(3, DiscardReason::Revoked),
            DiscardOutcome::AlreadyPresented
        );
        assert_eq!(
            ledger.start_execution(99, true),
            Err(LedgerError::UnknownFrame)
        );
    }

    #[test]
    fn quarantined_or_unproven_frames_never_become_reusable() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(1), &[ConsumerKind::Gpu, ConsumerKind::Scanout], 10)
            .expect("accept");
        ledger.start_execution(1, true).expect("executing");
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 20), 7),
            FlipOutcome::Confirmed
        );
        let quarantined = ledger.quarantine_frame(1);
        assert_eq!(
            quarantined,
            vec![tickets[0].ticket_id, tickets[1].ticket_id]
        );
        assert_eq!(
            ledger.settle_reader(tickets[0].ticket_id, ReaderEvidence::GpuComplete, 7, 21),
            SettleOutcome::Quarantined
        );
        assert_eq!(
            ledger.record_flip(1, flip(1, 7, 21), 7),
            FlipOutcome::Rejected(Reason::Unavailable)
        );
        assert_eq!(ledger.reuse_outcome(1), ReuseOutcome::Isolated);
        assert!(ledger.quarantine_frame(99).is_empty());

        // All readers released with no flip proof stays isolated.
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(5), &[ConsumerKind::Scanout], 10)
            .expect("accept");
        assert_eq!(
            ledger.settle_reader(tickets[0].ticket_id, ReaderEvidence::ScanoutComplete, 7, 11),
            SettleOutcome::Settled {
                frame_id: 5,
                consumer_kind: ConsumerKind::Scanout,
                all_readers_released: true
            }
        );
        assert_eq!(ledger.reuse_outcome(5), ReuseOutcome::Isolated);

        let removed = ledger.remove_frame(5).expect("remove");
        assert_eq!(removed.meta.frame_id, 5);
        assert_eq!(ledger.reuse_outcome(5), ReuseOutcome::Pending);
        assert!(ledger.ticket(tickets[0].ticket_id).is_none());
        assert!(ledger.tickets_for_frame(5).is_none());
        assert!(ledger.remove_frame(5).is_none());
    }

    #[test]
    fn added_reader_joins_existing_frame_and_requires_evidence() {
        let mut ledger = TicketLedger::new();
        let tickets = ledger
            .accept_frame(meta(1), &[ConsumerKind::Scanout], 10)
            .expect("accept");
        let gpu = ledger
            .add_reader(1, ConsumerKind::Gpu, 11)
            .expect("additional reader");
        assert_eq!(ledger.tickets_for_frame(1).expect("tickets").len(), 2);
        assert_eq!(
            ledger.settle_reader(tickets[0].ticket_id, ReaderEvidence::ScanoutComplete, 7, 12),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Scanout,
                all_readers_released: false
            }
        );
        assert_eq!(
            ledger.settle_reader(gpu.ticket_id, ReaderEvidence::GpuComplete, 7, 13),
            SettleOutcome::Settled {
                frame_id: 1,
                consumer_kind: ConsumerKind::Gpu,
                all_readers_released: true
            }
        );
        assert!(matches!(
            ledger.discard_unstarted(1, DiscardReason::Superseded),
            DiscardOutcome::Discarded { .. }
        ));
        assert!(ledger.add_reader(1, ConsumerKind::Capture, 14).is_err());
        assert!(ledger.add_reader(99, ConsumerKind::Capture, 14).is_err());
    }
}
