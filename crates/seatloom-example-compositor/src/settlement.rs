//! Settlement audit for one producer connection.
//!
//! The SDK delivers events; this ledger is the example's own check that they
//! arrive in the order the protocol promises and that no event is applied
//! twice. A submit request settles as `ACCEPTED` first, then exactly one of
//! `PRESENTED`/`DISCARDED`, then one `BUFFER_REUSABLE` per settled reader
//! ticket, and only the receipt with `request_complete` finishes it. Storage is
//! never reusable on `ACCEPTED` or `PRESENTED` alone.

use std::collections::{BTreeMap, BTreeSet};

use seatloom_protocol::{DiscardReason, Reason};
use seatloom_sdk::{Event, EventKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// A frame submission. Every event for this request must repeat these
    /// identifiers; a mismatch belongs to another frame, snapshot or buffer.
    Submit {
        frame_id: u64,
        output_id: u64,
        output_generation: u32,
        buffer_id: u64,
        buffer_generation: u32,
    },
    /// A buffer retirement; it completes on `BUFFER_DESTROYED`.
    Release { buffer_id: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SubmitIds {
    frame_id: u64,
    output_id: u64,
    output_generation: u32,
    buffer_id: u64,
    buffer_generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terminal {
    Presented {
        output_frame_id: u64,
    },
    Discarded {
        reason: DiscardReason,
    },
    /// The request failed with a protocol error before any frame terminal.
    Rejected {
        reason: Reason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSettlement {
    pub request: u64,
    pub kind: RequestKind,
    pub accepted: bool,
    pub snapshot_id: Option<u64>,
    pub terminal: Option<Terminal>,
    pub tickets: BTreeSet<u64>,
    pub retired: bool,
    /// Whether the actual `BUFFER_DESTROYED` receipt arrived. A release request
    /// can also end in an error receipt with its own complete bit.
    pub destroyed: bool,
    pub completed: bool,
}

impl RequestSettlement {
    /// Only a completed submit whose terminal is `PRESENTED` produced a
    /// presentation receipt.
    pub fn presented(&self) -> bool {
        self.completed && matches!(self.terminal, Some(Terminal::Presented { .. }))
    }

    /// Storage is reusable after a completing reusable receipt and with every
    /// reader ticket settled. That is independent of the presentation outcome:
    /// a frame can be discarded and still return its storage, while a
    /// quarantined frame never does.
    pub fn reusable(&self) -> bool {
        self.completed
            && !self.tickets.is_empty()
            && matches!(
                self.terminal,
                Some(Terminal::Presented { .. }) | Some(Terminal::Discarded { .. })
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettlementError {
    EventOrder {
        last: u64,
        seen: u64,
    },
    UnknownRequest {
        request_id: u64,
    },
    AcceptedRepeated {
        request_id: u64,
    },
    /// `ACCEPTED` must never complete a request; only a terminal or the last
    /// reader ticket does.
    AcceptedCompleted {
        request_id: u64,
    },
    TerminalBeforeAccepted {
        request_id: u64,
    },
    TerminalRepeated {
        request_id: u64,
    },
    /// An event carried an identifier that belongs to a different frame,
    /// snapshot, buffer or output generation.
    IdentifierMismatch {
        request_id: u64,
        field: &'static str,
    },
    /// A reusable receipt before the frame reached a terminal event.
    TicketBeforeTerminal {
        request_id: u64,
        ticket_id: u64,
    },
    TicketRepeated {
        request_id: u64,
        ticket_id: u64,
    },
    DestroyedBeforeRetired {
        request_id: u64,
    },
    EventAfterCompletion {
        request_id: u64,
    },
    UnsettledRequest {
        request_id: u64,
    },
}

#[derive(Debug, Default)]
pub struct SettlementLedger {
    last_event_id: u64,
    duplicates: u64,
    applied: BTreeSet<u64>,
    requests: BTreeMap<u64, RequestSettlement>,
}

impl SettlementLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a request the caller just issued.
    pub fn track(&mut self, request: u64, kind: RequestKind) {
        self.requests.insert(
            request,
            RequestSettlement {
                request,
                kind,
                accepted: false,
                snapshot_id: None,
                terminal: None,
                tickets: BTreeSet::new(),
                retired: false,
                destroyed: false,
                completed: false,
            },
        );
    }

    /// Apply one delivered event. Events the SDK dropped as duplicates or that
    /// belong to no tracked request cannot corrupt the counts here.
    pub fn observe(&mut self, event: &Event) -> Result<(), SettlementError> {
        if event.event_id != 0 {
            // A repeated `event_id` is a duplicate delivery; applying it twice
            // would count a ticket twice.
            if !self.applied.insert(event.event_id) {
                self.duplicates += 1;
                return Ok(());
            }
            if event.event_id <= self.last_event_id {
                return Err(SettlementError::EventOrder {
                    last: self.last_event_id,
                    seen: event.event_id,
                });
            }
            self.last_event_id = event.event_id;
        }
        if event.request_id == 0 {
            return Ok(());
        }
        if !self.requests.contains_key(&event.request_id) {
            return Err(SettlementError::UnknownRequest {
                request_id: event.request_id,
            });
        }
        let request_id = event.request_id;
        if self
            .requests
            .get(&request_id)
            .is_some_and(|settlement| settlement.completed)
        {
            return Err(SettlementError::EventAfterCompletion { request_id });
        }
        match &event.kind {
            EventKind::Accepted {
                frame_id,
                snapshot_id,
                request_complete,
                ..
            } => {
                if *request_complete {
                    return Err(SettlementError::AcceptedCompleted { request_id });
                }
                if self
                    .requests
                    .get(&request_id)
                    .is_some_and(|settlement| settlement.accepted || settlement.terminal.is_some())
                {
                    return Err(SettlementError::AcceptedRepeated { request_id });
                }
                let ids = self.submit_ids(request_id)?;
                if *frame_id != ids.frame_id {
                    return Err(SettlementError::IdentifierMismatch {
                        request_id,
                        field: "frame_id",
                    });
                }
                let settlement = self.get_mut(request_id)?;
                settlement.accepted = true;
                settlement.snapshot_id = Some(*snapshot_id);
                Ok(())
            }
            EventKind::Presented {
                frame_id,
                snapshot_id,
                output_id,
                output_generation,
                output_frame_id,
                request_complete,
                ..
            } => {
                if !self
                    .requests
                    .get(&request_id)
                    .is_some_and(|settlement| settlement.accepted)
                {
                    return Err(SettlementError::TerminalBeforeAccepted { request_id });
                }
                let ids = self.submit_ids(request_id)?;
                if (*frame_id, *snapshot_id) != (ids.frame_id, self.snapshot(request_id)?)
                    || (*output_id, *output_generation) != (ids.output_id, ids.output_generation)
                {
                    return Err(SettlementError::IdentifierMismatch {
                        request_id,
                        field: "identifier",
                    });
                }
                self.terminal(
                    request_id,
                    Terminal::Presented {
                        output_frame_id: *output_frame_id,
                    },
                    *request_complete,
                )
            }
            EventKind::Discarded {
                frame_id,
                snapshot_id,
                reason,
                request_complete,
                ..
            } => {
                if !self
                    .requests
                    .get(&request_id)
                    .is_some_and(|settlement| settlement.accepted)
                {
                    return Err(SettlementError::TerminalBeforeAccepted { request_id });
                }
                let ids = self.submit_ids(request_id)?;
                if (*frame_id, *snapshot_id) != (ids.frame_id, self.snapshot(request_id)?) {
                    return Err(SettlementError::IdentifierMismatch {
                        request_id,
                        field: "identifier",
                    });
                }
                self.terminal(
                    request_id,
                    Terminal::Discarded { reason: *reason },
                    *request_complete,
                )
            }
            EventKind::BufferReusable {
                frame_id,
                snapshot_id,
                buffer_id,
                buffer_generation,
                ticket_id,
                request_complete,
                ..
            } => {
                if !self
                    .requests
                    .get(&request_id)
                    .is_some_and(|settlement| settlement.terminal.is_some())
                {
                    return Err(SettlementError::TicketBeforeTerminal {
                        request_id,
                        ticket_id: *ticket_id,
                    });
                }
                let ids = self.submit_ids(request_id)?;
                if (*frame_id, *snapshot_id, *buffer_id, *buffer_generation)
                    != (
                        ids.frame_id,
                        self.snapshot(request_id)?,
                        ids.buffer_id,
                        ids.buffer_generation,
                    )
                {
                    return Err(SettlementError::IdentifierMismatch {
                        request_id,
                        field: "identifier",
                    });
                }
                let settlement = self.get_mut(request_id)?;
                if !settlement.tickets.insert(*ticket_id) {
                    return Err(SettlementError::TicketRepeated {
                        request_id,
                        ticket_id: *ticket_id,
                    });
                }
                if *request_complete {
                    settlement.completed = true;
                }
                Ok(())
            }
            EventKind::BufferRetired { buffer_id, .. } => {
                self.buffer_id(request_id, *buffer_id)?;
                let settlement = self.get_mut(request_id)?;
                settlement.retired = true;
                Ok(())
            }
            EventKind::BufferDestroyed {
                buffer_id,
                request_complete,
                ..
            } => {
                self.buffer_id(request_id, *buffer_id)?;
                let settlement = self.get_mut(request_id)?;
                if !settlement.retired {
                    return Err(SettlementError::DestroyedBeforeRetired { request_id });
                }
                if *request_complete {
                    settlement.completed = true;
                    settlement.destroyed = true;
                }
                Ok(())
            }
            EventKind::Error {
                reason,
                request_complete,
                ..
            } => {
                // A rejected request never reaches ACCEPTED, so the error is
                // its whole settlement.
                let settlement = self.get_mut(request_id)?;
                if settlement.terminal.is_some() {
                    return Err(SettlementError::TerminalRepeated { request_id });
                }
                settlement.terminal = Some(Terminal::Rejected { reason: *reason });
                if *request_complete {
                    settlement.completed = true;
                }
                Ok(())
            }
            EventKind::OutputsChanged { .. }
            | EventKind::CapabilitiesChanged { .. }
            | EventKind::Revoked { .. }
            | EventKind::Input { .. } => Ok(()),
        }
    }

    /// Identifiers the request was issued with, for the current request.
    fn submit_ids(&self, request: u64) -> Result<SubmitIds, SettlementError> {
        match self
            .requests
            .get(&request)
            .map(|settlement| settlement.kind)
        {
            Some(RequestKind::Submit {
                frame_id,
                output_id,
                output_generation,
                buffer_id,
                buffer_generation,
            }) => Ok(SubmitIds {
                frame_id,
                output_id,
                output_generation,
                buffer_id,
                buffer_generation,
            }),
            _ => Err(SettlementError::UnknownRequest {
                request_id: request,
            }),
        }
    }

    fn snapshot(&self, request: u64) -> Result<u64, SettlementError> {
        self.requests
            .get(&request)
            .and_then(|settlement| settlement.snapshot_id)
            .ok_or(SettlementError::UnknownRequest {
                request_id: request,
            })
    }

    fn buffer_id(&self, request: u64, buffer_id: u64) -> Result<(), SettlementError> {
        let matches = match self.requests.get(&request).map(|s| s.kind) {
            Some(RequestKind::Submit { buffer_id: id, .. })
            | Some(RequestKind::Release { buffer_id: id }) => id == buffer_id,
            _ => false,
        };
        if matches {
            Ok(())
        } else {
            Err(SettlementError::IdentifierMismatch {
                request_id: request,
                field: "buffer_id",
            })
        }
    }

    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    pub fn settlement(&self, request: u64) -> Option<&RequestSettlement> {
        self.requests.get(&request)
    }

    /// Release requests that observed their actual `BUFFER_DESTROYED` receipt.
    /// A release that ended in an error is completed but not destroyed.
    pub fn completed_releases(&self) -> usize {
        self.requests
            .values()
            .filter(|settlement| {
                settlement.destroyed && matches!(settlement.kind, RequestKind::Release { .. })
            })
            .count()
    }

    pub fn unsettled(&self) -> Vec<u64> {
        self.requests
            .values()
            .filter(|settlement| !settlement.completed)
            .map(|settlement| settlement.request)
            .collect()
    }

    /// Every tracked request must have a completing receipt. A revoked frame
    /// whose tickets were quarantined legitimately stays unsettled and callers
    /// must not claim completion for it.
    pub fn verify_complete(&self) -> Result<(), SettlementError> {
        match self.unsettled().first() {
            Some(request) => Err(SettlementError::UnsettledRequest {
                request_id: *request,
            }),
            None => Ok(()),
        }
    }

    fn get_mut(&mut self, request: u64) -> Result<&mut RequestSettlement, SettlementError> {
        self.requests
            .get_mut(&request)
            .ok_or(SettlementError::UnknownRequest {
                request_id: request,
            })
    }

    fn terminal(
        &mut self,
        request: u64,
        terminal: Terminal,
        request_complete: bool,
    ) -> Result<(), SettlementError> {
        let settlement = self.get_mut(request)?;
        if !settlement.accepted {
            return Err(SettlementError::TerminalBeforeAccepted {
                request_id: request,
            });
        }
        if settlement.terminal.is_some() {
            return Err(SettlementError::TerminalRepeated {
                request_id: request,
            });
        }
        settlement.terminal = Some(terminal);
        if request_complete {
            settlement.completed = true;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_sdk::EventKind;

    fn event(event_id: u64, request_id: u64, kind: EventKind) -> Event {
        Event {
            event_id,
            request_id,
            kind,
        }
    }

    fn accepted(request_complete: bool) -> EventKind {
        EventKind::Accepted {
            frame_id: 1,
            snapshot_id: 1,
            request_complete,
        }
    }

    fn presented(request_complete: bool) -> EventKind {
        EventKind::Presented {
            frame_id: 1,
            snapshot_id: 1,
            output_id: 1,
            output_generation: 1,
            output_frame_id: 7,
            monotonic_time_ns: 9,
            request_complete,
        }
    }

    fn discarded(reason: DiscardReason) -> EventKind {
        EventKind::Discarded {
            frame_id: 1,
            snapshot_id: 1,
            reason,
            request_complete: false,
        }
    }

    fn reusable(ticket_id: u64, request_complete: bool) -> EventKind {
        EventKind::BufferReusable {
            frame_id: 1,
            snapshot_id: 1,
            buffer_id: 3,
            buffer_generation: 1,
            ticket_id,
            reason: seatloom_protocol::ReuseReason::AllReadersReleased,
            request_complete,
        }
    }

    fn submit_kind() -> RequestKind {
        RequestKind::Submit {
            frame_id: 1,
            output_id: 1,
            output_generation: 1,
            buffer_id: 3,
            buffer_generation: 1,
        }
    }

    fn ledger() -> SettlementLedger {
        let mut ledger = SettlementLedger::new();
        ledger.track(5, submit_kind());
        ledger
    }

    #[test]
    fn a_presented_frame_settles_only_after_its_last_ticket() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        assert!(!ledger.settlement(5).expect("tracked").completed);
        ledger
            .observe(&event(2, 5, presented(false)))
            .expect("presented");
        assert!(!ledger.settlement(5).expect("tracked").reusable());
        ledger
            .observe(&event(3, 5, reusable(11, false)))
            .expect("first ticket");
        assert!(!ledger.settlement(5).expect("tracked").completed);
        ledger
            .observe(&event(4, 5, reusable(12, true)))
            .expect("last ticket");
        let settlement = ledger.settlement(5).expect("tracked");
        assert!(settlement.completed);
        assert!(settlement.reusable());
        assert_eq!(settlement.tickets.len(), 2);
        ledger.verify_complete().expect("all requests settled");
    }

    #[test]
    fn accepted_alone_never_completes_a_request() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        assert!(!ledger.settlement(5).expect("tracked").completed);
        assert_eq!(
            ledger.verify_complete(),
            Err(SettlementError::UnsettledRequest { request_id: 5 })
        );
    }

    #[test]
    fn accepted_with_request_complete_is_a_protocol_violation() {
        let mut ledger = ledger();
        assert_eq!(
            ledger.observe(&event(1, 5, accepted(true))),
            Err(SettlementError::AcceptedCompleted { request_id: 5 })
        );
    }

    #[test]
    fn a_reusable_receipt_before_the_terminal_event_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        assert_eq!(
            ledger.observe(&event(2, 5, reusable(11, true))),
            Err(SettlementError::TicketBeforeTerminal {
                request_id: 5,
                ticket_id: 11
            })
        );
    }

    #[test]
    fn the_same_ticket_settling_twice_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, presented(false)))
            .expect("presented");
        ledger
            .observe(&event(3, 5, reusable(11, false)))
            .expect("ticket");
        assert_eq!(
            ledger.observe(&event(4, 5, reusable(11, true))),
            Err(SettlementError::TicketRepeated {
                request_id: 5,
                ticket_id: 11
            })
        );
    }

    #[test]
    fn a_duplicate_event_id_is_counted_once_and_not_applied_twice() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, presented(false)))
            .expect("presented");
        ledger
            .observe(&event(2, 5, presented(false)))
            .expect("duplicate ignored");
        assert_eq!(ledger.duplicates(), 1);
        assert!(!ledger.settlement(5).expect("tracked").completed);
        ledger
            .observe(&event(3, 5, reusable(11, true)))
            .expect("ticket");
        assert!(ledger.settlement(5).expect("tracked").completed);
    }

    #[test]
    fn an_event_id_that_goes_backwards_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(4, 5, accepted(false)))
            .expect("accepted");
        assert_eq!(
            ledger.observe(&event(3, 5, presented(false))),
            Err(SettlementError::EventOrder { last: 4, seen: 3 })
        );
    }

    #[test]
    fn a_terminal_event_without_accepted_is_rejected() {
        let mut ledger = ledger();
        assert_eq!(
            ledger.observe(&event(1, 5, presented(false))),
            Err(SettlementError::TerminalBeforeAccepted { request_id: 5 })
        );
    }

    #[test]
    fn a_second_terminal_event_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, discarded(DiscardReason::Superseded)))
            .expect("discarded");
        assert_eq!(
            ledger.observe(&event(3, 5, presented(false))),
            Err(SettlementError::TerminalRepeated { request_id: 5 })
        );
    }

    #[test]
    fn a_discarded_frame_becomes_reusable_only_with_its_final_receipt() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, discarded(DiscardReason::Superseded)))
            .expect("discarded");
        assert!(!ledger.settlement(5).expect("tracked").reusable());
        ledger
            .observe(&event(3, 5, reusable(11, true)))
            .expect("reusable receipt");
        let settlement = ledger.settlement(5).expect("tracked");
        assert!(settlement.completed);
        assert!(!settlement.presented());
        assert!(
            settlement.reusable(),
            "a discarded frame returns its storage once its reader settles"
        );
    }

    #[test]
    fn an_event_for_another_buffer_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, presented(false)))
            .expect("presented");
        let other_buffer = EventKind::BufferReusable {
            frame_id: 1,
            snapshot_id: 1,
            buffer_id: 4,
            buffer_generation: 1,
            ticket_id: 11,
            reason: seatloom_protocol::ReuseReason::AllReadersReleased,
            request_complete: true,
        };
        assert_eq!(
            ledger.observe(&event(3, 5, other_buffer)),
            Err(SettlementError::IdentifierMismatch {
                request_id: 5,
                field: "identifier"
            })
        );
    }

    #[test]
    fn an_event_for_another_snapshot_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        let other_snapshot = EventKind::Presented {
            frame_id: 1,
            snapshot_id: 2,
            output_id: 1,
            output_generation: 1,
            output_frame_id: 7,
            monotonic_time_ns: 9,
            request_complete: false,
        };
        assert_eq!(
            ledger.observe(&event(2, 5, other_snapshot)),
            Err(SettlementError::IdentifierMismatch {
                request_id: 5,
                field: "identifier"
            })
        );
    }

    #[test]
    fn an_event_for_another_output_generation_is_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        let other_output = EventKind::Presented {
            frame_id: 1,
            snapshot_id: 1,
            output_id: 1,
            output_generation: 2,
            output_frame_id: 7,
            monotonic_time_ns: 9,
            request_complete: false,
        };
        assert_eq!(
            ledger.observe(&event(2, 5, other_output)),
            Err(SettlementError::IdentifierMismatch {
                request_id: 5,
                field: "identifier"
            })
        );
    }

    #[test]
    fn a_discarded_frame_never_becomes_reusable() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, discarded(DiscardReason::Superseded)))
            .expect("discarded");
        let settlement = ledger.settlement(5).expect("tracked");
        assert!(!settlement.completed);
        assert!(!settlement.reusable());
        assert_eq!(
            settlement.terminal,
            Some(Terminal::Discarded {
                reason: DiscardReason::Superseded
            })
        );
    }

    #[test]
    fn events_after_completion_are_rejected() {
        let mut ledger = ledger();
        ledger
            .observe(&event(1, 5, accepted(false)))
            .expect("accepted");
        ledger
            .observe(&event(2, 5, presented(false)))
            .expect("presented");
        ledger
            .observe(&event(3, 5, reusable(11, true)))
            .expect("ticket");
        assert_eq!(
            ledger.observe(&event(4, 5, reusable(12, false))),
            Err(SettlementError::EventAfterCompletion { request_id: 5 })
        );
    }

    #[test]
    fn an_error_event_rejects_and_completes_the_request() {
        let mut ledger = ledger();
        let kind = EventKind::Error {
            reason: Reason::Unavailable,
            detail: None,
            request_complete: true,
        };
        ledger.observe(&event(1, 5, kind)).expect("error");
        let settlement = ledger.settlement(5).expect("tracked");
        assert!(settlement.completed);
        assert_eq!(
            settlement.terminal,
            Some(Terminal::Rejected {
                reason: Reason::Unavailable
            })
        );
        assert!(!settlement.presented());
    }

    #[test]
    fn a_release_completes_only_on_buffer_destroyed() {
        let mut ledger = SettlementLedger::new();
        ledger.track(9, RequestKind::Release { buffer_id: 3 });
        let retired = EventKind::BufferRetired {
            buffer_id: 3,
            buffer_generation: 1,
            request_complete: false,
        };
        ledger.observe(&event(1, 9, retired)).expect("retired");
        assert!(!ledger.settlement(9).expect("tracked").completed);
        let destroyed = EventKind::BufferDestroyed {
            buffer_id: 3,
            buffer_generation: 1,
            request_complete: true,
        };
        ledger.observe(&event(2, 9, destroyed)).expect("destroyed");
        assert!(ledger.settlement(9).expect("tracked").completed);
    }

    #[test]
    fn a_release_that_ends_in_error_is_not_counted_as_destroyed() {
        let mut ledger = SettlementLedger::new();
        ledger.track(9, RequestKind::Release { buffer_id: 3 });
        let error = EventKind::Error {
            reason: Reason::Unavailable,
            detail: None,
            request_complete: true,
        };
        ledger.observe(&event(1, 9, error)).expect("error");
        let settlement = ledger.settlement(9).expect("tracked");
        assert!(
            settlement.completed,
            "the error receipt does complete the request"
        );
        assert!(
            !settlement.destroyed,
            "an error is not BUFFER_DESTROYED evidence"
        );
        assert_eq!(ledger.completed_releases(), 0);
    }

    #[test]
    fn a_destroyed_event_without_retirement_is_rejected() {
        let mut ledger = SettlementLedger::new();
        ledger.track(9, RequestKind::Release { buffer_id: 3 });
        let destroyed = EventKind::BufferDestroyed {
            buffer_id: 3,
            buffer_generation: 1,
            request_complete: true,
        };
        assert_eq!(
            ledger.observe(&event(1, 9, destroyed)),
            Err(SettlementError::DestroyedBeforeRetired { request_id: 9 })
        );
    }

    #[test]
    fn connection_level_events_are_not_request_traffic() {
        let mut ledger = ledger();
        let revoked = EventKind::Revoked {
            domain_id: 1,
            authorization_generation: 2,
            barrier_id: 3,
            reason: Reason::Unavailable,
        };
        ledger.observe(&event(1, 0, revoked)).expect("revoked");
        assert_eq!(ledger.unsettled(), vec![5]);
        assert_eq!(ledger.duplicates(), 0);
    }

    #[test]
    fn an_untracked_request_is_reported() {
        let mut ledger = ledger();
        assert_eq!(
            ledger.observe(&event(1, 6, accepted(false))),
            Err(SettlementError::UnknownRequest { request_id: 6 })
        );
    }
}
