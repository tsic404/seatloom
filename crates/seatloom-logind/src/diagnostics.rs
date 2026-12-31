//! Non-secret diagnostics for delegation attempts.
//!
//! Only the whitelisted fields below are ever copied into a record. The
//! message body, target login reference and generation, PAM service, peer
//! credentials and any challenge material are structurally absent from the
//! record type so redaction cannot be forgotten at a call site.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::wire::{monotonic_now_ns, RequestFields};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticRecord {
    pub event: String,
    pub request_id: Option<String>,
    pub error: Option<String>,
    pub authority_generation: Option<String>,
    pub device_route_generation: Option<String>,
    pub view_generation: Option<String>,
    pub config_generation: Option<String>,
    pub deadline_monotonic_ns: Option<u64>,
    pub monotonic_ns: u64,
}

#[derive(Debug, Default)]
pub struct Diagnostics {
    records: Mutex<Vec<DiagnosticRecord>>,
    echo: bool,
}

impl Diagnostics {
    /// Production diagnostics are printed as JSON lines.
    pub fn new() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            echo: true,
        }
    }

    /// In-memory diagnostics used by tests to inspect every recorded event.
    pub fn recording() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            echo: false,
        }
    }

    pub fn record_request(&self, event: &str, request: &RequestFields, error: Option<&str>) {
        self.push(DiagnosticRecord {
            event: event.to_string(),
            request_id: Some(request.request_id.clone()),
            error: error.map(str::to_string),
            authority_generation: Some(request.authority_generation.clone()),
            device_route_generation: Some(request.device_route_generation.clone()),
            view_generation: Some(request.view_generation.clone()),
            config_generation: Some(request.config_generation.clone()),
            deadline_monotonic_ns: Some(request.deadline_monotonic_ns),
            monotonic_ns: monotonic_now_ns(),
        });
    }

    /// Format or identity failures happen before any request field is trusted,
    /// so only the event and local error classification are recorded.
    pub fn record_event(&self, event: &str, error: Option<&str>) {
        self.push(DiagnosticRecord {
            event: event.to_string(),
            request_id: None,
            error: error.map(str::to_string),
            authority_generation: None,
            device_route_generation: None,
            view_generation: None,
            config_generation: None,
            deadline_monotonic_ns: None,
            monotonic_ns: monotonic_now_ns(),
        });
    }

    fn push(&self, record: DiagnosticRecord) {
        if self.echo {
            if let Ok(line) = serde_json::to_string(&record) {
                eprintln!("{line}");
            }
        }
        if let Ok(mut records) = self.records.lock() {
            records.push(record);
        }
    }

    pub fn records(&self) -> Vec<DiagnosticRecord> {
        self.records
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default()
    }
}
