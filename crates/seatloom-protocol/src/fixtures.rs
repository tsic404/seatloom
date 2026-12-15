//! Protocol contract fixtures.
//!
//! The JSON files under `conformance/` pin the wire encoding: valid records
//! must decode and re-encode byte-for-byte, and each negative case must fail
//! with a named wire error. Both the test suite and the
//! `seatloom-conformance` binary run these cases, so the fixtures stay
//! language-independent and reviewable in isolation.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::WireError;
use crate::header::{Header, Kind};
use crate::message::{encode_record, Message};

#[derive(Debug, Deserialize)]
pub struct HeaderCase {
    pub name: String,
    pub hex: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct HeaderFixture {
    pub cases: Vec<HeaderCase>,
}

#[derive(Debug, Deserialize)]
pub struct PayloadCase {
    pub name: String,
    pub kind: String,
    pub payload_hex: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PayloadFixture {
    pub cases: Vec<PayloadCase>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseOutcome {
    Pass,
    Fail(String),
}

pub fn decode_hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    assert!(text.len() % 2 == 0, "hex fixture {text} is not even length");
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&text[start..start + 2], 16).expect("hex pairs are valid"))
        .collect()
}

fn run_header_case(case: &HeaderCase) -> CaseOutcome {
    let bytes = decode_hex(&case.hex);
    let failure = match Header::decode(&bytes) {
        Ok(header) => {
            if let Some(expected) = &case.kind {
                if header.kind.name() != expected {
                    return CaseOutcome::Fail(format!(
                        "expected kind {expected}, decoded {}",
                        header.kind.name()
                    ));
                }
            }
            let encoded = header.encode();
            if encoded.as_slice() != bytes.as_slice() {
                return CaseOutcome::Fail("header did not re-encode identically".to_string());
            }
            None
        }
        Err(err) => Some(err.code().to_string()),
    };
    match (&case.error, failure) {
        (Some(expected), Some(actual)) if *expected == actual => CaseOutcome::Pass,
        (Some(expected), Some(actual)) => {
            CaseOutcome::Fail(format!("expected error {expected}, got {actual}"))
        }
        (Some(expected), None) => {
            CaseOutcome::Fail(format!("expected error {expected}, decoded successfully"))
        }
        (None, Some(actual)) => CaseOutcome::Fail(format!("expected a valid header, got {actual}")),
        (None, None) => CaseOutcome::Pass,
    }
}

fn run_payload_case(case: &PayloadCase) -> CaseOutcome {
    let payload = decode_hex(&case.payload_hex);
    let kind = match Kind::from_name(&case.kind) {
        Some(kind) => kind,
        None => return CaseOutcome::Fail(format!("fixture names unknown kind {}", case.kind)),
    };
    let failure = match Message::decode_payload(kind, &payload) {
        Ok(message) => match message.encode_payload() {
            Ok(reencoded) if reencoded == payload => None,
            Ok(_) => return CaseOutcome::Fail("payload did not re-encode identically".to_string()),
            Err(err) => return CaseOutcome::Fail(format!("re-encode failed with {}", err.code())),
        },
        Err(err) => Some(err.code().to_string()),
    };
    match (&case.error, failure) {
        (Some(expected), Some(actual)) if *expected == actual => CaseOutcome::Pass,
        (Some(expected), Some(actual)) => {
            CaseOutcome::Fail(format!("expected error {expected}, got {actual}"))
        }
        (Some(expected), None) => {
            CaseOutcome::Fail(format!("expected error {expected}, decoded successfully"))
        }
        (None, Some(actual)) => {
            CaseOutcome::Fail(format!("expected a valid payload, got {actual}"))
        }
        (None, None) => CaseOutcome::Pass,
    }
}

fn load_payload_fixture(path: &Path) -> Result<PayloadFixture, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    serde_json::from_str(&text).map_err(|err| format!("cannot parse {}: {err}", path.display()))
}

/// Run every fixture file in `dir`, returning `(case name, outcome)` pairs.
pub fn run_dir(dir: &Path) -> Result<Vec<(String, CaseOutcome)>, String> {
    let mut outcomes = Vec::new();
    let header_path = dir.join("header.json");
    let header: HeaderFixture = serde_json::from_str(
        &std::fs::read_to_string(&header_path)
            .map_err(|err| format!("cannot read {}: {err}", header_path.display()))?,
    )
    .map_err(|err| format!("cannot parse {}: {err}", header_path.display()))?;
    for case in &header.cases {
        outcomes.push((case.name.clone(), run_header_case(case)));
    }

    for file in ["messages.json", "negative.json"] {
        let path = dir.join(file);
        if !path.exists() {
            continue;
        }
        let fixture = load_payload_fixture(&path)?;
        for case in &fixture.cases {
            outcomes.push((case.name.clone(), run_payload_case(case)));
        }
    }
    Ok(outcomes)
}

/// Run one named fixture case.
pub fn run_named(dir: &Path, name: &str) -> Result<Option<CaseOutcome>, String> {
    let outcomes = run_dir(dir)?;
    Ok(outcomes
        .into_iter()
        .find(|(case_name, _)| case_name == name)
        .map(|(_, outcome)| outcome))
}

/// Encode a message as a full record with the given FD count.
pub fn encode_fixture_record(
    message: &Message,
    request_id: u64,
    generation: u32,
    fd_count: usize,
) -> Result<Vec<u8>, String> {
    encode_record(message, request_id, generation, fd_count).map_err(|err| err.code().to_string())
}

/// Default fixture directory relative to the repository root.
pub fn default_dir() -> PathBuf {
    PathBuf::from("conformance")
}

/// Assert a negative fixture outcome names the expected error code.
pub fn assert_fails(outcome: &CaseOutcome, expected: &WireError) {
    match outcome {
        CaseOutcome::Fail(reason) => assert!(
            reason.contains(expected.code()),
            "expected {}, got {reason}",
            expected.code()
        ),
        CaseOutcome::Pass => panic!("expected failure {}, but the case passed", expected.code()),
    }
}
