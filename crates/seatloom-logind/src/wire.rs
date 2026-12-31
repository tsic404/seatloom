//! Frozen version 1 delegation records (C-71-B1).
//!
//! The codec is deliberately hand-written instead of using a serde derive:
//! duplicate keys, non-integer deadline tokens, unknown fields, trailing bytes
//! and oversized records must all be rejected before any semantic code is
//! produced, and `serde_json` accepts duplicate keys and silently drops them.

use std::collections::BTreeMap;
use std::fmt;

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_RECORD_BYTES: usize = 16 * 1024;
pub const MAX_STRING_BYTES: usize = 256;

pub const OPERATION_DELEGATE_START: &str = "delegate_start";
pub const PURPOSE_LOGIN: &str = "login";
pub const PURPOSE_UNLOCK: &str = "unlock";
pub const PURPOSE_REATTACH: &str = "reattach";

pub const PROXY_UNIT: &str = "seatloom-logind.service";
pub const PROXY_SOCKET_UNIT: &str = "seatloom-logind.socket";
pub const PEER_UNIT: &str = "seatloomd.service";
pub const DELEGATE_SOCKET_UNIT: &str = "seatloomd-logind.socket";
pub const PROXY_EXECUTABLE: &str = "/usr/libexec/seatloom/seatloom-logind";
pub const PROXY_ACCOUNT: &str = "seatloom";
pub const PROXY_SOCKET_PATH: &str = "/run/seatloom/seatloom-logind.sock";
pub const DELEGATE_SOCKET_PATH: &str = "/run/seatloom/seatloomd-logind.sock";
pub const DELEGATE_LISTENER_PROOF_PATH: &str = "/run/seatloom/seatloomd-logind.listener";
pub const RUNTIME_DIRECTORY: &str = "/run/seatloom";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    TooLarge,
    Format(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::TooLarge => write!(formatter, "record exceeds {MAX_RECORD_BYTES} bytes"),
            WireError::Format(reason) => write!(formatter, "malformed record: {reason}"),
        }
    }
}

impl std::error::Error for WireError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegateError {
    UnauthorizedPeer,
    Expired,
    StaleGeneration,
    InvalidRequest,
    Busy,
    Unavailable,
    Internal,
}

impl DelegateError {
    pub const ALL: [DelegateError; 7] = [
        DelegateError::UnauthorizedPeer,
        DelegateError::Expired,
        DelegateError::StaleGeneration,
        DelegateError::InvalidRequest,
        DelegateError::Busy,
        DelegateError::Unavailable,
        DelegateError::Internal,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DelegateError::UnauthorizedPeer => "unauthorized_peer",
            DelegateError::Expired => "expired",
            DelegateError::StaleGeneration => "stale_generation",
            DelegateError::InvalidRequest => "invalid_request",
            DelegateError::Busy => "busy",
            DelegateError::Unavailable => "unavailable",
            DelegateError::Internal => "internal",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|error| error.as_str() == value)
    }

    /// Precedence rank of the rejection table; lower values win.
    pub fn rank(self) -> u8 {
        match self {
            DelegateError::UnauthorizedPeer => 1,
            DelegateError::Expired => 2,
            DelegateError::StaleGeneration => 3,
            DelegateError::InvalidRequest => 4,
            DelegateError::Busy => 5,
            DelegateError::Unavailable => 6,
            DelegateError::Internal => 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelegateDecision {
    Accepted,
    Rejected(DelegateError),
}

impl DelegateDecision {
    pub fn result_str(self) -> &'static str {
        match self {
            DelegateDecision::Accepted => "accepted",
            DelegateDecision::Rejected(_) => "rejected",
        }
    }

    pub fn error(self) -> Option<DelegateError> {
        match self {
            DelegateDecision::Accepted => None,
            DelegateDecision::Rejected(error) => Some(error),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    /// M-5 to the proxy. Must not declare `proxy_invocation_id`.
    First,
    /// Proxy to the daemon trusted start entry. Carries the manager-verified
    /// proxy InvocationID.
    Second,
}

impl Hop {
    fn has_proxy_invocation_id(self) -> bool {
        matches!(self, Hop::Second)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFields {
    pub version: u64,
    pub request_id: String,
    pub operation: String,
    pub authority_generation: String,
    pub seat_ref: String,
    pub device_route_generation: String,
    pub view_generation: String,
    pub purpose: String,
    pub attempt_ref: String,
    pub config_generation: String,
    pub pam_service: String,
    pub target_login: Option<String>,
    pub target_login_generation: Option<String>,
    pub deadline_monotonic_ns: u64,
    pub proxy_invocation_id: Option<String>,
}

impl RequestFields {
    pub fn without_proxy_invocation(&self) -> Self {
        let mut fields = self.clone();
        fields.proxy_invocation_id = None;
        fields
    }

    pub fn with_proxy_invocation(&self, invocation_id: impl Into<String>) -> Self {
        let mut fields = self.clone();
        fields.proxy_invocation_id = Some(invocation_id.into());
        fields
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegateResponse {
    pub decision: DelegateDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Scalar {
    Str(String),
    Null,
    Int(u64),
}

const FIRST_HOP_KEYS: [&str; 14] = [
    "version",
    "request_id",
    "operation",
    "authority_generation",
    "seat_ref",
    "device_route_generation",
    "view_generation",
    "purpose",
    "attempt_ref",
    "config_generation",
    "pam_service",
    "target_login",
    "target_login_generation",
    "deadline_monotonic_ns",
];

struct StrictParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, WireError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| WireError::Format("record is not valid UTF-8".to_string()))?;
        Ok(Self {
            text,
            bytes,
            pos: 0,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), WireError> {
        self.skip_ws();
        if self.peek() != Some(byte) {
            return Err(WireError::Format(format!(
                "expected {:?} at byte {}",
                byte as char, self.pos
            )));
        }
        self.pos += 1;
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, WireError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(WireError::Format("expected string".to_string()));
        }
        self.pos += 1;
        let mut output = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(WireError::Format("unterminated string".to_string()));
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(output);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(escape) = self.peek() else {
                        return Err(WireError::Format("unterminated escape".to_string()));
                    };
                    self.pos += 1;
                    match escape {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{0008}'),
                        b'f' => output.push('\u{000c}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => {
                            let first = self.parse_hex_quad()?;
                            let code = if (0xD800..=0xDBFF).contains(&first) {
                                if self.peek() != Some(b'\\')
                                    || self.bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return Err(WireError::Format(
                                        "unpaired high surrogate".to_string(),
                                    ));
                                }
                                self.pos += 2;
                                let second = self.parse_hex_quad()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(WireError::Format(
                                        "invalid low surrogate".to_string(),
                                    ));
                                }
                                0x1_0000
                                    + (((first as u32) - 0xD800) << 10)
                                    + ((second as u32) - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(WireError::Format(
                                    "unpaired low surrogate".to_string(),
                                ));
                            } else {
                                first as u32
                            };
                            let Some(character) = char::from_u32(code) else {
                                return Err(WireError::Format(
                                    "invalid unicode escape".to_string(),
                                ));
                            };
                            output.push(character);
                        }
                        _ => return Err(WireError::Format("invalid string escape".to_string())),
                    }
                }
                0x00..=0x1f => {
                    return Err(WireError::Format(
                        "unescaped control character in string".to_string(),
                    ))
                }
                _ => {
                    let rest = &self.text[self.pos..];
                    let Some(character) = rest.chars().next() else {
                        return Err(WireError::Format("invalid string".to_string()));
                    };
                    output.push(character);
                    self.pos += character.len_utf8();
                }
            }
        }
    }

    fn parse_hex_quad(&mut self) -> Result<u16, WireError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(WireError::Format("truncated unicode escape".to_string()));
        }
        let digits = self
            .text
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| WireError::Format("unicode escape is not ASCII hex".to_string()))?;
        let value = u16::from_str_radix(digits, 16)
            .map_err(|_| WireError::Format("invalid unicode escape".to_string()))?;
        self.pos += 4;
        Ok(value)
    }

    fn parse_integer(&mut self) -> Result<u64, WireError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            return Err(WireError::Format(
                "negative number is not a valid field value".to_string(),
            ));
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(WireError::Format(
                        "leading zero in integer token".to_string(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(WireError::Format("expected integer token".to_string())),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E' | b'+')) {
            return Err(WireError::Format(
                "number is not an integer token".to_string(),
            ));
        }
        let digits = &self.text[start..self.pos];
        digits
            .parse::<u64>()
            .map_err(|_| WireError::Format("integer token is out of range".to_string()))
    }

    fn parse_scalar(&mut self) -> Result<Scalar, WireError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(Scalar::Str),
            Some(b'n') => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(Scalar::Null)
                } else {
                    Err(WireError::Format("unexpected token".to_string()))
                }
            }
            Some(b'0'..=b'9' | b'-') => self.parse_integer().map(Scalar::Int),
            _ => Err(WireError::Format("unsupported scalar value".to_string())),
        }
    }

    fn parse_object(&mut self) -> Result<BTreeMap<String, Scalar>, WireError> {
        let mut object = BTreeMap::new();
        self.expect(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(object);
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            let value = self.parse_scalar()?;
            if object.insert(key.clone(), value).is_some() {
                return Err(WireError::Format(format!("duplicate key {key:?}")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(WireError::Format(
                        "expected ',' or '}' between members".to_string(),
                    ))
                }
            }
        }
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(WireError::Format("trailing bytes after record".to_string()));
        }
        Ok(object)
    }
}

fn parse_flat_object(bytes: &[u8]) -> Result<BTreeMap<String, Scalar>, WireError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    let mut parser = StrictParser::new(bytes)?;
    parser.parse_object()
}

fn string_field(object: &BTreeMap<String, Scalar>, key: &str) -> Result<String, WireError> {
    let value = object
        .get(key)
        .ok_or_else(|| WireError::Format(format!("missing key {key:?}")))?;
    let Scalar::Str(text) = value else {
        return Err(WireError::Format(format!("{key:?} must be a string")));
    };
    if text.is_empty() || text.len() > MAX_STRING_BYTES {
        return Err(WireError::Format(format!(
            "{key:?} must be 1..={MAX_STRING_BYTES} bytes"
        )));
    }
    Ok(text.clone())
}

fn nullable_string_field(
    object: &BTreeMap<String, Scalar>,
    key: &str,
) -> Result<Option<String>, WireError> {
    let value = object
        .get(key)
        .ok_or_else(|| WireError::Format(format!("missing key {key:?}")))?;
    match value {
        Scalar::Null => Ok(None),
        Scalar::Str(text) => {
            if text.is_empty() || text.len() > MAX_STRING_BYTES {
                return Err(WireError::Format(format!(
                    "{key:?} must be null or 1..={MAX_STRING_BYTES} bytes"
                )));
            }
            Ok(Some(text.clone()))
        }
        Scalar::Int(_) => Err(WireError::Format(format!(
            "{key:?} must be a string or null"
        ))),
    }
}

fn integer_field(object: &BTreeMap<String, Scalar>, key: &str) -> Result<u64, WireError> {
    match object.get(key) {
        Some(Scalar::Int(value)) => Ok(*value),
        Some(_) => Err(WireError::Format(format!(
            "{key:?} must be an integer token"
        ))),
        None => Err(WireError::Format(format!("missing key {key:?}"))),
    }
}

fn ensure_expected_keys(
    object: &BTreeMap<String, Scalar>,
    allowed: &[&str],
    required: &[&str],
) -> Result<(), WireError> {
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(WireError::Format(format!("unknown key {key:?}")));
        }
    }
    for key in required {
        if !object.contains_key(*key) {
            return Err(WireError::Format(format!("missing key {key:?}")));
        }
    }
    Ok(())
}

fn request_keys(hop: Hop) -> Vec<&'static str> {
    let mut keys = FIRST_HOP_KEYS.to_vec();
    if hop.has_proxy_invocation_id() {
        keys.push("proxy_invocation_id");
    }
    keys
}

pub fn parse_request(bytes: &[u8], hop: Hop) -> Result<RequestFields, WireError> {
    let object = parse_flat_object(bytes)?;
    let keys = request_keys(hop);
    ensure_expected_keys(&object, &keys, &keys)?;
    parse_request_fields(&object, hop)
}

fn parse_request_fields(
    object: &BTreeMap<String, Scalar>,
    hop: Hop,
) -> Result<RequestFields, WireError> {
    let version = integer_field(object, "version")?;
    if version != PROTOCOL_VERSION {
        return Err(WireError::Format(format!("unsupported version {version}")));
    }
    let proxy_invocation_id = match hop {
        Hop::First => None,
        Hop::Second => Some(string_field(object, "proxy_invocation_id")?),
    };
    Ok(RequestFields {
        version,
        request_id: string_field(object, "request_id")?,
        operation: string_field(object, "operation")?,
        authority_generation: string_field(object, "authority_generation")?,
        seat_ref: string_field(object, "seat_ref")?,
        device_route_generation: string_field(object, "device_route_generation")?,
        view_generation: string_field(object, "view_generation")?,
        purpose: string_field(object, "purpose")?,
        attempt_ref: string_field(object, "attempt_ref")?,
        config_generation: string_field(object, "config_generation")?,
        pam_service: string_field(object, "pam_service")?,
        target_login: nullable_string_field(object, "target_login")?,
        target_login_generation: nullable_string_field(object, "target_login_generation")?,
        deadline_monotonic_ns: integer_field(object, "deadline_monotonic_ns")?,
        proxy_invocation_id,
    })
}

fn push_string(output: &mut String, key: &str, value: &str) {
    output.push('"');
    output.push_str(key);
    output.push_str("\":");
    output.push_str(&serde_json::to_string(value).expect("string serializes"));
}

fn push_nullable(output: &mut String, key: &str, value: Option<&str>) {
    output.push('"');
    output.push_str(key);
    output.push_str("\":");
    match value {
        Some(text) => output.push_str(&serde_json::to_string(text).expect("string serializes")),
        None => output.push_str("null"),
    }
}

fn encode_fields(fields: &RequestFields, hop: Hop) -> String {
    let mut output = String::from("{");
    output.push_str(&format!("\"version\":{}", fields.version));
    output.push(',');
    push_string(&mut output, "request_id", &fields.request_id);
    output.push(',');
    push_string(&mut output, "operation", &fields.operation);
    output.push(',');
    push_string(
        &mut output,
        "authority_generation",
        &fields.authority_generation,
    );
    output.push(',');
    push_string(&mut output, "seat_ref", &fields.seat_ref);
    output.push(',');
    push_string(
        &mut output,
        "device_route_generation",
        &fields.device_route_generation,
    );
    output.push(',');
    push_string(&mut output, "view_generation", &fields.view_generation);
    output.push(',');
    push_string(&mut output, "purpose", &fields.purpose);
    output.push(',');
    push_string(&mut output, "attempt_ref", &fields.attempt_ref);
    output.push(',');
    push_string(&mut output, "config_generation", &fields.config_generation);
    output.push(',');
    push_string(&mut output, "pam_service", &fields.pam_service);
    output.push(',');
    push_nullable(&mut output, "target_login", fields.target_login.as_deref());
    output.push(',');
    push_nullable(
        &mut output,
        "target_login_generation",
        fields.target_login_generation.as_deref(),
    );
    output.push_str(&format!(
        ",\"deadline_monotonic_ns\":{}",
        fields.deadline_monotonic_ns
    ));
    if hop.has_proxy_invocation_id() {
        output.push(',');
        push_nullable(
            &mut output,
            "proxy_invocation_id",
            fields.proxy_invocation_id.as_deref(),
        );
    }
    output.push('}');
    output
}

pub fn encode_request(fields: &RequestFields, hop: Hop) -> Result<Vec<u8>, WireError> {
    if fields.version != PROTOCOL_VERSION {
        return Err(WireError::Format(format!(
            "unsupported version {}",
            fields.version
        )));
    }
    match (hop, fields.proxy_invocation_id.as_deref()) {
        (Hop::First, Some(_)) => {
            return Err(WireError::Format(
                "first hop must not carry proxy_invocation_id".to_string(),
            ))
        }
        (Hop::Second, None) => {
            return Err(WireError::Format(
                "second hop requires proxy_invocation_id".to_string(),
            ))
        }
        _ => {}
    }
    let encoded = encode_fields(fields, hop);
    if encoded.len() > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    Ok(encoded.into_bytes())
}

pub fn encode_response(
    echo: &RequestFields,
    hop: Hop,
    decision: DelegateDecision,
) -> Result<Vec<u8>, WireError> {
    if echo.version != PROTOCOL_VERSION {
        return Err(WireError::Format(format!(
            "unsupported version {}",
            echo.version
        )));
    }
    match (hop, echo.proxy_invocation_id.as_deref()) {
        (Hop::First, Some(_)) => {
            return Err(WireError::Format(
                "first hop response must not carry proxy_invocation_id".to_string(),
            ))
        }
        (Hop::Second, None) => {
            return Err(WireError::Format(
                "second hop response requires proxy_invocation_id".to_string(),
            ))
        }
        _ => {}
    }
    let mut output = encode_fields(echo, hop);
    output.pop();
    output.push_str(",\"result\":");
    output.push_str(&serde_json::to_string(decision.result_str()).expect("literal"));
    if let Some(error) = decision.error() {
        output.push_str(",\"error\":");
        output.push_str(&serde_json::to_string(error.as_str()).expect("literal"));
    }
    output.push('}');
    if output.len() > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    Ok(output.into_bytes())
}

pub fn parse_response(
    bytes: &[u8],
    hop: Hop,
    echoed: &RequestFields,
) -> Result<DelegateResponse, WireError> {
    let object = parse_flat_object(bytes)?;
    let mut keys = request_keys(hop);
    keys.push("result");
    let allowed_with_error = {
        let mut all = keys.clone();
        all.push("error");
        all
    };
    ensure_expected_keys(&object, &allowed_with_error, &keys)?;
    let request = parse_request_fields(&object, hop)?;
    if &request != echoed {
        return Err(WireError::Format(
            "response binding fields do not echo the request".to_string(),
        ));
    }
    let result = string_field(&object, "result")?;
    match result.as_str() {
        "accepted" => {
            if object.contains_key("error") {
                return Err(WireError::Format(
                    "accepted response must not carry error".to_string(),
                ));
            }
            Ok(DelegateResponse {
                decision: DelegateDecision::Accepted,
            })
        }
        "rejected" => {
            let error_text = match object.get("error") {
                Some(Scalar::Str(text)) => text.clone(),
                Some(_) => return Err(WireError::Format("error must be a string".to_string())),
                None => {
                    return Err(WireError::Format(
                        "rejected response requires error".to_string(),
                    ))
                }
            };
            let Some(error) = DelegateError::parse(&error_text) else {
                return Err(WireError::Format(format!(
                    "unknown error code {error_text:?}"
                )));
            };
            Ok(DelegateResponse {
                decision: DelegateDecision::Rejected(error),
            })
        }
        _ => Err(WireError::Format(format!(
            "unknown result value {result:?}"
        ))),
    }
}

/// Monotonic nanoseconds shared by both hops and the private channel.
pub fn monotonic_now_ns() -> u64 {
    let mut value = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `value` is a valid timespec for CLOCK_MONOTONIC.
    let result = unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut value) };
    if result != 0 {
        return 0;
    }
    (value.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(value.tv_nsec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RequestFields {
        RequestFields {
            version: 1,
            request_id: "req-1".to_string(),
            operation: "delegate_start".to_string(),
            authority_generation: "auth-1".to_string(),
            seat_ref: "seat-1".to_string(),
            device_route_generation: "route-1".to_string(),
            view_generation: "view-1".to_string(),
            purpose: "login".to_string(),
            attempt_ref: "attempt-1".to_string(),
            config_generation: "config-1".to_string(),
            pam_service: "seatloom".to_string(),
            target_login: None,
            target_login_generation: None,
            deadline_monotonic_ns: u64::MAX,
            proxy_invocation_id: None,
        }
    }

    #[test]
    fn request_round_trips_through_first_and_second_hops() {
        let first = sample();
        let bytes = encode_request(&first, Hop::First).unwrap();
        assert_eq!(parse_request(&bytes, Hop::First).unwrap(), first);
        let second = first.with_proxy_invocation("proxy-invocation-1");
        let bytes = encode_request(&second, Hop::Second).unwrap();
        assert_eq!(parse_request(&bytes, Hop::Second).unwrap(), second);
        assert!(encode_request(&second, Hop::First).is_err());
        assert!(encode_request(&first, Hop::Second).is_err());
    }

    #[test]
    fn duplicate_unknown_and_trailing_bytes_are_rejected() {
        let bytes = encode_request(&sample(), Hop::First).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        let duplicate = text.replacen(
            "\"request_id\":\"req-1\"",
            "\"request_id\":\"req-1\",\"request_id\":\"req-2\"",
            1,
        );
        assert!(parse_request(duplicate.as_bytes(), Hop::First).is_err());
        let unknown = text.replacen('{', "{\"extra\":\"x\",", 1);
        assert!(parse_request(unknown.as_bytes(), Hop::First).is_err());
        let trailing = format!("{text} trailing");
        assert!(parse_request(trailing.as_bytes(), Hop::First).is_err());
        let unknown_version = text.replacen("\"version\":1", "\"version\":2", 1);
        assert!(parse_request(unknown_version.as_bytes(), Hop::First).is_err());
    }

    #[test]
    fn response_echo_and_error_shape_are_enforced() {
        let request = sample();
        let accepted = encode_response(&request, Hop::First, DelegateDecision::Accepted).unwrap();
        assert_eq!(
            parse_response(&accepted, Hop::First, &request)
                .unwrap()
                .decision,
            DelegateDecision::Accepted
        );
        let rejected = encode_response(
            &request,
            Hop::First,
            DelegateDecision::Rejected(DelegateError::Busy),
        )
        .unwrap();
        assert_eq!(
            parse_response(&rejected, Hop::First, &request)
                .unwrap()
                .decision,
            DelegateDecision::Rejected(DelegateError::Busy)
        );
        let text = String::from_utf8(accepted.clone()).unwrap();
        let unknown = text.replacen("\"accepted\"", "\"strange\"", 1);
        assert!(parse_response(unknown.as_bytes(), Hop::First, &request).is_err());
        let extra_error = text.replacen("\"accepted\"", "\"accepted\",\"error\":\"busy\"", 1);
        assert!(parse_response(extra_error.as_bytes(), Hop::First, &request).is_err());
        let mut other = request.clone();
        other.request_id = "req-2".to_string();
        assert!(parse_response(&accepted, Hop::First, &other).is_err());
    }
}
