//! Strict JSON reader for package manifests and policy snapshots.
//!
//! `serde_json` silently keeps the last duplicate object key and accepts
//! out-of-range floats as infinity when the caller only looks at `Value`.
//! The effect contract requires every duplicate key, unknown field and
//! non-finite number to be rejected before any of it is interpreted, so the
//! two snapshot readers share this small parser instead of post-checking a
//! lossy tree.

use std::fmt;

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number { value: f64, integer: bool },
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for JsonError {}

impl JsonValue {
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(text) => Some(text),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number { value, .. } => Some(*value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number { value, integer } if *integer && *value >= 0.0 => {
                let rounded = *value;
                if rounded <= u64::MAX as f64 {
                    Some(rounded as u64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|value| u32::try_from(value).ok())
    }

    pub fn as_i32(&self) -> Option<i32> {
        let value = self.as_f64()?;
        if !value.is_finite() || value.fract() != 0.0 {
            return None;
        }
        let integer = self.as_i64_integer()?;
        i32::try_from(integer).ok()
    }

    fn as_i64_integer(&self) -> Option<i64> {
        match self {
            JsonValue::Number { value, integer } if *integer => Some(*value as i64),
            _ => None,
        }
    }

    /// Object field lookup. Duplicate keys are rejected during parsing, so a
    /// single match is the entire content for that key.
    pub fn field(&self, name: &str) -> Option<&JsonValue> {
        self.as_object()?
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
}

pub fn parse_strict(bytes: &[u8]) -> Result<JsonValue, JsonError> {
    let text = std::str::from_utf8(bytes).map_err(|error| JsonError {
        offset: error.valid_up_to(),
        message: "snapshot is not valid UTF-8".to_string(),
    })?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        position: 0,
    };
    parser.skip_whitespace();
    let value = parser.parse_value(0)?;
    parser.skip_whitespace();
    if parser.position != parser.bytes.len() {
        return Err(parser.error("trailing data after JSON value"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn error(&self, message: &str) -> JsonError {
        JsonError {
            offset: self.position,
            message: message.to_string(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.position += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            Err(self.error("unexpected character in JSON"))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.error("JSON nesting is too deep"));
        }
        self.skip_whitespace();
        let byte = self
            .peek()
            .ok_or_else(|| self.error("unexpected end of JSON"))?;
        match byte {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_keyword("true", JsonValue::Bool(true)),
            b'f' => self.parse_keyword("false", JsonValue::Bool(false)),
            b'n' => self.parse_keyword("null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.error("unexpected character in JSON")),
        }
    }

    fn parse_keyword(&mut self, keyword: &str, value: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.position..].starts_with(keyword.as_bytes()) {
            self.position += keyword.len();
            Ok(value)
        } else {
            Err(self.error("invalid JSON keyword"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.expect(b'{')?;
        self.skip_whitespace();
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected object key"));
            }
            let key_offset = self.position;
            let key = self.parse_string()?;
            if fields.iter().any(|(existing, _)| existing == &key) {
                return Err(JsonError {
                    offset: key_offset,
                    message: format!("duplicate object key `{key}`"),
                });
            }
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.parse_value(depth + 1)?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(self.error("expected `,` or `}` in object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.expect(b'[')?;
        self.skip_whitespace();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.error("expected `,` or `]` in array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| self.error("unterminated string"))?;
            match byte {
                b'"' => {
                    self.position += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.position += 1;
                    let escaped = self
                        .peek()
                        .ok_or_else(|| self.error("unterminated escape"))?;
                    self.position += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.parse_hex4()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                if self.peek() != Some(b'\\') {
                                    return Err(self.error("unpaired surrogate in string"));
                                }
                                self.position += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(self.error("unpaired surrogate in string"));
                                }
                                self.position += 1;
                                let second = self.parse_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(self.error("invalid surrogate pair in string"));
                                }
                                0x10000
                                    + ((u32::from(first) - 0xd800) << 10)
                                    + (u32::from(second) - 0xdc00)
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(self.error("unpaired surrogate in string"));
                            } else {
                                u32::from(first)
                            };
                            let character = char::from_u32(code)
                                .ok_or_else(|| self.error("invalid string escape"))?;
                            out.push(character);
                        }
                        _ => return Err(self.error("invalid string escape")),
                    }
                }
                0x00..=0x1f => return Err(self.error("raw control character in string")),
                _ => {
                    // Copy one UTF-8 scalar from the already-validated input.
                    let rest = std::str::from_utf8(&self.bytes[self.position..])
                        .map_err(|_| self.error("invalid UTF-8 in string"))?;
                    let character = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.error("unterminated string"))?;
                    out.push(character);
                    self.position += character.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let byte = self
                .peek()
                .ok_or_else(|| self.error("unterminated unicode escape"))?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(self.error("invalid unicode escape")),
            };
            value = (value << 4) | u16::from(digit);
            self.position += 1;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err(self.error("invalid JSON number")),
        }
        let mut integer = true;
        if self.peek() == Some(b'.') {
            integer = false;
            self.position += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid JSON number fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integer = false;
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.error("invalid JSON number exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }
        let token = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| self.error("invalid JSON number"))?;
        let value: f64 = token
            .parse()
            .map_err(|_| self.error("invalid JSON number"))?;
        if !value.is_finite() {
            return Err(self.error("non-finite JSON number"));
        }
        Ok(JsonValue::Number { value, integer })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_keys_are_rejected_at_any_depth() {
        let error = parse_strict(br#"{"a":1,"b":{"x":1,"x":2}}"#).unwrap_err();
        assert!(error.message.contains("duplicate object key"));
    }

    #[test]
    fn non_finite_and_malformed_numbers_are_rejected() {
        assert!(parse_strict(b"{\"a\":1e999}").is_err());
        assert!(parse_strict(b"{\"a\":01}").is_err());
        assert!(parse_strict(b"{\"a\":1.}").is_err());
        assert!(parse_strict(b"{\"a\":NaN}").is_err());
    }

    #[test]
    fn integer_tokens_are_distinguished_from_floats() {
        let value = parse_strict(b"{\"i\":-3,\"f\":1.0,\"s\":\"a\\u00e9\\ud83d\\ude00\"}").unwrap();
        assert_eq!(value.field("i").and_then(JsonValue::as_i32), Some(-3));
        assert_eq!(value.field("f").and_then(JsonValue::as_u64), None);
        assert_eq!(value.field("f").and_then(JsonValue::as_f64), Some(1.0));
        assert_eq!(
            value.field("s").and_then(JsonValue::as_str),
            Some("a\u{e9}\u{1f600}")
        );
    }

    #[test]
    fn trailing_data_and_raw_control_characters_are_rejected() {
        assert!(parse_strict(b"{} {}").is_err());
        assert!(parse_strict(b"{\"a\":\"x\ny\"}").is_err());
        assert!(parse_strict(b"{\"a\":\"\\ud800\"}").is_err());
    }
}
