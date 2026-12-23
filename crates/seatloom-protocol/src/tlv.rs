use crate::error::WireError;

pub const TYPE_U8: u8 = 1;
pub const TYPE_U16: u8 = 2;
pub const TYPE_U32: u8 = 3;
pub const TYPE_U64: u8 = 4;
pub const TYPE_I32: u8 = 5;
pub const TYPE_BOOL: u8 = 6;
pub const TYPE_UTF8: u8 = 7;
pub const TYPE_BYTES: u8 = 8;
pub const TYPE_NESTED: u8 = 9;
pub const TYPE_LIST: u8 = 10;

const FLAG_REQUIRED: u8 = 0x01;
const MAX_DEPTH: usize = 8;
const MAX_LIST_ITEMS: usize = 256;
const MAX_STRING: usize = 4096;

/// One tagged value. A tag is unique within its enclosing struct.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I32(i32),
    Bool(bool),
    Utf8(String),
    Bytes(Vec<u8>),
    /// Struct fields, tags unique and decoded with the strict duplicate rule.
    Nested(Vec<Tlv>),
    /// List of structs. Each item is its own strict TLV struct.
    List(Vec<Vec<Tlv>>),
}

impl Value {
    fn type_code(&self) -> u8 {
        match self {
            Value::U8(_) => TYPE_U8,
            Value::U16(_) => TYPE_U16,
            Value::U32(_) => TYPE_U32,
            Value::U64(_) => TYPE_U64,
            Value::I32(_) => TYPE_I32,
            Value::Bool(_) => TYPE_BOOL,
            Value::Utf8(_) => TYPE_UTF8,
            Value::Bytes(_) => TYPE_BYTES,
            Value::Nested(_) => TYPE_NESTED,
            Value::List(_) => TYPE_LIST,
        }
    }

    fn encoded_len(&self) -> Result<usize, WireError> {
        let len = match self {
            Value::U8(_) => 1,
            Value::U16(_) => 2,
            Value::U32(_) | Value::I32(_) => 4,
            Value::U64(_) => 8,
            Value::Bool(_) => 1,
            Value::Utf8(text) => text.len(),
            Value::Bytes(bytes) => bytes.len(),
            Value::Nested(fields) => encode_tlvs(fields)?.len(),
            Value::List(items) => {
                let mut len = 4;
                for item in items {
                    let encoded = encode_tlvs(item)?;
                    len += 4 + encoded.len();
                }
                len
            }
        };
        Ok(len)
    }
}

/// One TLV record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    pub tag: u16,
    pub required: bool,
    pub value: Value,
}

/// Encode a struct's fields. The wire layout is `tag:u16, type:u8, flags:u8,
/// length:u32, value[length]` in little-endian byte order.
pub fn encode_tlvs(fields: &[Tlv]) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    for field in fields {
        let len = field.value.encoded_len()?;
        if len > MAX_PAYLOAD_FIELD {
            return Err(WireError::TooLong);
        }
        out.extend_from_slice(&field.tag.to_le_bytes());
        out.push(field.value.type_code());
        out.push(if field.required { FLAG_REQUIRED } else { 0 });
        out.extend_from_slice(&(len as u32).to_le_bytes());
        match &field.value {
            Value::U8(value) => out.push(*value),
            Value::U16(value) => out.extend_from_slice(&value.to_le_bytes()),
            Value::U32(value) => out.extend_from_slice(&value.to_le_bytes()),
            Value::U64(value) => out.extend_from_slice(&value.to_le_bytes()),
            Value::I32(value) => out.extend_from_slice(&value.to_le_bytes()),
            Value::Bool(value) => out.push(u8::from(*value)),
            Value::Utf8(text) => out.extend_from_slice(text.as_bytes()),
            Value::Bytes(bytes) => out.extend_from_slice(bytes),
            Value::Nested(fields) => out.extend_from_slice(&encode_tlvs(fields)?),
            Value::List(items) => {
                if items.len() > MAX_LIST_ITEMS {
                    return Err(WireError::TooManyItems);
                }
                out.extend_from_slice(&(items.len() as u32).to_le_bytes());
                for item in items {
                    let encoded = encode_tlvs(item)?;
                    out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
                    out.extend_from_slice(&encoded);
                }
            }
        }
    }
    Ok(out)
}

const MAX_PAYLOAD_FIELD: usize = 1024 * 1024;

/// Decode a struct payload. Unknown tags marked required fail; unknown
/// optional tags are skipped. Duplicate tags fail.
pub fn decode_tlvs(bytes: &[u8]) -> Result<Vec<Tlv>, WireError> {
    decode_tlvs_at(bytes, 0)
}

fn decode_tlvs_at(bytes: &[u8], depth: usize) -> Result<Vec<Tlv>, WireError> {
    if depth > MAX_DEPTH {
        return Err(WireError::DepthExceeded);
    }
    let mut fields: Vec<Tlv> = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 8 {
            return Err(WireError::Truncated);
        }
        let tag = u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("slice length"));
        let type_code = bytes[offset + 2];
        let flags = bytes[offset + 3];
        let length = u32::from_le_bytes(
            bytes[offset + 4..offset + 8]
                .try_into()
                .expect("slice length"),
        ) as usize;
        offset += 8;
        if bytes.len() - offset < length {
            return Err(WireError::Truncated);
        }
        let raw = &bytes[offset..offset + length];
        offset += length;

        let value = match type_code {
            TYPE_U8 => {
                require_len(raw, 1)?;
                Value::U8(raw[0])
            }
            TYPE_U16 => {
                require_len(raw, 2)?;
                Value::U16(u16::from_le_bytes(raw.try_into().expect("checked length")))
            }
            TYPE_U32 => {
                require_len(raw, 4)?;
                Value::U32(u32::from_le_bytes(raw.try_into().expect("checked length")))
            }
            TYPE_U64 => {
                require_len(raw, 8)?;
                Value::U64(u64::from_le_bytes(raw.try_into().expect("checked length")))
            }
            TYPE_I32 => {
                require_len(raw, 4)?;
                Value::I32(i32::from_le_bytes(raw.try_into().expect("checked length")))
            }
            TYPE_BOOL => {
                require_len(raw, 1)?;
                match raw[0] {
                    0 => Value::Bool(false),
                    1 => Value::Bool(true),
                    _ => return Err(WireError::InvalidValue),
                }
            }
            TYPE_UTF8 => {
                if raw.len() > MAX_STRING {
                    return Err(WireError::TooLong);
                }
                Value::Utf8(
                    std::str::from_utf8(raw)
                        .map_err(|_| WireError::BadUtf8)?
                        .to_string(),
                )
            }
            TYPE_BYTES => Value::Bytes(raw.to_vec()),
            TYPE_NESTED => Value::Nested(decode_tlvs_at(raw, depth + 1)?),
            TYPE_LIST => {
                if raw.len() < 4 {
                    return Err(WireError::Truncated);
                }
                let count =
                    u32::from_le_bytes(raw[0..4].try_into().expect("slice length")) as usize;
                if count > MAX_LIST_ITEMS {
                    return Err(WireError::TooManyItems);
                }
                let mut items = Vec::with_capacity(count);
                let mut cursor = 4usize;
                for _ in 0..count {
                    if raw.len() - cursor < 4 {
                        return Err(WireError::Truncated);
                    }
                    let item_len = u32::from_le_bytes(
                        raw[cursor..cursor + 4].try_into().expect("slice length"),
                    ) as usize;
                    cursor += 4;
                    if raw.len() - cursor < item_len {
                        return Err(WireError::Truncated);
                    }
                    items.push(decode_tlvs_at(&raw[cursor..cursor + item_len], depth + 1)?);
                    cursor += item_len;
                }
                if cursor != raw.len() {
                    return Err(WireError::TrailingBytes);
                }
                Value::List(items)
            }
            other => return Err(WireError::UnknownType(other)),
        };

        if fields.iter().any(|existing| existing.tag == tag) {
            return Err(WireError::DuplicateTag(tag));
        }
        fields.push(Tlv {
            tag,
            required: flags & FLAG_REQUIRED != 0,
            value,
        });
    }
    Ok(fields)
}

fn require_len(raw: &[u8], expected: usize) -> Result<(), WireError> {
    if raw.len() != expected {
        return Err(WireError::InvalidValue);
    }
    Ok(())
}

/// Builds a struct payload. Duplicate tags are rejected on the receiving side,
/// so callers pass each tag once.
#[derive(Debug, Default, Clone)]
pub struct TlvWriter {
    fields: Vec<Tlv>,
}

impl TlvWriter {
    pub fn new() -> Self {
        TlvWriter { fields: Vec::new() }
    }

    pub fn push(&mut self, tag: u16, required: bool, value: Value) {
        self.fields.push(Tlv {
            tag,
            required,
            value,
        });
    }

    pub fn u8(&mut self, tag: u16, value: u8) {
        self.push(tag, true, Value::U8(value));
    }

    pub fn u16(&mut self, tag: u16, value: u16) {
        self.push(tag, true, Value::U16(value));
    }

    pub fn u32(&mut self, tag: u16, value: u32) {
        self.push(tag, true, Value::U32(value));
    }

    pub fn u64(&mut self, tag: u16, value: u64) {
        self.push(tag, true, Value::U64(value));
    }

    pub fn i32(&mut self, tag: u16, value: i32) {
        self.push(tag, true, Value::I32(value));
    }

    pub fn bool(&mut self, tag: u16, value: bool) {
        self.push(tag, true, Value::Bool(value));
    }

    pub fn utf8(&mut self, tag: u16, value: &str) {
        self.push(tag, true, Value::Utf8(value.to_string()));
    }

    pub fn bytes(&mut self, tag: u16, value: &[u8]) {
        self.push(tag, true, Value::Bytes(value.to_vec()));
    }

    pub fn optional_u64(&mut self, tag: u16, value: Option<u64>) {
        if let Some(value) = value {
            self.push(tag, false, Value::U64(value));
        }
    }

    pub fn optional_u16(&mut self, tag: u16, value: Option<u16>) {
        if let Some(value) = value {
            self.push(tag, false, Value::U16(value));
        }
    }

    pub fn optional_bytes(&mut self, tag: u16, value: Option<&[u8]>) {
        if let Some(value) = value {
            self.push(tag, false, Value::Bytes(value.to_vec()));
        }
    }

    pub fn nested(&mut self, tag: u16, fields: Vec<Tlv>) {
        self.push(tag, true, Value::Nested(fields));
    }

    pub fn list(&mut self, tag: u16, items: Vec<Vec<Tlv>>) {
        self.push(tag, true, Value::List(items));
    }

    pub fn finish(self) -> Vec<u8> {
        encode_tlvs(&self.fields).expect("TLV fields are within protocol limits")
    }
}

/// Read access to a decoded struct. Required field accessors fail with
/// `MissingField`; optional accessors return `None`.
#[derive(Debug, Clone)]
pub struct TlvReader {
    fields: Vec<Tlv>,
}

impl TlvReader {
    pub fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        Ok(TlvReader {
            fields: decode_tlvs(bytes)?,
        })
    }

    /// Parse a struct and reject any unknown tag marked required by the
    /// sender. Unknown optional tags are tolerated and ignored by accessors.
    pub fn parse_known(bytes: &[u8], known: &[u16]) -> Result<Self, WireError> {
        let reader = Self::parse(bytes)?;
        reader.check_required_unknown(known)?;
        Ok(reader)
    }

    pub fn check_required_unknown(&self, known: &[u16]) -> Result<(), WireError> {
        for field in &self.fields {
            if field.required && !known.contains(&field.tag) {
                return Err(WireError::UnknownRequiredTag(field.tag));
            }
        }
        Ok(())
    }

    pub fn list_known(&self, tag: u16, known: &[u16]) -> Result<Vec<TlvReader>, WireError> {
        let items = self.list(tag)?;
        for item in &items {
            item.check_required_unknown(known)?;
        }
        Ok(items)
    }

    pub fn from_fields(fields: Vec<Tlv>) -> Self {
        TlvReader { fields }
    }

    pub fn fields(&self) -> &[Tlv] {
        &self.fields
    }

    fn find(&self, tag: u16) -> Result<&Value, WireError> {
        self.fields
            .iter()
            .find(|field| field.tag == tag)
            .map(|field| &field.value)
            .ok_or(WireError::MissingField(tag))
    }

    fn find_optional(&self, tag: u16) -> Option<&Value> {
        self.fields
            .iter()
            .find(|field| field.tag == tag)
            .map(|field| &field.value)
    }

    pub fn u8(&self, tag: u16) -> Result<u8, WireError> {
        match self.find(tag)? {
            Value::U8(value) => Ok(*value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn u16(&self, tag: u16) -> Result<u16, WireError> {
        match self.find(tag)? {
            Value::U16(value) => Ok(*value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn u32(&self, tag: u16) -> Result<u32, WireError> {
        match self.find(tag)? {
            Value::U32(value) => Ok(*value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn u64(&self, tag: u16) -> Result<u64, WireError> {
        match self.find(tag)? {
            Value::U64(value) => Ok(*value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn i32(&self, tag: u16) -> Result<i32, WireError> {
        match self.find(tag)? {
            Value::I32(value) => Ok(*value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn bool(&self, tag: u16) -> Result<bool, WireError> {
        match self.find(tag)? {
            Value::Bool(value) => Ok(*value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn utf8(&self, tag: u16) -> Result<&str, WireError> {
        match self.find(tag)? {
            Value::Utf8(value) => Ok(value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn bytes(&self, tag: u16) -> Result<&[u8], WireError> {
        match self.find(tag)? {
            Value::Bytes(value) => Ok(value),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn nested(&self, tag: u16) -> Result<TlvReader, WireError> {
        match self.find(tag)? {
            Value::Nested(fields) => Ok(TlvReader::from_fields(fields.clone())),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn list(&self, tag: u16) -> Result<Vec<TlvReader>, WireError> {
        match self.find(tag)? {
            Value::List(items) => Ok(items
                .iter()
                .map(|item| TlvReader::from_fields(item.clone()))
                .collect()),
            _ => Err(WireError::WrongType(tag)),
        }
    }

    pub fn optional_u32(&self, tag: u16) -> Result<Option<u32>, WireError> {
        match self.find_optional(tag) {
            Some(Value::U32(value)) => Ok(Some(*value)),
            Some(_) => Err(WireError::WrongType(tag)),
            None => Ok(None),
        }
    }

    /// An optional list; a peer that predates the field simply omits it.
    pub fn optional_list(&self, tag: u16) -> Result<Option<Vec<TlvReader>>, WireError> {
        match self.find_optional(tag) {
            Some(Value::List(items)) => Ok(Some(
                items
                    .iter()
                    .map(|item| TlvReader::from_fields(item.clone()))
                    .collect(),
            )),
            Some(_) => Err(WireError::WrongType(tag)),
            None => Ok(None),
        }
    }

    pub fn optional_u16(&self, tag: u16) -> Result<Option<u16>, WireError> {
        match self.find_optional(tag) {
            Some(Value::U16(value)) => Ok(Some(*value)),
            Some(_) => Err(WireError::WrongType(tag)),
            None => Ok(None),
        }
    }

    pub fn optional_u64(&self, tag: u16) -> Result<Option<u64>, WireError> {
        match self.find_optional(tag) {
            Some(Value::U64(value)) => Ok(Some(*value)),
            Some(_) => Err(WireError::WrongType(tag)),
            None => Ok(None),
        }
    }

    pub fn optional_bytes(&self, tag: u16) -> Result<Option<&[u8]>, WireError> {
        match self.find_optional(tag) {
            Some(Value::Bytes(value)) => Ok(Some(value)),
            Some(_) => Err(WireError::WrongType(tag)),
            None => Ok(None),
        }
    }

    pub fn optional_utf8(&self, tag: u16) -> Result<Option<&str>, WireError> {
        match self.find_optional(tag) {
            Some(Value::Utf8(value)) => Ok(Some(value)),
            Some(_) => Err(WireError::WrongType(tag)),
            None => Ok(None),
        }
    }
}

/// Encode a list of strings as a LIST of single-field structs.
pub fn string_list(items: &[String]) -> Vec<Vec<Tlv>> {
    items
        .iter()
        .map(|item| {
            vec![Tlv {
                tag: 1,
                required: true,
                value: Value::Utf8(item.clone()),
            }]
        })
        .collect()
}

/// Decode a LIST whose items each carry one UTF-8 field at tag 1.
pub fn decode_string_list(items: &[TlvReader]) -> Result<Vec<String>, WireError> {
    items
        .iter()
        .map(|item| Ok(item.utf8(1)?.to_string()))
        .collect()
}
