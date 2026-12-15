use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// Control-plane requests are local, length-prefixed JSON on a protected
/// `SOCK_STREAM` socket. Only the configured authority UID may use it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    GrantLogin {
        login_instance: u64,
        login_generation: u32,
        domain: u64,
        seat: u64,
        uid: u32,
        authorized_outputs: Option<Vec<String>>,
    },
    IssueCredential {
        login_instance: u64,
        login_generation: u32,
        process_pid: u32,
        process_start_time: u64,
        role: u16,
        purpose: u16,
        domain: u64,
        seat: u64,
    },
    RevokeDomain {
        domain: u64,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok { credential: Option<Vec<u8>> },
    Err { error: String },
}

const MAX_FRAME: usize = 64 * 1024;

/// Read one length-prefixed JSON frame. `Ok(None)` means the peer closed the
/// stream between frames.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_bytes = [0u8; 4];
    match reader.read_exact(&mut len_bytes) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_le_bytes(len_bytes) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control frame too large",
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(Some(body))
}

pub fn write_frame<W: Write>(writer: &mut W, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control frame too large",
        ));
    }
    writer.write_all(&(body.len() as u32).to_le_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

/// Write one framed request.
pub fn write_request<W: Write>(writer: &mut W, request: &ControlRequest) -> io::Result<()> {
    let body = serde_json::to_vec(request)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    write_frame(writer, &body)
}

/// Read one framed response. `Ok(None)` means the peer closed the stream.
pub fn read_response<R: Read>(reader: &mut R) -> io::Result<Option<ControlResponse>> {
    let Some(body) = read_frame(reader)? else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Read one framed request.
pub fn read_request<R: Read>(reader: &mut R) -> io::Result<Option<ControlRequest>> {
    let Some(body) = read_frame(reader)? else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
}

/// Write one framed response.
pub fn write_response<W: Write>(writer: &mut W, response: &ControlResponse) -> io::Result<()> {
    let body = serde_json::to_vec(response)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    write_frame(writer, &body)
}
