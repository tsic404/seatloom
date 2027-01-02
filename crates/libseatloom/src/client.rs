//! C-R2 user-endpoint client used by the current Host.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use nix::sys::socket::{
    getsockopt, recvmsg, sendmsg, setsockopt, sockopt, ControlMessageOwned, MsgFlags,
};
use serde::Serialize;

use seatloom_protocol::cr2::{
    decode_strict, CodecError, Cr2ErrorCode, Cr2ReplyEnvelope, GetCurrentSeatControlViewRequest,
    Meta, NegotiateRequest, NegotiateResult, OpenHostInputChannelRequest,
    OpenHostInputChannelResult, Ref, ReserveRequestIdRequest, ReserveRequestIdResult,
    SeatControlView, CONTROL_MAJOR,
};

use crate::channel::HostInputChannel;
use crate::process::ProcessInstance;

/// Internal adapter frame limit mirrors the protected control port.
pub const MAX_CR2_FRAME: usize = 64 * 1024;
const MAX_FDS_PER_FRAME: usize = 4;
const FD_SCM_SLOTS: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("C-R2 error: {0}")]
    Refused(Cr2ErrorCode),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
}

/// One successfully negotiated C-36 endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    pub major: u16,
    pub minor: u16,
    pub authority_generation: u64,
}

/// Result of `OpenHostInputChannel`: the channel summary plus the single
/// `SCM_RIGHTS` descriptor whose peer is `seatloomd`'s retained system end.
pub struct OpenedHostInputChannel {
    pub result: OpenHostInputChannelResult,
    pub fd: OwnedFd,
    /// Kernel-proven identity of the fixed C-R2 peer from `SO_PEERCRED`.
    pub authority: ProcessInstance,
}

impl OpenedHostInputChannel {
    /// Complete the Host side of the bind handshake and return the event
    /// channel. The descriptor is closed if verification fails.
    pub fn accept(
        self,
        expected: &crate::channel::HostLaunchContext,
    ) -> Result<HostInputChannel, crate::channel::ChannelError> {
        HostInputChannel::accept(self.fd, expected)
    }
}

/// Connected C-R2 user-endpoint client for one Host connection.
pub struct HostControlClient {
    stream: UnixStream,
    authority: ProcessInstance,
    negotiated: Option<Negotiated>,
}

impl HostControlClient {
    /// Connect to the daemon's C-R2 user endpoint and pin the kernel peer
    /// instance for every later frame.
    pub fn connect(path: &Path) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(path)?;
        let credentials = getsockopt(&stream, sockopt::PeerCredentials).map_err(errno_io)?;
        let pid =
            u32::try_from(credentials.pid()).map_err(|_| ClientError::Protocol("peer pid"))?;
        let uid = credentials.uid();
        let authority = ProcessInstance::capture(pid, uid)
            .ok_or(ClientError::Protocol("peer process instance unavailable"))?;
        if !authority.verify() {
            return Err(ClientError::Protocol("peer process instance is gone"));
        }
        // Receive per-message kernel credentials so each reply is proven to
        // come from the fixed peer, not just the connect-time socket.
        setsockopt(&stream, sockopt::PassCred, &true).map_err(errno_io)?;
        Ok(Self {
            stream,
            authority,
            negotiated: None,
        })
    }

    pub fn authority(&self) -> ProcessInstance {
        self.authority
    }

    pub fn negotiated(&self) -> Option<Negotiated> {
        self.negotiated
    }

    /// Negotiate C-R2 major 1 for this endpoint connection.
    pub fn negotiate(&mut self, major: u16) -> Result<Negotiated, ClientError> {
        let request = NegotiateRequest {
            op: "negotiate".to_string(),
            major,
        };
        let (_, value) = self.exchange(&request, false)?;
        let result: NegotiateResult = serde_json::from_value(value)
            .map_err(|_| ClientError::Protocol("negotiate result shape"))?;
        if result.major != CONTROL_MAJOR {
            return Err(ClientError::Protocol("negotiate selected major"));
        }
        let negotiated = Negotiated {
            major: result.major,
            minor: result.minor,
            authority_generation: result.authority_generation,
        };
        self.negotiated = Some(negotiated);
        Ok(negotiated)
    }

    /// Reserve a one-time 128-bit request ID bound to this connection and
    /// authority generation.
    pub fn reserve_request_id(&mut self) -> Result<String, ClientError> {
        let request = ReserveRequestIdRequest {
            op: "reserve_request_id".to_string(),
        };
        let (_, value) = self.exchange(&request, false)?;
        let result: ReserveRequestIdResult = serde_json::from_value(value)
            .map_err(|_| ClientError::Protocol("reserve_request_id result shape"))?;
        if seatloom_protocol::cr2::decode_u128(&result.request_id).is_none() {
            return Err(ClientError::Protocol("request_id encoding"));
        }
        Ok(result.request_id)
    }

    /// Read the current seat control view. This is a read-only operation: it
    /// carries no `meta`, consumes no request ID and has no expected revision.
    pub fn get_current_seat_control_view(
        &mut self,
        seat: &Ref,
    ) -> Result<SeatControlView, ClientError> {
        let request = GetCurrentSeatControlViewRequest {
            op: "get_current_seat_control_view".to_string(),
            seat: seat.clone(),
        };
        let (_, value) = self.exchange(&request, false)?;
        let view: SeatControlView = serde_json::from_value(value)
            .map_err(|_| ClientError::Protocol("view result shape"))?;
        if !view.is_valid_shape() {
            return Err(ClientError::Protocol("view shape"));
        }
        Ok(view)
    }

    /// Open a private Host keyboard channel bound to the current Host/Seat
    /// snapshot. Exactly one descriptor must accompany a successful reply and
    /// its descriptor marker must match the returned channel summary.
    pub fn open_host_input_channel(
        &mut self,
        meta: &Meta,
        seat: &Ref,
    ) -> Result<OpenedHostInputChannel, ClientError> {
        let request = OpenHostInputChannelRequest {
            op: "open_host_input_channel".to_string(),
            meta: meta.clone(),
            seat: seat.clone(),
        };
        let (fd, value) = self.exchange(&request, true)?;
        let result: OpenHostInputChannelResult = serde_json::from_value(value)
            .map_err(|_| ClientError::Protocol("open channel result shape"))?;
        if !result.is_valid_shape() {
            return Err(ClientError::Protocol("open channel shape"));
        }
        let Some(fd) = fd else {
            return Err(ClientError::Protocol("missing channel descriptor"));
        };
        Ok(OpenedHostInputChannel {
            result,
            fd,
            authority: self.authority,
        })
    }

    fn exchange(
        &mut self,
        request: &impl Serialize,
        expect_fd: bool,
    ) -> Result<(Option<OwnedFd>, serde_json::Value), ClientError> {
        let body = serde_json::to_vec(request)
            .map_err(|err| ClientError::Codec(CodecError::Malformed(err.to_string())))?;
        if body.len() > MAX_CR2_FRAME {
            return Err(ClientError::Protocol("request frame too large"));
        }
        write_frame(&self.stream, &body)?;
        let (reply, fd) = read_frame(&self.stream, self.authority)?;
        let envelope: Cr2ReplyEnvelope = decode_strict(&reply)?;
        match (envelope.ok, envelope.error) {
            (Some(ok), None) => {
                if expect_fd && fd.is_none() {
                    return Err(ClientError::Protocol("missing channel descriptor"));
                }
                if !expect_fd && fd.is_some() {
                    return Err(ClientError::Protocol("unexpected descriptor on read reply"));
                }
                Ok((fd, ok))
            }
            (None, Some(error)) => {
                drop(fd);
                let Some(code) = Cr2ErrorCode::parse(&error.code) else {
                    return Err(ClientError::Protocol("unknown C-R2 error code"));
                };
                Err(ClientError::Refused(code))
            }
            _ => Err(ClientError::Protocol(
                "reply must contain exactly one of ok or error",
            )),
        }
    }
}

fn errno_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

fn write_frame(stream: &UnixStream, body: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(body);
    let mut sent = 0;
    while sent < frame.len() {
        let iov = [io::IoSlice::new(&frame[sent..])];
        match sendmsg::<()>(stream.as_raw_fd(), &iov, &[], MsgFlags::MSG_NOSIGNAL, None) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "control frame send returned zero",
                ))
            }
            Ok(n) => sent += n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(errno) => return Err(io::Error::from_raw_os_error(errno as i32)),
        }
    }
    Ok(())
}

fn frame_len(data: &[u8]) -> Result<Option<usize>, ClientError> {
    if data.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if len > MAX_CR2_FRAME {
        return Err(ClientError::Protocol("reply frame too large"));
    }
    Ok(Some(len))
}

fn read_frame(
    stream: &UnixStream,
    authority: ProcessInstance,
) -> Result<(Vec<u8>, Option<OwnedFd>), ClientError> {
    let raw = stream.as_raw_fd();
    let mut data: Vec<u8> = Vec::new();
    let mut fds: Vec<OwnedFd> = Vec::new();
    let mut saw_credentials = false;
    loop {
        let wanted = match frame_len(&data)? {
            Some(len) => 4 + len,
            None => 4,
        };
        let remaining = wanted - data.len();
        let mut buffer = [0u8; 4096];
        let chunk_len = remaining.min(buffer.len());
        let chunk = recv_chunk(raw, &mut buffer[..chunk_len])?;
        let received = chunk.bytes;
        if received == 0 {
            return Err(ClientError::Protocol("reply stream closed mid-frame"));
        }
        if chunk.credentials.is_empty() {
            if !saw_credentials {
                return Err(ClientError::Protocol("missing per-message credentials"));
            }
        } else {
            for (pid, uid) in &chunk.credentials {
                if *pid != authority.pid || *uid != authority.uid {
                    return Err(ClientError::Protocol("per-message credentials mismatch"));
                }
            }
            saw_credentials = true;
        }
        fds.extend(chunk.fds);
        data.extend_from_slice(&buffer[..received]);
        if let Some(len) = frame_len(&data)? {
            let total = 4 + len;
            if data.len() > total {
                return Err(ClientError::Protocol("trailing bytes after reply frame"));
            }
            if data.len() == total {
                if fds.len() > 1 {
                    return Err(ClientError::Protocol(
                        "reply must carry at most one descriptor",
                    ));
                }
                let fd = fds.pop();
                return Ok((data[4..].to_vec(), fd));
            }
        }
    }
}

struct ReceivedChunk {
    bytes: usize,
    fds: Vec<OwnedFd>,
    credentials: Vec<(u32, u32)>,
}

fn recv_chunk(fd: RawFd, buffer: &mut [u8]) -> Result<ReceivedChunk, ClientError> {
    let mut iov = [io::IoSliceMut::new(buffer)];
    let mut cmsg_buf = nix::cmsg_space!([RawFd; FD_SCM_SLOTS], nix::libc::ucred);
    loop {
        match recvmsg::<()>(
            fd,
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(message) => {
                if message.flags.contains(MsgFlags::MSG_TRUNC)
                    || message.flags.contains(MsgFlags::MSG_CTRUNC)
                {
                    return Err(ClientError::Protocol("truncated reply frame"));
                }
                let mut fds = Vec::new();
                let mut credentials = Vec::new();
                for cmsg in message
                    .cmsgs()
                    .map_err(|_| ClientError::Protocol("cmsgs"))?
                {
                    match cmsg {
                        ControlMessageOwned::ScmRights(raw_fds) => {
                            for raw in raw_fds {
                                // SAFETY: SCM_RIGHTS descriptors are owned by
                                // this process once received.
                                fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                            }
                        }
                        ControlMessageOwned::ScmCredentials(cred) => {
                            credentials.push((
                                u32::try_from(cred.pid())
                                    .map_err(|_| ClientError::Protocol("credential pid"))?,
                                cred.uid(),
                            ));
                        }
                        _ => {}
                    }
                }
                if fds.len() > MAX_FDS_PER_FRAME {
                    return Err(ClientError::Protocol("too many descriptors"));
                }
                return Ok(ReceivedChunk {
                    bytes: message.bytes,
                    fds,
                    credentials,
                });
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(errno) => return Err(ClientError::Io(io::Error::from_raw_os_error(errno as i32))),
        }
    }
}
