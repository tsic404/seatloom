//! Host side of the private `AF_UNIX` `SOCK_SEQPACKET` keyboard channel.
//!
//! The Host verifies the fixed system peer (`SO_PEERCRED`, per-message
//! credentials and a live process-instance proof), completes the
//! `bind`/`bind_ack` handshake and refuses to dispatch any packet that breaks
//! the channel binding or sequence rules.

use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
use nix::sys::socket::{
    getsockopt, recvmsg, sendmsg, setsockopt, sockopt, ControlMessageOwned, MsgFlags,
};

use seatloom_protocol::cr2::{
    BindAckPacket, BindPacket, ChannelPacket, CodecError, KeyEventPacket,
    OpenHostInputChannelResult, Ref, SeatControlView, BIND_ACK_ACCEPTED, BIND_ACK_REJECTED,
    CHANNEL_VERSION, MAX_CHANNEL_PACKET, OPERATION_BIND_ACK, REJECT_REASON_INVALID_ARGUMENT,
    REJECT_REASON_NOT_AVAILABLE, REJECT_REASON_STALE_GENERATION, REJECT_REASON_UNAUTHENTICATED,
};

use crate::process::ProcessInstance;

fn errno_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

/// Trusted launch context the Host compares the system's first bind packet
/// against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLaunchContext {
    pub system: ProcessInstance,
    pub channel_id: String,
    pub login: Ref,
    pub domain: Ref,
    pub host_instance: Ref,
    pub host_generation: Ref,
    pub seat: Ref,
    pub input_route_generation: Ref,
    pub keymap_version: Ref,
    pub reserved_set_generation: Ref,
}

impl HostLaunchContext {
    /// Derive the expected binding from the last successfully read view and
    /// the channel summary returned by `OpenHostInputChannel`.
    pub fn from_view(
        view: &SeatControlView,
        opened: &OpenHostInputChannelResult,
        system: ProcessInstance,
    ) -> Self {
        Self {
            system,
            channel_id: opened.channel_id.clone(),
            login: view.context.login.clone(),
            domain: view.context.domain.clone(),
            host_instance: opened.host_instance.clone(),
            host_generation: opened.host_generation.clone(),
            seat: view.seat.clone(),
            input_route_generation: view.input_route_generation.clone(),
            keymap_version: view.keymap_version.clone(),
            reserved_set_generation: view.reserved_set_generation.clone(),
        }
    }
}

/// C-R2-L rejection reason returned to the system in a `bind_ack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindRejectReason {
    Unauthenticated,
    NotAvailable,
    StaleGeneration,
    InvalidArgument,
}

impl BindRejectReason {
    pub fn as_str(self) -> &'static str {
        match self {
            BindRejectReason::Unauthenticated => REJECT_REASON_UNAUTHENTICATED,
            BindRejectReason::NotAvailable => REJECT_REASON_NOT_AVAILABLE,
            BindRejectReason::StaleGeneration => REJECT_REASON_STALE_GENERATION,
            BindRejectReason::InvalidArgument => REJECT_REASON_INVALID_ARGUMENT,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error("channel closed")]
    Closed,
    #[error("channel bind rejected: {0:?}")]
    Rejected(BindRejectReason),
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("channel peer credentials mismatch")]
    Unauthenticated,
    #[error("channel binding mismatch: {0}")]
    BindingMismatch(&'static str),
    #[error("unexpected channel packet")]
    UnexpectedPacket,
    #[error("sequence violation: expected {expected}, got {got}")]
    Sequence { expected: u64, got: u64 },
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

/// An established Host keyboard channel after a successful bind/ack.
pub struct HostInputChannel {
    fd: Option<OwnedFd>,
    expected: HostLaunchContext,
    next_sequence: u64,
}

impl HostInputChannel {
    /// Verify the returned descriptor and the first `bind` packet against the
    /// trusted launch context, then reply `bind_ack` accepted. Any mismatch
    /// replies rejected with the C-R2-L reason and closes the descriptor.
    pub fn accept(fd: OwnedFd, expected: &HostLaunchContext) -> Result<Self, ChannelError> {
        let credentials = getsockopt(&fd, sockopt::PeerCredentials).map_err(errno_io)?;
        let peer_ok = u32::try_from(credentials.pid()).ok() == Some(expected.system.pid)
            && credentials.uid() == expected.system.uid
            && expected.system.verify();
        setsockopt(&fd, sockopt::PassCred, &true).map_err(errno_io)?;
        if !peer_ok {
            let _ = send_bind_ack_for(
                fd.as_raw_fd(),
                expected,
                false,
                Some(BindRejectReason::Unauthenticated),
            );
            return Err(ChannelError::Unauthenticated);
        }
        let packet = match recv_packet(fd.as_raw_fd(), &expected.system) {
            Ok(packet) => packet,
            Err(ChannelError::Closed) => return Err(ChannelError::Closed),
            Err(ChannelError::Unauthenticated) => {
                let _ = send_bind_ack_for(
                    fd.as_raw_fd(),
                    expected,
                    false,
                    Some(BindRejectReason::Unauthenticated),
                );
                return Err(ChannelError::Unauthenticated);
            }
            Err(err) => {
                let _ = send_bind_ack_for(
                    fd.as_raw_fd(),
                    expected,
                    false,
                    Some(BindRejectReason::InvalidArgument),
                );
                return Err(err);
            }
        };
        let ChannelPacket::Bind(bind) = packet else {
            let _ = send_bind_ack_for(
                fd.as_raw_fd(),
                expected,
                false,
                Some(BindRejectReason::InvalidArgument),
            );
            return Err(ChannelError::UnexpectedPacket);
        };
        if let Err(reason) = verify_bind(expected, &bind) {
            let _ = send_bind_ack_for(fd.as_raw_fd(), expected, false, Some(reason));
            return Err(match reason {
                BindRejectReason::Unauthenticated => ChannelError::Unauthenticated,
                BindRejectReason::NotAvailable => ChannelError::BindingMismatch("bind target"),
                BindRejectReason::StaleGeneration => {
                    ChannelError::BindingMismatch("bind generation")
                }
                BindRejectReason::InvalidArgument => ChannelError::BindingMismatch("bind shape"),
            });
        }
        send_bind_ack_for(fd.as_raw_fd(), expected, true, None)?;
        Ok(Self {
            fd: Some(fd),
            expected: expected.clone(),
            next_sequence: 1,
        })
    }

    pub fn channel_id(&self) -> &str {
        &self.expected.channel_id
    }

    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Receive the next keyboard event. Any packet that is not a correctly
    /// bound, strictly consecutive `key_event` closes the channel and is not
    /// returned for dispatch.
    pub fn next_event(&mut self) -> Result<KeyEventPacket, ChannelError> {
        let Some(fd) = self.fd.as_ref() else {
            return Err(ChannelError::Closed);
        };
        let packet = match recv_packet(fd.as_raw_fd(), &self.expected.system) {
            Ok(packet) => packet,
            Err(err) => {
                self.close();
                return Err(err);
            }
        };
        let ChannelPacket::KeyEvent(event) = packet else {
            self.close();
            return Err(ChannelError::UnexpectedPacket);
        };
        if let Err(err) = self.verify_event(&event) {
            self.close();
            return Err(err);
        }
        if event.sequence == u64::MAX {
            // A sequence must never wrap on one channel.
            self.close();
        } else {
            self.next_sequence = event.sequence + 1;
        }
        Ok(event)
    }

    /// Wait up to `timeout` for the next event; `Ok(None)` means no packet
    /// arrived in time and the channel stays open.
    pub fn next_event_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<KeyEventPacket>, ChannelError> {
        let Some(fd) = self.fd.as_ref() else {
            return Err(ChannelError::Closed);
        };
        let wait = PollTimeout::try_from(timeout).map_err(|_| {
            ChannelError::Io(io::Error::new(io::ErrorKind::InvalidInput, "timeout"))
        })?;
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, wait) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => return Ok(None),
            Err(errno) => return Err(ChannelError::Io(io::Error::from_raw_os_error(errno as i32))),
        }
        self.next_event().map(Some)
    }

    /// Close the Host end immediately; later events are not delivered.
    pub fn close(&mut self) {
        self.fd = None;
    }

    fn verify_event(&self, event: &KeyEventPacket) -> Result<(), ChannelError> {
        if event.channel_id != self.expected.channel_id {
            return Err(ChannelError::BindingMismatch("channel_id"));
        }
        if event.seat != self.expected.seat {
            return Err(ChannelError::BindingMismatch("seat"));
        }
        if event.input_route_generation != self.expected.input_route_generation {
            return Err(ChannelError::BindingMismatch("input_route_generation"));
        }
        if event.keymap_version != self.expected.keymap_version {
            return Err(ChannelError::BindingMismatch("keymap_version"));
        }
        if event.reserved_set_generation != self.expected.reserved_set_generation {
            return Err(ChannelError::BindingMismatch("reserved_set_generation"));
        }
        if event.sequence != self.next_sequence {
            return Err(ChannelError::Sequence {
                expected: self.next_sequence,
                got: event.sequence,
            });
        }
        Ok(())
    }
}

fn verify_bind(expected: &HostLaunchContext, bind: &BindPacket) -> Result<(), BindRejectReason> {
    if bind.channel_id != expected.channel_id || bind.first_sequence != 1 {
        return Err(BindRejectReason::InvalidArgument);
    }
    if bind.login != expected.login
        || bind.domain != expected.domain
        || bind.host_instance != expected.host_instance
        || bind.seat != expected.seat
    {
        return Err(BindRejectReason::NotAvailable);
    }
    if bind.host_generation != expected.host_generation
        || bind.input_route_generation != expected.input_route_generation
        || bind.keymap_version != expected.keymap_version
        || bind.reserved_set_generation != expected.reserved_set_generation
    {
        return Err(BindRejectReason::StaleGeneration);
    }
    Ok(())
}

/// Send a `bind_ack` reply for `expected`. The accepted variant carries no
/// `reason`; the rejected variant carries the given C-R2-L rejection reason.
pub fn send_bind_ack_for(
    fd: RawFd,
    expected: &HostLaunchContext,
    accepted: bool,
    reason: Option<BindRejectReason>,
) -> Result<(), ChannelError> {
    let (result, reason) = if accepted {
        (BIND_ACK_ACCEPTED, None)
    } else {
        (
            BIND_ACK_REJECTED,
            Some(
                reason
                    .ok_or(ChannelError::BindingMismatch("missing reject reason"))?
                    .as_str()
                    .to_string(),
            ),
        )
    };
    let packet = ChannelPacket::BindAck(BindAckPacket {
        version: CHANNEL_VERSION,
        operation: OPERATION_BIND_ACK.to_string(),
        channel_id: expected.channel_id.clone(),
        host_instance: expected.host_instance.clone(),
        host_generation: expected.host_generation.clone(),
        input_route_generation: expected.input_route_generation.clone(),
        result: result.to_string(),
        reason,
    });
    send_packet(fd, &packet)
}

/// Verify peer credentials, decode and return one channel packet.
pub fn recv_packet(
    fd: RawFd,
    expected_system: &ProcessInstance,
) -> Result<ChannelPacket, ChannelError> {
    let mut buffer = vec![0u8; MAX_CHANNEL_PACKET + 1];
    loop {
        let (bytes, flags, credentials, unexpected_fds) = {
            let mut iov = [io::IoSliceMut::new(&mut buffer)];
            let mut cmsg_buf = nix::cmsg_space!([RawFd; 4], nix::libc::ucred);
            let message = match recvmsg::<()>(
                fd,
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::MSG_CMSG_CLOEXEC,
            ) {
                Ok(message) => message,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(errno) => {
                    return Err(ChannelError::Io(io::Error::from_raw_os_error(errno as i32)))
                }
            };
            let mut credentials = None;
            let mut unexpected_fds = Vec::new();
            for cmsg in message.cmsgs().map_err(|_| ChannelError::Unauthenticated)? {
                match cmsg {
                    ControlMessageOwned::ScmCredentials(cred) => {
                        credentials = Some((
                            u32::try_from(cred.pid()).map_err(|_| ChannelError::Unauthenticated)?,
                            cred.uid(),
                        ));
                    }
                    ControlMessageOwned::ScmRights(fds) => {
                        for raw in fds {
                            // SAFETY: received descriptors are owned here.
                            unexpected_fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                        }
                    }
                    _ => {}
                }
            }
            (message.bytes, message.flags, credentials, unexpected_fds)
        };
        if bytes == 0 {
            return Err(ChannelError::Closed);
        }
        if !unexpected_fds.is_empty() {
            return Err(ChannelError::UnexpectedPacket);
        }
        let Some((pid, uid)) = credentials else {
            return Err(ChannelError::Unauthenticated);
        };
        if pid != expected_system.pid || uid != expected_system.uid || !expected_system.verify() {
            return Err(ChannelError::Unauthenticated);
        }
        if flags.contains(MsgFlags::MSG_TRUNC) || bytes > MAX_CHANNEL_PACKET {
            return Err(ChannelError::Codec(CodecError::TooLarge));
        }
        return ChannelPacket::decode(&buffer[..bytes]).map_err(ChannelError::from);
    }
}

/// Wait up to `timeout` for a channel packet; `None` on timeout.
pub fn recv_packet_timeout(
    fd: RawFd,
    expected_system: &ProcessInstance,
    timeout: Duration,
) -> Result<Option<ChannelPacket>, ChannelError> {
    let wait = PollTimeout::try_from(timeout)
        .map_err(|_| ChannelError::Io(io::Error::new(io::ErrorKind::InvalidInput, "timeout")))?;
    let mut fds = [PollFd::new(
        // SAFETY: fd is owned by the caller for the duration of the poll.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) },
        PollFlags::POLLIN,
    )];
    match poll(&mut fds, wait) {
        Ok(0) => Ok(None),
        Ok(_) => recv_packet(fd, expected_system).map(Some),
        Err(nix::errno::Errno::EINTR) => Ok(None),
        Err(errno) => Err(ChannelError::Io(io::Error::from_raw_os_error(errno as i32))),
    }
}

/// Send one channel packet as a single `SOCK_SEQPACKET` datagram.
pub fn send_packet(fd: RawFd, packet: &ChannelPacket) -> Result<(), ChannelError> {
    let bytes = packet.encode()?;
    let iov = [io::IoSlice::new(&bytes)];
    loop {
        match sendmsg::<()>(fd, &iov, &[], MsgFlags::MSG_NOSIGNAL, None) {
            Ok(sent) if sent == bytes.len() => return Ok(()),
            Ok(_) => {
                return Err(ChannelError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short channel packet send",
                )))
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(errno) => return Err(ChannelError::Io(io::Error::from_raw_os_error(errno as i32))),
        }
    }
}
