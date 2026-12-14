use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

use nix::sys::socket::{
    connect, recvmsg, sendmsg, shutdown, socket, AddressFamily, ControlMessage,
    ControlMessageOwned, MsgFlags, Shutdown, SockFlag, SockType, UnixAddr,
};
use seatloom_protocol::{HEADER_LEN, MAX_FDS, MAX_PAYLOAD};
use std::io::{IoSlice, IoSliceMut};

fn errno_to_io(errno: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno as i32)
}

/// One record-oriented `AF_UNIX` `SOCK_SEQPACKET` connection.
pub struct SeqPacket {
    fd: OwnedFd,
}

impl SeqPacket {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let fd = socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(errno_to_io)?;
        let address = UnixAddr::new(path).map_err(errno_to_io)?;
        connect(fd.as_raw_fd(), &address).map_err(errno_to_io)?;
        Ok(SeqPacket { fd })
    }

    pub fn send(&self, bytes: &[u8], fds: &[OwnedFd]) -> io::Result<()> {
        let raw: Vec<RawFd> = fds.iter().map(|fd| fd.as_raw_fd()).collect();
        let cmsgs = if raw.is_empty() {
            Vec::new()
        } else {
            vec![ControlMessage::ScmRights(&raw)]
        };
        let iov = [IoSlice::new(bytes)];
        let sent = sendmsg::<()>(
            self.fd.as_raw_fd(),
            &iov,
            &cmsgs,
            MsgFlags::MSG_NOSIGNAL,
            None,
        )
        .map_err(errno_to_io)?;
        if sent != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short seqpacket send",
            ));
        }
        Ok(())
    }

    /// Receive one record. `None` means the peer closed the socket.
    pub fn recv(&self) -> io::Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
        let mut buf = vec![0u8; HEADER_LEN + MAX_PAYLOAD];
        let mut cmsg_buf = Vec::with_capacity(nix::sys::socket::cmsg_space::<RawFd>() * MAX_FDS);
        let (bytes_received, truncated, fds) = {
            let mut iov = [IoSliceMut::new(&mut buf)];
            let msg = recvmsg::<()>(
                self.fd.as_raw_fd(),
                &mut iov,
                Some(&mut cmsg_buf),
                MsgFlags::MSG_CMSG_CLOEXEC,
            )
            .map_err(errno_to_io)?;
            let mut fds = Vec::new();
            for cmsg in msg.cmsgs().map_err(errno_to_io)? {
                if let ControlMessageOwned::ScmRights(list) = cmsg {
                    for raw in list {
                        // SAFETY: SCM_RIGHTS descriptors are owned by this process.
                        fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                    }
                }
            }
            (msg.bytes, msg.flags.contains(MsgFlags::MSG_TRUNC), fds)
        };
        if bytes_received == 0 {
            return Ok(None);
        }
        if truncated {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "record exceeds the protocol limit",
            ));
        }
        Ok(Some((buf[..bytes_received].to_vec(), fds)))
    }

    pub fn shutdown(&self) {
        let _ = shutdown(self.fd.as_raw_fd(), Shutdown::Both);
    }
}

impl std::fmt::Debug for SeqPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeqPacket")
            .field("fd", &self.fd.as_raw_fd())
            .finish()
    }
}
