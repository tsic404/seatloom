//! Shared sync-fence readiness used by both the Engine admission gate and the
//! GPU Worker. A descriptor is ready only when it reports a real readable
//! event: a pure hangup, error or invalid descriptor is never completion.

use std::os::fd::RawFd;

pub fn monotonic_ns() -> u64 {
    let mut ts = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer for clock_gettime.
    unsafe {
        nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut ts);
    }
    (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
}

pub fn poll_readable(fd: RawFd, timeout_ns: u64) -> bool {
    let timeout = nix::libc::timespec {
        tv_sec: (timeout_ns / 1_000_000_000) as nix::libc::time_t,
        tv_nsec: (timeout_ns % 1_000_000_000) as nix::libc::time_t,
    };
    let mut poll_fd = nix::libc::pollfd {
        fd,
        events: nix::libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll_fd` and `timeout` are valid for the duration of this call.
    let ready = unsafe { nix::libc::ppoll(&mut poll_fd, 1, &timeout, std::ptr::null_mut()) };
    ready > 0
        && poll_fd.revents & nix::libc::POLLIN != 0
        && poll_fd.revents & (nix::libc::POLLERR | nix::libc::POLLNVAL) == 0
}

pub fn is_readable(fd: RawFd) -> bool {
    poll_readable(fd, 0)
}

pub fn wait_until_readable(fd: RawFd, deadline_ns: u64) -> bool {
    let now = monotonic_ns();
    if now >= deadline_ns {
        return false;
    }
    if !poll_readable(fd, deadline_ns - now) {
        return false;
    }
    monotonic_ns() < deadline_ns
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn readiness_requires_pollin_and_rejects_pure_hangup() {
        let (read, write) = nix::unistd::pipe().expect("pipe");
        assert!(!is_readable(read.as_raw_fd()));
        nix::unistd::write(&write, b"x").expect("write");
        assert!(is_readable(read.as_raw_fd()));

        let (read, write) = nix::unistd::pipe().expect("pipe");
        drop(write);
        assert!(
            !is_readable(read.as_raw_fd()),
            "a pure hangup has no readable event"
        );
        let expired = monotonic_ns();
        assert!(!wait_until_readable(read.as_raw_fd(), expired));
    }
}
