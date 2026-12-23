use seatloom_core::ProcessVerifier;
use std::os::fd::RawFd;
use std::path::Path;

/// Start time of a process from `/proc/<pid>/stat` (field 22), used as the
/// process instance in launch proofs.
pub fn process_start_time(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest = &text[close + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After the comm field, field 3 (state) is index 0; field 22 (starttime)
    // is index 19.
    fields.get(19)?.parse().ok()
}

/// Exit state of a process from `/proc/<pid>/stat`.
///
/// Only a confirmed absence (`ENOENT`) or a clearly dead state proves the
/// instance has exited. A permission, I/O or malformed-read error is unknown
/// and must never be reported as exited, so reconciliation keeps the old
/// instance isolated instead of admitting a new generation on unproven evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessExit {
    Exited,
    Running,
    Unknown,
}

/// Exit state of a process by `/proc/<pid>/stat`.
pub fn process_exit_state(pid: u32) -> ProcessExit {
    process_exit_state_from_stat(Path::new(&format!("/proc/{pid}/stat")))
}

/// Exit state from an already-resolved `/proc` stat path. Testable error
/// classification: `ENOENT` is the only read error that proves the instance
/// is gone; every other error is unknown.
pub fn process_exit_state_from_stat(path: &Path) -> ProcessExit {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return ProcessExit::Exited,
        Err(_) => return ProcessExit::Unknown,
    };
    let Some(close) = text.rfind(')') else {
        return ProcessExit::Unknown;
    };
    let Some(state) = text[close + 1..].split_whitespace().next() else {
        return ProcessExit::Unknown;
    };
    if matches!(state, "Z" | "X" | "x") {
        ProcessExit::Exited
    } else {
        ProcessExit::Running
    }
}

/// True only once the process exit is confirmed. Unknown or error results are
/// reported as `false` so callers cannot treat an unreadable `/proc` entry
/// as proof that the instance is gone.
pub fn process_has_exited(pid: u32) -> bool {
    process_has_exited_from_stat(Path::new(&format!("/proc/{pid}/stat")))
}

/// Exit confirmation from an already-resolved `/proc` stat path.
pub fn process_has_exited_from_stat(path: &Path) -> bool {
    matches!(process_exit_state_from_stat(path), ProcessExit::Exited)
}

/// Exit observation of a pidfd without sending any signal. A pidfd becomes
/// readable (`POLLIN`) when its process exits, so this works even when the
/// caller has no permission to signal the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdObservation {
    Alive,
    Exited,
    Unknown,
}

pub fn pidfd_observe(pidfd: RawFd) -> PidfdObservation {
    loop {
        let mut pollfd = nix::libc::pollfd {
            fd: pidfd,
            events: nix::libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { nix::libc::poll(&mut pollfd, 1, 0) };
        if result < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return PidfdObservation::Unknown;
        }
        if result == 0 {
            return PidfdObservation::Alive;
        }
        if pollfd.revents & (nix::libc::POLLIN | nix::libc::POLLHUP) != 0 {
            return PidfdObservation::Exited;
        }
        // An error on the poll is an observation failure, not an explicit
        // exit notification. Only `POLLIN`/`POLLHUP` may prove exit.
        if pollfd.revents & (nix::libc::POLLERR | nix::libc::POLLNVAL) != 0 {
            return PidfdObservation::Unknown;
        }
        return PidfdObservation::Alive;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcStat {
    Dead,
    Running { start_time: u64 },
    Invisible,
    Unreadable,
}

fn observe_proc_stat(path: &Path) -> ProcStat {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ProcStat::Invisible,
        Err(_) => return ProcStat::Unreadable,
    };
    let Some(close) = text.rfind(')') else {
        return ProcStat::Unreadable;
    };
    let fields: Vec<&str> = text[close + 1..].split_whitespace().collect();
    let Some(state) = fields.first() else {
        return ProcStat::Unreadable;
    };
    if matches!(*state, "Z" | "X" | "x") {
        return ProcStat::Dead;
    }
    // After comm: state=0, ..., starttime=19.
    let Some(start_time) = fields.get(19).and_then(|value| value.parse::<u64>().ok()) else {
        return ProcStat::Unreadable;
    };
    ProcStat::Running { start_time }
}

fn observe_process_instance_at(
    stat_path: &Path,
    start_time: u64,
    pidfd: Option<PidfdObservation>,
) -> ProcessExit {
    match pidfd {
        // An explicit exit notification from the bound pidfd takes priority.
        Some(PidfdObservation::Exited) => return ProcessExit::Exited,
        Some(PidfdObservation::Unknown) => return ProcessExit::Unknown,
        Some(PidfdObservation::Alive) | None => {}
    }
    match observe_proc_stat(stat_path) {
        ProcStat::Dead => ProcessExit::Exited,
        ProcStat::Running {
            start_time: current,
        } => {
            if current == start_time {
                ProcessExit::Running
            } else {
                ProcessExit::Exited
            }
        }
        // A missing or unreadable entry (for example a restricted procfs)
        // never overrides a live pidfd and is never exit evidence.
        ProcStat::Invisible | ProcStat::Unreadable => ProcessExit::Unknown,
    }
}

/// Observe the exact recorded process instance using kernel facts that do
/// not require signalling permission: the pidfd exit notification and
/// `/proc/<pid>/stat` (state and start time). A missing or unreadable
/// `/proc` entry without an exit notification is `Unknown`, never `Exited`.
pub fn observe_process_instance(pid: u32, start_time: u64, pidfd: Option<RawFd>) -> ProcessExit {
    observe_process_instance_at(
        Path::new(&format!("/proc/{pid}/stat")),
        start_time,
        pidfd.map(pidfd_observe),
    )
}

/// Real UID of a process from `/proc/<pid>/status`.
pub fn process_uid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Parent PID from `/proc/<pid>/stat` (field 4), used to prove a narrow
/// bootstrap created the anchor it handed off.
pub fn process_parent_pid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest = &text[close + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After comm: state is index 0, ppid is index 1.
    fields.get(1)?.parse().ok()
}

/// Process group id from `/proc/<pid>/stat` (field 5). The supervisor group
/// is a real kernel grouping, not a value a session may report for itself.
pub fn process_group(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest = &text[close + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After comm: state=0, ppid=1, pgrp=2.
    fields.get(2)?.parse().ok()
}

/// Verifies a service manager's launch proof against the operating system's
/// current process identity.
#[derive(Debug, Default)]
pub struct ProcVerifier;

impl ProcessVerifier for ProcVerifier {
    fn verify(&self, pid: u32, start_time: u64, uid: u32) -> bool {
        process_start_time(pid) == Some(start_time) && process_uid(pid) == Some(uid)
    }
}

/// Verify a process instance against `/proc`.
pub fn verify_process_instance(pid: u32, start_time: u64, uid: u32) -> bool {
    process_start_time(pid) == Some(start_time) && process_uid(pid) == Some(uid)
}

/// Verify a process instance and its kernel process group.
pub fn verify_process_group(pid: u32, start_time: u64, uid: u32, group: u64) -> bool {
    verify_process_instance(pid, start_time, uid) && process_group(pid) == Some(group)
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_core::ProcessVerifier;
    use std::os::fd::AsRawFd;
    use std::process::Command;

    #[test]
    fn self_process_identity_is_verified_from_proc() {
        let pid = std::process::id();
        let uid = nix::unistd::Uid::effective().as_raw();
        let start_time = process_start_time(pid).expect("own start time");
        assert!(start_time > 0);
        assert_eq!(process_uid(pid), Some(uid));
        assert_eq!(process_exit_state(pid), ProcessExit::Running);
        assert!(!process_has_exited(pid));
        let own_pidfd = crate::anchor::pidfd_open(pid).expect("own pidfd");
        assert_eq!(
            observe_process_instance(pid, start_time, Some(own_pidfd.as_raw_fd())),
            ProcessExit::Running
        );
        assert!(process_parent_pid(pid).is_some());
        let verifier = ProcVerifier;
        assert!(verifier.verify(pid, start_time, uid));
        assert!(!verifier.verify(pid, start_time + 1, uid));
        assert!(!verifier.verify(pid, start_time, uid + 1));
        assert!(verify_process_instance(pid, start_time, uid));
        assert!(!verify_process_instance(pid, start_time, uid + 1));
        let pgrp = process_group(pid).expect("own process group");
        assert!(pgrp > 0);
        assert!(verify_process_group(pid, start_time, uid, pgrp));
        assert!(!verify_process_group(pid, start_time, uid, pgrp + 1));
        assert!(!verify_process_group(pid, start_time, uid + 1, pgrp));
    }

    #[test]
    fn pidfd_observation_reports_exit_without_a_signal_probe() {
        let mut child = Command::new("sleep").arg("5").spawn().expect("sleep child");
        let pid = child.id();
        let start_time = process_start_time(pid).expect("child start time");
        let pidfd = crate::anchor::pidfd_open(pid).expect("child pidfd");
        let raw = pidfd.as_raw_fd();
        assert_eq!(pidfd_observe(raw), PidfdObservation::Alive);
        assert_eq!(
            observe_process_instance(pid, start_time, Some(raw)),
            ProcessExit::Running
        );
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(pidfd_observe(raw), PidfdObservation::Exited);
        assert_eq!(
            observe_process_instance(pid, start_time, Some(raw)),
            ProcessExit::Exited
        );
    }

    #[test]
    fn missing_process_is_reported_as_exited_without_identity() {
        let missing = 0u32;
        assert!(process_start_time(missing).is_none());
        assert!(process_uid(missing).is_none());
        assert!(process_parent_pid(missing).is_none());
        assert!(process_group(missing).is_none());
        assert_eq!(process_exit_state(missing), ProcessExit::Exited);
        assert!(process_has_exited(missing));
        assert!(!verify_process_instance(missing, 1, 0));
        assert!(!verify_process_group(missing, 1, 0, 1));
    }

    #[test]
    fn non_missing_read_error_is_unknown_and_never_proves_exit() {
        let through_file = Path::new("/proc/self/stat/child");
        let error =
            std::fs::read_to_string(through_file).expect_err("child below a regular file fails");
        assert_ne!(
            error.kind(),
            std::io::ErrorKind::NotFound,
            "the probe must exercise a non-ENOENT read error"
        );
        assert_eq!(
            process_exit_state_from_stat(through_file),
            ProcessExit::Unknown
        );
        assert!(!process_has_exited_from_stat(through_file));
    }

    #[test]
    fn readable_stat_without_state_field_is_unknown_and_never_proves_exit() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, body) in [
            ("missing-state.txt", "4242 (seatloom-anchor)\n"),
            ("whitespace-state.txt", "4242 (seatloom-anchor)\n  \n"),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("write malformed stat");
            assert_eq!(
                process_exit_state_from_stat(&path),
                ProcessExit::Unknown,
                "{name} must not prove exit"
            );
            assert!(!process_has_exited_from_stat(&path));
        }

        let zombie = dir.path().join("zombie.txt");
        std::fs::write(&zombie, "4242 (seatloom-anchor) Z 1 2 3\n").expect("write zombie state");
        assert_eq!(process_exit_state_from_stat(&zombie), ProcessExit::Exited);
        assert!(process_has_exited_from_stat(&zombie));

        let running = dir.path().join("running.txt");
        std::fs::write(&running, "4242 (seatloom-anchor) S 1 2 3\n").expect("write running state");
        assert_eq!(process_exit_state_from_stat(&running), ProcessExit::Running);
        assert!(!process_has_exited_from_stat(&running));
    }
}
