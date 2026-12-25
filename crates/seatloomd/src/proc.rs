use seatloom_core::ProcessVerifier;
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

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_core::ProcessVerifier;

    #[test]
    fn self_process_identity_is_verified_from_proc() {
        let pid = std::process::id();
        let uid = nix::unistd::Uid::effective().as_raw();
        let start_time = process_start_time(pid).expect("own start time");
        assert!(start_time > 0);
        assert_eq!(process_uid(pid), Some(uid));
        assert_eq!(process_exit_state(pid), ProcessExit::Running);
        assert!(!process_has_exited(pid));
        assert!(process_parent_pid(pid).is_some());
        let verifier = ProcVerifier;
        assert!(verifier.verify(pid, start_time, uid));
        assert!(!verifier.verify(pid, start_time + 1, uid));
        assert!(!verifier.verify(pid, start_time, uid + 1));
        assert!(verify_process_instance(pid, start_time, uid));
        assert!(!verify_process_instance(pid, start_time, uid + 1));
    }

    #[test]
    fn missing_process_is_reported_as_exited_without_identity() {
        let missing = 0u32;
        assert!(process_start_time(missing).is_none());
        assert!(process_uid(missing).is_none());
        assert!(process_parent_pid(missing).is_none());
        assert_eq!(process_exit_state(missing), ProcessExit::Exited);
        assert!(process_has_exited(missing));
        assert!(!verify_process_instance(missing, 1, 0));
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
