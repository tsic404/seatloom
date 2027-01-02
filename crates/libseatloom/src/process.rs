//! Live process-instance proof for the fixed C-R2/channel peer.
//!
//! Start time and UID come from `/proc`; the combination of both is the
//! equivalent of a live pidfd proof without requiring signal permission.

/// Identity of one live process instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessInstance {
    pub pid: u32,
    pub start_time: u64,
    pub uid: u32,
}

impl ProcessInstance {
    /// Capture the identity of `pid` only when its real UID matches `uid`.
    pub fn capture(pid: u32, uid: u32) -> Option<Self> {
        if pid == 0 {
            return None;
        }
        let start_time = process_start_time(pid)?;
        if process_uid(pid)? != uid {
            return None;
        }
        Some(Self {
            pid,
            start_time,
            uid,
        })
    }

    /// True while the exact recorded instance is still the live process.
    pub fn verify(&self) -> bool {
        self.pid != 0
            && process_start_time(self.pid) == Some(self.start_time)
            && process_uid(self.pid) == Some(self.uid)
    }
}

/// Start time (field 22) from `/proc/<pid>/stat`.
pub fn process_start_time(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = text.rfind(')')?;
    let rest = &text[close + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    fields.get(19)?.parse().ok()
}

/// Real UID from `/proc/<pid>/status`.
pub fn process_uid(pid: u32) -> Option<u32> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}
