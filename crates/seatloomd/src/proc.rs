use seatloom_core::ProcessVerifier;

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
