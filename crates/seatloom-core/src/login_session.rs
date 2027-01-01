//! Session launch boundary for the built-in display manager.
//!
//! The login authority starts one session agent per successful authentication.
//! The agent reports the compositor process it started over an inherited
//! socket; the authority verifies that process against `/proc` and returns the
//! one-time producer credential for exactly that process. Readiness is still
//! owned by the producer handshake and first frame, so spawning the agent
//! never means the desktop is ready.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

use nix::sys::signal::{killpg, Signal};
use nix::unistd::Pid;

use crate::auth::UserIdentity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLaunch {
    pub identity: UserIdentity,
    pub seat_id: u64,
    pub seat_generation: u32,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub pam_service: String,
    pub session_instance: u64,
    pub session_control_socket: Option<PathBuf>,
    /// Protected config generation the accepted attempt was bound to.
    pub config_generation: String,
    /// Fixed session entry from that same protected config generation.
    pub fixed_entry: String,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("session launcher unavailable: {0}")]
    Unavailable(String),
    #[error("session launcher failed: {0}")]
    Io(String),
}

/// A fixed session entry that was opened and verified on its own descriptor.
/// Executing the launcher bound to this handle resolves through
/// `/proc/self/fd`, so replacing the configured path after verification cannot
/// change the file that runs.
#[derive(Debug)]
pub struct VerifiedSessionEntry {
    path: PathBuf,
    file: File,
}

impl VerifiedSessionEntry {
    /// Open the configured entry without following a final symlink and verify
    /// the opened descriptor: a regular executable file owned by root or the
    /// service account and not writable by group or other. The verification
    /// is what makes the returned descriptor the one to execute.
    pub fn open(path: &Path, service_uid: u32) -> Result<Self, LauncherEntryError> {
        use nix::fcntl::{openat, OFlag};
        use nix::sys::stat::{fstat, Mode, SFlag};

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| LauncherEntryError::Unavailable("invalid fixed entry path".to_string()))?;
        let raw = openat(
            None,
            c_path.as_c_str(),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_NONBLOCK,
            Mode::empty(),
        )
        .map_err(|err| LauncherEntryError::Unavailable(format!("open entry: {err}")))?;
        // SAFETY: openat returned a fresh descriptor owned by this function.
        let file = unsafe { File::from_raw_fd(raw) };
        let stat = fstat(file.as_raw_fd())
            .map_err(|err| LauncherEntryError::Unavailable(format!("stat entry: {err}")))?;
        if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFREG)
            || (stat.st_uid != 0 && stat.st_uid != service_uid)
            || stat.st_mode & 0o022 != 0
            || stat.st_mode & 0o111 == 0
        {
            return Err(LauncherEntryError::Unavailable(
                "fixed session entry failed owner/mode verification".to_string(),
            ));
        }
        Ok(VerifiedSessionEntry {
            path: path.to_path_buf(),
            file,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True only when both verified descriptors still refer to the same
    /// underlying file object and metadata. Used to detect a same-path
    /// replacement between submission acceptance and execution.
    pub fn same_object(&self, other: &Self) -> bool {
        use std::os::unix::fs::MetadataExt;
        let (Ok(left), Ok(right)) = (self.file.metadata(), other.file.metadata()) else {
            return false;
        };
        left.dev() == right.dev()
            && left.ino() == right.ino()
            && left.mode() == right.mode()
            && left.uid() == right.uid()
            && left.gid() == right.gid()
            && left.size() == right.size()
            && left.mtime() == right.mtime()
            && left.mtime_nsec() == right.mtime_nsec()
            && left.ctime() == right.ctime()
            && left.ctime_nsec() == right.ctime_nsec()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LauncherEntryError {
    #[error("fixed session entry is unavailable: {0}")]
    Unavailable(String),
}

pub trait LoginSession: Send {
    fn pid(&self) -> u32;
    fn try_wait(&mut self) -> Result<Option<ExitStatus>, SessionError>;
    fn terminate(&mut self);
}

pub trait SessionLauncher: Send + Sync {
    /// Start the session agent. The agent reports the compositor process it
    /// started; the handshake and credential write run in `finish` on a
    /// worker. This call is the start hand-off boundary and must not wait for
    /// the agent or for the credential.
    fn spawn(&self, request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError>;
}

/// A spawned but not yet negotiated session agent. `finish` proves the
/// reported compositor process and writes the one-time credential; on any
/// error it terminates the child it started.
pub trait PendingSession: Send {
    fn pid(&self) -> u32;
    fn finish(
        self: Box<Self>,
        credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
    ) -> Result<Box<dyn LoginSession>, SessionError>;
    fn terminate(&mut self);
}

pub struct ProcessSessionLauncher {
    command: PathBuf,
    args: Vec<String>,
    entry: Option<VerifiedSessionEntry>,
}

impl ProcessSessionLauncher {
    pub fn new(command: impl Into<PathBuf>, args: Vec<String>) -> Self {
        ProcessSessionLauncher {
            command: command.into(),
            args,
            entry: None,
        }
    }

    /// Launch the already-verified fixed entry. Execution is bound to the
    /// descriptor returned by [`VerifiedSessionEntry::open`], not to a
    /// re-opened path.
    pub fn from_verified_entry(entry: VerifiedSessionEntry, args: Vec<String>) -> Self {
        ProcessSessionLauncher {
            command: entry.path().to_path_buf(),
            args,
            entry: Some(entry),
        }
    }

    pub fn command(&self) -> &Path {
        &self.command
    }
}

impl SessionLauncher for ProcessSessionLauncher {
    fn spawn(&self, request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError> {
        let identity = &request.identity;
        let account = CString::new(identity.name.as_bytes())
            .map_err(|_| SessionError::Unavailable("invalid account name".to_string()))?;
        let (child_sock, parent_sock) = UnixStream::pair()
            .map_err(|err| SessionError::Io(format!("credential channel: {err}")))?;
        let child_raw = child_sock.as_raw_fd();
        let uid = identity.uid;
        let gid = identity.gid;
        let current_uid = nix::unistd::getuid().as_raw();
        let account_for_child = account.clone();
        // A verified entry executes through the descriptor it was verified on,
        // so a path replacement after verification cannot change the file
        // that runs. The credential socket claims fd 3 in the child, so move
        // the entry away from the standard descriptors when it lands there.
        let (program, verified_fd, _entry_guard) = match &self.entry {
            Some(entry) => {
                let raw = entry.file.as_raw_fd();
                let (fd, guard) = if raw <= 3 {
                    let dup = nix::fcntl::fcntl(raw, nix::fcntl::FcntlArg::F_DUPFD_CLOEXEC(16))
                        .map_err(|err| {
                            SessionError::Io(format!("duplicate verified entry: {err}"))
                        })?;
                    (dup, Some(unsafe { File::from_raw_fd(dup) }))
                } else {
                    (raw, None)
                };
                (
                    PathBuf::from(format!("/proc/self/fd/{fd}")),
                    Some(fd),
                    guard,
                )
            }
            None => (self.command.clone(), None, None),
        };
        let mut command = Command::new(&program);
        if self.entry.is_some() {
            command.arg0(&self.command);
        }
        command.args(&self.args);
        command.stdin(Stdio::null());
        command.stdout(Stdio::inherit());
        command.stderr(Stdio::inherit());
        command.env_clear();
        command.env("PATH", "/usr/local/bin:/usr/bin:/bin");
        command.env("HOME", &identity.home);
        command.env("USER", &identity.name);
        command.env("LOGNAME", &identity.name);
        command.env("SHELL", &identity.shell);
        command.env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"));
        command.env("SEATLOOM_CREDENTIAL_FD", "3");
        command.env("SEATLOOM_SEAT", request.seat_id.to_string());
        command.env(
            "SEATLOOM_SEAT_GENERATION",
            request.seat_generation.to_string(),
        );
        command.env(
            "SEATLOOM_LOGIN_INSTANCE",
            request.login_instance.to_string(),
        );
        command.env(
            "SEATLOOM_LOGIN_GENERATION",
            request.login_generation.to_string(),
        );
        command.env("SEATLOOM_DOMAIN", request.domain.to_string());
        command.env("SEATLOOM_PAM_SERVICE", &request.pam_service);
        command.env(
            "SEATLOOM_SESSION_INSTANCE",
            request.session_instance.to_string(),
        );
        if let Some(socket) = &request.session_control_socket {
            command.env("SEATLOOM_SESSION_CONTROL_SOCKET", socket);
        }
        for (key, value) in &identity.pam_env {
            command.env(key, value);
        }
        let home = identity.home.clone();
        command.current_dir(if home.is_dir() {
            home
        } else {
            PathBuf::from("/")
        });
        // SAFETY: the pre-exec closure only calls async-signal-safe libc
        // operations: setpgid, initgroups, setgid/setuid and dup2/fcntl. It runs
        // after fork and before exec in the child.
        unsafe {
            command.pre_exec(move || {
                if let Some(fd) = verified_fd {
                    // A script interpreter reopens the script path after exec;
                    // keep the verified descriptor open so `/proc/self/fd/N`
                    // still names the verified file in the new program.
                    let flags = nix::libc::fcntl(fd, nix::libc::F_GETFD);
                    if flags < 0
                        || nix::libc::fcntl(fd, nix::libc::F_SETFD, flags & !nix::libc::FD_CLOEXEC)
                            < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // Stay in the daemon's session as a process group leader so
                // the supervisor can place launched applications into this
                // supervised group without crossing sessions.
                if nix::libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if current_uid != uid {
                    if nix::libc::initgroups(account_for_child.as_ptr(), gid) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if nix::libc::setgid(gid) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if nix::libc::setuid(uid) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                if nix::libc::dup2(child_raw, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if child_raw != 3 {
                    let _ = nix::libc::close(child_raw);
                }
                let flags = nix::libc::fcntl(3, nix::libc::F_GETFD);
                if flags < 0
                    || nix::libc::fcntl(3, nix::libc::F_SETFD, flags & !nix::libc::FD_CLOEXEC) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|err| SessionError::Io(format!("spawn {}: {err}", self.command.display())))?;
        drop(child_sock);
        Ok(Box::new(ProcessPendingSession {
            child: Some(child),
            sock: Some(parent_sock),
            uid: identity.uid,
        }))
    }
}

struct ProcessPendingSession {
    child: Option<Child>,
    sock: Option<UnixStream>,
    uid: u32,
}

impl PendingSession for ProcessPendingSession {
    fn pid(&self) -> u32 {
        self.child.as_ref().expect("spawned child").id()
    }

    fn finish(
        mut self: Box<Self>,
        credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
    ) -> Result<Box<dyn LoginSession>, SessionError> {
        let child = self.child.take().expect("spawned child");
        let parent_sock = self.sock.take().expect("credential channel");
        let session_pid = child.id();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let requested_pid = match read_reported_pid(&parent_sock, deadline) {
            Ok(pid) => pid,
            Err(err) => return terminate_and_fail(child, SessionError::Unavailable(err)),
        };
        let Some(start_time) = process_start_time(requested_pid) else {
            return terminate_and_fail(
                child,
                SessionError::Unavailable(
                    "session agent reported a process that does not exist".to_string(),
                ),
            );
        };
        let valid = requested_pid != session_pid
            && process_uid(requested_pid) == Some(self.uid)
            && is_descendant(requested_pid, session_pid)
            && process_start_time(requested_pid) == Some(start_time);
        if !valid {
            return terminate_and_fail(
                child,
                SessionError::Unavailable(
                    "session agent must report a live child compositor in the login session"
                        .to_string(),
                ),
            );
        }
        if Instant::now() >= deadline {
            return terminate_and_fail(
                child,
                SessionError::Unavailable("session handshake timed out".to_string()),
            );
        }
        let credential = match credential(requested_pid, start_time) {
            Ok(credential) => credential,
            Err(err) => return terminate_and_fail(child, SessionError::Unavailable(err)),
        };
        if credential.is_empty() {
            return terminate_and_fail(
                child,
                SessionError::Unavailable("empty producer credential".to_string()),
            );
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || parent_sock.set_write_timeout(Some(remaining)).is_err() {
            return terminate_and_fail(
                child,
                SessionError::Unavailable("session handshake timed out".to_string()),
            );
        }
        let mut writer = parent_sock;
        if let Err(err) = writer.write_all(&credential) {
            drop(writer);
            return terminate_and_fail(
                child,
                SessionError::Io(format!("credential channel: {err}")),
            );
        }
        let _ = writer.shutdown(Shutdown::Write);
        drop(writer);
        Ok(Box::new(ProcessSession {
            child,
            terminate_attempted: false,
            terminate_grace: TERMINATE_GRACE,
        }))
    }

    fn terminate(&mut self) {
        if let Some(child) = self.child.take() {
            let mut session = ProcessSession {
                child,
                terminate_attempted: false,
                terminate_grace: TERMINATE_GRACE,
            };
            session.terminate();
        }
    }
}

impl Drop for ProcessPendingSession {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn terminate_and_fail(
    child: Child,
    error: SessionError,
) -> Result<Box<dyn LoginSession>, SessionError> {
    let mut session = ProcessSession {
        child,
        terminate_attempted: false,
        terminate_grace: TERMINATE_GRACE,
    };
    session.terminate();
    Err(error)
}

struct ProcessSession {
    child: Child,
    terminate_attempted: bool,
    terminate_grace: Duration,
}

impl LoginSession for ProcessSession {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<ExitStatus>, SessionError> {
        self.child
            .try_wait()
            .map_err(|err| SessionError::Io(format!("wait for session: {err}")))
    }

    fn terminate(&mut self) {
        if self.terminate_attempted {
            return;
        }
        self.terminate_attempted = true;
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let pid = self.child.id() as i32;
        terminate_session_group(
            &mut self.child,
            pid,
            |signal| killpg(Pid::from_raw(pid), signal),
            self.terminate_grace,
        );
    }
}

impl Drop for ProcessSession {
    fn drop(&mut self) {
        if !self.terminate_attempted && matches!(self.child.try_wait(), Ok(None)) {
            self.terminate();
        }
    }
}

const TERMINATE_GRACE: Duration = Duration::from_secs(2);

/// Signal the session process group with bounded waits. A session agent runs
/// as the login user while the daemon is the service account, so the signal
/// may be refused; `terminate` must still return so the display manager can
/// release the PAM session instead of blocking forever in `wait`.
fn terminate_session_group(
    child: &mut Child,
    pid: i32,
    signal: impl Fn(Signal) -> nix::Result<()>,
    grace: Duration,
) -> bool {
    if let Err(err) = signal(Signal::SIGTERM) {
        eprintln!("seatloom: terminate session group {pid} with SIGTERM failed: {err}");
    }
    if wait_for_exit(child, grace) {
        return true;
    }
    if let Err(err) = signal(Signal::SIGKILL) {
        eprintln!("seatloom: terminate session group {pid} with SIGKILL failed: {err}");
    }
    if wait_for_exit(child, grace) {
        return true;
    }
    eprintln!(
        "seatloom: session process group {pid} did not exit within the bounded terminate grace"
    );
    false
}

fn wait_for_exit(child: &mut Child, grace: Duration) -> bool {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(err) => {
                eprintln!("seatloom: wait for session process failed: {err}");
                return false;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Read field 22 (`starttime`) of `/proc/<pid>/stat`. The process instance is
/// the pair `(pid, starttime)`, which the login authority verifies again when
/// issuing the one-time credential.
pub fn process_start_time(pid: u32) -> Option<u64> {
    process_stat_field(pid, 19)
}

fn read_reported_pid(mut stream: &UnixStream, deadline: Instant) -> Result<u32, String> {
    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    loop {
        if line.len() >= 32 {
            return Err("session agent sent an oversized process report".to_string());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("session handshake timed out".to_string());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|err| format!("credential channel: {err}"))?;
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(
                    "session agent closed the credential channel before reporting a compositor"
                        .to_string(),
                )
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::TimedOut
                    || err.kind() == std::io::ErrorKind::WouldBlock =>
            {
                return Err("session handshake timed out".to_string())
            }
            Err(err) => return Err(format!("credential channel: {err}")),
        }
    }
    let text = std::str::from_utf8(&line)
        .map_err(|_| "session agent sent an invalid compositor process report".to_string())?;
    text.trim()
        .parse()
        .map_err(|_| "session agent sent an invalid compositor process report".to_string())
}

fn process_stat_field(pid: u32, index: usize) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?.trim_start();
    rest.split_whitespace().nth(index)?.parse().ok()
}

fn process_parent(pid: u32) -> Option<u32> {
    process_stat_field(pid, 1).map(|value| value as u32)
}

fn process_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

fn is_descendant(pid: u32, ancestor: u32) -> bool {
    let mut current = pid;
    for _ in 0..64 {
        if current == ancestor {
            return pid != ancestor;
        }
        let Some(parent) = process_parent(current) else {
            return false;
        };
        if parent == 0 || parent == current {
            return false;
        }
        current = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::UserIdentity;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::ExitStatusExt;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    fn identity(name: &str) -> UserIdentity {
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        UserIdentity {
            name: name.to_string(),
            uid,
            gid,
            home: std::env::temp_dir(),
            shell: PathBuf::from("/bin/sh"),
            pam_env: Vec::new(),
            account_fact: None,
        }
    }

    fn request(identity: UserIdentity) -> SessionLaunch {
        SessionLaunch {
            identity,
            seat_id: 1,
            seat_generation: 1,
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            pam_service: "seatloom".to_string(),
            session_instance: 1,
            session_control_socket: None,
            config_generation: "deployment".to_string(),
            fixed_entry: "/usr/libexec/seatloom-session".to_string(),
        }
    }

    fn reporting_script(tail: &str) -> String {
        format!("sleep 30 & child=$!; printf '%s\\n' \"$child\" >&3; {tail}")
    }

    fn spawn_session_script(script: &str) -> Child {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        // SAFETY: the pre-exec closure only calls setpgid.
        unsafe {
            command.pre_exec(|| {
                if nix::libc::setpgid(0, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn().expect("spawn child")
    }

    #[cfg(test)]
    impl ProcessSessionLauncher {
        /// Test convenience: spawn and negotiate in one call. Production code
        /// uses the split `spawn`/`finish` boundary.
        fn launch(
            &self,
            request: &SessionLaunch,
            credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
        ) -> Result<Box<dyn LoginSession>, SessionError> {
            self.spawn(request)?.finish(credential)
        }
    }

    #[test]
    fn credential_is_delivered_on_the_private_descriptor() {
        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                reporting_script(
                    "read -r value <&3; status=1; [ \"$value\" = one-time ] && status=0; \
                     kill \"$child\" 2>/dev/null; exit \"$status\"",
                ),
            ],
        );
        let mut session = launcher
            .launch(&request(identity("tester")), &mut |_, _| {
                Ok(b"one-time\n".to_vec())
            })
            .expect("launch");
        let status = wait_for(&mut *session).expect("session exits");
        assert!(status.success(), "session status {status:?}");
    }

    #[test]
    fn credential_issue_failure_terminates_the_child() {
        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec!["-c".to_string(), reporting_script("cat <&3 >/dev/null")],
        );
        let result = launcher.launch(&request(identity("tester")), &mut |_, _| {
            Err("verification failed".to_string())
        });
        assert!(matches!(result, Err(SessionError::Unavailable(_))));
    }

    #[test]
    fn terminate_stops_the_session_process_group() {
        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                reporting_script("cat <&3 >/dev/null; sleep 30"),
            ],
        );
        let mut session = launcher
            .launch(&request(identity("tester")), &mut |_, _| {
                Ok(b"credential".to_vec())
            })
            .expect("launch");
        session.terminate();
        let status = session.try_wait().expect("wait").expect("exited");
        assert!(status.signal().is_some() || !status.success());
    }

    #[test]
    fn terminate_wait_is_bounded_when_signal_permission_is_denied() {
        let mut child = spawn_session_script("sleep 30");
        let pid = child.id() as i32;
        let started = Instant::now();
        assert!(!terminate_session_group(
            &mut child,
            pid,
            |_| Err(nix::errno::Errno::EPERM),
            Duration::from_millis(50),
        ));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "terminate must not block when the process group cannot be signalled"
        );
        assert!(matches!(child.try_wait(), Ok(None)));
        let _ = killpg(Pid::from_raw(pid), Signal::SIGKILL);
        let _ = child.wait();
    }

    #[test]
    fn terminate_escalates_to_sigkill_when_the_group_ignores_sigterm() {
        let mut child = spawn_session_script("trap '' TERM; sleep 30");
        let pid = child.id() as i32;
        std::thread::sleep(Duration::from_millis(100));
        assert!(terminate_session_group(
            &mut child,
            pid,
            |signal| killpg(Pid::from_raw(pid), signal),
            Duration::from_millis(100),
        ));
        assert!(matches!(child.try_wait(), Ok(Some(_))));
    }

    #[test]
    fn process_session_terminate_does_not_block_the_caller() {
        let child = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .expect("spawn child");
        let pid = child.id() as i32;
        let mut session = ProcessSession {
            child,
            terminate_attempted: false,
            terminate_grace: Duration::from_millis(50),
        };
        let (done_tx, done_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            session.terminate();
            let _ = done_tx.send(());
            session
        });
        let returned = done_rx.recv_timeout(Duration::from_secs(1)).is_ok();
        if !returned {
            let _ = nix::sys::signal::kill(Pid::from_raw(pid), Signal::SIGKILL);
        }
        let mut session = handle.join().expect("terminate thread");
        let _ = session.child.kill();
        let _ = session.child.wait();
        assert!(
            returned,
            "ProcessSession::terminate must return within its bounded grace"
        );
    }

    #[test]
    fn missing_command_is_reported_without_a_session() {
        let launcher =
            ProcessSessionLauncher::new("/definitely/missing/seatloom-session", Vec::new());
        let result = launcher.launch(&request(identity("tester")), &mut |_, _| {
            Ok(b"credential".to_vec())
        });
        assert!(matches!(result, Err(SessionError::Io(_))));
    }

    #[test]
    fn process_start_time_is_available_for_this_process() {
        let start = process_start_time(std::process::id()).expect("start time");
        assert!(start > 0);
        assert!(process_start_time(u32::MAX).is_none());
    }

    #[test]
    fn launcher_does_not_put_the_credential_in_the_environment() {
        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                reporting_script(
                    "read -r _ <&3; test -z \"$SEATLOOM_CREDENTIAL\" \
                     && test -z \"$SEATLOOM_SECRET\"; status=$?; \
                     kill \"$child\" 2>/dev/null; exit $status",
                ),
            ],
        );
        let mut session = launcher
            .launch(&request(identity("tester")), &mut |_, _| {
                Ok(b"one-time\n".to_vec())
            })
            .expect("launch");
        let status = wait_for(&mut *session).expect("session exits");
        assert!(status.success());
    }

    #[test]
    fn shell_script_can_still_read_the_descriptor() {
        let dir = tempfile::tempdir().expect("temp dir");
        let script = dir.path().join("read-credential.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nsleep 30 & child=$!\nprintf '%s\\n' \"$child\" >&3\n\
             read -r value <&3\n[ \"$value\" = one-time ]\nstatus=$?\n\
             kill \"$child\" 2>/dev/null\nexit $status\n",
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let launcher =
            ProcessSessionLauncher::new(script.to_string_lossy().to_string(), Vec::new());
        let mut session = launcher
            .launch(&request(identity("tester")), &mut |_, _| {
                Ok(b"one-time\n".to_vec())
            })
            .expect("launch");
        let status = wait_for(&mut *session).expect("session exits");
        assert!(status.success());
    }

    fn verified_script(marker: &Path, value: &str) -> String {
        format!(
            "#!/bin/sh\nsleep 30 & child=$!\nprintf '%s\\n' \"$child\" >&3\n\
             printf '%s' '{value}' > '{}'\nread -r credential <&3\n\
             kill \"$child\" 2>/dev/null\n[ \"$credential\" = one-time ]\n",
            marker.display()
        )
    }

    #[test]
    fn verified_entry_executes_the_verified_descriptor_after_path_replacement() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("seatloom-session-entry.sh");
        let verified_marker = dir.path().join("verified.marker");
        let replaced_marker = dir.path().join("replaced.marker");
        std::fs::write(&path, verified_script(&verified_marker, "verified")).expect("entry");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let uid = nix::unistd::getuid().as_raw();
        let entry = VerifiedSessionEntry::open(&path, uid).expect("verified entry");

        let replacement = dir.path().join("replacement.sh");
        std::fs::write(&replacement, verified_script(&replaced_marker, "replaced"))
            .expect("replacement");
        std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o755))
            .expect("mode");
        std::fs::rename(&replacement, &path).expect("atomic replacement");
        let launcher = ProcessSessionLauncher::from_verified_entry(entry, Vec::new());
        let mut session = launcher
            .launch(&request(identity("tester")), &mut |_, _| {
                Ok(b"one-time\n".to_vec())
            })
            .expect("launch");
        let status = wait_for(&mut *session).expect("session exits");
        assert!(status.success(), "verified session status {status:?}");
        assert!(
            verified_marker.exists(),
            "the verified descriptor must be the file executed"
        );
        assert!(
            !replaced_marker.exists(),
            "a replacement at the configured path must not run"
        );
    }

    #[test]
    fn verified_entry_open_rejects_replacement_preconditions() {
        let dir = tempfile::tempdir().expect("temp dir");
        let uid = nix::unistd::getuid().as_raw();
        let target = dir.path().join("entry.sh");
        std::fs::write(&target, "#!/bin/sh\n").expect("target");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let link = dir.path().join("entry-link.sh");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(
            VerifiedSessionEntry::open(&link, uid).is_err(),
            "a symlink must not be accepted as the fixed entry"
        );

        let group_writable = dir.path().join("group-writable.sh");
        std::fs::write(&group_writable, "#!/bin/sh\n").expect("entry");
        std::fs::set_permissions(&group_writable, std::fs::Permissions::from_mode(0o775))
            .expect("mode");
        assert!(
            VerifiedSessionEntry::open(&group_writable, uid).is_err(),
            "a group-writable entry must be rejected"
        );

        let not_executable = dir.path().join("not-executable.sh");
        std::fs::write(&not_executable, "#!/bin/sh\n").expect("entry");
        std::fs::set_permissions(&not_executable, std::fs::Permissions::from_mode(0o644))
            .expect("mode");
        assert!(
            VerifiedSessionEntry::open(&not_executable, uid).is_err(),
            "a non-executable entry must be rejected"
        );
    }

    #[test]
    fn session_agent_cannot_claim_its_own_process_as_the_compositor() {
        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                "printf '%s\\n' \"$$\" >&3; sleep 30".to_string(),
            ],
        );
        let result = launcher.launch(&request(identity("tester")), &mut |_, _| {
            panic!("credential callback must not run for the session agent itself")
        });
        assert!(matches!(result, Err(SessionError::Unavailable(_))));
    }

    #[test]
    fn process_report_is_bounded_by_length_and_total_deadline() {
        // The deadline must hold even while the peer keeps making progress.
        let (stream, mut peer) = UnixStream::pair().expect("socket pair");
        let writer = std::thread::spawn(move || {
            for _ in 0..15 {
                if std::io::Write::write_all(&mut peer, b"1").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let started = Instant::now();
        let deadline = started + Duration::from_millis(40);
        assert_eq!(
            read_reported_pid(&stream, deadline).expect_err("must time out"),
            "session handshake timed out"
        );
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "progress must not extend the total handshake deadline"
        );
        writer.join().expect("writer");

        let (stream, mut peer) = UnixStream::pair().expect("socket pair");
        std::io::Write::write_all(&mut peer, &[b'0'; 40]).expect("write oversized report");
        drop(peer);
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            read_reported_pid(&stream, deadline).expect_err("must reject oversized report"),
            "session agent sent an oversized process report"
        );

        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                "printf '%040d\\n' 0 >&3; sleep 30".to_string(),
            ],
        );
        let result = launcher.launch(&request(identity("tester")), &mut |_, _| {
            panic!("oversized report must not reach credential issuance")
        });
        match result {
            Err(SessionError::Unavailable(err)) => {
                assert_eq!(err, "session agent sent an oversized process report")
            }
            Err(err) => panic!("expected oversized report error, got {err}"),
            Ok(_) => panic!("oversized report must not launch a session"),
        }
    }

    #[test]
    fn credential_is_bound_to_the_reported_child_compositor() {
        let seen = Arc::new(Mutex::new(None));
        let seen_callback = seen.clone();
        let launcher = ProcessSessionLauncher::new(
            "/bin/sh",
            vec![
                "-c".to_string(),
                reporting_script("cat <&3 >/dev/null; sleep 30"),
            ],
        );
        let mut session = launcher
            .launch(&request(identity("tester")), &mut move |pid, start| {
                *seen_callback.lock().expect("seen") = Some((pid, start));
                Ok(b"one-time\n".to_vec())
            })
            .expect("launch");
        let (child_pid, child_start) = seen.lock().expect("seen").take().expect("reported child");
        let session_pid = session.pid();
        assert_ne!(child_pid, session_pid);
        assert_eq!(process_start_time(child_pid), Some(child_start));
        assert_eq!(process_uid(child_pid), Some(nix::unistd::getuid().as_raw()));
        assert!(is_descendant(child_pid, session_pid));
        session.terminate();
    }

    fn wait_for(session: &mut dyn LoginSession) -> Option<ExitStatus> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match session.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(_) => return None,
            }
        }
        None
    }
}
