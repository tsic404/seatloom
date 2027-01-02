//! Managed deployment ready file (C-R6-E).
//!
//! The file is the protected readiness readback for the formal package. Its
//! grammar is a fixed seven-line UTF-8/LF document, written with a temporary
//! file in the same protected directory and an atomic rename, so a reader
//! never observes a half-written document. The reader rejects anything that
//! does not match that grammar, owner/mode, or the current service
//! generation; every rejection is `not_ready`.

use std::fmt;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const READY_SCHEMA_VERSION: u16 = 1;
const MAX_READY_BYTES: u64 = 1024;
const READY_TEMP_PREFIX: &str = ".ready.tmp-";
const READY_BACKUP_PREFIX: &str = ".ready.tmp-bak-";
const READY_PENDING_PREFIX: &str = ".ready.tmp-pending-";
const READY_PENDING_NONE: &str = "none";
const READY_PENDING_BACKUP_KEY: &str = "backup=";

static READY_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyInput {
    Enabled,
    Disabled,
}

impl ReadyInput {
    fn as_str(self) -> &'static str {
        match self {
            ReadyInput::Enabled => "enabled",
            ReadyInput::Disabled => "disabled",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "enabled" => Some(ReadyInput::Enabled),
            "disabled" => Some(ReadyInput::Disabled),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyGreeter {
    Available,
    Unavailable,
}

impl ReadyGreeter {
    fn as_str(self) -> &'static str {
        match self {
            ReadyGreeter::Available => "available",
            ReadyGreeter::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "available" => Some(ReadyGreeter::Available),
            "unavailable" => Some(ReadyGreeter::Unavailable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyState {
    pub schema_version: u16,
    pub service_generation: u64,
    pub input: ReadyInput,
    pub greeter: ReadyGreeter,
    pub seats: Vec<String>,
    pub managed_sessions: u64,
}

impl ReadyState {
    pub fn new(
        service_generation: u64,
        input: ReadyInput,
        greeter: ReadyGreeter,
        seats: Vec<String>,
        managed_sessions: u64,
    ) -> Result<Self, ReadyError> {
        let state = ReadyState {
            schema_version: READY_SCHEMA_VERSION,
            service_generation,
            input,
            greeter,
            seats,
            managed_sessions,
        };
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), ReadyError> {
        if self.schema_version != READY_SCHEMA_VERSION {
            return Err(ReadyError::invalid(format!(
                "schema-version {} is not supported",
                self.schema_version
            )));
        }
        for seat in &self.seats {
            if seat.is_empty() || seat.chars().any(char::is_control) {
                return Err(ReadyError::invalid(
                    "seats must contain non-empty names without control characters",
                ));
            }
        }
        if self.seats.is_empty() && self.managed_sessions != 0 {
            return Err(ReadyError::invalid("seats=[] requires managed-sessions=0"));
        }
        Ok(())
    }

    pub fn render(&self) -> Result<String, ReadyError> {
        self.validate()?;
        let seats = serde_json::to_string(&self.seats)
            .map_err(|err| ReadyError::invalid(format!("encode seats: {err}")))?;
        if seats.contains('\n') || seats.contains('\r') {
            return Err(ReadyError::invalid("seats encoded with a line break"));
        }
        Ok(format!(
            "ready\nschema-version={}\nservice-generation={}\ninput={}\ngreeter={}\nseats={}\nmanaged-sessions={}\n",
            self.schema_version,
            self.service_generation,
            self.input.as_str(),
            self.greeter.as_str(),
            seats,
            self.managed_sessions
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyError {
    reason: String,
}

impl ReadyError {
    fn invalid(reason: impl Into<String>) -> Self {
        ReadyError {
            reason: reason.into(),
        }
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for ReadyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "not_ready: {}", self.reason)
    }
}

impl std::error::Error for ReadyError {}

/// A fully written and fsynced temporary ready file that has not replaced the
/// final path yet. Preparing it before admitting a Seat lets a protected
/// runtime directory failure reject that Seat without any admission side
/// effect while the previously published file stays readable.
pub struct PreparedReadyFile {
    path: PathBuf,
    parent: PathBuf,
    temp_path: Option<PathBuf>,
}

/// The result of an atomic ready-file replacement whose previous document is
/// retained until the caller confirms the admission that depends on it.
#[derive(Debug)]
pub struct CommittedReadyFile {
    path: PathBuf,
    parent: PathBuf,
    backup_path: Option<PathBuf>,
    pending_path: Option<PathBuf>,
    settled: bool,
}

fn sync_directory(parent: &Path) -> std::io::Result<()> {
    let directory = std::fs::File::open(parent)?;
    directory.sync_all()
}

/// Read every provisional marker in the protected directory. A marker names
/// the hard-linked backup of the last confirmed ready document; while it
/// exists, formal readback serves that backup instead of the final path.
fn read_pending_markers(
    parent: &Path,
    expected_owner_uid: u32,
) -> Result<Vec<(PathBuf, Option<PathBuf>)>, ReadyError> {
    let entries = std::fs::read_dir(parent)
        .map_err(|err| ReadyError::invalid(format!("read runtime directory: {err}")))?;
    let mut markers = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| ReadyError::invalid(format!("read directory: {err}")))?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(READY_PENDING_PREFIX) {
            continue;
        }
        let marker_path = entry.path();
        if let Some(fallback) = read_pending_marker(&marker_path, parent, expected_owner_uid)? {
            markers.push((marker_path, fallback));
        }
    }
    markers.sort();
    Ok(markers)
}

fn read_pending_marker(
    marker_path: &Path,
    parent: &Path,
    expected_owner_uid: u32,
) -> Result<Option<Option<PathBuf>>, ReadyError> {
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(marker_path)
    {
        Ok(file) => file,
        // A marker can be retired by confirm/rollback between readdir and
        // open; that transition only removes it after the published document
        // is healthy again, so treating it as absent is conservative.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ReadyError::invalid(format!(
                "provisional ready marker {} is unreadable: {err}",
                marker_path.display()
            )))
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| ReadyError::invalid(format!("provisional ready marker metadata: {err}")))?;
    if !meta.is_file()
        || meta.uid() != expected_owner_uid
        || meta.mode() & 0o777 != 0o600
        || meta.len() == 0
        || meta.len() > MAX_READY_BYTES
    {
        return Err(ReadyError::invalid(
            "provisional ready marker owner, mode, or size is not protected",
        ));
    }
    let mut body = String::new();
    file.read_to_string(&mut body)
        .map_err(|err| ReadyError::invalid(format!("read provisional ready marker: {err}")))?;
    let Some(stripped) = body.strip_suffix('\n') else {
        return Err(ReadyError::invalid(
            "provisional ready marker must end with a single LF",
        ));
    };
    if stripped.contains('\n') || stripped.contains('\r') {
        return Err(ReadyError::invalid(
            "provisional ready marker must be a single line",
        ));
    }
    let Some(value) = stripped.strip_prefix(READY_PENDING_BACKUP_KEY) else {
        return Err(ReadyError::invalid(
            "provisional ready marker lacks the backup key",
        ));
    };
    if value == READY_PENDING_NONE {
        return Ok(Some(None));
    }
    if value.is_empty() || value.contains('/') || !value.starts_with(READY_BACKUP_PREFIX) {
        return Err(ReadyError::invalid(
            "provisional ready marker names an invalid backup",
        ));
    }
    Ok(Some(Some(parent.join(value))))
}

/// Return the fallback named by an existing provisional marker, if any.
fn existing_pending_fallback(parent: &Path) -> Result<Option<Option<PathBuf>>, ReadyError> {
    let uid = nix::unistd::Uid::effective().as_raw();
    let markers = read_pending_markers(parent, uid)?;
    if markers.is_empty() {
        return Ok(None);
    }
    let mut fallback: Option<Option<PathBuf>> = None;
    for (_, marker_fallback) in markers {
        match &fallback {
            None => fallback = Some(marker_fallback),
            Some(existing) if existing == &marker_fallback => {}
            Some(_) => {
                return Err(ReadyError::invalid(
                    "conflicting provisional ready state; refusing publication",
                ))
            }
        }
    }
    let fallback = fallback.expect("pending markers exist");
    if let Some(backup) = &fallback {
        let meta = std::fs::symlink_metadata(backup).map_err(|err| {
            ReadyError::invalid(format!("previous published ready backup: {err}"))
        })?;
        if !meta.is_file() {
            return Err(ReadyError::invalid(
                "previous published ready backup is not a regular file",
            ));
        }
    }
    Ok(Some(fallback))
}

fn write_pending_marker(parent: &Path, fallback: Option<&Path>) -> Result<PathBuf, ReadyError> {
    let pending_path = parent.join(format!(
        "{READY_PENDING_PREFIX}{}-{}",
        std::process::id(),
        READY_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let backup_name = match fallback {
        Some(path) => path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| ReadyError::invalid("previous ready backup has no file name"))?
            .to_string(),
        None => READY_PENDING_NONE.to_string(),
    };
    let body = format!("{READY_PENDING_BACKUP_KEY}{backup_name}\n");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&pending_path)
        .map_err(|err| ReadyError::invalid(format!("create provisional ready marker: {err}")))?;
    let write_result = (|| -> Result<(), ReadyError> {
        let meta = file
            .metadata()
            .map_err(|err| ReadyError::invalid(format!("provisional ready marker: {err}")))?;
        if !meta.is_file()
            || meta.uid() != nix::unistd::Uid::effective().as_raw()
            || meta.mode() & 0o777 != 0o600
        {
            return Err(ReadyError::invalid(
                "provisional ready marker owner or mode is not protected",
            ));
        }
        file.write_all(body.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|err| ReadyError::invalid(format!("write provisional ready marker: {err}")))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_result {
        let _ = std::fs::remove_file(&pending_path);
        return Err(err);
    }
    Ok(pending_path)
}

fn clear_pending_markers(parent: &Path, primary: &Path) -> Result<(), ReadyError> {
    match std::fs::remove_file(primary) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(ReadyError::invalid(format!(
                "remove provisional ready marker: {err}"
            )))
        }
    }
    let entries = std::fs::read_dir(parent)
        .map_err(|err| ReadyError::invalid(format!("read runtime directory: {err}")))?;
    for entry in entries {
        let entry = entry.map_err(|err| ReadyError::invalid(format!("read directory: {err}")))?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(READY_PENDING_PREFIX) {
            continue;
        }
        let path = entry.path();
        if path == primary {
            continue;
        }
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(ReadyError::invalid(format!(
                    "remove superseded provisional ready marker: {err}"
                )))
            }
        }
    }
    Ok(())
}

fn replace_ready_with_backup(path: &Path, parent: &Path, backup: &Path) -> Result<(), ReadyError> {
    let restore_temp = parent.join(format!(
        "{READY_TEMP_PREFIX}restore-{}-{}",
        std::process::id(),
        READY_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::hard_link(backup, &restore_temp)
        .map_err(|err| ReadyError::invalid(format!("restore previous ready file: {err}")))?;
    if let Err(err) = std::fs::rename(&restore_temp, path) {
        let _ = std::fs::remove_file(&restore_temp);
        return Err(ReadyError::invalid(format!(
            "restore previous ready file: {err}"
        )));
    }
    sync_directory(parent)
        .map_err(|err| ReadyError::invalid(format!("sync runtime directory: {err}")))
}

impl PreparedReadyFile {
    /// Exercise the final directory-durability step before admission. Any
    /// filesystem or permission failure that would make the final commit fail
    /// is therefore attributable to preparation, while the candidate Seat is
    /// still unpublished and has no admission side effects.
    pub(crate) fn preflight_final_directory_sync(&self) -> Result<(), ReadyError> {
        sync_directory(&self.parent)
            .map_err(|err| ReadyError::invalid(format!("sync runtime directory: {err}")))
    }

    pub fn commit(self) -> Result<(), ReadyError> {
        let committed = self.commit_transaction()?;
        committed.confirm()
    }

    #[cfg(test)]
    pub(crate) fn commit_simulating_dir_sync_failure(
        self,
    ) -> Result<CommittedReadyFile, ReadyError> {
        self.commit_transaction_with_faults(true, false, false)
    }

    #[cfg(test)]
    pub(crate) fn commit_simulating_dir_sync_and_restore_failure(
        self,
    ) -> Result<CommittedReadyFile, ReadyError> {
        self.commit_transaction_with_faults(true, true, false)
    }

    #[cfg(test)]
    pub(crate) fn commit_simulating_dir_sync_restore_and_invalidation_failure(
        self,
    ) -> Result<CommittedReadyFile, ReadyError> {
        self.commit_transaction_with_faults(true, true, true)
    }

    pub(crate) fn commit_transaction(self) -> Result<CommittedReadyFile, ReadyError> {
        self.commit_transaction_with_faults(false, false, false)
    }

    fn commit_transaction_with_faults(
        mut self,
        simulate_dir_sync_failure: bool,
        simulate_restore_failure: bool,
        simulate_invalidation_failure: bool,
    ) -> Result<CommittedReadyFile, ReadyError> {
        let Some(temp_path) = self.temp_path.take() else {
            return Err(ReadyError::invalid(
                "prepared ready file was already consumed",
            ));
        };
        let pending_fallback = match existing_pending_fallback(&self.parent) {
            Ok(fallback) => fallback,
            Err(err) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(err);
            }
        };
        let reused_pending = pending_fallback.is_some();
        let backup_path = match pending_fallback {
            Some(Some(existing_backup)) => Some(existing_backup),
            Some(None) => None,
            None => {
                let backup_path = self.parent.join(format!(
                    "{READY_BACKUP_PREFIX}{}-{}",
                    std::process::id(),
                    READY_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
                ));
                match std::fs::hard_link(&self.path, &backup_path) {
                    Ok(()) => Some(backup_path),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                    Err(err) => {
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(ReadyError::invalid(format!(
                            "preserve previous ready file: {err}"
                        )));
                    }
                }
            }
        };
        let pending_path = match write_pending_marker(&self.parent, backup_path.as_deref()) {
            Ok(path) => path,
            Err(err) => {
                let _ = std::fs::remove_file(&temp_path);
                if !reused_pending {
                    if let Some(backup) = &backup_path {
                        let _ = std::fs::remove_file(backup);
                    }
                }
                return Err(err);
            }
        };
        if let Err(err) = sync_directory(&self.parent) {
            let reason = format!("sync runtime directory: {err}");
            return Err(self.fail_and_recover(
                backup_path.as_deref(),
                &pending_path,
                simulate_restore_failure,
                simulate_invalidation_failure,
                reason,
            ));
        }
        if let Err(err) = std::fs::rename(&temp_path, &self.path) {
            let _ = std::fs::remove_file(&temp_path);
            let _ = std::fs::remove_file(&pending_path);
            if !reused_pending {
                if let Some(backup) = &backup_path {
                    let _ = std::fs::remove_file(backup);
                }
            }
            return Err(ReadyError::invalid(format!("replace ready file: {err}")));
        }
        let dir = match std::fs::File::open(&self.parent) {
            Ok(dir) => dir,
            Err(err) => {
                let reason = format!("sync runtime directory: {err}");
                return Err(self.fail_and_recover(
                    backup_path.as_deref(),
                    &pending_path,
                    simulate_restore_failure,
                    simulate_invalidation_failure,
                    reason,
                ));
            }
        };
        let sync_result = if simulate_dir_sync_failure {
            Err(std::io::Error::other("simulated directory fsync failure"))
        } else {
            dir.sync_all()
        };
        if let Err(err) = sync_result {
            let reason = format!("sync runtime directory: {err}");
            let recovery = self.fail_and_recover(
                backup_path.as_deref(),
                &pending_path,
                simulate_restore_failure,
                simulate_invalidation_failure,
                reason,
            );
            let _ = dir.sync_all();
            return Err(recovery);
        }
        Ok(CommittedReadyFile {
            path: self.path.clone(),
            parent: self.parent.clone(),
            backup_path,
            pending_path: Some(pending_path),
            settled: false,
        })
    }

    fn fail_and_recover(
        &self,
        backup_path: Option<&Path>,
        pending_path: &Path,
        simulate_restore_failure: bool,
        simulate_invalidation_failure: bool,
        reason: String,
    ) -> ReadyError {
        let restored = if simulate_restore_failure {
            Err(ReadyError::invalid(
                "simulated previous-ready restore failure",
            ))
        } else if let Some(backup) = backup_path {
            replace_ready_with_backup(&self.path, &self.parent, backup)
        } else {
            match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(ReadyError::invalid(format!(
                    "remove rejected ready file: {err}"
                ))),
            }
        };
        if restored.is_ok() {
            let cleanup = clear_pending_markers(&self.parent, pending_path)
                .and_then(|_| match backup_path {
                    Some(backup) => match std::fs::remove_file(backup) {
                        Ok(()) => Ok(()),
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                        Err(err) => Err(ReadyError::invalid(format!("remove ready backup: {err}"))),
                    },
                    None => Ok(()),
                })
                .and_then(|_| {
                    sync_directory(&self.parent).map_err(|err| {
                        ReadyError::invalid(format!("sync runtime directory: {err}"))
                    })
                });
            if let Err(err) = cleanup {
                return ReadyError::invalid(format!(
                    "{reason}; previous ready document restored; provisional cleanup failed: {err}"
                ));
            }
            return ReadyError::invalid(reason);
        }
        let restore_error = restored
            .err()
            .map(|err| err.to_string())
            .unwrap_or_else(|| "restore failed".to_string());
        let invalidated = if simulate_invalidation_failure {
            Err(ReadyError::invalid(
                "simulated rejected candidate invalidation failure",
            ))
        } else {
            invalidate_rejected_ready_file(&self.path)
        };
        let cleanup = match invalidated {
            Ok(()) => "rejected candidate document was invalidated",
            Err(_) => "rejected candidate document could not be invalidated",
        };
        ReadyError::invalid(format!(
            "{reason}; {restore_error}; {cleanup}; provisional marker retained"
        ))
    }

    pub fn abort(mut self) {
        if let Some(temp_path) = self.temp_path.take() {
            let _ = std::fs::remove_file(temp_path);
        }
    }
}

impl CommittedReadyFile {
    pub fn confirm(mut self) -> Result<(), ReadyError> {
        let result = self.clear_provisional();
        self.settled = true;
        result
    }

    pub fn rollback(mut self) -> Result<(), ReadyError> {
        let result = self.restore();
        self.settled = true;
        result
    }

    #[cfg(test)]
    pub(crate) fn rollback_simulating_failure(
        mut self,
        simulate_restore_failure: bool,
        simulate_invalidation_failure: bool,
    ) -> Result<(), ReadyError> {
        let result = self.restore_with_faults(
            simulate_restore_failure,
            simulate_invalidation_failure,
            false,
        );
        self.settled = true;
        result
    }

    #[cfg(test)]
    pub(crate) fn rollback_simulating_marker_cleanup_failure(mut self) -> Result<(), ReadyError> {
        let result = self.restore_with_faults(false, false, true);
        self.settled = true;
        result
    }

    fn clear_provisional(&mut self) -> Result<(), ReadyError> {
        if let Some(pending) = self.pending_path.as_deref() {
            clear_pending_markers(&self.parent, pending)?;
        }
        if let Some(backup) = self.backup_path.as_deref() {
            match std::fs::remove_file(backup) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ReadyError::invalid(format!("remove ready backup: {err}"))),
            }
        }
        sync_directory(&self.parent)
            .map_err(|err| ReadyError::invalid(format!("sync runtime directory: {err}")))?;
        self.pending_path = None;
        self.backup_path = None;
        Ok(())
    }

    fn restore(&mut self) -> Result<(), ReadyError> {
        self.restore_with_faults(false, false, false)
    }

    fn restore_with_faults(
        &mut self,
        simulate_restore_failure: bool,
        simulate_invalidation_failure: bool,
        simulate_marker_cleanup_failure: bool,
    ) -> Result<(), ReadyError> {
        let restored = if simulate_restore_failure {
            Err(ReadyError::invalid(
                "simulated previous-ready restore failure",
            ))
        } else if let Some(backup) = self.backup_path.as_deref() {
            replace_ready_with_backup(&self.path, &self.parent, backup)
        } else {
            match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(ReadyError::invalid(format!(
                    "remove provisional ready file: {err}"
                ))),
            }
        };
        if restored.is_err() {
            // Keep the provisional marker so formal readback still serves the
            // previous healthy document (or not_ready when none) instead of
            // the rejected candidate.
            if !simulate_invalidation_failure {
                let _ = invalidate_rejected_ready_file(&self.path);
            }
            return restored;
        }
        if let Some(pending) = self.pending_path.clone() {
            if simulate_marker_cleanup_failure {
                return Err(ReadyError::invalid(
                    "simulated provisional ready marker cleanup failure",
                ));
            }
            // Keep the backup when marker cleanup fails so the retained marker
            // still names a readable fallback rather than a deleted file.
            clear_pending_markers(&self.parent, &pending)?;
        }
        let backup_cleanup = match self.backup_path.as_ref() {
            Some(backup) => match std::fs::remove_file(backup) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(ReadyError::invalid(format!("remove ready backup: {err}"))),
            },
            None => Ok(()),
        };
        let synced = sync_directory(&self.parent)
            .map_err(|err| ReadyError::invalid(format!("sync runtime directory: {err}")));
        backup_cleanup.and(synced)?;
        self.pending_path = None;
        self.backup_path = None;
        Ok(())
    }
}

/// Make a rejected candidate document unusable for formal readback when the
/// previous healthy document cannot be restored. Removal is preferred because
/// missing ready means not_ready; if removal is impossible, truncate or remove
/// owner-read bits so the seven-line grammar and 0600 check both reject it.
fn invalidate_rejected_ready_file(path: &Path) -> Result<(), ReadyError> {
    match std::fs::remove_file(path) {
        Ok(()) => return Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {}
    }
    if let Ok(file) = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
    {
        if file.set_len(0).is_ok() && file.sync_all().is_ok() {
            return Ok(());
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000))
        .map_err(|err| ReadyError::invalid(format!("invalidate rejected ready file: {err}")))
}

impl Drop for CommittedReadyFile {
    fn drop(&mut self) {
        if !self.settled {
            let _ = self.restore();
        }
    }
}

impl Drop for PreparedReadyFile {
    fn drop(&mut self) {
        if let Some(temp_path) = self.temp_path.take() {
            let _ = std::fs::remove_file(temp_path);
        }
    }
}

/// Prepare the ready file atomically inside its protected runtime directory.
/// The temporary file is created with `O_EXCL` and mode 0600 and fsynced; the
/// caller commits the rename and directory fsync at the admission boundary.
pub fn prepare_ready_file(
    path: &Path,
    state: &ReadyState,
) -> Result<PreparedReadyFile, ReadyError> {
    let body = state.render()?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| ReadyError::invalid("ready file path has no parent directory"))?;
    let parent_meta = std::fs::metadata(parent)
        .map_err(|err| ReadyError::invalid(format!("protected runtime directory: {err}")))?;
    if !parent_meta.is_dir() {
        return Err(ReadyError::invalid(
            "protected runtime directory is not a directory",
        ));
    }
    if parent_meta.uid() != nix::unistd::Uid::effective().as_raw()
        || parent_meta.mode() & 0o077 != 0
    {
        return Err(ReadyError::invalid(
            "protected runtime directory must be owned by the service account and closed to other users",
        ));
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| ReadyError::invalid("ready file path has no file name"))?;
    if file_name.to_string_lossy().starts_with(READY_TEMP_PREFIX) {
        return Err(ReadyError::invalid(
            "ready file name collides with the temporary file prefix",
        ));
    }
    let temp_name = format!(
        "{READY_TEMP_PREFIX}{}-{}-{}",
        std::process::id(),
        READY_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    );
    let temp_path = parent.join(&temp_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(&temp_path)
        .map_err(|err| ReadyError::invalid(format!("create temporary ready file: {err}")))?;
    let prepare_result = (|| -> Result<(), ReadyError> {
        let meta = file
            .metadata()
            .map_err(|err| ReadyError::invalid(format!("temporary ready file: {err}")))?;
        if !meta.is_file()
            || meta.uid() != nix::unistd::Uid::effective().as_raw()
            || meta.mode() & 0o777 != 0o600
        {
            return Err(ReadyError::invalid(
                "temporary ready file owner or mode is not protected",
            ));
        }
        file.write_all(body.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|err| ReadyError::invalid(format!("write temporary ready file: {err}")))?;
        drop(file);
        Ok(())
    })();
    if prepare_result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    prepare_result?;
    Ok(PreparedReadyFile {
        path: path.to_path_buf(),
        parent: parent.to_path_buf(),
        temp_path: Some(temp_path),
    })
}

/// Write the ready file atomically inside its protected runtime directory.
pub fn write_ready_file(path: &Path, state: &ReadyState) -> Result<(), ReadyError> {
    prepare_ready_file(path, state)?.commit()
}

/// Strict readback for the formal ready file. The caller supplies the
/// service account UID that must own the file and the current service
/// generation; an old-generation file is not ready.
pub fn read_ready_file(
    path: &Path,
    expected_owner_uid: u32,
    current_service_generation: u64,
) -> Result<ReadyState, ReadyError> {
    let mut last_error = None;
    for attempt in 0..128 {
        match read_ready_file_once(path, expected_owner_uid, current_service_generation) {
            Ok(state) => return Ok(state),
            Err(err) => {
                let message = err.to_string();
                let transient = message.contains("previous published ready file unavailable")
                    || message.contains("provisional ready marker")
                    || message.contains("conflicting provisional ready state");
                last_error = Some(err);
                if !transient {
                    break;
                }
                if attempt % 8 == 7 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                } else {
                    std::thread::yield_now();
                }
            }
        }
    }
    Err(last_error.expect("readback attempt"))
}

fn read_ready_file_once(
    path: &Path,
    expected_owner_uid: u32,
    current_service_generation: u64,
) -> Result<ReadyState, ReadyError> {
    let parent = path
        .parent()
        .ok_or_else(|| ReadyError::invalid("ready file has no parent directory"))?;
    let markers = read_pending_markers(parent, expected_owner_uid)?;
    if markers.is_empty() {
        return read_ready_candidate(path, expected_owner_uid, current_service_generation);
    }
    let mut fallback: Option<Option<PathBuf>> = None;
    for (_, marker_fallback) in markers {
        match &fallback {
            None => fallback = Some(marker_fallback),
            Some(existing) if existing == &marker_fallback => {}
            Some(_) => return Err(ReadyError::invalid("conflicting provisional ready state")),
        }
    }
    match fallback.expect("pending markers exist") {
        Some(backup) => {
            read_ready_candidate(&backup, expected_owner_uid, current_service_generation).map_err(
                |err| {
                    ReadyError::invalid(format!("previous published ready file unavailable: {err}"))
                },
            )
        }
        None => Err(ReadyError::invalid(
            "ready file is provisional and has no previous published document",
        )),
    }
}

fn read_ready_candidate(
    path: &Path,
    expected_owner_uid: u32,
    current_service_generation: u64,
) -> Result<ReadyState, ReadyError> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                ReadyError::invalid(format!("ready file {} is missing", path.display()))
            } else {
                ReadyError::invalid(format!(
                    "ready file {} is unreadable: {err}",
                    path.display()
                ))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|err| ReadyError::invalid(format!("ready file metadata: {err}")))?;
    if !meta.is_file() {
        return Err(ReadyError::invalid("ready file is not a regular file"));
    }
    if meta.uid() != expected_owner_uid {
        return Err(ReadyError::invalid(format!(
            "ready file owner {} is not the expected UID {expected_owner_uid}",
            meta.uid()
        )));
    }
    if meta.mode() & 0o777 != 0o600 {
        return Err(ReadyError::invalid(format!(
            "ready file mode {:04o} is not 0600",
            meta.mode() & 0o777
        )));
    }
    if meta.len() == 0 || meta.len() > MAX_READY_BYTES {
        return Err(ReadyError::invalid(
            "ready file size is outside the allowed bound",
        ));
    }
    let mut body = Vec::new();
    file.read_to_end(&mut body)
        .map_err(|err| ReadyError::invalid(format!("read ready file: {err}")))?;
    if body.len() as u64 > MAX_READY_BYTES {
        return Err(ReadyError::invalid(
            "ready file grew past the allowed bound",
        ));
    }
    parse_ready_file(&body, current_service_generation)
}

pub fn parse_ready_file(
    body: &[u8],
    current_service_generation: u64,
) -> Result<ReadyState, ReadyError> {
    let text =
        std::str::from_utf8(body).map_err(|_| ReadyError::invalid("ready file is not UTF-8"))?;
    if text.contains('\r') {
        return Err(ReadyError::invalid(
            "ready file must be LF separated without CR",
        ));
    }
    let Some(stripped) = text.strip_suffix('\n') else {
        return Err(ReadyError::invalid("ready file must end with a single LF"));
    };
    let lines = stripped.split('\n').collect::<Vec<_>>();
    if lines.len() != 7 {
        return Err(ReadyError::invalid(format!(
            "ready file must contain exactly seven lines, found {}",
            lines.len()
        )));
    }
    if lines[0] != "ready" {
        return Err(ReadyError::invalid(
            "ready file must start with the ready line",
        ));
    }
    let schema_version = u16::try_from(parse_canonical_decimal(
        strip_key(lines[1], "schema-version")?,
        "schema-version",
    )?)
    .map_err(|_| ReadyError::invalid("schema-version is outside the uint16 range"))?;
    if schema_version != READY_SCHEMA_VERSION {
        return Err(ReadyError::invalid(format!(
            "schema-version {schema_version} is not supported"
        )));
    }
    let service_generation = parse_canonical_decimal(
        strip_key(lines[2], "service-generation")?,
        "service-generation",
    )?;
    if service_generation != current_service_generation {
        return Err(ReadyError::invalid(format!(
            "service-generation {service_generation} does not match the current service generation {current_service_generation}"
        )));
    }
    let input = ReadyInput::parse(strip_key(lines[3], "input")?)
        .ok_or_else(|| ReadyError::invalid("input must be enabled or disabled"))?;
    let greeter = ReadyGreeter::parse(strip_key(lines[4], "greeter")?)
        .ok_or_else(|| ReadyError::invalid("greeter must be available or unavailable"))?;
    let seats_text = strip_key(lines[5], "seats")?;
    let seats_value: serde_json::Value = serde_json::from_str(seats_text)
        .map_err(|err| ReadyError::invalid(format!("seats is not valid JSON: {err}")))?;
    let Some(seats_array) = seats_value.as_array() else {
        return Err(ReadyError::invalid("seats must be a JSON array"));
    };
    let mut seats = Vec::with_capacity(seats_array.len());
    for item in seats_array {
        let Some(name) = item.as_str() else {
            return Err(ReadyError::invalid("seats entries must be JSON strings"));
        };
        if name.is_empty() || name.contains('\n') || name.contains('\r') {
            return Err(ReadyError::invalid(
                "seats entries must be non-empty strings without line breaks",
            ));
        }
        seats.push(name.to_string());
    }
    let managed_sessions =
        parse_canonical_decimal(strip_key(lines[6], "managed-sessions")?, "managed-sessions")?;
    if seats.is_empty() && managed_sessions != 0 {
        return Err(ReadyError::invalid(
            "seats=[] requires numeric managed-sessions=0",
        ));
    }
    let state = ReadyState {
        schema_version,
        service_generation,
        input,
        greeter,
        seats,
        managed_sessions,
    };
    state.validate()?;
    Ok(state)
}

fn strip_key<'a>(line: &'a str, key: &str) -> Result<&'a str, ReadyError> {
    line.strip_prefix(key)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or_else(|| ReadyError::invalid(format!("expected line {key}=... but found {line:?}")))
}

fn parse_canonical_decimal(value: &str, label: &str) -> Result<u64, ReadyError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ReadyError::invalid(format!(
            "{label} must be an unsigned decimal integer"
        )));
    }
    if value.len() > 1 && value.starts_with('0') {
        return Err(ReadyError::invalid(format!(
            "{label} must be written in canonical decimal"
        )));
    }
    value
        .parse::<u64>()
        .map_err(|_| ReadyError::invalid(format!("{label} is outside the uint64 range")))
}

/// Remove leftover temporary files from a previous failed write. Only files
/// with the private temporary prefix are touched.
pub fn remove_leftover_temporaries(path: &Path) -> Result<Vec<PathBuf>, ReadyError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| ReadyError::invalid("ready file path has no parent directory"))?;
    let mut removed = Vec::new();
    let entries = std::fs::read_dir(parent)
        .map_err(|err| ReadyError::invalid(format!("read runtime directory: {err}")))?;
    for entry in entries {
        let entry = entry.map_err(|err| ReadyError::invalid(format!("read directory: {err}")))?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(READY_TEMP_PREFIX) {
            let entry_path = entry.path();
            std::fs::remove_file(&entry_path).map_err(|err| {
                ReadyError::invalid(format!("remove temporary ready file: {err}"))
            })?;
            removed.push(entry_path);
        }
    }
    if !removed.is_empty() {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample_state() -> ReadyState {
        ReadyState::new(
            42,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string(), "right".to_string()],
            2,
        )
        .expect("valid ready state")
    }

    fn protected_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod dir");
        dir
    }

    #[test]
    fn ready_file_uses_the_fixed_seven_line_grammar() {
        let state = sample_state();
        let body = state.render().expect("render");
        assert_eq!(
            body,
            "ready\nschema-version=1\nservice-generation=42\ninput=disabled\ngreeter=unavailable\nseats=[\"left\",\"right\"]\nmanaged-sessions=2\n"
        );
        let parsed = parse_ready_file(body.as_bytes(), 42).expect("parse");
        assert_eq!(parsed, state);
    }

    #[test]
    fn zero_seats_keeps_empty_array_and_numeric_zero_sessions() {
        let state = ReadyState::new(
            7,
            ReadyInput::Enabled,
            ReadyGreeter::Available,
            Vec::new(),
            0,
        )
        .expect("empty seat state");
        let body = state.render().expect("render");
        assert_eq!(
            body,
            "ready\nschema-version=1\nservice-generation=7\ninput=enabled\ngreeter=available\nseats=[]\nmanaged-sessions=0\n"
        );
        assert!(!body.contains("seat0"));
        assert!(!body.contains("proven"));
        let parsed = parse_ready_file(body.as_bytes(), 7).expect("parse");
        assert!(parsed.seats.is_empty());
        assert_eq!(parsed.managed_sessions, 0);
        // An empty seat set can never claim a nonzero managed session count.
        assert!(ReadyState::new(
            7,
            ReadyInput::Enabled,
            ReadyGreeter::Available,
            Vec::new(),
            1,
        )
        .is_err());
        let accepted = body.replace("managed-sessions=0", "managed-sessions=1");
        let error = parse_ready_file(accepted.as_bytes(), 7).expect_err("nonzero sessions");
        assert!(error.to_string().starts_with("not_ready:"));
    }

    #[test]
    fn ready_reader_rejects_invalid_syntax_values_and_order() {
        let body = sample_state().render().expect("render");
        let cases = [
            ("missing ready header", body.replacen("ready\n", "", 1)),
            (
                "swapped key order",
                body.replace(
                    "schema-version=1\nservice-generation=42",
                    "service-generation=42\nschema-version=1",
                ),
            ),
            ("extra line", format!("{body}extra=1\n")),
            ("missing key", body.replace("input=disabled\n", "")),
            ("unknown enum", body.replace("input=disabled", "input=auto")),
            (
                "greeter enum",
                body.replace("greeter=unavailable", "greeter=ready"),
            ),
            (
                "proven managed sessions",
                body.replace("managed-sessions=2", "managed-sessions=proven"),
            ),
            (
                "null managed sessions",
                body.replace("managed-sessions=2", "managed-sessions=null"),
            ),
            (
                "empty managed sessions",
                body.replace("managed-sessions=2", "managed-sessions="),
            ),
            (
                "negative service generation",
                body.replace("service-generation=42", "service-generation=-1"),
            ),
            (
                "non canonical generation",
                body.replace("service-generation=42", "service-generation=042"),
            ),
            (
                "null seats",
                body.replace("seats=[\"left\",\"right\"]", "seats=null"),
            ),
            (
                "fake seats number",
                body.replace("seats=[\"left\",\"right\"]", "seats=2"),
            ),
            (
                "empty seats with nonzero sessions",
                body.replace("seats=[\"left\",\"right\"]", "seats=[]"),
            ),
            (
                "non string seat",
                body.replace("seats=[\"left\",\"right\"]", "seats=[1]"),
            ),
            (
                "empty seat name",
                body.replace("seats=[\"left\",\"right\"]", "seats=[\"\"]"),
            ),
            ("carriage return", body.replace('\n', "\r\n")),
            (
                "missing final newline",
                body.trim_end_matches('\n').to_string(),
            ),
            (
                "unsupported schema version",
                body.replace("schema-version=1", "schema-version=2"),
            ),
        ];
        for (name, candidate) in cases {
            let result = parse_ready_file(candidate.as_bytes(), 42);
            assert!(result.is_err(), "{name} must be rejected");
            let error = result.expect_err("rejected");
            assert!(
                error.to_string().starts_with("not_ready:"),
                "{name}: {error}"
            );
        }
        assert!(parse_ready_file(&[0xff, 0xfe], 42).is_err());
    }

    #[test]
    fn ready_reader_rejects_old_service_generation() {
        let body = sample_state().render().expect("render");
        let error = parse_ready_file(body.as_bytes(), 43).expect_err("old generation");
        assert!(error.to_string().contains("service-generation"));
        assert!(error.to_string().starts_with("not_ready:"));
    }

    #[test]
    fn ready_writer_replaces_atomically_and_reader_checks_owner_mode_and_type() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let state = sample_state();
        write_ready_file(&path, &state).expect("write ready");
        let uid = nix::unistd::Uid::effective().as_raw();
        let read = read_ready_file(&path, uid, 42).expect("read ready");
        assert_eq!(read, state);
        // No temporary file remains visible after the atomic rename.
        let leftovers = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name.to_string_lossy().starts_with(READY_TEMP_PREFIX))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // Replacing the file with a new generation is atomic: a concurrent
        // reader never sees the old file half replaced.
        let reader_path = path.clone();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reader = stop.clone();
        let reader = std::thread::spawn(move || {
            let mut mismatches = 0usize;
            while !stop_reader.load(Ordering::SeqCst) {
                match read_ready_file(&reader_path, uid, 43) {
                    Ok(state) => {
                        if state.service_generation != 43 || state.seats != ["left"] {
                            mismatches += 1;
                        }
                    }
                    Err(err)
                        if err.to_string().contains("does not match")
                            || err.to_string().contains("is not 0600") =>
                    {
                        // Before the first replacement the old generation
                        // file is rejected; the new one must always be whole.
                    }
                    Err(err) => panic!("half-written ready file visible: {err}"),
                }
            }
            mismatches
        });
        for index in 0..200u64 {
            let state = ReadyState::new(
                43 + index,
                ReadyInput::Disabled,
                ReadyGreeter::Unavailable,
                vec!["left".to_string()],
                1,
            )
            .expect("state");
            write_ready_file(&path, &state).expect("atomic replace");
        }
        let expected = ReadyState::new(
            43 + 199,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string()],
            1,
        )
        .expect("final state");
        write_ready_file(&path, &expected).expect("final replace");
        stop.store(true, Ordering::SeqCst);
        // The reader checks generation equality, so only the exact current
        // generation is accepted; any other complete generation is a clean
        // mismatch, never a corrupt body.
        let _ = reader.join().expect("reader thread");

        // Missing, wrong owner, wrong mode, symlink and non-regular files are
        // all rejected as not_ready.
        let missing = read_ready_file(&dir.path().join("absent"), uid, 43).expect_err("missing");
        assert!(missing.to_string().starts_with("not_ready:"));
        let wrong_owner = read_ready_file(&path, uid.wrapping_add(1), 43).expect_err("wrong owner");
        assert!(wrong_owner.to_string().starts_with("not_ready:"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod loose");
        let wrong_mode = read_ready_file(&path, uid, 43).expect_err("wrong mode");
        assert!(wrong_mode.to_string().starts_with("not_ready:"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod protected");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        let symlink_error = read_ready_file(&link, uid, 43).expect_err("symlink");
        assert!(symlink_error.to_string().starts_with("not_ready:"));
        let directory = read_ready_file(dir.path(), uid, 43).expect_err("directory");
        assert!(directory.to_string().starts_with("not_ready:"));
    }

    #[test]
    fn ready_writer_refuses_unprotected_runtime_directory() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let state = sample_state();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("chmod open");
        assert!(write_ready_file(&path, &state).is_err());
        assert!(!path.exists());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod protected");
        write_ready_file(&path, &state).expect("write after fix");
        assert!(path.exists());
    }

    #[test]
    fn failed_final_directory_sync_restores_the_previous_ready_document() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let previous = sample_state();
        write_ready_file(&path, &previous).expect("initial ready");
        let next = ReadyState::new(
            43,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string(), "right".to_string()],
            2,
        )
        .expect("next state");
        let prepared = prepare_ready_file(&path, &next).expect("prepare");
        let error = prepared
            .commit_simulating_dir_sync_failure()
            .expect_err("simulated directory sync failure");
        assert!(error.to_string().contains("sync runtime directory"));
        let uid = nix::unistd::Uid::effective().as_raw();
        let retained = read_ready_file(&path, uid, 42).expect("previous document retained");
        assert_eq!(retained, previous);
        let leftovers = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name.to_string_lossy().starts_with(READY_TEMP_PREFIX))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        write_ready_file(&path, &next).expect("retry after restored failure");
        assert_eq!(read_ready_file(&path, uid, 43).expect("new ready"), next);
    }

    #[test]
    fn unrecoverable_restore_after_final_sync_failure_keeps_previous_ready_document() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let previous = sample_state();
        write_ready_file(&path, &previous).expect("initial healthy ready");
        let candidate = ReadyState::new(
            43,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string(), "right".to_string()],
            2,
        )
        .expect("candidate state");
        let prepared = prepare_ready_file(&path, &candidate).expect("prepare");
        let error = prepared
            .commit_simulating_dir_sync_and_restore_failure()
            .expect_err("simulated sync and restore failure");
        assert!(error.to_string().contains("sync runtime directory"));
        assert!(error.to_string().contains("restore"));
        assert!(error.to_string().contains("provisional marker retained"));
        let uid = nix::unistd::Uid::effective().as_raw();
        assert_eq!(
            read_ready_file(&path, uid, 42).expect("previous healthy document stays visible"),
            previous
        );
        assert!(read_ready_file(&path, uid, 43).is_err());
        write_ready_file(&path, &candidate).expect("same generation can republish");
        assert_eq!(
            read_ready_file(&path, uid, 43).expect("republished ready"),
            candidate
        );
        let leftovers = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name.to_string_lossy().starts_with(READY_TEMP_PREFIX))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn invalidation_failure_after_unrecoverable_restore_never_exposes_candidate() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let previous = sample_state();
        write_ready_file(&path, &previous).expect("initial healthy ready");
        let candidate = ReadyState::new(
            43,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string(), "right".to_string()],
            2,
        )
        .expect("candidate state");
        let prepared = prepare_ready_file(&path, &candidate).expect("prepare");
        let error = prepared
            .commit_simulating_dir_sync_restore_and_invalidation_failure()
            .expect_err("simulated sync, restore, and invalidation failure");
        assert!(error.to_string().contains("could not be invalidated"));
        assert!(error.to_string().contains("provisional marker retained"));
        let raw = std::fs::read_to_string(&path).expect("candidate bytes stay at final path");
        assert_eq!(raw, candidate.render().expect("render candidate"));
        let uid = nix::unistd::Uid::effective().as_raw();
        assert_eq!(
            read_ready_file(&path, uid, 42).expect("formal readback stays on previous document"),
            previous
        );
        let published = write_ready_file(&path, &candidate);
        assert!(published.is_ok(), "{published:?}");
        assert_eq!(
            read_ready_file(&path, uid, 43).expect("republish clears provisional state"),
            candidate
        );
    }

    #[test]
    fn rollback_with_restore_and_invalidation_failure_serves_previous_document() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let previous = sample_state();
        write_ready_file(&path, &previous).expect("initial healthy ready");
        let candidate = ReadyState::new(
            43,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string(), "right".to_string()],
            2,
        )
        .expect("candidate state");
        let committed = prepare_ready_file(&path, &candidate)
            .expect("prepare")
            .commit_transaction()
            .expect("provisional commit");
        let error = committed
            .rollback_simulating_failure(true, true)
            .expect_err("simulated rollback failure");
        assert!(error
            .to_string()
            .contains("simulated previous-ready restore failure"));
        let raw = std::fs::read_to_string(&path).expect("candidate bytes remain visible");
        assert_eq!(raw, candidate.render().expect("render candidate"));
        let uid = nix::unistd::Uid::effective().as_raw();
        assert_eq!(
            read_ready_file(&path, uid, 42).expect("previous healthy document remains readable"),
            previous
        );
        assert!(read_ready_file(&path, uid, 43).is_err());
    }

    #[test]
    fn marker_cleanup_failure_after_restore_keeps_healthy_backup_readable() {
        let dir = protected_dir();
        let path = dir.path().join("ready");
        let previous = sample_state();
        write_ready_file(&path, &previous).expect("initial healthy ready");
        let candidate = ReadyState::new(
            43,
            ReadyInput::Disabled,
            ReadyGreeter::Unavailable,
            vec!["left".to_string(), "right".to_string()],
            2,
        )
        .expect("candidate state");
        let committed = prepare_ready_file(&path, &candidate)
            .expect("prepare")
            .commit_transaction()
            .expect("provisional commit");
        let backup = committed.backup_path.clone().expect("previous backup");
        let pending = committed.pending_path.clone().expect("provisional marker");
        let result = committed.rollback_simulating_marker_cleanup_failure();
        assert_eq!(
            std::fs::read_to_string(&path).expect("restored previous document"),
            previous.render().expect("render previous")
        );
        let uid = nix::unistd::Uid::effective().as_raw();
        assert_eq!(
            read_ready_file(&path, uid, 42).expect("healthy document remains readable"),
            previous
        );
        assert!(
            backup.exists(),
            "marker cleanup failure must keep its backup"
        );
        assert!(pending.exists(), "retained marker still names the backup");
        let error = result.expect_err("rollback must report marker cleanup failure");
        assert!(error
            .to_string()
            .contains("simulated provisional ready marker cleanup failure"));
        assert!(read_ready_file(&path, uid, 43).is_err());
        write_ready_file(&path, &candidate).expect("republish after cleanup failure");
        assert_eq!(
            read_ready_file(&path, uid, 43).expect("republished ready"),
            candidate
        );
        let leftovers = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name.to_string_lossy().starts_with(READY_TEMP_PREFIX))
            .collect::<Vec<_>>();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}
