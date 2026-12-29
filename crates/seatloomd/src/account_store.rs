//! Protected local state helpers shared by the account authority and M-5.
//!
//! Every file is written in one atomic replace and carries a domain line plus
//! a SHA-256 of the payload. Readers verify both before trusting the bytes, so
//! a truncated or replaced file is reported as unavailable instead of being
//! interpreted as empty history.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use sha2::{Digest, Sha256};

const MAX_PROTECTED_BYTES: usize = 1024 * 1024;

/// Same-machine `CLOCK_MONOTONIC` nanoseconds used for every query validity
/// window and authorization deadline.
pub(crate) fn monotonic_now_ns() -> u64 {
    let mut value = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `value` is a valid timespec for CLOCK_MONOTONIC.
    let result = unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut value) };
    if result != 0 {
        return 0;
    }
    (value.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(value.tv_nsec as u64)
}

/// Unpredictable opaque identifier. References and query ids never reuse a
/// counter, so an old value cannot name a new account or Seat identity.
pub(crate) fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buffer = vec![0u8; bytes];
    let mut source = File::open("/dev/urandom").map_err(|err| format!("random source: {err}"))?;
    source
        .read_exact(&mut buffer)
        .map_err(|err| format!("random source: {err}"))?;
    let mut text = String::with_capacity(bytes * 2);
    for byte in buffer {
        use std::fmt::Write as _;
        let _ = write!(&mut text, "{byte:02x}");
    }
    Ok(text)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

#[derive(Debug)]
pub(crate) enum ProtectedWriteError {
    BeforeCommit(String),
    AfterCommit(String),
}

impl ProtectedWriteError {
    pub(crate) fn is_after_commit(&self) -> bool {
        matches!(self, ProtectedWriteError::AfterCommit(_))
    }
}

impl std::fmt::Display for ProtectedWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtectedWriteError::BeforeCommit(message)
            | ProtectedWriteError::AfterCommit(message) => f.write_str(message),
        }
    }
}

/// Body of a protected file: domain line, payload SHA-256 line, payload.
pub(crate) fn encode_protected(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(domain.len() + 66 + payload.len());
    body.extend_from_slice(domain.as_bytes());
    body.push(b'\n');
    body.extend_from_slice(sha256_hex(payload).as_bytes());
    body.push(b'\n');
    body.extend_from_slice(payload);
    body
}

/// Replace `path` atomically. A failure before the rename leaves the previous
/// file untouched; a failure after the rename means the new bytes are visible
/// but their directory durability is unknown.
pub(crate) fn write_protected_atomic(
    path: &Path,
    domain: &str,
    payload: &[u8],
    mode: u32,
) -> Result<(), ProtectedWriteError> {
    let parent = path
        .parent()
        .ok_or_else(|| ProtectedWriteError::BeforeCommit("path has no parent".to_string()))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| ProtectedWriteError::BeforeCommit("path has no file name".to_string()))?;
    let nonce = random_hex(8).map_err(ProtectedWriteError::BeforeCommit)?;
    let temporary = parent.join(format!(".{name}.tmp-{}-{nonce}", std::process::id()));
    let body = encode_protected(domain, payload);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temporary)
        .map_err(|err| ProtectedWriteError::BeforeCommit(err.to_string()))?;
    if let Err(err) = file.write_all(&body).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temporary);
        return Err(ProtectedWriteError::BeforeCommit(err.to_string()));
    }
    drop(file);
    if let Err(err) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(ProtectedWriteError::BeforeCommit(err.to_string()));
    }
    let directory =
        File::open(parent).map_err(|err| ProtectedWriteError::AfterCommit(err.to_string()))?;
    directory
        .sync_all()
        .map_err(|err| ProtectedWriteError::AfterCommit(err.to_string()))?;
    Ok(())
}

/// Read and verify a protected file. `Ok(None)` means the file does not exist.
pub(crate) fn read_protected(
    path: &Path,
    domain: &str,
    expected_owner: Option<u32>,
    require_private: bool,
) -> Result<Option<Vec<u8>>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    if !metadata.is_file() {
        return Err("protected state is not a regular file".to_string());
    }
    if let Some(owner) = expected_owner {
        if metadata.uid() != owner {
            return Err("protected state owner is not trusted".to_string());
        }
    }
    if require_private && metadata.mode() & 0o077 != 0 {
        return Err("protected state permissions are too open".to_string());
    }
    if metadata.len() as usize > MAX_PROTECTED_BYTES {
        return Err("protected state is too large".to_string());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
        .map_err(|err| err.to_string())?;
    let mut body = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut body).map_err(|err| err.to_string())?;
    let mut lines = body.splitn(3, |byte| *byte == b'\n');
    let found_domain = lines.next().ok_or_else(|| "missing domain".to_string())?;
    if found_domain != domain.as_bytes() {
        return Err("protected state domain does not match".to_string());
    }
    let found_digest = lines.next().ok_or_else(|| "missing digest".to_string())?;
    let payload = lines.next().ok_or_else(|| "missing payload".to_string())?;
    let digest = sha256_hex(payload);
    if found_digest != digest.as_bytes() {
        return Err("protected state integrity check failed".to_string());
    }
    Ok(Some(payload.to_vec()))
}

pub(crate) fn ensure_private_directory(path: &Path, mode: u32) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Err(format!("{} is not a directory", path.display()));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|err| err.to_string())?;
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .map_err(|err| err.to_string())?;
            Ok(())
        }
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_root(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "seatloom-account-store-{name}-{}",
            random_hex(6).expect("nonce")
        ));
        fs::create_dir_all(&root).expect("temp root");
        root
    }

    #[test]
    fn protected_file_roundtrip_rejects_tampered_bytes_and_domain() {
        let root = temp_root("roundtrip");
        let path = root.join("state.json");
        write_protected_atomic(&path, "domain-a", b"payload", 0o600).expect("write");
        assert_eq!(
            read_protected(&path, "domain-a", None, true).expect("read"),
            Some(b"payload".to_vec())
        );
        assert!(read_protected(&path, "domain-b", None, true).is_err());
        let mut body = fs::read(&path).expect("body");
        let last = body.len() - 1;
        body[last] ^= 0xff;
        fs::write(&path, body).expect("tamper");
        assert!(read_protected(&path, "domain-a", None, true).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn protected_file_rejects_symlink_and_public_permissions() {
        let root = temp_root("permissions");
        let path = root.join("state.json");
        write_protected_atomic(&path, "domain", b"payload", 0o600).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(read_protected(&path, "domain", None, true).is_err());
        let link = root.join("link.json");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(read_protected(&link, "domain", None, false).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn failed_atomic_write_leaves_previous_bytes_visible() {
        let root = temp_root("atomic");
        let path = root.join("state.json");
        write_protected_atomic(&path, "domain", b"first", 0o600).expect("write");
        let missing = root.join("missing").join("state.json");
        assert!(write_protected_atomic(&missing, "domain", b"second", 0o600).is_err());
        assert_eq!(
            read_protected(&path, "domain", None, true).expect("read"),
            Some(b"first".to_vec())
        );
        let _ = fs::remove_dir_all(root);
    }
}
