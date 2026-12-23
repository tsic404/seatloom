//! Content digest of a buffer plane. The Host reads committed `wl_shm`
//! pixels with this digest and the Engine recomputes it from the buffer it
//! hands to the backend, so a window fact can only be presented when the
//! pixels that actually flipped are the content the application committed.

use std::os::fd::{AsRawFd, BorrowedFd};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
const CHUNK: usize = 4096;

fn digest_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Digest an in-memory frame snapshot with the same algorithm the Engine uses
/// for the buffer it submits to the backend.
pub fn pixel_bytes_digest(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    Some(digest_bytes(FNV_OFFSET, bytes))
}

/// Digest the bytes in `offset..offset + len` of the buffer descriptor.
/// Returns `None` when the range cannot be read in full.
pub fn pixel_content_digest(fd: BorrowedFd<'_>, offset: u64, len: u64) -> Option<u64> {
    if len == 0 {
        return None;
    }
    let end = offset.checked_add(len)?;
    let offset = i64::try_from(offset).ok()?;
    let end = i64::try_from(end).ok()?;
    let mut hash = FNV_OFFSET;
    let mut position = offset;
    let mut chunk = [0u8; CHUNK];
    while position < end {
        let take = usize::try_from((end - position).min(CHUNK as i64)).ok()?;
        let read =
            unsafe { nix::libc::pread(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), take, position) };
        if read < 0 {
            return None;
        }
        let read = read as usize;
        if read != take {
            return None;
        }
        hash = digest_bytes(hash, &chunk[..take]);
        position += take as i64;
    }
    Some(hash)
}
