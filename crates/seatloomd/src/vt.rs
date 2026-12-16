//! Live platform VT authority token.
//!
//! A token is issued only from the device-session authority's actual grant
//! evidence and tied to the physical backend. Isolation permanently
//! invalidates it, so routes and the control-plane commit point recheck the
//! same live state instead of caching a boot-time boolean.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

#[derive(Debug)]
pub struct VtProof {
    active: AtomicBool,
    invalidated: AtomicBool,
    epoch: AtomicU32,
}

impl VtProof {
    pub fn new(active: bool) -> Self {
        Self {
            active: AtomicBool::new(active),
            invalidated: AtomicBool::new(false),
            epoch: AtomicU32::new(if active { 1 } else { 0 }),
        }
    }

    pub fn grant(&self) {
        if self.invalidated.load(Ordering::SeqCst) {
            return;
        }
        if !self.active.swap(true, Ordering::SeqCst) {
            self.epoch.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn revoke(&self) {
        if self.active.swap(false, Ordering::SeqCst) {
            self.epoch.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub fn invalidate(&self) {
        self.invalidated.store(true, Ordering::SeqCst);
        self.revoke();
    }

    pub fn is_valid(&self) -> bool {
        !self.invalidated.load(Ordering::SeqCst) && self.active.load(Ordering::SeqCst)
    }

    pub fn epoch(&self) -> u32 {
        self.epoch.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_revoke_and_invalidate_are_live_and_monotonic() {
        let proof = VtProof::new(false);
        assert!(!proof.is_valid());
        assert_eq!(proof.epoch(), 0);
        proof.grant();
        assert!(proof.is_valid());
        assert_eq!(proof.epoch(), 1);
        proof.revoke();
        assert!(!proof.is_valid());
        assert_eq!(proof.epoch(), 2);
        proof.grant();
        assert!(proof.is_valid());
        assert_eq!(proof.epoch(), 3);
        proof.invalidate();
        assert!(!proof.is_valid());
        let epoch = proof.epoch();
        proof.grant();
        assert!(
            !proof.is_valid(),
            "permanent isolation cannot be re-granted"
        );
        assert_eq!(proof.epoch(), epoch);
    }
}
