//! PAM resources stay with the Starter execution worker that created them.
//!
//! The worker owns the real `PamSession` until an owner-held [`SessionLease`]
//! is released or dropped. The authentication result channel carries only
//! that non-clone lease, never the session. Releasing the lease lets the
//! original worker close the resource in place; [`SessionLease::is_closed`]
//! becomes true only after the close returned.

use std::sync::{Arc, Condvar, Mutex};

use seatloom_core::{PamSession, UserIdentity};

/// One resource whose close runs on the Starter worker that created it.
pub trait CleanupResource: Send + 'static {
    fn close(self: Box<Self>);
}

struct PamCleanupResource(PamSession);

impl CleanupResource for PamCleanupResource {
    fn close(self: Box<Self>) {
        let Self(mut session) = *self;
        session.close();
    }
}

#[derive(Default)]
struct LeaseState {
    released: bool,
    closed: bool,
}

/// The only handle an accepted result carries for its PAM resource. It is
/// deliberately not cloneable: exactly one pending, active or retiring owner
/// decides when the original worker may close.
pub struct SessionLease {
    state: Arc<(Mutex<LeaseState>, Condvar)>,
}

/// A shared observation of one lease's close-completion state. The authority
/// keeps observers so an in-process replacement can see when the original
/// worker's close returned without owning or releasing the lease itself.
#[derive(Clone)]
pub(crate) struct SessionLeaseObserver {
    state: Arc<(Mutex<LeaseState>, Condvar)>,
}

impl SessionLeaseObserver {
    pub(crate) fn release(&self) {
        let (lock, cv) = &*self.state;
        let mut state = lock.lock().expect("session lease");
        if !state.released {
            state.released = true;
            cv.notify_all();
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.0.lock().expect("session lease").closed
    }
}

impl SessionLease {
    pub(crate) fn new() -> (Self, WorkerLease) {
        let state = Arc::new((Mutex::new(LeaseState::default()), Condvar::new()));
        (
            Self {
                state: state.clone(),
            },
            WorkerLease { state },
        )
    }

    pub(crate) fn observer(&self) -> SessionLeaseObserver {
        SessionLeaseObserver {
            state: self.state.clone(),
        }
    }

    /// Ask the original worker to close its resource. Calling this again is
    /// harmless; dropping the lease releases it as well.
    pub(crate) fn release(&self) {
        let (lock, cv) = &*self.state;
        let mut state = lock.lock().expect("session lease");
        if !state.released {
            state.released = true;
            cv.notify_all();
        }
    }

    /// True only after the original worker's close call returned.
    pub(crate) fn is_closed(&self) -> bool {
        self.state.0.lock().expect("session lease").closed
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        self.release();
    }
}

/// Worker-side half of one session lease. It is confined to the starter
/// worker and closes the resource only after the owning lifecycle releases
/// the lease.
pub(crate) struct WorkerLease {
    state: Arc<(Mutex<LeaseState>, Condvar)>,
}

impl WorkerLease {
    pub(crate) fn close_after_release(self, resource: Box<dyn CleanupResource>) {
        let (lock, cv) = &*self.state;
        let mut state = lock.lock().expect("session lease");
        while !state.released {
            state = cv.wait(state).expect("session lease wait");
        }
        drop(state);
        resource.close();
        let mut state = lock.lock().expect("session lease");
        state.closed = true;
        cv.notify_all();
    }
}

/// How the Starter worker obtains its resource abstraction. Production
/// returns the real `PamSession`; the test implementation may stage a
/// blockable resource without ever constructing a fake `PamSession`.
pub trait CleanupExecutor: Send + Sync {
    /// Whether a worker may enter PAM for this display manager.
    fn is_healthy(&self) -> bool;

    /// Convert the session returned by one completed authentication inside
    /// that authentication's worker thread.
    fn adopt_session(&self, session: Option<PamSession>) -> Option<Box<dyn CleanupResource>>;
}

/// The result of one authentication attempt as carried from the starter
/// worker to the display manager.
pub enum AuthResultOutcome {
    Success {
        identity: UserIdentity,
        lease: Option<SessionLease>,
    },
    Denied,
    Unavailable(String),
}

impl AuthResultOutcome {
    /// Take the release handle out of a result that will not be accepted as
    /// a login. Dropping the handle tells the original worker to close.
    pub fn take_cleanup(&mut self) -> Option<SessionLease> {
        match self {
            AuthResultOutcome::Success { lease, .. } => lease.take(),
            AuthResultOutcome::Denied | AuthResultOutcome::Unavailable(_) => None,
        }
    }

    pub fn into_cleanup(mut self) -> Option<SessionLease> {
        self.take_cleanup()
    }
}

/// Production implementation: the authentication worker itself closes the
/// real PAM session in place after the owner releases the lease.
pub(crate) struct WorkerCleanupExecutor;

impl CleanupExecutor for WorkerCleanupExecutor {
    fn is_healthy(&self) -> bool {
        true
    }

    fn adopt_session(&self, session: Option<PamSession>) -> Option<Box<dyn CleanupResource>> {
        session.map(|session| Box::new(PamCleanupResource(session)) as Box<dyn CleanupResource>)
    }
}

pub(crate) fn default_cleanup_executor() -> Arc<dyn CleanupExecutor> {
    Arc::new(WorkerCleanupExecutor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::channel;
    use std::time::Duration;

    struct CountingResource {
        closes: Arc<AtomicUsize>,
        entered: Option<std::sync::mpsc::Sender<()>>,
    }

    impl CleanupResource for CountingResource {
        fn close(self: Box<Self>) {
            self.closes.fetch_add(1, Ordering::SeqCst);
            if let Some(entered) = self.entered {
                let _ = entered.send(());
            }
        }
    }

    #[test]
    fn worker_closes_only_after_the_lease_is_released_and_reports_completion() {
        let closes = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = channel();
        let (lease, worker) = SessionLease::new();
        let closes_worker = closes.clone();
        let handle = std::thread::spawn(move || {
            worker.close_after_release(Box::new(CountingResource {
                closes: closes_worker,
                entered: Some(entered_tx),
            }));
        });
        assert!(!lease.is_closed());
        assert!(entered_rx.recv_timeout(Duration::from_millis(20)).is_err());
        assert_eq!(closes.load(Ordering::SeqCst), 0);
        lease.release();
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered close");
        handle.join().expect("worker");
        assert!(lease.is_closed());
        assert_eq!(closes.load(Ordering::SeqCst), 1);
        lease.release();
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dropping_the_lease_releases_the_worker_once() {
        let closes = Arc::new(AtomicUsize::new(0));
        let (lease, worker) = SessionLease::new();
        let closes_worker = closes.clone();
        let handle = std::thread::spawn(move || {
            worker.close_after_release(Box::new(CountingResource {
                closes: closes_worker,
                entered: None,
            }));
        });
        drop(lease);
        handle.join().expect("worker");
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }
}
