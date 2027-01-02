//! Durable Seat identity and removal accounting across authority restarts.
//!
//! C-87-R4/R6: a removed Seat keeps its accounting until every closure
//! obligation is met, and an instance restart must never let an old
//! `(seat_id, seat_generation)` reference hit a new Seat object. The state
//! lives next to the runtime control endpoint so a service restart (not a
//! reboot, which clears the runtime directory) resumes the same accounting.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use seatloom_core::{RemovalPhase, RemovalRecord};
use serde::{Deserialize, Serialize};

pub const STATE_FILE_NAME: &str = "seat-state.json";
const STATE_VERSION: u32 = 1;

/// Test seam that stands in for the state file write, so a test can make a
/// write fail or block while the rest of the authority keeps running.
#[cfg(test)]
pub(crate) type WriteHook = dyn Fn(&Path, &[u8]) -> io::Result<()> + Send + Sync;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSeat {
    pub seat_id: u64,
    pub seat_generation: u32,
    /// Removal accounts of every retired life under this deployment name. An
    /// unsettled account is never replaced by a newer life's account.
    #[serde(default)]
    pub removals: Vec<RemovalRecord>,
    /// True while an older life's unsettled removal constrains the resources
    /// this Seat would reuse (C-87-R6).
    #[serde(default)]
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    next_seat_id: u64,
    #[serde(default)]
    seats: BTreeMap<String, PersistedSeat>,
}

fn default_version() -> u32 {
    STATE_VERSION
}

impl Default for PersistedState {
    fn default() -> Self {
        PersistedState {
            version: STATE_VERSION,
            next_seat_id: 1,
            seats: BTreeMap::new(),
        }
    }
}

/// What the daemon needs to admit one configured Seat into a new authority
/// instance: a fresh opaque reference and generation, and the initial
/// quarantine the old obligations require.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatAdmission {
    pub seat_id: u64,
    pub seat_generation: u32,
    pub quarantined: bool,
}

pub struct SeatStateStore {
    path: Option<PathBuf>,
    state: PersistedState,
    #[cfg(test)]
    write_hook: Option<Arc<WriteHook>>,
}

impl SeatStateStore {
    /// Open the persistent state next to the runtime control endpoint.
    /// A missing file is a fresh authority instance; an unreadable or
    /// malformed file fails closed instead of silently forgetting old
    /// references and unsettled obligations.
    pub fn open(control_socket: &Path) -> io::Result<Self> {
        let dir = control_socket
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let path = dir.join(STATE_FILE_NAME);
        let state = if path.exists() {
            let raw = fs::read(&path)?;
            let state: PersistedState = serde_json::from_slice(&raw).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("seat state {} is invalid: {err}", path.display()),
                )
            })?;
            if state.version != STATE_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "seat state {} has unsupported version {}",
                        path.display(),
                        state.version
                    ),
                ));
            }
            state
        } else {
            PersistedState::default()
        };
        Ok(SeatStateStore {
            path: Some(path),
            state,
            #[cfg(test)]
            write_hook: None,
        })
    }

    /// In-memory state for tests and embedded callers that do not persist.
    pub fn in_memory() -> Self {
        SeatStateStore {
            path: None,
            state: PersistedState::default(),
            #[cfg(test)]
            write_hook: None,
        }
    }

    /// Admit a configured Seat into this authority instance. A Seat whose
    /// current life was removed gets a new opaque reference and a newer
    /// generation; the new Seat starts quarantined while any removal account
    /// of this name still constrains resources, not only the newest account.
    pub fn admit(&mut self, name: &str) -> SeatAdmission {
        if self.state.next_seat_id == 0 {
            self.state.next_seat_id = 1;
        }
        let next = self.state.next_seat_id;
        let admission = match self.state.seats.get(name).cloned() {
            Some(previous) => {
                let quarantined = previous
                    .removals
                    .iter()
                    .any(|record| record.constrains_resources());
                let removed_life = previous.removals.iter().any(|record| {
                    record.seat_id == previous.seat_id
                        && record.seat_generation == previous.seat_generation
                });
                if removed_life {
                    let seat_generation = previous.seat_generation.saturating_add(1).max(2);
                    let seat_id = next;
                    self.state.next_seat_id = next.saturating_add(1);
                    self.state.seats.insert(
                        name.to_string(),
                        PersistedSeat {
                            seat_id,
                            seat_generation,
                            removals: previous.removals,
                            quarantined,
                        },
                    );
                    SeatAdmission {
                        seat_id,
                        seat_generation,
                        quarantined,
                    }
                } else {
                    // The current life still exists; keep its identity so a
                    // plain restart does not invalidate the live reference.
                    self.state
                        .seats
                        .get_mut(name)
                        .expect("seat entry")
                        .quarantined = quarantined;
                    SeatAdmission {
                        seat_id: previous.seat_id,
                        seat_generation: previous.seat_generation,
                        quarantined,
                    }
                }
            }
            None => {
                let seat_id = next;
                self.state.next_seat_id = next.saturating_add(1);
                self.state.seats.insert(
                    name.to_string(),
                    PersistedSeat {
                        seat_id,
                        seat_generation: 1,
                        removals: Vec::new(),
                        quarantined: false,
                    },
                );
                SeatAdmission {
                    seat_id,
                    seat_generation: 1,
                    quarantined: false,
                }
            }
        };
        let _ = self.save();
        admission
    }

    /// Persist the intent of a new removal before the Engine transitions, so
    /// an interruption after the transition still rotates the Seat's
    /// reference on restart instead of re-enabling the old one.
    pub fn begin_removal(&mut self, name: &str, record: &RemovalRecord) -> io::Result<()> {
        let Some(next) = self.staged_begin_removal(name, record) else {
            return Ok(());
        };
        self.write_state(&next)?;
        self.state = next;
        Ok(())
    }

    /// Record the latest removal accounting for the Seat with this deployment
    /// name. The in-memory state moves only after the write succeeded, so a
    /// failed write keeps the previous snapshot and the same record can be
    /// retried.
    pub fn record_removal(&mut self, name: &str, record: &RemovalRecord) -> io::Result<bool> {
        let Some(next) = self.staged_removal_record(name, record) else {
            return Ok(false);
        };
        self.write_state(&next)?;
        self.state = next;
        Ok(true)
    }

    fn staged_begin_removal(&self, name: &str, record: &RemovalRecord) -> Option<PersistedState> {
        let entry = self.state.seats.get(name)?;
        if entry
            .removals
            .iter()
            .any(|existing| same_account(existing, record))
        {
            return None;
        }
        let mut next = self.state.clone();
        let entry = next.seats.get_mut(name).expect("seat entry");
        entry.removals.push(record.clone());
        entry.quarantined = entry
            .removals
            .iter()
            .any(|account| account.constrains_resources());
        Some(next)
    }

    fn staged_removal_record(&self, name: &str, record: &RemovalRecord) -> Option<PersistedState> {
        self.state.seats.get(name)?;
        let mut next = self.state.clone();
        let entry = next.seats.get_mut(name).expect("seat entry");
        match entry
            .removals
            .iter_mut()
            .find(|existing| same_account(existing, record))
        {
            Some(existing) => {
                let merged = merge_account(existing, record);
                if merged == *existing {
                    return None;
                }
                *existing = merged;
            }
            None => entry.removals.push(record.clone()),
        }
        entry.quarantined = entry
            .removals
            .iter()
            .any(|account| account.constrains_resources());
        Some(next)
    }

    /// All persisted removal records, for the restricted diagnostic view
    /// (C-87-R5) including records of Seats no longer routed.
    pub fn removals(&self) -> Vec<RemovalRecord> {
        self.state
            .seats
            .values()
            .flat_map(|seat| seat.removals.iter().cloned())
            .collect()
    }

    /// Look up the original removal record by the removed reference, for the
    /// authorized diagnostic purpose only.
    pub fn removal_for(&self, seat_id: u64, seat_generation: u32) -> Option<RemovalRecord> {
        self.state
            .seats
            .values()
            .flat_map(|seat| seat.removals.iter())
            .find(|record| record.seat_id == seat_id && record.seat_generation == seat_generation)
            .cloned()
    }

    pub fn save(&self) -> io::Result<()> {
        self.write_state(&self.state)
    }

    fn write_state(&self, state: &PersistedState) -> io::Result<()> {
        self.state_file().write(state)
    }

    fn state_file(&self) -> StateFile {
        StateFile {
            path: self.path.clone(),
            #[cfg(test)]
            hook: self.write_hook.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_write_hook(&mut self, hook: Option<Arc<WriteHook>>) {
        self.write_hook = hook;
    }
}

fn same_account(existing: &RemovalRecord, record: &RemovalRecord) -> bool {
    existing.seat_id == record.seat_id && existing.seat_generation == record.seat_generation
}

fn phase_rank(phase: RemovalPhase) -> u8 {
    match phase {
        RemovalPhase::Retiring => 0,
        RemovalPhase::Quarantined => 1,
        RemovalPhase::Reclaimed => 2,
    }
}

/// Merge an arriving account into the stored one so an out-of-order update
/// (a slower watchdog or acceptance reply behind a writer receipt) never
/// drops proven closure or regresses the phase.
fn merge_account(existing: &RemovalRecord, incoming: &RemovalRecord) -> RemovalRecord {
    let mut merged = if phase_rank(incoming.phase) >= phase_rank(existing.phase) {
        incoming.clone()
    } else {
        existing.clone()
    };
    merged.closure.merge(existing.closure);
    merged.closure.merge(incoming.closure);
    merged
}

struct StateFile {
    path: Option<PathBuf>,
    #[cfg(test)]
    hook: Option<Arc<WriteHook>>,
}

impl StateFile {
    fn write(&self, state: &PersistedState) -> io::Result<()> {
        let body = serde_json::to_vec_pretty(state)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        #[cfg(test)]
        if let Some(hook) = self.hook.as_deref() {
            let path = self
                .path
                .as_deref()
                .unwrap_or_else(|| Path::new(STATE_FILE_NAME));
            return hook(path, &body);
        }
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Serialized durable writer for the Seat ledger. Callers hand it a record
/// without holding an Engine lock, and staging happens under a short store
/// lock while the disk write runs without it, so a slow or failing ledger
/// never holds up a removal safety deadline, a writer handoff or a reader of
/// the state.
pub struct SeatLedger {
    store: Arc<Mutex<SeatStateStore>>,
    commands: Sender<LedgerCommand>,
}

enum LedgerCommand {
    Begin {
        name: String,
        record: RemovalRecord,
        ack: Sender<io::Result<()>>,
    },
    Record {
        name: String,
        record: RemovalRecord,
        ack: Option<Sender<io::Result<()>>>,
    },
}

impl SeatLedger {
    pub fn start(store: Arc<Mutex<SeatStateStore>>) -> io::Result<Self> {
        let (commands, receiver) = mpsc::channel();
        let worker_store = store.clone();
        thread::Builder::new()
            .name("seatloom-seat-ledger".to_string())
            .spawn(move || ledger_worker(worker_store, receiver))?;
        Ok(SeatLedger { store, commands })
    }

    /// Persist the removal intent and wait for the write to land.
    pub fn begin_removal(&self, name: &str, record: &RemovalRecord) -> io::Result<()> {
        let (ack, settled) = mpsc::channel();
        self.send(LedgerCommand::Begin {
            name: name.to_string(),
            record: record.clone(),
            ack,
        })?;
        settled.recv().map_err(|_| ledger_stopped())?
    }

    /// Persist an accounting update and wait for the write to land.
    pub fn record_removal(&self, name: &str, record: &RemovalRecord) -> io::Result<()> {
        let (ack, settled) = mpsc::channel();
        self.send(LedgerCommand::Record {
            name: name.to_string(),
            record: record.clone(),
            ack: Some(ack),
        })?;
        settled.recv().map_err(|_| ledger_stopped())?
    }

    /// Queue an accounting update and return at once; a failed write leaves
    /// the previous snapshot in place and the next update retries it.
    pub fn record_removal_background(&self, name: &str, record: &RemovalRecord) {
        let _ = self.send(LedgerCommand::Record {
            name: name.to_string(),
            record: record.clone(),
            ack: None,
        });
    }

    pub fn removals(&self) -> Vec<RemovalRecord> {
        self.store.lock().expect("seat state lock").removals()
    }

    pub fn removal_for(&self, seat_id: u64, seat_generation: u32) -> Option<RemovalRecord> {
        self.store
            .lock()
            .expect("seat state lock")
            .removal_for(seat_id, seat_generation)
    }

    fn send(&self, command: LedgerCommand) -> io::Result<()> {
        self.commands.send(command).map_err(|_| ledger_stopped())
    }
}

fn ledger_stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "seat ledger writer stopped")
}

fn ledger_worker(store: Arc<Mutex<SeatStateStore>>, receiver: Receiver<LedgerCommand>) {
    while let Ok(command) = receiver.recv() {
        match command {
            LedgerCommand::Begin { name, record, ack } => {
                let result =
                    persist_staged(&store, |state| state.staged_begin_removal(&name, &record));
                let _ = ack.send(result);
            }
            LedgerCommand::Record { name, record, ack } => {
                let result =
                    persist_staged(&store, |state| state.staged_removal_record(&name, &record));
                match ack {
                    Some(ack) => {
                        let _ = ack.send(result);
                    }
                    None => {
                        if let Err(err) = result {
                            eprintln!("seatloomd: seat {name}: persist removal record: {err}");
                        }
                    }
                }
            }
        }
    }
}

/// Stage under the store lock, write without it, then commit: diagnostics
/// never wait on disk, and a failed write leaves the previous snapshot intact
/// for the same record to be retried.
fn persist_staged(
    store: &Mutex<SeatStateStore>,
    stage: impl FnOnce(&SeatStateStore) -> Option<PersistedState>,
) -> io::Result<()> {
    let (staged, file) = {
        let guard = store.lock().expect("seat state lock");
        (stage(&guard), guard.state_file())
    };
    let Some(next) = staged else {
        return Ok(());
    };
    file.write(&next)?;
    store.lock().expect("seat state lock").state = next;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_core::{RemovalClosureProof, RemovalPhase, RemovalSource};

    fn removal(seat_id: u64, generation: u32, phase: RemovalPhase) -> RemovalRecord {
        RemovalRecord {
            seat_id,
            seat_generation: generation,
            source: RemovalSource::DeviceAuthority,
            discovery_instance: Some(7),
            accepted_at_ns: 10,
            deadline_ns: 20,
            phase,
            closure: RemovalClosureProof::default(),
        }
    }

    #[test]
    fn fresh_authority_assigns_ordered_references_and_generation_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = SeatStateStore::open(&dir.path().join("control.sock")).expect("open");
        assert_eq!(
            store.admit("seat-a"),
            SeatAdmission {
                seat_id: 1,
                seat_generation: 1,
                quarantined: false
            }
        );
        assert_eq!(
            store.admit("seat-b"),
            SeatAdmission {
                seat_id: 2,
                seat_generation: 1,
                quarantined: false
            }
        );
    }

    #[test]
    fn restart_after_unsettled_removal_issues_new_reference_and_quarantines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        {
            let mut store = SeatStateStore::open(&control).expect("open");
            let admitted = store.admit("seat-a");
            assert_eq!(admitted.seat_id, 1);
            let record = removal(1, 1, RemovalPhase::Retiring);
            assert!(store
                .record_removal("seat-a", &record)
                .expect("record removal"));
        }
        let mut reopened = SeatStateStore::open(&control).expect("reopen");
        let admitted = reopened.admit("seat-a");
        assert_ne!(
            admitted.seat_id, 1,
            "old opaque reference must not be reused"
        );
        assert_eq!(admitted.seat_generation, 2);
        assert!(
            admitted.quarantined,
            "unsettled obligations keep the Seat isolated"
        );
        assert!(reopened.removal_for(1, 1).is_some());
        assert!(reopened
            .removal_for(admitted.seat_id, admitted.seat_generation)
            .is_none());
    }

    #[test]
    fn restart_after_settled_removal_issues_new_reference_without_quarantine() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        {
            let mut store = SeatStateStore::open(&control).expect("open");
            store.admit("seat-a");
            store
                .record_removal("seat-a", &removal(1, 1, RemovalPhase::Reclaimed))
                .expect("record removal");
        }
        let mut reopened = SeatStateStore::open(&control).expect("reopen");
        let admitted = reopened.admit("seat-a");
        assert_ne!(admitted.seat_id, 1);
        assert_eq!(admitted.seat_generation, 2);
        assert!(!admitted.quarantined);
    }

    #[test]
    fn second_restart_of_quarantined_replacement_keeps_its_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        let first = {
            let mut store = SeatStateStore::open(&control).expect("open");
            store.admit("seat-a");
            store
                .record_removal("seat-a", &removal(1, 1, RemovalPhase::Quarantined))
                .expect("record removal");
            SeatStateStore::open(&control)
                .expect("reopen")
                .admit("seat-a")
        };
        assert!(first.quarantined);
        let second = SeatStateStore::open(&control)
            .expect("reopen")
            .admit("seat-a");
        assert_eq!(first.seat_id, second.seat_id);
        assert_eq!(first.seat_generation, second.seat_generation);
        assert!(second.quarantined);
    }

    #[test]
    fn corrupt_state_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        fs::write(dir.path().join(STATE_FILE_NAME), b"{ not json").expect("write corrupt");
        assert!(SeatStateStore::open(&control).is_err());
    }

    #[test]
    fn successive_removed_lives_keep_every_unsettled_account() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        {
            let mut store = SeatStateStore::open(&control).expect("open");
            store.admit("seat-a");
            store
                .record_removal("seat-a", &removal(1, 1, RemovalPhase::Retiring))
                .expect("record first removal");
        }
        let second = {
            let mut store = SeatStateStore::open(&control).expect("reopen");
            let admitted = store.admit("seat-a");
            assert_eq!((admitted.seat_id, admitted.seat_generation), (2, 2));
            store
                .record_removal("seat-a", &removal(2, 2, RemovalPhase::Retiring))
                .expect("record second removal");
            admitted
        };
        let mut reopened = SeatStateStore::open(&control).expect("reopen");
        let third = reopened.admit("seat-a");
        assert_eq!((third.seat_id, third.seat_generation), (3, 3));
        assert!(third.quarantined);
        assert!(reopened.removal_for(1, 1).is_some());
        assert!(reopened.removal_for(2, 2).is_some());
        assert_eq!(reopened.removals().len(), 2);
        assert_eq!(second.seat_generation, 2);
    }

    #[test]
    fn failed_record_write_keeps_the_previous_snapshot_and_retries_the_same_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        let mut store = SeatStateStore::open(&control).expect("open");
        assert_eq!((store.admit("seat-a").seat_id, 1), (1, 1));
        let intent = removal(1, 1, RemovalPhase::Retiring);
        store
            .begin_removal("seat-a", &intent)
            .expect("begin removal");
        let mut advanced = intent.clone();
        advanced.closure = RemovalClosureProof::complete();
        store.set_write_hook(Some(Arc::new(|_, _| Err(io::Error::other("disk full")))));
        assert!(
            store.record_removal("seat-a", &advanced).is_err(),
            "a failed write must be reported to the caller"
        );
        assert_eq!(
            store.removals(),
            vec![intent.clone()],
            "a failed write must not move the in-memory account"
        );
        let survived = SeatStateStore::open(&control).expect("reopen");
        assert_eq!(
            survived.removals(),
            vec![intent.clone()],
            "disk keeps the last landed account"
        );
        store.set_write_hook(None);
        assert!(
            store.record_removal("seat-a", &advanced).expect("retry"),
            "the same record lands once the write succeeds"
        );
        assert_eq!(store.removals(), vec![advanced.clone()]);
        let reopened = SeatStateStore::open(&control).expect("reopen");
        assert_eq!(reopened.removals(), vec![advanced]);
    }

    #[test]
    fn persisted_removal_intent_alone_rotates_the_reference_after_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        {
            let mut store = SeatStateStore::open(&control).expect("open");
            store.admit("seat-a");
            store
                .begin_removal("seat-a", &removal(1, 1, RemovalPhase::Retiring))
                .expect("begin removal");
        }
        let mut reopened = SeatStateStore::open(&control).expect("reopen");
        let admitted = reopened.admit("seat-a");
        assert_ne!(
            admitted.seat_id, 1,
            "a persisted intent already invalidates the old reference"
        );
        assert_eq!(admitted.seat_generation, 2);
        assert!(admitted.quarantined);
    }

    #[test]
    fn later_generation_reclaim_never_lifts_an_earlier_unsettled_quarantine() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = dir.path().join("control.sock");
        let mut store = SeatStateStore::open(&control).expect("open");
        let first = store.admit("seat-a");
        assert_eq!((first.seat_id, first.seat_generation), (1, 1));
        store
            .record_removal("seat-a", &removal(1, 1, RemovalPhase::Retiring))
            .expect("first removal");
        let second = store.admit("seat-a");
        assert_eq!((second.seat_id, second.seat_generation), (2, 2));
        assert!(second.quarantined);
        store
            .record_removal("seat-a", &removal(2, 2, RemovalPhase::Reclaimed))
            .expect("second reclaim");
        let third = store.admit("seat-a");
        assert_eq!((third.seat_id, third.seat_generation), (3, 3));
        assert!(
            third.quarantined,
            "the first life's unsettled removal still constrains the third life"
        );
        store
            .record_removal("seat-a", &removal(1, 1, RemovalPhase::Reclaimed))
            .expect("first reclaim");
        let fourth = store.admit("seat-a");
        assert_eq!((fourth.seat_id, fourth.seat_generation), (3, 3));
        assert!(
            !fourth.quarantined,
            "once every account is settled the live life is no longer constrained"
        );
    }
}
