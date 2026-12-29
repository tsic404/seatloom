//! M-5 per-LogicalSeat account history, projection and admin clear (C-71-A).
//!
//! The runtime owns the persistent success sequence and consumed watermark,
//! the opaque account reference history, and the separate idempotency ledger
//! for trusted local administrator clears. Account facts come only from the
//! trusted account-fact endpoint; this module never resolves an account by
//! display name, UID or path.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nix::fcntl::{Flock, FlockArg};
use seatloom_core::greeter::AccountCandidate;
use serde::{Deserialize, Serialize};

use crate::account_authority::{
    AccountAuthorityClient, AccountState, AuthorityClientError, EligibilityKind, EligibilityParams,
    FactRequest, FactResponse, HistoryDisposition, ADMIN_SUBJECT_CATEGORY, CLEAR_HISTORY_OPERATION,
    ELIGIBILITY_WINDOW_NS,
};
use crate::account_store::{
    ensure_private_directory, monotonic_now_ns, random_hex, read_protected, write_protected_atomic,
    ProtectedWriteError,
};
use crate::config_records::{self, SeatBinding};
use crate::deployment::DeploymentConfig;

const HISTORY_DOMAIN: &str = "seatloom-account-history-v1";
const HISTORY_DIR: &str = "account-history";
const HISTORY_FILE: &str = "history.json";
const LOCK_FILE: &str = ".lock";
const MAX_HISTORY_BYTES: usize = 512 * 1024;
const MAX_ACCOUNT_REF: usize = 128;
const MAX_DISPLAY_NAME: usize = 128;

pub use crate::account_authority::AuthorizationContext;
pub use seatloom_core::auth::LoginAccountFact;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClearHistoryResult {
    Completed,
    StaleTarget,
    UnknownTarget,
    Unauthorized,
    RequestConflict,
    Unavailable,
    Indeterminate,
}

impl ClearHistoryResult {
    pub fn label(&self) -> &'static str {
        match self {
            ClearHistoryResult::Completed => "completed",
            ClearHistoryResult::StaleTarget => "stale_target",
            ClearHistoryResult::UnknownTarget => "unknown_target",
            ClearHistoryResult::Unauthorized => "unauthorized",
            ClearHistoryResult::RequestConflict => "request_conflict",
            ClearHistoryResult::Unavailable => "unavailable",
            ClearHistoryResult::Indeterminate => "indeterminate",
        }
    }

    fn from_stored(text: &str) -> ClearHistoryResult {
        match text {
            "completed" => ClearHistoryResult::Completed,
            "stale_target" => ClearHistoryResult::StaleTarget,
            "unknown_target" => ClearHistoryResult::UnknownTarget,
            "unauthorized" => ClearHistoryResult::Unauthorized,
            "request_conflict" => ClearHistoryResult::RequestConflict,
            "indeterminate" => ClearHistoryResult::Indeterminate,
            _ => ClearHistoryResult::Unavailable,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearHistoryRequest {
    pub request_ref: String,
    pub logical_seat_ref: String,
    pub binding_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearHistoryReply {
    pub result: ClearHistoryResult,
    pub request_ref: String,
    pub logical_seat_ref: String,
    pub binding_generation: u64,
}

impl ClearHistoryReply {
    fn new(result: ClearHistoryResult, request: &ClearHistoryRequest) -> Self {
        ClearHistoryReply {
            result,
            request_ref: request.request_ref.clone(),
            logical_seat_ref: request.logical_seat_ref.clone(),
            binding_generation: request.binding_generation,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub account_ref: String,
    pub display_name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SeatHistory {
    pub records: Vec<HistoryRecord>,
    pub allocated_seq: u64,
    pub consumed_watermark: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub request_ref: String,
    pub logical_seat_ref: String,
    pub binding_generation: u64,
    pub result: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct HistoryState {
    version: u32,
    seats: BTreeMap<String, SeatHistory>,
    ledger: BTreeMap<String, LedgerEntry>,
}

impl HistoryState {
    fn empty() -> Self {
        HistoryState {
            version: 1,
            seats: BTreeMap::new(),
            ledger: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct ProjectedAccount {
    account_ref: String,
    display_name: String,
    opaque_ref: String,
}

#[derive(Clone, Debug)]
struct ProjectionRecord {
    generation: u64,
    seat_generation: u32,
    view_generation: u64,
    logical_seat_ref: String,
    binding_generation: u64,
    config_generation: u64,
    accounts: Vec<ProjectedAccount>,
    single_account_eligible: bool,
}

impl ProjectionRecord {
    fn empty(generation: u64, seat_generation: u32, view_generation: u64) -> Self {
        ProjectionRecord {
            generation,
            seat_generation,
            view_generation,
            logical_seat_ref: String::new(),
            binding_generation: 0,
            config_generation: 0,
            accounts: Vec::new(),
            single_account_eligible: false,
        }
    }

    fn snapshot(&self) -> ProjectionSnapshot {
        ProjectionSnapshot {
            generation: self.generation,
            seat_generation: self.seat_generation,
            view_generation: self.view_generation,
            logical_seat_ref: self.logical_seat_ref.clone(),
            binding_generation: self.binding_generation,
            config_generation: self.config_generation,
            candidates: self
                .accounts
                .iter()
                .map(|account| AccountCandidate {
                    display_name: account.display_name.clone(),
                    opaque_ref: account.opaque_ref.clone(),
                })
                .collect(),
            single_account_eligible: self.single_account_eligible,
        }
    }
}

/// Transient projection handed to the Greeter's trusted View.
#[derive(Clone, Debug)]
pub struct ProjectionSnapshot {
    pub generation: u64,
    pub seat_generation: u32,
    pub view_generation: u64,
    pub logical_seat_ref: String,
    pub binding_generation: u64,
    pub config_generation: u64,
    pub candidates: Vec<AccountCandidate>,
    pub single_account_eligible: bool,
}

impl ProjectionSnapshot {
    fn empty(generation: u64, seat_generation: u32, view_generation: u64) -> Self {
        ProjectionRecord::empty(generation, seat_generation, view_generation).snapshot()
    }
}

struct RuntimeInner {
    projection: Option<ProjectionRecord>,
    projection_generation: u64,
    last_seat_generation: u32,
    last_view_generation: u64,
    query_count: u64,
}

pub struct AccountHistoryRuntime {
    logical_seat: String,
    system_seat: String,
    state_root: PathBuf,
    service_uid: u32,
    client: AccountAuthorityClient,
    inner: Mutex<RuntimeInner>,
}

pub(crate) enum ValidatedOutcome {
    Eligible(String),
    Withdraw,
    Delete,
}

pub(crate) struct ValidatedEligibilityItem {
    pub account_ref: String,
    pub outcome: ValidatedOutcome,
}

fn valid_display_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_DISPLAY_NAME
        && !trimmed.chars().any(char::is_control)
}

/// Validate one account-fact response against its request. Any missing,
/// duplicate, late or protocol-invalid field rejects the whole batch.
pub(crate) fn validate_eligibility_response(
    request: &FactRequest,
    response: &FactResponse,
    read_at_ns: u64,
) -> Result<Vec<ValidatedEligibilityItem>, String> {
    let FactRequest::Eligibility {
        authority_generation,
        logical_seat_ref,
        binding_generation,
        config_generation,
        projection_generation,
        query_ref,
        account_refs,
        issued_at,
        expires_at,
    } = request
    else {
        return Err("validation requires an eligibility request".to_string());
    };
    if read_at_ns >= *expires_at {
        return Err("eligibility response was read at or after its expiry".to_string());
    }
    let FactResponse::Eligibility {
        authority_generation: response_generation,
        logical_seat_ref: response_seat,
        binding_generation: response_binding,
        config_generation: response_config,
        projection_generation: response_projection,
        query_ref: response_query,
        issued_at: response_issued,
        expires_at: response_expires,
        items,
    } = response
    else {
        return Err("eligibility response was not an eligibility result".to_string());
    };
    if response_generation != authority_generation
        || response_seat != logical_seat_ref
        || response_binding != binding_generation
        || response_config != config_generation
        || response_projection != projection_generation
        || response_query != query_ref
        || response_issued != issued_at
        || response_expires != expires_at
    {
        return Err("eligibility response binding echo does not match".to_string());
    }
    let mut requested = std::collections::BTreeSet::new();
    for account_ref in account_refs {
        if account_ref.is_empty() || !requested.insert(account_ref.clone()) {
            return Err("requested account references are not unique".to_string());
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut validated = Vec::with_capacity(items.len());
    for item in items {
        if !requested.contains(&item.account_ref) || !seen.insert(item.account_ref.clone()) {
            return Err("response item does not belong to the requested set".to_string());
        }
        let outcome = match item.result {
            EligibilityKind::Eligible => {
                if item.account_state != AccountState::Active
                    || item.history_disposition != HistoryDisposition::Retain
                {
                    return Err("eligible item has an invalid disposition".to_string());
                }
                let Some(display_name) = item.display_name.as_deref() else {
                    return Err("eligible item is missing a display name".to_string());
                };
                if !valid_display_name(display_name) {
                    return Err("eligible item display name is invalid".to_string());
                }
                ValidatedOutcome::Eligible(display_name.to_string())
            }
            EligibilityKind::Ineligible => {
                if item.account_state != AccountState::Active
                    || item.display_name.is_some()
                    || item.history_disposition != HistoryDisposition::Retain
                {
                    return Err("ineligible item has an invalid shape".to_string());
                }
                ValidatedOutcome::Withdraw
            }
            EligibilityKind::Unknown => {
                if item.account_state == AccountState::Active || item.display_name.is_some() {
                    return Err("unknown item has an invalid shape".to_string());
                }
                match item.history_disposition {
                    HistoryDisposition::Retain => ValidatedOutcome::Withdraw,
                    HistoryDisposition::Delete => ValidatedOutcome::Delete,
                }
            }
        };
        validated.push(ValidatedEligibilityItem {
            account_ref: item.account_ref.clone(),
            outcome,
        });
    }
    if seen.len() != requested.len() {
        return Err("response is missing requested account references".to_string());
    }
    Ok(validated)
}

fn history_directory(state_root: &Path) -> PathBuf {
    state_root.join(HISTORY_DIR)
}

fn history_path(state_root: &Path) -> PathBuf {
    history_directory(state_root).join(HISTORY_FILE)
}

fn open_history_lock(state_root: &Path) -> Result<Flock<File>, String> {
    let directory = history_directory(state_root);
    ensure_private_directory(&directory, 0o700)?;
    let metadata = fs::symlink_metadata(&directory).map_err(|err| err.to_string())?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err("account history directory permissions are unsafe".to_string());
    }
    let lock_path = directory.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|err| err.to_string())?;
    Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, err)| err.to_string())
}

fn read_history(state_root: &Path) -> Result<HistoryState, String> {
    let expected_owner = nix::unistd::Uid::effective().as_raw();
    match read_protected(
        &history_path(state_root),
        HISTORY_DOMAIN,
        Some(expected_owner),
        true,
    )? {
        None => Ok(HistoryState::empty()),
        Some(payload) => {
            if payload.len() > MAX_HISTORY_BYTES {
                return Err("account history is too large".to_string());
            }
            let state: HistoryState =
                serde_json::from_slice(&payload).map_err(|err| err.to_string())?;
            if state.version != 1 {
                return Err("account history version is not supported".to_string());
            }
            Ok(state)
        }
    }
}

fn write_history(state_root: &Path, state: &HistoryState) -> Result<(), ProtectedWriteError> {
    let payload = serde_json::to_vec(state)
        .map_err(|err| ProtectedWriteError::BeforeCommit(err.to_string()))?;
    write_protected_atomic(&history_path(state_root), HISTORY_DOMAIN, &payload, 0o600)
}

impl AccountHistoryRuntime {
    pub fn new(
        state_root: PathBuf,
        declaration_path: PathBuf,
        logical_seat: String,
        system_seat: String,
        service_uid: u32,
    ) -> Arc<Self> {
        Arc::new(AccountHistoryRuntime {
            logical_seat,
            system_seat,
            state_root,
            service_uid,
            client: AccountAuthorityClient::new(declaration_path),
            inner: Mutex::new(RuntimeInner {
                projection: None,
                projection_generation: 0,
                last_seat_generation: 0,
                last_view_generation: 0,
                query_count: 0,
            }),
        })
    }

    pub fn for_managed(
        config_path: &Path,
        config: &DeploymentConfig,
        logical_seat: &str,
        system_seat: &str,
    ) -> Arc<Self> {
        let state_root = config_records::state_root_for_config(config_path);
        let declaration_path = config_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/seatloom"))
            .join(crate::account_authority::ACCOUNT_DECLARATION_FILE);
        Self::new(
            state_root,
            declaration_path,
            logical_seat.to_string(),
            system_seat.to_string(),
            config.service_uid,
        )
    }

    fn seat_binding(&self) -> Result<SeatBinding, String> {
        config_records::read_seat_binding(
            &self.state_root,
            &self.logical_seat,
            &self.system_seat,
            self.service_uid,
        )
    }

    fn clear_projection_locked(
        inner: &mut RuntimeInner,
        seat_generation: u32,
        view_generation: u64,
    ) -> ProjectionSnapshot {
        inner.projection_generation = inner.projection_generation.saturating_add(1);
        let record = ProjectionRecord::empty(
            inner.projection_generation,
            seat_generation,
            view_generation,
        );
        let snapshot = record.snapshot();
        inner.projection = Some(record);
        snapshot
    }

    fn keep_previous_locked(
        inner: &mut RuntimeInner,
        seat_generation: u32,
        view_generation: u64,
    ) -> ProjectionSnapshot {
        inner.projection_generation = inner.projection_generation.saturating_add(1);
        let generation = inner.projection_generation;
        let previous = inner.projection.clone();
        let record = match previous {
            Some(previous) => {
                let accounts = previous
                    .accounts
                    .iter()
                    .map(|account| ProjectedAccount {
                        account_ref: account.account_ref.clone(),
                        display_name: account.display_name.clone(),
                        opaque_ref: random_hex(16).unwrap_or_default(),
                    })
                    .collect();
                ProjectionRecord {
                    generation,
                    seat_generation,
                    view_generation,
                    logical_seat_ref: previous.logical_seat_ref,
                    binding_generation: previous.binding_generation,
                    config_generation: previous.config_generation,
                    accounts,
                    single_account_eligible: false,
                }
            }
            None => ProjectionRecord::empty(generation, seat_generation, view_generation),
        };
        let snapshot = record.snapshot();
        inner.projection = Some(record);
        snapshot
    }

    fn snapshot_locked(inner: &RuntimeInner) -> ProjectionSnapshot {
        inner
            .projection
            .as_ref()
            .map(ProjectionRecord::snapshot)
            .unwrap_or_else(|| {
                ProjectionSnapshot::empty(
                    inner.projection_generation,
                    inner.last_seat_generation,
                    inner.last_view_generation,
                )
            })
    }

    /// Query the trusted account-fact endpoint once and commit the resulting
    /// projection atomically. Only projection build/refresh triggers call this.
    pub fn refresh_projection(
        &self,
        seat_generation: u32,
        view_generation: u64,
    ) -> ProjectionSnapshot {
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => {
                return ProjectionSnapshot::empty(0, seat_generation, view_generation);
            }
        };
        inner.last_seat_generation = seat_generation;
        inner.last_view_generation = view_generation;
        let binding = match self.seat_binding() {
            Ok(binding) => binding,
            Err(_) => {
                return Self::clear_projection_locked(&mut inner, seat_generation, view_generation);
            }
        };
        let history = {
            let Ok(_lock) = open_history_lock(&self.state_root) else {
                return Self::clear_projection_locked(&mut inner, seat_generation, view_generation);
            };
            match read_history(&self.state_root) {
                Ok(state) => state
                    .seats
                    .get(&binding.logical_seat_ref)
                    .cloned()
                    .unwrap_or_default(),
                Err(_) => {
                    return Self::clear_projection_locked(
                        &mut inner,
                        seat_generation,
                        view_generation,
                    );
                }
            }
        };
        let account_refs: Vec<String> = history
            .records
            .iter()
            .map(|record| record.account_ref.clone())
            .collect();
        for attempt in 0..2 {
            let authority_generation = match self.client.authority_generation() {
                Ok(generation) => generation,
                Err(err) => {
                    eprintln!("seatloomd: account authority unavailable for the account projection: {err}");
                    inner.query_count = inner.query_count.saturating_add(1);
                    return Self::keep_previous_locked(
                        &mut inner,
                        seat_generation,
                        view_generation,
                    );
                }
            };
            let projection_generation = inner.projection_generation.saturating_add(1);
            let Ok(query_ref) = random_hex(16) else {
                return Self::keep_previous_locked(&mut inner, seat_generation, view_generation);
            };
            let issued_at = monotonic_now_ns();
            let expires_at = issued_at.saturating_add(ELIGIBILITY_WINDOW_NS);
            let params = EligibilityParams {
                logical_seat_ref: binding.logical_seat_ref.clone(),
                binding_generation: binding.binding_generation,
                config_generation: binding.config_generation,
                projection_generation,
                query_ref,
                account_refs: account_refs.clone(),
                issued_at,
                expires_at,
            };
            inner.query_count = inner.query_count.saturating_add(1);
            let response = match self.client.eligibility(params.clone()) {
                Ok(response) => response,
                Err(AuthorityClientError::StaleGeneration(_)) if attempt == 0 => continue,
                Err(err) => {
                    eprintln!("seatloomd: account eligibility query failed: {err}");
                    return Self::keep_previous_locked(
                        &mut inner,
                        seat_generation,
                        view_generation,
                    );
                }
            };
            if matches!(response, FactResponse::StaleGeneration { .. }) && attempt == 0 {
                continue;
            }
            let request = FactRequest::Eligibility {
                authority_generation,
                logical_seat_ref: params.logical_seat_ref.clone(),
                binding_generation: params.binding_generation,
                config_generation: params.config_generation,
                projection_generation: params.projection_generation,
                query_ref: params.query_ref.clone(),
                account_refs: params.account_refs.clone(),
                issued_at: params.issued_at,
                expires_at: params.expires_at,
            };
            let read_at = monotonic_now_ns();
            let validated = match validate_eligibility_response(&request, &response, read_at) {
                Ok(validated) => validated,
                Err(message) => {
                    eprintln!("seatloomd: account eligibility response rejected: {message}");
                    return Self::keep_previous_locked(
                        &mut inner,
                        seat_generation,
                        view_generation,
                    );
                }
            };
            let mut deletes = Vec::new();
            let mut accounts = Vec::new();
            for item in validated {
                match item.outcome {
                    ValidatedOutcome::Eligible(display_name) => {
                        let Ok(opaque_ref) = random_hex(16) else {
                            return Self::keep_previous_locked(
                                &mut inner,
                                seat_generation,
                                view_generation,
                            );
                        };
                        accounts.push(ProjectedAccount {
                            account_ref: item.account_ref,
                            display_name,
                            opaque_ref,
                        });
                    }
                    ValidatedOutcome::Withdraw => {}
                    ValidatedOutcome::Delete => deletes.push(item.account_ref),
                }
            }
            if !deletes.is_empty() {
                let delete_result = (|| -> Result<(), String> {
                    let _lock = open_history_lock(&self.state_root)?;
                    let mut state = read_history(&self.state_root)?;
                    let seat = state
                        .seats
                        .entry(binding.logical_seat_ref.clone())
                        .or_default();
                    seat.records
                        .retain(|record| !deletes.contains(&record.account_ref));
                    write_history(&self.state_root, &state).map_err(|err| err.to_string())?;
                    Ok(())
                })();
                match delete_result {
                    Ok(()) => {}
                    Err(_) => {
                        return Self::keep_previous_locked(
                            &mut inner,
                            seat_generation,
                            view_generation,
                        );
                    }
                }
            }
            let single_account_eligible = accounts.len() == 1;
            let record = ProjectionRecord {
                generation: projection_generation,
                seat_generation,
                view_generation,
                logical_seat_ref: binding.logical_seat_ref.clone(),
                binding_generation: binding.binding_generation,
                config_generation: binding.config_generation,
                accounts,
                single_account_eligible,
            };
            let snapshot = record.snapshot();
            inner.projection_generation = projection_generation;
            inner.projection = Some(record);
            return snapshot;
        }
        Self::keep_previous_locked(&mut inner, seat_generation, view_generation)
    }

    pub fn latest_projection(&self) -> Option<ProjectionSnapshot> {
        self.inner
            .lock()
            .ok()
            .map(|inner| Self::snapshot_locked(&inner))
    }

    pub fn projection_generation(&self) -> u64 {
        self.inner
            .lock()
            .map(|inner| inner.projection_generation)
            .unwrap_or(0)
    }

    pub fn projection_query_count(&self) -> u64 {
        self.inner
            .lock()
            .map(|inner| inner.query_count)
            .unwrap_or(0)
    }

    pub fn validate_selection(
        &self,
        opaque_ref: &str,
        seat_generation: u32,
        view_generation: u64,
    ) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        let Some(projection) = inner.projection.as_ref() else {
            return false;
        };
        projection.seat_generation == seat_generation
            && projection.view_generation == view_generation
            && projection
                .accounts
                .iter()
                .any(|account| account.opaque_ref == opaque_ref)
    }

    /// Allocate the persistent, strictly increasing success event sequence for
    /// one new login challenge. Returns `None` when the trusted binding or the
    /// persistent watermark cannot be verified.
    pub fn allocate_success_seq(&self) -> Option<u64> {
        let _inner = self.inner.lock().ok()?;
        let binding = self.seat_binding().ok()?;
        let _lock = open_history_lock(&self.state_root).ok()?;
        let mut state = read_history(&self.state_root).ok()?;
        let seat = state
            .seats
            .entry(binding.logical_seat_ref.clone())
            .or_default();
        let next = seat.allocated_seq.checked_add(1)?;
        seat.allocated_seq = next;
        write_history(&self.state_root, &state).ok()?;
        Some(next)
    }

    /// Atomically verify `seq > consumed watermark`, write the account record
    /// and advance the watermark. A consumed or mismatched event writes
    /// nothing.
    pub fn record_login_success(&self, seq: u64, account_ref: &str, display_name: &str) -> bool {
        if account_ref.is_empty()
            || account_ref.len() > MAX_ACCOUNT_REF
            || account_ref
                .chars()
                .any(|character| character.is_control() || character.is_whitespace())
            || !valid_display_name(display_name)
        {
            return false;
        }
        let Ok(_inner) = self.inner.lock() else {
            return false;
        };
        let Ok(binding) = self.seat_binding() else {
            return false;
        };
        let Ok(_lock) = open_history_lock(&self.state_root) else {
            return false;
        };
        let Ok(mut state) = read_history(&self.state_root) else {
            return false;
        };
        let seat = state
            .seats
            .entry(binding.logical_seat_ref.clone())
            .or_default();
        if seq <= seat.consumed_watermark || seq != seat.allocated_seq {
            return false;
        }
        match seat
            .records
            .iter_mut()
            .find(|record| record.account_ref == account_ref)
        {
            Some(record) => record.display_name = display_name.to_string(),
            None => seat.records.push(HistoryRecord {
                account_ref: account_ref.to_string(),
                display_name: display_name.to_string(),
            }),
        }
        seat.consumed_watermark = seq;
        write_history(&self.state_root, &state).is_ok()
    }

    /// Verify an opaque account reference carried by a success event against
    /// the issuing authority. Returns the authority-confirmed fact only when
    /// the reference is valid under the exact authority generation; a
    /// self-reported name or forged reference yields `None` and therefore no
    /// history write.
    pub fn verify_login_fact(&self, fact: &LoginAccountFact) -> Option<LoginAccountFact> {
        if fact.account_ref.is_empty() || fact.account_ref.len() > MAX_ACCOUNT_REF {
            return None;
        }
        match self
            .client
            .verify_login_fact(&fact.account_ref, fact.authority_generation)
        {
            Ok(Some((account_ref, display_name, authority_generation)))
                if authority_generation == fact.authority_generation =>
            {
                Some(LoginAccountFact {
                    account_ref,
                    display_name,
                    authority_generation,
                })
            }
            Ok(_) => None,
            Err(err) => {
                eprintln!("seatloomd: account authority login fact verification failed: {err}");
                None
            }
        }
    }

    pub(crate) fn current_binding(&self) -> Result<SeatBinding, String> {
        self.seat_binding()
    }

    #[cfg(test)]
    pub(crate) fn ledger_lookup(&self, request_ref: &str) -> Option<LedgerEntry> {
        let _lock = open_history_lock(&self.state_root).ok()?;
        let state = read_history(&self.state_root).ok()?;
        state.ledger.get(request_ref).cloned()
    }

    /// Trusted management path: the caller must present an unforgeable
    /// authorization context issued by the trusted control plane for an
    /// authenticated administrator session. The authority consumes the
    /// context once, so a same-UID non-admin process cannot clear history.
    pub(crate) fn handle_clear_authorized(
        &self,
        request: ClearHistoryRequest,
        context: Option<&AuthorizationContext>,
    ) -> ClearHistoryReply {
        let Some(context) = context else {
            return ClearHistoryReply::new(ClearHistoryResult::Unauthorized, &request);
        };
        if request.request_ref.is_empty() || request.logical_seat_ref.is_empty() {
            return ClearHistoryReply::new(ClearHistoryResult::Unavailable, &request);
        }
        if context.subject_category != ADMIN_SUBJECT_CATEGORY
            || context.target_operation != CLEAR_HISTORY_OPERATION
            || context.request_ref != request.request_ref
            || context.logical_seat_ref != request.logical_seat_ref
            || context.binding_generation != request.binding_generation
            || context.deadline_ns <= monotonic_now_ns()
        {
            return ClearHistoryReply::new(ClearHistoryResult::Unauthorized, &request);
        }
        match self.client.verify_authorization_context(context) {
            Ok(true) => {}
            Ok(false) | Err(AuthorityClientError::StaleGeneration(_)) => {
                return ClearHistoryReply::new(ClearHistoryResult::Unauthorized, &request);
            }
            Err(err) => {
                eprintln!("seatloomd: account authority clear context verification failed: {err}");
                return ClearHistoryReply::new(ClearHistoryResult::Unavailable, &request);
            }
        }
        self.clear_account_history_verified(&request)
    }

    fn record_terminal_ledger_result(
        &self,
        request: &ClearHistoryRequest,
        result: ClearHistoryResult,
    ) -> bool {
        let Ok(_lock) = open_history_lock(&self.state_root) else {
            return false;
        };
        let Ok(mut state) = read_history(&self.state_root) else {
            return false;
        };
        state.ledger.insert(
            request.request_ref.clone(),
            LedgerEntry {
                request_ref: request.request_ref.clone(),
                logical_seat_ref: request.logical_seat_ref.clone(),
                binding_generation: request.binding_generation,
                result: result.label().to_string(),
            },
        );
        write_history(&self.state_root, &state).is_ok()
    }

    fn clear_account_history_verified(&self, request: &ClearHistoryRequest) -> ClearHistoryReply {
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(_) => return ClearHistoryReply::new(ClearHistoryResult::Unavailable, request),
        };
        {
            let Ok(_lock) = open_history_lock(&self.state_root) else {
                return ClearHistoryReply::new(ClearHistoryResult::Unavailable, request);
            };
            let state = match read_history(&self.state_root) {
                Ok(state) => state,
                Err(_) => return ClearHistoryReply::new(ClearHistoryResult::Unavailable, request),
            };
            if let Some(entry) = state.ledger.get(&request.request_ref) {
                if entry.logical_seat_ref == request.logical_seat_ref
                    && entry.binding_generation == request.binding_generation
                {
                    return ClearHistoryReply::new(
                        ClearHistoryResult::from_stored(&entry.result),
                        request,
                    );
                }
                return ClearHistoryReply::new(ClearHistoryResult::RequestConflict, request);
            }
        }
        let binding = match self.seat_binding() {
            Ok(binding) => binding,
            Err(_) => return ClearHistoryReply::new(ClearHistoryResult::Unavailable, request),
        };
        let target_result = if binding.logical_seat_ref != request.logical_seat_ref {
            Some(ClearHistoryResult::UnknownTarget)
        } else if binding.binding_generation != request.binding_generation {
            Some(ClearHistoryResult::StaleTarget)
        } else {
            None
        };
        if let Some(result) = target_result {
            let _ = self.record_terminal_ledger_result(request, result);
            return ClearHistoryReply::new(result, request);
        }
        let write_result = (|| -> Result<(), ProtectedWriteError> {
            let _lock =
                open_history_lock(&self.state_root).map_err(ProtectedWriteError::BeforeCommit)?;
            let mut state =
                read_history(&self.state_root).map_err(ProtectedWriteError::BeforeCommit)?;
            let seat = state
                .seats
                .entry(binding.logical_seat_ref.clone())
                .or_default();
            seat.records.clear();
            seat.consumed_watermark = seat.allocated_seq;
            state.ledger.insert(
                request.request_ref.clone(),
                LedgerEntry {
                    request_ref: request.request_ref.clone(),
                    logical_seat_ref: request.logical_seat_ref.clone(),
                    binding_generation: request.binding_generation,
                    result: "completed".to_string(),
                },
            );
            write_history(&self.state_root, &state)
        })();
        match write_result {
            Ok(()) => {}
            Err(err) if err.is_after_commit() => {
                return ClearHistoryReply::new(ClearHistoryResult::Indeterminate, request)
            }
            Err(_) => return ClearHistoryReply::new(ClearHistoryResult::Unavailable, request),
        }
        inner.projection_generation = inner.projection_generation.saturating_add(1);
        inner.projection = Some(ProjectionRecord::empty(
            inner.projection_generation,
            inner.last_seat_generation,
            inner.last_view_generation,
        ));
        let seat_generation = inner.last_seat_generation;
        let view_generation = inner.last_view_generation;
        drop(inner);
        let _ = self.refresh_projection(seat_generation, view_generation);
        ClearHistoryReply::new(ClearHistoryResult::Completed, request)
    }

    #[cfg(test)]
    pub(crate) fn issue_test_clear_context(
        &self,
        request: &ClearHistoryRequest,
    ) -> AuthorizationContext {
        let admin_socket = self.client.admin_socket().expect("admin socket");
        crate::account_authority::authorize_clear_account_history(
            &admin_socket,
            &request.request_ref,
            &request.logical_seat_ref,
            request.binding_generation,
        )
        .expect("authorize clear")
    }

    #[cfg(test)]
    pub(crate) fn clear_authorized_for_tests(
        &self,
        request: ClearHistoryRequest,
    ) -> ClearHistoryReply {
        let context = self.issue_test_clear_context(&request);
        self.handle_clear_authorized(request, Some(&context))
    }

    #[cfg(test)]
    pub(crate) fn confirm_login_for_tests(&self, account: &str) -> LoginAccountFact {
        let ticket = self
            .client
            .begin_login(1, account)
            .expect("begin login")
            .expect("login ticket");
        let (account_ref, display_name, authority_generation) = self
            .client
            .confirm_login(1, &ticket)
            .expect("confirm login")
            .expect("confirmed account");
        LoginAccountFact {
            account_ref,
            display_name,
            authority_generation,
        }
    }

    #[cfg(test)]
    pub(crate) fn seat_records_for_tests(&self, logical_seat_ref: &str) -> Vec<HistoryRecord> {
        let _lock = open_history_lock(&self.state_root).expect("lock history");
        let state = read_history(&self.state_root).expect("read history");
        state
            .seats
            .get(logical_seat_ref)
            .map(|seat| seat.records.clone())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn history_state_for_tests(&self) -> (Vec<HistoryRecord>, u64, u64, usize) {
        let _lock = open_history_lock(&self.state_root).expect("lock history");
        let state = read_history(&self.state_root).expect("read history");
        let binding = self.seat_binding().expect("binding");
        let seat = state
            .seats
            .get(&binding.logical_seat_ref)
            .cloned()
            .unwrap_or_default();
        (
            seat.records,
            seat.allocated_seq,
            seat.consumed_watermark,
            state.ledger.len(),
        )
    }

    #[cfg(test)]
    pub(crate) fn write_seed_history(
        &self,
        logical_seat_ref: &str,
        records: Vec<HistoryRecord>,
        allocated_seq: u64,
        consumed_watermark: u64,
    ) {
        let _lock = open_history_lock(&self.state_root).expect("lock history");
        let mut state = read_history(&self.state_root).expect("read history");
        state.seats.insert(
            logical_seat_ref.to_string(),
            SeatHistory {
                records,
                allocated_seq,
                consumed_watermark,
            },
        );
        write_history(&self.state_root, &state).expect("write history");
    }

    #[cfg(test)]
    pub(crate) fn disconnect_authority_for_tests(&self) {
        self.client.invalidate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_authority::{
        admin_request, authorize_clear_account_history, start, test_support, write_declaration,
        AccountAuthorityConfig, AdminRequest, AdminResponse, EligibilityItem, ACCOUNT_ADMIN_SOCKET,
        ACCOUNT_DECLARATION_FILE, ACCOUNT_FACTS_SOCKET,
    };
    use crate::account_store::random_hex;
    use crate::config_records;
    use crate::deployment::DeploymentConfig;
    use nix::unistd::{Gid, Uid};

    struct Harness {
        root: PathBuf,
        state_root: PathBuf,
        admin_socket: PathBuf,
        admin_sessions: Arc<test_support::TestAdminSessions>,
        handle: crate::account_authority::AccountAuthorityHandle,
        history: Arc<AccountHistoryRuntime>,
    }

    fn deployment_config(service_uid: u32) -> DeploymentConfig {
        let value = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
            "anchor_entry": "session-bootstrap",
            "user_session_entry": "/usr/libexec/luwe-session",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": service_uid,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_unix.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
                ]
            },
            "greeter_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
                "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
                "included_policies": [],
                "modules": [
                    {"path": "/usr/lib/security/pam_systemd.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
                ]
            },
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
            "systemd_version_min": 255,
            "logind_version_min": 255,
            "session_start_timeout_ms": 5000,
            "login_accept_timeout_ms": 1500,
            "take_control_timeout_ms": 1000,
            "avatar_authority": "org.freedesktop.Accounts",
            "avatar_formats": ["png"],
            "avatar_max_bytes": 262144,
            "avatar_max_pixels": 512,
            "release_tier": "managed",
            "seats": [{"logical_seat": "left", "system_seat": "seat0", "card": "/dev/dri/card0"}]
        });
        DeploymentConfig::parse(&value.to_string()).expect("deployment config")
    }

    fn start_harness(name: &str) -> Harness {
        let root =
            PathBuf::from("/tmp").join(format!("sl-hist-{name}-{}", random_hex(6).expect("nonce")));
        let runtime = root.join("r");
        fs::create_dir_all(&runtime).expect("runtime");
        let state_root = root.join("state");
        fs::create_dir_all(&state_root).expect("state");
        let uid = Uid::effective().as_raw();
        let gid = Gid::effective().as_raw();
        let config = deployment_config(uid);
        config_records::sync_config_records(&config, "digest-1", &state_root).expect("records");
        let declaration = root.join(ACCOUNT_DECLARATION_FILE);
        let facts_socket = runtime.join(ACCOUNT_FACTS_SOCKET);
        let admin_socket = runtime.join(ACCOUNT_ADMIN_SOCKET);
        write_declaration(
            &declaration,
            &test_support::test_authority_declaration(
                uid,
                facts_socket.clone(),
                admin_socket.clone(),
            ),
        )
        .expect("declaration");
        let admin_sessions = test_support::default_test_admin_sessions();
        let handle = start(AccountAuthorityConfig {
            state_root: state_root.clone(),
            facts_socket,
            admin_socket: admin_socket.clone(),
            service_uid: uid,
            service_gid: gid,
            admin_uid: uid,
            declaration_path: Some(declaration.clone()),
            admin_sessions: admin_sessions.clone(),
        })
        .expect("start authority");
        let history = AccountHistoryRuntime::new(
            state_root.clone(),
            declaration,
            "left".to_string(),
            "seat0".to_string(),
            uid,
        );
        Harness {
            root,
            state_root,
            admin_socket,
            admin_sessions,
            handle,
            history,
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.handle.stop();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn login_and_record(history: &AccountHistoryRuntime, account: &str) -> String {
        let fact = history.confirm_login_for_tests(account);
        let seq = history.allocate_success_seq().expect("allocate");
        assert!(history.record_login_success(seq, &fact.account_ref, &fact.display_name));
        fact.account_ref
    }

    #[test]
    fn success_sequence_watermark_and_projection_are_strict() {
        let harness = start_harness("sequence");
        let history = &harness.history;
        let fact = history.confirm_login_for_tests("alice");
        assert_eq!(history.allocate_success_seq(), Some(1));
        assert!(history.record_login_success(1, &fact.account_ref, &fact.display_name));
        let (records, allocated, watermark, ledger) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!((allocated, watermark, ledger), (1, 1, 0));
        assert!(!history.record_login_success(1, &fact.account_ref, &fact.display_name));
        assert!(!history.record_login_success(5, &fact.account_ref, &fact.display_name));
        assert!(!history.record_login_success(2, "", "alice"));
        assert_eq!(history.allocate_success_seq(), Some(2));
        assert!(!history.record_login_success(1, &fact.account_ref, &fact.display_name));
        assert!(history.record_login_success(2, &fact.account_ref, &fact.display_name));
        let (_, allocated, watermark, _) = history.history_state_for_tests();
        assert_eq!((allocated, watermark), (2, 2));

        let snapshot = history.refresh_projection(7, 3);
        assert_eq!(snapshot.seat_generation, 7);
        assert_eq!(snapshot.view_generation, 3);
        assert_eq!(snapshot.candidates.len(), 1);
        assert_eq!(snapshot.candidates[0].display_name, "alice");
        assert_ne!(snapshot.candidates[0].opaque_ref, fact.account_ref);
        assert!(snapshot.single_account_eligible);
        assert_eq!(history.projection_query_count(), 1);
        let opaque = snapshot.candidates[0].opaque_ref.clone();
        assert!(history.validate_selection(&opaque, 7, 3));
        assert!(!history.validate_selection(&opaque, 7, 2));
        assert!(!history.validate_selection(&fact.account_ref, 7, 3));
        let _ = history.refresh_projection(7, 3);
        assert_eq!(history.projection_query_count(), 2);
    }

    #[test]
    fn revoked_permission_withdraws_projection_but_keeps_history_until_retired() {
        let harness = start_harness("revoke");
        let history = &harness.history;
        login_and_record(history, "alice");
        let first = history.refresh_projection(1, 1);
        assert_eq!(first.candidates.len(), 1);
        assert!(first.single_account_eligible);

        match admin_request(
            &harness.admin_socket,
            &AdminRequest::SetLoginPermission {
                account: "alice".to_string(),
                permitted: false,
            },
        )
        .expect("revoke")
        {
            AdminResponse::Ok { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        let revoked = history.refresh_projection(1, 2);
        assert!(revoked.candidates.is_empty());
        assert!(!revoked.single_account_eligible);
        let (records, _, _, _) = history.history_state_for_tests();
        assert_eq!(records.len(), 1, "revocation retains persistent history");

        match admin_request(
            &harness.admin_socket,
            &AdminRequest::SetLoginPermission {
                account: "alice".to_string(),
                permitted: true,
            },
        )
        .expect("restore")
        {
            AdminResponse::Ok { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        let restored = history.refresh_projection(1, 3);
        assert_eq!(restored.candidates.len(), 1);
        assert!(restored.single_account_eligible);

        match admin_request(
            &harness.admin_socket,
            &AdminRequest::RetireAccount {
                account: "alice".to_string(),
            },
        )
        .expect("retire")
        {
            AdminResponse::Ok { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        let retired = history.refresh_projection(1, 4);
        assert!(retired.candidates.is_empty());
        let (records, _, _, _) = history.history_state_for_tests();
        assert!(
            records.is_empty(),
            "unknown+retired+delete removes persistent history"
        );
    }

    #[test]
    fn one_eligible_account_is_the_single_account_exception_even_with_withdrawn_history() {
        let harness = start_harness("single-withdrawn");
        let history = &harness.history;
        login_and_record(history, "alice");
        login_and_record(history, "bob");
        let both = history.refresh_projection(1, 1);
        assert_eq!(both.candidates.len(), 2);
        assert!(!both.single_account_eligible);

        match admin_request(
            &harness.admin_socket,
            &AdminRequest::SetLoginPermission {
                account: "bob".to_string(),
                permitted: false,
            },
        )
        .expect("revoke")
        {
            AdminResponse::Ok { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        let single = history.refresh_projection(1, 2);
        assert_eq!(single.candidates.len(), 1);
        assert_eq!(single.candidates[0].display_name, "alice");
        assert!(
            single.single_account_eligible,
            "only confirmed permitted accounts belong to the projection"
        );
        let (records, _, _, _) = history.history_state_for_tests();
        assert_eq!(records.len(), 2, "withdrawn accounts retain their history");
    }

    #[test]
    fn clear_is_atomic_idempotent_and_isolated_to_the_target_seat() {
        let harness = start_harness("clear");
        let history = &harness.history;
        let account_ref = login_and_record(history, "alice");
        let binding = history.current_binding().expect("binding");
        history.write_seed_history(
            "other-seat-ref",
            vec![HistoryRecord {
                account_ref: "other-account-ref".to_string(),
                display_name: "carol".to_string(),
            }],
            4,
            4,
        );
        assert_eq!(history.allocate_success_seq(), Some(2));
        let request = ClearHistoryRequest {
            request_ref: "clear-1".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        };
        let reply = history.clear_authorized_for_tests(request.clone());
        assert_eq!(reply.result, ClearHistoryResult::Completed);
        assert_eq!(reply.request_ref, "clear-1");
        assert_eq!(reply.logical_seat_ref, binding.logical_seat_ref);
        assert_eq!(reply.binding_generation, binding.binding_generation);
        let (records, allocated, watermark, ledger) = history.history_state_for_tests();
        assert!(records.is_empty());
        assert_eq!((allocated, watermark, ledger), (2, 2, 1));
        assert_eq!(history.seat_records_for_tests("other-seat-ref").len(), 1);
        assert_eq!(
            history.ledger_lookup("clear-1").expect("ledger").result,
            "completed"
        );
        let projection = history.latest_projection().expect("projection");
        assert!(projection.candidates.is_empty());
        assert!(!projection.single_account_eligible);

        let replay = history.clear_authorized_for_tests(request.clone());
        assert_eq!(replay.result, ClearHistoryResult::Completed);
        let (_, _, _, ledger) = history.history_state_for_tests();
        assert_eq!(ledger, 1, "replay does not add a second ledger entry");

        assert!(!history.record_login_success(1, &account_ref, "alice"));
        assert!(!history.record_login_success(2, &account_ref, "alice"));
        assert_eq!(history.allocate_success_seq(), Some(3));
        assert!(history.record_login_success(3, &account_ref, "alice"));
        let (records, _, watermark, _) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!(watermark, 3);

        let conflict = history.clear_authorized_for_tests(ClearHistoryRequest {
            request_ref: "clear-1".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation + 1,
        });
        assert_eq!(conflict.result, ClearHistoryResult::RequestConflict);
        let unknown = history.clear_authorized_for_tests(ClearHistoryRequest {
            request_ref: "clear-2".to_string(),
            logical_seat_ref: "unknown-seat-ref".to_string(),
            binding_generation: binding.binding_generation,
        });
        assert_eq!(unknown.result, ClearHistoryResult::UnknownTarget);
        assert_eq!(
            history
                .clear_authorized_for_tests(ClearHistoryRequest {
                    request_ref: "clear-2".to_string(),
                    logical_seat_ref: "unknown-seat-ref".to_string(),
                    binding_generation: binding.binding_generation,
                })
                .result,
            ClearHistoryResult::UnknownTarget,
            "replayed unknown target returns the recorded result"
        );
        let stale = history.clear_authorized_for_tests(ClearHistoryRequest {
            request_ref: "clear-3".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation + 1,
        });
        assert_eq!(stale.result, ClearHistoryResult::StaleTarget);
        let (records, _, _, _) = history.history_state_for_tests();
        assert_eq!(records.len(), 1, "failed clears never touch history");
    }

    #[test]
    fn clear_rejects_missing_forged_or_expired_authorization() {
        let harness = start_harness("authorization");
        let history = &harness.history;
        login_and_record(history, "alice");
        let binding = history.current_binding().expect("binding");
        let request = ClearHistoryRequest {
            request_ref: "clear-auth".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        };
        let valid = history.issue_test_clear_context(&request);
        assert_eq!(
            history
                .handle_clear_authorized(request.clone(), None)
                .result,
            ClearHistoryResult::Unauthorized,
            "a same-UID caller without a management context is rejected"
        );
        let mut forged = valid.clone();
        forged.context_ref = "00".repeat(16);
        assert_eq!(
            history
                .handle_clear_authorized(request.clone(), Some(&forged))
                .result,
            ClearHistoryResult::Unauthorized
        );
        let mut wrong_subject = valid.clone();
        wrong_subject.subject_category = "user".to_string();
        assert_eq!(
            history
                .handle_clear_authorized(request.clone(), Some(&wrong_subject))
                .result,
            ClearHistoryResult::Unauthorized
        );
        let mut expired = valid.clone();
        expired.deadline_ns = monotonic_now_ns().saturating_sub(1);
        assert_eq!(
            history
                .handle_clear_authorized(request.clone(), Some(&expired))
                .result,
            ClearHistoryResult::Unauthorized
        );
        let (records, _, _, ledger) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!(ledger, 0);
        assert_eq!(
            history
                .handle_clear_authorized(
                    ClearHistoryRequest {
                        request_ref: String::new(),
                        logical_seat_ref: binding.logical_seat_ref.clone(),
                        binding_generation: binding.binding_generation,
                    },
                    Some(&valid),
                )
                .result,
            ClearHistoryResult::Unavailable
        );
    }

    #[test]
    fn clear_after_admin_generation_advance_refreshes_stale_client_generation() {
        let harness = start_harness("stale-clear-gen");
        let history = &harness.history;
        login_and_record(history, "alice");
        let binding = history.current_binding().expect("binding");
        let cached = history
            .client
            .authority_generation()
            .expect("cached generation");
        match admin_request(
            &harness.admin_socket,
            &AdminRequest::SetLoginPermission {
                account: "alice".to_string(),
                permitted: true,
            },
        )
        .expect("permission update")
        {
            AdminResponse::Ok { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            history
                .client
                .authority_generation()
                .expect("cached generation"),
            cached,
            "the daemon's fact connection still carries the pre-update generation"
        );
        let request = ClearHistoryRequest {
            request_ref: "clear-stale-gen".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        };
        let context = history.issue_test_clear_context(&request);
        assert!(
            context.authorization_generation > cached,
            "the new clear context carries the authority's advanced generation"
        );
        let reply = history.handle_clear_authorized(request.clone(), Some(&context));
        assert_eq!(
            reply.result,
            ClearHistoryResult::Completed,
            "verification refreshes the stale envelope generation once"
        );
        let (records, _, _, ledger) = history.history_state_for_tests();
        assert!(records.is_empty());
        assert_eq!(ledger, 1);
        assert_eq!(
            history
                .ledger_lookup("clear-stale-gen")
                .expect("ledger")
                .result,
            "completed"
        );
    }

    #[test]
    fn stale_context_generation_is_still_rejected_after_envelope_refresh() {
        let harness = start_harness("stale-context-gen");
        let history = &harness.history;
        login_and_record(history, "alice");
        let binding = history.current_binding().expect("binding");
        let request = ClearHistoryRequest {
            request_ref: "clear-stale-context".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        };
        let context = history.issue_test_clear_context(&request);
        match admin_request(
            &harness.admin_socket,
            &AdminRequest::SetLoginPermission {
                account: "alice".to_string(),
                permitted: false,
            },
        )
        .expect("permission revocation")
        {
            AdminResponse::Ok { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
        let reply = history.handle_clear_authorized(request, Some(&context));
        assert_eq!(reply.result, ClearHistoryResult::Unauthorized);
        let (records, _, _, ledger) = history.history_state_for_tests();
        assert_eq!(
            records.len(),
            1,
            "an outdated context must not clear history"
        );
        assert_eq!(ledger, 0);
    }

    #[test]
    fn same_uid_control_client_cannot_clear_without_an_administrator_session() {
        let harness = start_harness("same-uid");
        let history = harness.history.clone();
        login_and_record(&history, "alice");
        let binding = history.current_binding().expect("binding");
        let uid = nix::unistd::Uid::effective().as_raw();
        let control_dir = harness.root.join("control");
        fs::create_dir_all(&control_dir).expect("control dir");
        let daemon = crate::server::start(crate::server::DaemonConfig {
            producer_socket: control_dir.join("producer.sock"),
            control_socket: control_dir.join("control.sock"),
            seat: seatloom_core::SeatConfig {
                seat_id: 1,
                outputs: vec![seatloom_core::OutputConfig::standard("primary", 320, 240)],
            },
            authority_uid: uid,
            trusted_supervisor: None,
        })
        .expect("daemon");
        daemon.set_account_history(history.clone());
        let mut stream = std::os::unix::net::UnixStream::connect(daemon.control_path())
            .expect("control connect");
        crate::control::write_request(
            &mut stream,
            &crate::control::ControlRequest::ClearAccountHistory {
                request_ref: "same-uid-clear".to_string(),
                logical_seat_ref: binding.logical_seat_ref.clone(),
                binding_generation: binding.binding_generation,
                authorization_context: None,
            },
        )
        .expect("write request");
        let response = crate::control::read_response(&mut stream)
            .expect("read response")
            .expect("response");
        match response {
            crate::control::ControlResponse::ClearAccountHistory { result, .. } => {
                assert_eq!(
                    result,
                    ClearHistoryResult::Unauthorized,
                    "a same-UID control client has no administrator session"
                );
            }
            other => panic!("unexpected response {other:?}"),
        }
        let (records, _, _, ledger) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!(ledger, 0);
        daemon.shutdown();
    }

    #[test]
    fn unauthenticated_admin_session_cannot_issue_clear_context() {
        let harness = start_harness("unauthenticated-admin");
        let history = &harness.history;
        login_and_record(history, "alice");
        let binding = history.current_binding().expect("binding");
        harness.admin_sessions.deny_all();
        assert!(
            authorize_clear_account_history(
                &harness.admin_socket,
                "clear-unauth",
                &binding.logical_seat_ref,
                binding.binding_generation,
            )
            .is_err(),
            "a same-UID caller without an authenticated administrator session gets no clear context"
        );
        let reply = history.handle_clear_authorized(
            ClearHistoryRequest {
                request_ref: "clear-unauth".to_string(),
                logical_seat_ref: binding.logical_seat_ref.clone(),
                binding_generation: binding.binding_generation,
            },
            None,
        );
        assert_eq!(reply.result, ClearHistoryResult::Unauthorized);
        let (records, _, _, ledger) = history.history_state_for_tests();
        assert_eq!(records.len(), 1);
        assert_eq!(ledger, 0);
    }

    #[test]
    fn clear_concurrent_with_old_success_event_ends_empty() {
        let harness = start_harness("concurrent");
        let history = &harness.history;
        let fact = history.confirm_login_for_tests("alice");
        let binding = history.current_binding().expect("binding");
        assert_eq!(history.allocate_success_seq(), Some(1));
        let worker_history = history.clone();
        let account_ref = fact.account_ref.clone();
        let worker = std::thread::spawn(move || {
            worker_history.record_login_success(1, &account_ref, "alice")
        });
        let reply = history.clear_authorized_for_tests(ClearHistoryRequest {
            request_ref: "clear-race".to_string(),
            logical_seat_ref: binding.logical_seat_ref.clone(),
            binding_generation: binding.binding_generation,
        });
        assert_eq!(reply.result, ClearHistoryResult::Completed);
        let _ = worker.join().expect("worker");
        let (records, _, watermark, _) = history.history_state_for_tests();
        assert!(
            records.is_empty(),
            "clear and old success end with no records"
        );
        assert_eq!(watermark, 1);
        assert!(!history.record_login_success(1, &fact.account_ref, "alice"));
    }

    #[test]
    fn projection_keeps_previous_candidates_when_authority_is_unavailable() {
        let harness = start_harness("unavailable");
        let history = &harness.history;
        login_and_record(history, "alice");
        let first = history.refresh_projection(2, 1);
        assert_eq!(first.candidates.len(), 1);
        let first_opaque = first.candidates[0].opaque_ref.clone();
        let queries_before = history.projection_query_count();
        harness.handle.stop();
        history.disconnect_authority_for_tests();
        let kept = history.refresh_projection(2, 2);
        assert_eq!(kept.candidates.len(), 1);
        assert_eq!(kept.candidates[0].display_name, "alice");
        assert_ne!(kept.candidates[0].opaque_ref, first_opaque);
        assert!(!kept.single_account_eligible);
        assert!(history.projection_query_count() > queries_before);
        assert!(!history.validate_selection(&first_opaque, 2, 2));
        assert!(history.validate_selection(&kept.candidates[0].opaque_ref, 2, 2));
    }

    #[test]
    fn projection_is_empty_when_the_trusted_binding_is_unavailable() {
        let harness = start_harness("binding");
        let history = &harness.history;
        login_and_record(history, "alice");
        assert_eq!(history.refresh_projection(1, 1).candidates.len(), 1);
        fs::remove_dir_all(harness.state_root.join("config-records")).expect("remove records");
        let cleared = history.refresh_projection(1, 2);
        assert!(cleared.candidates.is_empty());
        assert!(!cleared.single_account_eligible);
    }

    #[test]
    fn eligibility_response_validation_rejects_invalid_batches() {
        let now = 1_000;
        let request = FactRequest::Eligibility {
            authority_generation: 3,
            logical_seat_ref: "seat-ref".to_string(),
            binding_generation: 2,
            config_generation: 5,
            projection_generation: 1,
            query_ref: "query-1".to_string(),
            account_refs: vec!["a".to_string(), "b".to_string()],
            issued_at: now,
            expires_at: now + ELIGIBILITY_WINDOW_NS,
        };
        let valid_response = FactResponse::Eligibility {
            authority_generation: 3,
            logical_seat_ref: "seat-ref".to_string(),
            binding_generation: 2,
            config_generation: 5,
            projection_generation: 1,
            query_ref: "query-1".to_string(),
            issued_at: now,
            expires_at: now + ELIGIBILITY_WINDOW_NS,
            items: vec![
                EligibilityItem {
                    account_ref: "a".to_string(),
                    result: EligibilityKind::Eligible,
                    display_name: Some("alice".to_string()),
                    account_state: AccountState::Active,
                    history_disposition: HistoryDisposition::Retain,
                },
                EligibilityItem {
                    account_ref: "b".to_string(),
                    result: EligibilityKind::Unknown,
                    display_name: None,
                    account_state: AccountState::Absent,
                    history_disposition: HistoryDisposition::Delete,
                },
            ],
        };
        let validated =
            validate_eligibility_response(&request, &valid_response, now + 1).expect("valid batch");
        assert_eq!(validated.len(), 2);
        assert!(matches!(
            validated[0].outcome,
            ValidatedOutcome::Eligible(_)
        ));
        assert!(matches!(validated[1].outcome, ValidatedOutcome::Delete));

        assert!(validate_eligibility_response(
            &request,
            &valid_response,
            now + ELIGIBILITY_WINDOW_NS
        )
        .is_err());
        let mut wrong_echo = valid_response.clone();
        if let FactResponse::Eligibility {
            binding_generation, ..
        } = &mut wrong_echo
        {
            *binding_generation = 9;
        }
        assert!(validate_eligibility_response(&request, &wrong_echo, now + 1).is_err());
        let mut missing_ref = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut missing_ref {
            items.pop();
        }
        assert!(validate_eligibility_response(&request, &missing_ref, now + 1).is_err());
        let mut duplicate_ref = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut duplicate_ref {
            items[1] = items[0].clone();
        }
        assert!(validate_eligibility_response(&request, &duplicate_ref, now + 1).is_err());
        let mut extra_ref = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut extra_ref {
            items.push(EligibilityItem {
                account_ref: "c".to_string(),
                result: EligibilityKind::Unknown,
                display_name: None,
                account_state: AccountState::Absent,
                history_disposition: HistoryDisposition::Delete,
            });
        }
        assert!(validate_eligibility_response(&request, &extra_ref, now + 1).is_err());
        let mut eligible_without_name = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut eligible_without_name {
            items[0].display_name = None;
        }
        assert!(validate_eligibility_response(&request, &eligible_without_name, now + 1).is_err());
        let mut eligible_deletes = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut eligible_deletes {
            items[0].history_disposition = HistoryDisposition::Delete;
        }
        assert!(validate_eligibility_response(&request, &eligible_deletes, now + 1).is_err());
        let mut unknown_active = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut unknown_active {
            items[1].account_state = AccountState::Active;
        }
        assert!(validate_eligibility_response(&request, &unknown_active, now + 1).is_err());
        let mut unknown_retain = valid_response.clone();
        if let FactResponse::Eligibility { items, .. } = &mut unknown_retain {
            items[1].history_disposition = HistoryDisposition::Retain;
        }
        let validated = validate_eligibility_response(&request, &unknown_retain, now + 1)
            .expect("unknown+retain withdraws only");
        assert!(matches!(validated[1].outcome, ValidatedOutcome::Withdraw));
        let mut ineligible_named = valid_response;
        if let FactResponse::Eligibility { items, .. } = &mut ineligible_named {
            items[0] = EligibilityItem {
                account_ref: "a".to_string(),
                result: EligibilityKind::Ineligible,
                display_name: Some("alice".to_string()),
                account_state: AccountState::Active,
                history_disposition: HistoryDisposition::Retain,
            };
        }
        assert!(validate_eligibility_response(&request, &ineligible_named, now + 1).is_err());
    }
}
