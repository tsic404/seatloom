//! Local trusted login authority account-fact endpoint (C-71-A1).
//!
//! The service owns the opaque account references, login permission and the
//! persistent authority generation. M-5 reaches it over a private local
//! `AF_UNIX` `SOCK_SEQPACKET` channel whose peer is bound at connect time by
//! kernel credentials and the protected service identity declaration. The
//! separate admin endpoint is the trusted local management entry used to
//! revoke/restore login permission, retire accounts and rotate the authority
//! generation; it never exposes Seat history or projections.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use nix::sys::socket::{
    accept, bind, connect, getsockopt, listen, setsockopt, socket, sockopt, AddressFamily, Backlog,
    SockFlag, SockType, UnixAddr,
};
use nix::unistd::{chown, getgrouplist, Gid, Group, Uid, User};
use serde::{Deserialize, Serialize};

use crate::account_store::{
    ensure_private_directory, monotonic_now_ns, random_hex, read_protected, sha256_hex,
    write_protected_atomic,
};
use crate::authority::{RecvOutcome, VerifiedSeqPacket};
use crate::control::{read_frame, write_frame};
use crate::logind::{LogindClient, LogindSession};

pub const ACCOUNT_AUTHORITY_SERVICE: &str = "seatloom-account-authority";
pub const ACCOUNT_AUTHORITY_STATE_DOMAIN: &str = "seatloom-account-authority-v1";
pub const ACCOUNT_FACTS_SOCKET: &str = "account-facts.sock";
pub const ACCOUNT_ADMIN_SOCKET: &str = "account-authority-admin.sock";
pub const ACCOUNT_DECLARATION_FILE: &str = "account-authority.json";
pub const ELIGIBILITY_WINDOW_NS: u64 = 5_000_000_000;
pub const CLEAR_HISTORY_OPERATION: &str = "clear_account_history";
pub const ADMIN_SUBJECT_CATEGORY: &str = "local_administrator";
pub const CLEAR_AUTHORIZATION_DEADLINE_NS: u64 = 30_000_000_000;
const LOGIN_TICKET_DEADLINE_NS: u64 = 30_000_000_000;
const MAX_PENDING_LOGINS: usize = 64;
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_DECLARATION_BYTES: usize = 4096;
const MAX_ACCOUNT_NAME: usize = 64;
const MAX_DISPLAY_NAME: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountState {
    Active,
    Absent,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryDisposition {
    Retain,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityKind {
    Eligible,
    Ineligible,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EligibilityItem {
    pub account_ref: String,
    pub result: EligibilityKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub account_state: AccountState,
    pub history_disposition: HistoryDisposition,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum FactRequest {
    Describe,
    /// Open one login attempt on the trusted login authority. The authority
    /// records the pending attempt in memory and returns an opaque single-use
    /// ticket bound to it; no account identity is created here.
    BeginLogin {
        authority_generation: u64,
        attempt_id: u64,
        account: String,
    },
    /// Consume the authority-issued ticket only after the supervised PAM
    /// instance reported authentication success for the bound attempt. The
    /// request never carries an account name, so a same-UID caller cannot
    /// self-report an identity; the account is the one bound at begin time.
    ConfirmLogin {
        authority_generation: u64,
        attempt_id: u64,
        login_ticket: String,
    },
    /// Drop a pending login ticket when the attempt failed or was abandoned.
    CancelLogin {
        authority_generation: u64,
        login_ticket: String,
    },
    /// Verify an opaque account reference carried by a success event against
    /// the issuing authority. Never resolves by display name.
    VerifyLoginFact {
        authority_generation: u64,
        account_ref: String,
    },
    /// One-shot verification of an unforgeable authorization context issued
    /// by the trusted management control plane for a live admin session.
    VerifyAuthorizationContext {
        authority_generation: u64,
        context: AuthorizationContext,
    },
    Eligibility {
        authority_generation: u64,
        logical_seat_ref: String,
        binding_generation: u64,
        config_generation: u64,
        projection_generation: u64,
        query_ref: String,
        account_refs: Vec<String>,
        issued_at: u64,
        expires_at: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum FactResponse {
    Authority {
        authority_generation: u64,
    },
    LoginTicket {
        authority_generation: u64,
        login_ticket: String,
    },
    Ok {
        authority_generation: u64,
    },
    LoginAccount {
        authority_generation: u64,
        account_ref: String,
        display_name: String,
    },
    LoginDenied {
        authority_generation: u64,
    },
    StaleGeneration {
        authority_generation: u64,
    },
    AuthorizationValid {
        authority_generation: u64,
    },
    AuthorizationInvalid {
        authority_generation: u64,
    },
    Eligibility {
        authority_generation: u64,
        logical_seat_ref: String,
        binding_generation: u64,
        config_generation: u64,
        projection_generation: u64,
        query_ref: String,
        issued_at: u64,
        expires_at: u64,
        items: Vec<EligibilityItem>,
    },
    ProtocolError {
        message: String,
    },
    Unavailable {
        message: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminRequest {
    ShowAccount {
        account: String,
    },
    SetLoginPermission {
        account: String,
        permitted: bool,
    },
    RetireAccount {
        account: String,
    },
    DeleteAccountRecord {
        account: String,
    },
    RotateAuthorityGeneration,
    /// Open one authenticated administrator session bound to the peer
    /// process that reached the root-only admin endpoint.
    OpenAdminSession,
    /// Issue one one-shot authorization context bound to the live session,
    /// its authenticated principal, the target seat and a monotonic deadline.
    AuthorizeClearAccountHistory {
        session_ref: String,
        request_ref: String,
        logical_seat_ref: String,
        binding_generation: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminResponse {
    Account {
        account: String,
        account_ref: String,
        display_name: String,
        login_permitted: bool,
        account_state: AccountState,
        authority_generation: u64,
    },
    Ok {
        authority_generation: u64,
    },
    AdminSession {
        session_ref: String,
        authorization_generation: u64,
        deadline_ns: u64,
    },
    AuthorizationContext {
        context: AuthorizationContext,
    },
    Err {
        message: String,
    },
}

/// Unforgeable context issued by the trusted local management control plane
/// only after it authenticated the current administrator session. Its random
/// session and context references live server-side, so a same-UID non-admin
/// process cannot construct a valid one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationContext {
    pub subject_category: String,
    pub authorization_generation: u64,
    pub target_operation: String,
    pub logical_seat_ref: String,
    pub binding_generation: u64,
    pub request_ref: String,
    pub session_ref: String,
    pub principal_uid: u32,
    pub principal_pid: u32,
    pub principal_start_time: Option<u64>,
    pub deadline_ns: u64,
    pub context_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityDeclaration {
    pub service: String,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<PathBuf>,
    /// Service UID and executable of the trusted login authority allowed to
    /// open the account-fact channel. Kernel peer credentials must match both.
    pub login_authority_uid: u32,
    pub login_authority_executable: PathBuf,
    pub facts_socket: PathBuf,
    pub admin_socket: PathBuf,
}

pub fn load_declaration(path: &Path) -> Result<AuthorityDeclaration, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|err| format!("account authority declaration: {err}"))?;
    if !metadata.is_file() {
        return Err("account authority declaration is not a regular file".to_string());
    }
    if metadata.uid() != 0 && metadata.uid() != Uid::effective().as_raw() {
        return Err("account authority declaration owner is not trusted".to_string());
    }
    if metadata.mode() & 0o022 != 0 {
        return Err("account authority declaration is writable by group or other".to_string());
    }
    if metadata.len() as usize > MAX_DECLARATION_BYTES {
        return Err("account authority declaration is too large".to_string());
    }
    let body = fs::read(path).map_err(|err| format!("account authority declaration: {err}"))?;
    let declaration: AuthorityDeclaration = serde_json::from_slice(&body)
        .map_err(|err| format!("account authority declaration: {err}"))?;
    if declaration.service != ACCOUNT_AUTHORITY_SERVICE {
        return Err("account authority declaration names another service".to_string());
    }
    if !declaration.facts_socket.is_absolute()
        || !declaration.admin_socket.is_absolute()
        || !declaration.login_authority_executable.is_absolute()
        || declaration
            .executable
            .as_ref()
            .is_some_and(|executable| !executable.is_absolute())
    {
        return Err("account authority declaration paths must be absolute".to_string());
    }
    Ok(declaration)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthorityAccount {
    account_ref: String,
    display_name: String,
    login_permitted: bool,
    state: AccountState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthorityState {
    version: u32,
    authority_generation: u64,
    impl_identity: String,
    accounts: BTreeMap<String, AuthorityAccount>,
}

impl AuthorityState {
    fn new(impl_identity: String) -> Self {
        AuthorityState {
            version: 1,
            authority_generation: 1,
            impl_identity,
            accounts: BTreeMap::new(),
        }
    }

    fn account_by_ref(&self, account_ref: &str) -> Option<&AuthorityAccount> {
        self.accounts
            .values()
            .find(|account| account.account_ref == account_ref)
    }

    fn next_account_ref(&self) -> Result<String, String> {
        loop {
            let candidate = random_hex(16)?;
            if self.account_by_ref(&candidate).is_none() {
                return Ok(candidate);
            }
        }
    }
}

fn valid_account_name(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= MAX_ACCOUNT_NAME
        && !account
            .chars()
            .any(|character| character.is_control() || character == '/')
}

fn valid_display_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed.len() <= MAX_DISPLAY_NAME
        && !trimmed.chars().any(char::is_control)
}

#[derive(Clone, Copy)]
pub struct AdminPeer {
    pub uid: u32,
    pub pid: u32,
}

/// Verifies that an administrator-socket peer is the acting principal of an
/// authenticated local administrator session. Kernel credentials alone cannot
/// tell an administrator's session apart from any other process of the same
/// UID, so the trusted local authentication service decides.
pub trait AdminSessionAuthenticator: Send + Sync {
    fn authenticate(&self, peer: AdminPeer) -> Result<(), String>;
}

pub struct LogindAdminAuthenticator {
    admin_uid: u32,
    call_timeout: Duration,
}

impl LogindAdminAuthenticator {
    pub fn new(admin_uid: u32) -> Self {
        LogindAdminAuthenticator {
            admin_uid,
            call_timeout: Duration::from_secs(2),
        }
    }
}

impl AdminSessionAuthenticator for LogindAdminAuthenticator {
    fn authenticate(&self, peer: AdminPeer) -> Result<(), String> {
        if peer.uid != self.admin_uid {
            return Err("administrator session peer UID is not authorized".to_string());
        }
        if peer.pid == 0 {
            return Err("administrator session peer process is unknown".to_string());
        }
        let client = LogindClient::connect_system(self.call_timeout)
            .map_err(|err| format!("administrator session verification is unavailable: {err}"))?;
        let owner = client
            .current_owner()
            .map_err(|err| format!("administrator session verification failed: {err}"))?
            .ok_or_else(|| "login1 service has no owner".to_string())?;
        let session_path = client
            .get_session_by_pid(&owner, peer.pid)
            .map_err(|err| format!("administrator session is not authenticated: {err}"))?;
        let session = client
            .session_props(&owner, &session_path)
            .map_err(|err| format!("administrator session properties are unavailable: {err}"))?;
        let session_user_is_admin = session_user_is_administrator(session.uid);
        if logind_session_authorizes_clear(&session, self.admin_uid, session_user_is_admin) {
            Ok(())
        } else {
            Err("administrator session is not an active local administrator login".to_string())
        }
    }
}

fn logind_session_authorizes_clear(
    session: &LogindSession,
    admin_uid: u32,
    session_user_is_admin: bool,
) -> bool {
    session.active
        && session.state == "active"
        && session.class == "user"
        && (session.uid == admin_uid || session_user_is_admin)
}

fn session_user_is_administrator(uid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) else {
        return false;
    };
    let Ok(name) = CString::new(user.name.clone()) else {
        return false;
    };
    let Ok(groups) = getgrouplist(&name, user.gid) else {
        return false;
    };
    groups.into_iter().any(|group| {
        Group::from_gid(group)
            .ok()
            .flatten()
            .map(|entry| matches!(entry.name.as_str(), "wheel" | "sudo" | "admin"))
            .unwrap_or(false)
    })
}

#[derive(Clone, Copy)]
pub struct FactPeer {
    pub uid: u32,
    pub pid: u32,
    pub start_time: u64,
}

#[derive(Clone)]
struct PendingLogin {
    account: String,
    attempt_id: u64,
    principal_uid: u32,
    principal_pid: u32,
    principal_start_time: u64,
    deadline_ns: u64,
}

struct AdminSession {
    principal_uid: u32,
    principal_pid: u32,
    principal_start_time: u64,
    authorization_generation: u64,
    deadline_ns: u64,
    issued: BTreeMap<String, AuthorizationContext>,
}

struct AuthorityStore {
    path: PathBuf,
    state: AuthorityState,
    admin_sessions: BTreeMap<String, AdminSession>,
    pending_logins: BTreeMap<String, PendingLogin>,
}

impl AuthorityStore {
    fn open(path: PathBuf, impl_identity: String) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            ensure_private_directory(parent, 0o700)?;
            let metadata = fs::symlink_metadata(parent).map_err(|err| err.to_string())?;
            if metadata.mode() & 0o077 != 0 {
                return Err(
                    "account authority state directory permissions are too open".to_string()
                );
            }
        }
        let expected_owner = Uid::effective().as_raw();
        let existing = read_protected(
            &path,
            ACCOUNT_AUTHORITY_STATE_DOMAIN,
            Some(expected_owner),
            true,
        )?;
        let state = match existing {
            Some(payload) => {
                let mut state: AuthorityState = serde_json::from_slice(&payload)
                    .map_err(|err| format!("account authority state: {err}"))?;
                if state.version != 1 {
                    return Err("account authority state version is not supported".to_string());
                }
                if state.impl_identity != impl_identity {
                    state.authority_generation = state.authority_generation.saturating_add(1);
                    state.impl_identity = impl_identity;
                }
                state
            }
            None => AuthorityState::new(impl_identity),
        };
        let store = AuthorityStore {
            path,
            state,
            admin_sessions: BTreeMap::new(),
            pending_logins: BTreeMap::new(),
        };
        store.save()?;
        Ok(store)
    }

    fn save(&self) -> Result<(), String> {
        let payload = serde_json::to_vec(&self.state).map_err(|err| err.to_string())?;
        write_protected_atomic(&self.path, ACCOUNT_AUTHORITY_STATE_DOMAIN, &payload, 0o600)
            .map_err(|err| err.to_string())?;
        fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))
            .map_err(|err| err.to_string())?;
        Ok(())
    }

    fn handle_fact(&mut self, request: FactRequest, peer: FactPeer) -> FactResponse {
        match request {
            FactRequest::Describe => FactResponse::Authority {
                authority_generation: self.state.authority_generation,
            },
            FactRequest::BeginLogin {
                authority_generation,
                attempt_id,
                account,
            } => {
                if authority_generation != self.state.authority_generation {
                    return FactResponse::StaleGeneration {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if !valid_account_name(&account) {
                    return FactResponse::ProtocolError {
                        message: "account name is invalid".to_string(),
                    };
                }
                if !valid_display_name(&account) {
                    return FactResponse::ProtocolError {
                        message: "account display name is invalid".to_string(),
                    };
                }
                if let Some(existing) = self.state.accounts.get(&account).cloned() {
                    if existing.state != AccountState::Active || !existing.login_permitted {
                        return FactResponse::LoginDenied {
                            authority_generation: self.state.authority_generation,
                        };
                    }
                }
                let now = monotonic_now_ns();
                self.pending_logins
                    .retain(|_, pending| pending.deadline_ns > now);
                if self.pending_logins.len() >= MAX_PENDING_LOGINS {
                    return FactResponse::Unavailable {
                        message: "too many pending login attempts".to_string(),
                    };
                }
                let login_ticket = match random_hex(32) {
                    Ok(ticket) => ticket,
                    Err(message) => return FactResponse::Unavailable { message },
                };
                self.pending_logins.insert(
                    login_ticket.clone(),
                    PendingLogin {
                        account,
                        attempt_id,
                        principal_uid: peer.uid,
                        principal_pid: peer.pid,
                        principal_start_time: peer.start_time,
                        deadline_ns: now.saturating_add(LOGIN_TICKET_DEADLINE_NS),
                    },
                );
                FactResponse::LoginTicket {
                    authority_generation: self.state.authority_generation,
                    login_ticket,
                }
            }
            FactRequest::ConfirmLogin {
                authority_generation,
                attempt_id,
                login_ticket,
            } => {
                if authority_generation != self.state.authority_generation {
                    return FactResponse::StaleGeneration {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if login_ticket.is_empty() {
                    return FactResponse::ProtocolError {
                        message: "login ticket is empty".to_string(),
                    };
                }
                let now = monotonic_now_ns();
                let Some(pending) = self.pending_logins.get(&login_ticket).cloned() else {
                    return FactResponse::LoginDenied {
                        authority_generation: self.state.authority_generation,
                    };
                };
                if pending.deadline_ns <= now {
                    self.pending_logins.remove(&login_ticket);
                    return FactResponse::LoginDenied {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if pending.attempt_id != attempt_id
                    || pending.principal_uid != peer.uid
                    || pending.principal_pid != peer.pid
                    || pending.principal_start_time != peer.start_time
                {
                    return FactResponse::LoginDenied {
                        authority_generation: self.state.authority_generation,
                    };
                }
                self.pending_logins.remove(&login_ticket);
                let account = pending.account;
                if let Some(existing) = self.state.accounts.get(&account).cloned() {
                    if existing.state == AccountState::Active && existing.login_permitted {
                        return FactResponse::LoginAccount {
                            authority_generation: self.state.authority_generation,
                            account_ref: existing.account_ref,
                            display_name: existing.display_name,
                        };
                    }
                    return FactResponse::LoginDenied {
                        authority_generation: self.state.authority_generation,
                    };
                }
                let account_ref = match self.state.next_account_ref() {
                    Ok(account_ref) => account_ref,
                    Err(message) => return FactResponse::Unavailable { message },
                };
                let record = AuthorityAccount {
                    account_ref: account_ref.clone(),
                    display_name: account.clone(),
                    login_permitted: true,
                    state: AccountState::Active,
                };
                self.state.accounts.insert(account.clone(), record);
                if let Err(message) = self.save() {
                    self.state.accounts.remove(&account);
                    return FactResponse::Unavailable { message };
                }
                FactResponse::LoginAccount {
                    authority_generation: self.state.authority_generation,
                    account_ref,
                    display_name: account,
                }
            }
            FactRequest::CancelLogin {
                authority_generation,
                login_ticket,
            } => {
                if authority_generation != self.state.authority_generation {
                    return FactResponse::StaleGeneration {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if self
                    .pending_logins
                    .get(&login_ticket)
                    .map(|pending| {
                        pending.principal_uid == peer.uid
                            && pending.principal_pid == peer.pid
                            && pending.principal_start_time == peer.start_time
                    })
                    .unwrap_or(false)
                {
                    self.pending_logins.remove(&login_ticket);
                }
                FactResponse::Ok {
                    authority_generation: self.state.authority_generation,
                }
            }
            FactRequest::VerifyLoginFact {
                authority_generation,
                account_ref,
            } => {
                if authority_generation != self.state.authority_generation {
                    return FactResponse::StaleGeneration {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if account_ref.is_empty() {
                    return FactResponse::ProtocolError {
                        message: "account reference is empty".to_string(),
                    };
                }
                match self.state.account_by_ref(&account_ref) {
                    Some(account)
                        if account.state == AccountState::Active && account.login_permitted =>
                    {
                        FactResponse::LoginAccount {
                            authority_generation: self.state.authority_generation,
                            account_ref: account.account_ref.clone(),
                            display_name: account.display_name.clone(),
                        }
                    }
                    _ => FactResponse::LoginDenied {
                        authority_generation: self.state.authority_generation,
                    },
                }
            }
            FactRequest::VerifyAuthorizationContext {
                authority_generation,
                context,
            } => {
                if authority_generation != self.state.authority_generation {
                    return FactResponse::StaleGeneration {
                        authority_generation: self.state.authority_generation,
                    };
                }
                let now = crate::account_store::monotonic_now_ns();
                let valid = self.authorization_context_is_valid(&context, now);
                if !valid {
                    return FactResponse::AuthorizationInvalid {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if let Some(session) = self.admin_sessions.get_mut(&context.session_ref) {
                    session.issued.remove(&context.context_ref);
                }
                FactResponse::AuthorizationValid {
                    authority_generation: self.state.authority_generation,
                }
            }
            FactRequest::Eligibility {
                authority_generation,
                logical_seat_ref,
                binding_generation,
                config_generation,
                projection_generation,
                query_ref,
                account_refs,
                issued_at,
                expires_at,
            } => {
                if authority_generation != self.state.authority_generation {
                    return FactResponse::StaleGeneration {
                        authority_generation: self.state.authority_generation,
                    };
                }
                if logical_seat_ref.is_empty() || query_ref.is_empty() {
                    return FactResponse::ProtocolError {
                        message: "query binding is incomplete".to_string(),
                    };
                }
                if binding_generation == 0 || config_generation == 0 || projection_generation == 0 {
                    return FactResponse::ProtocolError {
                        message: "generations are required".to_string(),
                    };
                }
                if expires_at != issued_at.saturating_add(ELIGIBILITY_WINDOW_NS) {
                    return FactResponse::ProtocolError {
                        message: "eligibility window is not fixed at five seconds".to_string(),
                    };
                }
                let now = crate::account_store::monotonic_now_ns();
                if now >= expires_at {
                    return FactResponse::ProtocolError {
                        message: "eligibility query arrived after its expiry".to_string(),
                    };
                }
                let mut seen = BTreeSet::new();
                for account_ref in &account_refs {
                    if account_ref.is_empty() || !seen.insert(account_ref.clone()) {
                        return FactResponse::ProtocolError {
                            message: "account references must be unique and non-empty".to_string(),
                        };
                    }
                }
                let mut items = Vec::with_capacity(account_refs.len());
                for account_ref in &account_refs {
                    let item = match self.state.account_by_ref(account_ref) {
                        Some(account)
                            if account.state == AccountState::Active && account.login_permitted =>
                        {
                            EligibilityItem {
                                account_ref: account_ref.clone(),
                                result: EligibilityKind::Eligible,
                                display_name: Some(account.display_name.clone()),
                                account_state: AccountState::Active,
                                history_disposition: HistoryDisposition::Retain,
                            }
                        }
                        Some(account) if account.state == AccountState::Active => EligibilityItem {
                            account_ref: account_ref.clone(),
                            result: EligibilityKind::Ineligible,
                            display_name: None,
                            account_state: AccountState::Active,
                            history_disposition: HistoryDisposition::Retain,
                        },
                        Some(account) => EligibilityItem {
                            account_ref: account_ref.clone(),
                            result: EligibilityKind::Unknown,
                            display_name: None,
                            account_state: account.state,
                            history_disposition: HistoryDisposition::Delete,
                        },
                        None => EligibilityItem {
                            account_ref: account_ref.clone(),
                            result: EligibilityKind::Unknown,
                            display_name: None,
                            account_state: AccountState::Absent,
                            history_disposition: HistoryDisposition::Delete,
                        },
                    };
                    items.push(item);
                }
                FactResponse::Eligibility {
                    authority_generation: self.state.authority_generation,
                    logical_seat_ref,
                    binding_generation,
                    config_generation,
                    projection_generation,
                    query_ref,
                    issued_at,
                    expires_at,
                    items,
                }
            }
        }
    }

    fn authorization_context_is_valid(&self, context: &AuthorizationContext, now: u64) -> bool {
        if context.subject_category != ADMIN_SUBJECT_CATEGORY
            || context.target_operation != CLEAR_HISTORY_OPERATION
            || context.authorization_generation != self.state.authority_generation
            || context.deadline_ns <= now
        {
            return false;
        }
        let Some(session) = self.admin_sessions.get(&context.session_ref) else {
            return false;
        };
        if session.authorization_generation != self.state.authority_generation
            || session.principal_uid != context.principal_uid
            || session.principal_pid != context.principal_pid
            || context.principal_start_time != Some(session.principal_start_time)
            || crate::proc::process_start_time(session.principal_pid)
                != Some(session.principal_start_time)
            || context.deadline_ns > session.deadline_ns
        {
            return false;
        }
        session.issued.get(&context.context_ref) == Some(context)
    }

    fn handle_admin(&mut self, request: AdminRequest, peer: AdminPeer) -> AdminResponse {
        match request {
            AdminRequest::ShowAccount { account } => match self.state.accounts.get(&account) {
                Some(record) => AdminResponse::Account {
                    account,
                    account_ref: record.account_ref.clone(),
                    display_name: record.display_name.clone(),
                    login_permitted: record.login_permitted,
                    account_state: record.state,
                    authority_generation: self.state.authority_generation,
                },
                None => AdminResponse::Err {
                    message: "unknown account".to_string(),
                },
            },
            AdminRequest::SetLoginPermission { account, permitted } => {
                let Some(record) = self.state.accounts.get_mut(&account) else {
                    return AdminResponse::Err {
                        message: "unknown account".to_string(),
                    };
                };
                if record.state != AccountState::Active {
                    return AdminResponse::Err {
                        message: "account is not active".to_string(),
                    };
                }
                record.login_permitted = permitted;
                self.bump_and_save()
            }
            AdminRequest::RetireAccount { account } => {
                let Some(record) = self.state.accounts.get_mut(&account) else {
                    return AdminResponse::Err {
                        message: "unknown account".to_string(),
                    };
                };
                record.state = AccountState::Retired;
                record.login_permitted = false;
                self.bump_and_save()
            }
            AdminRequest::DeleteAccountRecord { account } => {
                if self.state.accounts.remove(&account).is_none() {
                    return AdminResponse::Err {
                        message: "unknown account".to_string(),
                    };
                }
                self.bump_and_save()
            }
            AdminRequest::RotateAuthorityGeneration => self.bump_and_save(),
            AdminRequest::OpenAdminSession => {
                let now = crate::account_store::monotonic_now_ns();
                self.admin_sessions
                    .retain(|_, session| session.deadline_ns > now);
                let Some(principal_start_time) = crate::proc::process_start_time(peer.pid) else {
                    return AdminResponse::Err {
                        message: "administrator process identity is unavailable".to_string(),
                    };
                };
                let session_ref = match random_hex(16) {
                    Ok(session_ref) => session_ref,
                    Err(message) => return AdminResponse::Err { message },
                };
                let deadline_ns = now.saturating_add(CLEAR_AUTHORIZATION_DEADLINE_NS);
                let authorization_generation = self.state.authority_generation;
                self.admin_sessions.insert(
                    session_ref.clone(),
                    AdminSession {
                        principal_uid: peer.uid,
                        principal_pid: peer.pid,
                        principal_start_time,
                        authorization_generation,
                        deadline_ns,
                        issued: BTreeMap::new(),
                    },
                );
                AdminResponse::AdminSession {
                    session_ref,
                    authorization_generation,
                    deadline_ns,
                }
            }
            AdminRequest::AuthorizeClearAccountHistory {
                session_ref,
                request_ref,
                logical_seat_ref,
                binding_generation,
            } => {
                if session_ref.is_empty()
                    || request_ref.is_empty()
                    || logical_seat_ref.is_empty()
                    || binding_generation == 0
                {
                    return AdminResponse::Err {
                        message: "clear authorization binding is incomplete".to_string(),
                    };
                }
                let now = crate::account_store::monotonic_now_ns();
                let current_generation = self.state.authority_generation;
                let Some(session) = self.admin_sessions.get_mut(&session_ref) else {
                    return AdminResponse::Err {
                        message: "administrator session is not active".to_string(),
                    };
                };
                if session.principal_uid != peer.uid
                    || session.principal_pid != peer.pid
                    || crate::proc::process_start_time(peer.pid)
                        != Some(session.principal_start_time)
                    || session.authorization_generation != current_generation
                    || session.deadline_ns <= now
                {
                    return AdminResponse::Err {
                        message: "administrator session is no longer current".to_string(),
                    };
                }
                let context_ref = match random_hex(16) {
                    Ok(context_ref) => context_ref,
                    Err(message) => return AdminResponse::Err { message },
                };
                let context = AuthorizationContext {
                    subject_category: ADMIN_SUBJECT_CATEGORY.to_string(),
                    authorization_generation: current_generation,
                    target_operation: CLEAR_HISTORY_OPERATION.to_string(),
                    logical_seat_ref,
                    binding_generation,
                    request_ref,
                    session_ref,
                    principal_uid: session.principal_uid,
                    principal_pid: session.principal_pid,
                    principal_start_time: Some(session.principal_start_time),
                    deadline_ns: session.deadline_ns,
                    context_ref: context_ref.clone(),
                };
                session.issued.insert(context_ref, context.clone());
                AdminResponse::AuthorizationContext { context }
            }
        }
    }

    fn bump_and_save(&mut self) -> AdminResponse {
        self.state.authority_generation = self.state.authority_generation.saturating_add(1);
        match self.save() {
            Ok(()) => AdminResponse::Ok {
                authority_generation: self.state.authority_generation,
            },
            Err(message) => AdminResponse::Err { message },
        }
    }
}

#[derive(Clone)]
pub struct AccountAuthorityConfig {
    pub state_root: PathBuf,
    pub facts_socket: PathBuf,
    pub admin_socket: PathBuf,
    pub service_uid: u32,
    pub service_gid: u32,
    pub admin_uid: u32,
    pub declaration_path: Option<PathBuf>,
    pub admin_sessions: Arc<dyn AdminSessionAuthenticator>,
}

impl fmt::Debug for AccountAuthorityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountAuthorityConfig")
            .field("state_root", &self.state_root)
            .field("facts_socket", &self.facts_socket)
            .field("admin_socket", &self.admin_socket)
            .field("service_uid", &self.service_uid)
            .field("service_gid", &self.service_gid)
            .field("admin_uid", &self.admin_uid)
            .field("declaration_path", &self.declaration_path)
            .finish()
    }
}

impl AccountAuthorityConfig {
    pub fn for_deployment(
        config_path: &Path,
        config: &crate::deployment::DeploymentConfig,
        state_root: &Path,
    ) -> Self {
        let runtime_dir = config
            .channel_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/run/seatloom/runtime"));
        let service_gid = nix::unistd::User::from_uid(Uid::from_raw(config.service_uid))
            .ok()
            .flatten()
            .map(|user| user.gid.as_raw())
            .unwrap_or(config.service_uid);
        AccountAuthorityConfig {
            state_root: state_root.to_path_buf(),
            facts_socket: runtime_dir.join(ACCOUNT_FACTS_SOCKET),
            admin_socket: runtime_dir.join(ACCOUNT_ADMIN_SOCKET),
            service_uid: config.service_uid,
            service_gid,
            admin_uid: 0,
            declaration_path: Some(
                config_path
                    .parent()
                    .unwrap_or_else(|| Path::new("/etc/seatloom"))
                    .join(ACCOUNT_DECLARATION_FILE),
            ),
            admin_sessions: Arc::new(LogindAdminAuthenticator::new(0)),
        }
    }
}

pub struct AccountAuthorityHandle {
    pub facts_socket: PathBuf,
    pub admin_socket: PathBuf,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl AccountAuthorityHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut threads) = self.threads.lock() {
            for thread in threads.drain(..) {
                let _ = thread.join();
            }
        }
        let _ = fs::remove_file(&self.facts_socket);
        let _ = fs::remove_file(&self.admin_socket);
    }

    pub fn wait(&self) {
        loop {
            thread::park();
        }
    }
}

impl Drop for AccountAuthorityHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn start(config: AccountAuthorityConfig) -> Result<AccountAuthorityHandle, String> {
    let state_dir = config.state_root.join("account-authority");
    ensure_private_directory(&state_dir, 0o700)?;
    let declaration_path = config
        .declaration_path
        .as_deref()
        .ok_or_else(|| "account authority declaration path is missing".to_string())?;
    let declaration = load_declaration(declaration_path)?;
    let declaration_digest = fs::read(declaration_path)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|err| format!("account authority declaration: {err}"))?;
    let identity = serde_json::to_string(&crate::package::identity_json())
        .unwrap_or_else(|_| "seatloom-account-authority".to_string());
    let impl_identity = format!("{identity}:{declaration_digest}");
    let store = Arc::new(Mutex::new(AuthorityStore::open(
        state_dir.join("state.json"),
        impl_identity,
    )?));
    if let Some(parent) = config.facts_socket.parent() {
        if !parent.is_dir() {
            return Err(format!(
                "account facts socket directory {} is missing",
                parent.display()
            ));
        }
    }
    let facts_fd = bind_facts_socket(&config)?;
    let admin_listener = bind_admin_socket(&config)?;
    let stop = Arc::new(AtomicBool::new(false));
    let facts_store = store.clone();
    let facts_stop = stop.clone();
    let facts_thread = thread::Builder::new()
        .name("seatloom-account-facts".to_string())
        .spawn(move || serve_facts(facts_fd, facts_store, facts_stop, declaration))
        .map_err(|err| err.to_string())?;
    let admin_store = store;
    let admin_stop = stop.clone();
    let admin_config = config.clone();
    let admin_thread = thread::Builder::new()
        .name("seatloom-account-admin".to_string())
        .spawn(move || serve_admin(admin_listener, admin_store, admin_stop, admin_config))
        .map_err(|err| err.to_string())?;
    Ok(AccountAuthorityHandle {
        facts_socket: config.facts_socket,
        admin_socket: config.admin_socket,
        stop,
        threads: Mutex::new(vec![facts_thread, admin_thread]),
    })
}

fn bind_facts_socket(config: &AccountAuthorityConfig) -> Result<OwnedFd, String> {
    let _ = fs::remove_file(&config.facts_socket);
    let fd = socket(
        AddressFamily::Unix,
        SockType::SeqPacket,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(|err| err.to_string())?;
    let address = UnixAddr::new(&config.facts_socket).map_err(|err| err.to_string())?;
    bind(fd.as_raw_fd(), &address).map_err(|err| err.to_string())?;
    listen(&fd, Backlog::new(16).map_err(|err| err.to_string())?).map_err(|err| err.to_string())?;
    // Accepted connections inherit SO_PASSCRED so the kernel always attaches
    // the sender's credentials, even before the accept loop wraps the fd.
    setsockopt(&fd, sockopt::PassCred, &true).map_err(|err| err.to_string())?;
    fs::set_permissions(&config.facts_socket, fs::Permissions::from_mode(0o660))
        .map_err(|err| err.to_string())?;
    if Uid::effective().is_root() {
        chown(
            &config.facts_socket,
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(config.service_gid)),
        )
        .map_err(|err| err.to_string())?;
    }
    nix::fcntl::fcntl(
        fd.as_raw_fd(),
        nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
    )
    .map_err(|err| err.to_string())?;
    Ok(fd)
}

fn bind_admin_socket(config: &AccountAuthorityConfig) -> Result<UnixListener, String> {
    let _ = fs::remove_file(&config.admin_socket);
    let listener = UnixListener::bind(&config.admin_socket).map_err(|err| err.to_string())?;
    listener
        .set_nonblocking(true)
        .map_err(|err| err.to_string())?;
    fs::set_permissions(&config.admin_socket, fs::Permissions::from_mode(0o600))
        .map_err(|err| err.to_string())?;
    if Uid::effective().is_root() {
        chown(
            &config.admin_socket,
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(0)),
        )
        .map_err(|err| err.to_string())?;
    }
    Ok(listener)
}

fn serve_facts(
    listener: OwnedFd,
    store: Arc<Mutex<AuthorityStore>>,
    stop: Arc<AtomicBool>,
    declaration: AuthorityDeclaration,
) {
    while !stop.load(Ordering::SeqCst) {
        match accept(listener.as_raw_fd()) {
            Ok(raw) => {
                // SAFETY: accept returned a fresh descriptor owned by us.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                let credentials = match getsockopt(&fd, sockopt::PeerCredentials) {
                    Ok(credentials) => credentials,
                    Err(_) => continue,
                };
                if credentials.uid() != declaration.login_authority_uid {
                    continue;
                }
                let Ok(pid) = u32::try_from(credentials.pid()) else {
                    continue;
                };
                if pid == 0
                    || !peer_executable_matches(pid, &declaration.login_authority_executable)
                {
                    continue;
                }
                let Some(start_time) = crate::proc::process_start_time(pid) else {
                    continue;
                };
                let connection =
                    match VerifiedSeqPacket::new(fd, declaration.login_authority_uid, Some(pid)) {
                        Ok(connection) => connection,
                        Err(_) => continue,
                    };
                let peer = FactPeer {
                    uid: credentials.uid(),
                    pid,
                    start_time,
                };
                let store = store.clone();
                let stop = stop.clone();
                let _ = thread::Builder::new()
                    .name("seatloom-account-fact-conn".to_string())
                    .spawn(move || serve_fact_connection(connection, store, stop, peer));
            }
            Err(nix::errno::Errno::EAGAIN) => thread::sleep(Duration::from_millis(10)),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
    }
}

fn peer_executable_matches(pid: u32, expected: &Path) -> bool {
    let Ok(actual) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    executable_path_matches(&actual, expected)
}

fn executable_path_matches(actual: &Path, expected: &Path) -> bool {
    actual == expected
        || match (fs::canonicalize(actual), fs::canonicalize(expected)) {
            (Ok(actual), Ok(expected)) => actual == expected,
            _ => false,
        }
}

fn serve_fact_connection(
    connection: VerifiedSeqPacket,
    store: Arc<Mutex<AuthorityStore>>,
    stop: Arc<AtomicBool>,
    peer: FactPeer,
) {
    while !stop.load(Ordering::SeqCst) {
        let body = match connection.recv(Some(Duration::from_millis(200))) {
            Ok(RecvOutcome::Message(body)) => body,
            Ok(RecvOutcome::Timeout) => continue,
            Ok(RecvOutcome::Disconnected) => break,
            Err(_) => break,
        };
        let response = match serde_json::from_slice::<FactRequest>(&body) {
            Ok(request) => match store.lock() {
                Ok(mut store) => store.handle_fact(request, peer),
                Err(_) => FactResponse::Unavailable {
                    message: "authority state is unavailable".to_string(),
                },
            },
            Err(err) => FactResponse::ProtocolError {
                message: format!("invalid request: {err}"),
            },
        };
        let body = match serde_json::to_vec(&response) {
            Ok(body) => body,
            Err(err) => {
                let _ = err;
                break;
            }
        };
        if connection.send(&body).is_err() {
            break;
        }
    }
}

fn serve_admin(
    listener: UnixListener,
    store: Arc<Mutex<AuthorityStore>>,
    stop: Arc<AtomicBool>,
    config: AccountAuthorityConfig,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let credentials = getsockopt(&stream, sockopt::PeerCredentials).ok();
                let Some(credentials) =
                    credentials.filter(|credentials| credentials.uid() == config.admin_uid)
                else {
                    continue;
                };
                let peer = AdminPeer {
                    uid: credentials.uid(),
                    pid: credentials.pid().max(0) as u32,
                };
                let store = store.clone();
                let stop = stop.clone();
                let admin_sessions = config.admin_sessions.clone();
                let _ = thread::Builder::new()
                    .name("seatloom-account-admin-conn".to_string())
                    .spawn(move || {
                        serve_admin_connection(stream, store, stop, peer, admin_sessions)
                    });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

fn serve_admin_connection(
    mut stream: UnixStream,
    store: Arc<Mutex<AuthorityStore>>,
    stop: Arc<AtomicBool>,
    peer: AdminPeer,
    admin_sessions: Arc<dyn AdminSessionAuthenticator>,
) {
    while !stop.load(Ordering::SeqCst) {
        let body = match read_frame(&mut stream) {
            Ok(Some(body)) => body,
            Ok(None) => break,
            Err(_) => break,
        };
        let (response, reject_connection) = match admin_sessions.authenticate(peer) {
            Ok(()) => {
                let response = match serde_json::from_slice::<AdminRequest>(&body) {
                    Ok(request) => match store.lock() {
                        Ok(mut store) => store.handle_admin(request, peer),
                        Err(_) => AdminResponse::Err {
                            message: "authority state is unavailable".to_string(),
                        },
                    },
                    Err(err) => AdminResponse::Err {
                        message: format!("invalid admin request: {err}"),
                    },
                };
                (response, false)
            }
            Err(message) => (AdminResponse::Err { message }, true),
        };
        let Ok(encoded) = serde_json::to_vec(&response) else {
            break;
        };
        if write_frame(&mut stream, &encoded).is_err() {
            break;
        }
        if reject_connection {
            break;
        }
    }
}

/// Local admin entry for the trusted system management control plane.
pub fn admin_request(admin_socket: &Path, request: &AdminRequest) -> Result<AdminResponse, String> {
    let mut stream = connect_admin(admin_socket)?;
    admin_exchange(&mut stream, request)
}

fn connect_admin(admin_socket: &Path) -> Result<UnixStream, String> {
    UnixStream::connect(admin_socket).map_err(|err| format!("admin socket: {err}"))
}

fn admin_exchange(
    stream: &mut UnixStream,
    request: &AdminRequest,
) -> Result<AdminResponse, String> {
    let body = serde_json::to_vec(request).map_err(|err| err.to_string())?;
    write_frame(stream, &body).map_err(|err| err.to_string())?;
    let response = read_frame(stream)
        .map_err(|err| err.to_string())?
        .ok_or_else(|| "admin endpoint closed the channel".to_string())?;
    serde_json::from_slice(&response).map_err(|err| err.to_string())
}

/// Authenticate an administrator session against the trusted management
/// endpoint and obtain the unforgeable context for one clear operation. The
/// context is bound to that session, its authenticated principal, the target
/// seat binding and a monotonic deadline, and can be consumed once.
pub fn authorize_clear_account_history(
    admin_socket: &Path,
    request_ref: &str,
    logical_seat_ref: &str,
    binding_generation: u64,
) -> Result<AuthorizationContext, String> {
    let mut stream = connect_admin(admin_socket)?;
    let session_ref = match admin_exchange(&mut stream, &AdminRequest::OpenAdminSession)? {
        AdminResponse::AdminSession { session_ref, .. } => session_ref,
        AdminResponse::Err { message } => return Err(message),
        other => return Err(format!("unexpected admin session response {other:?}")),
    };
    match admin_exchange(
        &mut stream,
        &AdminRequest::AuthorizeClearAccountHistory {
            session_ref,
            request_ref: request_ref.to_string(),
            logical_seat_ref: logical_seat_ref.to_string(),
            binding_generation,
        },
    )? {
        AdminResponse::AuthorizationContext { context } => Ok(context),
        AdminResponse::Err { message } => Err(message),
        other => Err(format!("unexpected authorization response {other:?}")),
    }
}

#[derive(Debug)]
pub enum AuthorityClientError {
    Unavailable(String),
    StaleGeneration(u64),
    Protocol(String),
}

impl std::fmt::Display for AuthorityClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthorityClientError::Unavailable(message)
            | AuthorityClientError::Protocol(message) => f.write_str(message),
            AuthorityClientError::StaleGeneration(generation) => {
                write!(f, "authority generation changed to {generation}")
            }
        }
    }
}

fn verify_authority_peer(
    peer_uid: u32,
    peer_pid: u32,
    declaration: &AuthorityDeclaration,
    read_executable: impl FnOnce(u32) -> std::io::Result<PathBuf>,
) -> Result<u32, AuthorityClientError> {
    if peer_uid != declaration.uid {
        return Err(AuthorityClientError::Unavailable(
            "account authority peer UID is not the declared service".to_string(),
        ));
    }
    if peer_pid == 0 {
        return Err(AuthorityClientError::Unavailable(
            "account authority peer pid is invalid".to_string(),
        ));
    }
    if let Some(executable) = &declaration.executable {
        match read_executable(peer_pid) {
            Ok(actual) => {
                if !executable_path_matches(&actual, executable) {
                    return Err(AuthorityClientError::Unavailable(
                        "account authority peer executable does not match the declaration"
                            .to_string(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied && peer_uid == 0 => {
                // The root authority's /proc/<pid>/exe is not readable from
                // the unprivileged service UID. Kernel peer credentials prove
                // the declared root service, and the connection still binds
                // that process through its pidfd below.
            }
            Err(err) => {
                return Err(AuthorityClientError::Unavailable(format!(
                    "account authority peer executable is not verifiable: {err}"
                )));
            }
        }
    }
    Ok(peer_pid)
}

struct ClientConnection {
    connection: VerifiedSeqPacket,
    authority_generation: u64,
}

/// M-5 side of the private account-fact channel.
pub struct AccountAuthorityClient {
    declaration_path: PathBuf,
    connection: Mutex<Option<ClientConnection>>,
}

impl AccountAuthorityClient {
    pub fn new(declaration_path: PathBuf) -> Self {
        AccountAuthorityClient {
            declaration_path,
            connection: Mutex::new(None),
        }
    }

    pub fn invalidate(&self) {
        if let Ok(mut connection) = self.connection.lock() {
            connection.take();
        }
    }

    fn connect(&self) -> Result<ClientConnection, AuthorityClientError> {
        let declaration =
            load_declaration(&self.declaration_path).map_err(AuthorityClientError::Unavailable)?;
        let fd = socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(|err| AuthorityClientError::Unavailable(err.to_string()))?;
        let address = UnixAddr::new(&declaration.facts_socket)
            .map_err(|err| AuthorityClientError::Unavailable(err.to_string()))?;
        loop {
            match connect(fd.as_raw_fd(), &address) {
                Ok(()) => break,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => return Err(AuthorityClientError::Unavailable(err.to_string())),
            }
        }
        let credentials = getsockopt(&fd, sockopt::PeerCredentials)
            .map_err(|err| AuthorityClientError::Unavailable(err.to_string()))?;
        let peer_pid = u32::try_from(credentials.pid()).map_err(|_| {
            AuthorityClientError::Unavailable("account authority peer pid is invalid".to_string())
        })?;
        let server_pid = verify_authority_peer(credentials.uid(), peer_pid, &declaration, |pid| {
            fs::read_link(format!("/proc/{pid}/exe"))
        })?;
        let connection = VerifiedSeqPacket::new(fd, declaration.uid, Some(server_pid))
            .map_err(|err| AuthorityClientError::Unavailable(err.to_string()))?;
        send_fact(&connection, &FactRequest::Describe)?;
        match recv_fact(&connection, Duration::from_secs(2))? {
            FactResponse::Authority {
                authority_generation,
            } => Ok(ClientConnection {
                connection,
                authority_generation,
            }),
            other => Err(AuthorityClientError::Protocol(format!(
                "unexpected describe response {other:?}"
            ))),
        }
    }

    fn with_connection<T>(
        &self,
        operation: impl Fn(&ClientConnection) -> Result<T, AuthorityClientError>,
    ) -> Result<T, AuthorityClientError> {
        let mut guard = self.connection.lock().map_err(|_| {
            AuthorityClientError::Unavailable("connection lock poisoned".to_string())
        })?;
        if guard.is_none() {
            *guard = Some(self.connect()?);
        }
        let connection = guard.as_ref().expect("connection");
        match operation(connection) {
            Ok(value) => Ok(value),
            Err(AuthorityClientError::StaleGeneration(generation)) => {
                if let Some(connection) = guard.as_mut() {
                    connection.authority_generation = generation;
                }
                Err(AuthorityClientError::StaleGeneration(generation))
            }
            Err(err) => {
                guard.take();
                Err(err)
            }
        }
    }

    pub fn authority_generation(&self) -> Result<u64, AuthorityClientError> {
        let mut guard = self.connection.lock().map_err(|_| {
            AuthorityClientError::Unavailable("connection lock poisoned".to_string())
        })?;
        if let Some(connection) = guard.as_ref() {
            return Ok(connection.authority_generation);
        }
        let connection = self.connect()?;
        let generation = connection.authority_generation;
        *guard = Some(connection);
        Ok(generation)
    }

    /// Admin endpoint path from the trusted service declaration.
    pub fn admin_socket(&self) -> Result<PathBuf, String> {
        load_declaration(&self.declaration_path).map(|declaration| declaration.admin_socket)
    }

    /// Open a login attempt on the trusted login authority and receive an
    /// opaque single-use ticket bound to it. `Ok(None)` means the authority
    /// refused the attempt; no account identity exists yet.
    pub fn begin_login(
        &self,
        attempt_id: u64,
        account: &str,
    ) -> Result<Option<String>, AuthorityClientError> {
        for attempt in 0..2 {
            let result = self.with_connection(|connection| {
                send_fact(
                    &connection.connection,
                    &FactRequest::BeginLogin {
                        authority_generation: connection.authority_generation,
                        attempt_id,
                        account: account.to_string(),
                    },
                )?;
                match recv_fact(&connection.connection, Duration::from_secs(2))? {
                    FactResponse::LoginTicket { login_ticket, .. } => Ok(Some(login_ticket)),
                    FactResponse::LoginDenied { .. } => Ok(None),
                    FactResponse::StaleGeneration {
                        authority_generation,
                    } => Err(AuthorityClientError::StaleGeneration(authority_generation)),
                    FactResponse::ProtocolError { message } => {
                        Err(AuthorityClientError::Protocol(message))
                    }
                    FactResponse::Unavailable { message } => {
                        Err(AuthorityClientError::Unavailable(message))
                    }
                    other => Err(AuthorityClientError::Protocol(format!(
                        "unexpected login ticket response {other:?}"
                    ))),
                }
            });
            match result {
                Ok(value) => return Ok(value),
                Err(AuthorityClientError::StaleGeneration(_)) if attempt == 0 => continue,
                Err(err) => return Err(err),
            }
        }
        Err(AuthorityClientError::Unavailable(
            "account authority generation did not settle".to_string(),
        ))
    }

    /// Consume the authority-issued ticket after the supervised login proved
    /// authentication success for the bound attempt, and receive the opaque
    /// account reference. `Ok(None)` means the authority refused it.
    pub fn confirm_login(
        &self,
        attempt_id: u64,
        login_ticket: &str,
    ) -> Result<Option<(String, String, u64)>, AuthorityClientError> {
        for attempt in 0..2 {
            let result = self.with_connection(|connection| {
                send_fact(
                    &connection.connection,
                    &FactRequest::ConfirmLogin {
                        authority_generation: connection.authority_generation,
                        attempt_id,
                        login_ticket: login_ticket.to_string(),
                    },
                )?;
                match recv_fact(&connection.connection, Duration::from_secs(2))? {
                    FactResponse::LoginAccount {
                        authority_generation,
                        account_ref,
                        display_name,
                    } => Ok(Some((account_ref, display_name, authority_generation))),
                    FactResponse::LoginDenied { .. } => Ok(None),
                    FactResponse::StaleGeneration {
                        authority_generation,
                    } => Err(AuthorityClientError::StaleGeneration(authority_generation)),
                    FactResponse::ProtocolError { message } => {
                        Err(AuthorityClientError::Protocol(message))
                    }
                    FactResponse::Unavailable { message } => {
                        Err(AuthorityClientError::Unavailable(message))
                    }
                    other => Err(AuthorityClientError::Protocol(format!(
                        "unexpected login response {other:?}"
                    ))),
                }
            });
            match result {
                Ok(value) => return Ok(value),
                Err(AuthorityClientError::StaleGeneration(_)) if attempt == 0 => continue,
                Err(err) => return Err(err),
            }
        }
        Err(AuthorityClientError::Unavailable(
            "account authority generation did not settle".to_string(),
        ))
    }

    /// Drop a pending login ticket when the attempt failed or was abandoned.
    pub fn cancel_login(&self, login_ticket: &str) -> Result<(), AuthorityClientError> {
        for attempt in 0..2 {
            let result = self.with_connection(|connection| {
                send_fact(
                    &connection.connection,
                    &FactRequest::CancelLogin {
                        authority_generation: connection.authority_generation,
                        login_ticket: login_ticket.to_string(),
                    },
                )?;
                match recv_fact(&connection.connection, Duration::from_secs(2))? {
                    FactResponse::Ok { .. } | FactResponse::LoginDenied { .. } => Ok(()),
                    FactResponse::StaleGeneration {
                        authority_generation,
                    } => Err(AuthorityClientError::StaleGeneration(authority_generation)),
                    FactResponse::ProtocolError { message } => {
                        Err(AuthorityClientError::Protocol(message))
                    }
                    FactResponse::Unavailable { message } => {
                        Err(AuthorityClientError::Unavailable(message))
                    }
                    other => Err(AuthorityClientError::Protocol(format!(
                        "unexpected login cancellation response {other:?}"
                    ))),
                }
            });
            match result {
                Ok(value) => return Ok(value),
                Err(AuthorityClientError::StaleGeneration(_)) if attempt == 0 => continue,
                Err(err) => return Err(err),
            }
        }
        Err(AuthorityClientError::Unavailable(
            "account authority generation did not settle".to_string(),
        ))
    }

    /// Verify an opaque account reference carried by a success event. The
    /// lookup is by reference under the exact authority generation the fact
    /// was issued with; a stale generation is never retried or trusted.
    pub fn verify_login_fact(
        &self,
        account_ref: &str,
        authority_generation: u64,
    ) -> Result<Option<(String, String, u64)>, AuthorityClientError> {
        self.with_connection(|connection| {
            if connection.authority_generation != authority_generation {
                return Err(AuthorityClientError::StaleGeneration(
                    connection.authority_generation,
                ));
            }
            send_fact(
                &connection.connection,
                &FactRequest::VerifyLoginFact {
                    authority_generation,
                    account_ref: account_ref.to_string(),
                },
            )?;
            match recv_fact(&connection.connection, Duration::from_secs(2))? {
                FactResponse::LoginAccount {
                    authority_generation,
                    account_ref,
                    display_name,
                } => Ok(Some((account_ref, display_name, authority_generation))),
                FactResponse::LoginDenied { .. } => Ok(None),
                FactResponse::StaleGeneration {
                    authority_generation,
                } => Err(AuthorityClientError::StaleGeneration(authority_generation)),
                FactResponse::ProtocolError { message } => {
                    Err(AuthorityClientError::Protocol(message))
                }
                FactResponse::Unavailable { message } => {
                    Err(AuthorityClientError::Unavailable(message))
                }
                other => Err(AuthorityClientError::Protocol(format!(
                    "unexpected login fact response {other:?}"
                ))),
            }
        })
    }

    /// One-shot verification of a management authorization context. Returns
    /// `Ok(false)` for an invalid, expired or already-consumed context.
    pub fn verify_authorization_context(
        &self,
        context: &AuthorizationContext,
    ) -> Result<bool, AuthorityClientError> {
        for attempt in 0..2 {
            let result = self.with_connection(|connection| {
                send_fact(
                    &connection.connection,
                    &FactRequest::VerifyAuthorizationContext {
                        authority_generation: connection.authority_generation,
                        context: context.clone(),
                    },
                )?;
                match recv_fact(&connection.connection, Duration::from_secs(2))? {
                    FactResponse::AuthorizationValid { .. } => Ok(true),
                    FactResponse::AuthorizationInvalid { .. } => Ok(false),
                    FactResponse::StaleGeneration {
                        authority_generation,
                    } => Err(AuthorityClientError::StaleGeneration(authority_generation)),
                    FactResponse::ProtocolError { message } => {
                        Err(AuthorityClientError::Protocol(message))
                    }
                    FactResponse::Unavailable { message } => {
                        Err(AuthorityClientError::Unavailable(message))
                    }
                    other => Err(AuthorityClientError::Protocol(format!(
                        "unexpected authorization response {other:?}"
                    ))),
                }
            });
            match result {
                Ok(value) => return Ok(value),
                Err(AuthorityClientError::StaleGeneration(_)) if attempt == 0 => continue,
                Err(err) => return Err(err),
            }
        }
        Err(AuthorityClientError::Unavailable(
            "account authority generation did not settle".to_string(),
        ))
    }

    pub fn eligibility(
        &self,
        params: EligibilityParams,
    ) -> Result<FactResponse, AuthorityClientError> {
        let now = crate::account_store::monotonic_now_ns();
        if params.expires_at <= now {
            return Err(AuthorityClientError::Protocol(
                "eligibility query is already expired".to_string(),
            ));
        }
        self.with_connection(|connection| {
            send_fact(
                &connection.connection,
                &FactRequest::Eligibility {
                    authority_generation: connection.authority_generation,
                    logical_seat_ref: params.logical_seat_ref.clone(),
                    binding_generation: params.binding_generation,
                    config_generation: params.config_generation,
                    projection_generation: params.projection_generation,
                    query_ref: params.query_ref.clone(),
                    account_refs: params.account_refs.clone(),
                    issued_at: params.issued_at,
                    expires_at: params.expires_at,
                },
            )?;
            let remaining = params
                .expires_at
                .saturating_sub(crate::account_store::monotonic_now_ns());
            let timeout = Duration::from_nanos(remaining.min(ELIGIBILITY_WINDOW_NS));
            match recv_fact(&connection.connection, timeout)? {
                FactResponse::StaleGeneration {
                    authority_generation,
                } => Err(AuthorityClientError::StaleGeneration(authority_generation)),
                response => Ok(response),
            }
        })
    }
}

#[derive(Clone, Debug)]
pub struct EligibilityParams {
    pub logical_seat_ref: String,
    pub binding_generation: u64,
    pub config_generation: u64,
    pub projection_generation: u64,
    pub query_ref: String,
    pub account_refs: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
}

fn send_fact(
    connection: &VerifiedSeqPacket,
    request: &FactRequest,
) -> Result<(), AuthorityClientError> {
    let body = serde_json::to_vec(request)
        .map_err(|err| AuthorityClientError::Protocol(err.to_string()))?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(AuthorityClientError::Protocol(
            "request exceeds the message limit".to_string(),
        ));
    }
    connection
        .send(&body)
        .map_err(|err| AuthorityClientError::Unavailable(err.to_string()))
}

fn recv_fact(
    connection: &VerifiedSeqPacket,
    timeout: Duration,
) -> Result<FactResponse, AuthorityClientError> {
    match connection
        .recv(Some(timeout))
        .map_err(|err| AuthorityClientError::Unavailable(err.to_string()))?
    {
        RecvOutcome::Message(body) => serde_json::from_slice(&body)
            .map_err(|err| AuthorityClientError::Protocol(err.to_string())),
        RecvOutcome::Timeout => Err(AuthorityClientError::Unavailable(
            "account authority response timed out".to_string(),
        )),
        RecvOutcome::Disconnected => Err(AuthorityClientError::Unavailable(
            "account authority closed the channel".to_string(),
        )),
    }
}

/// Write the protected service identity declaration consumed by the daemon
/// client and the admin tooling.
pub fn write_declaration(path: &Path, declaration: &AuthorityDeclaration) -> Result<(), String> {
    let payload = serde_json::to_vec_pretty(declaration).map_err(|err| err.to_string())?;
    let parent = path
        .parent()
        .ok_or_else(|| "declaration path has no parent".to_string())?;
    let temp = parent.join(format!(
        ".{}.tmp-{}",
        ACCOUNT_DECLARATION_FILE,
        std::process::id()
    ));
    {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&temp)
            .map_err(|err| format!("write declaration: {err}"))?;
        file.write_all(&payload)
            .and_then(|_| file.sync_all())
            .map_err(|err| format!("write declaration: {err}"))?;
    }
    fs::rename(&temp, path).map_err(|err| format!("publish declaration: {err}"))?;
    Ok(())
}

/// Run the trusted local account authority for one protected deployment.
pub fn run_account_authority(
    config_path: &Path,
    state_root_override: Option<&Path>,
) -> Result<(), String> {
    let config =
        crate::deployment::DeploymentConfig::load(config_path).map_err(|err| err.to_string())?;
    let state_root = state_root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| crate::config_records::state_root_for_config(config_path));
    let mut authority_config =
        AccountAuthorityConfig::for_deployment(config_path, &config, &state_root);
    let euid = Uid::effective().as_raw();
    if !Uid::effective().is_root() {
        authority_config.admin_uid = euid;
        authority_config.admin_sessions = Arc::new(LogindAdminAuthenticator::new(euid));
    }
    let declaration = AuthorityDeclaration {
        service: ACCOUNT_AUTHORITY_SERVICE.to_string(),
        uid: euid,
        executable: std::env::current_exe().ok(),
        login_authority_uid: config.service_uid,
        login_authority_executable: config.anchor_executable.clone(),
        facts_socket: authority_config.facts_socket.clone(),
        admin_socket: authority_config.admin_socket.clone(),
    };
    let declaration_path = authority_config
        .declaration_path
        .clone()
        .unwrap_or_else(|| {
            config_path
                .parent()
                .unwrap_or_else(|| Path::new("/etc/seatloom"))
                .join(ACCOUNT_DECLARATION_FILE)
        });
    write_declaration(&declaration_path, &declaration)?;
    let handle = start(authority_config)?;
    handle.wait();
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    #[derive(Default)]
    pub(crate) struct TestAdminSessions {
        allowed: Mutex<BTreeSet<u32>>,
    }

    impl TestAdminSessions {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(TestAdminSessions::default())
        }

        pub(crate) fn allow(&self, pid: u32) {
            if let Ok(mut allowed) = self.allowed.lock() {
                allowed.insert(pid);
            }
        }

        pub(crate) fn deny_all(&self) {
            if let Ok(mut allowed) = self.allowed.lock() {
                allowed.clear();
            }
        }
    }

    impl AdminSessionAuthenticator for TestAdminSessions {
        fn authenticate(&self, peer: AdminPeer) -> Result<(), String> {
            let allowed = self
                .allowed
                .lock()
                .map(|allowed| allowed.contains(&peer.pid))
                .unwrap_or(false);
            if allowed {
                Ok(())
            } else {
                Err("administrator session is not authenticated".to_string())
            }
        }
    }

    pub(crate) fn test_authority_declaration(
        uid: u32,
        facts_socket: PathBuf,
        admin_socket: PathBuf,
    ) -> AuthorityDeclaration {
        AuthorityDeclaration {
            service: ACCOUNT_AUTHORITY_SERVICE.to_string(),
            uid,
            executable: None,
            login_authority_uid: uid,
            login_authority_executable: std::env::current_exe().expect("current test exe"),
            facts_socket,
            admin_socket,
        }
    }

    pub(crate) fn default_test_admin_sessions() -> Arc<TestAdminSessions> {
        let sessions = TestAdminSessions::new();
        sessions.allow(std::process::id());
        sessions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_store::{monotonic_now_ns, random_hex};
    use crate::deployment::DeploymentConfig;
    use std::os::unix::fs::PermissionsExt;

    struct Harness {
        root: PathBuf,
        declaration: PathBuf,
        facts_socket: PathBuf,
        admin_socket: PathBuf,
        admin_sessions: Arc<test_support::TestAdminSessions>,
        handle: AccountAuthorityHandle,
        client: AccountAuthorityClient,
        _config: DeploymentConfig,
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
        start_harness_with_login_authority(name, None)
    }

    fn start_harness_with_login_authority(
        name: &str,
        login_authority_executable: Option<PathBuf>,
    ) -> Harness {
        let root =
            PathBuf::from("/tmp").join(format!("sl-auth-{name}-{}", random_hex(6).expect("nonce")));
        let runtime = root.join("r");
        fs::create_dir_all(&runtime).expect("runtime");
        let state_root = root.join("state");
        let uid = Uid::effective().as_raw();
        let gid = nix::unistd::Gid::effective().as_raw();
        let config = deployment_config(uid);
        let declaration = root.join(ACCOUNT_DECLARATION_FILE);
        let facts_socket = runtime.join(ACCOUNT_FACTS_SOCKET);
        let admin_socket = runtime.join(ACCOUNT_ADMIN_SOCKET);
        let mut authority_declaration = test_support::test_authority_declaration(
            uid,
            facts_socket.clone(),
            admin_socket.clone(),
        );
        if let Some(executable) = login_authority_executable {
            authority_declaration.login_authority_executable = executable;
        }
        write_declaration(&declaration, &authority_declaration).expect("declaration");
        let admin_sessions = test_support::default_test_admin_sessions();
        let authority_config = AccountAuthorityConfig {
            state_root: state_root.clone(),
            facts_socket: facts_socket.clone(),
            admin_socket: admin_socket.clone(),
            service_uid: uid,
            service_gid: gid,
            admin_uid: uid,
            declaration_path: Some(declaration.clone()),
            admin_sessions: admin_sessions.clone(),
        };
        let handle = start(authority_config).expect("start authority");
        let client = AccountAuthorityClient::new(declaration.clone());
        Harness {
            root,
            declaration,
            facts_socket,
            admin_socket,
            admin_sessions,
            handle,
            client,
            _config: config,
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.handle.stop();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn eligibility_params(
        _generation: u64,
        refs: Vec<String>,
        issued_at: u64,
        expires_at: u64,
    ) -> EligibilityParams {
        EligibilityParams {
            logical_seat_ref: "seat-ref-left".to_string(),
            binding_generation: 1,
            config_generation: 1,
            projection_generation: 1,
            query_ref: format!("query-{}", random_hex(4).expect("query")),
            account_refs: refs,
            issued_at,
            expires_at,
        }
    }

    fn eligibility(client: &AccountAuthorityClient, params: EligibilityParams) -> FactResponse {
        match client.eligibility(params.clone()) {
            Ok(response) => response,
            Err(AuthorityClientError::StaleGeneration(_)) => {
                client.eligibility(params).expect("eligibility after stale")
            }
            Err(err) => panic!("eligibility: {err}"),
        }
    }

    fn confirm_login(
        client: &AccountAuthorityClient,
        account: &str,
    ) -> Option<(String, String, u64)> {
        let ticket = client.begin_login(1, account).expect("begin login")?;
        client.confirm_login(1, &ticket).expect("confirm login")
    }

    #[test]
    fn facts_endpoint_serves_accounts_permission_and_eligibility() {
        let harness = start_harness("facts");
        assert_eq!(
            harness.client.authority_generation().expect("generation"),
            1
        );
        let (account_ref, display_name, generation) =
            confirm_login(&harness.client, "alice").expect("account");
        assert_eq!(display_name, "alice");
        assert_eq!(generation, 1);
        let (again, _, _) = confirm_login(&harness.client, "alice").expect("same account");
        assert_eq!(again, account_ref);
        let (verified_ref, verified_name, verified_generation) = harness
            .client
            .verify_login_fact(&account_ref, generation)
            .expect("verify")
            .expect("verified account");
        assert_eq!(verified_ref, account_ref);
        assert_eq!(verified_name, "alice");
        assert_eq!(verified_generation, generation);
        assert!(
            harness
                .client
                .verify_login_fact("alice", generation)
                .expect("self-reported name is not a reference")
                .is_none(),
            "M-5 must not resolve an account from a self-reported name"
        );
        assert!(matches!(
            admin_request(
                &harness.admin_socket,
                &AdminRequest::ShowAccount {
                    account: "alice".to_string(),
                },
            )
            .expect("admin"),
            AdminResponse::Account { .. }
        ));

        let now = monotonic_now_ns();
        let params = eligibility_params(
            1,
            vec![account_ref.clone(), "missing-ref".to_string()],
            now,
            now.saturating_add(ELIGIBILITY_WINDOW_NS),
        );
        let response = eligibility(&harness.client, params.clone());
        let FactResponse::Eligibility { items, .. } = response else {
            panic!("expected eligibility response");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].result, EligibilityKind::Eligible);
        assert_eq!(items[0].display_name.as_deref(), Some("alice"));
        assert_eq!(items[0].account_state, AccountState::Active);
        assert_eq!(items[0].history_disposition, HistoryDisposition::Retain);
        assert_eq!(items[1].result, EligibilityKind::Unknown);
        assert_eq!(items[1].account_state, AccountState::Absent);
        assert_eq!(items[1].history_disposition, HistoryDisposition::Delete);
        assert!(items[1].display_name.is_none());

        let now = monotonic_now_ns();
        let bad_window = eligibility_params(
            1,
            vec![account_ref.clone()],
            now,
            now.saturating_add(ELIGIBILITY_WINDOW_NS + 1),
        );
        assert!(matches!(
            eligibility(&harness.client, bad_window),
            FactResponse::ProtocolError { .. }
        ));
        let now = monotonic_now_ns();
        let expired = eligibility_params(
            1,
            vec![account_ref.clone()],
            now.saturating_sub(ELIGIBILITY_WINDOW_NS + 1),
            now.saturating_sub(1),
        );
        assert!(matches!(
            harness.client.eligibility(expired),
            Err(AuthorityClientError::Protocol(_))
        ));
    }

    #[test]
    fn admin_changes_bump_generation_and_update_eligibility() {
        let harness = start_harness("admin");
        let (account_ref, _, _) = confirm_login(&harness.client, "bob").expect("account");
        match admin_request(
            &harness.admin_socket,
            &AdminRequest::SetLoginPermission {
                account: "bob".to_string(),
                permitted: false,
            },
        )
        .expect("admin")
        {
            AdminResponse::Ok {
                authority_generation,
            } => assert_eq!(authority_generation, 2),
            other => panic!("unexpected admin response {other:?}"),
        }
        assert!(confirm_login(&harness.client, "bob").is_none());
        let now = monotonic_now_ns();
        let response = eligibility(
            &harness.client,
            eligibility_params(
                2,
                vec![account_ref.clone()],
                now,
                now.saturating_add(ELIGIBILITY_WINDOW_NS),
            ),
        );
        let FactResponse::Eligibility { items, .. } = response else {
            panic!("expected eligibility response");
        };
        assert_eq!(items[0].result, EligibilityKind::Ineligible);
        assert_eq!(items[0].history_disposition, HistoryDisposition::Retain);
        assert!(items[0].display_name.is_none());

        match admin_request(
            &harness.admin_socket,
            &AdminRequest::RetireAccount {
                account: "bob".to_string(),
            },
        )
        .expect("retire")
        {
            AdminResponse::Ok {
                authority_generation,
            } => assert_eq!(authority_generation, 3),
            other => panic!("unexpected admin response {other:?}"),
        }
        let now = monotonic_now_ns();
        let response = eligibility(
            &harness.client,
            eligibility_params(
                3,
                vec![account_ref.clone()],
                now,
                now.saturating_add(ELIGIBILITY_WINDOW_NS),
            ),
        );
        let FactResponse::Eligibility { items, .. } = response else {
            panic!("expected eligibility response");
        };
        assert_eq!(items[0].result, EligibilityKind::Unknown);
        assert_eq!(items[0].account_state, AccountState::Retired);
        assert_eq!(items[0].history_disposition, HistoryDisposition::Delete);

        match admin_request(
            &harness.admin_socket,
            &AdminRequest::DeleteAccountRecord {
                account: "bob".to_string(),
            },
        )
        .expect("delete")
        {
            AdminResponse::Ok {
                authority_generation,
            } => assert_eq!(authority_generation, 4),
            other => panic!("unexpected admin response {other:?}"),
        }
        match admin_request(
            &harness.admin_socket,
            &AdminRequest::RotateAuthorityGeneration,
        )
        .expect("rotate")
        {
            AdminResponse::Ok {
                authority_generation,
            } => assert_eq!(authority_generation, 5),
            other => panic!("unexpected admin response {other:?}"),
        }
        harness.client.invalidate();
        assert_eq!(harness.client.authority_generation().expect("gen"), 5);
    }

    #[test]
    fn declaration_is_loaded_with_trusted_owner_and_mode() {
        let harness = start_harness("declaration");
        let loaded = load_declaration(&harness.declaration).expect("load");
        assert_eq!(loaded.service, ACCOUNT_AUTHORITY_SERVICE);
        fs::set_permissions(&harness.declaration, fs::Permissions::from_mode(0o666))
            .expect("chmod");
        assert!(load_declaration(&harness.declaration).is_err());
    }

    fn raw_fact_exchange(socket_path: &Path, request: &serde_json::Value) -> FactResponse {
        use nix::sys::socket::{recv, send, setsockopt, sockopt, MsgFlags};
        let fd = nix::sys::socket::socket(
            AddressFamily::Unix,
            SockType::SeqPacket,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .expect("socket");
        setsockopt(&fd, sockopt::PassCred, &true).expect("passcred");
        let address = UnixAddr::new(socket_path).expect("address");
        connect(fd.as_raw_fd(), &address).expect("connect");
        let body = serde_json::to_vec(request).expect("body");
        send(fd.as_raw_fd(), &body, MsgFlags::MSG_NOSIGNAL).expect("send");
        let mut buffer = vec![0u8; MAX_MESSAGE_BYTES];
        let length = recv(fd.as_raw_fd(), &mut buffer, MsgFlags::MSG_TRUNC).expect("recv");
        serde_json::from_slice(&buffer[..length]).expect("response")
    }

    #[test]
    fn self_reported_account_name_cannot_create_account_or_history() {
        let harness = start_harness("self-report");
        let response = raw_fact_exchange(
            &harness.facts_socket,
            &serde_json::json!({
                "op": "confirm_login",
                "authority_generation": 1,
                "account": "mallory"
            }),
        );
        assert!(
            matches!(response, FactResponse::ProtocolError { .. }),
            "the old self-reported account shape must be rejected, got {response:?}"
        );
        assert!(
            matches!(
                admin_request(
                    &harness.admin_socket,
                    &AdminRequest::ShowAccount {
                        account: "mallory".to_string(),
                    },
                )
                .expect("admin"),
                AdminResponse::Err { .. }
            ),
            "a self-reported account name must not create an account"
        );

        let ticket = harness
            .client
            .begin_login(1, "mallory")
            .expect("begin login")
            .expect("ticket");
        assert!(
            matches!(
                admin_request(
                    &harness.admin_socket,
                    &AdminRequest::ShowAccount {
                        account: "mallory".to_string(),
                    },
                )
                .expect("admin"),
                AdminResponse::Err { .. }
            ),
            "an open login attempt without a confirmed success creates nothing"
        );
        assert!(
            harness
                .client
                .confirm_login(1, &"0".repeat(64))
                .expect("forged ticket")
                .is_none(),
            "a forged ticket must be refused"
        );
        assert!(
            harness
                .client
                .confirm_login(2, &ticket)
                .expect("wrong attempt")
                .is_none(),
            "a ticket is bound to its login attempt"
        );
        assert!(
            matches!(
                admin_request(
                    &harness.admin_socket,
                    &AdminRequest::ShowAccount {
                        account: "mallory".to_string(),
                    },
                )
                .expect("admin"),
                AdminResponse::Err { .. }
            ),
            "refused confirmations must not create an account"
        );
        assert!(
            harness
                .client
                .confirm_login(1, &ticket)
                .expect("confirmed ticket")
                .is_some(),
            "the ticket the authority issued for the bound attempt confirms once"
        );
        assert!(
            harness
                .client
                .confirm_login(1, &ticket)
                .expect("reused ticket")
                .is_none(),
            "a consumed ticket cannot be replayed"
        );
    }

    #[test]
    fn untrusted_login_authority_executable_cannot_open_fact_channel() {
        let harness = start_harness_with_login_authority(
            "untrusted-exe",
            Some(PathBuf::from("/nonexistent/seatloomd")),
        );
        assert!(
            harness.client.authority_generation().is_err(),
            "a same-UID process whose executable is not the declared login authority must not be served"
        );
    }

    #[test]
    fn unauthenticated_same_admin_uid_caller_cannot_obtain_session_or_clear_context() {
        let harness = start_harness("admin-auth");
        harness.admin_sessions.deny_all();
        assert!(
            matches!(
                admin_request(&harness.admin_socket, &AdminRequest::OpenAdminSession)
                    .expect("admin"),
                AdminResponse::Err { .. }
            ),
            "a same-UID caller without an authenticated administrator session must not open one"
        );
        assert!(
            authorize_clear_account_history(&harness.admin_socket, "req-unauth", "seat-ref-left", 1)
                .is_err(),
            "a same-UID caller without an authenticated administrator session must not obtain a clear context"
        );
        harness.admin_sessions.allow(std::process::id());
        assert!(matches!(
            admin_request(&harness.admin_socket, &AdminRequest::OpenAdminSession).expect("admin"),
            AdminResponse::AdminSession { .. }
        ));
    }

    fn logind_session(uid: u32, active: bool, state: &str, class: &str) -> LogindSession {
        LogindSession {
            id: "c1".to_string(),
            path: "/org/freedesktop/login1/session/c1".to_string(),
            uid,
            seat: "seat0".to_string(),
            seat_path: "/org/freedesktop/login1/seat/seat0".to_string(),
            class: class.to_string(),
            leader: 1000,
            active,
            vtnr: 0,
            state: state.to_string(),
            session_type: "tty".to_string(),
            controller: None,
            scope: "session-c1.scope".to_string(),
            timestamp_monotonic: 1,
        }
    }

    #[test]
    fn admin_session_must_be_an_active_local_administrator_session() {
        assert!(logind_session_authorizes_clear(
            &logind_session(0, true, "active", "user"),
            0,
            true
        ));
        assert!(logind_session_authorizes_clear(
            &logind_session(1000, true, "active", "user"),
            0,
            true
        ));
        assert!(logind_session_authorizes_clear(
            &logind_session(1000, true, "active", "user"),
            1000,
            false
        ));
        assert!(!logind_session_authorizes_clear(
            &logind_session(1000, true, "active", "user"),
            0,
            false
        ));
        assert!(!logind_session_authorizes_clear(
            &logind_session(0, false, "closing", "user"),
            0,
            true
        ));
        assert!(!logind_session_authorizes_clear(
            &logind_session(0, true, "active", "greeter"),
            0,
            true
        ));
        assert!(session_user_is_administrator(0));
    }

    fn authority_declaration_for_peer(uid: u32, executable: Option<&str>) -> AuthorityDeclaration {
        AuthorityDeclaration {
            service: ACCOUNT_AUTHORITY_SERVICE.to_string(),
            uid,
            executable: executable.map(PathBuf::from),
            login_authority_uid: uid,
            login_authority_executable: PathBuf::from("/usr/local/bin/seatloomd"),
            facts_socket: PathBuf::from("/run/seatloom/runtime/account-facts.sock"),
            admin_socket: PathBuf::from("/run/seatloom/runtime/account-authority-admin.sock"),
        }
    }

    #[test]
    fn authority_peer_identity_binds_declared_uid_pid_and_executable() {
        let root_declaration = authority_declaration_for_peer(
            0,
            Some("/usr/local/lib/seatloom/seatloom-account-authority"),
        );
        let root_executable = PathBuf::from("/usr/local/lib/seatloom/seatloom-account-authority");
        assert_eq!(
            verify_authority_peer(0, 1234, &root_declaration, |_| Ok(root_executable.clone()))
                .expect("declared root executable"),
            1234
        );
        assert!(
            verify_authority_peer(0, 1234, &root_declaration, |_| {
                Ok(PathBuf::from("/tmp/other-authority"))
            })
            .is_err(),
            "a peer running another executable must be rejected"
        );
        assert!(
            verify_authority_peer(1000, 1234, &root_declaration, |_| Ok(
                root_executable.clone()
            ))
            .is_err(),
            "a peer with another UID must be rejected"
        );
        assert!(
            verify_authority_peer(0, 0, &root_declaration, |_| Ok(root_executable.clone()))
                .is_err(),
            "an anonymous peer must be rejected"
        );

        let service_declaration =
            authority_declaration_for_peer(942, Some("/usr/libexec/seatloom-account-authority"));
        assert!(
            verify_authority_peer(942, 1234, &service_declaration, |_| Err(
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            ))
            .is_err(),
            "an unreadable executable is only acceptable for the root authority"
        );
    }

    #[test]
    fn root_authority_peer_may_skip_executable_read_when_proc_is_restricted() {
        let declaration = authority_declaration_for_peer(
            0,
            Some("/usr/local/lib/seatloom/seatloom-account-authority"),
        );
        assert_eq!(
            verify_authority_peer(0, 4321, &declaration, |_| Err(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            )))
            .expect("root peer is authenticated by kernel credentials and the declaration"),
            4321
        );
    }
}
