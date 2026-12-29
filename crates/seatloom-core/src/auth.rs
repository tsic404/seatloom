//! Login authority boundary for the built-in display manager.
//!
//! Authentication and session accounting stay with PAM. This module only
//! carries the challenge-bound request and the identity fact back to the
//! Greeter coordinator. The secret never appears in diagnostics, logs or
//! serialized state: [`Secret`] has no `Debug`, and the PAM conversation is the
//! only reader.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;

use nix::unistd::User;
use serde::{Deserialize, Serialize};

use crate::authority::{AuthorityBinding, AuthorityProofOutcome};
use crate::dl::DynLib;

const PAM_SUCCESS: c_int = 0;
const PAM_AUTH_ERR: c_int = 7;
const PAM_CRED_INSUFFICIENT: c_int = 8;
const PAM_AUTHINFO_UNAVAIL: c_int = 9;
const PAM_USER_UNKNOWN: c_int = 10;
const PAM_MAXTRIES: c_int = 11;
const PAM_ACCT_EXPIRED: c_int = 13;
const PAM_CONV_ERR: c_int = 19;
const PAM_ABORT: c_int = 26;
const PAM_IGNORE: c_int = 25;
const PAM_PERM_DENIED: c_int = 6;

/// `pam_open_session` teardown status marking an unrecoverable privilege
/// restore failure: the authority instance must fail-stop rather than keep
/// serving while it may still hold euid 0. It is not a libpam status.
pub const PAM_SESSION_RESTORE_FAILED: c_int = 27;

const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;
const PAM_BINARY_PROMPT: c_int = 7;

const PAM_ESTABLISH_CRED: c_int = 0x0002;
const PAM_DELETE_CRED: c_int = 4;

/// The logind session class for a managed device session. The class is not a
/// UI role: the anchor holds the session, `seatloomd` is the controller.
pub const GREETER_SESSION_CLASS: &str = "greeter";

/// A password or other credential. Deliberately has no `Debug`, `Clone` or
/// serialization implementation.
#[derive(Default)]
pub struct Secret {
    bytes: Vec<u8>,
}

impl Secret {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Secret { bytes }
    }

    pub fn push(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    pub fn pop(&mut self) -> Option<u8> {
        self.bytes.pop()
    }

    pub fn clear(&mut self) {
        self.bytes.fill(0);
        self.bytes.clear();
    }

    /// Move the credential bytes out for the one private channel delivery to
    /// the live PAM execution instance. Callers must zeroize the returned
    /// buffer after it is no longer needed.
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthPurpose {
    Login,
    Unlock,
}

/// Authentication request bound to one Seat generation, challenge and purpose.
/// The secret moves into the request and is zeroized when the request drops.
pub struct AuthRequest {
    pub account: String,
    pub secret: Secret,
    pub seat_id: u64,
    pub seat_generation: u32,
    pub challenge_id: u64,
    pub challenge_generation: u32,
    pub purpose: AuthPurpose,
    /// PAM service declared by the accepted protected deployment config.
    /// Empty falls back to the service the authenticator was created with.
    pub pam_service: String,
    /// The accepted attempt's View generation.
    pub view_generation: u64,
    /// The accepted attempt's opaque attempt reference.
    pub attempt_id: u64,
    /// The protected deployment config generation the attempt was accepted
    /// against.
    pub config_generation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentity {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
    pub pam_env: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_fact: Option<LoginAccountFact>,
}

/// Authority-issued opaque account reference attached to a confirmed login
/// success event. M-5 never mints or resolves an identity from the account
/// name; it only consumes this fact and verifies the reference with the
/// authority that issued it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginAccountFact {
    pub account_ref: String,
    pub display_name: String,
    pub authority_generation: u64,
}

pub enum AuthDecision {
    Success {
        identity: UserIdentity,
        session: Option<PamSession>,
    },
    Denied,
    Unavailable(String),
}

/// A side-effecting PAM segment that the worker may only enter while the
/// original attempt is still the current one. Checking here, at each real
/// hand-off point, keeps a withdrawn attempt from establishing credentials or
/// opening a session after its blocking authentication call returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthStage {
    Credentials,
    Session,
}

/// Runs one authentication segment: the caller holds the attempt's segment
/// gate across the freshness check and the effect, returning `None` when the
/// attempt is no longer current.
pub trait AuthPermit {
    fn permit(&mut self, stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32>;
}

/// One authentication transaction whose start is bounded local work and whose
/// blocking part runs on the caller's worker. Splitting the two lets the
/// display manager use the start itself as the hand-off boundary against a
/// stop, then wait outside every lock.
pub trait PendingAuthentication: Send {
    fn finish(self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision;
    /// Access the concrete local PAM transaction for one live execution
    /// instance; other implementations return `None`.
    fn pam_pending(&mut self) -> Option<&mut PamPending> {
        None
    }
}

pub trait Authenticator: Send + Sync {
    fn start(&self, request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String>;
    /// The configured PAM service this authority is bound to, when it is a
    /// real PAM authenticator. Used at acceptance/PAM handoff to prove the
    /// live authority matches the current protected configuration.
    fn service_name(&self) -> Option<&str> {
        None
    }
    /// Live availability probe for the human-login authority. The default
    /// keeps injected test authorities usable while requiring an identified
    /// service; the real PAM authority also verifies its current protected
    /// service stack from the same opened descriptor.
    fn authority_available(&self) -> bool {
        self.service_name()
            .is_some_and(|service| !service.is_empty())
    }
    /// C-71-B1 availability proof bound to one accepted attempt. Production
    /// PAM authorities fail closed unless a live supervised execution instance
    /// proves the current runtime view for this exact binding.
    fn prove_authority(&self, _binding: &AuthorityBinding) -> AuthorityProofOutcome {
        AuthorityProofOutcome::Unavailable("no live login authority proof".to_string())
    }
    /// Re-check the same proof before issuing a challenge, delivering the
    /// secret or accepting the result.
    fn verify_authority(&self, _binding: &AuthorityBinding) -> bool {
        false
    }
    /// Terminate the proof for an attempt that was cancelled, expired or
    /// failed. A started PAM transaction is cleaned up by its own instance.
    fn invalidate_authority(&self, _attempt_id: u64) {}
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    _msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    _resp_retcode: c_int,
}

#[repr(C)]
struct PamConv {
    conv: Option<
        unsafe extern "C" fn(
            c_int,
            *mut *const PamMessage,
            *mut *mut PamResponse,
            *mut c_void,
        ) -> c_int,
    >,
    appdata_ptr: *mut c_void,
}

struct ConversationData {
    account: CString,
    secret: Secret,
}

unsafe extern "C" fn conversation(
    num_msg: c_int,
    messages: *mut *const PamMessage,
    responses: *mut *mut PamResponse,
    appdata: *mut c_void,
) -> c_int {
    if num_msg <= 0 || messages.is_null() || responses.is_null() || appdata.is_null() {
        return PAM_CONV_ERR;
    }
    // SAFETY: PAM passes the array and count for the duration of this call;
    // `appdata` is the `ConversationData` pointer supplied to `pam_start`.
    let data = unsafe { &*(appdata as *const ConversationData) };
    let count = num_msg as usize;
    let array =
        unsafe { nix::libc::calloc(count, std::mem::size_of::<PamResponse>()) } as *mut PamResponse;
    if array.is_null() {
        return PAM_CONV_ERR;
    }
    for index in 0..count {
        // SAFETY: the message array has `count` entries.
        let message = unsafe { *messages.add(index) };
        if message.is_null() {
            continue;
        }
        let style = unsafe { (*message).msg_style };
        let value: Option<&[u8]> = match style {
            PAM_PROMPT_ECHO_OFF => Some(data.secret.as_bytes()),
            PAM_PROMPT_ECHO_ON => Some(data.account.as_bytes()),
            PAM_BINARY_PROMPT => Some(data.secret.as_bytes()),
            PAM_ERROR_MSG | PAM_TEXT_INFO => None,
            _ => None,
        };
        let Some(value) = value else {
            continue;
        };
        let len = value.len();
        let buffer = unsafe { nix::libc::malloc(len + 1) } as *mut u8;
        if buffer.is_null() {
            free_response_array(array, count);
            return PAM_CONV_ERR;
        }
        // SAFETY: `buffer` is `len + 1` bytes; copy the value and terminate.
        unsafe {
            ptr::copy_nonoverlapping(value.as_ptr(), buffer, len);
            *buffer.add(len) = 0;
            (*array.add(index)).resp = buffer as *mut c_char;
        }
    }
    unsafe { *responses = array };
    PAM_SUCCESS
}

fn free_response_array(array: *mut PamResponse, count: usize) {
    for index in 0..count {
        // SAFETY: every entry was allocated by this module or left null.
        let entry = unsafe { &*array.add(index) };
        if !entry.resp.is_null() {
            unsafe { nix::libc::free(entry.resp as *mut c_void) };
        }
    }
    unsafe { nix::libc::free(array as *mut c_void) };
}

type FnStart =
    unsafe extern "C" fn(*const c_char, *const c_char, *const PamConv, *mut *mut c_void) -> c_int;
type FnStartConfdir = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    *const PamConv,
    *const c_char,
    *mut *mut c_void,
) -> c_int;
type FnEnd = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnAuth = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnSetCred = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnOpenSession = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnCloseSession = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnGetEnvList = unsafe extern "C" fn(*mut c_void) -> *mut *mut c_char;

struct LibPam {
    _lib: Arc<DynLib>,
    start: FnStart,
    start_confdir: Option<FnStartConfdir>,
    end: FnEnd,
    authenticate: FnAuth,
    acct_mgmt: FnAuth,
    setcred: FnSetCred,
    open_session: FnOpenSession,
    close_session: FnCloseSession,
    getenvlist: Option<FnGetEnvList>,
}

// PAM's global functions are safe to call concurrently with distinct
// `pam_handle_t` values; the conversation callback only reads its own data.
unsafe impl Send for LibPam {}
unsafe impl Sync for LibPam {}

impl LibPam {
    fn load(library: &str) -> Result<Self, String> {
        let lib = Arc::new(DynLib::open(library)?);
        Self::from_loaded(lib)
    }

    fn from_loaded(lib: Arc<DynLib>) -> Result<Self, String> {
        // SAFETY: every symbol is resolved with the signature declared by
        // <security/pam_appl.h>.
        unsafe {
            let start_confdir = lib.sym("pam_start_confdir").ok();
            Ok(LibPam {
                start: lib.sym("pam_start")?,
                start_confdir,
                end: lib.sym("pam_end")?,
                authenticate: lib.sym("pam_authenticate")?,
                acct_mgmt: lib.sym("pam_acct_mgmt")?,
                setcred: lib.sym("pam_setcred")?,
                open_session: lib.sym("pam_open_session")?,
                close_session: lib.sym("pam_close_session")?,
                getenvlist: lib.sym("pam_getenvlist").ok(),
                _lib: lib,
            })
        }
    }
}

/// Resolve every PAM entry point required to start and run a verified
/// human-login transaction without calling any PAM function. A library that
/// lacks `pam_start_confdir` or any dispatch entry is not a ready execution
/// instance for the declared runtime view.
pub(crate) fn verify_pam_entry_capabilities(library: &Arc<DynLib>) -> Result<(), String> {
    let loaded = LibPam::from_loaded(library.clone())?;
    if loaded.start_confdir.is_none() {
        return Err(
            "PAM library lacks pam_start_confdir for the verified runtime view".to_string(),
        );
    }
    Ok(())
}

pub struct PamSession {
    inner: PamSessionInner,
}

enum PamSessionInner {
    Local {
        lib: Arc<LibPam>,
        handle: *mut c_void,
        open: bool,
        // PAM may invoke the conversation callback during close_session or
        // setcred, so the appdata must outlive the handle until pam_end.
        _conversation: Box<ConversationData>,
    },
    Remote {
        close: Option<Box<dyn FnOnce() + Send>>,
    },
}

unsafe impl Send for PamSession {}

impl PamSession {
    /// Wrap a session handle whose PAM transaction lives in the supervised
    /// execution instance; `close` talks only to that instance.
    pub fn remote(close: Box<dyn FnOnce() + Send>) -> Self {
        PamSession {
            inner: PamSessionInner::Remote { close: Some(close) },
        }
    }

    pub fn close(&mut self) {
        let current = std::mem::replace(&mut self.inner, PamSessionInner::Remote { close: None });
        match current {
            PamSessionInner::Local {
                lib,
                handle,
                open,
                _conversation,
            } => {
                if !open {
                    return;
                }
                // SAFETY: the handle is live until `pam_end` below; close the
                // session before deleting credentials and ending the PAM
                // transaction.
                unsafe {
                    let _ = (lib.close_session)(handle, 0);
                    let _ = (lib.setcred)(handle, PAM_DELETE_CRED);
                    let _ = (lib.end)(handle, PAM_SUCCESS);
                }
            }
            PamSessionInner::Remote { close } => {
                if let Some(close) = close {
                    close();
                }
            }
        }
    }
}

impl Drop for PamSession {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct PamAuthenticator {
    library: String,
    lib: std::sync::OnceLock<Arc<LibPam>>,
    service: CString,
    confdir: Option<CString>,
}

impl PamAuthenticator {
    /// Construct the deferred human-login PAM authority. Constructing it must
    /// not load or probe the login stack: the daemon may build this before a
    /// submission, and probing at startup would decide availability for an
    /// authentication that never happened.
    pub fn new(service: &str) -> Result<Self, String> {
        let service = CString::new(service).map_err(|_| "invalid PAM service name".to_string())?;
        if service.as_bytes().is_empty()
            || service.as_bytes().contains(&b'/')
            || service
                .as_bytes()
                .iter()
                .any(|byte| byte.is_ascii_whitespace())
        {
            return Err("invalid PAM service name".to_string());
        }
        Ok(PamAuthenticator {
            library: "libpam.so.0".to_string(),
            lib: std::sync::OnceLock::new(),
            service,
            confdir: None,
        })
    }

    pub fn load_from(library: &str, service: &str) -> Result<Self, String> {
        let service = CString::new(service).map_err(|_| "invalid PAM service name".to_string())?;
        let authenticator = PamAuthenticator {
            library: library.to_string(),
            lib: std::sync::OnceLock::new(),
            service,
            confdir: None,
        };
        let _ = authenticator.library()?;
        Ok(authenticator)
    }

    /// Build the PAM authority from a library object the caller already
    /// verified and loaded. When a policy view is supplied, PAM must start
    /// from that exact directory under the declared service name instead of
    /// falling back to the platform default service stack. The view is a
    /// process-local sealed view whose `<service>` entry is redirected to the
    /// verified effective policy descriptor, so both the bytes PAM reads and
    /// the transaction's `PAM_SERVICE` identity stay bound to the declared
    /// deployment service.
    pub fn from_loaded_library(
        library: Arc<DynLib>,
        service: &str,
        policy_view: Option<(&Path, &str)>,
    ) -> Result<Self, String> {
        let service = CString::new(service).map_err(|_| "invalid PAM service name".to_string())?;
        if service.as_bytes().is_empty()
            || service.as_bytes().contains(&b'/')
            || service
                .as_bytes()
                .iter()
                .any(|byte| byte.is_ascii_whitespace())
        {
            return Err("invalid PAM service name".to_string());
        }
        let confdir = match policy_view {
            Some((path, entry)) => {
                let confdir = CString::new(path.as_os_str().as_encoded_bytes())
                    .map_err(|_| "invalid PAM configuration directory".to_string())?;
                let policy_entry =
                    CString::new(entry).map_err(|_| "invalid PAM policy entry".to_string())?;
                if policy_entry.as_bytes() != service.as_bytes() {
                    return Err("PAM policy entry must match the declared PAM service".to_string());
                }
                Some(confdir)
            }
            None => None,
        };
        let loaded = Arc::new(LibPam::from_loaded(library)?);
        if confdir.is_some() && loaded.start_confdir.is_none() {
            return Err(
                "PAM library lacks pam_start_confdir for the verified runtime view".to_string(),
            );
        }
        let authenticator = PamAuthenticator {
            library: String::new(),
            lib: std::sync::OnceLock::new(),
            service,
            confdir,
        };
        let _ = authenticator.lib.set(loaded);
        Ok(authenticator)
    }

    fn library(&self) -> Result<&Arc<LibPam>, String> {
        if let Some(lib) = self.lib.get() {
            return Ok(lib);
        }
        let loaded = Arc::new(LibPam::load(&self.library)?);
        let _ = self.lib.set(loaded);
        self.lib
            .get()
            .ok_or_else(|| "PAM library unavailable".to_string())
    }

    pub fn service_name(&self) -> &str {
        self.service.to_str().unwrap_or_default()
    }
}

pub struct PamPending {
    lib: Arc<LibPam>,
    handle: *mut c_void,
    // PAM may invoke the conversation during `pam_end`, so the appdata must
    // outlive the handle until the transaction ends.
    data: Option<Box<ConversationData>>,
    account: String,
    purpose: AuthPurpose,
}

unsafe impl Send for PamPending {}

impl Drop for PamPending {
    fn drop(&mut self) {
        let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
        if !handle.is_null() {
            // SAFETY: the handle was returned by `pam_start` and has not been
            // ended; `data` is dropped after this body.
            unsafe { (self.lib.end)(handle, PAM_ABORT) };
        }
    }
}

impl PamPending {
    pub fn authenticate(&mut self) -> AuthDecision {
        if self.handle.is_null() {
            return AuthDecision::Unavailable("pam transaction ended".to_string());
        }
        // SAFETY: the handle is live and owned by this pending transaction.
        let auth = unsafe { (self.lib.authenticate)(self.handle, 0) };
        if auth != PAM_SUCCESS {
            self.end_with(auth);
            return classify_direct(auth);
        }
        let acct = unsafe { (self.lib.acct_mgmt)(self.handle, 0) };
        if acct != PAM_SUCCESS {
            self.end_with(acct);
            return classify_direct(acct);
        }
        match User::from_name(&self.account) {
            Ok(Some(user)) => AuthDecision::Success {
                identity: UserIdentity {
                    name: user.name,
                    uid: user.uid.as_raw(),
                    gid: user.gid.as_raw(),
                    home: user.dir,
                    shell: user.shell,
                    pam_env: Vec::new(),
                    account_fact: None,
                },
                session: None,
            },
            Ok(None) => {
                self.end_with(PAM_USER_UNKNOWN);
                AuthDecision::Denied
            }
            Err(err) => {
                self.end_with(PAM_SYSTEM_ERR_CODE);
                AuthDecision::Unavailable(format!("user lookup: {err}"))
            }
        }
    }

    pub fn establish_cred(&mut self) -> c_int {
        if self.handle.is_null() {
            return PAM_ABORT;
        }
        // SAFETY: the handle is live until the transaction ends.
        unsafe { (self.lib.setcred)(self.handle, PAM_ESTABLISH_CRED) }
    }

    pub fn delete_cred(&mut self) -> c_int {
        if self.handle.is_null() {
            return PAM_ABORT;
        }
        // SAFETY: the handle is live until the transaction ends.
        unsafe { (self.lib.setcred)(self.handle, PAM_DELETE_CRED) }
    }

    pub fn open_session(&mut self) -> c_int {
        if self.handle.is_null() {
            return PAM_ABORT;
        }
        // The design limits PAM elevation to the session lifecycle. Only this
        // single `pam_open_session` dispatch runs under euid 0; authentication
        // and `establish_cred` remain at the service identity.
        let original = nix::unistd::geteuid();
        let dumpable = capture_dumpable();
        self.open_session_elevated(
            || {
                if original.is_root() {
                    Ok(())
                } else {
                    nix::unistd::seteuid(nix::unistd::Uid::from_raw(0))
                        .map_err(|err| format!("PAM session elevation failed: {err}"))
                }
            },
            pam_privilege_restore(original, dumpable),
        )
    }

    fn open_session_elevated(
        &mut self,
        elevate: impl FnOnce() -> Result<(), String>,
        restore: impl FnOnce() -> Result<(), PrivilegeRestoreError>,
    ) -> c_int {
        if self.handle.is_null() {
            return PAM_ABORT;
        }
        if elevate().is_err() {
            return PAM_SYSTEM_ERR_CODE;
        }
        // SAFETY: the handle is live until the transaction ends.
        let status = unsafe { (self.lib.open_session)(self.handle, 0) };
        match restore() {
            Ok(()) => status,
            Err(PrivilegeRestoreError::Dumpable) => {
                let _ = self.close_session();
                let _ = self.delete_cred();
                let _ = self.end_with(PAM_ABORT);
                PAM_SYSTEM_ERR_CODE
            }
            Err(PrivilegeRestoreError::Uid) => {
                // The service identity was not restored, so this instance may
                // still run with euid 0. Report a distinct status so the
                // authority loop stops serving instead of taking another
                // request, and tear the transaction down before returning.
                let _ = self.close_session();
                let _ = self.delete_cred();
                let _ = self.end_with(PAM_ABORT);
                PAM_SESSION_RESTORE_FAILED
            }
        }
    }

    pub fn close_session(&mut self) -> c_int {
        if self.handle.is_null() {
            return PAM_ABORT;
        }
        // SAFETY: the handle is live until the transaction ends.
        unsafe { (self.lib.close_session)(self.handle, 0) }
    }

    pub fn read_environment(&mut self) -> Vec<(String, String)> {
        if self.handle.is_null() {
            return Vec::new();
        }
        read_environment(&self.lib, self.handle)
    }

    pub fn end_with(&mut self, status: c_int) -> c_int {
        let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
        if handle.is_null() {
            return PAM_SUCCESS;
        }
        // SAFETY: the handle was returned by `pam_start` and has not ended.
        unsafe { (self.lib.end)(handle, status) }
    }
}

fn capture_dumpable() -> i32 {
    // SAFETY: PR_GET_DUMPABLE takes no pointer arguments.
    unsafe { nix::libc::prctl(nix::libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }
}

fn restore_dumpable(dumpable: i32) -> Result<(), String> {
    // SAFETY: PR_SET_DUMPABLE takes no pointer arguments.
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_DUMPABLE, dumpable, 0, 0, 0) } != 0 {
        return Err(format!(
            "PAM dumpable restore failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrivilegeRestoreError {
    /// `seteuid` back to the service UID failed; the process may still hold
    /// euid 0.
    Uid,
    /// Only the dumpable flag could not be restored; the effective UID is
    /// already back to the service identity.
    Dumpable,
}

fn pam_privilege_restore(
    original: nix::unistd::Uid,
    dumpable: i32,
) -> impl Fn() -> Result<(), PrivilegeRestoreError> {
    move || {
        if original.is_root() {
            Ok(())
        } else {
            nix::unistd::seteuid(original).map_err(|_| PrivilegeRestoreError::Uid)?;
            restore_dumpable(dumpable).map_err(|_| PrivilegeRestoreError::Dumpable)
        }
    }
}

impl PendingAuthentication for PamPending {
    fn pam_pending(&mut self) -> Option<&mut PamPending> {
        Some(self)
    }

    fn finish(mut self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision {
        let identity = match self.authenticate() {
            AuthDecision::Success { identity, .. } => identity,
            decision => return decision,
        };
        if self.purpose == AuthPurpose::Unlock {
            let allowed = permit.permit(AuthStage::Session, &mut || 0).is_some();
            self.end_with(if allowed { PAM_SUCCESS } else { PAM_ABORT });
            if !allowed {
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
            return AuthDecision::Success {
                identity,
                session: None,
            };
        }
        let setcred = match permit.permit(AuthStage::Credentials, &mut || self.establish_cred()) {
            Some(result) => result,
            None => {
                self.end_with(PAM_ABORT);
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
        };
        if setcred != PAM_SUCCESS && setcred != PAM_IGNORE {
            self.end_with(setcred);
            return classify_direct(setcred);
        }
        let opened = match permit.permit(AuthStage::Session, &mut || self.open_session()) {
            Some(result) => result,
            None => {
                // The credentials were established before the attempt was
                // withdrawn; delete them and never open the session.
                let _ = self.delete_cred();
                self.end_with(PAM_ABORT);
                return AuthDecision::Unavailable("attempt is no longer current".to_string());
            }
        };
        if opened != PAM_SUCCESS && opened != PAM_IGNORE {
            let _ = self.delete_cred();
            self.end_with(opened);
            return classify_direct(opened);
        }
        let pam_env = self.read_environment();
        let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
        AuthDecision::Success {
            identity: UserIdentity {
                pam_env,
                ..identity
            },
            session: Some(PamSession {
                inner: PamSessionInner::Local {
                    lib: self.lib.clone(),
                    handle,
                    open: true,
                    _conversation: self.data.take().expect("conversation data"),
                },
            }),
        }
    }
}

fn end(lib: &LibPam, handle: *mut c_void, status: c_int) -> c_int {
    // SAFETY: the handle is live and `lib` outlives it for this call.
    unsafe { (lib.end)(handle, status) }
}

/// Environment a narrow anchor is allowed to hand to its dedicated greeter
/// PAM stack. Only the trusted deployment's real SystemSeat and, when the
/// platform gave one, a real VT/TTY are set; no account, class, seat or VT is
/// ever inherited from the caller's environment.
pub fn greeter_session_environment(
    system_seat: &str,
    vt: Option<u32>,
) -> Result<Vec<(String, String)>, String> {
    if system_seat.is_empty() || system_seat.contains(char::is_whitespace) {
        return Err("target SystemSeat must be a non-empty platform seat name".to_string());
    }
    let mut environment = vec![
        ("XDG_SEAT".to_string(), system_seat.to_string()),
        (
            "XDG_SESSION_CLASS".to_string(),
            GREETER_SESSION_CLASS.to_string(),
        ),
    ];
    if let Some(vt) = vt {
        if vt == 0 {
            return Err("a VT-bearing seat must name a real positive VT".to_string());
        }
        environment.push(("XDG_VTNR".to_string(), vt.to_string()));
        environment.push(("XDG_TTY".to_string(), format!("/dev/tty{vt}")));
    }
    Ok(environment)
}

/// Replace any caller-supplied seat/session identity with the trusted values
/// before entering the greeter PAM stack. PAM modules such as `pam_systemd`
/// read these variables from the process environment.
pub fn apply_greeter_session_environment(system_seat: &str, vt: Option<u32>) -> Result<(), String> {
    let trusted = greeter_session_environment(system_seat, vt)?;
    let inherited: Vec<String> = std::env::vars()
        .map(|(key, _)| key)
        .filter(|key| {
            key.starts_with("XDG_")
                || key.starts_with("PAM_")
                || matches!(
                    key.as_str(),
                    "DISPLAY" | "WAYLAND_DISPLAY" | "XAUTHORITY" | "XDG_RUNTIME_DIR"
                )
        })
        .collect();
    for key in inherited {
        std::env::remove_var(key);
    }
    for (key, value) in trusted {
        std::env::set_var(key, value);
    }
    Ok(())
}

#[repr(C)]
struct GreeterConversationData {
    account: CString,
}

unsafe extern "C" fn greeter_conversation(
    num_msg: c_int,
    messages: *mut *const PamMessage,
    responses: *mut *mut PamResponse,
    appdata: *mut c_void,
) -> c_int {
    if num_msg <= 0 || messages.is_null() || responses.is_null() || appdata.is_null() {
        return PAM_CONV_ERR;
    }
    // SAFETY: PAM supplies the array and count for this call; `appdata` is the
    // `GreeterConversationData` handed to `pam_start`.
    let data = unsafe { &*(appdata as *const GreeterConversationData) };
    let count = num_msg as usize;
    let array =
        unsafe { nix::libc::calloc(count, std::mem::size_of::<PamResponse>()) } as *mut PamResponse;
    if array.is_null() {
        return PAM_CONV_ERR;
    }
    for index in 0..count {
        let message = unsafe { *messages.add(index) };
        if message.is_null() {
            continue;
        }
        let style = unsafe { (*message).msg_style };
        let value: &[u8] = match style {
            // The device session stack never verifies or prompts a user
            // password; refusing the prompt keeps a misconfigured stack from
            // turning the anchor into a login prompt.
            PAM_PROMPT_ECHO_OFF | PAM_BINARY_PROMPT => {
                free_response_array(array, count);
                return PAM_CONV_ERR;
            }
            PAM_PROMPT_ECHO_ON => data.account.as_bytes(),
            _ => continue,
        };
        let len = value.len();
        let buffer = unsafe { nix::libc::malloc(len + 1) } as *mut u8;
        if buffer.is_null() {
            free_response_array(array, count);
            return PAM_CONV_ERR;
        }
        unsafe {
            ptr::copy_nonoverlapping(value.as_ptr(), buffer, len);
            *buffer.add(len) = 0;
            (*array.add(index)).resp = buffer as *mut c_char;
        }
    }
    unsafe { *responses = array };
    PAM_SUCCESS
}

/// The paired close result of the anchor's one greeter/device PAM handle.
///
/// Reconciliation consumes this as a separate closing fact: the logind
/// Session disappearing does not prove that the same PAM handle was closed.
/// Failures keep their raw PAM status so the anchor can report them and the
/// caller can refuse to delete the isolation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GreeterSessionClose {
    pub close_session: c_int,
    pub setcred: c_int,
    pub end: c_int,
}

impl GreeterSessionClose {
    /// `pam_close_session` must unregister the session and `pam_end` must end
    /// the transaction; `pam_setcred(PAM_DELETE_CRED)` may be ignored by a
    /// stack with no credential module.
    pub fn closed(&self) -> bool {
        self.close_session == PAM_SUCCESS
            && (self.setcred == PAM_SUCCESS || self.setcred == PAM_IGNORE)
            && self.end == PAM_SUCCESS
    }
}

/// Cleanup statuses of a greeter PAM handle whose session was opened but
/// never registered with logind. Reconciliation consumes this as a separate
/// unsettled fact: the missing Session ID alone says nothing about whether
/// the already-opened PAM handle was closed and ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsettledGreeterSession {
    pub close_session: c_int,
    pub end: c_int,
}

impl UnsettledGreeterSession {
    /// Both cleanup calls must succeed before the opened handle counts as
    /// closed; either failure stays an unsettled record.
    pub fn closed(&self) -> bool {
        self.close_session == PAM_SUCCESS && self.end == PAM_SUCCESS
    }
}

/// Failure to open the greeter device session. A missing logind Session ID
/// keeps the raw close/end statuses instead of collapsing into a plain string
/// error so the anchor can report an unsettled session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreeterSessionOpenError {
    /// No opened PAM session exists; no cleanup obligation remains.
    Unavailable(String),
    /// PAM opened a session but the stack did not register a logind Session
    /// ID; the handle was closed and ended with these raw statuses.
    Unsettled(UnsettledGreeterSession),
}

impl std::fmt::Display for GreeterSessionOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GreeterSessionOpenError::Unavailable(reason) => write!(f, "{reason}"),
            GreeterSessionOpenError::Unsettled(status) => write!(
                f,
                "pam greeter stack did not register a logind Session \
                 (pam_close_session={}, pam_end={})",
                status.close_session, status.end
            ),
        }
    }
}

impl std::error::Error for GreeterSessionOpenError {}

/// A dedicated greeter/device session held by a narrow anchor. It never
/// authenticates a user, holds no device fd, no credential, no graphics and
/// no controller role; it only opens and closes the one logind Session the
/// deployment's greeter PAM stack registers.
pub struct GreeterDeviceSession {
    lib: Arc<LibPam>,
    handle: *mut c_void,
    close: Option<GreeterSessionClose>,
    session_id: String,
    environment: Vec<(String, String)>,
    _conversation: Box<GreeterConversationData>,
}

unsafe impl Send for GreeterDeviceSession {}

impl GreeterDeviceSession {
    pub fn open(service: &str, account: &str) -> Result<Self, GreeterSessionOpenError> {
        let lib =
            Arc::new(LibPam::load("libpam.so.0").map_err(GreeterSessionOpenError::Unavailable)?);
        Self::open_with_lib(lib, service, account)
    }

    /// Open the dedicated greeter transaction from a verified, sealed PAM
    /// view. `pam_start_confdir` runs with the caller's real identity; only
    /// the single `pam_open_session` dispatch is bracketed by the caller's
    /// elevation and immediate restore closures.
    pub fn open_verified_with_elevation(
        library: Arc<DynLib>,
        service: &str,
        policy_view: (&Path, &str),
        account: &str,
        elevate: impl FnOnce() -> Result<(), String>,
        restore: impl FnOnce() -> Result<(), String>,
    ) -> Result<Self, GreeterSessionOpenError> {
        let lib =
            Arc::new(LibPam::from_loaded(library).map_err(GreeterSessionOpenError::Unavailable)?);
        Self::open_verified_with_lib(lib, service, policy_view, account, elevate, restore)
    }

    fn open_verified_with_lib(
        lib: Arc<LibPam>,
        service: &str,
        policy_view: (&Path, &str),
        account: &str,
        elevate: impl FnOnce() -> Result<(), String>,
        restore: impl FnOnce() -> Result<(), String>,
    ) -> Result<Self, GreeterSessionOpenError> {
        let (confdir, entry) = policy_view;
        if entry != service {
            return Err(GreeterSessionOpenError::Unavailable(
                "PAM policy entry must match the declared greeter service".to_string(),
            ));
        }
        let service_c = CString::new(service)
            .map_err(|_| GreeterSessionOpenError::Unavailable("invalid PAM service".to_string()))?;
        let account_c = CString::new(account)
            .map_err(|_| GreeterSessionOpenError::Unavailable("invalid account".to_string()))?;
        let confdir_c = CString::new(confdir.as_os_str().as_encoded_bytes())
            .map_err(|_| GreeterSessionOpenError::Unavailable("invalid PAM confdir".to_string()))?;
        if service.is_empty() || account.is_empty() {
            return Err(GreeterSessionOpenError::Unavailable(
                "greeter PAM service and account are required".to_string(),
            ));
        }
        let start_confdir = lib.start_confdir.ok_or_else(|| {
            GreeterSessionOpenError::Unavailable(
                "PAM library lacks pam_start_confdir for the verified runtime view".to_string(),
            )
        })?;
        let data = Box::new(GreeterConversationData {
            account: account_c.clone(),
        });
        let conv = PamConv {
            conv: Some(greeter_conversation),
            appdata_ptr: (&*data as *const GreeterConversationData as *mut GreeterConversationData)
                .cast(),
        };
        let mut handle: *mut c_void = ptr::null_mut();
        // SAFETY: service, account and confdir are valid C strings; conv and
        // its appdata outlive the handle below.
        let started = unsafe {
            start_confdir(
                service_c.as_ptr(),
                account_c.as_ptr(),
                &conv,
                confdir_c.as_ptr(),
                &mut handle,
            )
        };
        if started != PAM_SUCCESS || handle.is_null() {
            if !handle.is_null() {
                end(&lib, handle, started);
            }
            return Err(GreeterSessionOpenError::Unavailable(format!(
                "pam_start_confdir status {started}"
            )));
        }
        if let Err(err) = elevate() {
            end(&lib, handle, PAM_ABORT);
            return Err(GreeterSessionOpenError::Unavailable(err));
        }
        // SAFETY: the handle was started above and remains live.
        let opened = unsafe { (lib.open_session)(handle, 0) };
        if let Err(err) = restore() {
            // SAFETY: the handle is still live. Best-effort teardown runs
            // before reporting the failed privilege restore.
            let _ = unsafe { (lib.close_session)(handle, 0) };
            let _ = unsafe { (lib.setcred)(handle, PAM_DELETE_CRED) };
            let _ = end(&lib, handle, PAM_ABORT);
            return Err(GreeterSessionOpenError::Unavailable(err));
        }
        if opened != PAM_SUCCESS && opened != PAM_IGNORE {
            end(&lib, handle, opened);
            return Err(GreeterSessionOpenError::Unavailable(format!(
                "pam_open_session status {opened}"
            )));
        }
        let environment = read_environment(&lib, handle);
        let Some(session_id) = environment
            .iter()
            .find(|(key, _)| key == "XDG_SESSION_ID")
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
        else {
            let close_session = unsafe { (lib.close_session)(handle, 0) };
            let end_status = end(&lib, handle, PAM_ABORT);
            return Err(GreeterSessionOpenError::Unsettled(
                UnsettledGreeterSession {
                    close_session,
                    end: end_status,
                },
            ));
        };
        Ok(GreeterDeviceSession {
            lib,
            handle,
            close: None,
            session_id,
            environment,
            _conversation: data,
        })
    }

    fn open_with_lib(
        lib: Arc<LibPam>,
        service: &str,
        account: &str,
    ) -> Result<Self, GreeterSessionOpenError> {
        let service_c = CString::new(service)
            .map_err(|_| GreeterSessionOpenError::Unavailable("invalid PAM service".to_string()))?;
        let account_c = CString::new(account)
            .map_err(|_| GreeterSessionOpenError::Unavailable("invalid account".to_string()))?;
        if service.is_empty() || account.is_empty() {
            return Err(GreeterSessionOpenError::Unavailable(
                "greeter PAM service and account are required".to_string(),
            ));
        }
        let data = Box::new(GreeterConversationData {
            account: account_c.clone(),
        });
        let conv = PamConv {
            conv: Some(greeter_conversation),
            appdata_ptr: (&*data as *const GreeterConversationData as *mut GreeterConversationData)
                .cast(),
        };
        let mut handle: *mut c_void = ptr::null_mut();
        let status =
            unsafe { (lib.start)(service_c.as_ptr(), account_c.as_ptr(), &conv, &mut handle) };
        if status != PAM_SUCCESS || handle.is_null() {
            if !handle.is_null() {
                end(&lib, handle, status);
            }
            return Err(GreeterSessionOpenError::Unavailable(format!(
                "pam_start status {status}"
            )));
        }
        let opened = unsafe { (lib.open_session)(handle, 0) };
        if opened != PAM_SUCCESS && opened != PAM_IGNORE {
            end(&lib, handle, opened);
            return Err(GreeterSessionOpenError::Unavailable(format!(
                "pam_open_session status {opened}"
            )));
        }
        let environment = read_environment(&lib, handle);
        let Some(session_id) = environment
            .iter()
            .find(|(key, _)| key == "XDG_SESSION_ID")
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
        else {
            // PAM success without a registered Session is not success. Keep
            // the raw close/end statuses so callers can record an unsettled
            // session instead of a plain error string.
            let close_session = unsafe { (lib.close_session)(handle, 0) };
            let end_status = end(&lib, handle, PAM_ABORT);
            return Err(GreeterSessionOpenError::Unsettled(
                UnsettledGreeterSession {
                    close_session,
                    end: end_status,
                },
            ));
        };
        Ok(GreeterDeviceSession {
            lib,
            handle,
            close: None,
            session_id,
            environment,
            _conversation: data,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn environment(&self) -> &[(String, String)] {
        &self.environment
    }

    /// Close the handle once and return the paired PAM close statuses. A
    /// repeated call reports the same recorded fact instead of claiming a
    /// second close.
    pub fn close(&mut self) -> GreeterSessionClose {
        if let Some(close) = self.close {
            return close;
        }
        // SAFETY: the handle is live until `pam_end` below; the conversation
        // data outlives the handle inside this struct.
        let close = unsafe {
            let close_session = (self.lib.close_session)(self.handle, 0);
            let setcred = (self.lib.setcred)(self.handle, PAM_DELETE_CRED);
            let end = (self.lib.end)(self.handle, PAM_SUCCESS);
            GreeterSessionClose {
                close_session,
                setcred,
                end,
            }
        };
        self.close = Some(close);
        close
    }
}

impl Drop for GreeterDeviceSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Authenticator for PamAuthenticator {
    /// The PAM transaction is started here, under the caller's start gate, so
    /// a stop that wins the gate cannot enter a new `pam_start`. Everything
    /// that can block runs in `finish`.
    fn start(&self, request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
        if request.account.is_empty()
            || request.account.len() > 256
            || request.account.contains('\0')
        {
            return Err("invalid account".to_string());
        }
        let account_c =
            CString::new(request.account.as_bytes()).map_err(|_| "invalid account".to_string())?;
        let data = Box::new(ConversationData {
            account: account_c.clone(),
            secret: request.secret,
        });
        let conv = PamConv {
            conv: Some(conversation),
            appdata_ptr: (&*data as *const ConversationData as *mut ConversationData).cast(),
        };
        let mut handle: *mut c_void = ptr::null_mut();
        let lib = self.library()?;
        let requested_service = CString::new(request.pam_service.as_bytes())
            .map_err(|_| "invalid PAM service name".to_string())?;
        let service = if request.pam_service.is_empty() {
            &self.service
        } else {
            &requested_service
        };
        if self.confdir.is_some() && service.as_bytes() != self.service.as_bytes() {
            return Err("PAM request service does not match the verified runtime view".to_string());
        }
        // SAFETY: the service and account are valid C strings; `conv` and its
        // appdata live inside the returned pending transaction.
        let status = match &self.confdir {
            Some(confdir) => {
                let Some(start_confdir) = lib.start_confdir else {
                    return Err(
                        "PAM library lacks pam_start_confdir for the verified runtime view"
                            .to_string(),
                    );
                };
                // SAFETY: service, account and confdir are valid C strings;
                // conv and its appdata live inside the returned pending
                // transaction.
                unsafe {
                    start_confdir(
                        service.as_ptr(),
                        account_c.as_ptr(),
                        &conv,
                        confdir.as_ptr(),
                        &mut handle,
                    )
                }
            }
            None => {
                // SAFETY: service and account are valid C strings; conv and
                // its appdata live inside the returned pending transaction.
                unsafe { (lib.start)(service.as_ptr(), account_c.as_ptr(), &conv, &mut handle) }
            }
        };
        if status != PAM_SUCCESS || handle.is_null() {
            if !handle.is_null() {
                end(lib, handle, status);
            }
            return Err(format!("pam_start status {status}"));
        }
        Ok(Box::new(PamPending {
            lib: lib.clone(),
            handle,
            data: Some(data),
            account: request.account,
            purpose: request.purpose,
        }))
    }

    fn service_name(&self) -> Option<&str> {
        Some(self.service.to_str().unwrap_or_default())
    }

    fn authority_available(&self) -> bool {
        // A service name, a PAM stack file's owner/mode or a successful
        // dlopen does not prove the current human-login authority is live.
        // Until an independent live authority proof exists, the production
        // PAM authenticator stays fail-closed; tests inject an authority with
        // its own observation of that fact.
        false
    }
}

// PAM status values that are not part of the public mapping still need a
// concrete end status when user lookup has already consumed the handle.
const PAM_SYSTEM_ERR_CODE: c_int = 4;

fn read_environment(lib: &LibPam, handle: *mut c_void) -> Vec<(String, String)> {
    let Some(getenvlist) = lib.getenvlist else {
        return Vec::new();
    };
    // SAFETY: `pam_getenvlist` returns a null-terminated, malloc-owned list.
    let list = unsafe { getenvlist(handle) };
    if list.is_null() {
        return Vec::new();
    }
    let mut values = Vec::new();
    let mut index = 0usize;
    loop {
        let entry = unsafe { *list.add(index) };
        if entry.is_null() {
            break;
        }
        // SAFETY: each entry is a NUL-terminated string owned by PAM.
        let text = unsafe { CStr::from_ptr(entry) }.to_string_lossy();
        if let Some((key, value)) = text.split_once('=') {
            if !key.is_empty() {
                values.push((key.to_string(), value.to_string()));
            }
        }
        unsafe { nix::libc::free(entry as *mut c_void) };
        index += 1;
    }
    unsafe { nix::libc::free(list as *mut c_void) };
    values
}

fn classify_direct(status: c_int) -> AuthDecision {
    match status {
        PAM_AUTH_ERR
        | PAM_USER_UNKNOWN
        | PAM_MAXTRIES
        | PAM_ACCT_EXPIRED
        | PAM_PERM_DENIED
        | PAM_CRED_INSUFFICIENT => AuthDecision::Denied,
        PAM_AUTHINFO_UNAVAIL | PAM_CONV_ERR | PAM_ABORT => {
            AuthDecision::Unavailable(format!("pam status {status}"))
        }
        _ => AuthDecision::Unavailable(format!("pam status {status}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_is_zeroized_on_clear_and_drop() {
        let mut secret = Secret::from_bytes(b"correct horse battery staple".to_vec());
        assert_eq!(secret.len(), 28);
        secret.clear();
        assert!(secret.is_empty());
        // The bytes are overwritten before the allocation is released; the
        // type has no Debug implementation that could print them.
        let mut secret = Secret::from_bytes(b"erase me".to_vec());
        assert_eq!(secret.as_bytes(), b"erase me");
        secret.clear();
        assert!(secret.as_bytes().is_empty());
    }

    #[test]
    fn pam_establish_credential_flag_matches_the_pam_abi() {
        assert_eq!(PAM_ESTABLISH_CRED, 0x0002);
        assert_eq!(PAM_DELETE_CRED, 0x0004);
    }

    #[test]
    fn pam_status_mapping_distinguishes_denial_from_service_failure() {
        assert!(matches!(
            classify_direct(PAM_AUTH_ERR),
            AuthDecision::Denied
        ));
        assert!(matches!(
            classify_direct(PAM_USER_UNKNOWN),
            AuthDecision::Denied
        ));
        assert!(matches!(
            classify_direct(PAM_AUTHINFO_UNAVAIL),
            AuthDecision::Unavailable(_)
        ));
        assert!(matches!(
            classify_direct(PAM_CONV_ERR),
            AuthDecision::Unavailable(_)
        ));
        assert!(matches!(classify_direct(999), AuthDecision::Unavailable(_)));
    }

    #[test]
    fn missing_pam_library_is_an_unavailable_service() {
        let result = PamAuthenticator::load_from("libseatloom-no-such-pam.so.0", "seatloom");
        assert!(result.is_err());
    }

    #[test]
    fn invalid_service_name_is_rejected() {
        assert!(PamAuthenticator::new("seatloom\0bad").is_err());
    }

    #[test]
    fn empty_and_oversized_accounts_are_denied_before_pam() {
        let Ok(authenticator) = PamAuthenticator::load_from("libpam.so.0", "seatloom") else {
            return;
        };
        for account in [String::new(), "x".repeat(257)] {
            let started = authenticator.start(AuthRequest {
                account,
                secret: Secret::from_bytes(b"secret".to_vec()),
                seat_id: 1,
                seat_generation: 1,
                challenge_id: 1,
                challenge_generation: 1,
                purpose: AuthPurpose::Login,
                pam_service: String::new(),
                view_generation: 1,
                attempt_id: 1,
                config_generation: "gen-1".to_string(),
            });
            assert!(started.is_err());
        }
    }

    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
    use std::sync::Mutex;

    static STUB_LOCK: Mutex<()> = Mutex::new(());
    static CLOSE_SESSION_STATUS: AtomicI32 = AtomicI32::new(PAM_SUCCESS);
    static SETCRED_STATUS: AtomicI32 = AtomicI32::new(PAM_SUCCESS);
    static END_STATUS: AtomicI32 = AtomicI32::new(PAM_SUCCESS);
    static CLOSE_SESSION_CALLS: AtomicUsize = AtomicUsize::new(0);
    static SETCRED_CALLS: AtomicUsize = AtomicUsize::new(0);
    static END_CALLS: AtomicUsize = AtomicUsize::new(0);
    static START_CONFDIR_CALLS: AtomicUsize = AtomicUsize::new(0);
    static OPEN_SESSION_CALLS: AtomicUsize = AtomicUsize::new(0);
    static START_CONFDIR_SAW_ELEVATED: AtomicBool = AtomicBool::new(false);
    static OPEN_SESSION_SAW_ELEVATED: AtomicBool = AtomicBool::new(false);
    static CLOSE_SESSION_SAW_ELEVATED: AtomicBool = AtomicBool::new(false);
    static TEST_ELEVATED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn stub_start(
        _service: *const c_char,
        _account: *const c_char,
        _conv: *const PamConv,
        handle: *mut *mut c_void,
    ) -> c_int {
        *handle = std::ptr::dangling_mut::<c_void>();
        PAM_SUCCESS
    }

    unsafe extern "C" fn stub_start_confdir(
        _service: *const c_char,
        _account: *const c_char,
        _conv: *const PamConv,
        _confdir: *const c_char,
        handle: *mut *mut c_void,
    ) -> c_int {
        START_CONFDIR_CALLS.fetch_add(1, Ordering::SeqCst);
        START_CONFDIR_SAW_ELEVATED.store(TEST_ELEVATED.load(Ordering::SeqCst), Ordering::SeqCst);
        *handle = std::ptr::dangling_mut::<c_void>();
        PAM_SUCCESS
    }

    unsafe extern "C" fn stub_end(_handle: *mut c_void, _status: c_int) -> c_int {
        END_CALLS.fetch_add(1, Ordering::SeqCst);
        END_STATUS.load(Ordering::SeqCst)
    }

    unsafe extern "C" fn stub_auth(_handle: *mut c_void, _flags: c_int) -> c_int {
        PAM_SUCCESS
    }

    unsafe extern "C" fn stub_setcred(_handle: *mut c_void, _flags: c_int) -> c_int {
        SETCRED_CALLS.fetch_add(1, Ordering::SeqCst);
        SETCRED_STATUS.load(Ordering::SeqCst)
    }

    unsafe extern "C" fn stub_open_session(_handle: *mut c_void, _flags: c_int) -> c_int {
        OPEN_SESSION_CALLS.fetch_add(1, Ordering::SeqCst);
        OPEN_SESSION_SAW_ELEVATED.store(TEST_ELEVATED.load(Ordering::SeqCst), Ordering::SeqCst);
        PAM_SUCCESS
    }

    unsafe extern "C" fn stub_close_session(_handle: *mut c_void, _flags: c_int) -> c_int {
        CLOSE_SESSION_CALLS.fetch_add(1, Ordering::SeqCst);
        CLOSE_SESSION_SAW_ELEVATED.store(TEST_ELEVATED.load(Ordering::SeqCst), Ordering::SeqCst);
        CLOSE_SESSION_STATUS.load(Ordering::SeqCst)
    }

    fn stub_lib() -> Arc<LibPam> {
        // The stub entry points replace every libpam symbol, so loading any
        // resident shared object suffices to keep the stub independent of a
        // host PAM installation.
        let library = DynLib::open("libc.so.6").expect("libc handle");
        Arc::new(LibPam {
            _lib: Arc::new(library),
            start: stub_start,
            start_confdir: Some(stub_start_confdir),
            end: stub_end,
            authenticate: stub_auth,
            acct_mgmt: stub_auth,
            setcred: stub_setcred,
            open_session: stub_open_session,
            close_session: stub_close_session,
            getenvlist: None,
        })
    }

    fn stub_greeter_session() -> GreeterDeviceSession {
        GreeterDeviceSession {
            lib: stub_lib(),
            handle: std::ptr::dangling_mut::<c_void>(),
            close: None,
            session_id: "1".to_string(),
            environment: Vec::new(),
            _conversation: Box::new(GreeterConversationData {
                account: CString::new("seatloom").unwrap(),
            }),
        }
    }

    #[test]
    fn greeter_session_close_preserves_the_paired_pam_statuses() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let mut session = stub_greeter_session();
        CLOSE_SESSION_STATUS.store(PAM_SYSTEM_ERR_CODE, Ordering::SeqCst);
        SETCRED_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        END_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        CLOSE_SESSION_CALLS.store(0, Ordering::SeqCst);
        END_CALLS.store(0, Ordering::SeqCst);
        let failed = session.close();
        assert_eq!(failed.close_session, PAM_SYSTEM_ERR_CODE);
        assert!(
            !failed.closed(),
            "a failed pam_close_session must not be reported as closed"
        );
        assert_eq!(session.close(), failed);
        assert_eq!(
            CLOSE_SESSION_CALLS.load(Ordering::SeqCst),
            1,
            "a repeated close must report the recorded fact, not retry PAM"
        );
        drop(session);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);

        let mut session = stub_greeter_session();
        CLOSE_SESSION_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        SETCRED_STATUS.store(PAM_IGNORE, Ordering::SeqCst);
        END_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        let closed = session.close();
        assert!(
            closed.closed(),
            "a paired close with PAM_IGNORE setcred is closed"
        );
        assert_eq!(closed.close_session, PAM_SUCCESS);
        assert_eq!(closed.setcred, PAM_IGNORE);
        assert_eq!(closed.end, PAM_SUCCESS);
    }

    #[test]
    fn greeter_session_close_rejects_a_failed_setcred_or_pam_end() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let mut session = stub_greeter_session();
        CLOSE_SESSION_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        SETCRED_STATUS.store(PAM_SYSTEM_ERR_CODE, Ordering::SeqCst);
        END_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        assert!(!session.close().closed());

        let mut session = stub_greeter_session();
        CLOSE_SESSION_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        SETCRED_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        END_STATUS.store(PAM_SYSTEM_ERR_CODE, Ordering::SeqCst);
        assert!(!session.close().closed());
    }

    #[test]
    fn unregistered_greeter_session_keeps_unsettled_cleanup_statuses() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        for (close_status, end_status) in [
            (PAM_SYSTEM_ERR_CODE, PAM_SUCCESS),
            (PAM_SUCCESS, PAM_SYSTEM_ERR_CODE),
        ] {
            CLOSE_SESSION_STATUS.store(close_status, Ordering::SeqCst);
            END_STATUS.store(end_status, Ordering::SeqCst);
            CLOSE_SESSION_CALLS.store(0, Ordering::SeqCst);
            END_CALLS.store(0, Ordering::SeqCst);
            let error = GreeterDeviceSession::open_with_lib(stub_lib(), "seatloom", "seatloom")
                .err()
                .expect("a stack without XDG_SESSION_ID must fail open");
            let GreeterSessionOpenError::Unsettled(status) = error else {
                panic!("missing XDG_SESSION_ID must keep cleanup statuses, got {error:?}");
            };
            assert!(
                !status.closed(),
                "a failed pam_close_session or pam_end must not be reported as closed"
            );
            assert_eq!(status.close_session, close_status);
            assert_eq!(status.end, end_status);
            assert_eq!(CLOSE_SESSION_CALLS.load(Ordering::SeqCst), 1);
            assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);
        }

        CLOSE_SESSION_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        END_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        let error = GreeterDeviceSession::open_with_lib(stub_lib(), "seatloom", "seatloom")
            .err()
            .expect("a stack without XDG_SESSION_ID must fail open");
        let GreeterSessionOpenError::Unsettled(status) = error else {
            panic!("missing XDG_SESSION_ID must keep cleanup statuses, got {error:?}");
        };
        assert!(status.closed(), "both cleanup calls succeeded");
    }

    #[test]
    fn verified_greeter_elevation_covers_only_pam_open_session() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        START_CONFDIR_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_CALLS.store(0, Ordering::SeqCst);
        START_CONFDIR_SAW_ELEVATED.store(true, Ordering::SeqCst);
        OPEN_SESSION_SAW_ELEVATED.store(false, Ordering::SeqCst);
        CLOSE_SESSION_SAW_ELEVATED.store(true, Ordering::SeqCst);
        TEST_ELEVATED.store(false, Ordering::SeqCst);
        CLOSE_SESSION_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        END_STATUS.store(PAM_SUCCESS, Ordering::SeqCst);
        let error = GreeterDeviceSession::open_verified_with_lib(
            stub_lib(),
            "seatloom",
            (Path::new("/run/seatloom/pam"), "seatloom"),
            "seatloom",
            || {
                TEST_ELEVATED.store(true, Ordering::SeqCst);
                Ok(())
            },
            || {
                TEST_ELEVATED.store(false, Ordering::SeqCst);
                Ok(())
            },
        )
        .err()
        .expect("a stub stack without XDG_SESSION_ID must fail open");
        assert!(matches!(error, GreeterSessionOpenError::Unsettled(_)));
        assert_eq!(START_CONFDIR_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(OPEN_SESSION_CALLS.load(Ordering::SeqCst), 1);
        assert!(
            !START_CONFDIR_SAW_ELEVATED.load(Ordering::SeqCst),
            "pam_start_confdir must run before elevation"
        );
        assert!(
            OPEN_SESSION_SAW_ELEVATED.load(Ordering::SeqCst),
            "only pam_open_session runs elevated"
        );
        assert!(
            !CLOSE_SESSION_SAW_ELEVATED.load(Ordering::SeqCst),
            "cleanup must run after the service UID is restored"
        );
        assert!(!TEST_ELEVATED.load(Ordering::SeqCst));
    }

    fn stub_pam_pending() -> PamPending {
        PamPending {
            lib: stub_lib(),
            handle: std::ptr::dangling_mut::<c_void>(),
            data: None,
            account: "alice".to_string(),
            purpose: AuthPurpose::Login,
        }
    }

    #[test]
    fn pam_pending_open_session_elevates_only_pam_open_session() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        OPEN_SESSION_CALLS.store(0, Ordering::SeqCst);
        CLOSE_SESSION_CALLS.store(0, Ordering::SeqCst);
        SETCRED_CALLS.store(0, Ordering::SeqCst);
        END_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_SAW_ELEVATED.store(false, Ordering::SeqCst);
        CLOSE_SESSION_SAW_ELEVATED.store(true, Ordering::SeqCst);
        TEST_ELEVATED.store(false, Ordering::SeqCst);
        let mut pending = stub_pam_pending();
        let status = pending.open_session_elevated(
            || {
                TEST_ELEVATED.store(true, Ordering::SeqCst);
                Ok(())
            },
            || {
                TEST_ELEVATED.store(false, Ordering::SeqCst);
                Ok(())
            },
        );
        assert_eq!(status, PAM_SUCCESS);
        assert_eq!(OPEN_SESSION_CALLS.load(Ordering::SeqCst), 1);
        assert!(
            OPEN_SESSION_SAW_ELEVATED.load(Ordering::SeqCst),
            "only pam_open_session runs elevated"
        );
        assert_eq!(
            CLOSE_SESSION_CALLS.load(Ordering::SeqCst),
            0,
            "a successful open must not run cleanup"
        );
        assert!(!TEST_ELEVATED.load(Ordering::SeqCst));
        drop(pending);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pam_pending_open_session_tears_down_when_privilege_restore_fails() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        OPEN_SESSION_CALLS.store(0, Ordering::SeqCst);
        CLOSE_SESSION_CALLS.store(0, Ordering::SeqCst);
        SETCRED_CALLS.store(0, Ordering::SeqCst);
        END_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_SAW_ELEVATED.store(false, Ordering::SeqCst);
        TEST_ELEVATED.store(false, Ordering::SeqCst);
        let mut pending = stub_pam_pending();
        let status = pending.open_session_elevated(
            || {
                TEST_ELEVATED.store(true, Ordering::SeqCst);
                Ok(())
            },
            || Err(PrivilegeRestoreError::Dumpable),
        );
        assert_eq!(status, PAM_SYSTEM_ERR_CODE);
        assert_eq!(OPEN_SESSION_CALLS.load(Ordering::SeqCst), 1);
        assert!(OPEN_SESSION_SAW_ELEVATED.load(Ordering::SeqCst));
        assert_eq!(CLOSE_SESSION_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(SETCRED_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);
        // The failed restore already ended the transaction.
        drop(pending);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pam_pending_open_session_fails_stop_when_uid_restore_fails() {
        let _guard = STUB_LOCK.lock().unwrap_or_else(|err| err.into_inner());
        OPEN_SESSION_CALLS.store(0, Ordering::SeqCst);
        CLOSE_SESSION_CALLS.store(0, Ordering::SeqCst);
        SETCRED_CALLS.store(0, Ordering::SeqCst);
        END_CALLS.store(0, Ordering::SeqCst);
        OPEN_SESSION_SAW_ELEVATED.store(false, Ordering::SeqCst);
        TEST_ELEVATED.store(false, Ordering::SeqCst);
        let mut pending = stub_pam_pending();
        let status = pending.open_session_elevated(
            || {
                TEST_ELEVATED.store(true, Ordering::SeqCst);
                Ok(())
            },
            || Err(PrivilegeRestoreError::Uid),
        );
        assert_eq!(
            status, PAM_SESSION_RESTORE_FAILED,
            "an unrestored service UID must fail-stop the authority instance"
        );
        assert_eq!(OPEN_SESSION_CALLS.load(Ordering::SeqCst), 1);
        assert!(OPEN_SESSION_SAW_ELEVATED.load(Ordering::SeqCst));
        assert_eq!(CLOSE_SESSION_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(SETCRED_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);
        // The failed restore already ended the transaction.
        drop(pending);
        assert_eq!(END_CALLS.load(Ordering::SeqCst), 1);
    }
}
