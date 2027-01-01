//! Protected human-login PAM runtime view and attempt-bound authority proof.
//!
//! C-71-B1 makes the live PAM execution instance the only issuer of an
//! "authority available" proof. This module carries the immutable runtime view
//! the deployment declares and the binding fields that must match on every
//! proof and PAM message. It performs no PAM operation.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::raw::c_char;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_VIEW_FILE_BYTES: u64 = 16 * 1024 * 1024;
const PROC_FD_DIR: &str = "/proc/self/fd";
const MEMFD_CLOEXEC: u32 = 0x0001;
const MEMFD_ALLOW_SEALING: u32 = 0x0002;

type ViewBytes = std::vec::Vec<u8>;

/// One deployment-declared runtime-view file and its expected digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeViewFile {
    pub path: PathBuf,
    pub sha256: String,
}

impl RuntimeViewFile {
    pub fn new(path: impl Into<PathBuf>, sha256: impl Into<String>) -> Self {
        RuntimeViewFile {
            path: path.into(),
            sha256: sha256.into(),
        }
    }

    /// Validate the declaration shape without touching the filesystem. The
    /// deployment parser calls this so malformed values fail as
    /// `unconfigured` before any Seat is exposed.
    pub fn validate_declaration(&self) -> Result<(), String> {
        if !self.path.is_absolute() {
            return Err("runtime view path must be absolute".to_string());
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("runtime view digest must be 64 hexadecimal characters".to_string());
        }
        Ok(())
    }

    fn protect_directory_chain(&self, service_uid: u32) -> Result<(), String> {
        let Ok(canonical) = std::fs::canonicalize(&self.path) else {
            return Ok(());
        };
        let mut current = canonical.parent();
        while let Some(directory) = current {
            let metadata = std::fs::metadata(directory)
                .map_err(|err| format!("runtime view directory {}: {err}", directory.display()))?;
            if !metadata.is_dir() {
                return Err(format!(
                    "runtime view ancestor {} is not a directory",
                    directory.display()
                ));
            }
            let uid = metadata.uid();
            if uid != 0 && uid != service_uid {
                return Err(format!(
                    "runtime view directory {} is owned by an untrusted UID",
                    directory.display()
                ));
            }
            let mode = metadata.mode();
            if mode & 0o022 != 0 && !(mode & 0o1000 != 0 && uid == 0) {
                return Err(format!(
                    "runtime view directory {} is writable by group or other",
                    directory.display()
                ));
            }
            current = directory.parent();
        }
        Ok(())
    }

    fn read_verified(&self, service_uid: u32) -> Result<(ViewBytes, File), String> {
        self.protect_directory_chain(service_uid)?;
        let mut file = File::open(&self.path)
            .map_err(|err| format!("runtime view file {}: {err}", self.path.display()))?;
        let metadata = file
            .metadata()
            .map_err(|err| format!("runtime view metadata {}: {err}", self.path.display()))?;
        if !metadata.is_file() {
            return Err(format!(
                "runtime view path {} is not a regular file",
                self.path.display()
            ));
        }
        if metadata.len() > MAX_VIEW_FILE_BYTES {
            return Err(format!(
                "runtime view file {} exceeds the size limit",
                self.path.display()
            ));
        }
        if metadata.uid() != 0 && metadata.uid() != service_uid {
            return Err(format!(
                "runtime view file {} is owned by an untrusted UID",
                self.path.display()
            ));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(format!(
                "runtime view file {} is writable by group or other",
                self.path.display()
            ));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        std::io::Read::by_ref(&mut file)
            .take(MAX_VIEW_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("read runtime view {}: {err}", self.path.display()))?;
        let digest = Sha256::digest(&bytes);
        let actual = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if actual != self.sha256.to_ascii_lowercase() {
            return Err(format!(
                "runtime view file {} does not match the declared digest",
                self.path.display()
            ));
        }
        Ok((bytes, file))
    }

    fn read_matches(&self, service_uid: u32) -> Result<String, String> {
        self.read_verified(service_uid)
            .map(|(bytes, _file)| String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// The immutable PAM runtime view for one deployment config generation:
/// declared PAM library, effective human-login service policy, every
/// recursively included policy and every module those policies reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PamRuntimeView {
    pub library: RuntimeViewFile,
    pub service_policy: RuntimeViewFile,
    pub included_policies: Vec<RuntimeViewFile>,
    pub modules: Vec<RuntimeViewFile>,
}

impl PamRuntimeView {
    pub fn validate_declaration(&self, service: &str) -> Result<(), String> {
        self.library.validate_declaration()?;
        self.service_policy.validate_declaration()?;
        if service.is_empty()
            || service == "."
            || service == ".."
            || service.bytes().any(|byte| {
                !(byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || byte == b'-'
                    || byte == b'_')
            })
        {
            return Err(format!(
                "declared user_pam_service {service:?} must be a lowercase literal service name"
            ));
        }
        let policy_name = self
            .service_policy
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "effective PAM service policy must name a file".to_string())?;
        if policy_name != service {
            return Err(format!(
                "effective PAM service policy {policy_name:?} does not match declared user_pam_service {service:?}"
            ));
        }
        let mut seen = BTreeSet::new();
        for file in std::iter::once(&self.library)
            .chain(std::iter::once(&self.service_policy))
            .chain(self.included_policies.iter())
            .chain(self.modules.iter())
        {
            file.validate_declaration()?;
            if !seen.insert(file.path.clone()) {
                return Err(format!(
                    "runtime view declares {} more than once",
                    file.path.display()
                ));
            }
        }
        if self.modules.is_empty() {
            return Err("runtime view must declare every referenced PAM module".to_string());
        }
        Ok(())
    }

    /// Read-only verification of the declared view for the live execution
    /// instance. No PAM entry point is called; loading the declared library
    /// and checking policy/module contents is all that happens.
    pub fn verify(&self, service_uid: u32, service: &str) -> Result<(), String> {
        let _ = self.verify_and_open(service_uid, service)?;
        Ok(())
    }

    /// Check every declared runtime-view fact without retaining the library.
    /// The caller uses this to re-prove that the view is still the same after
    /// it has already retained the verified execution view.
    pub fn verify_files(&self, service_uid: u32, service: &str) -> Result<(), String> {
        self.validate_declaration(service)?;
        self.library.read_matches(service_uid)?;
        let mut policies = BTreeMap::new();
        let service_text = self.service_policy.read_matches(service_uid)?;
        policies.insert(self.service_policy.path.clone(), service_text);
        for file in &self.included_policies {
            let text = file.read_matches(service_uid)?;
            policies.insert(file.path.clone(), text);
        }
        for module in &self.modules {
            module.read_matches(service_uid)?;
        }
        self.verify_policy_texts(&policies)
    }

    /// Verify every declared view file and return the effective service
    /// policy text after a second digest check. Callers use this for
    /// stack-specific requirements without trusting a path read.
    pub fn verify_files_with_service_policy(
        &self,
        service_uid: u32,
        service: &str,
    ) -> Result<String, String> {
        self.verify_files(service_uid, service)?;
        self.service_policy.read_matches(service_uid)
    }

    /// Verify the declared runtime view, prove the loaded library exposes the
    /// PAM entry points required to start a transaction, and pin every module
    /// and policy in a sealed view that PAM executes from.
    ///
    /// Policy text is materialized from the already-verified file descriptors
    /// into sealed memfds; module and include references are rewritten to
    /// `/proc/self/fd/<fd>` paths whose descriptors stay open for the whole
    /// authentication transaction. The effective service policy stays in its
    /// sealed descriptor and is exposed to Linux-PAM under the declared
    /// service name through this process's `fopen`/`fopen64` redirect, so PAM
    /// keeps both the immutable bytes and the real `PAM_SERVICE` identity
    /// without a writable directory or a user namespace. Relative module
    /// names are rejected because Linux-PAM resolves them from its platform
    /// module directory rather than from the verified view.
    pub fn verify_and_open(
        &self,
        service_uid: u32,
        service: &str,
    ) -> Result<VerifiedPamView, String> {
        self.validate_declaration(service)?;
        let (library_bytes, _) = self.library.read_verified(service_uid)?;
        let library_file = create_sealed_view_file("seatloom-pam-library", &library_bytes)?;
        let (service_bytes, service_file) = self.service_policy.read_verified(service_uid)?;
        drop(service_file);
        let mut policy_texts = BTreeMap::new();
        policy_texts.insert(
            self.service_policy.path.clone(),
            String::from_utf8_lossy(&service_bytes).into_owned(),
        );
        for file in &self.included_policies {
            let (bytes, fd) = file.read_verified(service_uid)?;
            drop(fd);
            policy_texts.insert(
                file.path.clone(),
                String::from_utf8_lossy(&bytes).into_owned(),
            );
        }
        let mut module_fds: BTreeMap<PathBuf, RawFd> = BTreeMap::new();
        let mut module_files = Vec::new();
        for module in &self.modules {
            let (bytes, _) = module.read_verified(service_uid)?;
            let sealed = create_sealed_view_file("seatloom-pam-module", &bytes)?;
            module_fds.insert(module.path.clone(), sealed.as_raw_fd());
            module_files.push(sealed);
        }
        self.verify_policy_texts(&policy_texts)?;
        let proc_library = format!("/proc/self/fd/{}", library_file.as_raw_fd());
        let library = crate::dl::DynLib::open(&proc_library).map_err(|err| {
            format!(
                "declared PAM library {} unavailable: {err}",
                self.library.path.display()
            )
        })?;
        let library = std::sync::Arc::new(library);
        crate::auth::verify_pam_entry_capabilities(&library)?;

        // Allocate every policy descriptor first so include references can
        // name them, then write and seal each one before PAM can read it.
        let mut policy_files = BTreeMap::new();
        let mut policy_fds = BTreeMap::new();
        let service_policy_file = create_view_file("seatloom-pam-service")?;
        policy_fds.insert(
            self.service_policy.path.clone(),
            service_policy_file.as_raw_fd(),
        );
        policy_files.insert(self.service_policy.path.clone(), service_policy_file);
        for (index, file) in self.included_policies.iter().enumerate() {
            let sealed = create_view_file(&format!("seatloom-pam-include-{index}"))?;
            policy_fds.insert(file.path.clone(), sealed.as_raw_fd());
            policy_files.insert(file.path.clone(), sealed);
        }
        let output = self.materialize_policy_texts(&policy_texts, &module_fds, &policy_fds)?;
        let mut sealed_policies = Vec::new();
        let mut service_policy_fd = None;
        for (path, text) in output {
            let file = policy_files.remove(&path).ok_or_else(|| {
                format!("PAM runtime view policy {} was not staged", path.display())
            })?;
            let sealed = seal_policy_file(file, text.as_bytes())?;
            if path == self.service_policy.path {
                service_policy_fd = Some(sealed.as_raw_fd());
            }
            sealed_policies.push(sealed);
        }
        let service_policy_fd = service_policy_fd.ok_or_else(|| {
            "PAM runtime view service policy descriptor was not sealed".to_string()
        })?;
        register_service_policy_view(service_policy_fd, service)?;
        let confdir = PathBuf::from(format!("{PROC_FD_DIR}/{service_policy_fd}"));
        Ok(VerifiedPamView {
            library,
            service_entry: service.to_string(),
            confdir,
            _service_policy_fd: service_policy_fd,
            _library_file: library_file,
            _policies: sealed_policies,
            _module_files: module_files,
        })
    }

    fn verify_policy_texts(&self, policies: &BTreeMap<PathBuf, String>) -> Result<(), String> {
        let policy_root = self
            .service_policy
            .path
            .parent()
            .unwrap_or_else(|| Path::new("/"));
        let declared_includes: BTreeSet<PathBuf> = self
            .included_policies
            .iter()
            .map(|file| file.path.clone())
            .collect();
        let declared_modules: BTreeSet<PathBuf> =
            self.modules.iter().map(|file| file.path.clone()).collect();
        let mut visited = BTreeSet::new();
        let mut queue = vec![self.service_policy.path.clone()];
        while let Some(policy_path) = queue.pop() {
            if !visited.insert(policy_path.clone()) {
                continue;
            }
            let text = policies.get(&policy_path).ok_or_else(|| {
                format!(
                    "referenced PAM policy {} is missing from the declared runtime view",
                    policy_path.display()
                )
            })?;
            for raw in text.lines() {
                let code = raw.split('#').next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                let directive = parse_policy_line(code)
                    .map_err(|err| format!("PAM policy {} {err}", policy_path.display()))?;
                match directive {
                    PolicyLine::Include { target, .. } => {
                        let target = resolve_policy_reference(policy_root, &target);
                        let declared = declared_includes.contains(&target)
                            || target == self.service_policy.path;
                        if !declared {
                            return Err(format!(
                                "PAM policy {} includes undeclared policy {}",
                                policy_path.display(),
                                target.display()
                            ));
                        }
                        if !policies.contains_key(&target) {
                            return Err(format!(
                                "included PAM policy {} is not readable in the declared runtime view",
                                target.display()
                            ));
                        }
                        queue.push(target);
                    }
                    PolicyLine::Module { fields } => {
                        validate_module_reference(&fields[2], &declared_modules)
                            .map_err(|err| format!("PAM policy {} {err}", policy_path.display()))?;
                    }
                }
            }
        }
        Ok(())
    }

    fn materialize_policy_texts(
        &self,
        policies: &BTreeMap<PathBuf, String>,
        module_fds: &BTreeMap<PathBuf, RawFd>,
        policy_fds: &BTreeMap<PathBuf, RawFd>,
    ) -> Result<Vec<(PathBuf, String)>, String> {
        let policy_root = self
            .service_policy
            .path
            .parent()
            .unwrap_or_else(|| Path::new("/"));
        let declared_modules: BTreeSet<PathBuf> =
            self.modules.iter().map(|file| file.path.clone()).collect();
        let mut visited = BTreeSet::new();
        let mut queue = vec![self.service_policy.path.clone()];
        let mut output = Vec::new();
        while let Some(policy_path) = queue.pop() {
            if !visited.insert(policy_path.clone()) {
                continue;
            }
            let text = policies.get(&policy_path).ok_or_else(|| {
                format!(
                    "referenced PAM policy {} is missing from the declared runtime view",
                    policy_path.display()
                )
            })?;
            let mut rewritten = String::new();
            for raw in text.lines() {
                let code = raw.split('#').next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                let directive = parse_policy_line(code)
                    .map_err(|err| format!("PAM policy {} {err}", policy_path.display()))?;
                match directive {
                    PolicyLine::Include { prefix, target } => {
                        let target = resolve_policy_reference(policy_root, &target);
                        let fd = policy_fds.get(&target).ok_or_else(|| {
                            format!(
                                "PAM policy {} includes undeclared policy {}",
                                policy_path.display(),
                                target.display()
                            )
                        })?;
                        for field in prefix {
                            rewritten.push_str(&field);
                            rewritten.push(' ');
                        }
                        rewritten.push_str(&format!("{PROC_FD_DIR}/{fd}"));
                        rewritten.push('\n');
                        queue.push(target);
                    }
                    PolicyLine::Module { fields } => {
                        let module_path = validate_module_reference(&fields[2], &declared_modules)
                            .map_err(|err| format!("PAM policy {} {err}", policy_path.display()))?;
                        let fd = module_fds.get(&module_path).ok_or_else(|| {
                            format!(
                                "PAM module {} is missing from the verified runtime view",
                                module_path.display()
                            )
                        })?;
                        rewritten.push_str(&fields[0]);
                        rewritten.push(' ');
                        rewritten.push_str(&fields[1]);
                        rewritten.push(' ');
                        rewritten.push_str(&format!("{PROC_FD_DIR}/{fd}"));
                        for arg in &fields[3..] {
                            rewritten.push(' ');
                            rewritten.push_str(arg);
                        }
                        rewritten.push('\n');
                    }
                }
            }
            output.push((policy_path, rewritten));
        }
        Ok(output)
    }
}

fn create_view_file(name: &str) -> Result<File, String> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| "invalid PAM runtime view policy name".to_string())?;
    // SAFETY: `c_name` is a valid NUL-terminated name and the flags are the
    // documented memfd_create flags.
    let raw =
        unsafe { nix::libc::memfd_create(c_name.as_ptr(), MEMFD_CLOEXEC | MEMFD_ALLOW_SEALING) };
    if raw < 0 {
        return Err(format!(
            "create PAM runtime view policy descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: memfd_create returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(raw) })
}

fn create_sealed_view_file(name: &str, bytes: &[u8]) -> Result<File, String> {
    seal_policy_file(create_view_file(name)?, bytes)
}

fn seal_policy_file(mut file: File, bytes: &[u8]) -> Result<File, String> {
    file.write_all(bytes)
        .map_err(|err| format!("write PAM runtime view policy: {err}"))?;
    let seals = nix::libc::F_SEAL_SEAL
        | nix::libc::F_SEAL_SHRINK
        | nix::libc::F_SEAL_GROW
        | nix::libc::F_SEAL_WRITE;
    // SAFETY: F_ADD_SEALS takes an integer seal mask on a memfd created with
    // MFD_ALLOW_SEALING.
    let applied = unsafe { nix::libc::fcntl(file.as_raw_fd(), nix::libc::F_ADD_SEALS, seals) };
    if applied < 0 {
        return Err(format!(
            "seal PAM runtime view policy descriptor: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

type FopenFn = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut nix::libc::FILE;

/// Process-local map from each retained sealed service-policy descriptor to
/// the declared service name it answers for.
static SERVICE_POLICY_VIEWS: OnceLock<Mutex<BTreeMap<RawFd, String>>> = OnceLock::new();

fn register_service_policy_view(service_policy_fd: RawFd, service: &str) -> Result<(), String> {
    let mut views = SERVICE_POLICY_VIEWS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
        .map_err(|_| "PAM runtime view registry is unavailable".to_string())?;
    if views.contains_key(&service_policy_fd) {
        return Err("PAM runtime view descriptor is already registered".to_string());
    }
    views.insert(service_policy_fd, service.to_string());
    Ok(())
}

fn unregister_service_policy_view(service_policy_fd: RawFd, service: &str) {
    if let Ok(mut views) = SERVICE_POLICY_VIEWS
        .get_or_init(|| Mutex::new(BTreeMap::new()))
        .lock()
    {
        if views
            .get(&service_policy_fd)
            .is_some_and(|registered| registered == service)
        {
            views.remove(&service_policy_fd);
        }
    }
}

fn registered_service_policy_view(fd: RawFd, service: &[u8]) -> bool {
    let Some(registry) = SERVICE_POLICY_VIEWS.get() else {
        return false;
    };
    let Ok(views) = registry.lock() else {
        return false;
    };
    views
        .get(&fd)
        .is_some_and(|registered| registered.as_bytes() == service)
}

fn parse_service_policy_view_path(path: &[u8]) -> Option<(RawFd, &[u8])> {
    let rest = path.strip_prefix(b"/proc/self/fd/")?;
    let slash = rest.iter().position(|&byte| byte == b'/')?;
    let (fd_bytes, service) = rest.split_at(slash);
    let service = service.strip_prefix(b"/")?;
    if fd_bytes.is_empty()
        || service.is_empty()
        || service.iter().any(|&byte| byte == b'/' || byte == 0)
        || !fd_bytes.iter().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let fd = std::str::from_utf8(fd_bytes).ok()?.parse::<RawFd>().ok()?;
    if fd < 0 {
        return None;
    }
    Some((fd, service))
}

/// Return a fresh read-only stream for the path PAM asked to open under the
/// declared service name. The path is synthetic; its fd component names the
/// retained sealed service-policy descriptor.
fn open_sealed_service_policy(fd: RawFd, mode: *const c_char) -> *mut nix::libc::FILE {
    let Ok(path) = CString::new(format!("{PROC_FD_DIR}/{fd}")) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `path` is NUL-terminated and `fd` is a live descriptor this
    // registry owns. Opening it through procfs gives a fresh read-only file
    // description, so PAM's fclose cannot close the retained sealed view.
    let raw = unsafe { nix::libc::open(path.as_ptr(), nix::libc::O_RDONLY | nix::libc::O_CLOEXEC) };
    if raw < 0 {
        return std::ptr::null_mut();
    }
    // SAFETY: `raw` is a freshly owned descriptor and `mode` is the caller's
    // NUL-terminated mode string.
    let file = unsafe { nix::libc::fdopen(raw, mode) };
    if file.is_null() {
        // SAFETY: `fdopen` did not take ownership on failure.
        unsafe { nix::libc::close(raw) };
    }
    file
}

unsafe fn resolve_fopen(symbol: &std::ffi::CStr) -> Option<FopenFn> {
    // SAFETY: `RTLD_NEXT` resolves the next definition after this executable;
    // a non-null symbol pointer is valid for the documented fopen ABI.
    let pointer = unsafe { nix::libc::dlsym(nix::libc::RTLD_NEXT, symbol.as_ptr()) };
    if pointer.is_null() {
        return None;
    }
    Some(unsafe { std::mem::transmute::<*mut nix::libc::c_void, FopenFn>(pointer) })
}

fn real_fopen(sixty_four: bool) -> Option<FopenFn> {
    static REAL_FOPEN64: OnceLock<Option<FopenFn>> = OnceLock::new();
    static REAL_FOPEN: OnceLock<Option<FopenFn>> = OnceLock::new();
    if sixty_four {
        *REAL_FOPEN64.get_or_init(|| {
            // SAFETY: resolving libc's own fopen entry.
            unsafe { resolve_fopen(c"fopen64") }.or_else(|| unsafe { resolve_fopen(c"fopen") })
        })
    } else {
        // SAFETY: resolving libc's own fopen entry.
        *REAL_FOPEN.get_or_init(|| unsafe { resolve_fopen(c"fopen") })
    }
}

fn forward_fopen(
    path: *const c_char,
    mode: *const c_char,
    sixty_four: bool,
) -> *mut nix::libc::FILE {
    match real_fopen(sixty_four) {
        Some(function) => {
            // SAFETY: the caller's valid arguments are forwarded unchanged.
            unsafe { function(path, mode) }
        }
        None => {
            // SAFETY: `__errno_location` returns this thread's errno slot.
            unsafe { *nix::libc::__errno_location() = nix::libc::ENOSYS };
            std::ptr::null_mut()
        }
    }
}

unsafe fn redirect_fopen(
    path: *const c_char,
    mode: *const c_char,
    sixty_four: bool,
) -> *mut nix::libc::FILE {
    if path.is_null() || mode.is_null() {
        // SAFETY: `__errno_location` returns this thread's errno slot.
        unsafe { *nix::libc::__errno_location() = nix::libc::EINVAL };
        return std::ptr::null_mut();
    }
    // SAFETY: callers of fopen/fopen64 provide NUL-terminated path and mode.
    let (path_bytes, mode_bytes) = unsafe {
        (
            std::ffi::CStr::from_ptr(path).to_bytes(),
            std::ffi::CStr::from_ptr(mode).to_bytes(),
        )
    };
    if mode_bytes == b"r" {
        if let Some((fd, service)) = parse_service_policy_view_path(path_bytes) {
            if registered_service_policy_view(fd, service) {
                return open_sealed_service_policy(fd, mode);
            }
        }
    }
    forward_fopen(path, mode, sixty_four)
}

/// Linux-PAM resolves `pam_start_confdir`'s effective service policy through
/// `fopen`/`fopen64`. Intercepting those entries in this process lets PAM keep
/// the declared `PAM_SERVICE` name while the policy bytes stay in a retained,
/// kernel-sealed descriptor instead of a same-UID-writable directory.
///
/// # Safety
///
/// `path` and `mode` must be valid NUL-terminated strings matching the C
/// `fopen64` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fopen64(path: *const c_char, mode: *const c_char) -> *mut nix::libc::FILE {
    unsafe { redirect_fopen(path, mode, true) }
}

/// Process-local `fopen` interception for the same verified service view.
///
/// # Safety
///
/// `path` and `mode` must be valid NUL-terminated strings matching the C
/// `fopen` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> *mut nix::libc::FILE {
    unsafe { redirect_fopen(path, mode, false) }
}

/// The verified PAM execution view held by one authority instance. The
/// library is loaded from the verified descriptor, and every policy and
/// module PAM opens is pinned by a sealed descriptor for the whole
/// authentication transaction; the effective policy is exposed under the
/// declared service name through the process-local path redirect.
pub struct VerifiedPamView {
    library: std::sync::Arc<crate::dl::DynLib>,
    service_entry: String,
    confdir: PathBuf,
    _service_policy_fd: RawFd,
    _library_file: File,
    _policies: Vec<File>,
    _module_files: Vec<File>,
}

impl Drop for VerifiedPamView {
    fn drop(&mut self) {
        unregister_service_policy_view(self._service_policy_fd, &self.service_entry);
    }
}

impl VerifiedPamView {
    pub fn library(&self) -> std::sync::Arc<crate::dl::DynLib> {
        self.library.clone()
    }

    /// Declared service name that `pam_start_confdir` uses both as
    /// `PAM_SERVICE` and as the entry under [`Self::policy_confdir`]; the
    /// redirect resolves that synthetic entry to the sealed policy descriptor.
    pub fn policy_entry(&self) -> &str {
        &self.service_entry
    }

    pub fn policy_confdir(&self) -> Option<&Path> {
        Some(&self.confdir)
    }

    pub fn policy_view(&self) -> Option<(&Path, &str)> {
        Some((&self.confdir, &self.service_entry))
    }
}

enum PolicyLine {
    Include { prefix: Vec<String>, target: String },
    Module { fields: Vec<String> },
}

fn parse_policy_line(code: &str) -> Result<PolicyLine, String> {
    let fields = pam_fields(code);
    let Some(first) = fields.first() else {
        return Err("has an empty policy line".to_string());
    };
    if first == "@include" {
        let Some(target) = fields.get(1) else {
            return Err("PAM include directive has no target".to_string());
        };
        return Ok(PolicyLine::Include {
            prefix: vec!["@include".to_string()],
            target: target.clone(),
        });
    }
    if fields
        .get(1)
        .is_some_and(|control| control == "include" || control == "substack")
    {
        let Some(target) = fields.get(2) else {
            return Err("PAM include directive has no target".to_string());
        };
        return Ok(PolicyLine::Include {
            prefix: vec![fields[0].clone(), fields[1].clone()],
            target: target.clone(),
        });
    }
    if fields.len() < 3 {
        return Err("has a line without a module reference".to_string());
    }
    Ok(PolicyLine::Module { fields })
}

fn pam_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut bracket_depth = 0usize;
    for character in line.chars() {
        match character {
            '[' => {
                bracket_depth += 1;
                current.push(character);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                current.push(character);
            }
            character if character.is_whitespace() && bracket_depth == 0 => {
                if !current.is_empty() {
                    fields.push(std::mem::take(&mut current));
                }
            }
            character => current.push(character),
        }
    }
    if !current.is_empty() {
        fields.push(current);
    }
    fields
}

fn resolve_policy_reference(policy_root: &Path, target: &str) -> PathBuf {
    let path = Path::new(target);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        policy_root.join(path)
    }
}

fn validate_module_reference(
    module: &str,
    declared_modules: &BTreeSet<PathBuf>,
) -> Result<PathBuf, String> {
    let path = Path::new(module);
    if !path.is_absolute() {
        return Err(format!(
            "references relative module {module:?}; only absolute verified module paths are permitted"
        ));
    }
    let path = path.to_path_buf();
    if !declared_modules.contains(&path) {
        return Err(format!("references undeclared module {module:?}"));
    }
    Ok(path)
}

/// Binding fields echoed on every authority proof and PAM message. All fields
/// are required and match by equality only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityBinding {
    pub seat_id: u64,
    pub seat_generation: u32,
    pub view_generation: u64,
    pub attempt_id: u64,
    pub config_generation: String,
    pub pam_service: String,
    /// Original acceptance deadline as `CLOCK_MONOTONIC` integer nanoseconds.
    pub deadline_monotonic_ns: u64,
}

/// Ordering-only result of one availability proof attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityProofOutcome {
    Ready,
    Pending,
    Unavailable(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn shared_library() -> Option<PathBuf> {
        [
            "/usr/lib/libpam.so.0",
            "/lib/x86_64-linux-gnu/libpam.so.0",
            "/usr/lib/x86_64-linux-gnu/libpam.so.0",
            "/lib64/libpam.so.0",
            "/usr/lib64/libpam.so.0",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
    }

    fn write_file(path: &Path, bytes: &[u8]) -> RuntimeViewFile {
        std::fs::write(path, bytes).expect("write runtime view file");
        RuntimeViewFile::new(path, digest(bytes))
    }

    fn sample_view(dir: &Path, library: &Path) -> (PamRuntimeView, PathBuf, PathBuf) {
        let module = write_file(&dir.join("pam_fixture.so"), b"fixture module");
        let module_path = module.path.clone();
        let include_path = dir.join("common-auth");
        let service_path = dir.join("seatloom");
        let include_text = format!("auth required {}\n", module_path.display());
        let include = write_file(&include_path, include_text.as_bytes());
        let service_text = format!(
            "auth required {}\n@include {}\n",
            module_path.display(),
            include_path.display()
        );
        let service = write_file(&service_path, service_text.as_bytes());
        let library_bytes = std::fs::read(library).expect("library bytes");
        let view = PamRuntimeView {
            library: RuntimeViewFile::new(library, digest(&library_bytes)),
            service_policy: service,
            included_policies: vec![include],
            modules: vec![module],
        };
        (view, service_path, module_path)
    }

    #[test]
    fn runtime_view_verifies_declared_policy_includes_and_modules() {
        let Some(library) = shared_library() else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (view, _service, _module) = sample_view(dir.path(), &library);
        let service_uid = nix::unistd::Uid::effective().as_raw();
        assert_eq!(view.validate_declaration("seatloom"), Ok(()));
        assert_eq!(view.verify(service_uid, "seatloom"), Ok(()));
    }

    #[test]
    fn runtime_view_pins_modules_and_rejects_relative_module_names() {
        let Some(library) = shared_library() else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut view, service_path, _module) = sample_view(dir.path(), &library);
        let service_uid = nix::unistd::Uid::effective().as_raw();
        let opened = view
            .verify_and_open(service_uid, "seatloom")
            .expect("verified view");
        let confdir = opened.policy_confdir().expect("sealed view confdir");
        assert!(
            confdir.starts_with(PROC_FD_DIR) && confdir != Path::new(PROC_FD_DIR),
            "the policy view must name a retained /proc/self/fd descriptor: {}",
            confdir.display()
        );
        let entry = opened.policy_entry();
        assert_eq!(
            entry, "seatloom",
            "PAM must resolve the policy under the declared service name"
        );
        let sealed_policy_path = confdir;
        assert!(
            std::fs::metadata(sealed_policy_path)
                .expect("sealed policy metadata")
                .is_file(),
            "the policy view must be the sealed service descriptor itself"
        );
        let policy_path = confdir.join(entry);
        assert!(
            std::fs::metadata(&policy_path).is_err(),
            "the synthetic service path must not be a real directory entry: {}",
            policy_path.display()
        );
        let staged = std::fs::read_to_string(sealed_policy_path).expect("sealed service policy");
        assert!(
            staged.contains("/proc/self/fd/"),
            "module paths must be pinned by descriptor: {staged}"
        );
        let service_path_c =
            CString::new(policy_path.as_os_str().as_encoded_bytes()).expect("synthetic path");
        let mode_c = CString::new("r").expect("mode");
        // SAFETY: both pointers are valid C strings for this process's own
        // fopen64 interception point.
        let redirected = unsafe { fopen64(service_path_c.as_ptr(), mode_c.as_ptr()) };
        assert!(
            !redirected.is_null(),
            "the declared service path must redirect to the sealed policy"
        );
        let mut redirected_bytes = [0u8; 4096];
        // SAFETY: `redirected` is a live FILE* and the buffer is writable.
        let redirected_len = unsafe {
            nix::libc::fread(
                redirected_bytes.as_mut_ptr().cast(),
                1,
                redirected_bytes.len(),
                redirected,
            )
        };
        // SAFETY: `redirected` is owned by this test and not used again.
        unsafe { nix::libc::fclose(redirected) };
        assert_eq!(
            &redirected_bytes[..redirected_len],
            staged.as_bytes(),
            "the process-local redirect must return the sealed service policy bytes"
        );
        let include_fd_path = staged
            .lines()
            .find_map(|line| {
                let mut fields = line.split_whitespace();
                (fields.next() == Some("@include"))
                    .then(|| fields.next())
                    .flatten()
            })
            .expect("pinned include path");
        assert!(
            include_fd_path.starts_with("/proc/self/fd/"),
            "includes must point at sealed policy descriptors: {staged}"
        );
        let module_fd_path = staged
            .lines()
            .find_map(|line| line.split_whitespace().nth(2))
            .expect("pinned module path");
        assert_eq!(
            std::fs::read_to_string(include_fd_path).expect("sealed include policy"),
            format!("auth required {module_fd_path}\n"),
            "the included policy must reference the sealed module descriptor"
        );
        let relative_text = "auth required pam_fixture.so\n";
        std::fs::write(&service_path, relative_text).expect("relative policy");
        view.service_policy.sha256 = digest(relative_text.as_bytes());
        assert!(view
            .verify(service_uid, "seatloom")
            .expect_err("relative module reference")
            .contains("relative module"));

        // Replace the declared module and policy paths after the verified
        // view was built. PAM opens the pinned descriptors, so the staged
        // view must still expose the verified bytes rather than the
        // replacement files at the original paths.
        std::fs::remove_file(dir.path().join("pam_fixture.so")).expect("remove module path");
        std::fs::write(dir.path().join("pam_fixture.so"), b"replacement")
            .expect("replace module path");
        std::fs::remove_file(dir.path().join("common-auth")).expect("remove include path");
        std::fs::write(dir.path().join("common-auth"), b"replacement")
            .expect("replace include path");
        std::fs::remove_file(dir.path().join("seatloom")).expect("remove policy path");
        std::fs::write(dir.path().join("seatloom"), b"replacement").expect("replace policy path");
        let staged_after =
            std::fs::read_to_string(sealed_policy_path).expect("sealed policy after swap");
        assert_eq!(staged_after, staged, "the staged policy view is immutable");
        assert_eq!(
            std::fs::read(module_fd_path).expect("pinned module bytes"),
            b"fixture module",
            "the pinned module descriptor must keep the verified object"
        );
        if let Ok(mut sealed_writer) = std::fs::OpenOptions::new()
            .write(true)
            .open(sealed_policy_path)
        {
            assert!(
                sealed_writer.write_all(b"tampered").is_err(),
                "same-UID writes must be refused by the sealed policy descriptor"
            );
            assert!(
                sealed_writer.set_len(0).is_err(),
                "same-UID truncation must be refused by the sealed policy descriptor"
            );
        }
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(confdir.join("injected"))
                .is_err(),
            "same-UID peers must not add entries to the synthetic service path"
        );
        assert!(
            std::fs::remove_file(&policy_path).is_err(),
            "same-UID peers must not remove the synthetic service path"
        );
        for sealed_path in [
            &PathBuf::from(include_fd_path),
            &PathBuf::from(module_fd_path),
        ] {
            let Ok(mut writer) = std::fs::OpenOptions::new().write(true).open(sealed_path) else {
                assert!(
                    std::fs::read_to_string(sealed_path).is_ok(),
                    "sealed descriptor must remain readable: {}",
                    sealed_path.display()
                );
                continue;
            };
            assert!(
                writer.write_all(b"tampered").is_err(),
                "same-UID writes must be refused by the sealed view: {}",
                sealed_path.display()
            );
            assert!(
                writer.set_len(0).is_err(),
                "same-UID truncation must be refused by the sealed view: {}",
                sealed_path.display()
            );
            drop(writer);
        }
        assert_eq!(
            std::fs::read_to_string(sealed_policy_path).expect("sealed policy after tamper"),
            staged,
            "failed same-UID rewrites must leave the verified policy intact"
        );
        drop(opened);
    }

    #[test]
    fn runtime_view_rejects_undeclared_includes_and_modules() {
        let Some(library) = shared_library() else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (view, _service, _module) = sample_view(dir.path(), &library);
        let service_uid = nix::unistd::Uid::effective().as_raw();
        let mut missing_include = view.clone();
        missing_include.included_policies.clear();
        assert!(missing_include
            .verify(service_uid, "seatloom")
            .expect_err("undeclared include")
            .contains("includes undeclared policy"));

        let decoy = write_file(&dir.path().join("decoy.so"), b"decoy module");
        let mut missing_module = view.clone();
        missing_module.modules = vec![decoy];
        assert!(missing_module
            .verify(service_uid, "seatloom")
            .expect_err("undeclared module")
            .contains("references undeclared module"));

        let rewrite_dir = tempfile::tempdir().expect("rewrite dir");
        let (mut rewritten, service_path, _module) = sample_view(rewrite_dir.path(), &library);
        let rewritten_text = b"auth required /not/declared.so\n";
        std::fs::write(&service_path, rewritten_text).expect("policy");
        rewritten.service_policy.sha256 = digest(rewritten_text);
        assert!(rewritten
            .verify(service_uid, "seatloom")
            .expect_err("rewritten policy")
            .contains("references undeclared module"));

        let tamper_dir = tempfile::tempdir().expect("tamper dir");
        let (tampered, _service, module_path) = sample_view(tamper_dir.path(), &library);
        std::fs::write(&module_path, b"tampered").expect("tamper module");
        assert!(tampered
            .verify(service_uid, "seatloom")
            .expect_err("digest mismatch")
            .contains("does not match the declared digest"));
    }

    #[test]
    fn runtime_view_declaration_rejects_bad_shape_and_unprotected_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let module = write_file(&dir.path().join("pam_fixture.so"), b"module");
        let policy = write_file(&dir.path().join("seatloom"), b"auth required /m.so\n");
        let view = PamRuntimeView {
            library: RuntimeViewFile::new("/abs/lib.so", "a".repeat(64)),
            service_policy: policy.clone(),
            included_policies: Vec::new(),
            modules: vec![module.clone()],
        };
        let mut relative_library = view.clone();
        relative_library.library = RuntimeViewFile::new("relative/lib.so", "a".repeat(64));
        assert!(relative_library
            .validate_declaration("seatloom")
            .expect_err("relative library")
            .contains("absolute"));
        let mut bad_digest = view.clone();
        bad_digest.library = RuntimeViewFile::new("/abs/lib.so", "not-a-digest");
        assert!(bad_digest
            .validate_declaration("seatloom")
            .expect_err("bad digest")
            .contains("64 hexadecimal"));
        let mut wrong_service = view.clone();
        wrong_service.service_policy =
            RuntimeViewFile::new(dir.path().join("other"), policy.sha256.clone());
        assert!(wrong_service
            .validate_declaration("seatloom")
            .expect_err("service mismatch")
            .contains("does not match declared user_pam_service"));
        let mut no_modules = view.clone();
        no_modules.modules.clear();
        assert!(no_modules
            .validate_declaration("seatloom")
            .expect_err("no modules")
            .contains("must declare every referenced PAM module"));
        let mut duplicate = view.clone();
        duplicate.modules.push(module.clone());
        assert!(duplicate
            .validate_declaration("seatloom")
            .expect_err("duplicate path")
            .contains("more than once"));

        let service_uid = nix::unistd::Uid::effective().as_raw();
        let Some(libc) = shared_library() else {
            return;
        };
        let libc_bytes = std::fs::read(&libc).expect("libc bytes");
        let mut writable = view;
        writable.library = RuntimeViewFile::new(&libc, digest(&libc_bytes));
        std::fs::write(dir.path().join("unprotected.so"), b"module").expect("module");
        let unprotected_path = dir.path().join("unprotected.so");
        writable.modules = vec![RuntimeViewFile::new(&unprotected_path, digest(b"module"))];
        std::fs::set_permissions(
            &unprotected_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o664),
        )
        .expect("mode");
        assert!(writable
            .verify(service_uid, "seatloom")
            .expect_err("group writable")
            .contains("writable by group or other"));
        std::fs::remove_file(&unprotected_path).expect("remove module");
        assert!(writable
            .verify(service_uid, "seatloom")
            .expect_err("missing module")
            .contains("runtime view file"));
    }
}
