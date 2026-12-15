//! Minimal runtime dynamic-library loader.
//!
//! System libraries such as libdrm, libseat and libinput are loaded at
//! runtime so the daemon builds on hosts without development headers and
//! reports a concrete unavailable error when the real device stack is absent.

use std::ffi::{c_char, c_void, CStr, CString};

#[derive(Debug)]
pub struct DynLib {
    handle: usize,
}

impl DynLib {
    pub fn open(name: &str) -> Result<Self, String> {
        let c_name = CString::new(name).map_err(|_| "invalid library name".to_string())?;
        // SAFETY: dlopen takes a valid NUL-terminated name and returns a
        // process-local handle or null.
        let handle = unsafe {
            nix::libc::dlopen(c_name.as_ptr(), nix::libc::RTLD_NOW | nix::libc::RTLD_LOCAL)
        };
        if handle.is_null() {
            return Err(format!("cannot load {name}"));
        }
        Ok(DynLib {
            handle: handle as usize,
        })
    }

    /// Resolve one symbol. `T` must be a function pointer or data pointer
    /// type; the caller is responsible for matching the C ABI signature.
    ///
    /// # Safety
    /// The caller must call the returned pointer with exactly the C ABI and
    /// lifetime expected by the loaded library.
    pub unsafe fn sym<T: Copy>(&self, name: &str) -> Result<T, String> {
        let c_name = CString::new(name).map_err(|_| "invalid symbol name".to_string())?;
        let ptr = nix::libc::dlsym(self.handle as *mut c_void, c_name.as_ptr());
        if ptr.is_null() {
            return Err(format!("missing symbol {name}"));
        }
        let slot = &ptr as *const *mut c_void as *const T;
        Ok(std::ptr::read_unaligned(slot))
    }

    /// # Safety
    /// `ptr` must be null or point at a valid NUL-terminated C string for the
    /// duration of this call.
    pub unsafe fn cstr_name(ptr: *const c_char) -> String {
        if ptr.is_null() {
            return String::new();
        }
        // SAFETY: callers only pass NUL-terminated names returned by the
        // loaded library for the lifetime of the borrowed struct.
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}
