//! libinput device discovery and event source.
//!
//! The udev/libinput backend is loaded at runtime. Device open/close goes
//! through the active libseat session when one is supplied; without a session
//! it falls back to the caller's device permissions. Events carry only the
//! Seat-visible device identity and input kind; the daemon routes them through
//! the same generation/trusted-challenge gate as any other input source.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::fd::{IntoRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::backend::BackendError;
use crate::dl::DynLib;
use crate::input::{InputKind, InputPayload, TouchPhase};
use crate::session::SeatDeviceOpener;

/// Device-open authority handed to libinput. A managed Seat implements this
/// through its own controlled logind Session (`TakeDevice`), never by
/// opening a device node directly.
pub trait DeviceOpener: Send + Sync {
    fn open_device_with_id(&self, path: &Path) -> Result<(OwnedFd, c_int), BackendError>;
    fn close_device(&self, device_id: c_int) -> Result<(), BackendError>;
}

impl DeviceOpener for SeatDeviceOpener {
    fn open_device_with_id(&self, path: &Path) -> Result<(OwnedFd, c_int), BackendError> {
        SeatDeviceOpener::open_device_with_id(self, path)
    }

    fn close_device(&self, device_id: c_int) -> Result<(), BackendError> {
        SeatDeviceOpener::close_device(self, device_id)
    }
}

const LIBINPUT_EVENT_DEVICE_ADDED: c_int = 1;
const LIBINPUT_EVENT_DEVICE_REMOVED: c_int = 2;
const LIBINPUT_EVENT_KEYBOARD_KEY: c_int = 300;
const LIBINPUT_EVENT_POINTER_MOTION: c_int = 400;
const LIBINPUT_EVENT_POINTER_MOTION_ABSOLUTE: c_int = 401;
const LIBINPUT_EVENT_POINTER_BUTTON: c_int = 402;
const LIBINPUT_EVENT_TOUCH_DOWN: c_int = 500;
const LIBINPUT_EVENT_TOUCH_UP: c_int = 501;
const LIBINPUT_EVENT_TOUCH_MOTION: c_int = 502;
const LIBINPUT_EVENT_TOUCH_CANCEL: c_int = 503;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DeviceEvent {
    Added {
        device_id: u64,
    },
    Removed {
        device_id: u64,
    },
    Input {
        device_id: u64,
        kind: InputKind,
        payload: Option<InputPayload>,
    },
}

/// Relative pointer movement event as produced by the libinput source.
pub fn pointer_relative_event(device_id: u64, dx: f64, dy: f64) -> DeviceEvent {
    DeviceEvent::Input {
        device_id,
        kind: InputKind::Pointer,
        payload: Some(InputPayload::Motion { dx, dy }),
    }
}

/// Absolute pointer position event as produced by the libinput source.
pub fn pointer_absolute_event(device_id: u64, x: f64, y: f64) -> DeviceEvent {
    DeviceEvent::Input {
        device_id,
        kind: InputKind::Pointer,
        payload: Some(InputPayload::MotionAbsolute { x, y }),
    }
}

/// Touch contact event with its phase and contact slot preserved.
pub fn touch_event(
    device_id: u64,
    contact_id: u32,
    phase: TouchPhase,
    x: f64,
    y: f64,
) -> DeviceEvent {
    DeviceEvent::Input {
        device_id,
        kind: InputKind::Touch,
        payload: Some(InputPayload::Touch {
            contact_id,
            phase,
            x,
            y,
        }),
    }
}

pub trait InputSource: Send {
    fn poll(&mut self, timeout: Duration) -> Result<Vec<DeviceEvent>, BackendError>;

    /// Devices the source currently holds open. Readers that publish input
    /// readiness use this instead of assuming a loaded backend is usable.
    fn device_count(&self) -> usize {
        0
    }
}

#[repr(C)]
struct LibInputInterface {
    open_restricted: unsafe extern "C" fn(*const c_char, c_int, *mut c_void) -> c_int,
    close_restricted: unsafe extern "C" fn(c_int, *mut c_void),
}

struct InputUserData {
    opener: Option<Arc<dyn DeviceOpener>>,
    device_ids: Mutex<HashMap<c_int, c_int>>,
}

unsafe extern "C" fn open_restricted(
    path: *const c_char,
    flags: c_int,
    user_data: *mut c_void,
) -> c_int {
    if path.is_null() || user_data.is_null() {
        return -nix::libc::EINVAL;
    }
    // SAFETY: libinput passes back the user_data supplied at context creation.
    let data = unsafe { &*(user_data as *const InputUserData) };
    let path = unsafe { CStr::from_ptr(path) }.to_string_lossy();
    if let Some(opener) = &data.opener {
        return match opener.open_device_with_id(Path::new(path.as_ref())) {
            Ok((fd, device_id)) => {
                let raw = fd.into_raw_fd();
                data.device_ids
                    .lock()
                    .expect("libseat device ids")
                    .insert(raw, device_id);
                raw
            }
            Err(_) => -nix::libc::EACCES,
        };
    }
    let c_path = match CString::new(path.as_ref()) {
        Ok(path) => path,
        Err(_) => return -nix::libc::EINVAL,
    };
    // SAFETY: open is called with a valid path and flags from libinput.
    let fd = unsafe { nix::libc::open(c_path.as_ptr(), flags | nix::libc::O_CLOEXEC) };
    if fd < 0 {
        -std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(nix::libc::EACCES)
    } else {
        fd
    }
}

unsafe extern "C" fn close_restricted(fd: c_int, user_data: *mut c_void) {
    if fd < 0 {
        return;
    }
    if !user_data.is_null() {
        // SAFETY: libinput passes back the user_data supplied at creation.
        let data = unsafe { &*(user_data as *const InputUserData) };
        if let Some(opener) = &data.opener {
            let device_id = data
                .device_ids
                .lock()
                .expect("libseat device ids")
                .remove(&fd);
            if let Some(device_id) = device_id {
                let _ = opener.close_device(device_id);
                return;
            }
        }
    }
    // SAFETY: libinput transfers ownership of this fd back for closing.
    unsafe { nix::libc::close(fd) };
}

type FnUdevNew = unsafe extern "C" fn() -> *mut c_void;
type FnUdevUnref = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnUdevCreateContext =
    unsafe extern "C" fn(*const LibInputInterface, *mut c_void, *mut c_void) -> *mut c_void;
type FnAssignSeat = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type FnGetFd = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnDispatch = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnGetEvent = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnEventGetType = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnEventGetDevice = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnDeviceGetSysname = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnEventDestroy = unsafe extern "C" fn(*mut c_void);
type FnUnref = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnGetKey = unsafe extern "C" fn(*mut c_void) -> u32;
type FnGetState = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnGetCoord = unsafe extern "C" fn(*mut c_void) -> f64;
type FnGetSlot = unsafe extern "C" fn(*mut c_void) -> c_int;

struct LibInputApi {
    _libinput: DynLib,
    _libudev: DynLib,
    udev_new: FnUdevNew,
    udev_unref: FnUdevUnref,
    udev_create_context: FnUdevCreateContext,
    assign_seat: FnAssignSeat,
    get_fd: FnGetFd,
    dispatch: FnDispatch,
    get_event: FnGetEvent,
    event_get_type: FnEventGetType,
    event_get_device: FnEventGetDevice,
    device_get_sysname: FnDeviceGetSysname,
    event_destroy: FnEventDestroy,
    unref: FnUnref,
    keyboard_get_key: FnGetKey,
    keyboard_get_key_state: FnGetState,
    pointer_get_button: FnGetKey,
    pointer_get_button_state: FnGetState,
    pointer_get_dx: FnGetCoord,
    pointer_get_dy: FnGetCoord,
    pointer_get_absolute_x: FnGetCoord,
    pointer_get_absolute_y: FnGetCoord,
    touch_get_x: FnGetCoord,
    touch_get_y: FnGetCoord,
    touch_get_slot: FnGetSlot,
}

impl LibInputApi {
    fn load() -> Result<Self, BackendError> {
        let libinput = DynLib::open("libinput.so.10")
            .or_else(|_| DynLib::open("libinput.so"))
            .map_err(|err| BackendError::Unavailable(format!("libinput: {err}")))?;
        let libudev = DynLib::open("libudev.so.1")
            .or_else(|_| DynLib::open("libudev.so"))
            .map_err(|err| BackendError::Unavailable(format!("libudev: {err}")))?;
        // SAFETY: all symbols are resolved with the libinput/libudev C ABI.
        unsafe {
            Ok(LibInputApi {
                udev_new: libudev.sym("udev_new")?,
                udev_unref: libudev.sym("udev_unref")?,
                udev_create_context: libinput.sym("libinput_udev_create_context")?,
                assign_seat: libinput.sym("libinput_udev_assign_seat")?,
                get_fd: libinput.sym("libinput_get_fd")?,
                dispatch: libinput.sym("libinput_dispatch")?,
                get_event: libinput.sym("libinput_get_event")?,
                event_get_type: libinput.sym("libinput_event_get_type")?,
                event_get_device: libinput.sym("libinput_event_get_device")?,
                device_get_sysname: libinput.sym("libinput_device_get_sysname")?,
                event_destroy: libinput.sym("libinput_event_destroy")?,
                unref: libinput.sym("libinput_unref")?,
                keyboard_get_key: libinput.sym("libinput_event_keyboard_get_key")?,
                keyboard_get_key_state: libinput.sym("libinput_event_keyboard_get_key_state")?,
                pointer_get_button: libinput.sym("libinput_event_pointer_get_button")?,
                pointer_get_button_state: libinput
                    .sym("libinput_event_pointer_get_button_state")?,
                pointer_get_dx: libinput.sym("libinput_event_pointer_get_dx")?,
                pointer_get_dy: libinput.sym("libinput_event_pointer_get_dy")?,
                pointer_get_absolute_x: libinput.sym("libinput_event_pointer_get_absolute_x")?,
                pointer_get_absolute_y: libinput.sym("libinput_event_pointer_get_absolute_y")?,
                touch_get_x: libinput.sym("libinput_event_touch_get_x")?,
                touch_get_y: libinput.sym("libinput_event_touch_get_y")?,
                touch_get_slot: libinput.sym("libinput_event_touch_get_slot")?,
                _libinput: libinput,
                _libudev: libudev,
            })
        }
        .map_err(|err: String| BackendError::Unavailable(format!("libinput: {err}")))
    }
}

pub struct LibInputSource {
    api: LibInputApi,
    libinput: *mut c_void,
    udev: *mut c_void,
    user_data: *mut InputUserData,
    interface: *mut LibInputInterface,
    fd: c_int,
    next_device_id: u64,
    devices: HashMap<String, u64>,
    /// Events observed while probing the seat; delivered before new polls.
    pending: Vec<DeviceEvent>,
    /// Devices libinput currently holds open for this seat.
    devices_open: usize,
    /// Set when the libinput context cannot be dispatched any more. A faulted
    /// source cannot prove that any device still routes input, so it reports
    /// no devices instead of the last count it happened to observe.
    faulted: bool,
}

// SAFETY: the libinput context is owned and only used by the single input
// thread that owns this source.
unsafe impl Send for LibInputSource {}

impl LibInputSource {
    pub fn open(seat_name: &str, opener: Option<SeatDeviceOpener>) -> Result<Self, BackendError> {
        Self::open_with_device_opener(
            seat_name,
            opener.map(|opener| Arc::new(opener) as Arc<dyn DeviceOpener>),
        )
    }

    pub fn open_with_device_opener(
        seat_name: &str,
        opener: Option<Arc<dyn DeviceOpener>>,
    ) -> Result<Self, BackendError> {
        let api = LibInputApi::load()?;
        let udev = unsafe { (api.udev_new)() };
        if udev.is_null() {
            return Err(BackendError::Unavailable("udev_new failed".to_string()));
        }
        let user_data = Box::into_raw(Box::new(InputUserData {
            opener,
            device_ids: Mutex::new(HashMap::new()),
        }));
        let interface = Box::into_raw(Box::new(LibInputInterface {
            open_restricted,
            close_restricted,
        }));
        let libinput =
            unsafe { (api.udev_create_context)(interface, user_data as *mut c_void, udev) };
        if libinput.is_null() {
            unsafe {
                drop(Box::from_raw(user_data));
                drop(Box::from_raw(interface));
                (api.udev_unref)(udev);
            }
            return Err(BackendError::Unavailable(
                "libinput_udev_create_context failed".to_string(),
            ));
        }
        let seat = CString::new(seat_name)
            .map_err(|_| BackendError::Unavailable("invalid seat name".to_string()))?;
        let rc = unsafe { (api.assign_seat)(libinput, seat.as_ptr()) };
        if rc != 0 {
            unsafe {
                (api.unref)(libinput);
                drop(Box::from_raw(user_data));
                drop(Box::from_raw(interface));
                (api.udev_unref)(udev);
            }
            return Err(BackendError::Unavailable(
                "libinput_udev_assign_seat failed".to_string(),
            ));
        }
        let fd = unsafe { (api.get_fd)(libinput) };
        if fd < 0 {
            unsafe {
                (api.unref)(libinput);
                drop(Box::from_raw(user_data));
                drop(Box::from_raw(interface));
                (api.udev_unref)(udev);
            }
            return Err(BackendError::Unavailable(
                "libinput_get_fd failed".to_string(),
            ));
        }
        let mut source = LibInputSource {
            api,
            libinput,
            udev,
            user_data,
            interface,
            fd,
            next_device_id: 1,
            devices: HashMap::new(),
            pending: Vec::new(),
            devices_open: 0,
            faulted: false,
        };
        // `assign_seat` only schedules device opening; dispatch now so a seat
        // whose device nodes are all unreadable is not mistaken for usable
        // input. Events observed here stay buffered for the input thread.
        source.probe_devices(Duration::from_millis(250))?;
        Ok(source)
    }

    fn device_id(&mut self, device: *mut c_void) -> u64 {
        let name = if device.is_null() {
            String::new()
        } else {
            let ptr = unsafe { (self.api.device_get_sysname)(device) };
            if ptr.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned()
            }
        };
        if let Some(id) = self.devices.get(&name) {
            return *id;
        }
        let id = self.next_device_id;
        self.next_device_id += 1;
        self.devices.insert(name, id);
        id
    }

    /// Number of devices libinput currently holds open for this seat.
    pub fn device_count(&self) -> usize {
        self.devices_open
    }

    /// Wait until libinput has opened at least one device or `timeout`
    /// expires, buffering every event seen on the way for the next `poll`.
    /// A loaded libinput context alone does not prove that any device node is
    /// readable, so readiness must be decided from this result.
    pub fn probe_devices(&mut self, timeout: Duration) -> Result<usize, BackendError> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let rc = unsafe { (self.api.dispatch)(self.libinput) };
            if rc < 0 {
                return Err(BackendError::Io("libinput_dispatch failed".to_string()));
            }
            let events = self.drain_events();
            if !events.is_empty() {
                self.pending.extend(events);
            }
            if self.devices_open > 0 {
                return Ok(self.devices_open);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Ok(0);
            }
            let mut pollfd = [nix::poll::PollFd::new(
                unsafe { std::os::fd::BorrowedFd::borrow_raw(self.fd) },
                nix::poll::PollFlags::POLLIN,
            )];
            let remaining = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
            let ready = nix::poll::poll(
                &mut pollfd,
                nix::poll::PollTimeout::try_from(remaining).unwrap_or(nix::poll::PollTimeout::MAX),
            )
            .map_err(|err| BackendError::Io(format!("poll libinput fd: {err}")))?;
            if ready == 0 {
                return Ok(0);
            }
        }
    }

    fn drain_events(&mut self) -> Vec<DeviceEvent> {
        let mut events = Vec::new();
        loop {
            let event = unsafe { (self.api.get_event)(self.libinput) };
            if event.is_null() {
                break;
            }
            let event_type = unsafe { (self.api.event_get_type)(event) };
            let device = unsafe { (self.api.event_get_device)(event) };
            let device_id = self.device_id(device);
            match event_type {
                LIBINPUT_EVENT_DEVICE_ADDED => {
                    self.devices_open += 1;
                    events.push(DeviceEvent::Added { device_id });
                }
                LIBINPUT_EVENT_DEVICE_REMOVED => {
                    self.devices_open = self.devices_open.saturating_sub(1);
                    events.push(DeviceEvent::Removed { device_id });
                }
                LIBINPUT_EVENT_KEYBOARD_KEY => {
                    let code = unsafe { (self.api.keyboard_get_key)(event) };
                    let state = unsafe { (self.api.keyboard_get_key_state)(event) };
                    events.push(DeviceEvent::Input {
                        device_id,
                        kind: InputKind::Keyboard,
                        payload: Some(InputPayload::Key {
                            code,
                            pressed: state == 1,
                        }),
                    });
                }
                LIBINPUT_EVENT_POINTER_MOTION => {
                    let dx = unsafe { (self.api.pointer_get_dx)(event) };
                    let dy = unsafe { (self.api.pointer_get_dy)(event) };
                    events.push(pointer_relative_event(device_id, dx, dy));
                }
                LIBINPUT_EVENT_POINTER_MOTION_ABSOLUTE => {
                    let x = unsafe { (self.api.pointer_get_absolute_x)(event) };
                    let y = unsafe { (self.api.pointer_get_absolute_y)(event) };
                    events.push(pointer_absolute_event(device_id, x, y));
                }
                LIBINPUT_EVENT_POINTER_BUTTON => {
                    let button = unsafe { (self.api.pointer_get_button)(event) };
                    let state = unsafe { (self.api.pointer_get_button_state)(event) };
                    events.push(DeviceEvent::Input {
                        device_id,
                        kind: InputKind::Pointer,
                        payload: Some(InputPayload::Button {
                            button,
                            pressed: state == 1,
                        }),
                    });
                }
                LIBINPUT_EVENT_TOUCH_DOWN
                | LIBINPUT_EVENT_TOUCH_UP
                | LIBINPUT_EVENT_TOUCH_MOTION
                | LIBINPUT_EVENT_TOUCH_CANCEL => {
                    let x = unsafe { (self.api.touch_get_x)(event) };
                    let y = unsafe { (self.api.touch_get_y)(event) };
                    let slot = unsafe { (self.api.touch_get_slot)(event) };
                    let phase = match event_type {
                        LIBINPUT_EVENT_TOUCH_DOWN => TouchPhase::Down,
                        LIBINPUT_EVENT_TOUCH_UP => TouchPhase::Up,
                        LIBINPUT_EVENT_TOUCH_MOTION => TouchPhase::Motion,
                        _ => TouchPhase::Cancel,
                    };
                    events.push(touch_event(device_id, slot.max(0) as u32, phase, x, y));
                }
                _ => {}
            }
            unsafe { (self.api.event_destroy)(event) };
        }
        events
    }
}

impl InputSource for LibInputSource {
    fn poll(&mut self, timeout: Duration) -> Result<Vec<DeviceEvent>, BackendError> {
        if !self.pending.is_empty() {
            return Ok(std::mem::take(&mut self.pending));
        }
        let mut pollfd = [nix::poll::PollFd::new(
            unsafe { std::os::fd::BorrowedFd::borrow_raw(self.fd) },
            nix::poll::PollFlags::POLLIN,
        )];
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let ready = loop {
            match nix::poll::poll(
                &mut pollfd,
                nix::poll::PollTimeout::try_from(timeout_ms).unwrap_or(nix::poll::PollTimeout::MAX),
            ) {
                // A signal between poll and the event loop is retryable: the
                // device state is unchanged.
                Err(nix::errno::Errno::EINTR) => continue,
                Ok(ready) => break ready,
                Err(err) => {
                    self.faulted = true;
                    return Err(BackendError::Io(format!("poll libinput fd: {err}")));
                }
            }
        };
        if ready == 0 {
            return Ok(Vec::new());
        }
        let rc = unsafe { (self.api.dispatch)(self.libinput) };
        if rc < 0 {
            // The context can no longer be driven. The cached device count is
            // then no evidence that input still routes, so withdraw it.
            self.faulted = true;
            return Err(BackendError::Io("libinput_dispatch failed".to_string()));
        }
        self.faulted = false;
        Ok(self.drain_events())
    }

    fn device_count(&self) -> usize {
        if self.faulted {
            0
        } else {
            self.devices_open
        }
    }
}

impl Drop for LibInputSource {
    fn drop(&mut self) {
        unsafe {
            (self.api.unref)(self.libinput);
            (self.api.udev_unref)(self.udev);
            drop(Box::from_raw(self.user_data));
            drop(Box::from_raw(self.interface));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[repr(C)]
    struct FakeEvent {
        ty: c_int,
        slot: c_int,
    }

    static EVENTS: [FakeEvent; 9] = [
        FakeEvent {
            ty: LIBINPUT_EVENT_DEVICE_ADDED,
            slot: 0,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_KEYBOARD_KEY,
            slot: 0,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_POINTER_MOTION,
            slot: 0,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_POINTER_MOTION_ABSOLUTE,
            slot: 0,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_TOUCH_DOWN,
            slot: 5,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_TOUCH_MOTION,
            slot: 5,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_TOUCH_UP,
            slot: 5,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_TOUCH_CANCEL,
            slot: 6,
        },
        FakeEvent {
            ty: LIBINPUT_EVENT_DEVICE_REMOVED,
            slot: 0,
        },
    ];
    static INDEX: AtomicUsize = AtomicUsize::new(0);

    // The fake streams are process-global; keep tests that consume them from
    // observing each other's resets.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    static ADDED_EVENTS: [FakeEvent; 1] = [FakeEvent {
        ty: LIBINPUT_EVENT_DEVICE_ADDED,
        slot: 0,
    }];
    static ADDED_INDEX: AtomicUsize = AtomicUsize::new(0);
    static DISPATCH_FAILURES: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn added_only_get_event(_li: *mut c_void) -> *mut c_void {
        let index = ADDED_INDEX.fetch_add(1, Ordering::SeqCst);
        if index >= ADDED_EVENTS.len() {
            std::ptr::null_mut()
        } else {
            &ADDED_EVENTS[index] as *const FakeEvent as *mut c_void
        }
    }

    unsafe extern "C" fn fake_get_event(_li: *mut c_void) -> *mut c_void {
        let index = INDEX.fetch_add(1, Ordering::SeqCst);
        if index >= EVENTS.len() {
            std::ptr::null_mut()
        } else {
            &EVENTS[index] as *const FakeEvent as *mut c_void
        }
    }
    unsafe extern "C" fn fake_event_type(event: *mut c_void) -> c_int {
        unsafe { (*(event as *const FakeEvent)).ty }
    }
    unsafe extern "C" fn fake_event_slot(event: *mut c_void) -> c_int {
        unsafe { (*(event as *const FakeEvent)).slot }
    }
    unsafe extern "C" fn fake_event_device(_event: *mut c_void) -> *mut c_void {
        std::ptr::dangling_mut::<c_void>()
    }
    unsafe extern "C" fn fake_device_sysname(_device: *mut c_void) -> *const c_char {
        c"event3".as_ptr()
    }
    unsafe extern "C" fn fake_event_destroy(_event: *mut c_void) {}
    unsafe extern "C" fn fake_unref(ptr: *mut c_void) -> *mut c_void {
        ptr
    }
    unsafe extern "C" fn fake_udev_new() -> *mut c_void {
        std::ptr::dangling_mut::<c_void>()
    }
    unsafe extern "C" fn fake_create_context(
        _interface: *const LibInputInterface,
        _data: *mut c_void,
        udev: *mut c_void,
    ) -> *mut c_void {
        udev
    }
    unsafe extern "C" fn fake_assign_seat(_li: *mut c_void, _seat: *const c_char) -> c_int {
        0
    }
    unsafe extern "C" fn fake_get_fd(_li: *mut c_void) -> c_int {
        0
    }
    unsafe extern "C" fn fake_dispatch(_li: *mut c_void) -> c_int {
        if DISPATCH_FAILURES.load(Ordering::SeqCst) > 0 {
            DISPATCH_FAILURES.fetch_sub(1, Ordering::SeqCst);
            -1
        } else {
            0
        }
    }
    unsafe extern "C" fn fake_get_key(_event: *mut c_void) -> u32 {
        77
    }
    unsafe extern "C" fn fake_get_state(_event: *mut c_void) -> c_int {
        1
    }
    unsafe extern "C" fn fake_get_dx(_event: *mut c_void) -> f64 {
        12.5
    }
    unsafe extern "C" fn fake_get_dy(_event: *mut c_void) -> f64 {
        -3.5
    }
    unsafe extern "C" fn fake_get_absolute_x(_event: *mut c_void) -> f64 {
        100.5
    }
    unsafe extern "C" fn fake_get_absolute_y(_event: *mut c_void) -> f64 {
        200.5
    }
    unsafe extern "C" fn fake_touch_x(_event: *mut c_void) -> f64 {
        160.5
    }
    unsafe extern "C" fn fake_touch_y(_event: *mut c_void) -> f64 {
        120.5
    }

    fn fake_api() -> LibInputApi {
        LibInputApi {
            _libinput: DynLib::open("libc.so.6").expect("libc"),
            _libudev: DynLib::open("libc.so.6").expect("libc"),
            udev_new: fake_udev_new,
            udev_unref: fake_unref,
            udev_create_context: fake_create_context,
            assign_seat: fake_assign_seat,
            get_fd: fake_get_fd,
            dispatch: fake_dispatch,
            keyboard_get_key: fake_get_key,
            keyboard_get_key_state: fake_get_state,
            pointer_get_button: fake_get_key,
            pointer_get_button_state: fake_get_state,
            pointer_get_dx: fake_get_dx,
            pointer_get_dy: fake_get_dy,
            pointer_get_absolute_x: fake_get_absolute_x,
            pointer_get_absolute_y: fake_get_absolute_y,
            touch_get_x: fake_touch_x,
            touch_get_y: fake_touch_y,
            touch_get_slot: fake_event_slot,
            get_event: fake_get_event,
            event_get_type: fake_event_type,
            event_get_device: fake_event_device,
            device_get_sysname: fake_device_sysname,
            event_destroy: fake_event_destroy,
            unref: fake_unref,
        }
    }

    fn test_source(api: LibInputApi, fd: c_int) -> LibInputSource {
        let user_data = Box::into_raw(Box::new(InputUserData {
            opener: None,
            device_ids: Mutex::new(HashMap::new()),
        }));
        let interface = Box::into_raw(Box::new(LibInputInterface {
            open_restricted,
            close_restricted,
        }));
        LibInputSource {
            api,
            libinput: std::ptr::dangling_mut::<c_void>(),
            udev: std::ptr::dangling_mut::<c_void>(),
            user_data,
            interface,
            fd,
            next_device_id: 1,
            devices: HashMap::new(),
            pending: Vec::new(),
            devices_open: 0,
            faulted: false,
        }
    }

    /// A faulted libinput context cannot prove that any device still routes
    /// input. The cached open-device count must be withdrawn while it is
    /// faulted and restored on the next successful dispatch.
    #[test]
    fn dispatch_failure_withdraws_the_cached_device_count_and_recovers() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        ADDED_INDEX.store(0, Ordering::SeqCst);
        let (read, write_end) = nix::unistd::pipe().expect("pipe");
        nix::unistd::write(&write_end, b"x").expect("signal readable");
        let mut api = fake_api();
        api.get_event = added_only_get_event;
        let fd = std::os::fd::AsRawFd::as_raw_fd(&read);
        let mut source = test_source(api, fd);

        // Normal phase: one device opens, so it reports one device.
        nix::unistd::write(&write_end, b"x").expect("signal readable");
        let events = source.poll(Duration::ZERO).expect("poll");
        assert!(matches!(events[0], DeviceEvent::Added { .. }));
        assert_eq!(
            InputSource::device_count(&source),
            1,
            "an open device must be reported"
        );

        // Persistent failure: dispatch keeps failing while the cached count
        // still says one device opened.
        DISPATCH_FAILURES.store(2, Ordering::SeqCst);
        nix::unistd::write(&write_end, b"x").expect("signal readable");
        assert!(source.poll(Duration::ZERO).is_err());
        assert_eq!(
            source.devices_open, 1,
            "the stale count is retained internally, as the reviewer reported"
        );
        assert_eq!(
            InputSource::device_count(&source),
            0,
            "a faulted source must not announce a device it can no longer route"
        );
        nix::unistd::write(&write_end, b"x").expect("signal readable");
        assert!(source.poll(Duration::ZERO).is_err());
        assert_eq!(
            InputSource::device_count(&source),
            0,
            "a sustained failure keeps the device withdrawn"
        );

        // Recovery: a successful dispatch restores the observed count.
        nix::unistd::write(&write_end, b"x").expect("signal readable");
        assert!(source.poll(Duration::ZERO).is_ok());
        assert_eq!(
            InputSource::device_count(&source),
            1,
            "recovery must restore the device"
        );
        drop(read);
        drop(write_end);
    }

    #[test]
    fn libinput_events_keep_motion_kind_and_touch_lifecycle() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        INDEX.store(0, Ordering::SeqCst);
        let mut source = test_source(fake_api(), 0);
        let events = source.drain_events();
        assert_eq!(events.len(), 9);
        assert!(matches!(events[0], DeviceEvent::Added { device_id: 1 }));
        assert!(matches!(
            events[1],
            DeviceEvent::Input {
                device_id: 1,
                kind: InputKind::Keyboard,
                payload: Some(InputPayload::Key {
                    code: 77,
                    pressed: true
                }),
            }
        ));
        assert!(matches!(
            events[2],
            DeviceEvent::Input {
                kind: InputKind::Pointer,
                payload: Some(InputPayload::Motion { dx: 12.5, dy: -3.5 }),
                ..
            }
        ));
        assert!(matches!(
            events[3],
            DeviceEvent::Input {
                kind: InputKind::Pointer,
                payload: Some(InputPayload::MotionAbsolute { x: 100.5, y: 200.5 }),
                ..
            }
        ));
        let expected = [
            TouchPhase::Down,
            TouchPhase::Motion,
            TouchPhase::Up,
            TouchPhase::Cancel,
        ];
        for (event, phase) in events[4..8].iter().zip(expected) {
            match event {
                DeviceEvent::Input {
                    kind: InputKind::Touch,
                    payload:
                        Some(InputPayload::Touch {
                            contact_id,
                            phase: actual,
                            x: 160.5,
                            y: 120.5,
                        }),
                    ..
                } => {
                    assert_eq!(*actual, phase);
                    assert_eq!(*contact_id, if phase == TouchPhase::Cancel { 6 } else { 5 });
                }
                other => panic!("unexpected touch event {other:?}"),
            }
        }
        assert!(matches!(events[8], DeviceEvent::Removed { device_id: 1 }));
        assert!(source.drain_events().is_empty());
        assert_eq!(source.device_count(), 0);
    }

    #[test]
    fn conversion_helpers_keep_relative_absolute_and_contact_distinct() {
        assert!(matches!(
            pointer_relative_event(9, 1.5, -2.5),
            DeviceEvent::Input {
                payload: Some(InputPayload::Motion { dx: 1.5, dy: -2.5 }),
                ..
            }
        ));
        assert!(matches!(
            pointer_absolute_event(9, 30.0, 40.0),
            DeviceEvent::Input {
                payload: Some(InputPayload::MotionAbsolute { x: 30.0, y: 40.0 }),
                ..
            }
        ));
        assert!(matches!(
            touch_event(9, 3, TouchPhase::Cancel, 5.0, 6.0),
            DeviceEvent::Input {
                payload: Some(InputPayload::Touch {
                    contact_id: 3,
                    phase: TouchPhase::Cancel,
                    x: 5.0,
                    y: 6.0,
                }),
                ..
            }
        ));
    }

    #[test]
    fn startup_probe_reports_no_device_when_libinput_opens_none() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        // Every event node may be unreadable (EACCES): libinput then opens no
        // device and emits nothing. Readiness must not claim usable input.
        INDEX.store(EVENTS.len(), Ordering::SeqCst);
        let mut source = test_source(fake_api(), 0);
        let devices = source
            .probe_devices(Duration::from_millis(10))
            .expect("probe");
        assert_eq!(devices, 0);
        assert_eq!(source.device_count(), 0);
    }

    #[test]
    fn startup_probe_counts_opened_devices_and_buffers_their_events() {
        let _guard = TEST_LOCK.lock().expect("test lock");
        // DEVICE_ADDED is only emitted after libinput opened the device, so
        // the probe counts exactly the devices the daemon can actually use.
        ADDED_INDEX.store(0, Ordering::SeqCst);
        let mut api = fake_api();
        api.get_event = added_only_get_event;
        let mut source = test_source(api, 0);
        let devices = source
            .probe_devices(Duration::from_millis(10))
            .expect("probe");
        assert_eq!(devices, 1);
        let buffered = source
            .poll(Duration::from_millis(0))
            .expect("buffered events");
        assert_eq!(buffered.len(), 1);
        assert!(matches!(buffered[0], DeviceEvent::Added { device_id: 1 }));
    }
}
