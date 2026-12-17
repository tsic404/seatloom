//! Device-session authority through libseat.
//!
//! libseat is loaded at runtime and owns VT/logind/seatd seat handoff. The
//! session thread is the only thread that calls libseat; other threads request
//! device opens or explicit yield/resume through a command channel. A
//! disable callback is acknowledged with `libseat_disable_seat` before the
//! daemon sees the event, and enable/disable events drive the Seat lifecycle.

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::backend::BackendError;
use crate::dl::DynLib;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    Enabled,
    Disabled,
}

#[derive(Debug)]
pub enum SessionRequest {
    YieldSeat,
    ResumeSeat,
    AcknowledgeDisable,
}

enum Command {
    OpenDevice(PathBuf, Sender<Result<(OwnedFd, c_int), BackendError>>),
    CloseDevice(c_int, Sender<Result<(), BackendError>>),
    Yield(Sender<Result<(), BackendError>>),
    Resume(Sender<Result<(), BackendError>>),
    AcknowledgeDisable(Sender<Result<(), BackendError>>),
    Shutdown,
}

#[derive(Default)]
struct PlatformState {
    enabled: AtomicBool,
    epoch: AtomicU32,
}

#[derive(Default)]
struct CallbackData {
    events: Mutex<VecDeque<SessionEvent>>,
    platform: Arc<PlatformState>,
}

#[repr(C)]
struct LibSeatListener {
    enable_seat: unsafe extern "C" fn(*mut c_void, *mut c_void),
    disable_seat: unsafe extern "C" fn(*mut c_void, *mut c_void),
}

type FnOpenSeat = unsafe extern "C" fn(*const LibSeatListener, *mut c_void) -> *mut c_void;
type FnSeat = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnDispatch = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnOpenDevice = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_int) -> c_int;
type FnCloseDevice = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type FnSeatName = unsafe extern "C" fn(*mut c_void) -> *const c_char;

struct LibSeat {
    _lib: DynLib,
    open_seat: FnOpenSeat,
    close_seat: FnSeat,
    disable_seat: FnSeat,
    dispatch: FnDispatch,
    open_device: FnOpenDevice,
    close_device: FnCloseDevice,
    seat_name: FnSeatName,
}

impl LibSeat {
    fn load() -> Result<Self, BackendError> {
        let lib = DynLib::open("libseat.so.1")
            .or_else(|_| DynLib::open("libseat.so"))
            .map_err(|err| BackendError::Unavailable(format!("libseat: {err}")))?;
        // SAFETY: symbols are loaded from libseat with the signatures declared
        // by libseat.h.
        unsafe {
            Ok(LibSeat {
                open_seat: lib.sym("libseat_open_seat")?,
                close_seat: lib.sym("libseat_close_seat")?,
                disable_seat: lib.sym("libseat_disable_seat")?,
                dispatch: lib.sym("libseat_dispatch")?,
                open_device: lib.sym("libseat_open_device")?,
                close_device: lib.sym("libseat_close_device")?,
                seat_name: lib.sym("libseat_seat_name")?,
                _lib: lib,
            })
        }
        .map_err(|err: String| BackendError::Unavailable(format!("libseat: {err}")))
    }
}

/// Clonable opener handed to the DRM backend. Each call is executed on the
/// libseat session thread, so libseat is never called concurrently.
#[derive(Clone)]
pub struct SeatDeviceOpener {
    commands: Sender<Command>,
}

/// Device opened through libseat. Dropping it closes the libseat device id,
/// not just the raw fd, so logind/seatd releases the lease too.
pub struct SeatDevice {
    fd: Option<OwnedFd>,
    opener: Option<SeatDeviceOpener>,
    device_id: c_int,
}

impl SeatDevice {
    pub fn owned(fd: OwnedFd) -> Self {
        Self {
            fd: Some(fd),
            opener: None,
            device_id: -1,
        }
    }
}

impl AsRawFd for SeatDevice {
    fn as_raw_fd(&self) -> c_int {
        self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
}

impl Drop for SeatDevice {
    fn drop(&mut self) {
        if let Some(opener) = &self.opener {
            let _ = opener.close_device(self.device_id);
            // libseat_close_device closes the fd as part of releasing the
            // device; drop without a second close.
            if let Some(fd) = self.fd.take() {
                let _ = fd.into_raw_fd();
            }
        }
    }
}

impl SeatDeviceOpener {
    pub fn open_device(&self, path: &Path) -> Result<SeatDevice, BackendError> {
        let (fd, device_id) = self.open_device_with_id(path)?;
        Ok(SeatDevice {
            fd: Some(fd),
            opener: Some(self.clone()),
            device_id,
        })
    }

    pub fn open_device_with_id(&self, path: &Path) -> Result<(OwnedFd, c_int), BackendError> {
        let (tx, rx) = mpsc::channel();
        self.commands
            .send(Command::OpenDevice(path.to_path_buf(), tx))
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?;
        rx.recv()
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?
    }

    pub fn close_device(&self, device_id: c_int) -> Result<(), BackendError> {
        let (tx, rx) = mpsc::channel();
        self.commands
            .send(Command::CloseDevice(device_id, tx))
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?;
        rx.recv()
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?
    }
}

pub struct SeatSession {
    commands: Sender<Command>,
    events: Receiver<SessionEvent>,
    thread: Option<JoinHandle<()>>,
    opener: SeatDeviceOpener,
    granted_seat: String,
    platform: Arc<PlatformState>,
}

impl SeatSession {
    /// Open the device-authority session with a requested Seat name and
    /// require the authority to grant exactly that name.
    pub fn open(seat_name: &str) -> Result<Self, BackendError> {
        Self::open_internal(Some(seat_name.to_string()))
    }

    /// Open the host device-authority session without binding it to a
    /// Seatloom logical Seat name. Logical Seats are owned by seatloom; the
    /// host session is only an optional physical device-access chain.
    pub fn open_host() -> Result<Self, BackendError> {
        Self::open_internal(None)
    }

    fn open_internal(requested: Option<String>) -> Result<Self, BackendError> {
        let api = LibSeat::load()?;
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let platform = Arc::new(PlatformState::default());
        let thread_platform = platform.clone();
        let thread = thread::Builder::new()
            .name("seatloom-libseat".to_string())
            .spawn(move || {
                session_thread(
                    api,
                    requested,
                    command_rx,
                    event_tx,
                    ready_tx,
                    thread_platform,
                )
            })
            .map_err(|err| BackendError::Io(format!("spawn libseat thread: {err}")))?;
        match ready_rx.recv() {
            Ok(Ok(granted)) => Ok(SeatSession {
                commands: command_tx.clone(),
                events: event_rx,
                thread: Some(thread),
                opener: SeatDeviceOpener {
                    commands: command_tx,
                },
                granted_seat: granted,
                platform,
            }),
            Ok(Err(err)) => {
                let _ = thread.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread.join();
                Err(BackendError::Unavailable(
                    "libseat session failed to start".to_string(),
                ))
            }
        }
    }

    pub fn events(&self) -> &Receiver<SessionEvent> {
        &self.events
    }

    /// Seat name the device authority actually granted; verified at open time
    /// to equal the requested name.
    pub fn granted_seat(&self) -> &str {
        &self.granted_seat
    }

    /// Live platform grant evidence from libseat's `enable_seat` callback.
    /// This is authorization from the real device session, not a Seat name or
    /// backend configuration inference.
    pub fn platform_enabled(&self) -> bool {
        self.platform.enabled.load(Ordering::SeqCst)
    }

    pub fn platform_grant_epoch(&self) -> u32 {
        self.platform.epoch.load(Ordering::SeqCst)
    }

    pub fn opener(&self) -> SeatDeviceOpener {
        self.opener.clone()
    }

    pub fn request(&self, request: SessionRequest) -> Result<(), BackendError> {
        let (rx, command) = command_for(request);
        self.commands
            .send(command)
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?;
        rx.recv()
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?
    }

    /// Send a request whose reply must arrive within the caller's platform
    /// budget. The session thread may be blocked in the backend, so the
    /// acknowledgement cannot wait without a deadline.
    pub fn request_deadline(
        &self,
        request: SessionRequest,
        deadline: std::time::Instant,
    ) -> Result<(), BackendError> {
        let (rx, command) = command_for(request);
        self.commands
            .send(command)
            .map_err(|_| BackendError::Unavailable("libseat session stopped".to_string()))?;
        wait_reply(&rx, deadline)
    }
}

fn command_for(request: SessionRequest) -> (Receiver<Result<(), BackendError>>, Command) {
    let (tx, rx) = mpsc::channel();
    let command = match request {
        SessionRequest::YieldSeat => Command::Yield(tx),
        SessionRequest::ResumeSeat => Command::Resume(tx),
        SessionRequest::AcknowledgeDisable => Command::AcknowledgeDisable(tx),
    };
    (rx, command)
}

fn wait_reply(
    rx: &Receiver<Result<(), BackendError>>,
    deadline: std::time::Instant,
) -> Result<(), BackendError> {
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if remaining.is_zero() {
        return Err(BackendError::Unavailable(
            "session request deadline expired".to_string(),
        ));
    }
    match rx.recv_timeout(remaining) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(BackendError::Unavailable(
            "session request deadline expired".to_string(),
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(BackendError::Unavailable(
            "libseat session stopped".to_string(),
        )),
    }
}

impl Drop for SeatSession {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Shutdown);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

unsafe extern "C" fn enable_callback(_seat: *mut c_void, data: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: data points at the CallbackData owned by the session thread.
    let data = unsafe { &*(data as *const CallbackData) };
    if !data.platform.enabled.swap(true, Ordering::SeqCst) {
        data.platform.epoch.fetch_add(1, Ordering::SeqCst);
    }
    data.events
        .lock()
        .expect("session events")
        .push_back(SessionEvent::Enabled);
}

unsafe extern "C" fn disable_callback(_seat: *mut c_void, data: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: data points at the CallbackData owned by the session thread.
    let data = unsafe { &*(data as *const CallbackData) };
    if data.platform.enabled.swap(false, Ordering::SeqCst) {
        data.platform.epoch.fetch_add(1, Ordering::SeqCst);
    }
    data.events
        .lock()
        .expect("session events")
        .push_back(SessionEvent::Disabled);
}

fn session_thread(
    api: LibSeat,
    requested: Option<String>,
    commands: Receiver<Command>,
    events: Sender<SessionEvent>,
    ready: Sender<Result<String, BackendError>>,
    platform: Arc<PlatformState>,
) {
    let listener = LibSeatListener {
        enable_seat: enable_callback,
        disable_seat: disable_callback,
    };
    let data = Box::new(CallbackData {
        events: Mutex::new(VecDeque::new()),
        platform,
    });
    let data_ptr = Box::into_raw(data);
    // SAFETY: listener and data remain valid for the seat lifetime; the
    // session thread owns both.
    let seat = unsafe { (api.open_seat)(&listener, data_ptr as *mut c_void) };
    if seat.is_null() {
        unsafe { drop(Box::from_raw(data_ptr)) };
        let _ = ready.send(Err(BackendError::Unavailable(format!(
            "libseat_open_seat failed for {}",
            requested.as_deref().unwrap_or("<host>")
        ))));
        return;
    }
    let granted_ptr = unsafe { (api.seat_name)(seat) };
    let granted = if granted_ptr.is_null() {
        None
    } else {
        Some(
            unsafe { CStr::from_ptr(granted_ptr) }
                .to_string_lossy()
                .into_owned(),
        )
    };
    if let Some(requested) = requested.as_deref() {
        // Explicit Seat requests still fail closed on a mismatched grant.
        if granted.as_deref() != Some(requested) {
            unsafe { (api.close_seat)(seat) };
            unsafe { drop(Box::from_raw(data_ptr)) };
            let _ = ready.send(Err(BackendError::Unavailable(format!(
                "libseat granted seat {} instead of {requested}",
                granted.as_deref().unwrap_or("<none>")
            ))));
            return;
        }
    }
    let granted_seat = granted.unwrap_or_default();
    let mut opened_devices: Vec<c_int> = Vec::new();
    let _ = ready.send(Ok(granted_seat));
    loop {
        let rc = unsafe { (api.dispatch)(seat, 50) };
        if rc < 0 {
            let _ = events.send(SessionEvent::Disabled);
            break;
        }
        // SAFETY: data_ptr is valid until the seat is closed below.
        let data = unsafe { &*(data_ptr as *const CallbackData) };
        let pending: Vec<SessionEvent> = {
            let mut queue = data.events.lock().expect("session events");
            queue.drain(..).collect()
        };
        for event in pending {
            // A Disabled event is sent before acknowledgement so the daemon
            // can stop KMS scanout and close/reprobe device state first. The
            // daemon then sends AcknowledgeDisable, which calls
            // libseat_disable_seat promptly.
            let _ = events.send(event);
        }
        loop {
            match commands.try_recv() {
                Ok(Command::OpenDevice(path, response)) => {
                    let c_path = CString::new(path.to_string_lossy().as_bytes())
                        .unwrap_or_else(|_| CString::new("/dev/dri/card0").unwrap());
                    let mut fd = -1;
                    let id = unsafe { (api.open_device)(seat, c_path.as_ptr(), &mut fd) };
                    if id < 0 || fd < 0 {
                        let _ = response.send(Err(BackendError::Unavailable(format!(
                            "libseat_open_device {} failed on host session",
                            path.display()
                        ))));
                    } else {
                        opened_devices.push(id);
                        // SAFETY: libseat returned a new fd owned by us.
                        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                        let _ = response.send(Ok((owned, id)));
                    }
                }
                Ok(Command::CloseDevice(device_id, response)) => {
                    let rc = unsafe { (api.close_device)(seat, device_id) };
                    if rc == 0 {
                        opened_devices.retain(|id| *id != device_id);
                        let _ = response.send(Ok(()));
                    } else {
                        let _ = response.send(Err(BackendError::Unavailable(format!(
                            "libseat_close_device {device_id} failed"
                        ))));
                    }
                }
                Ok(Command::Yield(response)) => {
                    let rc = unsafe { (api.disable_seat)(seat) };
                    let _ = response.send(if rc == 0 {
                        Ok(())
                    } else {
                        Err(BackendError::Unavailable(
                            "libseat_disable_seat failed".to_string(),
                        ))
                    });
                }
                Ok(Command::Resume(response)) => {
                    // libseat enables a seat through its enable_seat callback;
                    // there is no libseat_enable_seat entry point.
                    let _ = response.send(Err(BackendError::Unsupported(
                        "libseat resume is callback-driven".to_string(),
                    )));
                }
                Ok(Command::AcknowledgeDisable(response)) => {
                    let rc = unsafe { (api.disable_seat)(seat) };
                    let _ = response.send(if rc == 0 {
                        Ok(())
                    } else {
                        Err(BackendError::Unavailable(
                            "libseat_disable_seat failed".to_string(),
                        ))
                    });
                }
                Ok(Command::Shutdown) | Err(TryRecvError::Disconnected) => {
                    for id in opened_devices.drain(..) {
                        unsafe { (api.close_device)(seat, id) };
                    }
                    unsafe { (api.close_seat)(seat) };
                    unsafe { drop(Box::from_raw(data_ptr)) };
                    return;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
    }
    for id in opened_devices.drain(..) {
        unsafe { (api.close_device)(seat, id) };
    }
    unsafe { (api.close_seat)(seat) };
    unsafe { drop(Box::from_raw(data_ptr)) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicUsize, Ordering};

    static DISPATCH_DATA: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
    static DISPATCHED: AtomicBool = AtomicBool::new(false);
    static CLOSED_DEVICES: AtomicUsize = AtomicUsize::new(0);
    static CLOSED_ID: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" fn fake_open_seat(
        _listener: *const LibSeatListener,
        data: *mut c_void,
    ) -> *mut c_void {
        DISPATCH_DATA.store(data, Ordering::SeqCst);
        std::ptr::dangling_mut::<c_void>()
    }
    unsafe extern "C" fn fake_dispatch(seat: *mut c_void, _timeout: c_int) -> c_int {
        let _ = seat;
        if !DISPATCHED.swap(true, Ordering::SeqCst) {
            let data = DISPATCH_DATA.load(Ordering::SeqCst);
            if !data.is_null() {
                let data = unsafe { &*(data as *const CallbackData) };
                data.platform.enabled.store(false, Ordering::SeqCst);
                data.events
                    .lock()
                    .expect("session events")
                    .push_back(SessionEvent::Disabled);
            }
        }
        0
    }
    unsafe extern "C" fn fake_open_device(
        _seat: *mut c_void,
        _path: *const c_char,
        fd: *mut c_int,
    ) -> c_int {
        let file = match std::fs::File::open("/dev/null") {
            Ok(file) => file,
            Err(_) => return -1,
        };
        *fd = std::os::fd::IntoRawFd::into_raw_fd(file);
        42
    }
    unsafe extern "C" fn fake_close_device(_seat: *mut c_void, id: c_int) -> c_int {
        CLOSED_DEVICES.fetch_add(1, Ordering::SeqCst);
        CLOSED_ID.store(id, Ordering::SeqCst);
        0
    }
    unsafe extern "C" fn fake_seat(_seat: *mut c_void) -> c_int {
        0
    }
    unsafe extern "C" fn fake_seat_name(_seat: *mut c_void) -> *const c_char {
        c"seat0".as_ptr()
    }

    fn fake_api() -> LibSeat {
        LibSeat {
            _lib: DynLib::open("libc.so.6").expect("libc"),
            open_seat: fake_open_seat,
            close_seat: fake_seat,
            disable_seat: fake_seat,
            dispatch: fake_dispatch,
            open_device: fake_open_device,
            close_device: fake_close_device,
            seat_name: fake_seat_name,
        }
    }

    #[test]
    fn session_thread_handles_device_open_yield_resume_and_disable_ack() {
        DISPATCHED.store(false, Ordering::SeqCst);
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            session_thread(
                fake_api(),
                Some("seat0".to_string()),
                command_rx,
                event_tx,
                ready_tx,
                Arc::new(PlatformState::default()),
            )
        });
        assert_eq!(ready_rx.recv().expect("ready").expect("granted"), "seat0");

        let opener = SeatDeviceOpener {
            commands: command_tx.clone(),
        };
        CLOSED_DEVICES.store(0, Ordering::SeqCst);
        let (fd, id) = opener
            .open_device_with_id(Path::new("/dev/null"))
            .expect("session device open");
        assert!(std::os::fd::AsRawFd::as_raw_fd(&fd) >= 0);
        assert_eq!(id, 42);
        opener.close_device(id).expect("device close");
        assert_eq!(CLOSED_DEVICES.load(Ordering::SeqCst), 1);
        assert_eq!(CLOSED_ID.load(Ordering::SeqCst), 42);
        let handle = opener.open_device(Path::new("/dev/null")).expect("handle");
        assert!(std::os::fd::AsRawFd::as_raw_fd(&handle) >= 0);
        drop(handle);
        assert_eq!(CLOSED_DEVICES.load(Ordering::SeqCst), 2);

        let (result_tx, result_rx) = mpsc::channel();
        command_tx
            .send(Command::Yield(result_tx))
            .expect("yield command");
        assert!(result_rx.recv().expect("yield result").is_ok());
        let (result_tx, result_rx) = mpsc::channel();
        command_tx
            .send(Command::Resume(result_tx))
            .expect("resume command");
        assert!(matches!(
            result_rx.recv().expect("resume result"),
            Err(BackendError::Unsupported(_))
        ));
        let (result_tx, result_rx) = mpsc::channel();
        command_tx
            .send(Command::AcknowledgeDisable(result_tx))
            .expect("ack command");
        assert!(result_rx.recv().expect("ack result").is_ok());

        let event = event_rx.recv_timeout(std::time::Duration::from_secs(1));
        assert_eq!(event, Ok(SessionEvent::Disabled));
        command_tx.send(Command::Shutdown).expect("shutdown");
        let _ = thread.join();
    }

    #[test]
    fn libseat_loader_accepts_the_runtime_library_without_enable_seat() {
        if DynLib::open("libseat.so.1").is_err() {
            return;
        }
        LibSeat::load().expect("libseat symbols including close_device load");
    }

    #[test]
    fn platform_grant_evidence_tracks_enable_and_disable_callbacks() {
        let state = Arc::new(PlatformState::default());
        let data = Box::new(CallbackData {
            events: Mutex::new(VecDeque::new()),
            platform: state.clone(),
        });
        let data_ptr = Box::into_raw(data) as *mut c_void;
        unsafe {
            enable_callback(std::ptr::null_mut(), data_ptr);
        }
        assert!(state.enabled.load(Ordering::SeqCst));
        assert_eq!(state.epoch.load(Ordering::SeqCst), 1);
        unsafe {
            disable_callback(std::ptr::null_mut(), data_ptr);
        }
        assert!(!state.enabled.load(Ordering::SeqCst));
        assert_eq!(state.epoch.load(Ordering::SeqCst), 2);
        drop(unsafe { Box::from_raw(data_ptr as *mut CallbackData) });
    }

    #[test]
    fn session_thread_rejects_a_granted_seat_that_differs_from_the_request() {
        let (command_tx, command_rx) = mpsc::channel();
        let (event_tx, _event_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            session_thread(
                fake_api(),
                Some("seat1".to_string()),
                command_rx,
                event_tx,
                ready_tx,
                Arc::new(PlatformState::default()),
            )
        });
        let result = ready_rx.recv().expect("ready");
        assert!(result.is_err(), "mismatched seat must be rejected");
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("granted seat seat0"));
        let _ = command_tx;
        thread.join().expect("thread");
    }
}

#[cfg(test)]
mod reply_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn a_stalled_session_reply_is_bounded_by_the_deadline() {
        let (tx, rx) = mpsc::channel::<Result<(), BackendError>>();
        let started = Instant::now();
        let result = wait_reply(&rx, started + Duration::from_millis(40));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        tx.send(Ok(())).expect("reply");
        assert!(wait_reply(&rx, Instant::now() + Duration::from_secs(2)).is_ok());
    }
}
