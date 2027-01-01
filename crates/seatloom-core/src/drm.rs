//! Real DRM/KMS output backend.
//!
//! The backend loads libdrm at runtime, discovers connectors/CRTCs/planes,
//! imports producer DMA-BUFs or allocates dumb scanout buffers, performs
//! atomic commits for direct scanout, plane composition and full-system
//! composition, waits for matching page-flip/vblank events, and records
//! kernel plane state plus scanout-stop evidence.
//!
//! No headless decision is made here: when the device, plane capability or
//! commit evidence is absent, the backend rejects or reports an uncertain
//! outcome and the engine isolates the frame.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use seatloom_protocol::{BufferDescriptor, Reason};

use crate::backend::{
    BackendDecision, BackendError, BackendFrame, CommitError, CommitGate, CommitMode,
    CommitRefusal, FlipCompletion, FlipEvidence, PlaneState, PlaneType, PresentationBackend,
    ProbedPaths, ScanoutStopEvidence, SystemLayer, VblankStamp, OPEN_COMMIT_GATE,
};
use crate::dl::DynLib;
use crate::model::{Clock, OutputConfig};
use crate::presentation::PresentationPath;
use crate::render::{
    compose, copy_plane_from_fd, trusted_surface, OwnedSurface, Surface, FORMAT_ARGB8888,
    FORMAT_XRGB8888,
};
use crate::session::SeatDevice;

const DRM_MODE_OBJECT_CRTC: u32 = 0xcccc_cccc;
const DRM_MODE_OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;
const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;
const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
const DRM_CLIENT_CAP_ATOMIC: u64 = 3;
const DRM_MODE_ATOMIC_ALLOW_MODESET: u32 = 0x0400;
const DRM_MODE_ATOMIC_TEST_ONLY: u32 = 0x0100;
const DRM_MODE_ATOMIC_NONBLOCK: u32 = 0x0200;
const DRM_MODE_PAGE_FLIP_EVENT: u32 = 0x01;
const DRM_MODE_CONNECTED: c_int = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
const DRM_EVENT_FLIP_COMPLETE: u32 = 2;
const DRM_PLANE_TYPE_PRIMARY: u32 = 1;
const DRM_PLANE_TYPE_CURSOR: u32 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct DrmModeModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    mode_type: u32,
    name: [c_char; 32],
}

#[repr(C)]
struct DrmModeRes {
    count_fbs: c_int,
    fbs: *mut u32,
    count_crtcs: c_int,
    crtcs: *mut u32,
    count_connectors: c_int,
    connectors: *mut u32,
    count_encoders: c_int,
    encoders: *mut u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
struct DrmModeCrtc {
    crtc_id: u32,
    buffer_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    mode_valid: c_int,
    mode: DrmModeModeInfo,
    gamma_size: c_int,
}

#[repr(C)]
struct DrmModeEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
struct DrmModeConnector {
    connector_id: u32,
    encoder_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: c_int,
    mm_width: u32,
    mm_height: u32,
    subpixel: c_int,
    count_modes: c_int,
    modes: *mut DrmModeModeInfo,
    count_props: c_int,
    props: *mut u32,
    prop_values: *mut u64,
    count_encoders: c_int,
    encoders: *mut u32,
}

#[repr(C)]
struct DrmModePlaneRes {
    count_planes: u32,
    planes: *mut u32,
}

#[repr(C)]
struct DrmModePlane {
    count_formats: u32,
    formats: *mut u32,
    plane_id: u32,
    crtc_id: u32,
    fb_id: u32,
    crtc_x: u32,
    crtc_y: u32,
    x: u32,
    y: u32,
    possible_crtcs: u32,
    gamma_size: u32,
}

#[repr(C)]
struct DrmModeObjectProperties {
    count_props: u32,
    props: *mut u32,
    prop_values: *mut u64,
}

#[repr(C)]
struct DrmModePropertyEnum {
    value: u64,
    name: [c_char; 32],
}

#[repr(C)]
struct DrmModePropertyRes {
    prop_id: u32,
    flags: u32,
    name: [c_char; 32],
    count_values: c_int,
    values: *mut u64,
    count_enums: c_int,
    enums: *mut DrmModePropertyEnum,
    count_blobs: c_int,
    blob_ids: *mut u32,
}

#[repr(C)]
struct DrmEventVblank {
    event_type: u32,
    length: u32,
    user_data: u64,
    tv_sec: u32,
    tv_usec: u32,
    sequence: u32,
    crtc_id: u32,
}

type FnGetResources = unsafe extern "C" fn(c_int) -> *mut DrmModeRes;
type FnFreeResources = unsafe extern "C" fn(*mut DrmModeRes);
type FnGetConnector = unsafe extern "C" fn(c_int, u32) -> *mut DrmModeConnector;
type FnFreeConnector = unsafe extern "C" fn(*mut DrmModeConnector);
type FnGetEncoder = unsafe extern "C" fn(c_int, u32) -> *mut DrmModeEncoder;
type FnFreeEncoder = unsafe extern "C" fn(*mut DrmModeEncoder);
type FnGetCrtc = unsafe extern "C" fn(c_int, u32) -> *mut DrmModeCrtc;
type FnFreeCrtc = unsafe extern "C" fn(*mut DrmModeCrtc);
type FnGetPlaneResources = unsafe extern "C" fn(c_int) -> *mut DrmModePlaneRes;
type FnFreePlaneResources = unsafe extern "C" fn(*mut DrmModePlaneRes);
type FnGetPlane = unsafe extern "C" fn(c_int, u32) -> *mut DrmModePlane;
type FnFreePlane = unsafe extern "C" fn(*mut DrmModePlane);
type FnObjGetProps = unsafe extern "C" fn(c_int, u32, u32) -> *mut DrmModeObjectProperties;
type FnFreeObjProps = unsafe extern "C" fn(*mut DrmModeObjectProperties);
type FnGetProperty = unsafe extern "C" fn(c_int, u32) -> *mut DrmModePropertyRes;
type FnFreeProperty = unsafe extern "C" fn(*mut DrmModePropertyRes);
type FnSetClientCap = unsafe extern "C" fn(c_int, u64, u64) -> c_int;
type FnCreateDumb =
    unsafe extern "C" fn(c_int, u32, u32, u32, u32, *mut u32, *mut u32, *mut u64) -> c_int;
type FnDestroyDumb = unsafe extern "C" fn(c_int, u32) -> c_int;
type FnMapDumb = unsafe extern "C" fn(c_int, u32, *mut u64) -> c_int;
type FnAddFb2 = unsafe extern "C" fn(
    c_int,
    u32,
    u32,
    u32,
    *const u32,
    *const u32,
    *const u32,
    *mut u32,
    u32,
) -> c_int;
type FnAddFb2WithModifiers = unsafe extern "C" fn(
    c_int,
    u32,
    u32,
    u32,
    *const u32,
    *const u32,
    *const u32,
    *const u64,
    *mut u32,
    u32,
) -> c_int;
type FnRmFb = unsafe extern "C" fn(c_int, u32) -> c_int;
type FnPrimeFdToHandle = unsafe extern "C" fn(c_int, c_int, *mut u32) -> c_int;
type FnCloseBufferHandle = unsafe extern "C" fn(c_int, u32) -> c_int;
type FnAtomicAlloc = unsafe extern "C" fn() -> *mut c_void;
type FnAtomicFree = unsafe extern "C" fn(*mut c_void);
type FnAtomicAddProperty = unsafe extern "C" fn(*mut c_void, u32, u32, u64) -> c_int;
type FnAtomicCommit = unsafe extern "C" fn(c_int, *mut c_void, u32, *mut c_void) -> c_int;
type FnCreateBlob = unsafe extern "C" fn(c_int, *const c_void, usize, *mut u32) -> c_int;
type FnDestroyBlob = unsafe extern "C" fn(c_int, u32) -> c_int;

struct LibDrm {
    _lib: DynLib,
    get_resources: FnGetResources,
    free_resources: FnFreeResources,
    get_connector: FnGetConnector,
    free_connector: FnFreeConnector,
    get_encoder: FnGetEncoder,
    free_encoder: FnFreeEncoder,
    get_crtc: FnGetCrtc,
    free_crtc: FnFreeCrtc,
    get_plane_resources: FnGetPlaneResources,
    free_plane_resources: FnFreePlaneResources,
    get_plane: FnGetPlane,
    free_plane: FnFreePlane,
    obj_get_props: FnObjGetProps,
    free_obj_props: FnFreeObjProps,
    get_property: FnGetProperty,
    free_property: FnFreeProperty,
    set_client_cap: FnSetClientCap,
    create_dumb: FnCreateDumb,
    destroy_dumb: FnDestroyDumb,
    map_dumb: FnMapDumb,
    add_fb2: FnAddFb2,
    add_fb2_with_modifiers: Option<FnAddFb2WithModifiers>,
    rm_fb: FnRmFb,
    prime_fd_to_handle: FnPrimeFdToHandle,
    close_buffer_handle: FnCloseBufferHandle,
    atomic_alloc: FnAtomicAlloc,
    atomic_free: FnAtomicFree,
    atomic_add_property: FnAtomicAddProperty,
    atomic_commit: FnAtomicCommit,
    create_blob: FnCreateBlob,
    destroy_blob: FnDestroyBlob,
}

impl LibDrm {
    fn load() -> Result<Self, BackendError> {
        let lib = DynLib::open("libdrm.so.2")
            .map_err(|err| BackendError::Unavailable(format!("libdrm: {err}")))?;
        // SAFETY: each symbol is resolved from libdrm.so.2 with the C
        // signature declared by xf86drmMode.h/xf86drm.h.
        unsafe {
            Ok(LibDrm {
                get_resources: lib.sym("drmModeGetResources")?,
                free_resources: lib.sym("drmModeFreeResources")?,
                get_connector: lib.sym("drmModeGetConnector")?,
                free_connector: lib.sym("drmModeFreeConnector")?,
                get_encoder: lib.sym("drmModeGetEncoder")?,
                free_encoder: lib.sym("drmModeFreeEncoder")?,
                get_crtc: lib.sym("drmModeGetCrtc")?,
                free_crtc: lib.sym("drmModeFreeCrtc")?,
                get_plane_resources: lib.sym("drmModeGetPlaneResources")?,
                free_plane_resources: lib.sym("drmModeFreePlaneResources")?,
                get_plane: lib.sym("drmModeGetPlane")?,
                free_plane: lib.sym("drmModeFreePlane")?,
                obj_get_props: lib.sym("drmModeObjectGetProperties")?,
                free_obj_props: lib.sym("drmModeFreeObjectProperties")?,
                get_property: lib.sym("drmModeGetProperty")?,
                free_property: lib.sym("drmModeFreeProperty")?,
                set_client_cap: lib.sym("drmSetClientCap")?,
                create_dumb: lib.sym("drmModeCreateDumbBuffer")?,
                destroy_dumb: lib.sym("drmModeDestroyDumbBuffer")?,
                map_dumb: lib.sym("drmModeMapDumbBuffer")?,
                add_fb2: lib.sym("drmModeAddFB2")?,
                add_fb2_with_modifiers: lib.sym("drmModeAddFB2WithModifiers").ok(),
                rm_fb: lib.sym("drmModeRmFB")?,
                prime_fd_to_handle: lib.sym("drmPrimeFDToHandle")?,
                close_buffer_handle: lib.sym("drmCloseBufferHandle")?,
                atomic_alloc: lib.sym("drmModeAtomicAlloc")?,
                atomic_free: lib.sym("drmModeAtomicFree")?,
                atomic_add_property: lib.sym("drmModeAtomicAddProperty")?,
                atomic_commit: lib.sym("drmModeAtomicCommit")?,
                create_blob: lib.sym("drmModeCreatePropertyBlob")?,
                destroy_blob: lib.sym("drmModeDestroyPropertyBlob")?,
                _lib: lib,
            })
        }
        .map_err(|err: String| BackendError::Unavailable(format!("libdrm: {err}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FramebufferId(pub u32);

#[derive(Debug, Clone)]
pub struct PlaneRequest {
    pub plane_type: PlaneType,
    pub fb: FramebufferId,
    pub width: u32,
    pub height: u32,
    pub zpos: Option<i32>,
    pub alpha: Option<u8>,
}

#[derive(Debug, Clone)]
pub struct KmsOutput {
    pub output_id: u64,
    pub width: u32,
    pub height: u32,
    pub connector_id: u32,
    pub crtc_id: u32,
}

/// Outcome of the real commit stage. `Committed` means the backend accepted
/// the irreversible commit and holds one pending completion receipt whose
/// flip evidence must be collected outside the write-port gate.
#[derive(Debug)]
pub enum PresentCommit {
    Committed,
    Completed(FlipCompletion),
}

/// Hardware abstraction used by `DrmKmsBackend`. The real implementation
/// drives libdrm/KMS; tests inject a deterministic device that records the
/// exact commit plans and evidence.
pub trait KmsOps: Send {
    fn outputs(&self) -> &[KmsOutput];

    fn import_framebuffer(
        &mut self,
        output_id: u64,
        descriptor: &BufferDescriptor,
        storage: &[BorrowedFd<'_>],
    ) -> Result<FramebufferId, BackendError>;

    fn create_dumb(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
    ) -> Result<FramebufferId, BackendError>;

    /// Formats the probed overlay plane at `overlay_index` can scan out. An
    /// empty list means the output has no such overlay.
    fn overlay_formats(&self, output_id: u64, overlay_index: usize) -> Vec<u32>;

    /// Allocate a scanout target in an explicit format chosen for that plane.
    fn create_dumb_with_format(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
        format: u32,
    ) -> Result<FramebufferId, BackendError>;

    fn write_dumb(&mut self, fb: FramebufferId, pixels: &[u8]) -> Result<(), BackendError>;

    fn present(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        timeout: Duration,
    ) -> Result<FlipCompletion, BackendError>;

    /// Perform the real irreversible commit under the write-port gate.
    /// Preparation happens before the gate; flip waiting must happen in
    /// `complete_present` after the caller releases the gate.
    fn commit_present_with_gate(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        timeout: Duration,
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> Result<PresentCommit, BackendError> {
        let mut completion = None;
        let result = gate.run_commit(mode, &mut || {
            completion = Some(self.present(output_id, submission_sequence, planes, timeout));
            Ok(())
        });
        match result {
            Ok(()) => completion
                .unwrap_or_else(|| {
                    Err(BackendError::Unavailable(
                        "present produced no result".to_string(),
                    ))
                })
                .map(PresentCommit::Completed),
            Err(CommitError::Refused(CommitRefusal::Sealed)) => {
                Err(BackendError::Unavailable("effects are sealed".to_string()))
            }
            Err(CommitError::Refused(CommitRefusal::Busy)) => {
                Err(BackendError::CommitUnknown("write port busy".to_string()))
            }
            Err(CommitError::Backend(err)) => Err(err),
        }
    }

    /// Collect the post-commit flip completion outside the write-port gate.
    fn complete_present(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<FlipCompletion>, BackendError> {
        let _ = timeout;
        Ok(None)
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError>;

    fn destroy_framebuffer(&mut self, fb: FramebufferId);

    fn probed_paths(&self, output_id: u64) -> Option<ProbedPaths> {
        let _ = output_id;
        None
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), BackendError> {
        let _ = enabled;
        Ok(())
    }

    fn reopen(&mut self) -> Result<(), BackendError> {
        Ok(())
    }

    /// Install a platform-supplied, already proven device fd without opening
    /// any path of its own.
    fn replace_device_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), BackendError> {
        let _ = fd;
        Err(BackendError::Unsupported(
            "KMS backend cannot replace its device fd".to_string(),
        ))
    }
}

struct PendingDrmCommit {
    output_id: u64,
    output_generation: u32,
    path: PresentationPath,
    layer_ids: Vec<u64>,
    copy_complete: bool,
    submission_sequence: u64,
    planes: Vec<PlaneRequest>,
    new_fbs: Vec<FramebufferId>,
}

pub struct DrmKmsBackend {
    kms: Box<dyn KmsOps>,
    next_output_frame_id: u64,
    next_system_sequence: u64,
    enabled: bool,
    active_fbs: HashMap<u64, Vec<FramebufferId>>,
    last_flip: Option<FlipCompletion>,
    last_stop: Option<ScanoutStopEvidence>,
    pending_commit: Option<PendingDrmCommit>,
    flip_timeout: Duration,
}

impl DrmKmsBackend {
    pub fn new(kms: Box<dyn KmsOps>, _clock: Arc<dyn Clock>) -> Self {
        DrmKmsBackend {
            kms,
            next_output_frame_id: 1,
            next_system_sequence: 1,
            enabled: true,
            active_fbs: HashMap::new(),
            last_flip: None,
            last_stop: None,
            pending_commit: None,
            flip_timeout: Duration::from_millis(500),
        }
    }

    pub fn with_flip_timeout(mut self, timeout: Duration) -> Self {
        self.flip_timeout = timeout;
        self
    }

    fn output_size(&self, output_id: u64) -> Option<(u32, u32)> {
        self.kms
            .outputs()
            .iter()
            .find(|output| output.output_id == output_id)
            .map(|output| (output.width, output.height))
    }

    fn replace_active_fbs(&mut self, output_id: u64, fbs: Vec<FramebufferId>) {
        if let Some(previous) = self.active_fbs.insert(output_id, fbs) {
            for fb in previous {
                self.kms.destroy_framebuffer(fb);
            }
        }
    }

    fn retain_fbs(&mut self, output_id: u64, fbs: Vec<FramebufferId>) {
        self.active_fbs.entry(output_id).or_default().extend(fbs);
    }

    fn destroy_fbs(&mut self, fbs: Vec<FramebufferId>) {
        for fb in fbs {
            self.kms.destroy_framebuffer(fb);
        }
    }

    fn finalize_commit(
        &mut self,
        pending: PendingDrmCommit,
        mut completion: FlipCompletion,
    ) -> BackendDecision {
        let Some(output) = self
            .kms
            .outputs()
            .iter()
            .find(|output| output.output_id == pending.output_id)
            .cloned()
        else {
            self.retain_fbs(pending.output_id, pending.new_fbs);
            return BackendDecision::Uncertain(Reason::Unavailable);
        };
        if !completion_matches_submission(&output, &pending.planes, &completion.planes) {
            self.retain_fbs(pending.output_id, pending.new_fbs);
            return BackendDecision::Uncertain(Reason::Unavailable);
        }
        self.replace_active_fbs(pending.output_id, pending.new_fbs);
        let output_frame_id = self.next_output_frame_id;
        self.next_output_frame_id += 1;
        completion.output_generation = pending.output_generation;
        self.last_flip = Some(completion.clone());
        BackendDecision::Presented(FlipEvidence::FlipConfirmed {
            path: pending.path,
            output_frame_id,
            monotonic_time_ns: completion.vblank.monotonic_time_ns,
            scanout_complete: false,
            copy_complete: pending.copy_complete,
            layer_ids: pending.layer_ids,
            submission_sequence: pending.submission_sequence,
        })
    }

    fn present_plan(
        &mut self,
        frame: &BackendFrame,
        path: PresentationPath,
        planes: &[PlaneRequest],
        new_fbs: Vec<FramebufferId>,
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        if self.pending_commit.is_some() {
            self.destroy_fbs(new_fbs);
            return BackendDecision::Rejected(Reason::Unavailable);
        }
        let pending = PendingDrmCommit {
            output_id: frame.output_id,
            output_generation: frame.output_generation,
            path,
            layer_ids: frame
                .trusted_layers
                .iter()
                .map(|layer| layer.layer_id)
                .collect(),
            copy_complete: path == PresentationPath::FullSystemComposition,
            submission_sequence: frame.snapshot_id,
            planes: planes.to_vec(),
            new_fbs,
        };
        match self.kms.commit_present_with_gate(
            frame.output_id,
            frame.snapshot_id,
            planes,
            self.flip_timeout,
            gate,
            mode,
        ) {
            Ok(PresentCommit::Committed) => {
                self.pending_commit = Some(pending);
                BackendDecision::Queued
            }
            Ok(PresentCommit::Completed(completion)) => self.finalize_commit(pending, completion),
            Err(BackendError::Protocol(_)) | Err(BackendError::CommitUnknown(_)) => {
                // The commit may have reached hardware but matching evidence
                // is unavailable; the outcome is unknown.
                self.retain_fbs(pending.output_id, pending.new_fbs);
                BackendDecision::Uncertain(Reason::Unavailable)
            }
            Err(BackendError::Unsupported(_)) => {
                self.destroy_fbs(pending.new_fbs);
                BackendDecision::Rejected(Reason::Unsupported)
            }
            Err(_) => {
                self.destroy_fbs(pending.new_fbs);
                BackendDecision::Rejected(Reason::Unavailable)
            }
        }
    }

    fn submit_direct(
        &mut self,
        frame: &BackendFrame,
        storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        let Some((width, height)) = self.output_size(frame.output_id) else {
            return BackendDecision::Rejected(Reason::Unavailable);
        };
        let fb = match self
            .kms
            .import_framebuffer(frame.output_id, &frame.descriptor, storage)
        {
            Ok(fb) => fb,
            Err(BackendError::Unsupported(_)) => {
                return BackendDecision::Rejected(Reason::Unsupported)
            }
            Err(_) => return BackendDecision::Rejected(Reason::Unavailable),
        };
        let planes = [PlaneRequest {
            plane_type: PlaneType::Primary,
            fb,
            width,
            height,
            zpos: Some(0),
            alpha: None,
        }];
        self.present_plan(
            frame,
            PresentationPath::DirectScanout,
            &planes,
            vec![fb],
            gate,
            mode,
        )
    }

    fn submit_plane_composition(
        &mut self,
        frame: &BackendFrame,
        storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> Result<BackendDecision, BackendError> {
        let Some((width, height)) = self.output_size(frame.output_id) else {
            return Ok(BackendDecision::Rejected(Reason::Unavailable));
        };
        let base_fb = self
            .kms
            .import_framebuffer(frame.output_id, &frame.descriptor, storage)?;
        let mut planes = vec![PlaneRequest {
            plane_type: PlaneType::Primary,
            fb: base_fb,
            width,
            height,
            zpos: Some(0),
            alpha: None,
        }];
        let mut fbs = vec![base_fb];
        let mut layers = frame.trusted_layers.clone();
        layers.sort_by_key(|layer| layer.visible_order);
        for (overlay_index, layer) in layers.into_iter().enumerate() {
            let surface = trusted_surface(
                layer.layer_id,
                layer.kind,
                width,
                height,
                layer.covers_output,
            );
            let requires_alpha = !layer.opaque || !layer.covers_output;
            let formats = self.kms.overlay_formats(frame.output_id, overlay_index);
            if formats.is_empty() {
                for allocated in fbs {
                    self.kms.destroy_framebuffer(allocated);
                }
                return Err(BackendError::Unsupported(
                    "overlay plane unavailable".to_string(),
                ));
            }
            let format = match overlay_format(&formats, requires_alpha) {
                Ok(format) => format,
                Err(err) => {
                    for allocated in fbs {
                        self.kms.destroy_framebuffer(allocated);
                    }
                    return Err(err);
                }
            };
            let fb = match self
                .kms
                .create_dumb_with_format(frame.output_id, width, height, format)
            {
                Ok(fb) => fb,
                Err(err) => {
                    for allocated in fbs {
                        self.kms.destroy_framebuffer(allocated);
                    }
                    return Err(err);
                }
            };
            if let Err(err) = self.kms.write_dumb(fb, &surface.pixels) {
                self.kms.destroy_framebuffer(fb);
                for allocated in fbs {
                    self.kms.destroy_framebuffer(allocated);
                }
                return Err(err);
            }
            fbs.push(fb);
            planes.push(PlaneRequest {
                plane_type: PlaneType::Overlay,
                fb,
                width,
                height,
                zpos: Some(layer.visible_order as i32),
                alpha: (!layer.opaque).then_some(0xff),
            });
        }
        Ok(self.present_plan(
            frame,
            PresentationPath::PlaneComposition,
            &planes,
            fbs,
            gate,
            mode,
        ))
    }

    fn submit_full_composition(
        &mut self,
        frame: &BackendFrame,
        storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        let Some((width, height)) = self.output_size(frame.output_id) else {
            return BackendDecision::Rejected(Reason::Unavailable);
        };
        if frame.descriptor.planes.len() != 1 {
            return BackendDecision::Rejected(Reason::Unsupported);
        }
        let Some(plane) = frame.descriptor.planes.first() else {
            return BackendDecision::Rejected(Reason::Unsupported);
        };
        let Some(fd) = storage.get(plane.fd_slot as usize) else {
            return BackendDecision::Rejected(Reason::Unavailable);
        };
        let base = match copy_plane_from_fd(
            *fd,
            plane.offset as u64,
            plane.stride,
            frame.descriptor.width,
            frame.descriptor.height,
            frame.descriptor.fourcc,
        ) {
            Ok(base) => base,
            Err(_) => return BackendDecision::Rejected(Reason::Unsupported),
        };
        let mut layers = frame.trusted_layers.clone();
        layers.sort_by_key(|layer| layer.visible_order);
        let surfaces: Vec<OwnedSurface> = layers
            .iter()
            .map(|layer| {
                trusted_surface(
                    layer.layer_id,
                    layer.kind,
                    width,
                    height,
                    layer.covers_output,
                )
            })
            .collect();
        let base_surface = Surface {
            width: base.width,
            height: base.height,
            stride: base.stride,
            format: base.format,
            pixels: &base.pixels,
        };
        let Some(composed) = compose(width, height, Some(&base_surface), &surfaces) else {
            return BackendDecision::Rejected(Reason::Unsupported);
        };
        let fb = match self.kms.create_dumb(frame.output_id, width, height) {
            Ok(fb) => fb,
            Err(BackendError::Unsupported(_)) => {
                return BackendDecision::Rejected(Reason::Unsupported)
            }
            Err(_) => return BackendDecision::Rejected(Reason::Unavailable),
        };
        if let Err(err) = self.kms.write_dumb(fb, &composed.pixels) {
            self.kms.destroy_framebuffer(fb);
            return match err {
                BackendError::Unsupported(_) => BackendDecision::Rejected(Reason::Unsupported),
                _ => BackendDecision::Rejected(Reason::Unavailable),
            };
        }
        let planes = [PlaneRequest {
            plane_type: PlaneType::Primary,
            fb,
            width,
            height,
            zpos: Some(0),
            alpha: None,
        }];
        self.present_plan(
            frame,
            PresentationPath::FullSystemComposition,
            &planes,
            vec![fb],
            gate,
            mode,
        )
    }

    fn submit_system_gated(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        if !self.enabled {
            return BackendDecision::Uncertain(Reason::Unavailable);
        }
        let Some((width, height)) = self.output_size(output_id) else {
            return BackendDecision::Rejected(Reason::Unavailable);
        };
        if layers.is_empty() {
            return BackendDecision::Rejected(Reason::Unsupported);
        }
        let mut ordered = layers.to_vec();
        ordered.sort_by_key(|layer| layer.descriptor.visible_order);
        let surfaces: Vec<OwnedSurface> =
            ordered.iter().map(|layer| layer.pixels.clone()).collect();
        let Some(composed) = compose(width, height, None, &surfaces) else {
            return BackendDecision::Rejected(Reason::Unsupported);
        };
        let fb = match self.kms.create_dumb(output_id, width, height) {
            Ok(fb) => fb,
            Err(BackendError::Unsupported(_)) => {
                return BackendDecision::Rejected(Reason::Unsupported)
            }
            Err(_) => return BackendDecision::Rejected(Reason::Unavailable),
        };
        if let Err(err) = self.kms.write_dumb(fb, &composed.pixels) {
            self.kms.destroy_framebuffer(fb);
            return match err {
                BackendError::Unsupported(_) => BackendDecision::Rejected(Reason::Unsupported),
                _ => BackendDecision::Rejected(Reason::Unavailable),
            };
        }
        let planes = [PlaneRequest {
            plane_type: PlaneType::Primary,
            fb,
            width,
            height,
            zpos: Some(0),
            alpha: None,
        }];
        let sequence = self.next_system_sequence;
        self.next_system_sequence += 1;
        if self.pending_commit.is_some() {
            self.kms.destroy_framebuffer(fb);
            return BackendDecision::Rejected(Reason::Unavailable);
        }
        let pending = PendingDrmCommit {
            output_id,
            output_generation,
            path: PresentationPath::FullSystemComposition,
            layer_ids: ordered
                .iter()
                .map(|layer| layer.descriptor.layer_id)
                .collect(),
            copy_complete: true,
            submission_sequence: sequence,
            planes: planes.to_vec(),
            new_fbs: vec![fb],
        };
        match self.kms.commit_present_with_gate(
            output_id,
            sequence,
            &planes,
            self.flip_timeout,
            gate,
            mode,
        ) {
            Ok(PresentCommit::Committed) => {
                self.pending_commit = Some(pending);
                BackendDecision::Queued
            }
            Ok(PresentCommit::Completed(completion)) => self.finalize_commit(pending, completion),
            Err(BackendError::Protocol(_)) | Err(BackendError::CommitUnknown(_)) => {
                // The commit may have reached hardware without a matching
                // flip event; the caller must isolate the output.
                self.retain_fbs(pending.output_id, pending.new_fbs);
                BackendDecision::Uncertain(Reason::Unavailable)
            }
            Err(BackendError::Unsupported(_)) => {
                self.destroy_fbs(pending.new_fbs);
                BackendDecision::Rejected(Reason::Unsupported)
            }
            Err(_) => {
                self.destroy_fbs(pending.new_fbs);
                BackendDecision::Rejected(Reason::Unavailable)
            }
        }
    }

    fn submit_system(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
    ) -> BackendDecision {
        let decision = self.submit_system_gated(
            output_id,
            output_generation,
            layers,
            &OPEN_COMMIT_GATE,
            CommitMode::Ordinary,
        );
        if matches!(decision, BackendDecision::Queued) && self.pending_commit.is_some() {
            self.complete_pending_commit_inner()
        } else {
            decision
        }
    }

    fn complete_pending_commit_inner(&mut self) -> BackendDecision {
        let Some(pending) = self.pending_commit.take() else {
            return BackendDecision::Uncertain(Reason::Unavailable);
        };
        match self.kms.complete_present(self.flip_timeout) {
            Ok(Some(completion)) => self.finalize_commit(pending, completion),
            Ok(None) | Err(_) => {
                self.retain_fbs(pending.output_id, pending.new_fbs);
                BackendDecision::Uncertain(Reason::Unavailable)
            }
        }
    }

    fn submit_gated(
        &mut self,
        frame: &BackendFrame,
        storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        if !self.enabled {
            return BackendDecision::Uncertain(Reason::Unavailable);
        }
        match frame.path {
            PresentationPath::DirectScanout => self.submit_direct(frame, storage, gate, mode),
            PresentationPath::PlaneComposition => {
                match self.submit_plane_composition(frame, storage, gate, mode) {
                    Ok(decision) => decision,
                    Err(BackendError::Unsupported(_)) => {
                        BackendDecision::Rejected(Reason::Unsupported)
                    }
                    Err(_) => BackendDecision::Rejected(Reason::Unavailable),
                }
            }
            PresentationPath::FullSystemComposition => {
                self.submit_full_composition(frame, storage, gate, mode)
            }
        }
    }
}

impl PresentationBackend for DrmKmsBackend {
    fn label(&self) -> &'static str {
        "drm"
    }
    fn probed_paths(&self, output_id: u64) -> Option<ProbedPaths> {
        self.kms.probed_paths(output_id)
    }

    fn submit_system(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
    ) -> BackendDecision {
        DrmKmsBackend::submit_system(self, output_id, output_generation, layers)
    }

    fn submit_system_with_gate(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layers: &[SystemLayer],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        DrmKmsBackend::submit_system_gated(self, output_id, output_generation, layers, gate, mode)
    }

    fn submit(&mut self, frame: &BackendFrame, storage: &[BorrowedFd<'_>]) -> BackendDecision {
        let decision = self.submit_gated(frame, storage, &OPEN_COMMIT_GATE, CommitMode::Ordinary);
        if matches!(decision, BackendDecision::Queued) && self.pending_commit.is_some() {
            self.complete_pending_commit_inner()
        } else {
            decision
        }
    }

    fn submit_with_gate(
        &mut self,
        frame: &BackendFrame,
        storage: &[BorrowedFd<'_>],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> BackendDecision {
        self.submit_gated(frame, storage, gate, mode)
    }

    fn has_pending_commit(&self) -> bool {
        self.pending_commit.is_some()
    }

    fn complete_pending_commit(&mut self) -> Option<BackendDecision> {
        self.pending_commit.as_ref()?;
        Some(self.complete_pending_commit_inner())
    }

    fn set_session_enabled(&mut self, enabled: bool) -> Result<(), BackendError> {
        // libseat reports the initial Enabled state after the display
        // manager has already presented. Reopening an active device here
        // closes the DRM master fd and lets fbcon reclaim the scanout.
        if enabled == self.enabled {
            return Ok(());
        }
        if !enabled {
            let output_ids: Vec<u64> = self.kms.outputs().iter().map(|o| o.output_id).collect();
            let mut stop_error = None;
            for output_id in output_ids {
                if let Err(err) = self.kms.stop_scanout(output_id, 0) {
                    if stop_error.is_none() {
                        stop_error = Some(err);
                    }
                }
            }
            self.enabled = false;
            let disable_result = self.kms.set_enabled(false);
            if let Some(err) = stop_error {
                return Err(err);
            }
            disable_result?;
        } else {
            self.kms.reopen()?;
            self.kms.set_enabled(true)?;
            self.enabled = true;
        }
        Ok(())
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        let evidence = self.kms.stop_scanout(output_id, output_generation)?;
        self.last_stop = Some(evidence.clone());
        Ok(evidence)
    }

    fn last_flip(&self) -> Option<FlipCompletion> {
        self.last_flip.clone()
    }

    fn last_scanout_stop(&self) -> Option<ScanoutStopEvidence> {
        self.last_stop.clone()
    }

    fn replace_device_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), BackendError> {
        self.active_fbs.clear();
        self.last_flip = None;
        self.kms.replace_device_fd(fd)
    }
}

// ---------------------------------------------------------------------------
// Real libdrm/KMS implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DrmPlaneInfo {
    plane_id: u32,
    plane_type: PlaneType,
    props: HashMap<String, u32>,
    formats: Vec<u32>,
}

#[derive(Debug, Clone)]
struct DrmOutput {
    info: KmsOutput,
    mode_blob: u32,
    crtc_props: HashMap<String, u32>,
    connector_props: HashMap<String, u32>,
    primary: DrmPlaneInfo,
    overlays: Vec<DrmPlaneInfo>,
}
/// Atomic request/commit operations shared by the present and stop paths.
/// Production drives libdrm; tests record the exact request that would reach
/// the kernel, so missing properties can never commit silently.
trait AtomicCommit {
    fn add_property(&mut self, object: u32, property: u32, value: u64) -> c_int;
    fn commit(&mut self, flags: u32, submission_sequence: Option<u64>) -> c_int;
}

fn atomic_add(
    atomic: &mut dyn AtomicCommit,
    object: u32,
    props: &HashMap<String, u32>,
    name: &'static str,
    value: u64,
) -> Result<(), BackendError> {
    let Some(property) = props.get(name) else {
        return if atomic_property_required(name) {
            Err(BackendError::Unsupported(format!(
                "required atomic property {name} unavailable"
            )))
        } else {
            Ok(())
        };
    };
    if atomic.add_property(object, *property, value) < 0 {
        return Err(BackendError::Unsupported(format!(
            "DRM atomic property rejected: {name}"
        )));
    }
    Ok(())
}

/// A flip event only proves presentation when the submitted planes are bound
/// to the active CRTC with the framebuffers the commit named.
fn submitted_planes_bound(
    output: &DrmOutput,
    requests: &[PlaneRequest],
    states: &[PlaneState],
    crtc_active: bool,
) -> bool {
    if !crtc_active {
        return false;
    }
    let mut overlay_index = 0usize;
    for request in requests {
        let info = match request.plane_type {
            PlaneType::Primary => &output.primary,
            PlaneType::Overlay => {
                let Some(info) = output.overlays.get(overlay_index) else {
                    return false;
                };
                overlay_index += 1;
                info
            }
            PlaneType::Cursor => continue,
        };
        let Some(state) = states.iter().find(|state| state.plane_id == info.plane_id) else {
            return false;
        };
        if state.crtc_id != output.info.crtc_id || state.fb_id != request.fb.0 {
            return false;
        }
    }
    true
}
fn apply_present_ops(
    atomic: &mut dyn AtomicCommit,
    output: &DrmOutput,
    planes: &[PlaneRequest],
) -> Result<(), BackendError> {
    atomic_add(atomic, output.info.crtc_id, &output.crtc_props, "ACTIVE", 1)?;
    atomic_add(
        atomic,
        output.info.crtc_id,
        &output.crtc_props,
        "MODE_ID",
        u64::from(output.mode_blob),
    )?;
    atomic_add(
        atomic,
        output.info.connector_id,
        &output.connector_props,
        "CRTC_ID",
        u64::from(output.info.crtc_id),
    )?;
    let mut assigned_overlays = 0usize;
    for plane in planes {
        let info = match plane.plane_type {
            PlaneType::Primary => &output.primary,
            PlaneType::Overlay => {
                let Some(info) = output.overlays.get(assigned_overlays) else {
                    return Err(BackendError::Unsupported(
                        "overlay plane unavailable".to_string(),
                    ));
                };
                assigned_overlays += 1;
                info
            }
            PlaneType::Cursor => continue,
        };
        for (name, value) in [
            ("FB_ID", u64::from(plane.fb.0)),
            ("CRTC_ID", u64::from(output.info.crtc_id)),
            ("SRC_X", 0),
            ("SRC_Y", 0),
            ("SRC_W", u64::from(plane.width) << 16),
            ("SRC_H", u64::from(plane.height) << 16),
            ("CRTC_X", 0),
            ("CRTC_Y", 0),
            ("CRTC_W", u64::from(plane.width)),
            ("CRTC_H", u64::from(plane.height)),
        ] {
            atomic_add(atomic, info.plane_id, &info.props, name, value)?;
        }
        if let Some(zpos) = plane.zpos {
            atomic_add(
                atomic,
                info.plane_id,
                &info.props,
                "ZPOS",
                zpos as i64 as u64,
            )?;
        }
        if let Some(alpha) = plane.alpha {
            atomic_add(
                atomic,
                info.plane_id,
                &info.props,
                "ALPHA",
                u64::from(alpha) * 257,
            )?;
        }
    }
    for info in output.overlays.iter().skip(assigned_overlays) {
        atomic_add(atomic, info.plane_id, &info.props, "FB_ID", 0)?;
        atomic_add(atomic, info.plane_id, &info.props, "CRTC_ID", 0)?;
    }
    Ok(())
}

fn apply_stop_ops(atomic: &mut dyn AtomicCommit, output: &DrmOutput) -> Result<(), BackendError> {
    atomic_add(atomic, output.info.crtc_id, &output.crtc_props, "ACTIVE", 0)?;
    atomic_add(
        atomic,
        output.info.crtc_id,
        &output.crtc_props,
        "MODE_ID",
        0,
    )?;
    atomic_add(
        atomic,
        output.info.connector_id,
        &output.connector_props,
        "CRTC_ID",
        0,
    )?;
    for info in std::iter::once(&output.primary).chain(output.overlays.iter()) {
        atomic_add(atomic, info.plane_id, &info.props, "FB_ID", 0)?;
        atomic_add(atomic, info.plane_id, &info.props, "CRTC_ID", 0)?;
    }
    Ok(())
}

#[cfg(test)]
fn run_present_commit(
    atomic: &mut dyn AtomicCommit,
    output: &DrmOutput,
    planes: &[PlaneRequest],
    submission_sequence: u64,
) -> Result<(), BackendError> {
    apply_present_ops(atomic, output, planes)?;
    run_present_commit_only(atomic, submission_sequence)
}

fn run_present_commit_only(
    atomic: &mut dyn AtomicCommit,
    submission_sequence: u64,
) -> Result<(), BackendError> {
    let flags = DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT;
    let rc = atomic.commit(flags, Some(submission_sequence));
    if rc != 0 {
        return Err(BackendError::Unavailable(format!(
            "atomic commit failed ({rc})"
        )));
    }
    Ok(())
}

fn commit_evidence_error(err: BackendError) -> BackendError {
    BackendError::CommitUnknown(format!("post-commit evidence failed: {err}"))
}

#[cfg(test)]
fn present_with_evidence<C, W, P>(
    output_id: u64,
    submission_sequence: u64,
    commit: C,
    wait_flip: W,
    read_planes: P,
) -> Result<FlipCompletion, BackendError>
where
    C: FnOnce() -> Result<(), BackendError>,
    W: FnOnce() -> Result<VblankStamp, BackendError>,
    P: FnOnce() -> Result<Vec<PlaneState>, BackendError>,
{
    commit()?;
    let vblank = wait_flip().map_err(commit_evidence_error)?;
    let planes = read_planes().map_err(commit_evidence_error)?;
    Ok(FlipCompletion {
        output_id,
        output_generation: 0,
        output_frame_id: submission_sequence,
        submission_sequence,
        vblank,
        planes,
    })
}

fn plane_state_from_values(
    info: &DrmPlaneInfo,
    values: &HashMap<&str, u64>,
) -> Result<PlaneState, BackendError> {
    let required = |name: &str| -> Result<u64, BackendError> {
        values.get(name).copied().ok_or_else(|| {
            BackendError::Protocol(format!("plane {} missing {name}", info.plane_id))
        })
    };
    Ok(PlaneState {
        plane_id: info.plane_id,
        plane_type: info.plane_type,
        crtc_id: required("CRTC_ID")? as u32,
        fb_id: required("FB_ID")? as u32,
        src_x: required("SRC_X")? as u32,
        src_y: required("SRC_Y")? as u32,
        src_w: required("SRC_W")? as u32,
        src_h: required("SRC_H")? as u32,
        crtc_x: required("CRTC_X")? as i32,
        crtc_y: required("CRTC_Y")? as i32,
        crtc_w: required("CRTC_W")? as u32,
        crtc_h: required("CRTC_H")? as u32,
        zpos: values.get("ZPOS").map(|value| *value as i32),
    })
}

fn run_stop_commit(atomic: &mut dyn AtomicCommit, output: &DrmOutput) -> Result<(), BackendError> {
    apply_stop_ops(atomic, output)?;
    let rc = atomic.commit(DRM_MODE_ATOMIC_ALLOW_MODESET, None);
    if rc != 0 {
        return Err(BackendError::Protocol(format!(
            "scanout stop commit failed ({rc})"
        )));
    }
    Ok(())
}

/// Transparent trusted regions need an alpha-capable overlay; choosing XRGB
/// silently would turn the outside into opaque black.
fn overlay_format(formats: &[u32], requires_alpha: bool) -> Result<u32, BackendError> {
    if requires_alpha {
        if formats.contains(&FORMAT_ARGB8888) {
            Ok(FORMAT_ARGB8888)
        } else {
            Err(BackendError::Unsupported(
                "overlay plane lacks alpha format".to_string(),
            ))
        }
    } else if formats.contains(&FORMAT_ARGB8888) {
        Ok(FORMAT_ARGB8888)
    } else if formats.contains(&FORMAT_XRGB8888) {
        Ok(FORMAT_XRGB8888)
    } else {
        Err(BackendError::Unsupported(
            "overlay plane has no supported format".to_string(),
        ))
    }
}

/// Production `AtomicCommit` backed by one libdrm atomic request.
struct LibDrmAtomic<'a> {
    lib: &'a LibDrm,
    fd: c_int,
    request: *mut c_void,
}

impl<'a> LibDrmAtomic<'a> {
    fn new(lib: &'a LibDrm, fd: c_int) -> Result<Self, BackendError> {
        // SAFETY: libdrm allocates a request owned by this wrapper.
        let request = unsafe { (lib.atomic_alloc)() };
        if request.is_null() {
            return Err(BackendError::Io(
                "atomic request allocation failed".to_string(),
            ));
        }
        Ok(Self { lib, fd, request })
    }
}

impl Drop for LibDrmAtomic<'_> {
    fn drop(&mut self) {
        if !self.request.is_null() {
            // SAFETY: the request is owned and freed exactly once here.
            unsafe { (self.lib.atomic_free)(self.request) };
            self.request = std::ptr::null_mut();
        }
    }
}

impl AtomicCommit for LibDrmAtomic<'_> {
    fn add_property(&mut self, object: u32, property: u32, value: u64) -> c_int {
        // SAFETY: the request is live for this wrapper's lifetime.
        unsafe { (self.lib.atomic_add_property)(self.request, object, property, value) }
    }

    fn commit(&mut self, flags: u32, submission_sequence: Option<u64>) -> c_int {
        let user_data = match submission_sequence {
            Some(sequence) => sequence as usize as *mut c_void,
            None => std::ptr::null_mut(),
        };
        // SAFETY: the request is live until this wrapper drops.
        unsafe { (self.lib.atomic_commit)(self.fd, self.request, flags, user_data) }
    }
}

fn plane_composition_capability(output: Option<&DrmOutput>) -> bool {
    output.is_some_and(|output| !output.overlays.is_empty())
}

/// Full-system composition needs an actual dumb target that the primary
/// plane can scan out with the current mode, not only a format entry in the
/// plane's format list.
trait CompositionTargetHost {
    fn primary_accepts_xrgb(&self, output_id: u64) -> bool;
    fn allocate_composition_target(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
    ) -> Result<FramebufferId, BackendError>;
    fn test_composition_target(
        &mut self,
        output_id: u64,
        target: FramebufferId,
        width: u32,
        height: u32,
    ) -> Result<(), BackendError>;
    fn destroy_composition_target(&mut self, target: FramebufferId);
}

fn verify_composition_target(
    host: &mut impl CompositionTargetHost,
    output_id: u64,
    width: u32,
    height: u32,
) -> bool {
    if width == 0 || height == 0 || !host.primary_accepts_xrgb(output_id) {
        return false;
    }
    let Ok(target) = host.allocate_composition_target(output_id, width, height) else {
        return false;
    };
    let verified = host
        .test_composition_target(output_id, target, width, height)
        .is_ok();
    host.destroy_composition_target(target);
    verified
}

fn run_composition_target_test(
    atomic: &mut dyn AtomicCommit,
    output: &DrmOutput,
    target: FramebufferId,
    width: u32,
    height: u32,
) -> Result<(), BackendError> {
    let plane = PlaneRequest {
        plane_type: PlaneType::Primary,
        fb: target,
        width,
        height,
        zpos: Some(0),
        alpha: None,
    };
    apply_present_ops(atomic, output, std::slice::from_ref(&plane))?;
    let flags = DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_ATOMIC_TEST_ONLY;
    let rc = atomic.commit(flags, None);
    if rc != 0 {
        return Err(BackendError::Unavailable(format!(
            "composition target test commit failed ({rc})"
        )));
    }
    Ok(())
}

struct DumbMapping {
    fb_id: u32,
    handle: u32,
    width: u32,
    height: u32,
    pitch: u32,
    map: *mut c_void,
    map_len: usize,
}

// SAFETY: the mapping is owned exclusively by the KMS device and only used
// from the serialized backend path.
unsafe impl Send for DumbMapping {}

struct ImportedFb {
    fb_id: u32,
    handles: Vec<u32>,
}

struct PendingDrmPresent {
    output: DrmOutput,
    output_id: u64,
    submission_sequence: u64,
    planes: Vec<PlaneRequest>,
}

pub type DeviceOpener = Arc<dyn Fn(&Path) -> Result<SeatDevice, BackendError> + Send + Sync>;

pub struct DrmKmsDevice {
    lib: LibDrm,
    path: PathBuf,
    fd: SeatDevice,
    clock: Arc<dyn Clock>,
    outputs: Vec<DrmOutput>,
    kms_outputs: Vec<KmsOutput>,
    dumb: HashMap<u32, DumbMapping>,
    imported: HashMap<u32, ImportedFb>,
    opener: Option<DeviceOpener>,
    full_composition: HashMap<u64, bool>,
    pending_present: Option<PendingDrmPresent>,
}

impl DrmKmsDevice {
    pub fn open(
        path: impl AsRef<Path>,
        expected_outputs: &[OutputConfig],
        clock: Arc<dyn Clock>,
        opener: Option<DeviceOpener>,
    ) -> Result<Self, BackendError> {
        let path = path.as_ref().to_path_buf();
        let fd = match &opener {
            Some(opener) => opener(&path)?,
            None => Self::open_fd(&path)?,
        };
        Self::open_with_device(fd, path, expected_outputs, clock, opener)
    }

    /// Open a device whose fd was already proven and returned by the platform
    /// device authority. Used by the managed C-R6 path so the backend never
    /// reopens or falls back to a direct node open.
    pub fn open_with_device(
        fd: SeatDevice,
        path: PathBuf,
        expected_outputs: &[OutputConfig],
        clock: Arc<dyn Clock>,
        opener: Option<DeviceOpener>,
    ) -> Result<Self, BackendError> {
        let lib = LibDrm::load()?;
        let mut device = DrmKmsDevice {
            lib,
            path,
            fd,
            clock,
            outputs: Vec::new(),
            kms_outputs: Vec::new(),
            dumb: HashMap::new(),
            imported: HashMap::new(),
            opener,
            full_composition: HashMap::new(),
            pending_present: None,
        };
        device.probe(expected_outputs)?;
        Ok(device)
    }

    fn open_fd(path: &Path) -> Result<SeatDevice, BackendError> {
        // SAFETY: open is called with a NUL-terminated path from a
        // trusted configuration and returns a new owned fd.
        let c_path = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| BackendError::Unavailable("invalid DRM path".to_string()))?;
        let raw =
            unsafe { nix::libc::open(c_path.as_ptr(), nix::libc::O_RDWR | nix::libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(BackendError::Unavailable(format!(
                "open {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: raw is a newly opened fd owned by this device.
        Ok(SeatDevice::owned(unsafe { OwnedFd::from_raw_fd(raw) }))
    }

    /// Probe-derived plane capability: an output without a usable overlay
    /// plane must not advertise plane composition.
    pub fn supports_plane_composition(&self, output_id: u64) -> bool {
        plane_composition_capability(self.output(output_id))
    }

    pub fn supports_full_composition(&self, output_id: u64) -> bool {
        self.full_composition
            .get(&output_id)
            .copied()
            .unwrap_or(false)
    }
    fn probe(&mut self, expected_outputs: &[OutputConfig]) -> Result<(), BackendError> {
        let fd = self.fd.as_raw_fd();
        // SAFETY: libdrm calls use the opened DRM fd and returned heap
        // objects which are freed below.
        unsafe {
            if (self.lib.set_client_cap)(fd, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1) != 0
                || (self.lib.set_client_cap)(fd, DRM_CLIENT_CAP_ATOMIC, 1) != 0
            {
                return Err(BackendError::Unsupported(
                    "DRM atomic KMS is not supported by this device".to_string(),
                ));
            }
        }
        let res = unsafe { (self.lib.get_resources)(fd) };
        if res.is_null() {
            return Err(BackendError::Unavailable(
                "DRM resources unavailable".to_string(),
            ));
        }
        let res_ref = unsafe { &*res };
        let crtcs = unsafe {
            if res_ref.crtcs.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(res_ref.crtcs, res_ref.count_crtcs.max(0) as usize)
            }
        }
        .to_vec();
        let connectors = unsafe {
            if res_ref.connectors.is_null() {
                &[][..]
            } else {
                std::slice::from_raw_parts(
                    res_ref.connectors,
                    res_ref.count_connectors.max(0) as usize,
                )
            }
        }
        .to_vec();
        let plane_res = unsafe { (self.lib.get_plane_resources)(fd) };
        let plane_ids = if plane_res.is_null() {
            Vec::new()
        } else {
            let pr = unsafe { &*plane_res };
            let ids = unsafe {
                if pr.planes.is_null() {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(pr.planes, pr.count_planes as usize).to_vec()
                }
            };
            unsafe { (self.lib.free_plane_resources)(plane_res) };
            ids
        };

        let mut outputs = Vec::new();
        for connector_id in connectors {
            let connector = unsafe { (self.lib.get_connector)(fd, connector_id) };
            if connector.is_null() {
                continue;
            }
            let connector_ref = unsafe { &*connector };
            let connected = connector_ref.connection == DRM_MODE_CONNECTED;
            let modes = unsafe {
                if connector_ref.modes.is_null() {
                    &[][..]
                } else {
                    std::slice::from_raw_parts(
                        connector_ref.modes,
                        connector_ref.count_modes.max(0) as usize,
                    )
                }
            };
            if !connected || modes.is_empty() {
                unsafe { (self.lib.free_connector)(connector) };
                continue;
            }
            let output_id = outputs.len() as u64 + 1;
            let expected = expected_outputs.get(outputs.len());
            let Some(mode) = choose_mode(modes, expected) else {
                unsafe { (self.lib.free_connector)(connector) };
                continue;
            };
            let connector_props = self.object_props(connector_id, DRM_MODE_OBJECT_CONNECTOR);
            let mut encoder_id = connector_ref.encoder_id;
            if encoder_id == 0 && !connector_ref.encoders.is_null() {
                encoder_id = unsafe { *connector_ref.encoders };
            }
            let mut crtc_id = 0u32;
            let mut possible_crtcs = u32::MAX;
            if encoder_id != 0 {
                let encoder = unsafe { (self.lib.get_encoder)(fd, encoder_id) };
                if !encoder.is_null() {
                    let enc = unsafe { &*encoder };
                    crtc_id = enc.crtc_id;
                    possible_crtcs = enc.possible_crtcs;
                    unsafe { (self.lib.free_encoder)(encoder) };
                }
            }
            if crtc_id == 0 {
                crtc_id = crtcs
                    .iter()
                    .enumerate()
                    .find(|(index, _)| possible_crtcs & (1 << index) != 0)
                    .map(|(_, id)| *id)
                    .or_else(|| crtcs.first().copied())
                    .unwrap_or(0);
            }
            if crtc_id == 0 {
                unsafe { (self.lib.free_connector)(connector) };
                continue;
            }
            let crtc_index = crtcs.iter().position(|id| *id == crtc_id).unwrap_or(0);
            let mut primary: Option<DrmPlaneInfo> = None;
            let mut overlays = Vec::new();
            for plane_id in &plane_ids {
                let plane = unsafe { (self.lib.get_plane)(fd, *plane_id) };
                if plane.is_null() {
                    continue;
                }
                let plane_ref = unsafe { &*plane };
                let compatible = plane_ref.possible_crtcs & (1 << crtc_index) != 0;
                let formats = unsafe {
                    if plane_ref.formats.is_null() {
                        Vec::new()
                    } else {
                        std::slice::from_raw_parts(
                            plane_ref.formats,
                            plane_ref.count_formats as usize,
                        )
                        .to_vec()
                    }
                };
                unsafe { (self.lib.free_plane)(plane) };
                if !compatible {
                    continue;
                }
                let props = self.object_props(*plane_id, DRM_MODE_OBJECT_PLANE);
                let plane_type = plane_type_from_props(fd, &self.lib, *plane_id, &props);
                if !formats.contains(&FORMAT_XRGB8888) && !formats.contains(&FORMAT_ARGB8888) {
                    continue;
                }
                let info = DrmPlaneInfo {
                    plane_id: *plane_id,
                    plane_type,
                    props,
                    formats,
                };
                match plane_type {
                    PlaneType::Primary if primary.is_none() => primary = Some(info),
                    PlaneType::Overlay => overlays.push(info),
                    _ => {}
                }
            }
            let Some(primary) = primary else {
                unsafe { (self.lib.free_connector)(connector) };
                continue;
            };
            let mut mode_blob = 0u32;
            let blob_rc = unsafe {
                (self.lib.create_blob)(
                    fd,
                    &mode as *const DrmModeModeInfo as *const c_void,
                    std::mem::size_of::<DrmModeModeInfo>(),
                    &mut mode_blob,
                )
            };
            if blob_rc != 0 {
                unsafe { (self.lib.free_connector)(connector) };
                continue;
            }
            outputs.push(DrmOutput {
                info: KmsOutput {
                    output_id,
                    width: mode.hdisplay as u32,
                    height: mode.vdisplay as u32,
                    connector_id,
                    crtc_id,
                },
                mode_blob,
                crtc_props: self.object_props(crtc_id, DRM_MODE_OBJECT_CRTC),
                connector_props,
                primary,
                overlays,
            });
            unsafe { (self.lib.free_connector)(connector) };
        }
        unsafe { (self.lib.free_resources)(res) };
        if outputs.is_empty() {
            return Err(BackendError::Unavailable(
                "no connected DRM connector with an atomic primary plane".to_string(),
            ));
        }
        if outputs.len() < expected_outputs.len() {
            return Err(BackendError::Unavailable(format!(
                "DRM device exposes {} usable outputs, configuration requires {}",
                outputs.len(),
                expected_outputs.len()
            )));
        }
        self.kms_outputs = outputs.iter().map(|output| output.info.clone()).collect();
        self.outputs = outputs;
        let geometries: Vec<(u64, u32, u32)> = self
            .outputs
            .iter()
            .map(|output| (output.info.output_id, output.info.width, output.info.height))
            .collect();
        let mut full_composition = HashMap::new();
        for (output_id, width, height) in geometries {
            let verified = verify_composition_target(self, output_id, width, height);
            full_composition.insert(output_id, verified);
        }
        self.full_composition = full_composition;
        Ok(())
    }

    fn object_props(&self, object_id: u32, object_type: u32) -> HashMap<String, u32> {
        let fd = self.fd.as_raw_fd();
        let props = unsafe { (self.lib.obj_get_props)(fd, object_id, object_type) };
        let mut result = HashMap::new();
        if props.is_null() {
            return result;
        }
        let props_ref = unsafe { &*props };
        for index in 0..props_ref.count_props as usize {
            let prop_id = unsafe { *props_ref.props.add(index) };
            let property = unsafe { (self.lib.get_property)(fd, prop_id) };
            if property.is_null() {
                continue;
            }
            let name = unsafe { DynLib::cstr_name((&*property).name.as_ptr()) };
            result.insert(name, prop_id);
            unsafe { (self.lib.free_property)(property) };
        }
        unsafe { (self.lib.free_obj_props)(props) };
        result
    }

    fn output(&self, output_id: u64) -> Option<&DrmOutput> {
        self.outputs
            .iter()
            .find(|output| output.info.output_id == output_id)
    }

    fn alloc_dumb(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
        format: u32,
    ) -> Result<FramebufferId, BackendError> {
        let fd = self.fd.as_raw_fd();
        let mut handle = 0u32;
        let mut pitch = 0u32;
        let mut size = 0u64;
        let rc = unsafe {
            (self.lib.create_dumb)(fd, width, height, 32, 0, &mut handle, &mut pitch, &mut size)
        };
        if rc != 0 {
            return Err(BackendError::Unsupported(format!(
                "dumb buffer creation failed ({rc})"
            )));
        }
        let mut offset = 0u64;
        let rc = unsafe { (self.lib.map_dumb)(fd, handle, &mut offset) };
        if rc != 0 {
            unsafe { (self.lib.destroy_dumb)(fd, handle) };
            return Err(BackendError::Io(format!(
                "dumb buffer map offset failed ({rc})"
            )));
        }
        let len = size as usize;
        let map = unsafe {
            nix::libc::mmap(
                std::ptr::null_mut(),
                len,
                nix::libc::PROT_READ | nix::libc::PROT_WRITE,
                nix::libc::MAP_SHARED,
                fd,
                offset as i64,
            )
        };
        if map == nix::libc::MAP_FAILED {
            unsafe { (self.lib.destroy_dumb)(fd, handle) };
            return Err(BackendError::Io("dumb buffer mmap failed".to_string()));
        }
        let handles = [handle, 0, 0, 0];
        let pitches = [pitch, 0, 0, 0];
        let offsets = [0, 0, 0, 0];
        let mut fb_id = 0u32;
        let rc = unsafe {
            (self.lib.add_fb2)(
                fd,
                width,
                height,
                format,
                handles.as_ptr(),
                pitches.as_ptr(),
                offsets.as_ptr(),
                &mut fb_id,
                0,
            )
        };
        if rc != 0 {
            unsafe {
                nix::libc::munmap(map, len);
                (self.lib.destroy_dumb)(fd, handle);
            }
            return Err(BackendError::Unsupported(format!(
                "dumb framebuffer add failed ({rc})"
            )));
        }
        let _ = output_id;
        self.dumb.insert(
            fb_id,
            DumbMapping {
                fb_id,
                handle,
                width,
                height,
                pitch,
                map,
                map_len: len,
            },
        );
        Ok(FramebufferId(fb_id))
    }

    fn present_planes(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        timeout: Duration,
    ) -> Result<FlipCompletion, BackendError> {
        self.commit_present_gated(
            output_id,
            submission_sequence,
            planes,
            &OPEN_COMMIT_GATE,
            CommitMode::Ordinary,
        )?;
        self.complete_present(timeout)?
            .ok_or_else(|| BackendError::Unavailable("no pending DRM commit".to_string()))
    }

    fn commit_present_gated(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> Result<PresentCommit, BackendError> {
        if self.pending_present.is_some() {
            return Err(BackendError::Unavailable(
                "previous DRM commit still awaits completion".to_string(),
            ));
        }
        let output = self
            .output(output_id)
            .cloned()
            .ok_or_else(|| BackendError::Unavailable("unknown DRM output".to_string()))?;
        let fd = self.fd.as_raw_fd();
        let mut atomic = LibDrmAtomic::new(&self.lib, fd)?;
        apply_present_ops(&mut atomic, &output, planes)?;
        let committed = gate.run_commit(mode, &mut || {
            run_present_commit_only(&mut atomic, submission_sequence)
        });
        drop(atomic);
        match committed {
            Ok(()) => {
                self.pending_present = Some(PendingDrmPresent {
                    output,
                    output_id,
                    submission_sequence,
                    planes: planes.to_vec(),
                });
                Ok(PresentCommit::Committed)
            }
            Err(CommitError::Refused(CommitRefusal::Sealed)) => {
                Err(BackendError::Unavailable("effects are sealed".to_string()))
            }
            Err(CommitError::Refused(CommitRefusal::Busy)) => {
                Err(BackendError::CommitUnknown("write port busy".to_string()))
            }
            Err(CommitError::Backend(err)) => Err(err),
        }
    }

    fn complete_present(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<FlipCompletion>, BackendError> {
        let Some(pending) = self.pending_present.take() else {
            return Ok(None);
        };
        let fd = self.fd.as_raw_fd();
        let vblank = self
            .wait_flip(fd, pending.submission_sequence, timeout)
            .map_err(commit_evidence_error)?;
        let crtc_active = self.read_crtc_active(&pending.output);
        let plane_states = self.plane_states_for(pending.output_id)?;
        require_flip_evidence(
            pending.output_id,
            &pending.output,
            &pending.planes,
            &plane_states,
            crtc_active,
        )?;
        Ok(Some(FlipCompletion {
            output_id: pending.output_id,
            output_generation: 0,
            output_frame_id: pending.submission_sequence,
            submission_sequence: pending.submission_sequence,
            vblank,
            planes: plane_states,
        }))
    }

    fn wait_flip(
        &self,
        fd: c_int,
        submission_sequence: u64,
        timeout: Duration,
    ) -> Result<VblankStamp, BackendError> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 512];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(BackendError::Protocol("flip event timed out".to_string()));
            }
            let mut pollfd = [nix::poll::PollFd::new(
                unsafe { BorrowedFd::borrow_raw(fd) },
                nix::poll::PollFlags::POLLIN,
            )];
            let ready = nix::poll::poll(
                &mut pollfd,
                nix::poll::PollTimeout::try_from(remaining).unwrap_or(nix::poll::PollTimeout::MAX),
            )
            .map_err(|err| BackendError::Io(format!("poll DRM fd: {err}")))?;
            if ready == 0 {
                continue;
            }
            let n = unsafe { nix::libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n <= 0 {
                return Err(BackendError::Io("DRM event read failed".to_string()));
            }
            if let Some(stamp) = parse_vblank_events(&buf[..n as usize], submission_sequence) {
                return Ok(stamp);
            }
        }
    }

    fn read_plane_state(&self, info: &DrmPlaneInfo) -> Result<PlaneState, BackendError> {
        let fd = self.fd.as_raw_fd();
        let props = unsafe { (self.lib.obj_get_props)(fd, info.plane_id, DRM_MODE_OBJECT_PLANE) };
        if props.is_null() {
            return Err(BackendError::Protocol(format!(
                "plane {} properties unavailable",
                info.plane_id
            )));
        }
        let mut values: HashMap<&str, u64> = HashMap::new();
        let props_ref = unsafe { &*props };
        for index in 0..props_ref.count_props as usize {
            let prop_id = unsafe { *props_ref.props.add(index) };
            let value = unsafe { *props_ref.prop_values.add(index) };
            if let Some((name, _)) = info.props.iter().find(|(_, id)| **id == prop_id) {
                values.insert(name.as_str(), value);
            }
        }
        unsafe { (self.lib.free_obj_props)(props) };
        plane_state_from_values(info, &values)
    }

    fn read_crtc_active(&self, output: &DrmOutput) -> bool {
        let Some(active_property) = output.crtc_props.get("ACTIVE").copied() else {
            return false;
        };
        let fd = self.fd.as_raw_fd();
        let props =
            unsafe { (self.lib.obj_get_props)(fd, output.info.crtc_id, DRM_MODE_OBJECT_CRTC) };
        if props.is_null() {
            return false;
        }
        let mut active = false;
        let props_ref = unsafe { &*props };
        for index in 0..props_ref.count_props as usize {
            let property = unsafe { *props_ref.props.add(index) };
            if property == active_property {
                active = unsafe { *props_ref.prop_values.add(index) } != 0;
            }
        }
        unsafe { (self.lib.free_obj_props)(props) };
        active
    }

    fn plane_states_for(&self, output_id: u64) -> Result<Vec<PlaneState>, BackendError> {
        let output = self
            .output(output_id)
            .ok_or_else(|| BackendError::Unavailable("unknown DRM output".to_string()))?;
        let mut states = vec![self.read_plane_state(&output.primary)?];
        for overlay in &output.overlays {
            states.push(self.read_plane_state(overlay)?);
        }
        Ok(states)
    }

    fn stop_scanout_output(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        let output = self
            .output(output_id)
            .cloned()
            .ok_or_else(|| BackendError::Unavailable("unknown DRM output".to_string()))?;
        let fd = self.fd.as_raw_fd();
        {
            let mut atomic = LibDrmAtomic::new(&self.lib, fd)?;
            run_stop_commit(&mut atomic, &output)?;
        }
        let crtc = unsafe { (self.lib.get_crtc)(fd, output.info.crtc_id) };
        let crtc_active = if crtc.is_null() {
            true
        } else {
            let active = unsafe { (&*crtc).mode_valid != 0 || (&*crtc).buffer_id != 0 };
            unsafe { (self.lib.free_crtc)(crtc) };
            active
        };
        let planes = self.plane_states_for(output_id)?;
        if crtc_active
            || planes
                .iter()
                .any(|plane| plane.fb_id != 0 || plane.crtc_id != 0)
        {
            return Err(BackendError::Protocol(
                "scanout stop could not be proven".to_string(),
            ));
        }
        Ok(ScanoutStopEvidence {
            output_id,
            output_generation,
            crtc_id: output.info.crtc_id,
            crtc_active,
            planes,
            observed_at_ns: self.clock.mono_ns(),
        })
    }

    /// Tear down every KMS object tied to the current fd and install
    /// `new_fd` as the active device, re-probing the expected output set.
    fn install_device_fd(
        &mut self,
        new_fd: SeatDevice,
        expected: &[OutputConfig],
    ) -> Result<(), BackendError> {
        let old_fd = self.fd.as_raw_fd();
        for (_, mapping) in self.dumb.drain() {
            unsafe {
                (self.lib.rm_fb)(old_fd, mapping.fb_id);
                nix::libc::munmap(mapping.map, mapping.map_len);
                (self.lib.destroy_dumb)(old_fd, mapping.handle);
            }
        }
        for (_, imported) in self.imported.drain() {
            unsafe {
                (self.lib.rm_fb)(old_fd, imported.fb_id);
                for handle in imported.handles {
                    (self.lib.close_buffer_handle)(old_fd, handle);
                }
            }
        }
        for output in &self.outputs {
            unsafe { (self.lib.destroy_blob)(old_fd, output.mode_blob) };
        }
        self.outputs.clear();
        self.kms_outputs.clear();
        self.fd = new_fd;
        self.probe(expected)
    }
}
fn require_flip_evidence(
    output_id: u64,
    output: &DrmOutput,
    requests: &[PlaneRequest],
    states: &[PlaneState],
    crtc_active: bool,
) -> Result<(), BackendError> {
    if submitted_planes_bound(output, requests, states, crtc_active) {
        return Ok(());
    }
    eprintln!("seatloom-drm: flip output={output_id} did not bind the submitted planes");
    Err(BackendError::Protocol(
        "flip completed without submitted planes bound".to_string(),
    ))
}

fn completion_matches_submission(
    output: &KmsOutput,
    requests: &[PlaneRequest],
    states: &[PlaneState],
) -> bool {
    let mut observed = states
        .iter()
        .filter(|state| state.plane_type != PlaneType::Cursor);
    for request in requests
        .iter()
        .filter(|request| request.plane_type != PlaneType::Cursor)
    {
        let Some(state) = observed.next() else {
            return false;
        };
        if state.plane_type != request.plane_type
            || state.crtc_id != output.crtc_id
            || state.fb_id != request.fb.0
        {
            return false;
        }
    }
    true
}

impl CompositionTargetHost for DrmKmsDevice {
    fn primary_accepts_xrgb(&self, output_id: u64) -> bool {
        self.output(output_id)
            .is_some_and(|output| output.primary.formats.contains(&FORMAT_XRGB8888))
    }

    fn allocate_composition_target(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
    ) -> Result<FramebufferId, BackendError> {
        self.alloc_dumb(output_id, width, height, FORMAT_XRGB8888)
    }

    fn test_composition_target(
        &mut self,
        output_id: u64,
        target: FramebufferId,
        width: u32,
        height: u32,
    ) -> Result<(), BackendError> {
        let output = self
            .output(output_id)
            .cloned()
            .ok_or_else(|| BackendError::Unavailable("unknown DRM output".to_string()))?;
        let fd = self.fd.as_raw_fd();
        let mut atomic = LibDrmAtomic::new(&self.lib, fd)?;
        run_composition_target_test(&mut atomic, &output, target, width, height)
    }

    fn destroy_composition_target(&mut self, target: FramebufferId) {
        self.destroy_framebuffer(target);
    }
}

impl KmsOps for DrmKmsDevice {
    fn outputs(&self) -> &[KmsOutput] {
        &self.kms_outputs
    }
    fn probed_paths(&self, output_id: u64) -> Option<ProbedPaths> {
        if !self
            .outputs
            .iter()
            .any(|output| output.info.output_id == output_id)
        {
            return None;
        }
        Some(ProbedPaths {
            plane_composition: self.supports_plane_composition(output_id),
            full_system_composition: self.supports_full_composition(output_id),
        })
    }

    fn import_framebuffer(
        &mut self,
        _output_id: u64,
        descriptor: &BufferDescriptor,
        storage: &[BorrowedFd<'_>],
    ) -> Result<FramebufferId, BackendError> {
        if descriptor.planes.len() != 1 {
            return Err(BackendError::Unsupported(
                "only single-plane import is implemented".to_string(),
            ));
        }
        let plane = &descriptor.planes[0];
        let fd = storage
            .get(plane.fd_slot as usize)
            .ok_or_else(|| BackendError::Unavailable("missing plane fd".to_string()))?;
        let raw_fd = fd.as_raw_fd();
        let drm_fd = self.fd.as_raw_fd();
        let mut handle = 0u32;
        let rc = unsafe { (self.lib.prime_fd_to_handle)(drm_fd, raw_fd, &mut handle) };
        if rc != 0 {
            return Err(BackendError::Unsupported(format!(
                "buffer fd is not a DRM DMA-BUF ({rc})"
            )));
        }
        let handles = [handle, 0, 0, 0];
        let pitches = [plane.stride, 0, 0, 0];
        let offsets = [plane.offset, 0, 0, 0];
        let mut fb_id = 0u32;
        let rc = if descriptor.modifier != 0 {
            let Some(add_fb2_modifiers) = self.lib.add_fb2_with_modifiers else {
                unsafe { (self.lib.close_buffer_handle)(drm_fd, handle) };
                return Err(BackendError::Unsupported(
                    "libdrm lacks modifier framebuffer support".to_string(),
                ));
            };
            let modifiers = [descriptor.modifier, 0, 0, 0];
            unsafe {
                add_fb2_modifiers(
                    drm_fd,
                    descriptor.width,
                    descriptor.height,
                    descriptor.fourcc,
                    handles.as_ptr(),
                    pitches.as_ptr(),
                    offsets.as_ptr(),
                    modifiers.as_ptr(),
                    &mut fb_id,
                    0x2,
                )
            }
        } else {
            unsafe {
                (self.lib.add_fb2)(
                    drm_fd,
                    descriptor.width,
                    descriptor.height,
                    descriptor.fourcc,
                    handles.as_ptr(),
                    pitches.as_ptr(),
                    offsets.as_ptr(),
                    &mut fb_id,
                    0,
                )
            }
        };
        if rc != 0 {
            unsafe { (self.lib.close_buffer_handle)(drm_fd, handle) };
            return Err(BackendError::Unsupported(format!(
                "DRM framebuffer import failed ({rc})"
            )));
        }
        self.imported.insert(
            fb_id,
            ImportedFb {
                fb_id,
                handles: vec![handle],
            },
        );
        Ok(FramebufferId(fb_id))
    }

    fn create_dumb(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
    ) -> Result<FramebufferId, BackendError> {
        self.alloc_dumb(output_id, width, height, FORMAT_XRGB8888)
    }

    fn overlay_formats(&self, output_id: u64, overlay_index: usize) -> Vec<u32> {
        self.output(output_id)
            .and_then(|output| output.overlays.get(overlay_index))
            .map(|plane| plane.formats.clone())
            .unwrap_or_default()
    }

    fn create_dumb_with_format(
        &mut self,
        output_id: u64,
        width: u32,
        height: u32,
        format: u32,
    ) -> Result<FramebufferId, BackendError> {
        self.alloc_dumb(output_id, width, height, format)
    }

    fn write_dumb(&mut self, fb: FramebufferId, pixels: &[u8]) -> Result<(), BackendError> {
        let Some(mapping) = self.dumb.get(&fb.0) else {
            return Err(BackendError::Unavailable(
                "unknown dumb framebuffer".to_string(),
            ));
        };
        let height = mapping.height as usize;
        let source_stride = mapping.width as usize * 4;
        if pixels.len() < source_stride * height {
            return Err(BackendError::Unsupported(
                "composed buffer does not cover dumb target".to_string(),
            ));
        }
        let dest_stride = mapping.pitch as usize;
        // SAFETY: both source and mapped destination are valid for the
        // row count implied by the dumb buffer geometry.
        unsafe {
            for row in 0..height {
                std::ptr::copy_nonoverlapping(
                    pixels.as_ptr().add(row * source_stride),
                    (mapping.map as *mut u8).add(row * dest_stride),
                    source_stride,
                );
            }
        }
        Ok(())
    }

    fn present(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        timeout: Duration,
    ) -> Result<FlipCompletion, BackendError> {
        self.present_planes(output_id, submission_sequence, planes, timeout)
    }

    fn commit_present_with_gate(
        &mut self,
        output_id: u64,
        submission_sequence: u64,
        planes: &[PlaneRequest],
        _timeout: Duration,
        gate: &dyn CommitGate,
        mode: CommitMode,
    ) -> Result<PresentCommit, BackendError> {
        self.commit_present_gated(output_id, submission_sequence, planes, gate, mode)
    }

    fn complete_present(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<FlipCompletion>, BackendError> {
        DrmKmsDevice::complete_present(self, timeout)
    }

    fn stop_scanout(
        &mut self,
        output_id: u64,
        output_generation: u32,
    ) -> Result<ScanoutStopEvidence, BackendError> {
        self.stop_scanout_output(output_id, output_generation)
    }

    fn destroy_framebuffer(&mut self, fb: FramebufferId) {
        let fd = self.fd.as_raw_fd();
        if let Some(mapping) = self.dumb.remove(&fb.0) {
            unsafe {
                (self.lib.rm_fb)(fd, mapping.fb_id);
                nix::libc::munmap(mapping.map, mapping.map_len);
                (self.lib.destroy_dumb)(fd, mapping.handle);
            }
            return;
        }
        if let Some(imported) = self.imported.remove(&fb.0) {
            unsafe {
                (self.lib.rm_fb)(fd, imported.fb_id);
                for handle in imported.handles {
                    (self.lib.close_buffer_handle)(fd, handle);
                }
            }
        }
    }

    fn set_enabled(&mut self, enabled: bool) -> Result<(), BackendError> {
        let _ = enabled;
        Ok(())
    }

    fn reopen(&mut self) -> Result<(), BackendError> {
        let expected: Vec<OutputConfig> = self
            .outputs
            .iter()
            .map(|output| OutputConfig::standard("drm", output.info.width, output.info.height))
            .collect();
        let new_fd = match &self.opener {
            Some(opener) => opener(&self.path)?,
            None => {
                let c_path = std::ffi::CString::new(self.path.to_string_lossy().as_bytes())
                    .map_err(|_| BackendError::Unavailable("invalid DRM path".to_string()))?;
                let raw = unsafe {
                    nix::libc::open(c_path.as_ptr(), nix::libc::O_RDWR | nix::libc::O_CLOEXEC)
                };
                if raw < 0 {
                    return Err(BackendError::Unavailable(
                        "reopen DRM device failed".to_string(),
                    ));
                }
                SeatDevice::owned(unsafe { OwnedFd::from_raw_fd(raw) })
            }
        };
        self.install_device_fd(new_fd, &expected)
    }

    fn replace_device_fd(&mut self, fd: BorrowedFd<'_>) -> Result<(), BackendError> {
        let expected: Vec<OutputConfig> = self
            .outputs
            .iter()
            .map(|output| OutputConfig::standard("drm", output.info.width, output.info.height))
            .collect();
        let owned = fd
            .try_clone_to_owned()
            .map_err(|err| BackendError::Unavailable(format!("duplicate device fd: {err}")))?;
        self.install_device_fd(SeatDevice::owned(owned), &expected)
    }
}

impl Drop for DrmKmsDevice {
    fn drop(&mut self) {
        let fd = self.fd.as_raw_fd();
        for (_, mapping) in self.dumb.drain() {
            unsafe {
                (self.lib.rm_fb)(fd, mapping.fb_id);
                nix::libc::munmap(mapping.map, mapping.map_len);
                (self.lib.destroy_dumb)(fd, mapping.handle);
            }
        }
        for (_, imported) in self.imported.drain() {
            unsafe {
                (self.lib.rm_fb)(fd, imported.fb_id);
                for handle in imported.handles {
                    (self.lib.close_buffer_handle)(fd, handle);
                }
            }
        }
        for output in &self.outputs {
            unsafe { (self.lib.destroy_blob)(fd, output.mode_blob) };
        }
    }
}

fn parse_vblank_events(buf: &[u8], submission_sequence: u64) -> Option<VblankStamp> {
    let mut offset = 0usize;
    while offset + std::mem::size_of::<DrmEventVblank>() <= buf.len() {
        // SAFETY: the slice is bounded and the event header is read with
        // unaligned access because DRM event packets are packed.
        let event =
            unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const DrmEventVblank) };
        if event.length == 0 {
            break;
        }
        if event.event_type == DRM_EVENT_FLIP_COMPLETE && event.user_data == submission_sequence {
            return Some(VblankStamp {
                sequence: event.sequence,
                tv_sec: event.tv_sec,
                tv_usec: event.tv_usec,
                monotonic_time_ns: u64::from(event.tv_sec) * 1_000_000_000
                    + u64::from(event.tv_usec) * 1_000,
            });
        }
        offset += event.length as usize;
    }
    None
}

fn choose_mode(
    modes: &[DrmModeModeInfo],
    expected: Option<&OutputConfig>,
) -> Option<DrmModeModeInfo> {
    if let Some(config) = expected {
        // A configured output size is a hard requirement: silently selecting
        // a different mode would make every submitted frame geometry mismatch
        // the engine's output snapshot.
        return modes
            .iter()
            .find(|mode| {
                mode.hdisplay as u32 == config.width && mode.vdisplay as u32 == config.height
            })
            .copied();
    }
    modes
        .iter()
        .find(|mode| mode.mode_type & DRM_MODE_TYPE_PREFERRED != 0)
        .or_else(|| modes.first())
        .copied()
}

/// ZPOS and ALPHA are optional hints; every other property the backend
/// writes is required for the atomic commit to describe a complete plane.
fn atomic_property_required(name: &str) -> bool {
    !matches!(name, "ZPOS" | "ALPHA")
}

fn plane_type_from_value(value: u64) -> PlaneType {
    match value {
        value if value == DRM_PLANE_TYPE_PRIMARY as u64 => PlaneType::Primary,
        value if value == DRM_PLANE_TYPE_CURSOR as u64 => PlaneType::Cursor,
        _ => PlaneType::Overlay,
    }
}

fn plane_type_from_props(
    fd: c_int,
    lib: &LibDrm,
    plane_id: u32,
    props: &HashMap<String, u32>,
) -> PlaneType {
    let Some(prop_id) = props.get("type") else {
        return PlaneType::Overlay;
    };
    let object = unsafe { (lib.obj_get_props)(fd, plane_id, DRM_MODE_OBJECT_PLANE) };
    if object.is_null() {
        return PlaneType::Overlay;
    }
    let mut value = None;
    let object_ref = unsafe { &*object };
    for index in 0..object_ref.count_props as usize {
        if unsafe { *object_ref.props.add(index) } == *prop_id {
            value = Some(unsafe { *object_ref.prop_values.add(index) });
            break;
        }
    }
    unsafe { (lib.free_obj_props)(object) };
    value
        .map(plane_type_from_value)
        .unwrap_or(PlaneType::Overlay)
}

/// Read-only kernel scanout state for one DRM card, used by the
/// release-designated rescue entry to prove an empty initial state without
/// trusting a Seatloom startup record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanoutObservation {
    pub card_rdev: u64,
    pub crtc_ids: Vec<u32>,
    pub active_crtcs: Vec<u32>,
    pub plane_ids: Vec<u32>,
    pub bound_planes: Vec<u32>,
    pub connected_connectors: usize,
    pub bound_connectors: Vec<u32>,
}

impl ScanoutObservation {
    pub fn is_stopped(&self) -> bool {
        self.active_crtcs.is_empty()
            && self.bound_planes.is_empty()
            && self.bound_connectors.is_empty()
    }

    pub fn readback(&self) -> String {
        format!(
            "rdev={} crtcs={} active_crtcs={:?} planes={} bound_planes={:?} connected_connectors={} bound_connectors={:?}",
            self.card_rdev,
            self.crtc_ids.len(),
            self.active_crtcs,
            self.plane_ids.len(),
            self.bound_planes,
            self.connected_connectors,
            self.bound_connectors
        )
    }
}

/// Readable KMS state source for one already-opened and identity-checked
/// card descriptor. The production driver wraps libdrm; tests use an
/// injected driver to distinguish a clean stopped readback from enumeration
/// or required-property failures.
pub trait ScanoutProbe {
    fn resources(&self, fd: c_int) -> Result<(Vec<u32>, Vec<u32>), BackendError>;
    fn crtc_active(&self, fd: c_int, crtc_id: u32) -> Result<bool, BackendError>;
    fn connector_state(&self, fd: c_int, connector_id: u32) -> Result<(bool, u64), BackendError>;
    fn planes(&self, fd: c_int) -> Result<Vec<u32>, BackendError>;
    fn plane_bound(&self, fd: c_int, plane_id: u32) -> Result<bool, BackendError>;
}

struct DrmProbe<'a> {
    lib: &'a LibDrm,
}

impl ScanoutProbe for DrmProbe<'_> {
    fn resources(&self, fd: c_int) -> Result<(Vec<u32>, Vec<u32>), BackendError> {
        let res = unsafe { (self.lib.get_resources)(fd) };
        if res.is_null() {
            return Err(BackendError::Unavailable(
                "DRM resources unavailable".to_string(),
            ));
        }
        let res_ref = unsafe { &*res };
        let crtcs = drm_u32_list(res_ref.crtcs, res_ref.count_crtcs, "CRTC");
        let connectors = drm_u32_list(res_ref.connectors, res_ref.count_connectors, "connector");
        unsafe { (self.lib.free_resources)(res) };
        Ok((crtcs?, connectors?))
    }

    fn crtc_active(&self, fd: c_int, crtc_id: u32) -> Result<bool, BackendError> {
        let crtc = unsafe { (self.lib.get_crtc)(fd, crtc_id) };
        if crtc.is_null() {
            return Err(BackendError::Protocol(format!(
                "DRM CRTC {crtc_id} state unavailable"
            )));
        }
        let active = unsafe { (&*crtc).mode_valid != 0 || (&*crtc).buffer_id != 0 };
        unsafe { (self.lib.free_crtc)(crtc) };
        let property_active =
            drm_required_property_value(fd, self.lib, crtc_id, DRM_MODE_OBJECT_CRTC, "ACTIVE")?;
        Ok(active || property_active != 0)
    }

    fn connector_state(&self, fd: c_int, connector_id: u32) -> Result<(bool, u64), BackendError> {
        let connector = unsafe { (self.lib.get_connector)(fd, connector_id) };
        if connector.is_null() {
            return Err(BackendError::Protocol(format!(
                "DRM connector {connector_id} state unavailable"
            )));
        }
        let connected = unsafe { (&*connector).connection } == DRM_MODE_CONNECTED;
        unsafe { (self.lib.free_connector)(connector) };
        let crtc_id = drm_required_property_value(
            fd,
            self.lib,
            connector_id,
            DRM_MODE_OBJECT_CONNECTOR,
            "CRTC_ID",
        )?;
        Ok((connected, crtc_id))
    }

    fn planes(&self, fd: c_int) -> Result<Vec<u32>, BackendError> {
        let plane_res = unsafe { (self.lib.get_plane_resources)(fd) };
        if plane_res.is_null() {
            return Err(BackendError::Protocol(
                "DRM plane resources unavailable".to_string(),
            ));
        }
        let plane_res_ref = unsafe { &*plane_res };
        if plane_res_ref.count_planes > 0 && plane_res_ref.planes.is_null() {
            unsafe { (self.lib.free_plane_resources)(plane_res) };
            return Err(BackendError::Protocol(
                "DRM plane list unavailable".to_string(),
            ));
        }
        let ids = if plane_res_ref.count_planes == 0 {
            Vec::new()
        } else {
            unsafe {
                std::slice::from_raw_parts(
                    plane_res_ref.planes,
                    plane_res_ref.count_planes as usize,
                )
            }
            .to_vec()
        };
        unsafe { (self.lib.free_plane_resources)(plane_res) };
        Ok(ids)
    }

    fn plane_bound(&self, fd: c_int, plane_id: u32) -> Result<bool, BackendError> {
        let plane = unsafe { (self.lib.get_plane)(fd, plane_id) };
        if plane.is_null() {
            return Err(BackendError::Protocol(format!(
                "DRM plane {plane_id} state unavailable"
            )));
        }
        let bound = unsafe { (&*plane).fb_id != 0 || (&*plane).crtc_id != 0 };
        unsafe { (self.lib.free_plane)(plane) };
        Ok(bound)
    }
}

fn probe_scanout_observation_on_fd(
    fd: c_int,
    card_rdev: u64,
    probe: &dyn ScanoutProbe,
) -> Result<ScanoutObservation, BackendError> {
    let (crtc_ids, connector_ids) = probe.resources(fd)?;
    let mut active_crtcs = Vec::new();
    for crtc_id in &crtc_ids {
        if probe.crtc_active(fd, *crtc_id)? {
            active_crtcs.push(*crtc_id);
        }
    }
    let mut connected_connectors = 0usize;
    let mut bound_connectors = Vec::new();
    for connector_id in &connector_ids {
        let (connected, crtc_id) = probe.connector_state(fd, *connector_id)?;
        if connected {
            connected_connectors += 1;
            if crtc_id != 0 {
                bound_connectors.push(*connector_id);
            }
        }
    }
    let plane_ids = probe.planes(fd)?;
    let mut bound_planes = Vec::new();
    for plane_id in &plane_ids {
        if probe.plane_bound(fd, *plane_id)? {
            bound_planes.push(*plane_id);
        }
    }
    Ok(ScanoutObservation {
        card_rdev,
        crtc_ids,
        active_crtcs,
        plane_ids,
        bound_planes,
        connected_connectors,
        bound_connectors,
    })
}

fn drm_required_property_value(
    fd: c_int,
    lib: &LibDrm,
    object_id: u32,
    object_type: u32,
    wanted: &str,
) -> Result<u64, BackendError> {
    let props = unsafe { (lib.obj_get_props)(fd, object_id, object_type) };
    if props.is_null() {
        return Err(BackendError::Protocol(format!(
            "DRM object {object_id} properties unavailable"
        )));
    }
    let props_ref = unsafe { &*props };
    if props_ref.count_props > 0 && (props_ref.props.is_null() || props_ref.prop_values.is_null()) {
        unsafe { (lib.free_obj_props)(props) };
        return Err(BackendError::Protocol(format!(
            "DRM object {object_id} property arrays unavailable"
        )));
    }
    let mut value = None;
    for index in 0..props_ref.count_props as usize {
        let prop_id = unsafe { *props_ref.props.add(index) };
        let property = unsafe { (lib.get_property)(fd, prop_id) };
        if property.is_null() {
            unsafe { (lib.free_obj_props)(props) };
            return Err(BackendError::Protocol(format!(
                "DRM property {prop_id} metadata unavailable"
            )));
        }
        let name = unsafe { DynLib::cstr_name((&*property).name.as_ptr()) };
        unsafe { (lib.free_property)(property) };
        if name == wanted {
            value = Some(unsafe { *props_ref.prop_values.add(index) });
            break;
        }
    }
    unsafe { (lib.free_obj_props)(props) };
    value.ok_or_else(|| {
        BackendError::Protocol(format!(
            "DRM object {object_id} missing required property {wanted}"
        ))
    })
}

fn drm_u32_list(ptr: *mut u32, count: i32, label: &str) -> Result<Vec<u32>, BackendError> {
    if count < 0 {
        return Err(BackendError::Protocol(format!(
            "DRM {label} count is negative"
        )));
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if ptr.is_null() {
        return Err(BackendError::Protocol(format!(
            "DRM {label} list is unavailable"
        )));
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, count as usize).to_vec() })
}

/// Read the kernel KMS state of `card_path` without taking DRM master. The
/// rescue entry only writes first-boot evidence when every CRTC is inactive
/// and no plane or connector is bound to scanout. All reads happen on the
/// already-opened card descriptor; any enumeration or required-property
/// failure is an error, never an empty state.
pub fn probe_scanout_state(card_path: &Path) -> Result<ScanoutObservation, BackendError> {
    let c_path = std::ffi::CString::new(card_path.to_string_lossy().as_bytes())
        .map_err(|_| BackendError::Unavailable("invalid DRM card path".to_string()))?;
    let raw = unsafe {
        nix::libc::open(
            c_path.as_ptr(),
            nix::libc::O_RDONLY | nix::libc::O_CLOEXEC | nix::libc::O_NOFOLLOW,
        )
    };
    if raw < 0 {
        return Err(BackendError::Unavailable(format!(
            "open {}: {}",
            card_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `open` returned a new descriptor owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let stat = nix::sys::stat::fstat(fd.as_raw_fd())
        .map_err(|err| BackendError::Unavailable(format!("stat {}: {err}", card_path.display())))?;
    if !nix::sys::stat::SFlag::from_bits_truncate(stat.st_mode)
        .contains(nix::sys::stat::SFlag::S_IFCHR)
    {
        return Err(BackendError::Unavailable(format!(
            "DRM card {} is not a character device",
            card_path.display()
        )));
    }
    let card_rdev = stat.st_rdev;
    let fd_raw = fd.as_raw_fd();
    let lib = LibDrm::load()?;
    if unsafe { (lib.set_client_cap)(fd_raw, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1) } != 0
        || unsafe { (lib.set_client_cap)(fd_raw, DRM_CLIENT_CAP_ATOMIC, 1) } != 0
    {
        return Err(BackendError::Unsupported(
            "DRM universal planes or atomic properties are unavailable".to_string(),
        ));
    }
    let probe = DrmProbe { lib: &lib };
    probe_scanout_observation_on_fd(fd_raw, card_rdev, &probe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{SystemLayer, TrustedLayerDescriptor};
    use crate::trusted_ui::TrustedLayerKind;
    use seatloom_protocol::PlaneDesc;
    use std::os::fd::AsFd;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct MockAudit {
        allocations: Vec<(FramebufferId, u32, Option<PlaneType>)>,
        destroyed: Vec<FramebufferId>,
        present_calls: usize,
    }

    struct MockKms {
        outputs: Vec<KmsOutput>,
        recorded: Vec<String>,
        plane_count: usize,
        fail_present: Option<BackendError>,
        fail_after_commit: Option<BackendError>,
        fail_plane_query: Option<BackendError>,
        fail_plane_present: bool,
        misbind_flip: bool,
        fail_import: bool,
        fail_dumb: bool,
        fail_overlay_at: Option<usize>,
        fail_write: bool,
        fail_stop: bool,
        fail_reopen: bool,
        probed: Option<ProbedPaths>,
        probed_after_reopen: Option<ProbedPaths>,
        last_planes: Vec<PlaneState>,
        overlay_formats: Vec<Vec<u32>>,
        overlay_allocations: usize,
        allocations: Vec<(FramebufferId, u32, Option<PlaneType>)>,
        destroyed: Vec<FramebufferId>,
        next_fb: u32,
        present_calls: usize,
        pending_completion: Option<Result<FlipCompletion, BackendError>>,
        audit: std::sync::Arc<std::sync::Mutex<MockAudit>>,
    }

    impl MockKms {
        fn new() -> Self {
            MockKms {
                outputs: vec![KmsOutput {
                    output_id: 1,
                    width: 64,
                    height: 48,
                    connector_id: 10,
                    crtc_id: 20,
                }],
                recorded: Vec::new(),
                plane_count: 0,
                fail_present: None,
                fail_after_commit: None,
                fail_plane_query: None,
                fail_plane_present: false,
                misbind_flip: false,
                fail_import: false,
                fail_dumb: false,
                fail_overlay_at: None,
                fail_write: false,
                fail_stop: false,
                fail_reopen: false,
                probed: None,
                probed_after_reopen: None,
                last_planes: Vec::new(),
                overlay_formats: vec![vec![FORMAT_ARGB8888, FORMAT_XRGB8888]; 4],
                next_fb: 200,
                overlay_allocations: 0,
                allocations: Vec::new(),
                destroyed: Vec::new(),
                present_calls: 0,
                pending_completion: None,
                audit: std::sync::Arc::new(std::sync::Mutex::new(MockAudit::default())),
            }
        }

        fn allocate(&mut self, format: u32, plane: Option<PlaneType>) -> FramebufferId {
            let fb = FramebufferId(self.next_fb);
            self.next_fb += 1;
            self.allocations.push((fb, format, plane));
            self.audit
                .lock()
                .expect("audit")
                .allocations
                .push((fb, format, plane));
            fb
        }

        fn prepare_commit(
            &mut self,
            output_id: u64,
            submission_sequence: u64,
            planes: &[PlaneRequest],
        ) -> Result<(), BackendError> {
            self.present_calls += 1;
            self.audit.lock().expect("audit").present_calls += 1;
            if let Some(err) = &self.fail_present {
                return Err(err.clone());
            }
            if let Some(err) = self.fail_after_commit.clone() {
                self.pending_completion = Some(Err(err));
                return Ok(());
            }
            if let Some(err) = self.fail_plane_query.clone() {
                self.pending_completion = Some(Err(err));
                return Ok(());
            }
            if self.fail_plane_present
                && planes
                    .iter()
                    .any(|plane| plane.plane_type == PlaneType::Overlay)
            {
                return Err(BackendError::Unsupported(
                    "plane present rejected".to_string(),
                ));
            }
            self.plane_count = planes.len();
            self.recorded.push(format!("present:{}", planes.len()));
            self.last_planes = planes
                .iter()
                .map(|plane| PlaneState {
                    plane_id: 50 + plane.plane_type as u32,
                    plane_type: plane.plane_type,
                    crtc_id: 20,
                    fb_id: plane.fb.0,
                    src_x: 0,
                    src_y: 0,
                    src_w: plane.width << 16,
                    src_h: plane.height << 16,
                    crtc_x: 0,
                    crtc_y: 0,
                    crtc_w: plane.width,
                    crtc_h: plane.height,
                    zpos: plane.zpos,
                })
                .collect();
            if self.misbind_flip {
                for plane in &mut self.last_planes {
                    plane.crtc_id = 0;
                }
            }
            self.pending_completion = Some(Ok(FlipCompletion {
                output_id,
                output_generation: 1,
                output_frame_id: submission_sequence,
                submission_sequence,
                vblank: VblankStamp {
                    sequence: 7,
                    tv_sec: 1,
                    tv_usec: 2,
                    monotonic_time_ns: 1_000_002_000,
                },
                planes: self.last_planes.clone(),
            }));
            Ok(())
        }
    }

    impl KmsOps for MockKms {
        fn outputs(&self) -> &[KmsOutput] {
            &self.outputs
        }

        fn import_framebuffer(
            &mut self,
            _output_id: u64,
            _descriptor: &BufferDescriptor,
            _storage: &[BorrowedFd<'_>],
        ) -> Result<FramebufferId, BackendError> {
            self.recorded.push("import".to_string());
            if self.fail_import {
                return Err(BackendError::Unsupported("not a DMA-BUF".to_string()));
            }
            Ok(FramebufferId(100))
        }

        fn create_dumb(
            &mut self,
            _output_id: u64,
            _width: u32,
            _height: u32,
        ) -> Result<FramebufferId, BackendError> {
            self.recorded.push("dumb".to_string());
            if self.fail_dumb {
                return Err(BackendError::Unsupported("dumb failed".to_string()));
            }
            Ok(self.allocate(FORMAT_XRGB8888, None))
        }

        fn overlay_formats(&self, _output_id: u64, overlay_index: usize) -> Vec<u32> {
            self.overlay_formats
                .get(overlay_index)
                .cloned()
                .unwrap_or_default()
        }

        fn create_dumb_with_format(
            &mut self,
            _output_id: u64,
            _width: u32,
            _height: u32,
            format: u32,
        ) -> Result<FramebufferId, BackendError> {
            let index = self.overlay_allocations;
            self.overlay_allocations += 1;
            self.recorded.push(format!("dumb-format:{format}"));
            if self.fail_overlay_at == Some(index) {
                return Err(BackendError::Unsupported(
                    "overlay dumb allocation failed".to_string(),
                ));
            }
            Ok(self.allocate(format, Some(PlaneType::Overlay)))
        }

        fn write_dumb(&mut self, _fb: FramebufferId, _pixels: &[u8]) -> Result<(), BackendError> {
            self.recorded.push("write".to_string());
            if self.fail_write {
                return Err(BackendError::Unsupported("write failed".to_string()));
            }
            Ok(())
        }

        fn present(
            &mut self,
            output_id: u64,
            submission_sequence: u64,
            planes: &[PlaneRequest],
            timeout: Duration,
        ) -> Result<FlipCompletion, BackendError> {
            self.commit_present_with_gate(
                output_id,
                submission_sequence,
                planes,
                timeout,
                &OPEN_COMMIT_GATE,
                CommitMode::Ordinary,
            )?;
            self.complete_present(timeout)?
                .ok_or_else(|| BackendError::Unavailable("no pending mock commit".to_string()))
        }

        fn commit_present_with_gate(
            &mut self,
            output_id: u64,
            submission_sequence: u64,
            planes: &[PlaneRequest],
            _timeout: Duration,
            gate: &dyn CommitGate,
            mode: CommitMode,
        ) -> Result<PresentCommit, BackendError> {
            let mut prepared = None;
            let committed = gate.run_commit(mode, &mut || {
                prepared = Some(self.prepare_commit(output_id, submission_sequence, planes));
                Ok(())
            });
            match committed {
                Ok(()) => match prepared.expect("commit gate ran") {
                    Ok(()) => Ok(PresentCommit::Committed),
                    Err(err) => Err(err),
                },
                Err(CommitError::Refused(CommitRefusal::Sealed)) => {
                    Err(BackendError::Unavailable("effects are sealed".to_string()))
                }
                Err(CommitError::Refused(CommitRefusal::Busy)) => {
                    Err(BackendError::CommitUnknown("write port busy".to_string()))
                }
                Err(CommitError::Backend(err)) => Err(err),
            }
        }

        fn complete_present(
            &mut self,
            _timeout: Duration,
        ) -> Result<Option<FlipCompletion>, BackendError> {
            self.pending_completion.take().transpose()
        }

        fn stop_scanout(
            &mut self,
            output_id: u64,
            output_generation: u32,
        ) -> Result<ScanoutStopEvidence, BackendError> {
            if self.fail_stop {
                return Err(BackendError::Protocol("stop failed".to_string()));
            }
            Ok(ScanoutStopEvidence {
                output_id,
                output_generation,
                crtc_id: 20,
                crtc_active: false,
                planes: Vec::new(),
                observed_at_ns: 1,
            })
        }

        fn destroy_framebuffer(&mut self, fb: FramebufferId) {
            self.destroyed.push(fb);
            self.audit.lock().expect("audit").destroyed.push(fb);
        }

        fn probed_paths(&self, output_id: u64) -> Option<ProbedPaths> {
            if output_id == 1 {
                self.probed
            } else {
                None
            }
        }

        fn reopen(&mut self) -> Result<(), BackendError> {
            if self.fail_reopen {
                return Err(BackendError::Unavailable("reopen failed".to_string()));
            }
            if let Some(probed) = self.probed_after_reopen {
                self.probed = Some(probed);
            }
            Ok(())
        }
    }

    fn descriptor() -> BufferDescriptor {
        BufferDescriptor {
            width: 64,
            height: 48,
            fourcc: FORMAT_XRGB8888,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: 64 * 4,
            }],
            sync_type: 1,
        }
    }

    fn frame(path: PresentationPath, layers: Vec<TrustedLayerDescriptor>) -> BackendFrame {
        BackendFrame {
            frame_id: 1,
            snapshot_id: 9,
            output_id: 1,
            output_generation: 1,
            layout_generation: 1,
            device_generation: 1,
            buffer_id: 1,
            buffer_generation: 1,
            width: 64,
            height: 48,
            content_revision: 1,
            path,
            descriptor: descriptor(),
            trusted_layer_ids: layers.iter().map(|layer| layer.layer_id).collect(),
            trusted_layers: layers,
        }
    }

    fn layer(id: u64, kind: TrustedLayerKind) -> TrustedLayerDescriptor {
        TrustedLayerDescriptor {
            layer_id: id,
            kind,
            visible_order: id as u32,
            opaque: true,
            covers_output: true,
        }
    }
    fn layer_with(
        id: u64,
        kind: TrustedLayerKind,
        opaque: bool,
        covers_output: bool,
    ) -> TrustedLayerDescriptor {
        TrustedLayerDescriptor {
            layer_id: id,
            kind,
            visible_order: id as u32,
            opaque,
            covers_output,
        }
    }

    #[test]
    fn direct_scanout_imports_the_producer_buffer_and_reports_physical_evidence() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let decision = backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]);
        assert!(matches!(
            decision,
            BackendDecision::Presented(FlipEvidence::FlipConfirmed {
                scanout_complete: false,
                ..
            })
        ));
        let completion = backend.last_flip().expect("flip evidence");
        assert_eq!(completion.vblank.sequence, 7);
        assert_eq!(completion.planes.len(), 1);
    }

    struct CountingCommitGate {
        commits: AtomicUsize,
    }

    impl CommitGate for CountingCommitGate {
        fn run_commit(
            &self,
            _mode: CommitMode,
            commit: &mut dyn FnMut() -> Result<(), BackendError>,
        ) -> Result<(), CommitError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            commit().map_err(CommitError::Backend)
        }
    }

    struct SealedCommitGate;

    impl CommitGate for SealedCommitGate {
        fn run_commit(
            &self,
            _mode: CommitMode,
            _commit: &mut dyn FnMut() -> Result<(), BackendError>,
        ) -> Result<(), CommitError> {
            Err(CommitError::Refused(CommitRefusal::Sealed))
        }
    }

    #[test]
    fn drm_commit_and_flip_completion_are_separate_under_the_write_gate() {
        let gate = CountingCommitGate {
            commits: AtomicUsize::new(0),
        };
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let decision = backend.submit_with_gate(
            &frame(PresentationPath::DirectScanout, Vec::new()),
            &[],
            &gate,
            CommitMode::Ordinary,
        );
        assert!(
            matches!(decision, BackendDecision::Queued),
            "a real commit must return a queued completion receipt, not wait for flip inside the gate"
        );
        assert!(backend.has_pending_commit());
        assert_eq!(gate.commits.load(Ordering::SeqCst), 1);
        let completed = backend
            .complete_pending_commit()
            .expect("pending completion");
        assert!(matches!(completed, BackendDecision::Presented(_)));
        assert_eq!(
            gate.commits.load(Ordering::SeqCst),
            1,
            "flip completion must not re-enter the commit gate"
        );
        assert!(!backend.has_pending_commit());
        assert!(backend.last_flip().is_some());
    }

    #[test]
    fn sealed_commit_gate_refuses_the_drm_commit_and_reclaims_uncommitted_fb() {
        let mock = MockKms::new();
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let decision = backend.submit_with_gate(
            &frame(PresentationPath::DirectScanout, Vec::new()),
            &[],
            &SealedCommitGate,
            CommitMode::Ordinary,
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unavailable)
        ));
        assert_eq!(
            audit.lock().expect("audit").present_calls,
            0,
            "a sealed write port must not invoke the KMS commit"
        );
        assert!(
            audit
                .lock()
                .expect("audit")
                .destroyed
                .contains(&FramebufferId(100)),
            "an uncommitted imported fb must be reclaimed"
        );
        assert!(!backend.has_pending_commit());
    }

    #[test]
    fn plane_composition_allocates_one_dumb_target_per_trusted_layer() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let layers = vec![
            layer(1, TrustedLayerKind::SafetyBase),
            layer(2, TrustedLayerKind::LockScreen),
        ];
        let decision = backend.submit(&frame(PresentationPath::PlaneComposition, layers), &[]);
        assert!(matches!(decision, BackendDecision::Presented(_)));
        let completion = backend.last_flip().expect("flip evidence");
        assert_eq!(completion.planes.len(), 3);
    }
    #[test]
    fn absent_overlay_is_rejected_for_engine_fallback() {
        let mut mock = MockKms::new();
        mock.overlay_formats.clear();
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let decision = backend.submit(
            &frame(
                PresentationPath::PlaneComposition,
                vec![layer(1, TrustedLayerKind::LockScreen)],
            ),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        assert_eq!(audit.lock().expect("audit").present_calls, 0);
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn transparent_layer_on_xrgb_only_overlay_is_rejected_without_committing() {
        let mut mock = MockKms::new();
        mock.overlay_formats = vec![vec![FORMAT_XRGB8888]];
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let decision = backend.submit(
            &frame(
                PresentationPath::PlaneComposition,
                vec![layer_with(1, TrustedLayerKind::LockScreen, false, true)],
            ),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        let audit = audit.lock().expect("audit");
        assert_eq!(audit.present_calls, 0, "no plane commit may be attempted");
        assert!(
            !audit.allocations.iter().any(|(_, format, plane)| {
                *plane == Some(PlaneType::Overlay) && *format == FORMAT_XRGB8888
            }),
            "transparent layer must not use an opaque XRGB overlay"
        );
        assert!(audit.destroyed.contains(&FramebufferId(100)));
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn heterogeneous_overlays_choose_each_planes_capable_format() {
        let mut mock = MockKms::new();
        mock.overlay_formats = vec![vec![FORMAT_XRGB8888], vec![FORMAT_ARGB8888]];
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let layers = vec![
            layer_with(1, TrustedLayerKind::SafetyBase, true, true),
            layer_with(2, TrustedLayerKind::LockScreen, false, true),
        ];
        let decision = backend.submit(
            &frame(PresentationPath::PlaneComposition, layers),
            &[file.as_fd()],
        );
        assert!(matches!(decision, BackendDecision::Presented(_)));
        let formats: Vec<u32> = audit
            .lock()
            .expect("audit")
            .allocations
            .iter()
            .filter(|(_, _, plane)| *plane == Some(PlaneType::Overlay))
            .map(|(_, format, _)| *format)
            .collect();
        assert_eq!(formats, vec![FORMAT_XRGB8888, FORMAT_ARGB8888]);
        assert_eq!(backend.last_flip().expect("flip").planes.len(), 3);
    }

    #[test]
    fn overlay_allocation_failure_destroys_every_allocated_framebuffer() {
        let mut mock = MockKms::new();
        mock.overlay_formats = vec![vec![FORMAT_ARGB8888], vec![FORMAT_ARGB8888]];
        mock.fail_overlay_at = Some(1);
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let layers = vec![
            layer(1, TrustedLayerKind::SafetyBase),
            layer(2, TrustedLayerKind::LockScreen),
        ];
        let decision = backend.submit(
            &frame(PresentationPath::PlaneComposition, layers),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        let audit = audit.lock().expect("audit");
        let overlays: Vec<FramebufferId> = audit
            .allocations
            .iter()
            .filter(|(_, _, plane)| *plane == Some(PlaneType::Overlay))
            .map(|(fb, _, _)| *fb)
            .collect();
        assert_eq!(overlays.len(), 1, "second overlay never allocated");
        assert!(audit.destroyed.contains(&FramebufferId(100)));
        assert!(audit.destroyed.contains(&overlays[0]));
        assert_eq!(audit.present_calls, 0);
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn fewer_overlays_than_trusted_layers_cleans_up_before_engine_fallback() {
        let mut mock = MockKms::new();
        mock.overlay_formats = vec![vec![FORMAT_ARGB8888]];
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let layers = vec![
            layer(1, TrustedLayerKind::SafetyBase),
            layer(2, TrustedLayerKind::LockScreen),
        ];
        let decision = backend.submit(
            &frame(PresentationPath::PlaneComposition, layers),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        let audit = audit.lock().expect("audit");
        let overlay = audit
            .allocations
            .iter()
            .find(|(_, _, plane)| *plane == Some(PlaneType::Overlay))
            .map(|(fb, _, _)| *fb)
            .expect("first overlay was allocated");
        assert!(audit.destroyed.contains(&FramebufferId(100)));
        assert!(audit.destroyed.contains(&overlay));
        assert_eq!(audit.present_calls, 0);
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn present_rejected_plane_is_rejected_for_engine_fallback() {
        let mut mock = MockKms::new();
        mock.fail_plane_present = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let decision = backend.submit(
            &frame(
                PresentationPath::PlaneComposition,
                vec![layer(1, TrustedLayerKind::LockScreen)],
            ),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn full_system_composition_reads_storage_and_composes_trusted_layers() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let layers = vec![layer(1, TrustedLayerKind::LockScreen)];
        let decision = backend.submit(
            &frame(PresentationPath::FullSystemComposition, layers),
            &[file.as_fd()],
        );
        assert!(matches!(decision, BackendDecision::Presented(_)));
        let completion = backend.last_flip().expect("flip evidence");
        assert_eq!(completion.planes.len(), 1);
    }

    #[test]
    fn system_frame_composes_rendered_trusted_layers_and_presents_primary() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let layers = vec![
            SystemLayer {
                descriptor: layer(1, TrustedLayerKind::SafetyBase),
                pixels: trusted_surface(1, TrustedLayerKind::SafetyBase, 64, 48, true),
            },
            SystemLayer {
                descriptor: layer(2, TrustedLayerKind::Greeter),
                pixels: trusted_surface(2, TrustedLayerKind::Greeter, 64, 48, true),
            },
        ];
        let decision = backend.submit_system(1, 1, &layers);
        assert!(matches!(decision, BackendDecision::Presented(_)));
        let completion = backend.last_flip().expect("flip evidence");
        assert_eq!(completion.planes.len(), 1);
        assert_eq!(completion.output_generation, 1);
    }

    #[test]
    fn system_frame_without_layers_or_known_output_is_rejected() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        assert!(matches!(
            backend.submit_system(1, 1, &[]),
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        let layers = [SystemLayer {
            descriptor: layer(1, TrustedLayerKind::SafetyBase),
            pixels: trusted_surface(1, TrustedLayerKind::SafetyBase, 64, 48, true),
        }];
        assert!(matches!(
            backend.submit_system(99, 1, &layers),
            BackendDecision::Rejected(Reason::Unavailable)
        ));
    }

    #[test]
    fn unknown_commit_outcome_is_uncertain_and_not_presented() {
        let mut mock = MockKms::new();
        mock.fail_present = Some(BackendError::Protocol("flip timeout".to_string()));
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let decision = backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]);
        assert!(matches!(decision, BackendDecision::Uncertain(_)));
    }

    #[test]
    fn misbound_flip_completion_is_uncertain_and_records_no_flip() {
        let mut mock = MockKms::new();
        mock.misbind_flip = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let layers = vec![SystemLayer {
            descriptor: layer(1, TrustedLayerKind::SafetyBase),
            pixels: trusted_surface(1, TrustedLayerKind::SafetyBase, 64, 48, true),
        }];
        let decision = backend.submit_system(1, 1, &layers);
        assert!(matches!(decision, BackendDecision::Uncertain(_)));
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn misbound_system_frame_does_not_publish_greeter_or_success_trace() {
        let mut mock = MockKms::new();
        mock.misbind_flip = true;
        let clock: Arc<dyn crate::model::Clock> = Arc::new(crate::model::ManualClock::new(1));
        let mut engine = crate::engine::Engine::new(
            crate::model::EngineConfig::new(crate::model::SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 64, 48)],
            }),
            clock.clone(),
            Arc::new(crate::model::StaticProcessVerifier::new()),
            crate::credential::CredentialSigner::new([9; 32], 1),
            Box::new(DrmKmsBackend::new(Box::new(mock), clock)),
        )
        .expect("engine");
        let layer = engine
            .show_trusted_layer(1, TrustedLayerKind::SafetyBase, 1, true, true)
            .expect("trusted base");
        let rendered = vec![(
            layer.layer_id,
            trusted_surface(layer.layer_id, TrustedLayerKind::SafetyBase, 64, 48, true),
        )];
        assert!(engine.present_system_frame(1, &rendered).is_err());
        let generation = engine.output_generation(1).expect("output generation");
        assert!(!engine.system().trusted_coverage_proven(1, generation));
        assert!(!engine.trace_json().contains("flip_confirmed"));
        assert_ne!(
            engine.system().state(),
            crate::lifecycle::SeatState::Greeter
        );
    }

    #[test]
    fn disabled_session_rejects_commits_until_enabled() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        backend.set_session_enabled(false).expect("disable");
        let decision = backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]);
        assert!(matches!(decision, BackendDecision::Uncertain(_)));
        backend.set_session_enabled(true).expect("enable");
        let decision = backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]);
        assert!(matches!(decision, BackendDecision::Presented(_)));
    }

    #[test]
    fn plane_import_failure_is_rejected_for_engine_fallback() {
        let mut mock = MockKms::new();
        mock.fail_import = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let layers = vec![layer(1, TrustedLayerKind::SafetyBase)];
        let decision = backend.submit(
            &frame(PresentationPath::PlaneComposition, layers),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
    }

    #[test]
    fn direct_import_failure_is_rejected_for_engine_fallback() {
        let mut mock = MockKms::new();
        mock.fail_import = true;
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        let decision = backend.submit(
            &frame(PresentationPath::DirectScanout, Vec::new()),
            &[file.as_fd()],
        );
        assert!(matches!(
            decision,
            BackendDecision::Rejected(Reason::Unsupported)
        ));
        let audit = audit.lock().expect("audit");
        assert_eq!(audit.present_calls, 0, "no implicit second commit");
        assert!(audit.destroyed.is_empty());
    }

    #[test]
    fn accepted_commit_with_flip_read_error_is_uncertain_and_keeps_framebuffer() {
        let mut mock = MockKms::new();
        mock.fail_after_commit = Some(BackendError::Io("DRM event read failed".to_string()));
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let decision = backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]);
        assert!(matches!(decision, BackendDecision::Uncertain(_)));
        let audit = audit.lock().expect("audit");
        assert_eq!(
            audit.present_calls, 1,
            "only the accepted commit is attempted"
        );
        assert!(
            audit.destroyed.is_empty(),
            "a possibly scanning framebuffer must be retained"
        );
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn accepted_commit_with_plane_query_error_is_uncertain_and_keeps_framebuffer() {
        let mut mock = MockKms::new();
        mock.fail_plane_query = Some(BackendError::Protocol(
            "plane 35 properties unavailable".to_string(),
        ));
        let audit = mock.audit.clone();
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let decision = backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]);
        assert!(matches!(decision, BackendDecision::Uncertain(_)));
        let audit = audit.lock().expect("audit");
        assert_eq!(
            audit.present_calls, 1,
            "only the accepted commit is attempted"
        );
        assert!(
            audit.destroyed.is_empty(),
            "a possibly scanning framebuffer must be retained"
        );
        assert!(backend.last_flip().is_none());
    }

    #[test]
    fn production_present_stage_classifies_post_commit_flip_and_plane_failures() {
        let flip = present_with_evidence(
            1,
            9,
            || Ok(()),
            || Err(BackendError::Io("DRM event read failed".to_string())),
            || Ok(Vec::new()),
        );
        assert!(matches!(flip, Err(BackendError::CommitUnknown(_))));

        let plane = present_with_evidence(
            1,
            9,
            || Ok(()),
            || {
                Ok(VblankStamp {
                    sequence: 7,
                    tv_sec: 1,
                    tv_usec: 2,
                    monotonic_time_ns: 1_000_002_000,
                })
            },
            || {
                Err(BackendError::Protocol(
                    "plane 35 properties unavailable".to_string(),
                ))
            },
        );
        assert!(matches!(plane, Err(BackendError::CommitUnknown(_))));
    }

    #[test]
    fn missing_plane_properties_are_not_reported_as_plane_state() {
        let info = DrmPlaneInfo {
            plane_id: 35,
            plane_type: PlaneType::Primary,
            props: HashMap::new(),
            formats: vec![FORMAT_XRGB8888],
        };
        assert!(plane_state_from_values(&info, &HashMap::new()).is_err());

        let mut values: HashMap<&str, u64> = HashMap::new();
        for name in [
            "CRTC_ID", "FB_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X", "CRTC_Y", "CRTC_W",
            "CRTC_H",
        ] {
            values.insert(name, 1);
        }
        let state = plane_state_from_values(&info, &values).expect("complete state");
        assert_eq!(state.plane_id, 35);
        assert_eq!(state.fb_id, 1);
        assert_eq!(state.crtc_id, 1);
        assert!(plane_state_from_values(
            &info,
            &values
                .iter()
                .filter(|(name, _)| **name != "FB_ID")
                .map(|(name, value)| (*name, *value))
                .collect()
        )
        .is_err());
    }

    #[test]
    fn unknown_output_and_present_errors_are_rejected() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let mut unknown = frame(PresentationPath::DirectScanout, Vec::new());
        unknown.output_id = 99;
        assert!(matches!(
            backend.submit(&unknown, &[]),
            BackendDecision::Rejected(Reason::Unavailable)
        ));

        let mut mock = MockKms::new();
        mock.fail_present = Some(BackendError::Unavailable("commit failed".to_string()));
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        assert!(matches!(
            backend.submit(&frame(PresentationPath::DirectScanout, Vec::new()), &[]),
            BackendDecision::Rejected(Reason::Unavailable)
        ));
    }

    #[test]
    fn write_and_stop_failures_are_reported() {
        let mut mock = MockKms::new();
        mock.fail_write = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        assert!(matches!(
            backend.submit(
                &frame(PresentationPath::FullSystemComposition, Vec::new()),
                &[file.as_fd()]
            ),
            BackendDecision::Rejected(Reason::Unsupported)
        ));

        let mut mock = MockKms::new();
        mock.fail_stop = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        assert!(backend.stop_scanout(1, 1).is_err());
    }

    fn mode(width: u16, height: u16, preferred: bool) -> DrmModeModeInfo {
        DrmModeModeInfo {
            clock: 0,
            hdisplay: width,
            hsync_start: 0,
            hsync_end: 0,
            htotal: 0,
            hskew: 0,
            vdisplay: height,
            vsync_start: 0,
            vsync_end: 0,
            vtotal: 0,
            vscan: 0,
            vrefresh: 60,
            flags: 0,
            mode_type: if preferred {
                DRM_MODE_TYPE_PREFERRED
            } else {
                0
            },
            name: [0; 32],
        }
    }

    #[test]
    fn kernel_plane_type_values_map_to_plane_kinds() {
        assert_eq!(plane_type_from_value(0), PlaneType::Overlay);
        assert_eq!(plane_type_from_value(1), PlaneType::Primary);
        assert_eq!(plane_type_from_value(2), PlaneType::Cursor);
        assert_eq!(plane_type_from_value(9), PlaneType::Overlay);
    }

    #[test]
    fn required_atomic_properties_exclude_only_optional_hints() {
        for required in ["ACTIVE", "MODE_ID", "FB_ID", "CRTC_ID", "SRC_W", "CRTC_H"] {
            assert!(atomic_property_required(required), "{required}");
        }
        assert!(!atomic_property_required("ZPOS"));
        assert!(!atomic_property_required("ALPHA"));
    }

    #[test]
    fn mode_choice_honors_configured_geometry_and_preferred_fallback() {
        let modes = [mode(800, 600, false), mode(1024, 768, true)];
        let config = OutputConfig::standard("test", 800, 600);
        assert_eq!(choose_mode(&modes, Some(&config)).unwrap().hdisplay, 800);
        let missing = OutputConfig::standard("test", 1920, 1080);
        assert!(choose_mode(&modes, Some(&missing)).is_none());
        assert_eq!(choose_mode(&modes, None).unwrap().hdisplay, 1024);
    }

    #[test]
    fn vblank_event_parsing_matches_only_the_requested_sequence() {
        let event = DrmEventVblank {
            event_type: DRM_EVENT_FLIP_COMPLETE,
            length: std::mem::size_of::<DrmEventVblank>() as u32,
            user_data: 9,
            tv_sec: 2,
            tv_usec: 3,
            sequence: 44,
            crtc_id: 20,
        };
        let mut bytes = vec![0u8; std::mem::size_of::<DrmEventVblank>() * 2];
        unsafe {
            std::ptr::write_unaligned(
                bytes.as_mut_ptr() as *mut DrmEventVblank,
                DrmEventVblank {
                    user_data: 5,
                    ..event
                },
            );
            std::ptr::write_unaligned(
                bytes
                    .as_mut_ptr()
                    .add(std::mem::size_of::<DrmEventVblank>())
                    as *mut DrmEventVblank,
                event,
            );
        }
        assert!(parse_vblank_events(&bytes, 1).is_none());
        let stamp = parse_vblank_events(&bytes, 9).expect("matching event");
        assert_eq!(stamp.sequence, 44);
        assert_eq!(stamp.monotonic_time_ns, 2_000_003_000);
        assert!(parse_vblank_events(&bytes[..8], 9).is_none());
    }

    #[test]
    fn dumb_and_write_failures_are_reported_without_presentation() {
        let mut mock = MockKms::new();
        mock.fail_dumb = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        assert!(matches!(
            backend.submit(
                &frame(PresentationPath::FullSystemComposition, Vec::new()),
                &[file.as_fd()]
            ),
            BackendDecision::Rejected(Reason::Unsupported)
        ));

        let mut mock = MockKms::new();
        mock.fail_write = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        assert!(matches!(
            backend.submit(
                &frame(PresentationPath::FullSystemComposition, Vec::new()),
                &[file.as_fd()]
            ),
            BackendDecision::Rejected(Reason::Unsupported)
        ));
    }

    #[test]
    fn multi_plane_composition_is_rejected_and_plane_write_failure_is_rejected() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let mut multi = frame(PresentationPath::FullSystemComposition, Vec::new());
        multi.descriptor.planes.push(seatloom_protocol::PlaneDesc {
            fd_slot: 0,
            offset: 0,
            stride: 64 * 4,
        });
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        assert!(matches!(
            backend.submit(&multi, &[file.as_fd()]),
            BackendDecision::Rejected(Reason::Unsupported)
        ));

        let mut mock = MockKms::new();
        mock.fail_write = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        let file = tempfile::tempfile().expect("temp file");
        file.set_len(64 * 4 * 48).expect("size");
        assert!(matches!(
            backend.submit(
                &frame(
                    PresentationPath::PlaneComposition,
                    vec![layer(1, TrustedLayerKind::SafetyBase)]
                ),
                &[file.as_fd()]
            ),
            BackendDecision::Rejected(Reason::Unsupported)
        ));
    }

    #[test]
    fn session_enable_and_disable_failures_are_reported() {
        let mut mock = MockKms::new();
        mock.fail_reopen = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        assert!(backend.set_session_enabled(true).is_ok());
        backend
            .set_session_enabled(false)
            .expect("disable before resume");
        assert!(backend.set_session_enabled(true).is_err());

        let mut mock = MockKms::new();
        mock.fail_stop = true;
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        assert!(backend.set_session_enabled(false).is_err());
        assert!(!backend.enabled);
    }

    #[test]
    fn scanout_stop_returns_kernel_state_evidence() {
        let mut backend = DrmKmsBackend::new(
            Box::new(MockKms::new()),
            Arc::new(crate::model::SystemClock),
        );
        let evidence = backend.stop_scanout(1, 2).expect("stop evidence");
        assert!(!evidence.crtc_active);
        assert_eq!(evidence.output_generation, 2);
        assert!(backend.last_scanout_stop().is_some());
    }
    fn atomic_test_props(missing: Option<&str>, with_optional: bool) -> HashMap<String, u32> {
        let mut map = HashMap::new();
        for (index, name) in [
            "ACTIVE", "MODE_ID", "FB_ID", "CRTC_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X",
            "CRTC_Y", "CRTC_W", "CRTC_H",
        ]
        .iter()
        .enumerate()
        {
            if Some(*name) != missing {
                map.insert((*name).to_string(), index as u32 + 100);
            }
        }
        if with_optional && Some("ZPOS") != missing {
            map.insert("ZPOS".to_string(), 200);
        }
        if with_optional && Some("ALPHA") != missing {
            map.insert("ALPHA".to_string(), 201);
        }
        map
    }

    fn atomic_test_output(overlays: usize, missing: Option<&str>) -> DrmOutput {
        let mut crtc = atomic_test_props(missing, false);
        crtc.retain(|name, _| matches!(name.as_str(), "ACTIVE" | "MODE_ID"));
        let mut connector = atomic_test_props(missing, false);
        connector.retain(|name, _| name == "CRTC_ID");
        DrmOutput {
            info: KmsOutput {
                output_id: 1,
                width: 64,
                height: 48,
                connector_id: 10,
                crtc_id: 20,
            },
            mode_blob: 5,
            crtc_props: crtc,
            connector_props: connector,
            primary: DrmPlaneInfo {
                plane_id: 35,
                plane_type: PlaneType::Primary,
                props: atomic_test_props(missing, true),
                formats: vec![FORMAT_XRGB8888, FORMAT_ARGB8888],
            },
            overlays: (0..overlays)
                .map(|index| DrmPlaneInfo {
                    plane_id: 40 + index as u32,
                    plane_type: PlaneType::Overlay,
                    props: atomic_test_props(missing, true),
                    formats: vec![FORMAT_ARGB8888],
                })
                .collect(),
        }
    }

    #[derive(Default)]
    struct MockAtomic {
        ops: Vec<(u32, u32, u64)>,
        commits: usize,
        sequence: Option<Option<u64>>,
        flags: Vec<u32>,
    }

    impl AtomicCommit for MockAtomic {
        fn add_property(&mut self, object: u32, property: u32, value: u64) -> c_int {
            self.ops.push((object, property, value));
            0
        }

        fn commit(&mut self, flags: u32, submission_sequence: Option<u64>) -> c_int {
            self.commits += 1;
            self.sequence = Some(submission_sequence);
            self.flags.push(flags);
            0
        }
    }

    fn primary_plane() -> PlaneRequest {
        PlaneRequest {
            plane_type: PlaneType::Primary,
            fb: FramebufferId(100),
            width: 64,
            height: 48,
            zpos: Some(0),
            alpha: None,
        }
    }

    fn plane_state(plane_id: u32, plane_type: PlaneType, crtc_id: u32, fb_id: u32) -> PlaneState {
        PlaneState {
            plane_id,
            plane_type,
            crtc_id,
            fb_id,
            src_x: 0,
            src_y: 0,
            src_w: 0,
            src_h: 0,
            crtc_x: 0,
            crtc_y: 0,
            crtc_w: 0,
            crtc_h: 0,
            zpos: None,
        }
    }

    #[test]
    fn flip_evidence_requires_submitted_planes_bound_to_the_active_crtc() {
        let output = atomic_test_output(0, None);
        let request = primary_plane();
        let bound = [plane_state(35, PlaneType::Primary, 20, 100)];
        assert!(submitted_planes_bound(
            &output,
            std::slice::from_ref(&request),
            &bound,
            true
        ));
        assert!(!submitted_planes_bound(
            &output,
            std::slice::from_ref(&request),
            &bound,
            false
        ));
        let zero = [plane_state(35, PlaneType::Primary, 0, 0)];
        assert!(!submitted_planes_bound(
            &output,
            std::slice::from_ref(&request),
            &zero,
            true
        ));
        let wrong_crtc = [plane_state(35, PlaneType::Primary, 21, 100)];
        assert!(!submitted_planes_bound(
            &output,
            std::slice::from_ref(&request),
            &wrong_crtc,
            true
        ));
        let wrong_fb = [plane_state(35, PlaneType::Primary, 20, 101)];
        assert!(!submitted_planes_bound(
            &output,
            std::slice::from_ref(&request),
            &wrong_fb,
            true
        ));
        assert!(!submitted_planes_bound(
            &output,
            std::slice::from_ref(&request),
            &[],
            true
        ));
    }

    #[test]
    fn flip_evidence_rejects_a_missing_or_misbound_overlay_plane() {
        let output = atomic_test_output(1, None);
        let primary = primary_plane();
        let overlay = PlaneRequest {
            plane_type: PlaneType::Overlay,
            fb: FramebufferId(200),
            width: 64,
            height: 48,
            zpos: Some(1),
            alpha: None,
        };
        let requests = [primary, overlay];
        let both_bound = [
            plane_state(35, PlaneType::Primary, 20, 100),
            plane_state(40, PlaneType::Overlay, 20, 200),
        ];
        assert!(submitted_planes_bound(
            &output,
            &requests,
            &both_bound,
            true
        ));
        let primary_only = [plane_state(35, PlaneType::Primary, 20, 100)];
        assert!(!submitted_planes_bound(
            &output,
            &requests,
            &primary_only,
            true
        ));
        let overlay_wrong_crtc = [
            plane_state(35, PlaneType::Primary, 20, 100),
            plane_state(40, PlaneType::Overlay, 21, 200),
        ];
        assert!(!submitted_planes_bound(
            &output,
            &requests,
            &overlay_wrong_crtc,
            true
        ));
        let overlay_wrong_fb = [
            plane_state(35, PlaneType::Primary, 20, 100),
            plane_state(40, PlaneType::Overlay, 20, 201),
        ];
        assert!(!submitted_planes_bound(
            &output,
            &requests,
            &overlay_wrong_fb,
            true
        ));
    }

    #[test]
    fn misbound_or_inactive_plane_states_are_rejected_by_the_present_check() {
        let output = atomic_test_output(0, None);
        let request = primary_plane();
        let bound = [plane_state(35, PlaneType::Primary, 20, 100)];
        let wrong_crtc = [plane_state(35, PlaneType::Primary, 21, 100)];
        for (states, active) in [(&bound, false), (&wrong_crtc, true)] {
            let error =
                require_flip_evidence(1, &output, std::slice::from_ref(&request), states, active)
                    .expect_err("evidence must be rejected");
            assert!(matches!(error, BackendError::Protocol(_)));
        }
        assert!(
            require_flip_evidence(1, &output, std::slice::from_ref(&request), &bound, true).is_ok()
        );
    }

    #[test]
    fn present_commit_rejects_missing_required_properties_before_commit() {
        let planes = vec![
            primary_plane(),
            PlaneRequest {
                plane_type: PlaneType::Overlay,
                fb: FramebufferId(200),
                width: 64,
                height: 48,
                zpos: Some(1),
                alpha: None,
            },
        ];
        let output = atomic_test_output(2, None);
        let mut atomic = MockAtomic::default();
        run_present_commit(&mut atomic, &output, &planes, 9).expect("complete output commits");
        assert_eq!(atomic.commits, 1);
        assert_eq!(atomic.sequence, Some(Some(9)));
        for missing in [
            "ACTIVE", "MODE_ID", "CRTC_ID", "FB_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X",
            "CRTC_Y", "CRTC_W", "CRTC_H",
        ] {
            let broken = atomic_test_output(2, Some(missing));
            let mut atomic = MockAtomic::default();
            assert!(
                run_present_commit(&mut atomic, &broken, &planes, 9).is_err(),
                "missing {missing} must block the present commit"
            );
            assert_eq!(
                atomic.commits, 0,
                "missing {missing} must not reach atomic_commit"
            );
        }
    }

    #[test]
    fn stop_commit_rejects_missing_properties_and_clears_every_plane() {
        for missing in ["ACTIVE", "MODE_ID", "CRTC_ID", "FB_ID"] {
            let broken = atomic_test_output(2, Some(missing));
            let mut atomic = MockAtomic::default();
            assert!(run_stop_commit(&mut atomic, &broken).is_err());
            assert_eq!(atomic.commits, 0);
        }
        let output = atomic_test_output(2, None);
        let mut atomic = MockAtomic::default();
        run_stop_commit(&mut atomic, &output).expect("stop commit");
        assert_eq!(atomic.commits, 1);
        assert_eq!(atomic.sequence, Some(None));
        for info in std::iter::once(&output.primary).chain(output.overlays.iter()) {
            assert!(atomic
                .ops
                .contains(&(info.plane_id, info.props["FB_ID"], 0)));
            assert!(atomic
                .ops
                .contains(&(info.plane_id, info.props["CRTC_ID"], 0)));
        }
    }

    #[test]
    fn present_commit_clears_unused_overlay_planes() {
        let output = atomic_test_output(2, None);
        let mut atomic = MockAtomic::default();
        run_present_commit(&mut atomic, &output, &[primary_plane()], 9).expect("present commit");
        assert_eq!(atomic.commits, 1);
        for info in &output.overlays {
            assert!(atomic
                .ops
                .contains(&(info.plane_id, info.props["FB_ID"], 0)));
            assert!(atomic
                .ops
                .contains(&(info.plane_id, info.props["CRTC_ID"], 0)));
        }
    }

    #[test]
    fn overlay_format_selection_requires_alpha_for_transparent_layers() {
        assert_eq!(
            overlay_format(&[FORMAT_XRGB8888], false),
            Ok(FORMAT_XRGB8888)
        );
        assert!(overlay_format(&[FORMAT_XRGB8888], true).is_err());
        assert_eq!(
            overlay_format(&[FORMAT_ARGB8888], true),
            Ok(FORMAT_ARGB8888)
        );
        assert_eq!(
            overlay_format(&[FORMAT_ARGB8888, FORMAT_XRGB8888], false),
            Ok(FORMAT_ARGB8888)
        );
        assert!(overlay_format(&[], false).is_err());
    }

    #[test]
    fn probe_capability_requires_a_usable_overlay_plane() {
        assert!(!plane_composition_capability(None));
        let no_overlay = atomic_test_output(0, None);
        assert!(!plane_composition_capability(Some(&no_overlay)));
        let with_overlay = atomic_test_output(2, None);
        assert!(plane_composition_capability(Some(&with_overlay)));
    }

    struct FakeTargetHost {
        xrgb: bool,
        allocate: bool,
        scanout: bool,
        destroyed: Vec<FramebufferId>,
    }

    impl FakeTargetHost {
        fn new(xrgb: bool, allocate: bool, scanout: bool) -> Self {
            FakeTargetHost {
                xrgb,
                allocate,
                scanout,
                destroyed: Vec::new(),
            }
        }
    }

    impl CompositionTargetHost for FakeTargetHost {
        fn primary_accepts_xrgb(&self, _output_id: u64) -> bool {
            self.xrgb
        }

        fn allocate_composition_target(
            &mut self,
            _output_id: u64,
            _width: u32,
            _height: u32,
        ) -> Result<FramebufferId, BackendError> {
            if self.allocate {
                Ok(FramebufferId(77))
            } else {
                Err(BackendError::Unsupported(
                    "dumb target unavailable".to_string(),
                ))
            }
        }

        fn test_composition_target(
            &mut self,
            _output_id: u64,
            _target: FramebufferId,
            _width: u32,
            _height: u32,
        ) -> Result<(), BackendError> {
            if self.scanout {
                Ok(())
            } else {
                Err(BackendError::Unavailable(
                    "target cannot scan out".to_string(),
                ))
            }
        }

        fn destroy_composition_target(&mut self, target: FramebufferId) {
            self.destroyed.push(target);
        }
    }

    #[test]
    fn composition_target_verification_requires_usable_dumb_scanout_target() {
        let mut no_target = FakeTargetHost::new(true, false, true);
        assert!(!verify_composition_target(&mut no_target, 1, 64, 48));
        assert!(no_target.destroyed.is_empty());

        let mut no_scanout = FakeTargetHost::new(true, true, false);
        assert!(!verify_composition_target(&mut no_scanout, 1, 64, 48));
        assert_eq!(no_scanout.destroyed, vec![FramebufferId(77)]);

        let mut usable = FakeTargetHost::new(true, true, true);
        assert!(verify_composition_target(&mut usable, 1, 64, 48));
        assert_eq!(usable.destroyed, vec![FramebufferId(77)]);

        let mut no_xrgb = FakeTargetHost::new(false, true, true);
        assert!(!verify_composition_target(&mut no_xrgb, 1, 64, 48));
        assert!(no_xrgb.destroyed.is_empty());
    }

    #[test]
    fn composition_target_test_uses_test_only_primary_scan_plan() {
        let output = atomic_test_output(0, None);
        let mut atomic = MockAtomic::default();
        run_composition_target_test(&mut atomic, &output, FramebufferId(100), 64, 48)
            .expect("target test commit");
        assert_eq!(atomic.commits, 1);
        assert_eq!(atomic.sequence, Some(None));
        assert!(atomic
            .flags
            .iter()
            .all(|flags| flags & DRM_MODE_ATOMIC_TEST_ONLY != 0));
        assert!(atomic
            .ops
            .iter()
            .any(|(object, _, value)| *object == 35 && *value == 100));
    }

    #[test]
    fn drm_backend_exposes_reopened_probe_paths() {
        let mut mock = MockKms::new();
        let initial = ProbedPaths {
            plane_composition: true,
            full_system_composition: true,
        };
        let reopened = ProbedPaths {
            plane_composition: true,
            full_system_composition: false,
        };
        mock.probed = Some(initial);
        mock.probed_after_reopen = Some(reopened);
        let mut backend = DrmKmsBackend::new(Box::new(mock), Arc::new(crate::model::SystemClock));
        assert_eq!(backend.probed_paths(1), Some(initial));
        backend.set_session_enabled(false).expect("disable");
        backend.set_session_enabled(true).expect("enable");
        assert_eq!(backend.probed_paths(1), Some(reopened));
    }

    #[test]
    fn scanout_probe_never_treats_unreadable_objects_as_stopped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let regular = dir.path().join("card0");
        std::fs::write(&regular, b"not a device").expect("regular file");
        assert!(
            probe_scanout_state(&regular).is_err(),
            "a regular file is not a DRM card"
        );
        assert!(
            probe_scanout_state(Path::new("/dev/null")).is_err(),
            "a character device without DRM resources must fail, never report stopped"
        );
        let stopped = ScanoutObservation {
            card_rdev: 1,
            crtc_ids: vec![1],
            active_crtcs: Vec::new(),
            plane_ids: vec![2],
            bound_planes: Vec::new(),
            connected_connectors: 1,
            bound_connectors: Vec::new(),
        };
        assert!(stopped.is_stopped());
        let mut active = stopped.clone();
        active.active_crtcs.push(1);
        assert!(!active.is_stopped());
        let mut bound = stopped.clone();
        bound.bound_planes.push(2);
        assert!(!bound.is_stopped());
        let mut connector = stopped;
        connector.bound_connectors.push(3);
        assert!(!connector.is_stopped());
    }

    struct FakeScanoutProbe {
        resources: Result<(Vec<u32>, Vec<u32>), ()>,
        active_crtc: Result<bool, ()>,
        connector: Result<(bool, u64), ()>,
        planes: Result<Vec<u32>, ()>,
        bound_plane: Result<bool, ()>,
    }

    impl FakeScanoutProbe {
        fn clean() -> Self {
            Self {
                resources: Ok((vec![40], vec![30])),
                active_crtc: Ok(false),
                connector: Ok((true, 0)),
                planes: Ok(vec![35]),
                bound_plane: Ok(false),
            }
        }
    }

    impl ScanoutProbe for FakeScanoutProbe {
        fn resources(&self, _fd: c_int) -> Result<(Vec<u32>, Vec<u32>), BackendError> {
            self.resources
                .clone()
                .map_err(|_| BackendError::Protocol("resources failed".to_string()))
        }

        fn crtc_active(&self, _fd: c_int, _crtc_id: u32) -> Result<bool, BackendError> {
            self.active_crtc
                .map_err(|_| BackendError::Protocol("CRTC ACTIVE missing".to_string()))
        }

        fn connector_state(
            &self,
            _fd: c_int,
            _connector_id: u32,
        ) -> Result<(bool, u64), BackendError> {
            self.connector
                .map_err(|_| BackendError::Protocol("connector CRTC_ID missing".to_string()))
        }

        fn planes(&self, _fd: c_int) -> Result<Vec<u32>, BackendError> {
            self.planes
                .clone()
                .map_err(|_| BackendError::Protocol("plane enumeration failed".to_string()))
        }

        fn plane_bound(&self, _fd: c_int, _plane_id: u32) -> Result<bool, BackendError> {
            self.bound_plane
                .map_err(|_| BackendError::Protocol("plane state missing".to_string()))
        }
    }

    #[test]
    fn scanout_probe_distinguishes_complete_stopped_readback_from_failures() {
        let clean = probe_scanout_observation_on_fd(0, 1234, &FakeScanoutProbe::clean())
            .expect("clean readback");
        assert!(clean.is_stopped());
        assert_eq!(clean.card_rdev, 1234);
        assert_eq!(clean.crtc_ids, vec![40]);
        assert_eq!(clean.plane_ids, vec![35]);
        assert_eq!(clean.connected_connectors, 1);

        let mut failed = FakeScanoutProbe::clean();
        failed.resources = Err(());
        assert!(probe_scanout_observation_on_fd(0, 1234, &failed).is_err());

        let mut failed = FakeScanoutProbe::clean();
        failed.active_crtc = Err(());
        assert!(probe_scanout_observation_on_fd(0, 1234, &failed).is_err());

        let mut failed = FakeScanoutProbe::clean();
        failed.connector = Err(());
        assert!(probe_scanout_observation_on_fd(0, 1234, &failed).is_err());

        let mut failed = FakeScanoutProbe::clean();
        failed.planes = Err(());
        assert!(probe_scanout_observation_on_fd(0, 1234, &failed).is_err());

        let mut bound = FakeScanoutProbe::clean();
        bound.bound_plane = Ok(true);
        assert!(!probe_scanout_observation_on_fd(0, 1234, &bound)
            .expect("bound plane readback")
            .is_stopped());

        let mut active = FakeScanoutProbe::clean();
        active.active_crtc = Ok(true);
        assert!(!probe_scanout_observation_on_fd(0, 1234, &active)
            .expect("active CRTC readback")
            .is_stopped());

        let mut bound = FakeScanoutProbe::clean();
        bound.connector = Ok((true, 40));
        assert!(!probe_scanout_observation_on_fd(0, 1234, &bound)
            .expect("bound connector readback")
            .is_stopped());
    }
}
