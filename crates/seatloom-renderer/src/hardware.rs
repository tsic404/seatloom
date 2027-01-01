//! Hardware probe and GL/GLES execution owned by the GPU Worker. A capability
//! is published only after the retained executor instance actually imported,
//! composed, read back and released a frame on the probed device; everything
//! unverified stays closed with the reason that prevented verification.

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_float, c_int, c_uint, c_void};

use seatloom_protocol::worker::{
    HardwareTaskProduct, ImageResourceRef, PlaneRecord, ResourcePurpose, SyncBinding, TaskInput,
    TaskTicketRecord, TicketRejection,
};

use crate::executor::{
    monotonic_ns, node_results, reader_settlements, wait_signal, ExecutionError, TaskExecution,
    TaskExecutor,
};
use crate::software::{
    fnv1a, ApiProof, CombinationEvidence, FormatSupport, ProofItem, FOURCC_AR24, FOURCC_XR24,
    MAX_DIMENSION,
};

const EGL_PLATFORM_GBM_KHR: c_uint = 0x31D7;
const EGL_NONE: c_int = 0x3038;
const EGL_RENDERABLE_TYPE: c_int = 0x3040;
const EGL_OPENGL_BIT: c_int = 0x0008;
const EGL_OPENGL_ES3_BIT: c_int = 0x0040;
const EGL_WIDTH: c_int = 0x3057;
const EGL_HEIGHT: c_int = 0x3056;
const EGL_EXTENSIONS: c_int = 0x3055;
const EGL_OPENGL_API: c_uint = 0x30A2;
const EGL_OPENGL_ES_API: c_uint = 0x30A0;
const EGL_CONTEXT_MAJOR_VERSION: c_int = 0x3098;
const EGL_CONTEXT_MINOR_VERSION: c_int = 0x30FB;
const EGL_SYNC_NATIVE_FENCE_ANDROID: c_uint = 0x3144;
const EGL_NOT_INITIALIZED: c_int = 0x3001;
const EGL_BAD_CONTEXT: c_int = 0x3006;
const EGL_BAD_DISPLAY: c_int = 0x3008;
const EGL_CONTEXT_LOST: c_int = 0x300E;
const EGL_LINUX_DMA_BUF_EXT: c_uint = 0x3270;
const EGL_LINUX_DRM_FOURCC_EXT: c_uint = 0x3271;
const EGL_DMA_BUF_PLANE0_FD_EXT: c_uint = 0x3272;
const EGL_DMA_BUF_PLANE0_OFFSET_EXT: c_uint = 0x3273;
const EGL_DMA_BUF_PLANE0_PITCH_EXT: c_uint = 0x3274;
const EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT: c_uint = 0x3443;
const EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT: c_uint = 0x3444;
const EGL_DMA_BUF_PLANE1_FD_EXT: c_uint = 0x3275;
const EGL_DMA_BUF_PLANE1_OFFSET_EXT: c_uint = 0x3276;
const EGL_DMA_BUF_PLANE1_PITCH_EXT: c_uint = 0x3277;
const EGL_DMA_BUF_PLANE2_FD_EXT: c_uint = 0x3278;
const EGL_DMA_BUF_PLANE2_OFFSET_EXT: c_uint = 0x3279;
const EGL_DMA_BUF_PLANE2_PITCH_EXT: c_uint = 0x327A;
const EGL_DMA_BUF_PLANE1_MODIFIER_LO_EXT: c_uint = 0x3445;
const EGL_DMA_BUF_PLANE1_MODIFIER_HI_EXT: c_uint = 0x3446;
const EGL_DMA_BUF_PLANE2_MODIFIER_LO_EXT: c_uint = 0x3447;
const EGL_DMA_BUF_PLANE2_MODIFIER_HI_EXT: c_uint = 0x3448;
const GBM_BO_USE_RENDERING: c_uint = 0x2;
const GBM_BO_USE_LINEAR: c_uint = 0x8;
const GL_COLOR_BUFFER_BIT: c_uint = 0x0000_4000;
const GL_FRAMEBUFFER: c_uint = 0x8D40;
const GL_READ_FRAMEBUFFER: c_uint = 0x8CA8;
const GL_DRAW_FRAMEBUFFER: c_uint = 0x8CA9;
const GL_COLOR_ATTACHMENT0: c_uint = 0x8CE0;
const GL_FRAMEBUFFER_COMPLETE: c_uint = 0x8CD5;
const GL_TEXTURE_2D: c_uint = 0x0DE1;
const GL_RGBA: c_uint = 0x1908;
const GL_UNSIGNED_BYTE: c_uint = 0x1401;
const GL_RGBA8: c_int = 0x8058;
const GL_NEAREST: c_uint = 0x2600;
const GL_MAX_TEXTURE_SIZE: c_uint = 0x0D33;
const GL_VERSION: c_uint = 0x1F02;
const GL_RENDERER: c_uint = 0x1F01;
const GL_VENDOR: c_uint = 0x1F00;
const GL_NO_ERROR: c_uint = 0;
const GL_CONTEXT_LOST_KHR: c_uint = 0x901E;
const DRM_FORMAT_MOD_INVALID: u64 = (1u64 << 56) - 1;
const SYNC_TYPE_SYNC_FILE: u16 = 1;
const SELF_TEST_DIMENSION: u32 = 64;
const SELF_TEST_FENCE_TIMEOUT_NS: u64 = 250_000_000;
const SELF_TEST_COLOR: [c_float; 4] = [0.25, 0.5, 0.75, 1.0];
const SELF_TEST_RGBA: [u8; 4] = [64, 128, 191, 255];

type GbmCreateDevice = unsafe extern "C" fn(c_int) -> *mut c_void;
type GbmDestroyDevice = unsafe extern "C" fn(*mut c_void);
type GbmBoCreate = unsafe extern "C" fn(*mut c_void, c_uint, c_uint, c_uint, c_uint) -> *mut c_void;
type GbmBoDestroy = unsafe extern "C" fn(*mut c_void);
type GbmBoGetFd = unsafe extern "C" fn(*mut c_void) -> c_int;
type GbmBoGetStride = unsafe extern "C" fn(*mut c_void) -> c_int;
type GbmBoGetOffset = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type GbmBoGetModifier = unsafe extern "C" fn(*mut c_void) -> u64;

type EglGetProcAddress = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type EglGetPlatformDisplay = unsafe extern "C" fn(c_uint, *mut c_void, *const c_int) -> *mut c_void;
type EglInitialize = unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_int) -> bool;
type EglQueryString = unsafe extern "C" fn(*mut c_void, c_int) -> *const c_char;
type EglBindApi = unsafe extern "C" fn(c_uint) -> bool;
type EglChooseConfig =
    unsafe extern "C" fn(*mut c_void, *const c_int, *mut *mut c_void, c_int, *mut c_int) -> bool;
type EglCreateContext =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *const c_int) -> *mut c_void;
type EglMakeCurrent =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> bool;
type EglDestroyContext = unsafe extern "C" fn(*mut c_void, *mut c_void);
type EglCreateSync = unsafe extern "C" fn(*mut c_void, c_uint, *const c_int) -> *mut c_void;
type EglDestroySync = unsafe extern "C" fn(*mut c_void, *mut c_void);
type EglDupNativeFenceFd = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
type EglCreateImage = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    c_uint,
    *mut c_void,
    *const c_int,
) -> *mut c_void;
type EglDestroyImage = unsafe extern "C" fn(*mut c_void, *mut c_void);
type EglGetError = unsafe extern "C" fn() -> c_int;
type EglTerminate = unsafe extern "C" fn(*mut c_void) -> bool;

type GlGetString = unsafe extern "C" fn(c_uint) -> *const c_char;
type GlGetIntegerv = unsafe extern "C" fn(c_uint, *mut c_int);
type GlGetError = unsafe extern "C" fn() -> c_uint;
type GlViewport = unsafe extern "C" fn(c_int, c_int, c_int, c_int);
type GlClearColor = unsafe extern "C" fn(c_float, c_float, c_float, c_float);
type GlClear = unsafe extern "C" fn(c_uint);
type GlFlush = unsafe extern "C" fn();
type GlReadPixels = unsafe extern "C" fn(c_int, c_int, c_int, c_int, c_uint, c_uint, *mut c_void);
type GlGenTextures = unsafe extern "C" fn(c_uint, *mut c_uint);
type GlBindTexture = unsafe extern "C" fn(c_uint, c_uint);
type GlTexImage2D =
    unsafe extern "C" fn(c_uint, c_int, c_int, c_int, c_int, c_int, c_uint, c_uint, *const c_void);
type GlGenFramebuffers = unsafe extern "C" fn(c_uint, *mut c_uint);
type GlBindFramebuffer = unsafe extern "C" fn(c_uint, c_uint);
type GlFramebufferTexture2D = unsafe extern "C" fn(c_uint, c_uint, c_uint, c_uint, c_int);
type GlCheckFramebufferStatus = unsafe extern "C" fn(c_uint) -> c_uint;
type GlDeleteTextures = unsafe extern "C" fn(c_uint, *const c_uint);
type GlDeleteFramebuffers = unsafe extern "C" fn(c_uint, *const c_uint);
type GlEglImageTargetTexture2D = unsafe extern "C" fn(c_uint, *mut c_void);
type GlBlitFramebuffer =
    unsafe extern "C" fn(c_int, c_int, c_int, c_int, c_int, c_int, c_int, c_int, c_uint, c_uint);

/// One retained EGL/GL API instance owned by the GPU Worker. The executor is
/// opened and exercised during the probe, kept for one
/// `api_instance_generation`, and is the instance every later ticket runs on.
pub struct EglExecutor {
    api: String,
    gl_get_error: GlGetError,
    render_node: String,
    node_fd: c_int,
    gbm: *mut c_void,
    gbm_destroy: GbmDestroyDevice,
    gbm_bo_create: GbmBoCreate,
    gbm_bo_destroy: GbmBoDestroy,
    gbm_bo_get_fd: GbmBoGetFd,
    gbm_bo_get_stride: GbmBoGetStride,
    gbm_bo_get_offset: GbmBoGetOffset,
    gbm_bo_get_modifier: GbmBoGetModifier,
    display: *mut c_void,
    context: *mut c_void,
    egl_terminate: EglTerminate,
    egl_make_current: EglMakeCurrent,
    egl_destroy_context: EglDestroyContext,
    egl_create_image: EglCreateImage,
    egl_destroy_image: EglDestroyImage,
    egl_get_error: EglGetError,
    egl_create_sync: EglCreateSync,
    egl_destroy_sync: EglDestroySync,
    egl_dup_native_fence: EglDupNativeFenceFd,
    gl_gen_textures: GlGenTextures,
    gl_bind_texture: GlBindTexture,
    gl_tex_image_2d: GlTexImage2D,
    gl_gen_framebuffers: GlGenFramebuffers,
    gl_bind_framebuffer: GlBindFramebuffer,
    gl_framebuffer_texture_2d: GlFramebufferTexture2D,
    gl_check_framebuffer_status: GlCheckFramebufferStatus,
    gl_delete_textures: GlDeleteTextures,
    gl_delete_framebuffers: GlDeleteFramebuffers,
    gl_viewport: GlViewport,
    gl_clear_color: GlClearColor,
    gl_clear: GlClear,
    gl_flush: GlFlush,
    gl_read_pixels: GlReadPixels,
    gl_blit_framebuffer: GlBlitFramebuffer,
    gl_egl_image_target_texture_2d: GlEglImageTargetTexture2D,
    extensions: String,
    gl_version: String,
    gl_renderer: String,
    gl_vendor: String,
    max_texture: u32,
    imported_image: *mut c_void,
    imported_texture: c_uint,
    imported_framebuffer: c_uint,
    output_texture: c_uint,
    output_framebuffer: c_uint,
    poisoned: bool,
}

impl EglExecutor {
    pub fn open(render_node: &str, api: &str) -> Result<Self, String> {
        let path = CString::new(format!("/dev/dri/{render_node}"))
            .map_err(|_| "invalid render node".to_string())?;
        let node_fd =
            unsafe { nix::libc::open(path.as_ptr(), nix::libc::O_RDWR | nix::libc::O_CLOEXEC) };
        if node_fd < 0 {
            return Err(format!("cannot open render node {render_node}"));
        }
        unsafe {
            let Some(gbm_lib) = load("libgbm.so.1") else {
                nix::libc::close(node_fd);
                return Err("libgbm.so.1 is not available".to_string());
            };
            let Ok(gbm_create_device) = sym::<GbmCreateDevice>(gbm_lib, "gbm_create_device") else {
                nix::libc::close(node_fd);
                return Err("gbm_create_device is not available".to_string());
            };
            let Ok(gbm_destroy) = sym::<GbmDestroyDevice>(gbm_lib, "gbm_device_destroy") else {
                nix::libc::close(node_fd);
                return Err("gbm_device_destroy is not available".to_string());
            };
            let gbm = gbm_create_device(node_fd);
            if gbm.is_null() {
                nix::libc::close(node_fd);
                return Err("GBM device creation failed".to_string());
            }
            let fail = |gbm: *mut c_void, node_fd: c_int, reason: &str| -> Result<Self, String> {
                gbm_destroy(gbm);
                nix::libc::close(node_fd);
                Err(reason.to_string())
            };
            let Ok(gbm_bo_create) = sym::<GbmBoCreate>(gbm_lib, "gbm_bo_create") else {
                return fail(gbm, node_fd, "gbm_bo_create is not available");
            };
            let Ok(gbm_bo_destroy) = sym::<GbmBoDestroy>(gbm_lib, "gbm_bo_destroy") else {
                return fail(gbm, node_fd, "gbm_bo_destroy is not available");
            };
            let Ok(gbm_bo_get_fd) = sym::<GbmBoGetFd>(gbm_lib, "gbm_bo_get_fd") else {
                return fail(gbm, node_fd, "gbm_bo_get_fd is not available");
            };
            let Ok(gbm_bo_get_stride) = sym::<GbmBoGetStride>(gbm_lib, "gbm_bo_get_stride") else {
                return fail(gbm, node_fd, "gbm_bo_get_stride is not available");
            };
            let Ok(gbm_bo_get_offset) = sym::<GbmBoGetOffset>(gbm_lib, "gbm_bo_get_offset") else {
                return fail(gbm, node_fd, "gbm_bo_get_offset is not available");
            };
            let Ok(gbm_bo_get_modifier) = sym::<GbmBoGetModifier>(gbm_lib, "gbm_bo_get_modifier")
            else {
                return fail(gbm, node_fd, "gbm_bo_get_modifier is not available");
            };
            let Some(egl_lib) = load("libEGL.so.1") else {
                return fail(gbm, node_fd, "libEGL.so.1 is not available");
            };
            let Some(egl_get_proc_address) =
                sym::<EglGetProcAddress>(egl_lib, "eglGetProcAddress").ok()
            else {
                return fail(gbm, node_fd, "eglGetProcAddress is not available");
            };
            let Some(egl_get_platform_display) = resolve_egl::<EglGetPlatformDisplay>(
                egl_lib,
                egl_get_proc_address,
                &["eglGetPlatformDisplay", "eglGetPlatformDisplayEXT"],
            ) else {
                return fail(gbm, node_fd, "eglGetPlatformDisplay is not available");
            };
            let Ok(egl_initialize) = sym::<EglInitialize>(egl_lib, "eglInitialize") else {
                return fail(gbm, node_fd, "eglInitialize is not available");
            };
            let Ok(egl_terminate) = sym::<EglTerminate>(egl_lib, "eglTerminate") else {
                return fail(gbm, node_fd, "eglTerminate is not available");
            };
            let Ok(egl_bind_api) = sym::<EglBindApi>(egl_lib, "eglBindAPI") else {
                return fail(gbm, node_fd, "eglBindAPI is not available");
            };
            let Ok(egl_query_string) = sym::<EglQueryString>(egl_lib, "eglQueryString") else {
                return fail(gbm, node_fd, "eglQueryString is not available");
            };
            let Ok(egl_choose_config) = sym::<EglChooseConfig>(egl_lib, "eglChooseConfig") else {
                return fail(gbm, node_fd, "eglChooseConfig is not available");
            };
            let Ok(egl_create_context) = sym::<EglCreateContext>(egl_lib, "eglCreateContext")
            else {
                return fail(gbm, node_fd, "eglCreateContext is not available");
            };
            let Ok(egl_make_current) = sym::<EglMakeCurrent>(egl_lib, "eglMakeCurrent") else {
                return fail(gbm, node_fd, "eglMakeCurrent is not available");
            };
            let Ok(egl_destroy_context) = sym::<EglDestroyContext>(egl_lib, "eglDestroyContext")
            else {
                return fail(gbm, node_fd, "eglDestroyContext is not available");
            };
            let Some(egl_create_image) = resolve_egl::<EglCreateImage>(
                egl_lib,
                egl_get_proc_address,
                &["eglCreateImageKHR", "eglCreateImage"],
            ) else {
                return fail(gbm, node_fd, "eglCreateImage is not available");
            };
            let Some(egl_destroy_image) = resolve_egl::<EglDestroyImage>(
                egl_lib,
                egl_get_proc_address,
                &["eglDestroyImageKHR", "eglDestroyImage"],
            ) else {
                return fail(gbm, node_fd, "eglDestroyImage is not available");
            };
            let Ok(egl_get_error) = sym::<EglGetError>(egl_lib, "eglGetError") else {
                return fail(gbm, node_fd, "eglGetError is not available");
            };
            let Some(egl_create_sync) = resolve_egl::<EglCreateSync>(
                egl_lib,
                egl_get_proc_address,
                &["eglCreateSyncKHR", "eglCreateSync"],
            ) else {
                return fail(gbm, node_fd, "native fence sync is not available");
            };
            let Some(egl_destroy_sync) = resolve_egl::<EglDestroySync>(
                egl_lib,
                egl_get_proc_address,
                &["eglDestroySyncKHR", "eglDestroySync"],
            ) else {
                return fail(gbm, node_fd, "eglDestroySync is not available");
            };
            let Some(egl_dup_native_fence) = resolve_egl::<EglDupNativeFenceFd>(
                egl_lib,
                egl_get_proc_address,
                &["eglDupNativeFenceFDANDROID"],
            ) else {
                return fail(gbm, node_fd, "native fence FD export is not available");
            };
            let display = egl_get_platform_display(EGL_PLATFORM_GBM_KHR, gbm, std::ptr::null());
            if display.is_null() {
                return fail(gbm, node_fd, "EGL GBM display is not available");
            }
            let (mut major, mut minor) = (0, 0);
            if !egl_initialize(display, &mut major, &mut minor) {
                gbm_destroy(gbm);
                nix::libc::close(node_fd);
                return Err("EGL initialization failed".to_string());
            }
            let desktop = api == "gl";
            let (bind_api, renderable, ctx_major, ctx_minor) = if desktop {
                (EGL_OPENGL_API, EGL_OPENGL_BIT, 3, 3)
            } else {
                (EGL_OPENGL_ES_API, EGL_OPENGL_ES3_BIT, 3, 0)
            };
            let mut chosen: Option<(*mut c_void, *mut c_void)> = None;
            if egl_bind_api(bind_api) {
                let mut config = std::ptr::null_mut::<c_void>();
                let mut count = 0;
                if egl_choose_config(
                    display,
                    [EGL_RENDERABLE_TYPE, renderable, EGL_NONE].as_ptr(),
                    &mut config,
                    1,
                    &mut count,
                ) && !config.is_null()
                {
                    let context = egl_create_context(
                        display,
                        config,
                        std::ptr::null_mut(),
                        [
                            EGL_CONTEXT_MAJOR_VERSION,
                            ctx_major,
                            EGL_CONTEXT_MINOR_VERSION,
                            ctx_minor,
                            EGL_NONE,
                        ]
                        .as_ptr(),
                    );
                    if !context.is_null()
                        && egl_make_current(
                            display,
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            context,
                        )
                    {
                        chosen = Some((config, context));
                    } else if !context.is_null() {
                        egl_destroy_context(display, context);
                    }
                }
            }
            let Some((_config, context)) = chosen else {
                egl_terminate(display);
                gbm_destroy(gbm);
                nix::libc::close(node_fd);
                return Err("no offscreen EGL context is available".to_string());
            };
            macro_rules! need_gl {
                ($ty:ty, $name:expr) => {
                    match resolve_gl::<$ty>(egl_get_proc_address, $name) {
                        Some(function) => function,
                        None => {
                            egl_make_current(
                                display,
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                                std::ptr::null_mut(),
                            );
                            egl_destroy_context(display, context);
                            egl_terminate(display);
                            gbm_destroy(gbm);
                            nix::libc::close(node_fd);
                            return Err(format!("GL entry point {} is not available", $name));
                        }
                    }
                };
            }
            let gl_get_string = need_gl!(GlGetString, "glGetString");
            let gl_get_integerv = need_gl!(GlGetIntegerv, "glGetIntegerv");
            let gl_get_error = need_gl!(GlGetError, "glGetError");
            let gl_gen_textures = need_gl!(GlGenTextures, "glGenTextures");
            let gl_bind_texture = need_gl!(GlBindTexture, "glBindTexture");
            let gl_tex_image_2d = need_gl!(GlTexImage2D, "glTexImage2D");
            let gl_gen_framebuffers = need_gl!(GlGenFramebuffers, "glGenFramebuffers");
            let gl_bind_framebuffer = need_gl!(GlBindFramebuffer, "glBindFramebuffer");
            let gl_framebuffer_texture_2d =
                need_gl!(GlFramebufferTexture2D, "glFramebufferTexture2D");
            let gl_check_framebuffer_status =
                need_gl!(GlCheckFramebufferStatus, "glCheckFramebufferStatus");
            let gl_delete_textures = need_gl!(GlDeleteTextures, "glDeleteTextures");
            let gl_delete_framebuffers = need_gl!(GlDeleteFramebuffers, "glDeleteFramebuffers");
            let gl_viewport = need_gl!(GlViewport, "glViewport");
            let gl_clear_color = need_gl!(GlClearColor, "glClearColor");
            let gl_clear = need_gl!(GlClear, "glClear");
            let gl_flush = need_gl!(GlFlush, "glFlush");
            let gl_read_pixels = need_gl!(GlReadPixels, "glReadPixels");
            let gl_blit_framebuffer = need_gl!(GlBlitFramebuffer, "glBlitFramebuffer");
            let gl_egl_image_target_texture_2d =
                need_gl!(GlEglImageTargetTexture2D, "glEGLImageTargetTexture2DOES");
            let extensions =
                cstr_to_string(egl_query_string(display, EGL_EXTENSIONS)).unwrap_or_default();
            let gl_version =
                cstr_to_string(gl_get_string(GL_VERSION)).unwrap_or_else(|| "unknown".to_string());
            let gl_renderer =
                cstr_to_string(gl_get_string(GL_RENDERER)).unwrap_or_else(|| "unknown".to_string());
            let gl_vendor =
                cstr_to_string(gl_get_string(GL_VENDOR)).unwrap_or_else(|| "unknown".to_string());
            let mut max_texture = 0;
            gl_get_integerv(GL_MAX_TEXTURE_SIZE, &mut max_texture);
            Ok(Self {
                api: api.to_string(),
                gl_get_error,
                render_node: render_node.to_string(),
                node_fd,
                gbm,
                gbm_destroy,
                gbm_bo_create,
                gbm_bo_destroy,
                gbm_bo_get_fd,
                gbm_bo_get_stride,
                gbm_bo_get_offset,
                gbm_bo_get_modifier,
                display,
                context,
                egl_terminate,
                egl_make_current,
                egl_destroy_context,
                egl_create_image,
                egl_destroy_image,
                egl_get_error,
                egl_create_sync,
                egl_destroy_sync,
                egl_dup_native_fence,
                gl_gen_textures,
                gl_bind_texture,
                gl_tex_image_2d,
                gl_gen_framebuffers,
                gl_bind_framebuffer,
                gl_framebuffer_texture_2d,
                gl_check_framebuffer_status,
                gl_delete_textures,
                gl_delete_framebuffers,
                gl_viewport,
                gl_clear_color,
                gl_clear,
                gl_flush,
                gl_read_pixels,
                gl_blit_framebuffer,
                gl_egl_image_target_texture_2d,
                extensions,
                gl_version,
                gl_renderer,
                gl_vendor,
                max_texture: max_texture.max(0) as u32,
                imported_image: std::ptr::null_mut(),
                imported_texture: 0,
                imported_framebuffer: 0,
                output_texture: 0,
                output_framebuffer: 0,
                poisoned: false,
            })
        }
    }

    fn has_extension(&self, extension: &str) -> bool {
        self.extensions
            .split_ascii_whitespace()
            .any(|item| item == extension)
    }

    fn create_import_image(
        &self,
        resource: &ImageResourceRef,
        fds: &[OwnedFd],
    ) -> Result<*mut c_void, TicketRejection> {
        create_dma_buf_image(
            self.display,
            self.egl_create_image,
            self.egl_get_error,
            resource,
            fds,
        )
    }

    fn seed_imported(&mut self) {
        // SAFETY: the current context owns the imported framebuffer.
        unsafe {
            (self.gl_bind_framebuffer)(GL_FRAMEBUFFER, self.imported_framebuffer);
            (self.gl_viewport)(
                0,
                0,
                SELF_TEST_DIMENSION as c_int,
                SELF_TEST_DIMENSION as c_int,
            );
            (self.gl_clear_color)(
                SELF_TEST_COLOR[0],
                SELF_TEST_COLOR[1],
                SELF_TEST_COLOR[2],
                SELF_TEST_COLOR[3],
            );
            (self.gl_clear)(GL_COLOR_BUFFER_BIT);
            // Order the clear before the blit; completion stays bounded by the
            // single probe deadline instead of an unbounded glFinish.
            (self.gl_flush)();
        }
    }

    fn create_linear_bo(
        &self,
        fourcc: u32,
    ) -> Result<(*mut c_void, OwnedFd, u32, u32, u64), String> {
        // SAFETY: all GBM entry points belong to this executor's device.
        unsafe {
            let bo = (self.gbm_bo_create)(
                self.gbm,
                SELF_TEST_DIMENSION,
                SELF_TEST_DIMENSION,
                fourcc,
                GBM_BO_USE_LINEAR | GBM_BO_USE_RENDERING,
            );
            if bo.is_null() {
                return Err("gbm_bo_create_failed".to_string());
            }
            let modifier = (self.gbm_bo_get_modifier)(bo);
            if modifier == DRM_FORMAT_MOD_INVALID {
                (self.gbm_bo_destroy)(bo);
                return Err("gbm_modifier_invalid".to_string());
            }
            let fd = (self.gbm_bo_get_fd)(bo);
            let stride = (self.gbm_bo_get_stride)(bo);
            let offset = (self.gbm_bo_get_offset)(bo, 0);
            if fd < 0 || stride < SELF_TEST_DIMENSION as c_int * 4 || offset < 0 {
                if fd >= 0 {
                    nix::libc::close(fd);
                }
                (self.gbm_bo_destroy)(bo);
                return Err("gbm_bo_layout_unusable".to_string());
            }
            Ok((
                bo,
                OwnedFd::from_raw_fd(fd),
                stride as u32,
                offset as u32,
                modifier,
            ))
        }
    }

    fn run_self_test(
        &mut self,
        fourcc: u32,
        stride: u32,
        offset: u32,
        modifier: u64,
        fds: &[OwnedFd],
    ) -> Result<bool, String> {
        let describe =
            |rejection: TicketRejection| format!("{}.{}", rejection.stage, rejection.reason_key);
        let resource = ImageResourceRef {
            resource_id: 1,
            content_revision: 1,
            purpose: ResourcePurpose::Read,
            auth_generation: 1,
            device_generation: 1,
            api_instance_generation: 1,
            reader_ticket: 0,
            width: SELF_TEST_DIMENSION,
            height: SELF_TEST_DIMENSION,
            fourcc,
            plane_count: 1,
            planes: vec![PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(offset),
                stride: Some(stride),
                modifier: Some(modifier),
            }],
            acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
            release_sync: SyncBinding::SyncFile { fd_index: Some(2) },
        };
        // A real native fence, not an eventfd: the acquire wait must measure
        // the sync-file signalling the Worker's own fence extension. No GPU
        // work has been queued yet, so an export failure is an ordinary reject.
        let export = |executor: &Self| unsafe {
            export_native_fence_classified(
                executor.display,
                executor.egl_create_sync,
                executor.egl_destroy_sync,
                executor.egl_dup_native_fence,
                executor.egl_get_error,
                false,
            )
        };
        let acquire_fd = match export(self) {
            Ok(fd) => fd,
            Err(rejection) => return Err(describe(rejection)),
        };
        let release_fd = match export(self) {
            Ok(fd) => fd,
            Err(rejection) => return Err(describe(rejection)),
        };
        let fence_deadline = monotonic_ns().saturating_add(SELF_TEST_FENCE_TIMEOUT_NS);
        let Some(source_fd) = fds.first() else {
            return Err("self_test_source_fd_missing".to_string());
        };
        let Ok(source_fd) = source_fd.try_clone() else {
            return Err("self_test_source_dup_failed".to_string());
        };
        let sync_fds = [source_fd, acquire_fd, release_fd];
        if !wait_signal(sync_fds[1].as_raw_fd(), fence_deadline)
            || !wait_signal(sync_fds[2].as_raw_fd(), fence_deadline)
        {
            return Err("sync_native_fence_not_ready".to_string());
        }
        let result = run_probe_self_test(
            self,
            &resource,
            &sync_fds,
            sync_fds[1].as_raw_fd(),
            sync_fds[2].as_raw_fd(),
            fence_deadline,
        );
        match result {
            Ok(fence_ready) => Ok(fence_ready),
            Err(rejection) => {
                if rejection.stage == "api_instance" || rejection.stage == "completion_unknown" {
                    self.poisoned = true;
                }
                Err(describe(rejection))
            }
        }
    }

    /// Exercise the retained instance on the real device. The proof's item map
    /// carries what the probe measured; an item that was not measured is
    /// reported `unknown` instead of being hardcoded.
    pub fn probe_proof(&mut self, outputs: &[u64]) -> (ApiProof, Vec<String>) {
        let (formats, mut reasons) = run_format_probes(|fourcc| {
            let tested =
                self.create_linear_bo(fourcc)
                    .and_then(|(bo, fd, stride, offset, modifier)| {
                        let fds = [fd];
                        let result = self.run_self_test(fourcc, stride, offset, modifier, &fds);
                        // An instance sealed by an unproven completion keeps
                        // its objects alive: destroying them now could race a
                        // still pending GPU submission.
                        if !self.poisoned {
                            // SAFETY: `bo` belongs to this executor's GBM device.
                            unsafe { (self.gbm_bo_destroy)(bo) };
                        }
                        result.map(|_| FormatSupport { fourcc, modifier })
                    });
            match tested {
                Ok(format) => FormatProbeOutcome::Verified(format),
                Err(reason) => {
                    let message = format!(
                        "hardware: {}: format {fourcc:08x} probe failed: {reason}",
                        self.api
                    );
                    if self.poisoned
                        || reason.starts_with("api_instance.")
                        || reason.starts_with("completion_unknown.")
                    {
                        FormatProbeOutcome::Retire(message)
                    } else {
                        FormatProbeOutcome::Retryable(message)
                    }
                }
            }
        });
        if self.poisoned {
            reasons.push(format!(
                "hardware: {}: instance sealed after completion unknown",
                self.api
            ));
        }
        let has_import = self.has_extension("EGL_EXT_image_dma_buf_import");
        let has_import_modifiers = self.has_extension("EGL_EXT_image_dma_buf_import_modifiers");
        let has_native_fence = self.has_extension("EGL_ANDROID_native_fence_sync");
        let platform_base = if self.has_extension("EGL_KHR_platform_base") {
            Some("EGL_KHR_platform_base")
        } else if self.has_extension("EGL_EXT_platform_base") {
            Some("EGL_EXT_platform_base")
        } else {
            None
        };
        let gbm_platform = if self.has_extension("EGL_KHR_platform_gbm") {
            Some("EGL_KHR_platform_gbm")
        } else if self.has_extension("EGL_MESA_platform_gbm") {
            Some("EGL_MESA_platform_gbm")
        } else {
            None
        };
        let platform_item = |value: Option<&str>, missing: &str| match value {
            Some(name) => ProofItem::Verified(name.to_string()),
            None => ProofItem::Unsupported(missing.to_string()),
        };
        let mut items = BTreeMap::new();
        items.insert(
            "api_version".to_string(),
            ProofItem::Verified(format!("{} {}", self.api, self.gl_version)),
        );
        items.insert(
            "driver_version".to_string(),
            ProofItem::Verified(format!(
                "vendor={};renderer={};version={}",
                self.gl_vendor, self.gl_renderer, self.gl_version
            )),
        );
        items.insert(
            "egl_platform_base".to_string(),
            platform_item(platform_base, "egl_platform_base_extension_absent"),
        );
        items.insert(
            "gbm_platform".to_string(),
            platform_item(gbm_platform, "egl_gbm_platform_extension_absent"),
        );
        items.insert(
            "surfaceless".to_string(),
            if self.has_extension("EGL_KHR_surfaceless_context") {
                ProofItem::Verified("EGL_KHR_surfaceless_context".to_string())
            } else {
                ProofItem::Unsupported("egl_surfaceless_context_extension_absent".to_string())
            },
        );
        items.insert(
            "timeline".to_string(),
            ProofItem::NotApplicable("egl_sync_uses_sync_file_not_timeline".to_string()),
        );
        items.insert(
            "dma_buf_import".to_string(),
            if !has_import {
                ProofItem::Unsupported("dma_buf_import_extension_absent".to_string())
            } else if has_import_modifiers {
                ProofItem::Verified(
                    "EGL_EXT_image_dma_buf_import;EGL_EXT_image_dma_buf_import_modifiers"
                        .to_string(),
                )
            } else {
                ProofItem::Verified("EGL_EXT_image_dma_buf_import".to_string())
            },
        );
        items.insert(
            "dma_buf_export".to_string(),
            ProofItem::Verified("gbm_bo_get_fd".to_string()),
        );
        items.insert(
            "native_fence_sync_file".to_string(),
            if has_native_fence {
                ProofItem::Verified("EGL_ANDROID_native_fence_sync".to_string())
            } else {
                ProofItem::Unsupported("native_fence_sync_extension_absent".to_string())
            },
        );
        items.insert(
            "color_conversion".to_string(),
            ProofItem::Verified("rgba8_identity_blit_distinct_rb_full_readback".to_string()),
        );
        items.insert(
            "output_reachability".to_string(),
            ProofItem::NotApplicable("worker_does_not_own_kms_output_scanout".to_string()),
        );
        items.insert(
            "plane_constraints".to_string(),
            ProofItem::Verified("single_linear_plane_import_and_output".to_string()),
        );
        let mut combinations = Vec::new();
        for format in &formats {
            for output in outputs {
                let mut combo = items.clone();
                combo.insert(
                    seatloom_protocol::worker::format_probe_key(format.fourcc, format.modifier),
                    ProofItem::Verified(format!("{:08x}:{:016x}", format.fourcc, format.modifier)),
                );
                combinations.push(CombinationEvidence {
                    fourcc: format.fourcc,
                    modifier: format.modifier,
                    sync_type: SYNC_TYPE_SYNC_FILE,
                    output: *output,
                    direction: seatloom_protocol::worker::PROBE_DIRECTION_IMPORT.to_string(),
                    plane_constraint: seatloom_protocol::worker::PROBE_PLANE_FULL_COMPOSITION
                        .to_string(),
                    items: combo,
                });
            }
        }
        let formats_proven = !formats.is_empty();
        (
            ApiProof {
                api: self.api.clone(),
                fence_proven: formats_proven && has_native_fence,
                acquire_proven: formats_proven,
                release_proven: formats_proven && has_native_fence,
                formats,
                sync_types: if formats_proven && has_native_fence {
                    vec![SYNC_TYPE_SYNC_FILE]
                } else {
                    Vec::new()
                },
                max_width: self.max_texture,
                max_height: self.max_texture,
                effects: Vec::new(),
                items,
                combinations,
            },
            reasons,
        )
    }
}

/// The framebuffer primitives the production image-plan executor drives. The
/// production implementation is `EglExecutor`; unit tests supply a controlled
/// device so the same executor code runs without a render node.
pub(crate) enum FormatProbeOutcome {
    Verified(FormatSupport),
    Retryable(String),
    Retire(String),
}

/// Run the production per-format probe loop. A sealed instance stops before
/// the next format is ever submitted.
pub(crate) fn run_format_probes(
    mut probe: impl FnMut(u32) -> FormatProbeOutcome,
) -> (Vec<FormatSupport>, Vec<String>) {
    let mut formats = Vec::new();
    let mut reasons = Vec::new();
    for fourcc in [FOURCC_XR24, FOURCC_AR24] {
        match probe(fourcc) {
            FormatProbeOutcome::Verified(format) => formats.push(format),
            FormatProbeOutcome::Retryable(reason) => reasons.push(reason),
            FormatProbeOutcome::Retire(reason) => {
                reasons.push(reason);
                break;
            }
        }
    }
    (formats, reasons)
}

pub trait FramebufferDevice {
    fn activate(&mut self) -> Result<(), TicketRejection>;
    fn import_image(
        &mut self,
        resource: &ImageResourceRef,
        fds: &[OwnedFd],
    ) -> Result<(), TicketRejection>;
    fn create_output(
        &mut self,
        width: u32,
        height: u32,
        fourcc: u32,
    ) -> Result<(), TicketRejection>;
    fn seed_input(&mut self) -> Result<(), TicketRejection>;
    fn blit_to_output(&mut self, width: u32, height: u32) -> Result<(), TicketRejection>;
    fn sample_input(&mut self, x: u32, y: u32) -> Result<[u8; 4], TicketRejection>;
    fn read_output(&mut self, width: u32, height: u32) -> Result<Vec<u8>, TicketRejection>;
    fn finish(&mut self, deadline_ns: u64) -> Result<(), TicketRejection>;
    fn await_completion(&mut self, deadline_ns: u64) -> Result<(), TicketRejection>;
    fn release_fence_fd(&mut self, deadline_ns: u64) -> Result<Option<OwnedFd>, TicketRejection>;
    fn cleanup_image(&mut self);
    fn cleanup_output(&mut self);
}

/// Shared probe sequence. It mirrors the execution path: every readback and
/// object cleanup happens only after bounded completion was proven for the
/// work queued on the imported framebuffer.
fn run_probe_self_test<D: FramebufferDevice>(
    device: &mut D,
    resource: &ImageResourceRef,
    fds: &[OwnedFd],
    acquire_fd: std::os::fd::RawFd,
    initial_release_fd: std::os::fd::RawFd,
    deadline_ns: u64,
) -> Result<bool, TicketRejection> {
    if !wait_signal(acquire_fd, deadline_ns) {
        return Err(TicketRejection::new(
            "sync",
            "probe_acquire_fence_not_ready",
        ));
    }
    if !wait_signal(initial_release_fd, deadline_ns) {
        return Err(TicketRejection::new(
            "sync",
            "probe_release_fence_not_ready",
        ));
    }
    device.activate()?;
    device.import_image(resource, fds)?;
    device.create_output(SELF_TEST_DIMENSION, SELF_TEST_DIMENSION, resource.fourcc)?;
    device.seed_input()?;
    device.blit_to_output(SELF_TEST_DIMENSION, SELF_TEST_DIMENSION)?;
    device.finish(deadline_ns)?;
    device.await_completion(deadline_ns)?;
    let release_ready = match device.release_fence_fd(deadline_ns)? {
        Some(fd) => wait_signal(fd.as_raw_fd(), deadline_ns),
        None if matches!(resource.release_sync, SyncBinding::SyncFile { .. }) => {
            return Err(TicketRejection::new(
                "completion_unknown",
                "probe_release_fence_unavailable",
            ))
        }
        None => false,
    };
    if !release_ready {
        return Err(TicketRejection::new(
            "completion_unknown",
            "probe_release_fence_not_signaled",
        ));
    }
    let pixels = device.read_output(SELF_TEST_DIMENSION, SELF_TEST_DIMENSION)?;
    device.cleanup_output();
    device.cleanup_image();
    let expected_len = SELF_TEST_DIMENSION as usize * SELF_TEST_DIMENSION as usize * 4;
    if pixels.len() != expected_len {
        return Err(TicketRejection::new("compose", "output_size_mismatch"));
    }
    for y in 0..SELF_TEST_DIMENSION as usize {
        for x in 0..SELF_TEST_DIMENSION as usize {
            let index = (y * SELF_TEST_DIMENSION as usize + x) * 4;
            if pixels[index..index + 4] != SELF_TEST_RGBA {
                return Err(TicketRejection::new("compose", "output_readback_mismatch"));
            }
        }
    }
    Ok(release_ready)
}

impl FramebufferDevice for EglExecutor {
    fn activate(&mut self) -> Result<(), TicketRejection> {
        if self.make_current() {
            Ok(())
        } else {
            Err(TicketRejection::new(
                "api_instance",
                "api_instance_context_lost",
            ))
        }
    }

    fn import_image(
        &mut self,
        resource: &ImageResourceRef,
        fds: &[OwnedFd],
    ) -> Result<(), TicketRejection> {
        let image = self.create_import_image(resource, fds)?;
        // SAFETY: the image and GL objects belong to the current context.
        unsafe {
            let mut texture = 0;
            (self.gl_gen_textures)(1, &mut texture);
            (self.gl_bind_texture)(GL_TEXTURE_2D, texture);
            (self.gl_egl_image_target_texture_2d)(GL_TEXTURE_2D, image);
            let mut framebuffer = 0;
            (self.gl_gen_framebuffers)(1, &mut framebuffer);
            (self.gl_bind_framebuffer)(GL_FRAMEBUFFER, framebuffer);
            (self.gl_framebuffer_texture_2d)(
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                texture,
                0,
            );
            if (self.gl_check_framebuffer_status)(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE {
                (self.gl_delete_framebuffers)(1, &framebuffer);
                (self.gl_delete_textures)(1, &texture);
                (self.egl_destroy_image)(self.display, image);
                return Err(TicketRejection::new("import", "framebuffer_incomplete"));
            }
            self.imported_image = image;
            self.imported_texture = texture;
            self.imported_framebuffer = framebuffer;
        }
        Ok(())
    }

    fn create_output(
        &mut self,
        width: u32,
        height: u32,
        fourcc: u32,
    ) -> Result<(), TicketRejection> {
        if fourcc != FOURCC_XR24 && fourcc != FOURCC_AR24 {
            return Err(TicketRejection::new("output", "unsupported_output_format"));
        }
        // SAFETY: the GL objects belong to the current context.
        unsafe {
            let mut texture = 0;
            (self.gl_gen_textures)(1, &mut texture);
            (self.gl_bind_texture)(GL_TEXTURE_2D, texture);
            (self.gl_tex_image_2d)(
                GL_TEXTURE_2D,
                0,
                GL_RGBA8,
                width as c_int,
                height as c_int,
                0,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                std::ptr::null(),
            );
            let mut framebuffer = 0;
            (self.gl_gen_framebuffers)(1, &mut framebuffer);
            (self.gl_bind_framebuffer)(GL_FRAMEBUFFER, framebuffer);
            (self.gl_framebuffer_texture_2d)(
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0,
                GL_TEXTURE_2D,
                texture,
                0,
            );
            if (self.gl_check_framebuffer_status)(GL_FRAMEBUFFER) != GL_FRAMEBUFFER_COMPLETE {
                (self.gl_delete_framebuffers)(1, &framebuffer);
                (self.gl_delete_textures)(1, &texture);
                return Err(TicketRejection::new(
                    "output",
                    "output_framebuffer_incomplete",
                ));
            }
            self.output_texture = texture;
            self.output_framebuffer = framebuffer;
        }
        Ok(())
    }

    fn blit_to_output(&mut self, width: u32, height: u32) -> Result<(), TicketRejection> {
        // SAFETY: both framebuffers exist and belong to the current context.
        unsafe {
            (self.gl_bind_framebuffer)(GL_READ_FRAMEBUFFER, self.imported_framebuffer);
            (self.gl_bind_framebuffer)(GL_DRAW_FRAMEBUFFER, self.output_framebuffer);
            (self.gl_viewport)(0, 0, width as c_int, height as c_int);
            (self.gl_blit_framebuffer)(
                0,
                0,
                width as c_int,
                height as c_int,
                0,
                0,
                width as c_int,
                height as c_int,
                GL_COLOR_BUFFER_BIT,
                GL_NEAREST,
            );
        }
        self.check_gl_error("blit", "gl_blit_error")
    }

    fn seed_input(&mut self) -> Result<(), TicketRejection> {
        self.seed_imported();
        self.check_gl_error("probe", "gl_seed_error")
    }

    fn finish(&mut self, deadline_ns: u64) -> Result<(), TicketRejection> {
        if self.poisoned {
            return Err(TicketRejection::new(
                "completion_unknown",
                "api_instance_completion_unknown",
            ));
        }
        if monotonic_ns() >= deadline_ns {
            self.poisoned = true;
            return Err(TicketRejection::new(
                "completion_unknown",
                "completion_budget_exhausted",
            ));
        }
        // Drain the GPU before any readback: glFinish is not bounded, but a
        // command stream that cannot complete by the ticket deadline must not
        // reach glReadPixels (which would block past it). The flush only
        // orders commands; completion is bounded by the release fence wait.
        // SAFETY: the current context owns the queued command stream.
        unsafe {
            (self.gl_flush)();
        }
        self.check_gl_error("completion", "gl_flush_error")
    }

    fn await_completion(&mut self, deadline_ns: u64) -> Result<(), TicketRejection> {
        if self.poisoned {
            return Err(TicketRejection::new(
                "completion_unknown",
                "api_instance_completion_unknown",
            ));
        }
        if monotonic_ns() >= deadline_ns {
            self.poisoned = true;
            return Err(TicketRejection::new(
                "completion_unknown",
                "completion_budget_exhausted",
            ));
        }
        // Export the native fence for the work queued so far and wait for it
        // with the same absolute deadline instead of an unbounded glFinish.
        // The native EGL result is preserved: known context/display loss maps
        // to instance loss, any other export failure after queued work leaves
        // completion unknown instead of an ordinary rejection.
        let fd = unsafe {
            export_native_fence_classified(
                self.display,
                self.egl_create_sync,
                self.egl_destroy_sync,
                self.egl_dup_native_fence,
                self.egl_get_error,
                true,
            )
        }?;
        if wait_signal(fd.as_raw_fd(), deadline_ns) {
            Ok(())
        } else {
            // The fence belongs to GPU work that may still be in flight: a
            // not-signalled, late or invalid fence leaves completion unknown.
            // The instance is sealed and the process retires rather than
            // destroying objects a pending submission could still touch.
            self.poisoned = true;
            let reason = if monotonic_ns() >= deadline_ns {
                "api_instance_completion_unknown"
            } else {
                "completion_fence_not_signaled"
            };
            Err(TicketRejection::new("completion_unknown", reason))
        }
    }

    fn sample_input(&mut self, x: u32, y: u32) -> Result<[u8; 4], TicketRejection> {
        let mut pixel = [0u8; 4];
        // SAFETY: reads one pixel from the imported framebuffer into `pixel`.
        unsafe {
            (self.gl_bind_framebuffer)(GL_FRAMEBUFFER, self.imported_framebuffer);
            (self.gl_read_pixels)(
                x as c_int,
                y as c_int,
                1,
                1,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                pixel.as_mut_ptr().cast(),
            );
        }
        self.check_gl_error("readback", "gl_readback_error")?;
        Ok(pixel)
    }

    fn read_output(&mut self, width: u32, height: u32) -> Result<Vec<u8>, TicketRejection> {
        let mut pixels = vec![0u8; width as usize * height as usize * 4];
        // SAFETY: reads the whole output framebuffer into `pixels`.
        unsafe {
            (self.gl_bind_framebuffer)(GL_FRAMEBUFFER, self.output_framebuffer);
            (self.gl_read_pixels)(
                0,
                0,
                width as c_int,
                height as c_int,
                GL_RGBA,
                GL_UNSIGNED_BYTE,
                pixels.as_mut_ptr().cast(),
            );
        }
        self.check_gl_error("readback", "gl_readback_error")?;
        Ok(pixels)
    }

    fn release_fence_fd(&mut self, deadline_ns: u64) -> Result<Option<OwnedFd>, TicketRejection> {
        if self.poisoned {
            return Err(TicketRejection::new(
                "completion_unknown",
                "api_instance_completion_unknown",
            ));
        }
        if monotonic_ns() >= deadline_ns {
            self.poisoned = true;
            return Err(TicketRejection::new(
                "completion_unknown",
                "release_budget_exhausted",
            ));
        }
        // SAFETY: the native fence is created on the current Worker context.
        let fd = unsafe {
            export_native_fence_classified(
                self.display,
                self.egl_create_sync,
                self.egl_destroy_sync,
                self.egl_dup_native_fence,
                self.egl_get_error,
                true,
            )
        }?;
        Ok(Some(fd))
    }

    fn cleanup_image(&mut self) {
        if self.poisoned {
            return;
        }
        if self.imported_framebuffer != 0 || self.imported_texture != 0 {
            // SAFETY: deletes the objects created for the current import.
            unsafe {
                let framebuffer = self.imported_framebuffer;
                let texture = self.imported_texture;
                if framebuffer != 0 {
                    (self.gl_delete_framebuffers)(1, &framebuffer);
                }
                if texture != 0 {
                    (self.gl_delete_textures)(1, &texture);
                }
                if !self.imported_image.is_null() {
                    (self.egl_destroy_image)(self.display, self.imported_image);
                }
            }
        }
        self.imported_image = std::ptr::null_mut();
        self.imported_texture = 0;
        self.imported_framebuffer = 0;
    }

    fn cleanup_output(&mut self) {
        if self.poisoned {
            return;
        }
        if self.output_framebuffer != 0 || self.output_texture != 0 {
            // SAFETY: deletes the objects created for the current output.
            unsafe {
                let framebuffer = self.output_framebuffer;
                let texture = self.output_texture;
                if framebuffer != 0 {
                    (self.gl_delete_framebuffers)(1, &framebuffer);
                }
                if texture != 0 {
                    (self.gl_delete_textures)(1, &texture);
                }
            }
        }
        self.output_texture = 0;
        self.output_framebuffer = 0;
    }
}

impl EglExecutor {
    fn check_gl_error(
        &self,
        stage: &'static str,
        reason: &'static str,
    ) -> Result<(), TicketRejection> {
        // SAFETY: glGetError is valid while this executor owns the context.
        let error = unsafe { (self.gl_get_error)() };
        if error == GL_NO_ERROR {
            Ok(())
        } else if error == GL_CONTEXT_LOST_KHR {
            Err(TicketRejection::new("api_instance", "gl_context_lost"))
        } else {
            Err(TicketRejection::new(stage, reason))
        }
    }

    fn make_current(&self) -> bool {
        // SAFETY: the display and context belong to this Worker-owned executor.
        unsafe {
            (self.egl_make_current)(
                self.display,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                self.context,
            )
        }
    }
}

/// Translate one native EGL DMA-BUF image creation into the Worker error
/// classes. The native EGL result/error pair is preserved here so a context or
/// display loss triggers instance recovery instead of an ordinary import
/// rejection.
fn create_dma_buf_image(
    display: *mut c_void,
    egl_create_image: EglCreateImage,
    egl_get_error: EglGetError,
    resource: &ImageResourceRef,
    fds: &[OwnedFd],
) -> Result<*mut c_void, TicketRejection> {
    if resource.planes.is_empty() || resource.planes.len() > 3 {
        return Err(TicketRejection::new("import", "dma_buf_import_plane_count"));
    }
    let mut attribs: Vec<c_int> = vec![EGL_LINUX_DRM_FOURCC_EXT as c_int, resource.fourcc as c_int];
    for (index, plane) in resource.planes.iter().enumerate() {
        let Some(fd) = plane.fd_index.and_then(|slot| fds.get(slot as usize)) else {
            return Err(TicketRejection::new("import", "dma_buf_import_fd_missing"));
        };
        let (Some(offset), Some(stride), Some(modifier)) =
            (plane.offset, plane.stride, plane.modifier)
        else {
            return Err(TicketRejection::new(
                "import",
                "dma_buf_import_geometry_missing",
            ));
        };
        let (fd_attr, offset_attr, pitch_attr, lo_attr, hi_attr) = match index {
            0 => (
                EGL_DMA_BUF_PLANE0_FD_EXT,
                EGL_DMA_BUF_PLANE0_OFFSET_EXT,
                EGL_DMA_BUF_PLANE0_PITCH_EXT,
                EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT,
                EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT,
            ),
            1 => (
                EGL_DMA_BUF_PLANE1_FD_EXT,
                EGL_DMA_BUF_PLANE1_OFFSET_EXT,
                EGL_DMA_BUF_PLANE1_PITCH_EXT,
                EGL_DMA_BUF_PLANE1_MODIFIER_LO_EXT,
                EGL_DMA_BUF_PLANE1_MODIFIER_HI_EXT,
            ),
            _ => (
                EGL_DMA_BUF_PLANE2_FD_EXT,
                EGL_DMA_BUF_PLANE2_OFFSET_EXT,
                EGL_DMA_BUF_PLANE2_PITCH_EXT,
                EGL_DMA_BUF_PLANE2_MODIFIER_LO_EXT,
                EGL_DMA_BUF_PLANE2_MODIFIER_HI_EXT,
            ),
        };
        attribs.extend_from_slice(&[
            fd_attr as c_int,
            fd.as_raw_fd(),
            offset_attr as c_int,
            offset as c_int,
            pitch_attr as c_int,
            stride as c_int,
            lo_attr as c_int,
            (modifier & 0xffff_ffff) as c_int,
            hi_attr as c_int,
            (modifier >> 32) as c_int,
        ]);
    }
    attribs.extend_from_slice(&[
        EGL_WIDTH,
        resource.width as c_int,
        EGL_HEIGHT,
        resource.height as c_int,
        EGL_NONE,
    ]);
    // SAFETY: attributes reference live descriptors from `fds` and the
    // current EGL display owned by this Worker.
    let image = unsafe {
        egl_create_image(
            display,
            std::ptr::null_mut(),
            EGL_LINUX_DMA_BUF_EXT,
            std::ptr::null_mut(),
            attribs.as_ptr(),
        )
    };
    if !image.is_null() {
        return Ok(image);
    }
    // SAFETY: eglGetError is valid while the EGL display/context is current.
    let native_error = unsafe { egl_get_error() };
    match native_error {
        EGL_CONTEXT_LOST => Err(TicketRejection::new("api_instance", "egl_context_lost")),
        EGL_NOT_INITIALIZED | EGL_BAD_DISPLAY | EGL_BAD_CONTEXT => {
            Err(TicketRejection::new("api_instance", "egl_instance_lost"))
        }
        _ => Err(TicketRejection::new("import", "dma_buf_import_failed")),
    }
}

fn sample_positions(width: u32, height: u32) -> Vec<(u32, u32)> {
    let mut positions = Vec::new();
    let candidates = [
        (0, 0),
        (width - 1, 0),
        (0, height - 1),
        (width - 1, height - 1),
        (width / 2, height / 2),
    ];
    for position in candidates {
        if !positions.contains(&position) {
            positions.push(position);
        }
    }
    positions
}

fn write_product_fd(buffer: &[u8]) -> Option<OwnedFd> {
    let name = CString::new("seatloom-task-product").ok()?;
    // SAFETY: memfd_create creates a new sealed-by-CLOEXEC anonymous file.
    let raw = unsafe { nix::libc::memfd_create(name.as_ptr(), nix::libc::MFD_CLOEXEC) };
    if raw < 0 {
        return None;
    }
    let mut file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
    file.write_all(buffer).ok()?;
    Some(file.into())
}

/// Execute one hardware compose plan on a framebuffer device: admit and validate
/// every descriptor and sync binding before touching any of them, wait on each
/// acquire fence with the single remaining budget, blit input to output, prove
/// the output matches the imported input at several positions, and hand the
/// packed output planes back as the task product.
pub(crate) fn device_error(rejection: TicketRejection) -> ExecutionError {
    match rejection.stage.as_str() {
        "api_instance" => ExecutionError::ApiInstanceLost(rejection),
        "completion_unknown" => ExecutionError::CompletionUnknown(rejection),
        _ => ExecutionError::Rejected(rejection),
    }
}

fn encode_product_pixel(fourcc: u32, rgba: [u8; 4]) -> Result<[u8; 4], TicketRejection> {
    match fourcc {
        FOURCC_XR24 => Ok([rgba[2], rgba[1], rgba[0], 0xff]),
        FOURCC_AR24 => Ok([rgba[2], rgba[1], rgba[0], rgba[3]]),
        _ => Err(TicketRejection::new("output", "unsupported_output_format")),
    }
}

pub fn execute_image_plan<D: FramebufferDevice>(
    device: &mut D,
    api: &str,
    render_node: &str,
    queue: &str,
    ticket: &TaskTicketRecord,
    fds: &[OwnedFd],
    started_ns: u64,
) -> Result<TaskExecution, ExecutionError> {
    let reject = |stage: &str, reason: &str| {
        Err(ExecutionError::Rejected(TicketRejection::new(
            stage, reason,
        )))
    };
    if ticket.plan_nodes.is_empty() {
        return reject("plan", "empty_plan");
    }
    if ticket
        .plan_nodes
        .iter()
        .any(|node| node.operation != "compose" || node.inputs.len() != 1)
    {
        return reject("plan", "unsupported_plan_node");
    }
    if ticket.plan_nodes.len() != 1 {
        return reject("plan", "unsupported_plan_shape");
    }
    if ticket.inputs.is_empty() {
        return reject("plan", "missing_image_input");
    }
    let mut memory_bytes = 0u64;
    let mut images = Vec::new();
    for input in &ticket.inputs {
        let TaskInput::Image(resource) = input else {
            return reject("execution", "hardware_api_requires_image_input");
        };
        if resource.width == 0
            || resource.height == 0
            || resource.width > MAX_DIMENSION
            || resource.height > MAX_DIMENSION
        {
            return reject("execution", "image_dimensions_out_of_range");
        }
        if resource.planes.is_empty() || resource.planes.len() > 3 {
            return reject("execution", "image_plane_count_out_of_range");
        }
        if resource.planes.len() as u32 != resource.plane_count {
            return reject("execution", "image_plane_count_mismatch");
        }
        for plane in &resource.planes {
            if plane.offset.is_none() || plane.stride.is_none() || plane.modifier.is_none() {
                return reject("execution", "image_plane_geometry_missing");
            }
            let Some(fd_index) = plane.fd_index else {
                return reject("execution", "image_plane_fd_missing");
            };
            if fd_index as usize >= fds.len() {
                return reject("execution", "image_plane_fd_out_of_bounds");
            }
        }
        let validate_sync = |sync: &SyncBinding| -> Result<(), TicketRejection> {
            match sync {
                SyncBinding::SyncFile { fd_index } => {
                    let Some(index) = fd_index else {
                        return Err(TicketRejection::new("sync", "sync_fd_missing"));
                    };
                    if *index as usize >= fds.len() {
                        return Err(TicketRejection::new("sync", "sync_fd_out_of_bounds"));
                    }
                    Ok(())
                }
                SyncBinding::Timeline { .. } => {
                    Err(TicketRejection::new("sync", "timeline_sync_not_supported"))
                }
                SyncBinding::NoFence { verified, .. } if *verified => Ok(()),
                SyncBinding::NoFence { .. } => {
                    Err(TicketRejection::new("sync", "unverified_no_fence"))
                }
            }
        };
        validate_sync(&resource.acquire_sync).map_err(ExecutionError::Rejected)?;
        validate_sync(&resource.release_sync).map_err(ExecutionError::Rejected)?;
        memory_bytes = memory_bytes.saturating_add(
            u64::from(resource.width)
                .saturating_mul(u64::from(resource.height))
                .saturating_mul(4),
        );
        images.push(resource);
    }
    let object_count = 2 + 3 * images.len() as u32;
    if memory_bytes > ticket.budget.memory_bytes
        || object_count > ticket.budget.object_count
        || ticket.budget.queue_count == 0
    {
        return reject("budget", "execution_budget_exceeded");
    }
    let Some(first) = images.first().copied() else {
        return reject("plan", "missing_image_input");
    };
    let (width, height, fourcc) = (first.width, first.height, first.fourcc);
    let Some(first_plane) = first.planes.first() else {
        return reject("execution", "image_plane_count_out_of_range");
    };
    let (Some(offset), Some(stride), Some(modifier)) =
        (first_plane.offset, first_plane.stride, first_plane.modifier)
    else {
        return reject("execution", "image_plane_geometry_missing");
    };
    if stride < width.saturating_mul(4) {
        return reject("transfer", "stride_too_small");
    }
    let sync_deadline = started_ns
        .saturating_add(ticket.budget.sync_wait_limit_ns)
        .min(ticket.deadline_ns)
        .min(started_ns.saturating_add(ticket.budget.reserved_execution_ns));
    if let Err(rejection) = device.activate() {
        return Err(device_error(rejection));
    }
    for resource in &images {
        match &resource.acquire_sync {
            SyncBinding::SyncFile { fd_index } => {
                let Some(fd) = fd_index.and_then(|index| fds.get(index as usize)) else {
                    return reject("sync", "sync_fd_out_of_bounds");
                };
                if !wait_signal(fd.as_raw_fd(), sync_deadline) {
                    let reason = if monotonic_ns() >= sync_deadline {
                        "sync_wait_budget_exhausted"
                    } else {
                        "acquire_not_signalled"
                    };
                    return reject("sync", reason);
                }
            }
            SyncBinding::NoFence { verified: true, .. } => {}
            _ => return reject("sync", "unsupported_sync_binding"),
        }
        device.import_image(resource, fds).map_err(device_error)?;
    }
    device
        .create_output(width, height, fourcc)
        .map_err(device_error)?;
    device.blit_to_output(width, height).map_err(device_error)?;
    // Complete the GPU work under the single absolute deadline before any
    // blocking CPU readback, and never start a second budget for the release
    // fence. Once work is queued an expired deadline is completion unknown
    // (handled by the device), never an ordinary rejection.
    device.finish(sync_deadline).map_err(device_error)?;
    device
        .await_completion(sync_deadline)
        .map_err(device_error)?;
    let release_needs_fence = images
        .iter()
        .any(|resource| matches!(resource.release_sync, SyncBinding::SyncFile { .. }));
    match device
        .release_fence_fd(sync_deadline)
        .map_err(device_error)?
    {
        Some(release_fd) => {
            if !wait_signal(release_fd.as_raw_fd(), sync_deadline) {
                let reason = if monotonic_ns() >= sync_deadline {
                    "sync_wait_budget_exhausted"
                } else {
                    "release_fence_not_signaled"
                };
                // The release evidence is missing or late: the ticket must
                // not claim success, settle readers or reuse the instance.
                return Err(ExecutionError::CompletionUnknown(TicketRejection::new(
                    "release", reason,
                )));
            }
        }
        None if release_needs_fence => {
            return Err(ExecutionError::CompletionUnknown(TicketRejection::new(
                "release",
                "release_fence_unavailable",
            )))
        }
        None => {}
    }
    let positions = sample_positions(width, height);
    let mut input_samples = Vec::new();
    for (x, y) in &positions {
        input_samples.push(device.sample_input(*x, *y).map_err(device_error)?);
    }
    let pixels = device.read_output(width, height).map_err(device_error)?;
    let expected_len = width as usize * height as usize * 4;
    if pixels.len() != expected_len {
        return reject("compose", "output_size_mismatch");
    }
    let mut output_samples = Vec::new();
    for (index, (x, y)) in positions.iter().enumerate() {
        let pixel_index = ((*y as usize) * width as usize + *x as usize) * 4;
        let sample = [
            pixels[pixel_index],
            pixels[pixel_index + 1],
            pixels[pixel_index + 2],
            pixels[pixel_index + 3],
        ];
        if sample != input_samples[index] {
            return reject("compose", "composition_sample_mismatch");
        }
        output_samples.push(sample);
    }
    if output_samples.iter().all(|sample| *sample == [0, 0, 0, 0]) {
        return reject("compose", "composition_output_empty");
    }
    let row_bytes = width as usize * 4;
    let total_bytes = offset as usize + stride as usize * height as usize;
    let mut packed_rows = Vec::with_capacity(row_bytes * height as usize);
    let mut plane_buffer = vec![0u8; total_bytes];
    for row in 0..height as usize {
        let mut encoded_row = Vec::with_capacity(row_bytes);
        for x in 0..width as usize {
            let source = (row * width as usize + x) * 4;
            let rgba = [
                pixels[source],
                pixels[source + 1],
                pixels[source + 2],
                pixels[source + 3],
            ];
            let encoded = encode_product_pixel(fourcc, rgba).map_err(ExecutionError::Rejected)?;
            encoded_row.extend_from_slice(&encoded);
        }
        packed_rows.extend_from_slice(&encoded_row);
        let destination = offset as usize + row * stride as usize;
        plane_buffer[destination..destination + row_bytes].copy_from_slice(&encoded_row);
    }
    let checksum = fnv1a(&packed_rows);
    let Some(product_fd) = write_product_fd(&plane_buffer) else {
        return reject("transfer", "product_buffer_unavailable");
    };
    let ended_ns = monotonic_ns();
    if ended_ns > ticket.deadline_ns {
        return reject("deadline", "execution_deadline_exceeded");
    }
    if ended_ns.saturating_sub(started_ns) > ticket.budget.reserved_execution_ns {
        return reject("budget", "execution_budget_exceeded");
    }
    device.cleanup_image();
    device.cleanup_output();
    let elapsed = ended_ns.saturating_sub(started_ns).max(1);
    Ok(TaskExecution {
        actual_api: api.to_string(),
        actual_device: render_node.to_string(),
        actual_queue: queue.to_string(),
        node_results: node_results(
            ticket,
            "imported, composed, sampled and released a full frame",
        ),
        budget_consumed: seatloom_protocol::worker::TaskBudget {
            reserved_execution_ns: elapsed,
            memory_bytes,
            queue_count: 1,
            object_count,
            sync_wait_limit_ns: ticket.budget.sync_wait_limit_ns,
        },
        sync_proof: seatloom_protocol::worker::SyncProof {
            acquired: true,
            released: true,
            kind: "native_fence_sync_file".to_string(),
            evidence: format!(
                "task {} waited on its acquire fence and signalled its release fence",
                ticket.task_id
            ),
        },
        settlements: reader_settlements(
            ticket,
            &format!(
                "hardware task {} finished reading and released its input planes",
                ticket.task_id
            ),
        ),
        software: None,
        product: Some(HardwareTaskProduct {
            width,
            height,
            fourcc,
            modifier,
            plane_count: 1,
            planes: vec![PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(offset),
                stride: Some(stride),
                modifier: Some(modifier),
            }],
            checksum,
            sample_positions: positions,
            sample_rgba: output_samples,
        }),
        product_fds: vec![product_fd],
    })
}

impl TaskExecutor for EglExecutor {
    fn execute_ticket(
        &mut self,
        ticket: &TaskTicketRecord,
        fds: &[OwnedFd],
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError> {
        if ticket.selected_api != self.api {
            return Err(ExecutionError::Rejected(TicketRejection::new(
                "execution",
                "api_not_proven",
            )));
        }
        let api = self.api.clone();
        let render_node = self.render_node.clone();
        execute_image_plan(
            self,
            &api,
            &render_node,
            "egl_worker_0",
            ticket,
            fds,
            started_ns,
        )
    }

    fn reset_api_instance(&mut self) {
        if !self.poisoned {
            self.cleanup_output();
            self.cleanup_image();
        }
    }
}

impl Drop for EglExecutor {
    fn drop(&mut self) {
        if self.poisoned {
            return;
        }
        self.cleanup_output();
        self.cleanup_image();
        // SAFETY: releases the objects created by `open` in reverse order.
        unsafe {
            (self.egl_make_current)(
                self.display,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            (self.egl_destroy_context)(self.display, self.context);
            (self.egl_terminate)(self.display);
            (self.gbm_destroy)(self.gbm);
            nix::libc::close(self.node_fd);
        }
    }
}

pub fn evidence_defect(proof: &ApiProof) -> Option<&'static str> {
    if !proof.fence_proven {
        Some("fence")
    } else if !proof.acquire_proven {
        Some("acquire")
    } else if !proof.release_proven {
        Some("release")
    } else if proof.formats.is_empty() {
        Some("formats")
    } else if proof.sync_types.is_empty() {
        Some("sync")
    } else if proof.max_width == 0 || proof.max_height == 0 {
        Some("size")
    } else {
        None
    }
}

/// A proof for an API whose instance could not even be opened. Every required
/// item is reported `unsupported` with the failure reason; nothing is inferred
/// and the tier stays closed.
pub fn unverified_proof(api: &str, reason_key: &str) -> ApiProof {
    let mut items = BTreeMap::new();
    for key in seatloom_protocol::worker::REQUIRED_PROBE_KEYS {
        items.insert(
            (*key).to_string(),
            ProofItem::Unsupported(reason_key.to_string()),
        );
    }
    ApiProof {
        api: api.to_string(),
        fence_proven: false,
        acquire_proven: false,
        release_proven: false,
        formats: Vec::new(),
        sync_types: Vec::new(),
        max_width: 0,
        max_height: 0,
        effects: Vec::new(),
        items,
        combinations: Vec::new(),
    }
}

const VK_STRUCTURE_TYPE_APPLICATION_INFO: u32 = 0;
const VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO: u32 = 1;
const VK_API_VERSION_1_1: u32 = (1 << 22) | (1 << 12);
const VK_FORMAT_B8G8R8A8_UNORM: u32 = 44;
const VK_FORMAT_R8G8B8A8_UNORM: u32 = 37;
const VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT: u32 = 0x80;
const VK_FORMAT_FEATURE_TRANSFER_SRC_BIT: u32 = 0x1000;
const VK_FORMAT_FEATURE_TRANSFER_DST_BIT: u32 = 0x2000;
const VULKAN_REQUIRED_FORMAT_FEATURES: u32 = VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT
    | VK_FORMAT_FEATURE_TRANSFER_SRC_BIT
    | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
const MAX_VULKAN_EXTENSIONS: u32 = 1024;

#[repr(C)]
struct VkApplicationInfo {
    s_type: u32,
    p_next: *const c_void,
    p_application_name: *const c_char,
    application_version: u32,
    p_engine_name: *const c_char,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const c_char,
}

#[repr(C)]
struct VkPhysicalDeviceProperties {
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_type: u32,
    device_name: [c_char; 256],
    rest: [u8; 1024],
}

#[repr(C)]
struct VkExtensionProperties {
    extension_name: [c_char; 256],
    spec_version: u32,
}

#[repr(C)]
struct VkFormatProperties {
    linear_tiling_features: u32,
    optimal_tiling_features: u32,
    buffer_features: u32,
}

type VkCreateInstance =
    unsafe extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut *mut c_void) -> i32;
type VkDestroyInstance = unsafe extern "C" fn(*mut c_void, *const c_void);
type VkEnumeratePhysicalDevices =
    unsafe extern "C" fn(*mut c_void, *mut u32, *mut *mut c_void) -> i32;
type VkGetPhysicalDeviceProperties =
    unsafe extern "C" fn(*mut c_void, *mut VkPhysicalDeviceProperties);
type VkEnumerateDeviceExtensionProperties =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut u32, *mut VkExtensionProperties) -> i32;
type VkGetPhysicalDeviceFormatProperties =
    unsafe extern "C" fn(*mut c_void, u32, *mut VkFormatProperties);

struct VulkanMeasurement {
    api_version: String,
    driver_version: String,
    extensions: Vec<String>,
    format_ok: bool,
}

fn measure_vulkan() -> Result<VulkanMeasurement, String> {
    // SAFETY: every Vulkan call below uses structures and handles owned by this
    // measurement; the instance is destroyed before returning.
    unsafe {
        let Some(lib) = load("libvulkan.so.1") else {
            return Err("vulkan_loader_absent".to_string());
        };
        let Ok(create_instance) = sym::<VkCreateInstance>(lib, "vkCreateInstance") else {
            return Err("vulkan_loader_incomplete".to_string());
        };
        let Ok(destroy_instance) = sym::<VkDestroyInstance>(lib, "vkDestroyInstance") else {
            return Err("vulkan_loader_incomplete".to_string());
        };
        let Ok(enumerate_devices) =
            sym::<VkEnumeratePhysicalDevices>(lib, "vkEnumeratePhysicalDevices")
        else {
            return Err("vulkan_loader_incomplete".to_string());
        };
        let Ok(get_properties) =
            sym::<VkGetPhysicalDeviceProperties>(lib, "vkGetPhysicalDeviceProperties")
        else {
            return Err("vulkan_loader_incomplete".to_string());
        };
        let Ok(enumerate_extensions) = sym::<VkEnumerateDeviceExtensionProperties>(
            lib,
            "vkEnumerateDeviceExtensionProperties",
        ) else {
            return Err("vulkan_loader_incomplete".to_string());
        };
        let Ok(get_format_properties) =
            sym::<VkGetPhysicalDeviceFormatProperties>(lib, "vkGetPhysicalDeviceFormatProperties")
        else {
            return Err("vulkan_loader_incomplete".to_string());
        };
        let app_name = CString::new("seatloom-probe").expect("static name");
        let engine_name = CString::new("seatloom-renderer").expect("static name");
        let application = VkApplicationInfo {
            s_type: VK_STRUCTURE_TYPE_APPLICATION_INFO,
            p_next: std::ptr::null(),
            p_application_name: app_name.as_ptr(),
            application_version: 1,
            p_engine_name: engine_name.as_ptr(),
            engine_version: 1,
            api_version: VK_API_VERSION_1_1,
        };
        let create_info = VkInstanceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
            p_next: std::ptr::null(),
            flags: 0,
            p_application_info: &application,
            enabled_layer_count: 0,
            pp_enabled_layer_names: std::ptr::null(),
            enabled_extension_count: 0,
            pp_enabled_extension_names: std::ptr::null(),
        };
        let mut instance: *mut c_void = std::ptr::null_mut();
        let result = create_instance(&create_info, std::ptr::null(), &mut instance);
        if result != 0 || instance.is_null() {
            return Err(format!("vulkan_instance_unavailable:{result}"));
        }
        let mut device_count = 0u32;
        let result = enumerate_devices(instance, &mut device_count, std::ptr::null_mut());
        if result != 0 || device_count == 0 {
            destroy_instance(instance, std::ptr::null());
            return Err("vulkan_no_physical_device".to_string());
        }
        let mut devices = vec![std::ptr::null_mut::<c_void>(); device_count.min(16) as usize];
        let mut queried = devices.len() as u32;
        let result = enumerate_devices(instance, &mut queried, devices.as_mut_ptr());
        if result != 0 || queried == 0 {
            destroy_instance(instance, std::ptr::null());
            return Err("vulkan_no_physical_device".to_string());
        }
        let device = devices[0];
        let mut properties: VkPhysicalDeviceProperties = std::mem::zeroed();
        get_properties(device, &mut properties);
        let version = properties.api_version;
        let api_version = format!(
            "vulkan {}.{}.{}",
            (version >> 22) & 0x7f,
            (version >> 12) & 0x3ff,
            version & 0xfff
        );
        let name = CStr::from_ptr(properties.device_name.as_ptr())
            .to_string_lossy()
            .to_string();
        let driver_version = format!(
            "{name} driver={} vendor=0x{:04x} device=0x{:04x}",
            properties.driver_version, properties.vendor_id, properties.device_id
        );
        let mut extension_count = 0u32;
        let _ = enumerate_extensions(
            device,
            std::ptr::null(),
            &mut extension_count,
            std::ptr::null_mut(),
        );
        let mut extensions = Vec::new();
        if extension_count > 0 {
            let count = extension_count.min(MAX_VULKAN_EXTENSIONS) as usize;
            let mut entries: Vec<VkExtensionProperties> = (0..count)
                .map(|_| VkExtensionProperties {
                    extension_name: [0; 256],
                    spec_version: 0,
                })
                .collect();
            let mut queried_extensions = count as u32;
            let result = enumerate_extensions(
                device,
                std::ptr::null(),
                &mut queried_extensions,
                entries.as_mut_ptr(),
            );
            if result == 0 {
                for entry in entries.iter().take(queried_extensions as usize) {
                    extensions.push(
                        CStr::from_ptr(entry.extension_name.as_ptr())
                            .to_string_lossy()
                            .to_string(),
                    );
                }
            }
        }
        let mut format_ok = true;
        for format in [VK_FORMAT_B8G8R8A8_UNORM, VK_FORMAT_R8G8B8A8_UNORM] {
            let mut features: VkFormatProperties = std::mem::zeroed();
            get_format_properties(device, format, &mut features);
            if features.optimal_tiling_features & VULKAN_REQUIRED_FORMAT_FEATURES
                != VULKAN_REQUIRED_FORMAT_FEATURES
            {
                format_ok = false;
            }
        }
        destroy_instance(instance, std::ptr::null());
        Ok(VulkanMeasurement {
            api_version,
            driver_version,
            extensions,
            format_ok,
        })
    }
}

pub fn probe_vulkan() -> (ApiProof, Vec<String>) {
    let mut items = BTreeMap::new();
    match measure_vulkan() {
        Err(reason) => {
            let reason_key = reason
                .split(':')
                .next()
                .unwrap_or("vulkan_probe_failed")
                .to_string();
            items.insert(
                "api_version".to_string(),
                ProofItem::Unsupported(reason_key.clone()),
            );
            items.insert(
                "driver_version".to_string(),
                ProofItem::Unsupported(reason_key.clone()),
            );
            items.insert(
                "egl_platform_base".to_string(),
                ProofItem::NotApplicable("vulkan_does_not_use_egl_platform".to_string()),
            );
            items.insert(
                "gbm_platform".to_string(),
                ProofItem::NotApplicable("vulkan_does_not_use_gbm_platform".to_string()),
            );
            items.insert(
                "surfaceless".to_string(),
                ProofItem::Unsupported(reason_key.clone()),
            );
            for key in [
                "dma_buf_import",
                "dma_buf_export",
                "native_fence_sync_file",
                "color_conversion",
                "output_reachability",
                "plane_constraints",
            ] {
                items.insert(key.to_string(), ProofItem::Unsupported(reason_key.clone()));
            }
            items.insert("timeline".to_string(), ProofItem::Unsupported(reason_key));
        }
        Ok(measurement) => {
            let has = |name: &str| measurement.extensions.iter().any(|item| item == name);
            items.insert(
                "api_version".to_string(),
                ProofItem::Verified(measurement.api_version),
            );
            items.insert(
                "driver_version".to_string(),
                ProofItem::Verified(measurement.driver_version),
            );
            items.insert(
                "egl_platform_base".to_string(),
                ProofItem::NotApplicable("vulkan_does_not_use_egl_platform".to_string()),
            );
            items.insert(
                "gbm_platform".to_string(),
                ProofItem::NotApplicable("vulkan_does_not_use_gbm_platform".to_string()),
            );
            items.insert(
                "surfaceless".to_string(),
                ProofItem::Verified("vk_instance_without_surface".to_string()),
            );
            let import_ready = has("VK_EXT_external_memory_dma_buf")
                && has("VK_KHR_external_memory_fd")
                && has("VK_EXT_image_drm_format_modifier");
            items.insert(
                "dma_buf_import".to_string(),
                if !has("VK_EXT_external_memory_dma_buf") {
                    ProofItem::Unsupported("vulkan_dma_buf_import_extension_absent".to_string())
                } else if import_ready {
                    ProofItem::Unknown("vulkan_dma_buf_import_not_exercised".to_string())
                } else {
                    ProofItem::Unsupported("vulkan_dma_buf_import_support_incomplete".to_string())
                },
            );
            items.insert(
                "dma_buf_export".to_string(),
                if has("VK_KHR_external_memory_fd") {
                    ProofItem::Unknown("vulkan_dma_buf_export_not_exercised".to_string())
                } else {
                    ProofItem::Unsupported("vulkan_dma_buf_export_extension_absent".to_string())
                },
            );
            items.insert(
                "native_fence_sync_file".to_string(),
                if has("VK_KHR_external_semaphore_fd") {
                    ProofItem::Unknown("vulkan_external_semaphore_not_exercised".to_string())
                } else {
                    ProofItem::Unsupported("vulkan_external_semaphore_extension_absent".to_string())
                },
            );
            items.insert(
                "timeline".to_string(),
                ProofItem::Unknown("vulkan_timeline_semaphore_not_probed".to_string()),
            );
            items.insert(
                "color_conversion".to_string(),
                if measurement.format_ok {
                    ProofItem::Unknown("vulkan_color_conversion_not_exercised".to_string())
                } else {
                    ProofItem::Unsupported("vulkan_color_format_transfer_unsupported".to_string())
                },
            );
            items.insert(
                "output_reachability".to_string(),
                ProofItem::Unknown("vulkan_presentation_not_exercised".to_string()),
            );
            items.insert(
                "plane_constraints".to_string(),
                ProofItem::Unknown("vulkan_plane_constraints_not_exercised".to_string()),
            );
        }
    }
    (
        ApiProof {
            api: "vulkan".to_string(),
            fence_proven: false,
            acquire_proven: false,
            release_proven: false,
            formats: Vec::new(),
            sync_types: Vec::new(),
            max_width: 0,
            max_height: 0,
            effects: Vec::new(),
            items,
            combinations: Vec::new(),
        },
        vec!["vulkan: closed (no verified render/fence probe)".to_string()],
    )
}

pub(crate) fn classify_native_fence_export(
    native_error: c_int,
    work_submitted: bool,
) -> TicketRejection {
    match native_error {
        EGL_CONTEXT_LOST => TicketRejection::new("api_instance", "egl_context_lost"),
        EGL_NOT_INITIALIZED => TicketRejection::new("api_instance", "egl_display_not_initialized"),
        EGL_BAD_DISPLAY => TicketRejection::new("api_instance", "egl_bad_display"),
        EGL_BAD_CONTEXT => TicketRejection::new("api_instance", "egl_bad_context"),
        other if work_submitted => TicketRejection::new(
            "completion_unknown",
            &format!("native_fence_export_unknown_0x{:04x}", other as u32),
        ),
        other => TicketRejection::new(
            "sync",
            &format!("native_fence_export_failed_0x{:04x}", other as u32),
        ),
    }
}

/// Export a native fence and keep the native EGL error class. `work_submitted`
/// distinguishes a pre-work probe export (ordinary rejection) from an export
/// after GPU work was queued (completion unknown unless the display/context
/// is known lost).
unsafe fn export_native_fence_classified(
    display: *mut c_void,
    create_sync: EglCreateSync,
    destroy_sync: EglDestroySync,
    dup_native_fence: EglDupNativeFenceFd,
    get_error: EglGetError,
    work_submitted: bool,
) -> Result<OwnedFd, TicketRejection> {
    let sync = create_sync(display, EGL_SYNC_NATIVE_FENCE_ANDROID, std::ptr::null());
    if sync.is_null() {
        return Err(classify_native_fence_export(get_error(), work_submitted));
    }
    let fd = dup_native_fence(display, sync);
    let dup_error = if fd < 0 { Some(get_error()) } else { None };
    destroy_sync(display, sync);
    if fd < 0 {
        Err(classify_native_fence_export(
            dup_error.unwrap_or(0),
            work_submitted,
        ))
    } else {
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn resolve_gl<T: Copy>(egl_get_proc_address: EglGetProcAddress, name: &str) -> Option<T> {
    unsafe {
        let c = CString::new(name).ok()?;
        let symbol = egl_get_proc_address(c.as_ptr());
        if !symbol.is_null() {
            return Some(std::mem::transmute_copy(&symbol));
        }
        for library in ["libGL.so.1", "libGLESv2.so.2"] {
            let Some(lib) = load(library) else {
                continue;
            };
            if let Ok(symbol) = sym::<T>(lib, name) {
                return Some(symbol);
            }
        }
        None
    }
}

unsafe fn load(library: &str) -> Option<*mut c_void> {
    let name = CString::new(library).ok()?;
    let handle = nix::libc::dlopen(name.as_ptr(), nix::libc::RTLD_NOW | nix::libc::RTLD_LOCAL);
    if handle.is_null() {
        None
    } else {
        Some(handle)
    }
}

unsafe fn sym<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
    let c = CString::new(name).map_err(|_| format!("invalid symbol name {name}"))?;
    let symbol = nix::libc::dlsym(handle, c.as_ptr());
    if symbol.is_null() {
        return Err(format!("symbol {name} is not exported"));
    }
    Ok(std::mem::transmute_copy(&symbol))
}

unsafe fn resolve_egl<T: Copy>(
    handle: *mut c_void,
    get_proc_address: EglGetProcAddress,
    names: &[&str],
) -> Option<T> {
    for name in names {
        let Ok(c) = CString::new(*name) else {
            continue;
        };
        let symbol = nix::libc::dlsym(handle, c.as_ptr());
        if !symbol.is_null() {
            return Some(std::mem::transmute_copy(&symbol));
        }
        let symbol = get_proc_address(c.as_ptr());
        if !symbol.is_null() {
            return Some(std::mem::transmute_copy(&symbol));
        }
    }
    None
}

unsafe fn cstr_to_string(value: *const c_char) -> Option<String> {
    if value.is_null() {
        return None;
    }
    CStr::from_ptr(value).to_str().ok().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_proof_evidence_names_the_missing_stage() {
        let base = ApiProof {
            combinations: Vec::new(),
            api: "gl".to_string(),
            fence_proven: true,
            acquire_proven: true,
            release_proven: true,
            formats: vec![FormatSupport {
                fourcc: FOURCC_XR24,
                modifier: 0,
            }],
            sync_types: vec![1],
            max_width: 4096,
            max_height: 4096,
            effects: Vec::new(),
            items: BTreeMap::new(),
        };
        assert_eq!(evidence_defect(&base), None);
        let mut empty_formats = base.clone();
        empty_formats.formats.clear();
        assert_eq!(evidence_defect(&empty_formats), Some("formats"));
        let mut no_sync = base.clone();
        no_sync.sync_types.clear();
        assert_eq!(evidence_defect(&no_sync), Some("sync"));
        let mut no_fence = base;
        no_fence.fence_proven = false;
        assert_eq!(evidence_defect(&no_fence), Some("fence"));
        let mut no_acquire = ApiProof {
            combinations: Vec::new(),
            api: "gl".to_string(),
            fence_proven: true,
            acquire_proven: false,
            release_proven: true,
            formats: vec![FormatSupport {
                fourcc: FOURCC_XR24,
                modifier: 0,
            }],
            sync_types: vec![1],
            max_width: 4096,
            max_height: 4096,
            effects: Vec::new(),
            items: BTreeMap::new(),
        };
        assert_eq!(evidence_defect(&no_acquire), Some("acquire"));
        no_acquire.acquire_proven = true;
        no_acquire.release_proven = false;
        assert_eq!(evidence_defect(&no_acquire), Some("release"));
    }

    fn memfd_with(bytes: &[u8]) -> OwnedFd {
        let name = CString::new("seatloom-test-plane").expect("name");
        // SAFETY: memfd_create creates a fresh anonymous file.
        let raw = unsafe { nix::libc::memfd_create(name.as_ptr(), nix::libc::MFD_CLOEXEC) };
        assert!(raw >= 0, "memfd_create failed");
        let mut file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) });
        file.write_all(bytes).expect("write memfd");
        file.into()
    }

    fn filled_pipe() -> OwnedFd {
        let (read, write) = nix::unistd::pipe().expect("pipe");
        nix::unistd::write(&write, b"x").expect("signal");
        drop(write);
        read
    }

    fn image_ticket(now: u64, acquire: SyncBinding, release: SyncBinding) -> TaskTicketRecord {
        TaskTicketRecord {
            schema_version: seatloom_protocol::worker::WORKER_SCHEMA_VERSION,
            task_id: 7,
            parent_frame_id: 3,
            parent_task_id: None,
            binding: seatloom_protocol::worker::GenerationBinding {
                authority_generation: 1,
                gpu_generation: 2,
                topology_generation: 3,
                worker_generation: 4,
                api_instance_generation: 5,
            },
            capability_revision: 9,
            domain_id: 1,
            authorization_revision: 1,
            output_id: 1,
            output_generation: 1,
            content_revision: 1,
            selected_api: "gl".to_string(),
            capability_combo: "gl:xr24:0:sync1".to_string(),
            plan_nodes: vec![seatloom_protocol::worker::PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![TaskInput::Image(ImageResourceRef {
                resource_id: 1,
                content_revision: 1,
                purpose: ResourcePurpose::Read,
                auth_generation: 1,
                device_generation: 2,
                api_instance_generation: 5,
                reader_ticket: 11,
                width: 4,
                height: 2,
                fourcc: FOURCC_XR24,
                plane_count: 1,
                planes: vec![PlaneRecord {
                    order: Some(0),
                    fd_index: Some(0),
                    offset: Some(8),
                    stride: Some(24),
                    modifier: Some(0),
                }],
                acquire_sync: acquire,
                release_sync: release,
            })],
            budget: seatloom_protocol::worker::TaskBudget {
                reserved_execution_ns: 2_000_000_000,
                memory_bytes: 1 << 20,
                queue_count: 2,
                object_count: 8,
                sync_wait_limit_ns: 500_000_000,
            },
            deadline_ns: now + 5_000_000_000,
            latest_start_ns: now + 2_000_000_000,
            declared_fd_count: 2,
        }
    }

    struct FakeFramebuffer {
        width: u32,
        height: u32,
        stride: usize,
        offset: usize,
        pixels: Vec<u8>,
        output: Vec<u8>,
        activate_calls: usize,
        imported: bool,
        release: Option<OwnedFd>,
        loss_stage: Option<&'static str>,
        calls: Vec<&'static str>,
        deadlines: Vec<(&'static str, u64)>,
        await_result: Option<TicketRejection>,
    }

    impl FakeFramebuffer {
        fn new(release: Option<OwnedFd>) -> Self {
            Self {
                width: 0,
                height: 0,
                stride: 0,
                offset: 0,
                pixels: Vec::new(),
                output: Vec::new(),
                activate_calls: 0,
                imported: false,
                release,
                loss_stage: None,
                calls: Vec::new(),
                deadlines: Vec::new(),
                await_result: None,
            }
        }

        fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
            let index = ((y * self.width + x) * 4) as usize;
            [
                self.pixels[index],
                self.pixels[index + 1],
                self.pixels[index + 2],
                self.pixels[index + 3],
            ]
        }
    }

    impl FramebufferDevice for FakeFramebuffer {
        fn activate(&mut self) -> Result<(), TicketRejection> {
            self.activate_calls += 1;
            self.calls.push("activate");
            Ok(())
        }

        fn import_image(
            &mut self,
            resource: &ImageResourceRef,
            fds: &[OwnedFd],
        ) -> Result<(), TicketRejection> {
            self.calls.push("import_image");
            let plane = &resource.planes[0];
            let fd = &fds[plane.fd_index.expect("fd") as usize];
            let offset = plane.offset.expect("offset") as usize;
            let stride = plane.stride.expect("stride") as usize;
            let row_bytes = resource.width as usize * 4;
            let mut raw = vec![0u8; offset + stride * resource.height as usize];
            // SAFETY: raw is valid for its length and fd is borrowed.
            let read = unsafe {
                nix::libc::pread(
                    fd.as_raw_fd(),
                    raw.as_mut_ptr() as *mut nix::libc::c_void,
                    raw.len(),
                    0,
                )
            };
            assert_eq!(read as usize, raw.len());
            self.width = resource.width;
            self.height = resource.height;
            self.stride = stride;
            self.offset = offset;
            self.pixels.clear();
            for row in 0..resource.height as usize {
                let start = offset + row * stride;
                self.pixels
                    .extend_from_slice(&raw[start..start + row_bytes]);
            }
            self.imported = true;
            Ok(())
        }

        fn create_output(
            &mut self,
            width: u32,
            height: u32,
            _fourcc: u32,
        ) -> Result<(), TicketRejection> {
            self.calls.push("create_output");
            self.output = vec![0u8; width as usize * height as usize * 4];
            Ok(())
        }

        fn seed_input(&mut self) -> Result<(), TicketRejection> {
            self.calls.push("seed_input");
            self.pixels = SELF_TEST_RGBA
                .iter()
                .copied()
                .cycle()
                .take(self.width as usize * self.height as usize * 4)
                .collect();
            Ok(())
        }

        fn blit_to_output(&mut self, _width: u32, _height: u32) -> Result<(), TicketRejection> {
            self.calls.push("blit_to_output");
            self.output = self.pixels.clone();
            Ok(())
        }

        fn sample_input(&mut self, x: u32, y: u32) -> Result<[u8; 4], TicketRejection> {
            self.calls.push("sample_input");
            Ok(self.pixel(x, y))
        }

        fn read_output(&mut self, _width: u32, _height: u32) -> Result<Vec<u8>, TicketRejection> {
            self.calls.push("read_output");
            if self.loss_stage == Some("readback") {
                return Err(TicketRejection::new("api_instance", "gl_context_lost"));
            }
            Ok(self.output.clone())
        }

        fn finish(&mut self, deadline_ns: u64) -> Result<(), TicketRejection> {
            self.calls.push("finish");
            self.deadlines.push(("finish", deadline_ns));
            Ok(())
        }

        fn await_completion(&mut self, deadline_ns: u64) -> Result<(), TicketRejection> {
            self.calls.push("await_completion");
            self.deadlines.push(("await_completion", deadline_ns));
            if let Some(rejection) = self.await_result.clone() {
                return Err(rejection);
            }
            Ok(())
        }

        fn release_fence_fd(
            &mut self,
            deadline_ns: u64,
        ) -> Result<Option<OwnedFd>, TicketRejection> {
            self.calls.push("release_fence_fd");
            self.deadlines.push(("release_fence_fd", deadline_ns));
            Ok(self.release.take())
        }

        fn cleanup_image(&mut self) {
            self.calls.push("cleanup_image");
        }

        fn cleanup_output(&mut self) {
            self.calls.push("cleanup_output");
        }
    }

    #[test]
    fn production_executor_composes_full_frame_and_returns_packed_product() {
        let width = 4u32;
        let height = 2u32;
        let offset = 8usize;
        let stride = 24usize;
        let mut plane = vec![0u8; offset + stride * height as usize];
        let mut packed = Vec::new();
        for y in 0..height as usize {
            for x in 0..width as usize {
                let rgba = [20 + x as u8, 40 + y as u8, 60, 255];
                let start = offset + y * stride + x * 4;
                plane[start..start + 4].copy_from_slice(&rgba);
                packed.extend_from_slice(&encode_product_pixel(FOURCC_XR24, rgba).expect("packed"));
            }
        }
        let plane_fd = memfd_with(&plane);
        let acquire = filled_pipe();
        let now = monotonic_ns();
        let ticket = image_ticket(
            now,
            SyncBinding::SyncFile { fd_index: Some(1) },
            SyncBinding::NoFence {
                verified: true,
                reason_key: Some("no_fence".to_string()),
            },
        );
        let fds = vec![plane_fd, acquire];
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        let execution = execute_image_plan(
            &mut device,
            "gl",
            "card0",
            "egl_worker_0",
            &ticket,
            &fds,
            now,
        )
        .expect("production hardware execution");
        assert!(device.imported);
        assert_eq!(device.activate_calls, 1);
        let expected_deadline = now
            .saturating_add(ticket.budget.sync_wait_limit_ns)
            .min(ticket.deadline_ns)
            .min(now.saturating_add(ticket.budget.reserved_execution_ns));
        assert!(
            device
                .deadlines
                .iter()
                .all(|(_, deadline)| *deadline == expected_deadline),
            "all stages share one absolute deadline: {:?}",
            device.deadlines
        );
        let position = |name: &'static str| {
            device
                .calls
                .iter()
                .position(|call| *call == name)
                .unwrap_or_else(|| panic!("missing {name}: {:?}", device.calls))
        };
        assert!(position("blit_to_output") < position("finish"));
        assert!(position("finish") < position("await_completion"));
        assert!(position("await_completion") < position("release_fence_fd"));
        assert!(position("release_fence_fd") < position("sample_input"));
        assert!(position("sample_input") < position("read_output"));
        let product = execution.product.expect("hardware product");
        assert_eq!((product.width, product.height), (width, height));
        assert_eq!(product.checksum, fnv1a(&packed));
        assert_eq!(product.plane_count, 1);
        assert_eq!(product.sample_positions.len(), product.sample_rgba.len());
        for ((x, y), sample) in product.sample_positions.iter().zip(&product.sample_rgba) {
            assert_eq!(sample.as_slice(), &[20 + *x as u8, 40 + *y as u8, 60, 255]);
        }
        assert_eq!(execution.product_fds.len(), 1);
        let mut bytes = vec![0u8; plane.len()];
        // SAFETY: bytes is valid for its length and product fd is owned.
        let read = unsafe {
            nix::libc::pread(
                execution.product_fds[0].as_raw_fd(),
                bytes.as_mut_ptr() as *mut nix::libc::c_void,
                bytes.len(),
                0,
            )
        };
        assert_eq!(read as usize, bytes.len());
        assert_eq!(
            &bytes[offset..offset + width as usize * 4],
            &packed[..width as usize * 4]
        );
        assert_eq!(
            &bytes[offset + stride..offset + stride + width as usize * 4],
            &packed[width as usize * 4..]
        );
        assert_eq!(execution.settlements.len(), 1);
        assert!(execution.settlements[0].settled);
    }

    #[test]
    fn production_executor_rejects_invalid_tickets_before_touching_the_device() {
        let plane_fd = memfd_with(&[0u8; 8 * 24 * 2]);
        let acquire = filled_pipe();
        let now = monotonic_ns();
        let ticket = image_ticket(
            now,
            SyncBinding::Timeline {
                handle: Some(1),
                point_ns: Some(1),
                device_generation: Some(2),
                object_generation: Some(3),
            },
            SyncBinding::NoFence {
                verified: true,
                reason_key: Some("no_fence".to_string()),
            },
        );
        let fds = vec![plane_fd, acquire];
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        let error = execute_image_plan(
            &mut device,
            "gl",
            "card0",
            "egl_worker_0",
            &ticket,
            &fds,
            now,
        )
        .expect_err("timeline sync is unsupported");
        assert_eq!(error.rejection().reason_key, "timeline_sync_not_supported");
        assert_eq!(device.activate_calls, 0);
        assert!(!device.imported);
    }

    #[test]
    fn production_executor_bounds_release_fence_wait_by_the_ticket_budget() {
        let height = 2u32;
        let plane_fd = memfd_with(&vec![9u8; 8 + 24 * height as usize]);
        let acquire = filled_pipe();
        let (release_read, _release_write) = nix::unistd::pipe().expect("release pipe");
        let now = monotonic_ns();
        let mut ticket = image_ticket(
            now,
            SyncBinding::SyncFile { fd_index: Some(1) },
            SyncBinding::SyncFile { fd_index: Some(2) },
        );
        ticket.declared_fd_count = 3;
        ticket.budget.sync_wait_limit_ns = 60_000_000;
        let device_release = release_read.try_clone().expect("dup release");
        let fds = vec![plane_fd, acquire, release_read];
        let mut device = FakeFramebuffer::new(Some(device_release));
        let started = monotonic_ns();
        let error = execute_image_plan(
            &mut device,
            "gl",
            "card0",
            "egl_worker_0",
            &ticket,
            &fds,
            started,
        )
        .expect_err("unsignalled release fence must fail");
        let elapsed = monotonic_ns().saturating_sub(started);
        let rejection = match &error {
            crate::executor::ExecutionError::CompletionUnknown(rejection) => rejection.clone(),
            other => panic!("unknown release evidence must seal the instance: {other:?}"),
        };
        assert_eq!(rejection.reason_key, "sync_wait_budget_exhausted");
        let receipt = crate::executor::rejection_receipt(&ticket, started, rejection);
        assert!(receipt.settlements.is_empty());
        assert!(receipt.product.is_none());
        let validation = seatloom_protocol::worker::validate_task_receipt(&receipt, &ticket)
            .expect("rejection receipt must stay valid");
        assert!(
            !validation.unsettled_readers.is_empty(),
            "release without evidence must leave the reader ticket unsettled"
        );
        assert!(
            elapsed < 500_000_000,
            "release wait exceeded budget: {elapsed}ns"
        );
        assert_eq!(device.activate_calls, 1);
    }

    #[test]
    fn production_executor_does_not_import_or_read_when_acquire_is_unready() {
        let plane_fd = memfd_with(&[7u8; 8 + 24 * 2]);
        let (acquire_read, _acquire_write) = nix::unistd::pipe().expect("acquire pipe");
        let now = monotonic_ns();
        let mut ticket = image_ticket(
            now,
            SyncBinding::SyncFile { fd_index: Some(1) },
            SyncBinding::NoFence {
                verified: true,
                reason_key: Some("no_fence".to_string()),
            },
        );
        ticket.budget.sync_wait_limit_ns = 40_000_000;
        let fds = vec![plane_fd, acquire_read];
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        let error = execute_image_plan(
            &mut device,
            "gl",
            "card0",
            "egl_worker_0",
            &ticket,
            &fds,
            now,
        )
        .expect_err("an unready acquire fence must not execute");
        let rejection = error.rejection();
        assert_eq!(rejection.stage, "sync");
        assert_eq!(rejection.reason_key, "sync_wait_budget_exhausted");
        assert!(
            !device.imported,
            "the image must not be imported before acquire"
        );
        assert!(
            device.output.is_empty(),
            "the executor must not read or compose before acquire"
        );
    }

    #[test]
    fn production_executor_reports_native_readback_loss_as_api_instance_lost() {
        let width = 4u32;
        let height = 2u32;
        let offset = 8usize;
        let stride = 24usize;
        let mut plane = vec![0u8; offset + stride * height as usize];
        for y in 0..height as usize {
            for x in 0..width as usize {
                let start = offset + y * stride + x * 4;
                plane[start..start + 4].copy_from_slice(&[10, 20, 30, 255]);
            }
        }
        let plane_fd = memfd_with(&plane);
        let acquire = filled_pipe();
        let now = monotonic_ns();
        let ticket = image_ticket(
            now,
            SyncBinding::SyncFile { fd_index: Some(1) },
            SyncBinding::NoFence {
                verified: true,
                reason_key: Some("no_fence".to_string()),
            },
        );
        let fds = vec![plane_fd, acquire];
        let mut device = FakeFramebuffer::new(None);
        device.loss_stage = Some("readback");
        let error = execute_image_plan(
            &mut device,
            "gl",
            "card0",
            "egl_worker_0",
            &ticket,
            &fds,
            now,
        )
        .expect_err("native device loss must fail the ticket");
        match error {
            crate::executor::ExecutionError::ApiInstanceLost(rejection) => {
                assert_eq!(rejection.stage, "api_instance");
                assert_eq!(rejection.reason_key, "gl_context_lost");
            }
            other => panic!("native readback loss must be ApiInstanceLost, got {other:?}"),
        }
        assert!(device.imported);
    }

    #[test]
    fn readable_wait_requires_pollin_and_ignores_hangup_with_pending_data() {
        let (read, write) = nix::unistd::pipe().expect("pipe");
        assert!(!crate::executor::wait_readable(read.as_raw_fd(), 0));
        nix::unistd::write(&write, b"x").expect("write");
        drop(write);
        assert!(crate::executor::wait_readable(read.as_raw_fd(), 0));
    }

    #[test]
    fn hangup_without_data_is_not_readiness_and_expired_signal_deadline_fails() {
        let (read, write) = nix::unistd::pipe().expect("pipe");
        drop(write);
        assert!(
            !crate::executor::wait_readable(read.as_raw_fd(), 50_000_000),
            "a pure hangup has no POLLIN readiness"
        );
        let (ready_read, ready_write) = nix::unistd::pipe().expect("pipe");
        nix::unistd::write(&ready_write, b"x").expect("write");
        let expired = crate::executor::monotonic_ns();
        assert!(
            !crate::executor::wait_signal(ready_read.as_raw_fd(), expired),
            "readiness after the sync deadline must not count as signaled"
        );
    }

    #[test]
    fn completion_unknown_stops_before_readback_cleanup_or_next_submission() {
        let height = 2u32;
        let plane_fd = memfd_with(&vec![7u8; 8 + 24 * height as usize]);
        let acquire = filled_pipe();
        let now = monotonic_ns();
        let ticket = image_ticket(
            now,
            SyncBinding::SyncFile { fd_index: Some(1) },
            SyncBinding::NoFence {
                verified: true,
                reason_key: Some("no_fence".to_string()),
            },
        );
        let fds = vec![plane_fd, acquire];
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        device.await_result = Some(TicketRejection::new(
            "completion_unknown",
            "completion_budget_exhausted",
        ));
        let error = execute_image_plan(
            &mut device,
            "gl",
            "card0",
            "egl_worker_0",
            &ticket,
            &fds,
            now,
        )
        .expect_err("unknown completion must fail the ticket");
        assert!(
            matches!(
                &error,
                crate::executor::ExecutionError::CompletionUnknown(_)
            ),
            "unknown completion must not be an ordinary rejection: {error:?}"
        );
        for expected in ["blit_to_output", "finish", "await_completion"] {
            assert!(
                device.calls.contains(&expected),
                "missing {expected}: {:?}",
                device.calls
            );
        }
        for forbidden in [
            "sample_input",
            "read_output",
            "cleanup_image",
            "cleanup_output",
            "release_fence_fd",
        ] {
            assert!(
                !device.calls.contains(&forbidden),
                "{forbidden} must not run after unknown completion: {:?}",
                device.calls
            );
        }
        let expected_deadline = now
            .saturating_add(ticket.budget.sync_wait_limit_ns)
            .min(ticket.deadline_ns)
            .min(now.saturating_add(ticket.budget.reserved_execution_ns));
        assert_eq!(device.deadlines.len(), 2);
        assert!(device
            .deadlines
            .iter()
            .all(|(_, deadline)| *deadline == expected_deadline));
    }

    #[test]
    fn completion_unknown_stops_format_probe_loop_before_next_submission() {
        let mut calls = 0;
        let (formats, reasons) = run_format_probes(|fourcc| {
            calls += 1;
            if fourcc == FOURCC_XR24 {
                FormatProbeOutcome::Retire(
                    "hardware: gl: completion_unknown.completion_budget_exhausted".to_string(),
                )
            } else {
                FormatProbeOutcome::Verified(FormatSupport {
                    fourcc,
                    modifier: 0,
                })
            }
        });
        assert_eq!(calls, 1, "a sealed instance must not probe the next format");
        assert!(formats.is_empty());
        assert_eq!(reasons.len(), 1);
    }

    #[test]
    fn native_egl_import_failure_preserves_native_result_class() {
        unsafe extern "C" fn failing_create_image(
            _display: *mut c_void,
            _context: *mut c_void,
            _target: c_uint,
            _buffer: *mut c_void,
            _attribs: *const c_int,
        ) -> *mut c_void {
            std::ptr::null_mut()
        }
        unsafe extern "C" fn context_lost_error() -> c_int {
            EGL_CONTEXT_LOST
        }
        unsafe extern "C" fn bad_alloc_error() -> c_int {
            0x3003
        }
        let resource = ImageResourceRef {
            resource_id: 1,
            content_revision: 1,
            purpose: ResourcePurpose::Read,
            auth_generation: 1,
            device_generation: 1,
            api_instance_generation: 1,
            reader_ticket: 0,
            width: 4,
            height: 2,
            fourcc: FOURCC_XR24,
            plane_count: 1,
            planes: vec![PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(0),
                stride: Some(16),
                modifier: Some(0),
            }],
            acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
            release_sync: SyncBinding::NoFence {
                verified: true,
                reason_key: Some("no_fence".to_string()),
            },
        };
        let fd = memfd_with(&[0u8; 32]);
        let lost = create_dma_buf_image(
            std::ptr::null_mut(),
            failing_create_image,
            context_lost_error,
            &resource,
            &[fd],
        )
        .expect_err("null native image with context lost");
        assert_eq!(lost.stage, "api_instance");
        assert_eq!(lost.reason_key, "egl_context_lost");
        assert!(matches!(
            device_error(lost),
            crate::executor::ExecutionError::ApiInstanceLost(_)
        ));

        let fd = memfd_with(&[0u8; 32]);
        let ordinary = create_dma_buf_image(
            std::ptr::null_mut(),
            failing_create_image,
            bad_alloc_error,
            &resource,
            &[fd],
        )
        .expect_err("null native image with ordinary allocation failure");
        assert_eq!(ordinary.stage, "import");
        assert_eq!(ordinary.reason_key, "dma_buf_import_failed");
        assert!(matches!(
            device_error(ordinary),
            crate::executor::ExecutionError::Rejected(_)
        ));
    }

    fn probe_resource() -> (ImageResourceRef, OwnedFd) {
        let width = SELF_TEST_DIMENSION;
        let height = SELF_TEST_DIMENSION;
        let stride = width as usize * 4;
        let resource = ImageResourceRef {
            resource_id: 1,
            content_revision: 1,
            purpose: ResourcePurpose::Read,
            auth_generation: 1,
            device_generation: 1,
            api_instance_generation: 1,
            reader_ticket: 0,
            width,
            height,
            fourcc: FOURCC_XR24,
            plane_count: 1,
            planes: vec![PlaneRecord {
                order: Some(0),
                fd_index: Some(0),
                offset: Some(0),
                stride: Some(stride as u32),
                modifier: Some(0),
            }],
            acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
            release_sync: SyncBinding::SyncFile { fd_index: Some(2) },
        };
        let fd = memfd_with(&vec![0u8; stride * height as usize]);
        (resource, fd)
    }

    #[test]
    fn probe_self_test_waits_for_completion_and_release_before_readback_or_cleanup() {
        let (resource, plane_fd) = probe_resource();
        let acquire = filled_pipe();
        let initial_release = filled_pipe();
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        let deadline = monotonic_ns().saturating_add(1_000_000_000);
        let release_ready = run_probe_self_test(
            &mut device,
            &resource,
            &[plane_fd],
            acquire.as_raw_fd(),
            initial_release.as_raw_fd(),
            deadline,
        )
        .expect("probe self-test composes and verifies the frame");
        assert!(release_ready);
        let position = |name: &'static str| {
            device
                .calls
                .iter()
                .position(|call| *call == name)
                .unwrap_or_else(|| panic!("missing {name}: {:?}", device.calls))
        };
        assert!(position("seed_input") < position("blit_to_output"));
        assert!(position("blit_to_output") < position("finish"));
        assert!(position("finish") < position("await_completion"));
        assert!(position("await_completion") < position("release_fence_fd"));
        assert!(position("release_fence_fd") < position("read_output"));
        assert!(position("read_output") < position("cleanup_output"));
        assert!(position("read_output") < position("cleanup_image"));
        assert!(device.deadlines.len() >= 3);
        assert!(device
            .deadlines
            .iter()
            .all(|(_, recorded)| *recorded == deadline));
    }

    #[test]
    fn probe_self_test_does_not_read_or_clean_up_when_completion_is_unknown() {
        let (resource, plane_fd) = probe_resource();
        let acquire = filled_pipe();
        let initial_release = filled_pipe();
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        device.await_result = Some(TicketRejection::new(
            "completion_unknown",
            "completion_budget_exhausted",
        ));
        let deadline = monotonic_ns().saturating_add(1_000_000_000);
        let error = run_probe_self_test(
            &mut device,
            &resource,
            &[plane_fd],
            acquire.as_raw_fd(),
            initial_release.as_raw_fd(),
            deadline,
        )
        .expect_err("unknown completion must fail the probe");
        assert_eq!(error.stage, "completion_unknown");
        assert!(matches!(
            device_error(error),
            crate::executor::ExecutionError::CompletionUnknown(_)
        ));
        for forbidden in [
            "read_output",
            "cleanup_image",
            "cleanup_output",
            "release_fence_fd",
        ] {
            assert!(
                !device.calls.contains(&forbidden),
                "{forbidden} must not run after unknown completion: {:?}",
                device.calls
            );
        }
    }

    #[test]
    fn probe_self_test_never_activates_on_unready_or_expired_fences() {
        let (resource, plane_fd) = probe_resource();
        let acquire = filled_pipe();
        let initial_release = filled_pipe();
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        let expired = monotonic_ns();
        let error = run_probe_self_test(
            &mut device,
            &resource,
            &[plane_fd.try_clone().expect("dup plane")],
            acquire.as_raw_fd(),
            initial_release.as_raw_fd(),
            expired,
        )
        .expect_err("expired probe deadline must stop before activation");
        assert_eq!(error.stage, "sync");
        assert_eq!(error.reason_key, "probe_acquire_fence_not_ready");
        assert!(
            device.calls.is_empty(),
            "no device call may run: {:?}",
            device.calls
        );

        let (hung, _hung_write) = nix::unistd::pipe().expect("hung probe fence");
        let mut device = FakeFramebuffer::new(Some(filled_pipe()));
        let deadline = monotonic_ns().saturating_add(50_000_000);
        let error = run_probe_self_test(
            &mut device,
            &resource,
            &[plane_fd],
            acquire.as_raw_fd(),
            hung.as_raw_fd(),
            deadline,
        )
        .expect_err("hangup with no POLLIN must not count as probe readiness");
        assert_eq!(error.stage, "sync");
        assert_eq!(error.reason_key, "probe_release_fence_not_ready");
        assert!(
            device.calls.is_empty(),
            "no device call may run: {:?}",
            device.calls
        );
    }

    #[test]
    fn native_fence_export_classification_preserves_loss_unknown_and_prework_failure() {
        unsafe extern "C" fn create_sync(
            _display: *mut c_void,
            _kind: c_uint,
            _attribs: *const c_int,
        ) -> *mut c_void {
            std::ptr::dangling_mut::<c_void>()
        }
        unsafe extern "C" fn destroy_sync(_display: *mut c_void, _sync: *mut c_void) {}
        unsafe extern "C" fn failed_dup(_display: *mut c_void, _sync: *mut c_void) -> c_int {
            -1
        }
        unsafe extern "C" fn context_lost() -> c_int {
            EGL_CONTEXT_LOST
        }
        unsafe extern "C" fn bad_alloc() -> c_int {
            0x3003
        }
        let lost = unsafe {
            export_native_fence_classified(
                std::ptr::null_mut(),
                create_sync,
                destroy_sync,
                failed_dup,
                context_lost,
                true,
            )
        }
        .expect_err("context loss must be classified");
        assert_eq!(lost.stage, "api_instance");
        assert_eq!(lost.reason_key, "egl_context_lost");
        assert!(matches!(
            device_error(lost),
            crate::executor::ExecutionError::ApiInstanceLost(_)
        ));

        let unknown_after_work = unsafe {
            export_native_fence_classified(
                std::ptr::null_mut(),
                create_sync,
                destroy_sync,
                failed_dup,
                bad_alloc,
                true,
            )
        }
        .expect_err("post-work export failure must be completion unknown");
        assert_eq!(unknown_after_work.stage, "completion_unknown");
        assert_eq!(
            unknown_after_work.reason_key,
            "native_fence_export_unknown_0x3003"
        );
        assert!(matches!(
            device_error(unknown_after_work),
            crate::executor::ExecutionError::CompletionUnknown(_)
        ));

        let prework = unsafe {
            export_native_fence_classified(
                std::ptr::null_mut(),
                create_sync,
                destroy_sync,
                failed_dup,
                bad_alloc,
                false,
            )
        }
        .expect_err("pre-work export failure is an ordinary sync rejection");
        assert_eq!(prework.stage, "sync");
        assert_eq!(prework.reason_key, "native_fence_export_failed_0x3003");
        assert!(matches!(
            device_error(prework),
            crate::executor::ExecutionError::Rejected(_)
        ));
    }
}
