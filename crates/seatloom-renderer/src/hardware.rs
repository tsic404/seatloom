//! Real hardware capability probe. EGL, GBM and OpenGL are loaded from the
//! host libraries; a capability is reported only after the corresponding
//! operation actually executed, and everything unverified is closed with the
//! reason that prevented verification.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_float, c_int, c_uint, c_void};

use crate::software::{ApiProof, FormatSupport, FOURCC_AR24, FOURCC_XR24, MAX_DIMENSION};

const EGL_PLATFORM_GBM_KHR: c_uint = 0x31D7;
const EGL_NONE: c_int = 0x3038;
const EGL_RENDERABLE_TYPE: c_int = 0x3040;
const EGL_OPENGL_BIT: c_int = 0x0008;
const EGL_OPENGL_ES2_BIT: c_int = 0x0004;
const EGL_OPENGL_ES3_BIT: c_int = 0x0040;
const EGL_WIDTH: c_int = 0x3057;
const EGL_HEIGHT: c_int = 0x3056;
const EGL_EXTENSIONS: c_int = 0x3055;
const EGL_OPENGL_API: c_uint = 0x30A2;
const EGL_OPENGL_ES_API: c_uint = 0x30A0;
const EGL_CONTEXT_MAJOR_VERSION: c_int = 0x3098;
const EGL_CONTEXT_MINOR_VERSION: c_int = 0x30FB;
const EGL_SYNC_NATIVE_FENCE_ANDROID: c_uint = 0x3144;
const EGL_SYNC_NATIVE_FENCE_FD_ANDROID: c_int = 0x3145;
const EGL_CONDITION_SATISFIED_KHR: c_int = 0x30F6;
const EGL_LINUX_DMA_BUF_EXT: c_uint = 0x3270;
const EGL_LINUX_DRM_FOURCC_EXT: c_uint = 0x3271;
const EGL_DMA_BUF_PLANE0_FD_EXT: c_uint = 0x3272;
const EGL_DMA_BUF_PLANE0_OFFSET_EXT: c_uint = 0x3273;
const EGL_DMA_BUF_PLANE0_PITCH_EXT: c_uint = 0x3274;
const EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT: c_uint = 0x3443;
const EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT: c_uint = 0x3444;
const GBM_BO_USE_RENDERING: c_uint = 0x2;
const GBM_BO_USE_LINEAR: c_uint = 0x8;
const GL_COLOR_BUFFER_BIT: c_uint = 0x0000_4000;
const GL_MAX_TEXTURE_SIZE: c_uint = 0x0D33;
const GL_VERSION: c_uint = 0x1F02;
const DRM_FORMAT_MOD_INVALID: u64 = (1u64 << 56) - 1;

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
type EglClientWaitSync = unsafe extern "C" fn(*mut c_void, *mut c_void, c_uint, u64) -> c_int;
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

type GlGetString = unsafe extern "C" fn(c_uint) -> *const c_char;
type GlGetIntegerv = unsafe extern "C" fn(c_uint, *mut c_int);
type GlViewport = unsafe extern "C" fn(c_int, c_int, c_int, c_int);
type GlClearColor = unsafe extern "C" fn(c_float, c_float, c_float, c_float);
type GlClear = unsafe extern "C" fn(c_uint);
type GlFinish = unsafe extern "C" fn();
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

/// A hardware proof is only admissible when every capability it claims was
/// actually exercised. The defect names the missing evidence stage so the
/// daemon can report why a Worker stayed closed.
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

struct Probe {
    proofs: Vec<ApiProof>,
    reasons: Vec<String>,
}

impl Probe {
    fn new() -> Self {
        Probe {
            proofs: Vec::new(),
            reasons: Vec::new(),
        }
    }

    fn close(&mut self, reason: impl Into<String>) {
        self.reasons.push(reason.into());
    }
}

pub fn probe(render_node: Option<&str>) -> (Vec<ApiProof>, Vec<String>) {
    let Some(render_node) = render_node else {
        return (
            Vec::new(),
            vec!["hardware: no render node is authorized for this Worker".to_string()],
        );
    };
    match probe_render_node(render_node) {
        Ok(mut output) => {
            // Vulkan is reported closed until a full render/fence proof exists.
            output
                .reasons
                .push("vulkan: closed (no verified render/fence probe)".to_string());
            (output.proofs, output.reasons)
        }
        Err(reason) => (Vec::new(), vec![reason]),
    }
}

fn probe_render_node(render_node: &str) -> Result<Probe, String> {
    let mut probe = Probe::new();
    let path = CString::new(format!("/dev/dri/{render_node}"))
        .map_err(|_| "hardware: invalid render node name".to_string())?;
    let fd = unsafe { nix::libc::open(path.as_ptr(), nix::libc::O_RDWR | nix::libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!("hardware: cannot open render node {render_node}"));
    }
    unsafe {
        let Some(gbm_lib) = load("libgbm.so.1") else {
            let _ = nix::libc::close(fd);
            return Err("hardware: libgbm.so.1 is not available".to_string());
        };
        let gbm_create_device = sym::<GbmCreateDevice>(gbm_lib, "gbm_create_device")?;
        let gbm_destroy_device = sym::<GbmDestroyDevice>(gbm_lib, "gbm_device_destroy")?;
        let gbm_bo_create = sym::<GbmBoCreate>(gbm_lib, "gbm_bo_create")?;
        let gbm_bo_destroy = sym::<GbmBoDestroy>(gbm_lib, "gbm_bo_destroy")?;
        let gbm_bo_get_fd = sym::<GbmBoGetFd>(gbm_lib, "gbm_bo_get_fd")?;
        let gbm_bo_get_stride = sym::<GbmBoGetStride>(gbm_lib, "gbm_bo_get_stride")?;
        let gbm_bo_get_offset = sym::<GbmBoGetOffset>(gbm_lib, "gbm_bo_get_offset")?;
        let gbm_bo_get_modifier = sym::<GbmBoGetModifier>(gbm_lib, "gbm_bo_get_modifier")?;
        let gbm = gbm_create_device(fd);
        if gbm.is_null() {
            let _ = nix::libc::close(fd);
            return Err("hardware: GBM device creation failed".to_string());
        }
        let Some(egl_lib) = load("libEGL.so.1") else {
            let _ = (gbm_destroy_device(gbm), nix::libc::close(fd));
            return Err("hardware: libEGL.so.1 is not available".to_string());
        };
        let egl_get_proc_address = sym::<EglGetProcAddress>(egl_lib, "eglGetProcAddress")?;
        let egl_get_platform_display = resolve_egl::<EglGetPlatformDisplay>(
            egl_lib,
            egl_get_proc_address,
            &["eglGetPlatformDisplay", "eglGetPlatformDisplayEXT"],
        )
        .ok_or_else(|| "hardware: eglGetPlatformDisplay is not available".to_string())?;
        let egl_initialize = sym::<EglInitialize>(egl_lib, "eglInitialize")?;
        let egl_query_string = sym::<EglQueryString>(egl_lib, "eglQueryString")?;
        let egl_bind_api = sym::<EglBindApi>(egl_lib, "eglBindAPI")?;
        let egl_choose_config = sym::<EglChooseConfig>(egl_lib, "eglChooseConfig")?;
        let egl_create_context = sym::<EglCreateContext>(egl_lib, "eglCreateContext")?;
        let egl_make_current = sym::<EglMakeCurrent>(egl_lib, "eglMakeCurrent")?;
        let egl_destroy_context = sym::<EglDestroyContext>(egl_lib, "eglDestroyContext")?;
        let egl_create_sync = resolve_egl::<EglCreateSync>(
            egl_lib,
            egl_get_proc_address,
            &["eglCreateSyncKHR", "eglCreateSync"],
        );
        let egl_client_wait_sync = resolve_egl::<EglClientWaitSync>(
            egl_lib,
            egl_get_proc_address,
            &["eglClientWaitSyncKHR", "eglClientWaitSync"],
        );
        let egl_destroy_sync = resolve_egl::<EglDestroySync>(
            egl_lib,
            egl_get_proc_address,
            &["eglDestroySyncKHR", "eglDestroySync"],
        );
        let egl_create_image = resolve_egl::<EglCreateImage>(
            egl_lib,
            egl_get_proc_address,
            &["eglCreateImageKHR", "eglCreateImage"],
        );
        let egl_destroy_image = resolve_egl::<EglDestroyImage>(
            egl_lib,
            egl_get_proc_address,
            &["eglDestroyImageKHR", "eglDestroyImage"],
        );
        let display = egl_get_platform_display(EGL_PLATFORM_GBM_KHR, gbm, std::ptr::null());
        if display.is_null() {
            let _ = (gbm_destroy_device(gbm), nix::libc::close(fd));
            return Err("hardware: EGL GBM display is not available".to_string());
        }
        let (mut major, mut minor) = (0, 0);
        if !egl_initialize(display, &mut major, &mut minor) {
            let _ = (gbm_destroy_device(gbm), nix::libc::close(fd));
            return Err("hardware: EGL initialization failed".to_string());
        }
        let extension_text =
            cstr_to_string(egl_query_string(display, EGL_EXTENSIONS)).unwrap_or_default();
        let has_import = extension_text.contains("EGL_EXT_image_dma_buf_import");
        let has_import_modifiers =
            extension_text.contains("EGL_EXT_image_dma_buf_import_modifiers");
        let has_native_fence_sync = extension_text.contains("EGL_ANDROID_native_fence_sync");
        if !has_native_fence_sync {
            probe.close("hardware: native fence synchronization is not available");
        }
        let egl_dup_native_fence = if has_native_fence_sync {
            resolve_egl::<EglDupNativeFenceFd>(
                egl_lib,
                egl_get_proc_address,
                &["eglDupNativeFenceFDANDROID"],
            )
        } else {
            None
        };
        let mut formats = Vec::new();
        if has_import && has_import_modifiers {
            for fourcc in [FOURCC_XR24, FOURCC_AR24] {
                if let Some(format) = import_format(
                    &mut probe,
                    display,
                    gbm,
                    gbm_bo_create,
                    gbm_bo_destroy,
                    gbm_bo_get_fd,
                    gbm_bo_get_stride,
                    gbm_bo_get_offset,
                    gbm_bo_get_modifier,
                    egl_create_image,
                    egl_destroy_image,
                    fourcc,
                ) {
                    formats.push(format);
                }
            }
        } else {
            probe.close("hardware: DMA-BUF format import is not verified");
        }
        probe_opengl(
            &mut probe,
            display,
            gbm,
            gbm_bo_create,
            gbm_bo_destroy,
            gbm_bo_get_fd,
            gbm_bo_get_stride,
            gbm_bo_get_offset,
            gbm_bo_get_modifier,
            egl_get_proc_address,
            egl_bind_api,
            egl_choose_config,
            egl_create_context,
            egl_make_current,
            egl_destroy_context,
            egl_create_sync,
            egl_client_wait_sync,
            egl_destroy_sync,
            egl_dup_native_fence,
            egl_create_image,
            egl_destroy_image,
            formats,
        );
        gbm_destroy_device(gbm);
        let _ = nix::libc::close(fd);
    }
    Ok(probe)
}

#[allow(clippy::too_many_arguments)]
unsafe fn import_format(
    probe: &mut Probe,
    display: *mut c_void,
    gbm: *mut c_void,
    gbm_bo_create: GbmBoCreate,
    gbm_bo_destroy: GbmBoDestroy,
    gbm_bo_get_fd: GbmBoGetFd,
    gbm_bo_get_stride: GbmBoGetStride,
    gbm_bo_get_offset: GbmBoGetOffset,
    gbm_bo_get_modifier: GbmBoGetModifier,
    egl_create_image: Option<EglCreateImage>,
    egl_destroy_image: Option<EglDestroyImage>,
    fourcc: u32,
) -> Option<FormatSupport> {
    let (Some(create_image), Some(destroy_image)) = (egl_create_image, egl_destroy_image) else {
        return None;
    };
    let mut bo = gbm_bo_create(gbm, 64, 64, fourcc, GBM_BO_USE_RENDERING);
    if bo.is_null() {
        bo = gbm_bo_create(
            gbm,
            64,
            64,
            fourcc,
            GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR,
        );
    }
    if bo.is_null() {
        probe.close("hardware: DMA-BUF import buffer creation failed");
        return None;
    }
    let fd = gbm_bo_get_fd(bo);
    let stride = gbm_bo_get_stride(bo);
    let offset = gbm_bo_get_offset(bo, 0);
    let modifier = gbm_bo_get_modifier(bo);
    // DRM_FORMAT_MOD_INVALID means the kernel could not describe the layout;
    // such a buffer must not be reported as a verified format support.
    if modifier == DRM_FORMAT_MOD_INVALID {
        gbm_bo_destroy(bo);
        return None;
    }
    let attribs = [
        EGL_LINUX_DRM_FOURCC_EXT as c_int,
        fourcc as c_int,
        EGL_DMA_BUF_PLANE0_FD_EXT as c_int,
        fd,
        EGL_DMA_BUF_PLANE0_OFFSET_EXT as c_int,
        offset,
        EGL_DMA_BUF_PLANE0_PITCH_EXT as c_int,
        stride,
        EGL_WIDTH,
        64,
        EGL_HEIGHT,
        64,
        EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT as c_int,
        (modifier & 0xffff_ffff) as c_int,
        EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT as c_int,
        (modifier >> 32) as c_int,
        EGL_NONE,
    ];
    let image = create_image(
        display,
        std::ptr::null_mut(),
        EGL_LINUX_DMA_BUF_EXT,
        std::ptr::null_mut(),
        attribs.as_ptr(),
    );
    if image.is_null() {
        probe.close("hardware: DMA-BUF format import failed");
    } else {
        destroy_image(display, image);
    }
    gbm_bo_destroy(bo);
    if image.is_null() {
        None
    } else {
        Some(FormatSupport { fourcc, modifier })
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn probe_opengl(
    probe: &mut Probe,
    display: *mut c_void,
    gbm: *mut c_void,
    gbm_bo_create: GbmBoCreate,
    gbm_bo_destroy: GbmBoDestroy,
    gbm_bo_get_fd: GbmBoGetFd,
    gbm_bo_get_stride: GbmBoGetStride,
    gbm_bo_get_offset: GbmBoGetOffset,
    gbm_bo_get_modifier: GbmBoGetModifier,
    egl_get_proc_address: EglGetProcAddress,
    egl_bind_api: EglBindApi,
    egl_choose_config: EglChooseConfig,
    egl_create_context: EglCreateContext,
    egl_make_current: EglMakeCurrent,
    egl_destroy_context: EglDestroyContext,
    egl_create_sync: Option<EglCreateSync>,
    egl_client_wait_sync: Option<EglClientWaitSync>,
    egl_destroy_sync: Option<EglDestroySync>,
    egl_dup_native_fence: Option<EglDupNativeFenceFd>,
    egl_create_image: Option<EglCreateImage>,
    egl_destroy_image: Option<EglDestroyImage>,
    formats: Vec<FormatSupport>,
) {
    const GL_TEXTURE_2D: c_uint = 0x0DE1;
    const GL_RGBA8: c_int = 0x8058;
    const GL_FRAMEBUFFER: c_uint = 0x8D40;
    const GL_COLOR_ATTACHMENT0: c_uint = 0x8CE0;
    const GL_FRAMEBUFFER_COMPLETE: c_uint = 0x8CD5;
    const GL_RGBA: c_uint = 0x1908;
    const GL_UNSIGNED_BYTE: c_uint = 0x1401;
    let attempts = [
        (EGL_OPENGL_API, EGL_OPENGL_BIT, 3, 3, true),
        (EGL_OPENGL_ES_API, EGL_OPENGL_ES3_BIT, 3, 0, false),
        (EGL_OPENGL_ES_API, EGL_OPENGL_ES2_BIT, 2, 0, false),
    ];
    for (api, renderable, major, minor, desktop) in attempts {
        if !egl_bind_api(api) {
            probe.close("hardware: EGL API binding failed");
            continue;
        }
        let mut config = std::ptr::null_mut::<c_void>();
        let mut count = 0;
        let choose = egl_choose_config(
            display,
            [EGL_RENDERABLE_TYPE, renderable, EGL_NONE].as_ptr(),
            &mut config,
            1,
            &mut count,
        );
        if !choose || config.is_null() {
            probe.close("hardware: no offscreen EGL configuration");
            continue;
        }
        let context = egl_create_context(
            display,
            config,
            std::ptr::null_mut(),
            [
                EGL_CONTEXT_MAJOR_VERSION,
                major,
                EGL_CONTEXT_MINOR_VERSION,
                minor,
                EGL_NONE,
            ]
            .as_ptr(),
        );
        if context.is_null() {
            probe.close("hardware: EGL context creation failed");
            continue;
        }
        // The GBM platform exposes surfaceless contexts; rendering targets are
        // FBO-backed textures instead of pbuffer surfaces.
        if !egl_make_current(display, std::ptr::null_mut(), std::ptr::null_mut(), context) {
            egl_destroy_context(display, context);
            probe.close("hardware: EGL surfaceless context failed");
            continue;
        }
        let resolution = (
            resolve_gl::<GlGenTextures>(egl_get_proc_address, "glGenTextures"),
            resolve_gl::<GlBindTexture>(egl_get_proc_address, "glBindTexture"),
            resolve_gl::<GlTexImage2D>(egl_get_proc_address, "glTexImage2D"),
            resolve_gl::<GlGenFramebuffers>(egl_get_proc_address, "glGenFramebuffers"),
            resolve_gl::<GlBindFramebuffer>(egl_get_proc_address, "glBindFramebuffer"),
            resolve_gl::<GlFramebufferTexture2D>(egl_get_proc_address, "glFramebufferTexture2D"),
            resolve_gl::<GlCheckFramebufferStatus>(
                egl_get_proc_address,
                "glCheckFramebufferStatus",
            ),
            resolve_gl::<GlDeleteTextures>(egl_get_proc_address, "glDeleteTextures"),
            resolve_gl::<GlDeleteFramebuffers>(egl_get_proc_address, "glDeleteFramebuffers"),
            resolve_gl::<GlGetString>(egl_get_proc_address, "glGetString"),
            resolve_gl::<GlGetIntegerv>(egl_get_proc_address, "glGetIntegerv"),
            resolve_gl::<GlViewport>(egl_get_proc_address, "glViewport"),
            resolve_gl::<GlClearColor>(egl_get_proc_address, "glClearColor"),
            resolve_gl::<GlClear>(egl_get_proc_address, "glClear"),
            resolve_gl::<GlFlush>(egl_get_proc_address, "glFlush"),
            resolve_gl::<GlFinish>(egl_get_proc_address, "glFinish"),
            resolve_gl::<GlReadPixels>(egl_get_proc_address, "glReadPixels"),
            resolve_gl::<GlEglImageTargetTexture2D>(
                egl_get_proc_address,
                "glEGLImageTargetTexture2DOES",
            ),
        );
        let (
            Some(gl_gen_textures),
            Some(gl_bind_texture),
            Some(gl_tex_image_2d),
            Some(gl_gen_framebuffers),
            Some(gl_bind_framebuffer),
            Some(gl_framebuffer_texture_2d),
            Some(gl_check_framebuffer_status),
            Some(gl_delete_textures),
            Some(gl_delete_framebuffers),
            Some(gl_get_string),
            Some(gl_get_integerv),
            Some(gl_viewport),
            Some(gl_clear_color),
            Some(gl_clear),
            Some(gl_flush),
            Some(gl_finish),
            Some(gl_read_pixels),
            Some(gl_egl_image_target_texture_2d),
        ) = resolution
        else {
            egl_destroy_context(display, context);
            probe.close("hardware: GL entry points are not available");
            continue;
        };
        let version = cstr_to_string(gl_get_string(GL_VERSION)).unwrap_or_default();
        let version_ok = version_satisfies(&version, major as u32, minor as u32);
        if !version_ok {
            probe.close(format!(
                "hardware: GL version {version:?} does not satisfy {major}.{minor}"
            ));
        }
        let mut texture = 0;
        let mut framebuffer = 0;
        gl_gen_textures(1, &mut texture);
        gl_gen_framebuffers(1, &mut framebuffer);
        gl_bind_framebuffer(GL_FRAMEBUFFER, framebuffer);
        gl_bind_texture(GL_TEXTURE_2D, texture);
        gl_tex_image_2d(
            GL_TEXTURE_2D,
            0,
            GL_RGBA8,
            64,
            64,
            0,
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            std::ptr::null(),
        );
        gl_framebuffer_texture_2d(
            GL_FRAMEBUFFER,
            GL_COLOR_ATTACHMENT0,
            GL_TEXTURE_2D,
            texture,
            0,
        );
        let framebuffer_complete =
            gl_check_framebuffer_status(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
        if !framebuffer_complete {
            probe.close("hardware: offscreen framebuffer is incomplete");
        }
        let mut max_texture = 0;
        gl_get_integerv(GL_MAX_TEXTURE_SIZE, &mut max_texture);
        gl_viewport(0, 0, 64, 64);
        gl_clear_color(0.25, 0.5, 0.75, 1.0);
        gl_clear(GL_COLOR_BUFFER_BIT);
        gl_finish();
        let mut pixel = [0u8; 4];
        gl_read_pixels(
            0,
            0,
            1,
            1,
            GL_RGBA,
            GL_UNSIGNED_BYTE,
            pixel.as_mut_ptr() as *mut c_void,
        );
        let rendered = pixel == [64, 128, 191, 255];
        if !rendered {
            probe.close("hardware: GL pixel readback did not match the cleared frame");
        }
        let sync_fns = match (
            egl_create_sync,
            egl_client_wait_sync,
            egl_destroy_sync,
            egl_dup_native_fence,
        ) {
            (Some(create_sync), Some(wait_sync), Some(destroy_sync), Some(dup_native_fence)) => {
                Some((create_sync, wait_sync, destroy_sync, dup_native_fence))
            }
            _ => {
                probe
                    .close("hardware: native fence synchronization entry points are not available");
                None
            }
        };
        let context_attribs = [
            EGL_CONTEXT_MAJOR_VERSION,
            major,
            EGL_CONTEXT_MINOR_VERSION,
            minor,
            EGL_NONE,
        ];
        let (producer_context, consumer_context) = if sync_fns.is_some() {
            (
                egl_create_context(
                    display,
                    config,
                    std::ptr::null_mut(),
                    context_attribs.as_ptr(),
                ),
                egl_create_context(
                    display,
                    config,
                    std::ptr::null_mut(),
                    context_attribs.as_ptr(),
                ),
            )
        } else {
            (std::ptr::null_mut(), std::ptr::null_mut())
        };
        if sync_fns.is_some() && (producer_context.is_null() || consumer_context.is_null()) {
            probe.close("hardware: EGL contexts for the sync probe are not available");
        }
        let api = if desktop { "gl" } else { "gles" };
        let mut verified_formats = Vec::new();
        let mut sync_proven = false;
        if let Some((create_sync, wait_sync, destroy_sync, dup_native_fence)) = sync_fns {
            if !producer_context.is_null() && !consumer_context.is_null() {
                for format in &formats {
                    match verify_format_synchronization(
                        display,
                        gbm,
                        gbm_bo_create,
                        gbm_bo_destroy,
                        gbm_bo_get_fd,
                        gbm_bo_get_stride,
                        gbm_bo_get_offset,
                        gbm_bo_get_modifier,
                        egl_make_current,
                        egl_create_image,
                        egl_destroy_image,
                        create_sync,
                        wait_sync,
                        destroy_sync,
                        dup_native_fence,
                        context,
                        producer_context,
                        consumer_context,
                        format,
                        gl_gen_textures,
                        gl_bind_texture,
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
                        gl_egl_image_target_texture_2d,
                    ) {
                        Ok(()) => {
                            verified_formats.push(format.clone());
                            sync_proven = true;
                        }
                        Err(stage) => {
                            probe.close(format!(
                                "hardware: {api}: format {:08x}:{} sync verification failed at {stage}",
                                format.fourcc, format.modifier
                            ));
                        }
                    }
                }
            }
        }
        let candidate = ApiProof {
            api: api.to_string(),
            fence_proven: sync_proven,
            acquire_proven: sync_proven,
            release_proven: sync_proven,
            formats: verified_formats,
            sync_types: if sync_proven { vec![1] } else { Vec::new() },
            max_width: (max_texture.max(1) as u32).min(MAX_DIMENSION),
            max_height: (max_texture.max(1) as u32).min(MAX_DIMENSION),
            effects: Vec::new(),
        };
        if let Some(defect) = evidence_defect(&candidate) {
            probe.close(format!(
                "hardware: {api}: closed (incomplete {defect} evidence)"
            ));
        } else if version_ok && framebuffer_complete && rendered && sync_proven {
            probe.proofs.push(candidate);
        }
        let _ = egl_make_current(display, std::ptr::null_mut(), std::ptr::null_mut(), context);
        gl_delete_framebuffers(1, &framebuffer);
        gl_delete_textures(1, &texture);
        let _ = egl_make_current(
            display,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        if !producer_context.is_null() {
            egl_destroy_context(display, producer_context);
        }
        if !consumer_context.is_null() {
            egl_destroy_context(display, consumer_context);
        }
        egl_destroy_context(display, context);
        if probe.proofs.iter().any(|proof| proof.fence_proven) {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn verify_format_synchronization(
    display: *mut c_void,
    gbm: *mut c_void,
    gbm_bo_create: GbmBoCreate,
    gbm_bo_destroy: GbmBoDestroy,
    gbm_bo_get_fd: GbmBoGetFd,
    gbm_bo_get_stride: GbmBoGetStride,
    gbm_bo_get_offset: GbmBoGetOffset,
    gbm_bo_get_modifier: GbmBoGetModifier,
    egl_make_current: EglMakeCurrent,
    egl_create_image: Option<EglCreateImage>,
    egl_destroy_image: Option<EglDestroyImage>,
    create_sync: EglCreateSync,
    wait_sync: EglClientWaitSync,
    destroy_sync: EglDestroySync,
    dup_native_fence: EglDupNativeFenceFd,
    renderer_context: *mut c_void,
    producer_context: *mut c_void,
    consumer_context: *mut c_void,
    format: &FormatSupport,
    gl_gen_textures: GlGenTextures,
    gl_bind_texture: GlBindTexture,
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
    gl_egl_image_target_texture_2d: GlEglImageTargetTexture2D,
) -> Result<(), &'static str> {
    let (Some(create_image), Some(destroy_image)) = (egl_create_image, egl_destroy_image) else {
        return Err("format");
    };
    let Some(bo_a) = create_format_bo(gbm, gbm_bo_create, format) else {
        return Err("format");
    };
    let modifier_a = gbm_bo_get_modifier(bo_a);
    if modifier_a == DRM_FORMAT_MOD_INVALID || modifier_a != format.modifier {
        gbm_bo_destroy(bo_a);
        return Err("format");
    }
    let Some(bo_b) = create_format_bo(gbm, gbm_bo_create, format) else {
        gbm_bo_destroy(bo_a);
        return Err("format");
    };
    let modifier_b = gbm_bo_get_modifier(bo_b);
    if modifier_b == DRM_FORMAT_MOD_INVALID || modifier_b != format.modifier {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("format");
    }

    if !egl_make_current(
        display,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        producer_context,
    ) {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("producer");
    }
    let Some(image_a_p) = create_bo_image(
        display,
        create_image,
        bo_a,
        gbm_bo_get_fd,
        gbm_bo_get_stride,
        gbm_bo_get_offset,
        gbm_bo_get_modifier,
        format.fourcc,
    ) else {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("producer");
    };
    let Some((texture_p, framebuffer_p)) = bind_image_framebuffer(
        image_a_p,
        gl_gen_textures,
        gl_bind_texture,
        gl_gen_framebuffers,
        gl_bind_framebuffer,
        gl_framebuffer_texture_2d,
        gl_check_framebuffer_status,
        gl_delete_textures,
        gl_delete_framebuffers,
        gl_egl_image_target_texture_2d,
    ) else {
        destroy_image(display, image_a_p);
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("producer");
    };
    clear_framebuffer(
        gl_viewport,
        gl_clear_color,
        gl_clear,
        [0.25, 0.5, 0.75, 1.0],
    );
    gl_flush();
    let fence_a = export_native_fence(display, create_sync, destroy_sync, dup_native_fence);
    release_image_framebuffer(
        gl_bind_framebuffer,
        gl_delete_framebuffers,
        gl_delete_textures,
        texture_p,
        framebuffer_p,
    );
    destroy_image(display, image_a_p);
    let Some(fence_a) = fence_a else {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("producer");
    };

    if !egl_make_current(
        display,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        renderer_context,
    ) {
        nix::libc::close(fence_a);
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("acquire");
    }
    if !wait_native_fence(display, create_sync, wait_sync, destroy_sync, fence_a) {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("acquire");
    }
    let Some(image_a_r) = create_bo_image(
        display,
        create_image,
        bo_a,
        gbm_bo_get_fd,
        gbm_bo_get_stride,
        gbm_bo_get_offset,
        gbm_bo_get_modifier,
        format.fourcc,
    ) else {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("acquire");
    };
    let Some((texture_r, framebuffer_r)) = bind_image_framebuffer(
        image_a_r,
        gl_gen_textures,
        gl_bind_texture,
        gl_gen_framebuffers,
        gl_bind_framebuffer,
        gl_framebuffer_texture_2d,
        gl_check_framebuffer_status,
        gl_delete_textures,
        gl_delete_framebuffers,
        gl_egl_image_target_texture_2d,
    ) else {
        destroy_image(display, image_a_r);
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("acquire");
    };
    let acquired_pixel = read_framebuffer_pixel(gl_read_pixels);
    release_image_framebuffer(
        gl_bind_framebuffer,
        gl_delete_framebuffers,
        gl_delete_textures,
        texture_r,
        framebuffer_r,
    );
    destroy_image(display, image_a_r);
    if acquired_pixel != [64, 128, 191, 255] {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("acquire");
    }

    let Some(image_b_r) = create_bo_image(
        display,
        create_image,
        bo_b,
        gbm_bo_get_fd,
        gbm_bo_get_stride,
        gbm_bo_get_offset,
        gbm_bo_get_modifier,
        format.fourcc,
    ) else {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    };
    let Some((texture_b, framebuffer_b)) = bind_image_framebuffer(
        image_b_r,
        gl_gen_textures,
        gl_bind_texture,
        gl_gen_framebuffers,
        gl_bind_framebuffer,
        gl_framebuffer_texture_2d,
        gl_check_framebuffer_status,
        gl_delete_textures,
        gl_delete_framebuffers,
        gl_egl_image_target_texture_2d,
    ) else {
        destroy_image(display, image_b_r);
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    };
    clear_framebuffer(
        gl_viewport,
        gl_clear_color,
        gl_clear,
        [0.75, 0.25, 0.5, 1.0],
    );
    gl_flush();
    let fence_b = export_native_fence(display, create_sync, destroy_sync, dup_native_fence);
    release_image_framebuffer(
        gl_bind_framebuffer,
        gl_delete_framebuffers,
        gl_delete_textures,
        texture_b,
        framebuffer_b,
    );
    destroy_image(display, image_b_r);
    let Some(fence_b) = fence_b else {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    };

    if !egl_make_current(
        display,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        consumer_context,
    ) {
        nix::libc::close(fence_b);
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    }
    if !wait_native_fence(display, create_sync, wait_sync, destroy_sync, fence_b) {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    }
    let Some(image_b_c) = create_bo_image(
        display,
        create_image,
        bo_b,
        gbm_bo_get_fd,
        gbm_bo_get_stride,
        gbm_bo_get_offset,
        gbm_bo_get_modifier,
        format.fourcc,
    ) else {
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    };
    let Some((texture_c, framebuffer_c)) = bind_image_framebuffer(
        image_b_c,
        gl_gen_textures,
        gl_bind_texture,
        gl_gen_framebuffers,
        gl_bind_framebuffer,
        gl_framebuffer_texture_2d,
        gl_check_framebuffer_status,
        gl_delete_textures,
        gl_delete_framebuffers,
        gl_egl_image_target_texture_2d,
    ) else {
        destroy_image(display, image_b_c);
        gbm_bo_destroy(bo_b);
        gbm_bo_destroy(bo_a);
        return Err("release");
    };
    let released_pixel = read_framebuffer_pixel(gl_read_pixels);
    release_image_framebuffer(
        gl_bind_framebuffer,
        gl_delete_framebuffers,
        gl_delete_textures,
        texture_c,
        framebuffer_c,
    );
    destroy_image(display, image_b_c);
    gbm_bo_destroy(bo_b);
    gbm_bo_destroy(bo_a);
    if released_pixel != [191, 64, 128, 255] {
        return Err("release");
    }
    Ok(())
}

unsafe fn create_format_bo(
    gbm: *mut c_void,
    gbm_bo_create: GbmBoCreate,
    format: &FormatSupport,
) -> Option<*mut c_void> {
    let mut bo = gbm_bo_create(gbm, 64, 64, format.fourcc, GBM_BO_USE_RENDERING);
    if bo.is_null() {
        bo = gbm_bo_create(
            gbm,
            64,
            64,
            format.fourcc,
            GBM_BO_USE_RENDERING | GBM_BO_USE_LINEAR,
        );
    }
    if bo.is_null() {
        None
    } else {
        Some(bo)
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_bo_image(
    display: *mut c_void,
    create_image: EglCreateImage,
    bo: *mut c_void,
    gbm_bo_get_fd: GbmBoGetFd,
    gbm_bo_get_stride: GbmBoGetStride,
    gbm_bo_get_offset: GbmBoGetOffset,
    gbm_bo_get_modifier: GbmBoGetModifier,
    fourcc: u32,
) -> Option<*mut c_void> {
    let fd = gbm_bo_get_fd(bo);
    if fd < 0 {
        return None;
    }
    let stride = gbm_bo_get_stride(bo);
    let offset = gbm_bo_get_offset(bo, 0);
    let modifier = gbm_bo_get_modifier(bo);
    if modifier == DRM_FORMAT_MOD_INVALID {
        nix::libc::close(fd);
        return None;
    }
    let attribs = [
        EGL_LINUX_DRM_FOURCC_EXT as c_int,
        fourcc as c_int,
        EGL_DMA_BUF_PLANE0_FD_EXT as c_int,
        fd,
        EGL_DMA_BUF_PLANE0_OFFSET_EXT as c_int,
        offset,
        EGL_DMA_BUF_PLANE0_PITCH_EXT as c_int,
        stride,
        EGL_WIDTH,
        64,
        EGL_HEIGHT,
        64,
        EGL_DMA_BUF_PLANE0_MODIFIER_LO_EXT as c_int,
        (modifier & 0xffff_ffff) as c_int,
        EGL_DMA_BUF_PLANE0_MODIFIER_HI_EXT as c_int,
        (modifier >> 32) as c_int,
        EGL_NONE,
    ];
    let image = create_image(
        display,
        std::ptr::null_mut(),
        EGL_LINUX_DMA_BUF_EXT,
        std::ptr::null_mut(),
        attribs.as_ptr(),
    );
    nix::libc::close(fd);
    if image.is_null() {
        None
    } else {
        Some(image)
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn bind_image_framebuffer(
    image: *mut c_void,
    gl_gen_textures: GlGenTextures,
    gl_bind_texture: GlBindTexture,
    gl_gen_framebuffers: GlGenFramebuffers,
    gl_bind_framebuffer: GlBindFramebuffer,
    gl_framebuffer_texture_2d: GlFramebufferTexture2D,
    gl_check_framebuffer_status: GlCheckFramebufferStatus,
    gl_delete_textures: GlDeleteTextures,
    gl_delete_framebuffers: GlDeleteFramebuffers,
    gl_egl_image_target_texture_2d: GlEglImageTargetTexture2D,
) -> Option<(c_uint, c_uint)> {
    const GL_TEXTURE_2D: c_uint = 0x0DE1;
    const GL_FRAMEBUFFER: c_uint = 0x8D40;
    const GL_COLOR_ATTACHMENT0: c_uint = 0x8CE0;
    const GL_FRAMEBUFFER_COMPLETE: c_uint = 0x8CD5;
    let mut texture = 0;
    let mut framebuffer = 0;
    gl_gen_textures(1, &mut texture);
    gl_gen_framebuffers(1, &mut framebuffer);
    gl_bind_texture(GL_TEXTURE_2D, texture);
    gl_egl_image_target_texture_2d(GL_TEXTURE_2D, image);
    gl_bind_framebuffer(GL_FRAMEBUFFER, framebuffer);
    gl_framebuffer_texture_2d(
        GL_FRAMEBUFFER,
        GL_COLOR_ATTACHMENT0,
        GL_TEXTURE_2D,
        texture,
        0,
    );
    let complete = gl_check_framebuffer_status(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
    if complete {
        Some((texture, framebuffer))
    } else {
        gl_bind_framebuffer(GL_FRAMEBUFFER, 0);
        gl_delete_framebuffers(1, &framebuffer);
        gl_delete_textures(1, &texture);
        None
    }
}

unsafe fn release_image_framebuffer(
    gl_bind_framebuffer: GlBindFramebuffer,
    gl_delete_framebuffers: GlDeleteFramebuffers,
    gl_delete_textures: GlDeleteTextures,
    texture: c_uint,
    framebuffer: c_uint,
) {
    const GL_FRAMEBUFFER: c_uint = 0x8D40;
    gl_bind_framebuffer(GL_FRAMEBUFFER, 0);
    gl_delete_framebuffers(1, &framebuffer);
    gl_delete_textures(1, &texture);
}

unsafe fn clear_framebuffer(
    gl_viewport: GlViewport,
    gl_clear_color: GlClearColor,
    gl_clear: GlClear,
    color: [c_float; 4],
) {
    const GL_COLOR_BUFFER_BIT: c_uint = 0x0000_4000;
    gl_viewport(0, 0, 64, 64);
    gl_clear_color(color[0], color[1], color[2], color[3]);
    gl_clear(GL_COLOR_BUFFER_BIT);
}

unsafe fn read_framebuffer_pixel(gl_read_pixels: GlReadPixels) -> [u8; 4] {
    const GL_RGBA: c_uint = 0x1908;
    const GL_UNSIGNED_BYTE: c_uint = 0x1401;
    let mut pixel = [0u8; 4];
    gl_read_pixels(
        0,
        0,
        1,
        1,
        GL_RGBA,
        GL_UNSIGNED_BYTE,
        pixel.as_mut_ptr() as *mut c_void,
    );
    pixel
}

unsafe fn export_native_fence(
    display: *mut c_void,
    create_sync: EglCreateSync,
    destroy_sync: EglDestroySync,
    dup_native_fence: EglDupNativeFenceFd,
) -> Option<c_int> {
    let sync = create_sync(display, EGL_SYNC_NATIVE_FENCE_ANDROID, std::ptr::null());
    if sync.is_null() {
        return None;
    }
    let fd = dup_native_fence(display, sync);
    destroy_sync(display, sync);
    if fd < 0 {
        None
    } else {
        Some(fd)
    }
}

unsafe fn wait_native_fence(
    display: *mut c_void,
    create_sync: EglCreateSync,
    wait_sync: EglClientWaitSync,
    destroy_sync: EglDestroySync,
    fd: c_int,
) -> bool {
    let attribs = [EGL_SYNC_NATIVE_FENCE_FD_ANDROID, fd, EGL_NONE];
    let sync = create_sync(display, EGL_SYNC_NATIVE_FENCE_ANDROID, attribs.as_ptr());
    if sync.is_null() {
        nix::libc::close(fd);
        return false;
    }
    let satisfied = wait_sync(display, sync, 0, 1_000_000_000) == EGL_CONDITION_SATISFIED_KHR;
    destroy_sync(display, sync);
    satisfied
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

fn version_satisfies(version: &str, required_major: u32, required_minor: u32) -> bool {
    let mut parts = version
        .split(|character: char| !character.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .take(2)
        .filter_map(|part| part.parse::<u32>().ok());
    let Some(major) = parts.next() else {
        return false;
    };
    let minor = parts.next().unwrap_or(0);
    major > required_major || (major == required_major && minor >= required_minor)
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
    fn version_parser_accepts_core_and_es_versions() {
        assert!(version_satisfies("4.5 (Core Profile) Mesa", 3, 3));
        assert!(version_satisfies("3.0 Mesa", 3, 0));
        assert!(!version_satisfies("2.1 Mesa", 3, 0));
    }

    #[test]
    fn incomplete_proof_evidence_names_the_missing_stage() {
        let base = ApiProof {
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
        };
        assert_eq!(evidence_defect(&no_acquire), Some("acquire"));
        no_acquire.acquire_proven = true;
        no_acquire.release_proven = false;
        assert_eq!(evidence_defect(&no_acquire), Some("release"));
    }
}
