//! Bounded CPU software composition for the system output path.
//!
//! This renderer is intentionally small: it composes a full output buffer from
//! an ordinary Domain frame and system-owned trusted surfaces. It never reads
//! another Domain and never owns KMS state; the DRM/KMS backend imports the
//! produced linear buffer and performs the actual atomic commit.

use std::io;
use std::os::fd::BorrowedFd;

use crate::trusted_ui::TrustedLayerKind;

pub const FORMAT_XRGB8888: u32 = 0x3432_5258;
pub const FORMAT_ARGB8888: u32 = 0x3432_5241;

#[derive(Debug, Clone, Copy)]
pub struct Surface<'a> {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub pixels: &'a [u8],
}

impl Surface<'_> {
    pub fn bytes_per_pixel(&self) -> usize {
        match self.format {
            FORMAT_ARGB8888 | FORMAT_XRGB8888 => 4,
            _ => 0,
        }
    }

    pub fn valid(&self) -> bool {
        self.bytes_per_pixel() != 0
            && self.width > 0
            && self.height > 0
            && self.stride as usize >= self.width as usize * self.bytes_per_pixel()
            && self.pixels.len() >= self.stride as usize * self.height as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedSurface {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
    pub pixels: Vec<u8>,
}

impl OwnedSurface {
    pub fn new(width: u32, height: u32, format: u32) -> Self {
        let stride = width * 4;
        OwnedSurface {
            width,
            height,
            stride,
            format,
            pixels: vec![0; stride as usize * height as usize],
        }
    }

    pub fn as_surface(&self) -> Surface<'_> {
        Surface {
            width: self.width,
            height: self.height,
            stride: self.stride,
            format: self.format,
            pixels: &self.pixels,
        }
    }
}

/// Copy one linear plane from a producer fd into an owned surface. Producers
/// that do not expose a mappable linear plane cannot use the CPU composition
/// fallback; the caller must not synthesize a successful frame.
pub fn copy_plane_from_fd(
    fd: BorrowedFd<'_>,
    offset: u64,
    stride: u32,
    width: u32,
    height: u32,
    format: u32,
) -> io::Result<OwnedSurface> {
    let bpp = match format {
        FORMAT_ARGB8888 | FORMAT_XRGB8888 => 4usize,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported software composition format",
            ))
        }
    };
    if width == 0 || height == 0 || stride < width * bpp as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid frame geometry",
        ));
    }
    let len = offset
        .checked_add(stride as u64 * height as u64)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame size overflow"))?
        as usize;
    // SAFETY: mmap is called on a caller-owned readable fd for a bounded
    // length; the mapping is copied immediately and unmapped below.
    let ptr = unsafe {
        nix::libc::mmap(
            std::ptr::null_mut(),
            len,
            nix::libc::PROT_READ,
            nix::libc::MAP_SHARED,
            std::os::fd::AsRawFd::as_raw_fd(&fd),
            0,
        )
    };
    if ptr == nix::libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let mut pixels = vec![0u8; stride as usize * height as usize];
    // SAFETY: the mapping is at least `len` bytes; the slice is bounded.
    let mapped = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
    for row in 0..height as usize {
        let src = offset as usize + row * stride as usize;
        let dst = row * stride as usize;
        pixels[dst..dst + stride as usize].copy_from_slice(&mapped[src..src + stride as usize]);
    }
    // SAFETY: the mapping was created above with the same length.
    unsafe {
        nix::libc::munmap(ptr, len);
    }
    Ok(OwnedSurface {
        width,
        height,
        stride,
        format,
        pixels,
    })
}

/// Render a deterministic system-owned trusted surface. This is the built-in
/// safe surface used by the plane/full-system composition paths; it never
/// exposes producer pixels or accepts Domain-provided content.
pub fn trusted_surface(
    _layer_id: u64,
    kind: TrustedLayerKind,
    width: u32,
    height: u32,
    covers_output: bool,
) -> OwnedSurface {
    if !covers_output {
        // Non-covering cards are transparent outside their card area so the
        // ordinary frame remains visible around them.
        let mut surface = OwnedSurface::new(width, height, FORMAT_ARGB8888);
        let card_w = (width * 3 / 4).max(1);
        let card_h = (height / 4).max(1);
        let x = (width - card_w) / 2;
        let y = (height - card_h) / 2;
        let color = if kind == TrustedLayerKind::NonBlockingMessage {
            (0xff1f_1a10u32, 0xffff_d479u32)
        } else {
            (0xff1a_1f28u32, 0xffc8_d4e8u32)
        };
        let b = (color.0 & 0xff) as u8;
        let g = ((color.0 >> 8) & 0xff) as u8;
        let r = ((color.0 >> 16) & 0xff) as u8;
        for row in y..(y + card_h).min(height) {
            for col in x..(x + card_w).min(width) {
                let idx = row as usize * surface.stride as usize + col as usize * 4;
                surface.pixels[idx] = b;
                surface.pixels[idx + 1] = g;
                surface.pixels[idx + 2] = r;
                surface.pixels[idx + 3] = 0xff;
            }
        }
        let border = (width.min(height) / 80).max(2);
        for row in y..(y + card_h).min(height) {
            for col in x..(x + card_w).min(width) {
                let edge = row < y + border
                    || row >= y + card_h - border
                    || col < x + border
                    || col >= x + card_w - border;
                if edge {
                    let idx = row as usize * surface.stride as usize + col as usize * 4;
                    let ab = (color.1 & 0xff) as u8;
                    let ag = ((color.1 >> 8) & 0xff) as u8;
                    let ar = ((color.1 >> 16) & 0xff) as u8;
                    surface.pixels[idx] = ab;
                    surface.pixels[idx + 1] = ag;
                    surface.pixels[idx + 2] = ar;
                    surface.pixels[idx + 3] = 0xff;
                }
            }
        }
        return surface;
    }
    let mut surface = OwnedSurface::new(width, height, FORMAT_XRGB8888);
    let (base, accent) = match kind {
        TrustedLayerKind::SafetyBase => (0xff10_1a24, 0xff23_3348),
        TrustedLayerKind::Greeter => (0xff0b_1220, 0xff3d_7cff),
        TrustedLayerKind::LockScreen => (0xff08_1018, 0xff6e_a8ff),
        TrustedLayerKind::Recovery => (0xff2a_1608, 0xffff_a23d),
        TrustedLayerKind::BlockingMessage => (0xff2a_0c0c, 0xffff_5a5a),
        TrustedLayerKind::SystemConsole => (0xff05_0f05, 0xff42_d42d),
        TrustedLayerKind::TrustedStatusBar => (0xff1a_1f28, 0xffc8_d4e8),
        TrustedLayerKind::NonBlockingMessage => (0xff1f_1a10, 0xffff_d479),
    };
    fill(&mut surface, base);
    // A high-contrast border and center band make the trusted surface visible
    // and distinguishable without depending on font or window content.
    let border = (width.min(height) / 80).max(2);
    stroke(&mut surface, border, accent);
    if !matches!(kind, TrustedLayerKind::NonBlockingMessage) {
        let band_height = (height / 10).max(4);
        let y = (height - band_height) / 2;
        fill_rect(&mut surface, 0, y, width, band_height, accent);
        let inner_y = y + band_height / 3;
        fill_rect(
            &mut surface,
            width / 8,
            inner_y,
            width - width / 4,
            (band_height / 3).max(1),
            0xffff_ffff,
        );
    }
    surface
}

/// Compose the ordinary frame and trusted layers in visible-order order. Any
/// non-opaque layer is alpha-blended over the accumulated output.
pub fn compose(
    width: u32,
    height: u32,
    base: Option<&Surface<'_>>,
    layers: &[OwnedSurface],
) -> Option<OwnedSurface> {
    let mut output = OwnedSurface::new(width, height, FORMAT_XRGB8888);
    if let Some(base) = base {
        if base.width != width || base.height != height || !base.valid() {
            return None;
        }
        let bpp = base.bytes_per_pixel();
        for row in 0..height as usize {
            let src = row * base.stride as usize;
            let dst = row * output.stride as usize;
            output.pixels[dst..dst + width as usize * bpp]
                .copy_from_slice(&base.pixels[src..src + width as usize * bpp]);
        }
    }
    for layer in layers {
        if layer.width != width || layer.height != height || !layer.as_surface().valid() {
            return None;
        }
        let bpp = layer.as_surface().bytes_per_pixel();
        for row in 0..height as usize {
            let src = row * layer.stride as usize;
            let dst = row * output.stride as usize;
            for col in 0..width as usize {
                let si = src + col * bpp;
                let di = dst + col * bpp;
                let alpha = layer.pixels[si + 3] as u16;
                if alpha == 255 {
                    output.pixels[di..di + bpp].copy_from_slice(&layer.pixels[si..si + bpp]);
                } else if alpha != 0 {
                    for channel in 0..3 {
                        let src_v = layer.pixels[si + channel] as u16;
                        let dst_v = output.pixels[di + channel] as u16;
                        output.pixels[di + channel] =
                            ((src_v * alpha + dst_v * (255 - alpha)) / 255) as u8;
                    }
                }
            }
        }
    }
    Some(output)
}

fn fill(surface: &mut OwnedSurface, color: u32) {
    let b = (color & 0xff) as u8;
    let g = ((color >> 8) & 0xff) as u8;
    let r = ((color >> 16) & 0xff) as u8;
    for pixel in surface.pixels.chunks_exact_mut(4) {
        pixel[0] = b;
        pixel[1] = g;
        pixel[2] = r;
        pixel[3] = 0xff;
    }
}

fn fill_rect(surface: &mut OwnedSurface, x: u32, y: u32, w: u32, h: u32, color: u32) {
    let b = (color & 0xff) as u8;
    let g = ((color >> 8) & 0xff) as u8;
    let r = ((color >> 16) & 0xff) as u8;
    for row in y..(y + h).min(surface.height) {
        for col in x..(x + w).min(surface.width) {
            let idx = row as usize * surface.stride as usize + col as usize * 4;
            surface.pixels[idx] = b;
            surface.pixels[idx + 1] = g;
            surface.pixels[idx + 2] = r;
            surface.pixels[idx + 3] = 0xff;
        }
    }
}

fn stroke(surface: &mut OwnedSurface, width: u32, color: u32) {
    fill_rect(surface, 0, 0, surface.width, width, color);
    fill_rect(
        surface,
        0,
        surface.height.saturating_sub(width),
        surface.width,
        width,
        color,
    );
    fill_rect(surface, 0, 0, width, surface.height, color);
    fill_rect(
        surface,
        surface.width.saturating_sub(width),
        0,
        width,
        surface.height,
        color,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    fn solid(width: u32, height: u32, color: [u8; 4]) -> OwnedSurface {
        let mut surface = OwnedSurface::new(width, height, FORMAT_ARGB8888);
        for pixel in surface.pixels.chunks_exact_mut(4) {
            pixel.copy_from_slice(&color);
        }
        surface
    }

    #[test]
    fn composition_applies_layers_in_visible_order() {
        let base = solid(16, 16, [0, 0, 255, 255]);
        let first = solid(16, 16, [0, 255, 0, 255]);
        let second = solid(16, 16, [255, 0, 0, 255]);
        let output = compose(16, 16, Some(&base.as_surface()), &[first, second]).expect("compose");
        assert_eq!(&output.pixels[0..4], &[255, 0, 0, 255]);
    }

    #[test]
    fn non_opaque_layers_blend_without_overwriting_base() {
        let base = solid(4, 4, [0, 0, 255, 255]);
        let overlay = solid(4, 4, [255, 0, 0, 128]);
        let output = compose(4, 4, Some(&base.as_surface()), &[overlay]).expect("compose");
        assert!(output.pixels[2] > 100 && output.pixels[2] < 200);
    }

    #[test]
    fn trusted_surface_is_full_output_and_opaque() {
        for kind in [
            TrustedLayerKind::SafetyBase,
            TrustedLayerKind::Greeter,
            TrustedLayerKind::LockScreen,
            TrustedLayerKind::Recovery,
        ] {
            let surface = trusted_surface(1, kind, 64, 48, true);
            assert_eq!(surface.width, 64);
            assert_eq!(surface.height, 48);
            assert!(surface.pixels.chunks_exact(4).all(|pixel| pixel[3] == 0xff));
        }
    }

    #[test]
    fn wrong_geometry_is_rejected_instead_of_synthesized() {
        let base = solid(8, 8, [0, 0, 0, 255]);
        let layer = solid(4, 4, [255, 255, 255, 255]);
        assert!(compose(8, 8, Some(&base.as_surface()), &[layer]).is_none());
        assert!(compose(8, 8, None, &[solid(8, 8, [0, 0, 0, 0])]).is_some());
    }

    #[test]
    fn non_covering_trusted_card_stays_transparent_outside_the_card() {
        let card = trusted_surface(7, TrustedLayerKind::NonBlockingMessage, 64, 48, false);
        assert_eq!(card.format, FORMAT_ARGB8888);
        assert_eq!(&card.pixels[0..4], &[0, 0, 0, 0]);
        let center = (48 / 2) as usize * card.stride as usize + (64 / 2) as usize * 4;
        assert_eq!(card.pixels[center + 3], 0xff);
    }

    #[test]
    fn linear_plane_copy_reads_rows_and_rejects_unsupported_formats() {
        let mut file = tempfile::tempfile().expect("temp file");
        let width = 4u32;
        let height = 3u32;
        let stride = width * 4;
        let mut data = vec![0u8; (stride * height) as usize];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        use std::io::{Seek, Write};
        file.write_all(&data).expect("write");
        file.seek(std::io::SeekFrom::Start(0)).expect("seek");
        let surface = copy_plane_from_fd(file.as_fd(), 0, stride, width, height, FORMAT_XRGB8888)
            .expect("copy");
        assert_eq!(surface.width, width);
        assert_eq!(surface.height, height);
        assert_eq!(surface.pixels, data);
        assert!(copy_plane_from_fd(file.as_fd(), 0, stride, width, height, 0x1234_5678).is_err());
        assert!(copy_plane_from_fd(file.as_fd(), 0, 0, width, height, FORMAT_XRGB8888).is_err());
    }
}
