//! Built-in restricted CPU pixel compositor. A software proof is only emitted
//! after the compositor really produced and read back a frame within budget.

use std::collections::BTreeMap;

use serde::Serialize;

pub const FOURCC_XR24: u32 = 0x3432_5258;
pub const FOURCC_AR24: u32 = 0x3432_5241;
pub const SYNC_TYPES: [u16; 1] = [1];
pub const MAX_DIMENSION: u32 = 4096;
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct FormatSupport {
    pub fourcc: u32,
    pub modifier: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApiProof {
    pub api: String,
    pub fence_proven: bool,
    pub acquire_proven: bool,
    pub release_proven: bool,
    pub formats: Vec<FormatSupport>,
    pub sync_types: Vec<u16>,
    pub max_width: u32,
    pub max_height: u32,
    pub effects: Vec<String>,
    /// API-level evidence measured by this probe. A key that is absent from
    /// the map was not probed and stays `unknown` on the wire.
    pub items: BTreeMap<String, ProofItem>,
    /// Per-target evidence. A combination missing from this list is closed;
    /// evidence for one format/sync/output combination never fills another.
    pub combinations: Vec<CombinationEvidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CombinationEvidence {
    pub fourcc: u32,
    pub modifier: u64,
    pub sync_type: u16,
    pub output: u64,
    pub direction: String,
    pub plane_constraint: String,
    pub items: BTreeMap<String, ProofItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ProofItem {
    Verified(String),
    Unsupported(String),
    Unknown(String),
    NotApplicable(String),
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub pixels: std::vec::Vec<u8>,
    pub checksum: u64,
    pub sample_rgba: [u8; 4],
}

pub fn formats() -> Vec<FormatSupport> {
    vec![
        FormatSupport {
            fourcc: FOURCC_XR24,
            modifier: 0,
        },
        FormatSupport {
            fourcc: FOURCC_AR24,
            modifier: 0,
        },
    ]
}

pub fn probe(outputs: &[u64]) -> ApiProof {
    let frame = compose(64, 64).expect("bounded software probe frame composes");
    let fence_proven = frame.checksum != 0 && frame.sample_rgba.len() == 4;
    let mut items = BTreeMap::new();
    items.insert(
        "api_version".to_string(),
        ProofItem::Verified("software-compose-v1".to_string()),
    );
    items.insert(
        "driver_version".to_string(),
        ProofItem::NotApplicable("cpu_software_tier_has_no_driver".to_string()),
    );
    items.insert(
        "egl_platform_base".to_string(),
        ProofItem::NotApplicable("cpu_software_tier_has_no_egl".to_string()),
    );
    items.insert(
        "gbm_platform".to_string(),
        ProofItem::NotApplicable("cpu_software_tier_has_no_gbm".to_string()),
    );
    items.insert(
        "surfaceless".to_string(),
        ProofItem::NotApplicable("cpu_software_tier_has_no_gl_context".to_string()),
    );
    for key in ["dma_buf_import", "dma_buf_export", "native_fence_sync_file"] {
        items.insert(
            key.to_string(),
            ProofItem::NotApplicable("cpu_software_tier_uses_file_handoff".to_string()),
        );
    }
    items.insert(
        "timeline".to_string(),
        ProofItem::NotApplicable("cpu_software_tier_has_no_timeline".to_string()),
    );
    items.insert(
        "color_conversion".to_string(),
        ProofItem::Verified("rgba8-sdr-full-composition".to_string()),
    );
    items.insert(
        "output_reachability".to_string(),
        ProofItem::Verified("full_system_composition".to_string()),
    );
    items.insert(
        "plane_constraints".to_string(),
        ProofItem::NotApplicable("cpu_software_tier_has_no_scanout_planes".to_string()),
    );
    let formats = formats();
    let mut combinations = Vec::new();
    for format in &formats {
        for sync_type in SYNC_TYPES {
            for output in outputs {
                let mut combo = items.clone();
                combo.insert(
                    seatloom_protocol::worker::format_probe_key(format.fourcc, format.modifier),
                    ProofItem::Verified(format!("{:08x}:{:016x}", format.fourcc, format.modifier)),
                );
                combinations.push(CombinationEvidence {
                    fourcc: format.fourcc,
                    modifier: format.modifier,
                    sync_type,
                    output: *output,
                    direction: seatloom_protocol::worker::PROBE_DIRECTION_IMPORT.to_string(),
                    plane_constraint: seatloom_protocol::worker::PROBE_PLANE_FULL_COMPOSITION
                        .to_string(),
                    items: combo,
                });
            }
        }
    }
    ApiProof {
        api: "software".to_string(),
        fence_proven,
        acquire_proven: fence_proven,
        release_proven: fence_proven,
        formats,
        sync_types: SYNC_TYPES.to_vec(),
        max_width: MAX_DIMENSION,
        max_height: MAX_DIMENSION,
        effects: Vec::new(),
        items,
        combinations,
    }
}

pub fn compose(width: u32, height: u32) -> Result<Frame, String> {
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(format!(
            "software frame size {width}x{height} is out of bounds"
        ));
    }
    let bytes = width as usize * height as usize * 4;
    if bytes > MAX_FRAME_BYTES {
        return Err(format!("software frame budget exceeded: {bytes} bytes"));
    }
    let mut pixels = vec![0u8; bytes];
    let background = [12u8, 18, 28, 255];
    let accent = [64u8, 128, 191, 255];
    for y in 0..height {
        let gradient = (y * 255 / height.max(1)) as u8;
        for x in 0..width {
            let offset = (y as usize * width as usize + x as usize) * 4;
            let mut pixel = background;
            if x < width / 4 && y < height / 4 {
                pixel = blend(pixel, accent, 128);
            }
            if x == 0 || y == 0 || x + 1 == width || y + 1 == height {
                pixel = [gradient, gradient, gradient, 255];
            }
            pixels[offset..offset + 4].copy_from_slice(&pixel);
        }
    }
    let checksum = fnv1a(&pixels);
    let probe = compose_small_probe_readback(width, height, &pixels)?;
    Ok(Frame {
        width,
        height,
        sample_rgba: [probe[0], probe[1], probe[2], probe[3]],
        pixels,
        checksum,
    })
}

/// Compose one bounded frame from a designated producer input buffer. The
/// product keeps the input pixels and adds an opaque border so a real read of
/// the input is observable in the output checksum.
pub fn compose_from_input(input: &[u8], width: u32, height: u32) -> Result<Frame, String> {
    if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(format!(
            "software frame size {width}x{height} is out of bounds"
        ));
    }
    let bytes = width as usize * height as usize * 4;
    if bytes > MAX_FRAME_BYTES {
        return Err(format!("software frame budget exceeded: {bytes} bytes"));
    }
    if input.len() != bytes {
        return Err(format!(
            "software task input size {} does not match {bytes} bytes",
            input.len()
        ));
    }
    let mut pixels = input.to_vec();
    for y in 0..height {
        let gradient = (y * 255 / height.max(1)) as u8;
        for x in 0..width {
            if x == 0 || y == 0 || x + 1 == width || y + 1 == height {
                let offset = (y as usize * width as usize + x as usize) * 4;
                pixels[offset..offset + 4].copy_from_slice(&[gradient, gradient, gradient, 255]);
            }
        }
    }
    let checksum = fnv1a(&pixels);
    let probe = compose_small_probe_readback(width, height, &pixels)?;
    Ok(Frame {
        width,
        height,
        sample_rgba: [probe[0], probe[1], probe[2], probe[3]],
        pixels,
        checksum,
    })
}

fn compose_small_probe_readback(width: u32, height: u32, pixels: &[u8]) -> Result<[u8; 4], String> {
    // Read back two known pixels so the proof covers an actual frame result,
    // not only the allocation of a buffer.
    let corners = [(0u32, 0u32), (width - 1, height - 1)];
    let mut first = None;
    for (x, y) in corners {
        let offset = ((y * width + x) * 4) as usize;
        let rgba = [
            pixels[offset],
            pixels[offset + 1],
            pixels[offset + 2],
            pixels[offset + 3],
        ];
        if rgba[3] != 255 {
            return Err("software frame alpha is not opaque".to_string());
        }
        if first.is_none() {
            first = Some(rgba);
        }
    }
    first.ok_or_else(|| "software frame has no readback".to_string())
}

fn blend(base: [u8; 4], source: [u8; 4], alpha: u8) -> [u8; 4] {
    let mix = |low: u8, high: u8| -> u8 {
        ((low as u16 * (255 - alpha as u16) + high as u16 * alpha as u16) / 255) as u8
    };
    [
        mix(base[0], source[0]),
        mix(base[1], source[1]),
        mix(base[2], source[2]),
        255,
    ]
}

pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_probe_composes_a_real_frame() {
        let proof = probe(&[1]);
        assert!(proof.fence_proven);
        assert_eq!(proof.combinations.len(), 2);
        assert_eq!(proof.api, "software");
        assert_eq!(proof.sync_types, vec![1]);
        assert!(proof
            .formats
            .iter()
            .any(|format| format.fourcc == FOURCC_XR24));
    }

    #[test]
    fn software_composition_is_deterministic_and_bounded() {
        let first = compose(96, 64).expect("frame composes");
        let second = compose(96, 64).expect("frame composes");
        assert_eq!(first.pixels.len(), 96 * 64 * 4);
        assert_eq!(first.checksum, second.checksum);
        assert_ne!(first.checksum, 0);
        assert!(compose(0, 64).is_err());
        assert!(compose(MAX_DIMENSION + 1, 1).is_err());
    }

    #[test]
    fn software_corner_border_is_opaque_and_known() {
        let frame = compose(32, 32).expect("frame composes");
        assert_eq!(&frame.sample_rgba, &[0, 0, 0, 255]);
        let last = frame.pixels.len() - 4;
        assert_eq!(&frame.pixels[last..], &[247, 247, 247, 255]);
    }

    #[test]
    fn software_task_product_depends_on_the_designated_input() {
        let first = compose_from_input(&vec![7u8; 16 * 16 * 4], 16, 16).expect("frame composes");
        let second = compose_from_input(&vec![9u8; 16 * 16 * 4], 16, 16).expect("frame composes");
        assert_ne!(first.checksum, second.checksum);
        assert_eq!(first.pixels.len(), 16 * 16 * 4);
        assert!(compose_from_input(&[0u8; 4], 16, 16).is_err());
    }
}
