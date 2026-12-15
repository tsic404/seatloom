//! Probe the real DRM/KMS atomic path on a device node.
//!
//! Usage: `cargo run -p seatloom-core --example drm_kms_probe -- [card] [WxH] [direct|plane|full]`
//! The probe submits one frame through the real backend, prints the matching
//! flip/vblank and kernel plane state, then stops scanout and prints the stop
//! evidence. It is a hardware evidence entry, not a replacement for the
//! daemon or its trusted-UI paths.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use nix::sys::memfd::{memfd_create, MemFdCreateFlag};
use seatloom_core::drm::{DrmKmsDevice, KmsOps};
use seatloom_core::render::FORMAT_XRGB8888;
use seatloom_core::{
    BackendFrame, DrmKmsBackend, OutputConfig, PresentationBackend, PresentationPath, SystemClock,
    TrustedLayerDescriptor, TrustedLayerKind,
};
use seatloom_protocol::{BufferDescriptor, PlaneDesc};

const UDMABUF_CREATE: nix::libc::c_ulong = 0x4018_7542;

#[repr(C)]
struct UdmabufCreate {
    memfd: u32,
    flags: u32,
    offset: u64,
    size: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let device = args
        .first()
        .cloned()
        .unwrap_or_else(|| "/dev/dri/card0".to_string());
    let geometry = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "1024x768".to_string());
    let mode = args.get(2).cloned().unwrap_or_else(|| "direct".to_string());
    let (width, height) = geometry
        .split_once('x')
        .ok_or("geometry must be WIDTHxHEIGHT")?;
    let width: u32 = width.parse()?;
    let height: u32 = height.parse()?;
    let path = match mode.as_str() {
        "direct" => PresentationPath::DirectScanout,
        "plane" => PresentationPath::PlaneComposition,
        "full" => PresentationPath::FullSystemComposition,
        _ => return Err("mode must be direct, plane or full".into()),
    };
    let stride = width * 4;
    let pixels = vec![0x40u8; (stride * height) as usize];
    let memfd = memfd_with_pixels(&pixels)?;
    let (storage_owned, storage_note) = if path == PresentationPath::FullSystemComposition {
        (memfd, "memfd")
    } else {
        (
            udmabuf(memfd.as_raw_fd(), u64::from(stride) * u64::from(height))?,
            "udmabuf",
        )
    };
    let storage = storage_owned.as_fd();

    let clock = Arc::new(SystemClock);
    let config = [OutputConfig::standard("probe", width, height)];
    let device = DrmKmsDevice::open(&device, &config, clock.clone(), None)?;
    let output = device.outputs()[0].clone();
    println!(
        "output id={} {}x{} connector={} crtc={}",
        output.output_id, output.width, output.height, output.connector_id, output.crtc_id
    );
    let mut backend = DrmKmsBackend::new(Box::new(device), clock);
    let frame = BackendFrame {
        frame_id: 1,
        snapshot_id: 7,
        output_id: output.output_id,
        output_generation: 1,
        layout_generation: 1,
        device_generation: 1,
        buffer_id: 1,
        buffer_generation: 1,
        width,
        height,
        content_revision: 1,
        path,
        descriptor: BufferDescriptor {
            width,
            height,
            fourcc: FORMAT_XRGB8888,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride,
            }],
            sync_type: 1,
        },
        trusted_layer_ids: vec![1],
        trusted_layers: vec![TrustedLayerDescriptor {
            layer_id: 1,
            kind: TrustedLayerKind::SafetyBase,
            visible_order: 1,
            opaque: true,
            covers_output: true,
        }],
    };
    let decision = backend.submit(&frame, &[storage]);
    println!("mode={mode} storage={storage_note} decision={decision:?}");
    if let Some(flip) = backend.last_flip() {
        println!("flip={}", serde_json::to_string(&flip)?);
        println!(
            "planes={}",
            flip.planes
                .iter()
                .map(|plane| format!("{:?}", plane.plane_type))
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    let stop = backend.stop_scanout(output.output_id, 1)?;
    println!("stop={}", serde_json::to_string(&stop)?);
    Ok(())
}

fn memfd_with_pixels(pixels: &[u8]) -> Result<OwnedFd, Box<dyn std::error::Error>> {
    let fd = memfd_create(
        c"seatloom-kms-probe",
        MemFdCreateFlag::MFD_CLOEXEC | MemFdCreateFlag::MFD_ALLOW_SEALING,
    )?;
    let mut file = File::from(fd);
    file.write_all(pixels)?;
    file.seek(SeekFrom::Start(0))?;
    // udmabuf only accepts a sealed shmem file, so keep it from shrinking
    // while the DMA-BUF exists.
    let sealed = unsafe { nix::libc::fcntl(file.as_raw_fd(), 1033, 0x2) };
    if sealed < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let owned = file.into();
    Ok(owned)
}

fn udmabuf(memfd: i32, size: u64) -> Result<OwnedFd, Box<dyn std::error::Error>> {
    let dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")?;
    let create = UdmabufCreate {
        memfd: memfd as u32,
        flags: 0,
        offset: 0,
        size,
    };
    let fd = unsafe { nix::libc::ioctl(dev.as_raw_fd(), UDMABUF_CREATE, &create) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
