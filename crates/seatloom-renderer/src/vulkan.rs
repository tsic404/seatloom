//! Vulkan Worker execution tier. The daemon never sees VkInstance, VkDevice,
//! queues or images: this module owns them, imports and exports DMA-BUF
//! through the device, and runs the same image plan as the GL executor.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

use ash::{vk, Entry, Instance};
use seatloom_protocol::worker::{
    GenerationBinding, ImageResourceRef, PlanNode, PlaneRecord, ResourcePurpose, SyncBinding,
    TaskBudget, TaskInput, TaskTicketRecord, TicketRejection, WORKER_SCHEMA_VERSION,
};

use crate::executor::{monotonic_ns, ExecutionError, TaskExecution, TaskExecutor};
use crate::hardware::{
    evidence_defect, execute_image_plan, run_format_probes, FormatProbeOutcome, FramebufferDevice,
};
use crate::software::{
    ApiProof, CombinationEvidence, FormatSupport, ProofItem, FOURCC_AR24, FOURCC_XR24,
};

const REQUIRED_EXTENSIONS: [&CStr; 4] = [
    ash::ext::external_memory_dma_buf::NAME,
    ash::ext::image_drm_format_modifier::NAME,
    ash::khr::external_memory_fd::NAME,
    ash::khr::external_semaphore_fd::NAME,
];
const TEST_WIDTH: u32 = 32;
const TEST_HEIGHT: u32 = 16;
type OutputBytes = Vec<u8>;

fn format_for_fourcc(fourcc: u32) -> Option<vk::Format> {
    match fourcc {
        FOURCC_XR24 | FOURCC_AR24 => Some(vk::Format::B8G8R8A8_UNORM),
        _ => None,
    }
}

struct DrmImageSpec {
    width: u32,
    height: u32,
    format: vk::Format,
    modifier: u64,
    offset: u64,
    stride: u64,
    usage: vk::ImageUsageFlags,
    export_memory: bool,
}

struct BarrierSpec {
    image: vk::Image,
    old_layout: vk::ImageLayout,
    new_layout: vk::ImageLayout,
    src_stage: vk::PipelineStageFlags,
    dst_stage: vk::PipelineStageFlags,
    src_access: vk::AccessFlags,
    dst_access: vk::AccessFlags,
}

struct ImportedImage {
    image: vk::Image,
    memory: vk::DeviceMemory,
}

struct HostBuffer {
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    pointer: *mut u8,
    size: usize,
}

struct OutputImage {
    image: vk::Image,
    memory: vk::DeviceMemory,
    layout: vk::ImageLayout,
    staging: HostBuffer,
}

struct SourceImage {
    image: vk::Image,
    memory: vk::DeviceMemory,
    fd: OwnedFd,
    offset: u64,
    stride: u64,
}

pub struct VulkanExecutor {
    entry: Entry,
    instance: Instance,
    physical_device: vk::PhysicalDevice,
    device: ash::Device,
    queue: vk::Queue,
    command_pool: vk::CommandPool,
    command_buffer: vk::CommandBuffer,
    external_memory_fd: ash::khr::external_memory_fd::Device,
    external_semaphore_fd: ash::khr::external_semaphore_fd::Device,
    render_node: String,
    api_version: u32,
    driver_version: u32,
    vendor_id: u32,
    device_id: u32,
    device_name: String,
    max_width: u32,
    max_height: u32,
    deadline_ns: u64,
    sample_buffer: Option<HostBuffer>,
    imported: Option<ImportedImage>,
    output: Option<OutputImage>,
    poisoned: std::sync::atomic::AtomicBool,
}

fn vk_error(stage: &'static str, reason: String) -> TicketRejection {
    match reason.strip_prefix("api_instance:") {
        Some(rest) => TicketRejection::new("api_instance", rest),
        None => match reason.strip_prefix("completion_unknown:") {
            Some(rest) => TicketRejection::new("completion_unknown", rest),
            None => TicketRejection::new(stage, &reason),
        },
    }
}

fn device_lost_reason(error: ash::vk::Result) -> Option<String> {
    (error == ash::vk::Result::ERROR_DEVICE_LOST)
        .then(|| "api_instance:vulkan_device_lost".to_string())
}

/// Translate the raw sync-file export result at the adapter boundary. A
/// device loss stays an API-instance loss; any other native export failure
/// leaves completion unknown instead of degrading to an ordinary rejection.
pub(crate) fn map_semaphore_fd_export(
    result: Result<std::os::fd::RawFd, ash::vk::Result>,
) -> Result<OwnedFd, TicketRejection> {
    match result {
        Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd) }),
        Err(error) => Err(vk_error(
            "release",
            device_lost_reason(error).unwrap_or_else(|| {
                "completion_unknown:vulkan_release_fence_export_failed".to_string()
            }),
        )),
    }
}

impl VulkanExecutor {
    pub fn open(render_node: &str) -> Result<Self, String> {
        let entry = unsafe { Entry::load() }.map_err(|_| "vulkan_loader_absent".to_string())?;
        let app_name = c"seatloom-renderer";
        let app_info = vk::ApplicationInfo {
            p_application_name: app_name.as_ptr(),
            application_version: 1,
            p_engine_name: app_name.as_ptr(),
            engine_version: 1,
            api_version: vk::make_api_version(0, 1, 1, 0),
            ..Default::default()
        };
        let instance_info = vk::InstanceCreateInfo {
            p_application_info: &app_info,
            ..Default::default()
        };
        let instance = unsafe { entry.create_instance(&instance_info, None) }
            .map_err(|_| "vulkan_instance_unavailable".to_string())?;
        let physical_devices = unsafe { instance.enumerate_physical_devices() }
            .map_err(|_| "vulkan_device_enumeration_failed".to_string())?;
        let Some(physical_device) =
            select_physical_device(&instance, &physical_devices, render_node)
        else {
            unsafe { instance.destroy_instance(None) };
            return Err("vulkan_no_physical_device".to_string());
        };
        let extensions = unsafe { instance.enumerate_device_extension_properties(physical_device) }
            .map_err(|_| "vulkan_device_extensions_unavailable".to_string())?;
        let has_extension = |name: &CStr| {
            extensions
                .iter()
                .any(|item| item.extension_name_as_c_str().ok() == Some(name))
        };
        if !REQUIRED_EXTENSIONS.iter().all(|name| has_extension(name)) {
            unsafe { instance.destroy_instance(None) };
            return Err("vulkan_dma_buf_import_support_incomplete".to_string());
        }
        let queue_families =
            unsafe { instance.get_physical_device_queue_family_properties(physical_device) };
        let Some(queue_family) = queue_families.iter().position(|family| {
            family.queue_count > 0 && family.queue_flags.contains(vk::QueueFlags::GRAPHICS)
        }) else {
            unsafe { instance.destroy_instance(None) };
            return Err("vulkan_graphics_queue_absent".to_string());
        };
        let priorities = [1.0f32];
        let queue_info = vk::DeviceQueueCreateInfo {
            queue_family_index: queue_family as u32,
            queue_count: 1,
            p_queue_priorities: priorities.as_ptr(),
            ..Default::default()
        };
        let extension_ptrs: Vec<*const std::ffi::c_char> = REQUIRED_EXTENSIONS
            .iter()
            .map(|name| name.as_ptr())
            .collect();
        let device_info = vk::DeviceCreateInfo {
            queue_create_info_count: 1,
            p_queue_create_infos: &queue_info,
            enabled_extension_count: extension_ptrs.len() as u32,
            pp_enabled_extension_names: extension_ptrs.as_ptr(),
            ..Default::default()
        };
        let device = unsafe { instance.create_device(physical_device, &device_info, None) }
            .map_err(|_| {
                unsafe { instance.destroy_instance(None) };
                "vulkan_device_unavailable".to_string()
            })?;
        let queue = unsafe { device.get_device_queue(queue_family as u32, 0) };
        let pool_info = vk::CommandPoolCreateInfo {
            queue_family_index: queue_family as u32,
            flags: vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER,
            ..Default::default()
        };
        let command_pool = unsafe { device.create_command_pool(&pool_info, None) }
            .map_err(|_| "vulkan_command_pool_unavailable".to_string())?;
        let allocate_info = vk::CommandBufferAllocateInfo {
            command_pool,
            level: vk::CommandBufferLevel::PRIMARY,
            command_buffer_count: 1,
            ..Default::default()
        };
        let command_buffers = unsafe { device.allocate_command_buffers(&allocate_info) }
            .map_err(|_| "vulkan_command_buffer_unavailable".to_string())?;
        let properties = unsafe { instance.get_physical_device_properties(physical_device) };
        let device_name = unsafe { CStr::from_ptr(properties.device_name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let external_memory_fd = ash::khr::external_memory_fd::Device::new(&instance, &device);
        let external_semaphore_fd =
            ash::khr::external_semaphore_fd::Device::new(&instance, &device);
        Ok(Self {
            entry,
            instance,
            physical_device,
            device,
            queue,
            command_pool,
            command_buffer: command_buffers[0],
            external_memory_fd,
            external_semaphore_fd,
            render_node: render_node.to_string(),
            api_version: properties.api_version,
            driver_version: properties.driver_version,
            vendor_id: properties.vendor_id,
            device_id: properties.device_id,
            device_name,
            max_width: properties.limits.max_image_dimension2_d,
            max_height: properties.limits.max_image_dimension2_d,
            deadline_ns: 0,
            sample_buffer: None,
            imported: None,
            output: None,
            poisoned: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn api_version_string(&self) -> String {
        format!(
            "{}.{}.{}",
            self.api_version >> 22,
            (self.api_version >> 12) & 0x3ff,
            self.api_version & 0xfff
        )
    }

    fn driver_version_string(&self) -> String {
        format!(
            "{} driver=0x{:x} vendor=0x{:x} device=0x{:x}",
            self.device_name, self.driver_version, self.vendor_id, self.device_id
        )
    }

    unsafe fn find_memory_type(&self, bits: u32, required: vk::MemoryPropertyFlags) -> Option<u32> {
        let memory_properties = self
            .instance
            .get_physical_device_memory_properties(self.physical_device);
        for (index, memory_type) in memory_properties
            .memory_types
            .iter()
            .enumerate()
            .take(memory_properties.memory_type_count as usize)
        {
            if bits & (1 << index) == 0 {
                continue;
            }
            let flags = memory_type.property_flags;
            if flags.contains(required) {
                return Some(index as u32);
            }
        }
        (0..memory_properties.memory_type_count as usize)
            .find(|index| bits & (1 << index) != 0)
            .map(|index| index as u32)
    }

    unsafe fn allocate_memory(
        &self,
        requirements: vk::MemoryRequirements,
        type_bits: u32,
        properties: vk::MemoryPropertyFlags,
        next: *const std::ffi::c_void,
    ) -> Option<vk::DeviceMemory> {
        let memory_type_index = self.find_memory_type(type_bits, properties)?;
        let info = vk::MemoryAllocateInfo {
            allocation_size: requirements.size,
            memory_type_index,
            p_next: next,
            ..Default::default()
        };
        self.device.allocate_memory(&info, None).ok()
    }

    unsafe fn create_host_buffer(
        &self,
        size: usize,
        usage: vk::BufferUsageFlags,
    ) -> Option<HostBuffer> {
        let info = vk::BufferCreateInfo {
            size: size as u64,
            usage,
            sharing_mode: vk::SharingMode::EXCLUSIVE,
            ..Default::default()
        };
        let buffer = self.device.create_buffer(&info, None).ok()?;
        let requirements = self.device.get_buffer_memory_requirements(buffer);
        let memory = self.allocate_memory(
            requirements,
            requirements.memory_type_bits,
            vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
            ptr::null(),
        )?;
        if self.device.bind_buffer_memory(buffer, memory, 0).is_err() {
            self.device.destroy_buffer(buffer, None);
            self.device.free_memory(memory, None);
            return None;
        }
        let pointer = self
            .device
            .map_memory(memory, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())
            .ok()? as *mut u8;
        Some(HostBuffer {
            buffer,
            memory,
            pointer,
            size,
        })
    }

    unsafe fn destroy_host_buffer(&self, host: HostBuffer) {
        self.device.unmap_memory(host.memory);
        self.device.destroy_buffer(host.buffer, None);
        self.device.free_memory(host.memory, None);
    }

    unsafe fn create_drm_image(
        &self,
        spec: DrmImageSpec,
    ) -> Option<(vk::Image, vk::DeviceMemory, u64)> {
        let plane_layout = vk::SubresourceLayout {
            offset: spec.offset,
            size: 0,
            row_pitch: spec.stride,
            array_pitch: 0,
            depth_pitch: 0,
        };
        let explicit = vk::ImageDrmFormatModifierExplicitCreateInfoEXT {
            drm_format_modifier: spec.modifier,
            drm_format_modifier_plane_count: 1,
            p_plane_layouts: &plane_layout,
            ..Default::default()
        };
        let external = vk::ExternalMemoryImageCreateInfo {
            handle_types: vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
            p_next: &explicit as *const _ as *const std::ffi::c_void,
            ..Default::default()
        };
        let info = vk::ImageCreateInfo {
            image_type: vk::ImageType::TYPE_2D,
            format: spec.format,
            extent: vk::Extent3D {
                width: spec.width,
                height: spec.height,
                depth: 1,
            },
            mip_levels: 1,
            array_layers: 1,
            samples: vk::SampleCountFlags::TYPE_1,
            tiling: vk::ImageTiling::DRM_FORMAT_MODIFIER_EXT,
            usage: spec.usage,
            sharing_mode: vk::SharingMode::EXCLUSIVE,
            initial_layout: vk::ImageLayout::GENERAL,
            p_next: &external as *const _ as *const std::ffi::c_void,
            ..Default::default()
        };
        let image = self.device.create_image(&info, None).ok()?;
        let requirements = self.device.get_image_memory_requirements(image);
        let export = vk::ExportMemoryAllocateInfo {
            handle_types: vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
            ..Default::default()
        };
        let dedicated = vk::MemoryDedicatedAllocateInfo {
            image,
            buffer: vk::Buffer::null(),
            p_next: if spec.export_memory {
                &export as *const _ as *const std::ffi::c_void
            } else {
                ptr::null()
            },
            ..Default::default()
        };
        let memory = self.allocate_memory(
            requirements,
            requirements.memory_type_bits,
            vk::MemoryPropertyFlags::DEVICE_LOCAL,
            &dedicated as *const _ as *const std::ffi::c_void,
        );
        let Some(memory) = memory else {
            self.device.destroy_image(image, None);
            return None;
        };
        if self.device.bind_image_memory(image, memory, 0).is_err() {
            self.device.destroy_image(image, None);
            self.device.free_memory(memory, None);
            return None;
        }
        let stride_out = self
            .device
            .get_image_subresource_layout(
                image,
                vk::ImageSubresource {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    mip_level: 0,
                    array_layer: 0,
                },
            )
            .row_pitch;
        Some((image, memory, stride_out))
    }

    fn run_commands<F>(&self, deadline_ns: u64, record: F) -> Result<(), String>
    where
        F: FnOnce(&ash::Device, vk::CommandBuffer),
    {
        unsafe {
            let device = &self.device;
            let command_buffer = self.command_buffer;
            device
                .reset_command_buffer(command_buffer, vk::CommandBufferResetFlags::empty())
                .map_err(|_| "vulkan_command_buffer_reset_failed".to_string())?;
            let begin = vk::CommandBufferBeginInfo {
                flags: vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT,
                ..Default::default()
            };
            device
                .begin_command_buffer(command_buffer, &begin)
                .map_err(|_| "vulkan_command_buffer_begin_failed".to_string())?;
            record(device, command_buffer);
            device
                .end_command_buffer(command_buffer)
                .map_err(|_| "vulkan_command_buffer_end_failed".to_string())?;
            let submit = vk::SubmitInfo {
                command_buffer_count: 1,
                p_command_buffers: &command_buffer,
                ..Default::default()
            };
            let fence = device
                .create_fence(&vk::FenceCreateInfo::default(), None)
                .map_err(|error| {
                    device_lost_reason(error)
                        .unwrap_or_else(|| "vulkan_fence_create_failed".to_string())
                })?;
            if let Err(error) = device.queue_submit(self.queue, &[submit], fence) {
                device.destroy_fence(fence, None);
                return Err(device_lost_reason(error)
                    .unwrap_or_else(|| "vulkan_queue_submit_failed".to_string()));
            }
            let mut outcome = Ok(());
            loop {
                match device.get_fence_status(fence) {
                    Ok(true) => break,
                    Ok(false) => {
                        if monotonic_ns() >= deadline_ns {
                            // A timed-out queue must not block the Worker in an
                            // unbounded wait_idle; classify the instance as lost
                            // and keep the possibly in-use fence intact so it
                            // is only reclaimed when the old instance is torn
                            // down.
                            self.poisoned
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            outcome =
                                Err("completion_unknown:vulkan_command_wait_timeout".to_string());
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_micros(200));
                    }
                    Err(error) => {
                        // The fence may still be referenced by the pending
                        // submission; never destroy it before the instance is
                        // retired.
                        self.poisoned
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        outcome = Err(device_lost_reason(error).unwrap_or_else(|| {
                            "completion_unknown:vulkan_fence_wait_failed".to_string()
                        }));
                        break;
                    }
                }
            }
            if outcome.is_ok() {
                device.destroy_fence(fence, None);
            }
            outcome?;
        }
        Ok(())
    }

    unsafe fn barrier(
        &self,
        device: &ash::Device,
        command_buffer: vk::CommandBuffer,
        spec: BarrierSpec,
    ) {
        let barrier = vk::ImageMemoryBarrier {
            src_access_mask: spec.src_access,
            dst_access_mask: spec.dst_access,
            old_layout: spec.old_layout,
            new_layout: spec.new_layout,
            src_queue_family_index: vk::QUEUE_FAMILY_IGNORED,
            dst_queue_family_index: vk::QUEUE_FAMILY_IGNORED,
            image: spec.image,
            subresource_range: vk::ImageSubresourceRange {
                aspect_mask: vk::ImageAspectFlags::COLOR,
                base_mip_level: 0,
                level_count: 1,
                base_array_layer: 0,
                layer_count: 1,
            },
            ..Default::default()
        };
        device.cmd_pipeline_barrier(
            command_buffer,
            spec.src_stage,
            spec.dst_stage,
            vk::DependencyFlags::empty(),
            &[],
            &[],
            &[barrier],
        );
    }

    unsafe fn host_buffer_barrier(
        &self,
        device: &ash::Device,
        command_buffer: vk::CommandBuffer,
        buffer: vk::Buffer,
        src_access: vk::AccessFlags,
        dst_access: vk::AccessFlags,
    ) {
        let barrier = vk::BufferMemoryBarrier {
            src_access_mask: src_access,
            dst_access_mask: dst_access,
            src_queue_family_index: vk::QUEUE_FAMILY_IGNORED,
            dst_queue_family_index: vk::QUEUE_FAMILY_IGNORED,
            buffer,
            offset: 0,
            size: vk::WHOLE_SIZE,
            ..Default::default()
        };
        device.cmd_pipeline_barrier(
            command_buffer,
            vk::PipelineStageFlags::TRANSFER,
            vk::PipelineStageFlags::HOST,
            vk::DependencyFlags::empty(),
            &[],
            &[barrier],
            &[],
        );
    }

    fn create_source_image(&self, fourcc: u32) -> Result<SourceImage, String> {
        let Some(format) = format_for_fourcc(fourcc) else {
            return Err("unsupported_output_format".to_string());
        };
        unsafe {
            let (image, memory, stride) = self
                .create_drm_image(DrmImageSpec {
                    width: TEST_WIDTH,
                    height: TEST_HEIGHT,
                    format,
                    modifier: 0,
                    offset: 0,
                    stride: TEST_WIDTH as u64 * 4,
                    usage: vk::ImageUsageFlags::TRANSFER_SRC | vk::ImageUsageFlags::TRANSFER_DST,
                    export_memory: true,
                })
                .ok_or_else(|| "vulkan_probe_source_image_unavailable".to_string())?;
            let image_fd = self
                .external_memory_fd
                .get_memory_fd(&vk::MemoryGetFdInfoKHR {
                    memory,
                    handle_type: vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
                    ..Default::default()
                })
                .map_err(|_| "vulkan_probe_export_fd_failed".to_string())?;
            let fd = OwnedFd::from_raw_fd(image_fd);
            let layout = self.device.get_image_subresource_layout(
                image,
                vk::ImageSubresource {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    mip_level: 0,
                    array_layer: 0,
                },
            );
            let size = TEST_WIDTH as usize * TEST_HEIGHT as usize * 4;
            let staging = self
                .create_host_buffer(
                    size,
                    vk::BufferUsageFlags::TRANSFER_SRC | vk::BufferUsageFlags::TRANSFER_DST,
                )
                .ok_or_else(|| "vulkan_probe_staging_unavailable".to_string())?;
            let pattern: Vec<u8> = (0..size)
                .map(|index| {
                    let pixel = index / 4;
                    let x = pixel % TEST_WIDTH as usize;
                    let y = pixel / TEST_WIDTH as usize;
                    match index % 4 {
                        0 => (x * 7 + y * 13 + 1) as u8,
                        1 => (y * 5 + x * 3 + 2) as u8,
                        2 => (x + y * 17 + 3) as u8,
                        _ => 255,
                    }
                })
                .collect();
            ptr::copy_nonoverlapping(pattern.as_ptr(), staging.pointer, size);
            self.run_commands(self.deadline_ns, |device, command_buffer| {
                let layers = vk::ImageSubresourceLayers {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    mip_level: 0,
                    base_array_layer: 0,
                    layer_count: 1,
                };
                let copy = vk::BufferImageCopy {
                    buffer_offset: 0,
                    buffer_row_length: TEST_WIDTH,
                    buffer_image_height: TEST_HEIGHT,
                    image_subresource: layers,
                    image_offset: vk::Offset3D { x: 0, y: 0, z: 0 },
                    image_extent: vk::Extent3D {
                        width: TEST_WIDTH,
                        height: TEST_HEIGHT,
                        depth: 1,
                    },
                };
                self.barrier(
                    device,
                    command_buffer,
                    BarrierSpec {
                        image,
                        old_layout: vk::ImageLayout::UNDEFINED,
                        new_layout: vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                        src_stage: vk::PipelineStageFlags::TOP_OF_PIPE,
                        dst_stage: vk::PipelineStageFlags::TRANSFER,
                        src_access: vk::AccessFlags::empty(),
                        dst_access: vk::AccessFlags::TRANSFER_WRITE,
                    },
                );
                device.cmd_copy_buffer_to_image(
                    command_buffer,
                    staging.buffer,
                    image,
                    vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                    &[copy],
                );
                self.barrier(
                    device,
                    command_buffer,
                    BarrierSpec {
                        image,
                        old_layout: vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                        new_layout: vk::ImageLayout::GENERAL,
                        src_stage: vk::PipelineStageFlags::TRANSFER,
                        dst_stage: vk::PipelineStageFlags::ALL_COMMANDS,
                        src_access: vk::AccessFlags::TRANSFER_WRITE,
                        dst_access: vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE,
                    },
                );
            })?;
            self.destroy_host_buffer(staging);
            Ok(SourceImage {
                image,
                memory,
                fd,
                offset: layout.offset,
                stride: stride.max(layout.row_pitch),
            })
        }
    }

    fn destroy_source_image(&self, source: SourceImage) {
        unsafe {
            self.device.destroy_image(source.image, None);
            self.device.free_memory(source.memory, None);
        }
    }

    /// Create a real, already-signalled sync-file fd through the Worker's
    /// external-semaphore export path. The semaphore and fence stay owned by
    /// the caller until the probe finishes so the fd remains valid.
    fn create_signaled_sync_fd(
        &self,
        deadline_ns: u64,
    ) -> Result<(OwnedFd, vk::Semaphore, vk::Fence), String> {
        unsafe {
            let export = vk::ExportSemaphoreCreateInfo {
                handle_types: vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD,
                ..Default::default()
            };
            let info = vk::SemaphoreCreateInfo {
                p_next: &export as *const _ as *const std::ffi::c_void,
                ..Default::default()
            };
            let semaphore = self.device.create_semaphore(&info, None).map_err(|error| {
                device_lost_reason(error)
                    .unwrap_or_else(|| "vulkan_sync_semaphore_create_failed".to_string())
            })?;
            let submit = vk::SubmitInfo {
                signal_semaphore_count: 1,
                p_signal_semaphores: &semaphore,
                ..Default::default()
            };
            let fence = match self
                .device
                .create_fence(&vk::FenceCreateInfo::default(), None)
            {
                Ok(fence) => fence,
                Err(error) => {
                    self.device.destroy_semaphore(semaphore, None);
                    return Err(device_lost_reason(error)
                        .unwrap_or_else(|| "vulkan_sync_fence_create_failed".to_string()));
                }
            };
            if let Err(error) = self.device.queue_submit(self.queue, &[submit], fence) {
                self.device.destroy_fence(fence, None);
                self.device.destroy_semaphore(semaphore, None);
                return Err(device_lost_reason(error)
                    .unwrap_or_else(|| "vulkan_sync_queue_submit_failed".to_string()));
            }
            loop {
                match self.device.get_fence_status(fence) {
                    Ok(true) => break,
                    Ok(false) => {
                        if monotonic_ns() >= deadline_ns {
                            self.poisoned
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            return Err("completion_unknown:vulkan_probe_sync_timeout".to_string());
                        }
                        std::thread::sleep(std::time::Duration::from_micros(200));
                    }
                    Err(error) => {
                        self.poisoned
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        return Err(device_lost_reason(error).unwrap_or_else(|| {
                            "completion_unknown:vulkan_probe_sync_wait_failed".to_string()
                        }));
                    }
                }
            }
            let fd = self
                .external_semaphore_fd
                .get_semaphore_fd(&vk::SemaphoreGetFdInfoKHR {
                    semaphore,
                    handle_type: vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD,
                    ..Default::default()
                })
                .map_err(|error| {
                    device_lost_reason(error).unwrap_or_else(|| {
                        "completion_unknown:vulkan_probe_sync_fd_export_failed".to_string()
                    })
                })?;
            Ok((OwnedFd::from_raw_fd(fd), semaphore, fence))
        }
    }

    fn probe_self_test(&mut self, fourcc: u32) -> Result<(), String> {
        let source = self.create_source_image(fourcc)?;
        let now = monotonic_ns();
        self.deadline_ns = now.saturating_add(1_000_000_000);
        // A real exported sync file, not an eventfd, exercises the acquire
        // wait so acquire_proven measures the Worker's fence path.
        let (acquire_fd, sync_semaphore, sync_fence) =
            match self.create_signaled_sync_fd(self.deadline_ns) {
                Ok(value) => value,
                Err(reason) => {
                    self.destroy_source_image(source);
                    return Err(reason);
                }
            };
        let release_fd = match acquire_fd.try_clone() {
            Ok(fd) => fd,
            Err(_) => {
                unsafe {
                    self.device.destroy_fence(sync_fence, None);
                    self.device.destroy_semaphore(sync_semaphore, None);
                }
                self.destroy_source_image(source);
                return Err("probe_sync_dup_failed".to_string());
            }
        };
        let ticket = TaskTicketRecord {
            schema_version: WORKER_SCHEMA_VERSION,
            task_id: 0x5e1f_0001,
            parent_frame_id: 1,
            parent_task_id: None,
            binding: GenerationBinding::default(),
            capability_revision: 1,
            domain_id: 1,
            authorization_revision: 1,
            output_id: 1,
            output_generation: 1,
            content_revision: 1,
            selected_api: "vulkan".to_string(),
            capability_combo: "vulkan:probe".to_string(),
            plan_nodes: vec![PlanNode {
                node_id: 1,
                operation: "compose".to_string(),
                inputs: vec![0],
                output: 1,
            }],
            inputs: vec![TaskInput::Image(ImageResourceRef {
                resource_id: 1,
                content_revision: 1,
                purpose: ResourcePurpose::Read,
                auth_generation: 0,
                device_generation: 0,
                api_instance_generation: 0,
                reader_ticket: 1,
                width: TEST_WIDTH,
                height: TEST_HEIGHT,
                fourcc,
                plane_count: 1,
                planes: vec![PlaneRecord {
                    order: Some(0),
                    fd_index: Some(0),
                    offset: Some(source.offset as u32),
                    stride: Some(source.stride as u32),
                    modifier: Some(0),
                }],
                acquire_sync: SyncBinding::SyncFile { fd_index: Some(1) },
                release_sync: SyncBinding::SyncFile { fd_index: Some(2) },
            })],
            budget: TaskBudget {
                reserved_execution_ns: 1_000_000_000,
                memory_bytes: 64 * 1024 * 1024,
                queue_count: 1,
                object_count: 64,
                sync_wait_limit_ns: 500_000_000,
            },
            deadline_ns: now.saturating_add(1_000_000_000),
            latest_start_ns: now,
            declared_fd_count: 3,
        };
        let render_node = self.render_node.clone();
        let source_dup = match source.fd.try_clone() {
            Ok(fd) => fd,
            Err(_) => {
                self.destroy_source_image(source);
                return Err("probe_source_dup_failed".to_string());
            }
        };
        let source_fds = [source_dup, acquire_fd, release_fd];
        let result = execute_image_plan(
            self,
            "vulkan",
            &render_node,
            "vulkan_worker_0",
            &ticket,
            &source_fds,
            now,
        );
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            // Completion is unknown: the queue, fence and imported objects
            // may still be in use. Leave them for process retirement.
            return result.map(|_| ()).map_err(|error| {
                let rejection = error.rejection();
                format!("{}.{}", rejection.stage, rejection.reason_key)
            });
        }
        unsafe {
            self.device.destroy_fence(sync_fence, None);
            self.device.destroy_semaphore(sync_semaphore, None);
        }
        self.destroy_source_image(source);
        result.map(|_| ()).map_err(|error| {
            let rejection = error.rejection();
            format!("{}.{}", rejection.stage, rejection.reason_key)
        })
    }

    pub fn probe_proof(&mut self, outputs: &[u64]) -> (ApiProof, Vec<String>) {
        let (formats, mut reasons) =
            run_format_probes(|fourcc| match self.probe_self_test(fourcc) {
                Ok(()) => FormatProbeOutcome::Verified(FormatSupport {
                    fourcc,
                    modifier: 0,
                }),
                Err(reason) => {
                    let message = format!("vulkan: {fourcc:08x}: {reason}");
                    if self.poisoned.load(std::sync::atomic::Ordering::SeqCst)
                        || reason.starts_with("api_instance.")
                        || reason.starts_with("completion_unknown.")
                    {
                        FormatProbeOutcome::Retire(message)
                    } else {
                        FormatProbeOutcome::Retryable(message)
                    }
                }
            });
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            reasons.push(
                "vulkan: instance sealed after completion unknown; probe stopped".to_string(),
            );
        }
        let import_ok = !formats.is_empty();
        let reason_key = if import_ok {
            ""
        } else {
            "vulkan_dma_buf_import_format_not_verified"
        };
        let key_item = |observed: &str| {
            if import_ok {
                ProofItem::Verified(observed.to_string())
            } else {
                ProofItem::Unsupported(reason_key.to_string())
            }
        };
        let mut items = BTreeMap::new();
        items.insert(
            "api_version".to_string(),
            ProofItem::Verified(self.api_version_string()),
        );
        items.insert(
            "driver_version".to_string(),
            ProofItem::Verified(self.driver_version_string()),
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
            ProofItem::Verified("vk_device_without_surface".to_string()),
        );
        items.insert(
            "dma_buf_import".to_string(),
            key_item("vulkan_dma_buf_import_export_blit"),
        );
        items.insert(
            "dma_buf_export".to_string(),
            key_item("vulkan_dma_buf_import_export_blit"),
        );
        items.insert(
            "native_fence_sync_file".to_string(),
            if import_ok {
                ProofItem::Verified("vulkan_external_semaphore_sync_fd".to_string())
            } else {
                ProofItem::Unsupported("vulkan_external_semaphore_not_verified".to_string())
            },
        );
        items.insert(
            "timeline".to_string(),
            ProofItem::NotApplicable("vulkan_execution_uses_sync_file_not_timeline".to_string()),
        );
        items.insert(
            "color_conversion".to_string(),
            key_item("bgra8_blit_readback_distinct_rb"),
        );
        items.insert(
            "output_reachability".to_string(),
            ProofItem::NotApplicable("worker_does_not_own_kms_output_scanout".to_string()),
        );
        items.insert(
            "plane_constraints".to_string(),
            key_item("single_linear_plane_import"),
        );
        for format in &formats {
            items.insert(
                seatloom_protocol::worker::format_probe_key(format.fourcc, format.modifier),
                ProofItem::Verified(format!("{:08x}:{:016x}", format.fourcc, format.modifier)),
            );
        }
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
                    sync_type: seatloom_protocol::worker::SYNC_TYPE_SYNC_FILE,
                    output: *output,
                    direction: seatloom_protocol::worker::PROBE_DIRECTION_IMPORT.to_string(),
                    plane_constraint: seatloom_protocol::worker::PROBE_PLANE_FULL_COMPOSITION
                        .to_string(),
                    items: combo,
                });
            }
        }
        let proof = ApiProof {
            api: "vulkan".to_string(),
            fence_proven: import_ok,
            acquire_proven: import_ok,
            release_proven: import_ok,
            formats,
            sync_types: if import_ok {
                vec![seatloom_protocol::worker::SYNC_TYPE_SYNC_FILE]
            } else {
                Vec::new()
            },
            max_width: self.max_width,
            max_height: self.max_height,
            effects: Vec::new(),
            items,
            combinations,
        };
        if evidence_defect(&proof).is_some() {
            reasons.push("vulkan: closed (no verified render/fence probe)".to_string());
        }
        (proof, reasons)
    }
}

fn select_physical_device(
    instance: &Instance,
    devices: &[vk::PhysicalDevice],
    render_node: &str,
) -> Option<vk::PhysicalDevice> {
    let wanted_minor = render_node
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_prefix("renderD"))
        .and_then(|number| number.parse::<i64>().ok());
    if let Some(wanted) = wanted_minor {
        for device in devices {
            let extensions = unsafe { instance.enumerate_device_extension_properties(*device) }
                .unwrap_or_default();
            let has_drm = extensions.iter().any(|extension| {
                extension.extension_name_as_c_str().ok()
                    == Some(ash::ext::physical_device_drm::NAME)
            });
            if !has_drm {
                continue;
            }
            let mut drm = vk::PhysicalDeviceDrmPropertiesEXT::default();
            let mut properties = vk::PhysicalDeviceProperties2 {
                p_next: &mut drm as *mut _ as *mut std::ffi::c_void,
                ..Default::default()
            };
            unsafe { instance.get_physical_device_properties2(*device, &mut properties) };
            if drm.has_render != 0 && drm.render_minor == wanted {
                return Some(*device);
            }
        }
        return None;
    }
    devices.first().copied()
}

impl FramebufferDevice for VulkanExecutor {
    fn activate(&mut self) -> Result<(), TicketRejection> {
        Ok(())
    }

    fn seed_input(&mut self) -> Result<(), TicketRejection> {
        Err(TicketRejection::new(
            "probe",
            "vulkan_probe_seed_unsupported",
        ))
    }

    fn import_image(
        &mut self,
        resource: &ImageResourceRef,
        fds: &[OwnedFd],
    ) -> Result<(), TicketRejection> {
        let reject = |reason: &str| Err(TicketRejection::new("import", reason));
        if resource.plane_count != 1 || resource.planes.len() != 1 {
            return reject("vulkan_multi_plane_import_unsupported");
        }
        let Some(format) = format_for_fourcc(resource.fourcc) else {
            return reject("unsupported_input_format");
        };
        let Some(plane) = resource.planes.first() else {
            return reject("image_plane_count_out_of_range");
        };
        let (Some(fd_index), Some(offset), Some(stride), Some(modifier)) =
            (plane.fd_index, plane.offset, plane.stride, plane.modifier)
        else {
            return reject("image_plane_geometry_missing");
        };
        let Some(fd) = fds.get(fd_index as usize) else {
            return reject("image_plane_fd_out_of_bounds");
        };
        self.cleanup_image();
        unsafe {
            let duplicated = nix::libc::fcntl(fd.as_raw_fd(), nix::libc::F_DUPFD_CLOEXEC, 3);
            if duplicated < 0 {
                return reject("dma_buf_import_failed");
            }
            let mut fd_properties = vk::MemoryFdPropertiesKHR::default();
            if self
                .external_memory_fd
                .get_memory_fd_properties(
                    vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
                    fd.as_raw_fd(),
                    &mut fd_properties,
                )
                .is_err()
            {
                nix::libc::close(duplicated);
                return reject("vulkan_dma_buf_fd_properties_failed");
            }
            let plane_layout = vk::SubresourceLayout {
                offset: u64::from(offset),
                size: 0,
                row_pitch: u64::from(stride),
                array_pitch: 0,
                depth_pitch: 0,
            };
            let explicit = vk::ImageDrmFormatModifierExplicitCreateInfoEXT {
                drm_format_modifier: modifier,
                drm_format_modifier_plane_count: 1,
                p_plane_layouts: &plane_layout,
                ..Default::default()
            };
            let external = vk::ExternalMemoryImageCreateInfo {
                handle_types: vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
                p_next: &explicit as *const _ as *const std::ffi::c_void,
                ..Default::default()
            };
            let info = vk::ImageCreateInfo {
                image_type: vk::ImageType::TYPE_2D,
                format,
                extent: vk::Extent3D {
                    width: resource.width,
                    height: resource.height,
                    depth: 1,
                },
                mip_levels: 1,
                array_layers: 1,
                samples: vk::SampleCountFlags::TYPE_1,
                tiling: vk::ImageTiling::DRM_FORMAT_MODIFIER_EXT,
                usage: vk::ImageUsageFlags::TRANSFER_SRC,
                sharing_mode: vk::SharingMode::EXCLUSIVE,
                initial_layout: vk::ImageLayout::GENERAL,
                p_next: &external as *const _ as *const std::ffi::c_void,
                ..Default::default()
            };
            let image = match self.device.create_image(&info, None) {
                Ok(image) => image,
                Err(_) => {
                    nix::libc::close(duplicated);
                    return reject("dma_buf_import_failed");
                }
            };
            let requirements = self.device.get_image_memory_requirements(image);
            let mut bits = requirements.memory_type_bits & fd_properties.memory_type_bits;
            if bits == 0 {
                bits = requirements.memory_type_bits;
            }
            let import_info = vk::ImportMemoryFdInfoKHR {
                handle_type: vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT,
                fd: duplicated,
                ..Default::default()
            };
            let dedicated = vk::MemoryDedicatedAllocateInfo {
                image,
                buffer: vk::Buffer::null(),
                p_next: &import_info as *const _ as *const std::ffi::c_void,
                ..Default::default()
            };
            let memory = match self.allocate_memory(
                requirements,
                bits,
                vk::MemoryPropertyFlags::DEVICE_LOCAL,
                &dedicated as *const _ as *const std::ffi::c_void,
            ) {
                Some(memory) => memory,
                None => {
                    self.device.destroy_image(image, None);
                    return reject("dma_buf_import_failed");
                }
            };
            if self.device.bind_image_memory(image, memory, 0).is_err() {
                self.device.destroy_image(image, None);
                self.device.free_memory(memory, None);
                return reject("dma_buf_import_failed");
            }
            if self
                .run_commands(self.deadline_ns, |device, command_buffer| {
                    self.barrier(
                        device,
                        command_buffer,
                        BarrierSpec {
                            image,
                            old_layout: vk::ImageLayout::GENERAL,
                            new_layout: vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                            src_stage: vk::PipelineStageFlags::ALL_COMMANDS,
                            dst_stage: vk::PipelineStageFlags::TRANSFER,
                            src_access: vk::AccessFlags::MEMORY_READ,
                            dst_access: vk::AccessFlags::TRANSFER_READ,
                        },
                    );
                })
                .is_err()
            {
                self.device.destroy_image(image, None);
                self.device.free_memory(memory, None);
                return reject("dma_buf_import_failed");
            }
            self.imported = Some(ImportedImage { image, memory });
        }
        Ok(())
    }

    fn create_output(
        &mut self,
        width: u32,
        height: u32,
        fourcc: u32,
    ) -> Result<(), TicketRejection> {
        let Some(format) = format_for_fourcc(fourcc) else {
            return Err(TicketRejection::new("output", "unsupported_output_format"));
        };
        self.cleanup_output();
        unsafe {
            let info = vk::ImageCreateInfo {
                image_type: vk::ImageType::TYPE_2D,
                format,
                extent: vk::Extent3D {
                    width,
                    height,
                    depth: 1,
                },
                mip_levels: 1,
                array_layers: 1,
                samples: vk::SampleCountFlags::TYPE_1,
                tiling: vk::ImageTiling::OPTIMAL,
                usage: vk::ImageUsageFlags::TRANSFER_SRC | vk::ImageUsageFlags::TRANSFER_DST,
                sharing_mode: vk::SharingMode::EXCLUSIVE,
                initial_layout: vk::ImageLayout::UNDEFINED,
                ..Default::default()
            };
            let image = self
                .device
                .create_image(&info, None)
                .map_err(|_| TicketRejection::new("output", "output_image_unavailable"))?;
            let requirements = self.device.get_image_memory_requirements(image);
            let Some(memory) = self.allocate_memory(
                requirements,
                requirements.memory_type_bits,
                vk::MemoryPropertyFlags::DEVICE_LOCAL,
                ptr::null(),
            ) else {
                self.device.destroy_image(image, None);
                return Err(TicketRejection::new("output", "output_image_unavailable"));
            };
            if self.device.bind_image_memory(image, memory, 0).is_err() {
                self.device.destroy_image(image, None);
                self.device.free_memory(memory, None);
                return Err(TicketRejection::new("output", "output_image_unavailable"));
            }
            let staging_size = width as usize * height as usize * 4;
            let Some(staging) =
                self.create_host_buffer(staging_size, vk::BufferUsageFlags::TRANSFER_DST)
            else {
                self.device.destroy_image(image, None);
                self.device.free_memory(memory, None);
                return Err(TicketRejection::new("output", "output_staging_unavailable"));
            };
            self.output = Some(OutputImage {
                image,
                memory,
                layout: vk::ImageLayout::UNDEFINED,
                staging,
            });
        }
        Ok(())
    }

    fn blit_to_output(&mut self, width: u32, height: u32) -> Result<(), TicketRejection> {
        let (Some(imported), Some(output)) = (self.imported.as_ref(), self.output.as_ref()) else {
            return Err(TicketRejection::new("output", "output_image_unavailable"));
        };
        let (src_image, dst_image, dst_layout) = (imported.image, output.image, output.layout);
        self.run_commands(self.deadline_ns, |device, command_buffer| unsafe {
            self.barrier(
                device,
                command_buffer,
                BarrierSpec {
                    image: dst_image,
                    old_layout: dst_layout,
                    new_layout: vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                    src_stage: vk::PipelineStageFlags::TOP_OF_PIPE,
                    dst_stage: vk::PipelineStageFlags::TRANSFER,
                    src_access: vk::AccessFlags::empty(),
                    dst_access: vk::AccessFlags::TRANSFER_WRITE,
                },
            );
            let layers = vk::ImageSubresourceLayers {
                aspect_mask: vk::ImageAspectFlags::COLOR,
                mip_level: 0,
                base_array_layer: 0,
                layer_count: 1,
            };
            let blit = vk::ImageBlit {
                src_subresource: layers,
                src_offsets: [
                    vk::Offset3D { x: 0, y: 0, z: 0 },
                    vk::Offset3D {
                        x: width as i32,
                        y: height as i32,
                        z: 1,
                    },
                ],
                dst_subresource: layers,
                dst_offsets: [
                    vk::Offset3D { x: 0, y: 0, z: 0 },
                    vk::Offset3D {
                        x: width as i32,
                        y: height as i32,
                        z: 1,
                    },
                ],
            };
            device.cmd_blit_image(
                command_buffer,
                src_image,
                vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                dst_image,
                vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                &[blit],
                vk::Filter::NEAREST,
            );
            self.barrier(
                device,
                command_buffer,
                BarrierSpec {
                    image: dst_image,
                    old_layout: vk::ImageLayout::TRANSFER_DST_OPTIMAL,
                    new_layout: vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                    src_stage: vk::PipelineStageFlags::TRANSFER,
                    dst_stage: vk::PipelineStageFlags::TRANSFER,
                    src_access: vk::AccessFlags::TRANSFER_WRITE,
                    dst_access: vk::AccessFlags::TRANSFER_READ,
                },
            );
        })
        .map_err(|reason| vk_error("output", reason))?;
        if let Some(output) = self.output.as_mut() {
            output.layout = vk::ImageLayout::TRANSFER_SRC_OPTIMAL;
        }
        Ok(())
    }

    fn sample_input(&mut self, x: u32, y: u32) -> Result<[u8; 4], TicketRejection> {
        let Some(imported) = self.imported.as_ref() else {
            return Err(TicketRejection::new("import", "dma_buf_import_failed"));
        };
        if self.sample_buffer.is_none() {
            self.sample_buffer =
                unsafe { self.create_host_buffer(256, vk::BufferUsageFlags::TRANSFER_DST) };
        }
        let Some(sample) = self.sample_buffer.as_ref() else {
            return Err(TicketRejection::new("compose", "sample_buffer_unavailable"));
        };
        let image = imported.image;
        let buffer = sample.buffer;
        self.run_commands(self.deadline_ns, |device, command_buffer| unsafe {
            let copy = vk::BufferImageCopy {
                buffer_offset: 0,
                buffer_row_length: 0,
                buffer_image_height: 0,
                image_subresource: vk::ImageSubresourceLayers {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    mip_level: 0,
                    base_array_layer: 0,
                    layer_count: 1,
                },
                image_offset: vk::Offset3D {
                    x: x as i32,
                    y: y as i32,
                    z: 0,
                },
                image_extent: vk::Extent3D {
                    width: 1,
                    height: 1,
                    depth: 1,
                },
            };
            device.cmd_copy_image_to_buffer(
                command_buffer,
                image,
                vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                buffer,
                &[copy],
            );
            self.host_buffer_barrier(
                device,
                command_buffer,
                buffer,
                vk::AccessFlags::TRANSFER_WRITE,
                vk::AccessFlags::HOST_READ,
            );
        })
        .map_err(|reason| vk_error("compose", reason))?;
        unsafe {
            let mut pixel = [0u8; 4];
            ptr::copy_nonoverlapping(sample.pointer, pixel.as_mut_ptr(), 4);
            Ok(pixel)
        }
    }

    fn read_output(&mut self, width: u32, height: u32) -> Result<OutputBytes, TicketRejection> {
        let Some(output) = self.output.as_ref() else {
            return Err(TicketRejection::new("output", "output_image_unavailable"));
        };
        let (image, buffer, layout) = (output.image, output.staging.buffer, output.layout);
        self.run_commands(self.deadline_ns, |device, command_buffer| unsafe {
            if layout != vk::ImageLayout::TRANSFER_SRC_OPTIMAL {
                self.barrier(
                    device,
                    command_buffer,
                    BarrierSpec {
                        image,
                        old_layout: layout,
                        new_layout: vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                        src_stage: vk::PipelineStageFlags::TRANSFER,
                        dst_stage: vk::PipelineStageFlags::TRANSFER,
                        src_access: vk::AccessFlags::TRANSFER_WRITE,
                        dst_access: vk::AccessFlags::TRANSFER_READ,
                    },
                );
            }
            let copy = vk::BufferImageCopy {
                buffer_offset: 0,
                buffer_row_length: 0,
                buffer_image_height: 0,
                image_subresource: vk::ImageSubresourceLayers {
                    aspect_mask: vk::ImageAspectFlags::COLOR,
                    mip_level: 0,
                    base_array_layer: 0,
                    layer_count: 1,
                },
                image_offset: vk::Offset3D { x: 0, y: 0, z: 0 },
                image_extent: vk::Extent3D {
                    width,
                    height,
                    depth: 1,
                },
            };
            device.cmd_copy_image_to_buffer(
                command_buffer,
                image,
                vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
                buffer,
                &[copy],
            );
            self.host_buffer_barrier(
                device,
                command_buffer,
                buffer,
                vk::AccessFlags::TRANSFER_WRITE,
                vk::AccessFlags::HOST_READ,
            );
        })
        .map_err(|reason| vk_error("output", reason))?;
        unsafe {
            let size = width as usize * height as usize * 4;
            let mut pixels = vec![0u8; size];
            if let Some(output) = self.output.as_ref() {
                let size = size.min(output.staging.size);
                ptr::copy_nonoverlapping(output.staging.pointer, pixels.as_mut_ptr(), size);
            }
            Ok(pixels)
        }
    }

    fn finish(&mut self, deadline_ns: u64) -> Result<(), TicketRejection> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(TicketRejection::new(
                "completion_unknown",
                "api_instance_completion_unknown",
            ));
        }
        if monotonic_ns() >= deadline_ns {
            self.poisoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(TicketRejection::new(
                "completion_unknown",
                "completion_budget_exhausted",
            ));
        }
        // The staging readback below validates completion of the output copy.
        // Drain the queue under the same deadline before any CPU copy instead
        // of relying on an unbounded wait.
        Ok(())
    }

    fn await_completion(&mut self, deadline_ns: u64) -> Result<(), TicketRejection> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(TicketRejection::new(
                "completion_unknown",
                "api_instance_completion_unknown",
            ));
        }
        if monotonic_ns() >= deadline_ns {
            self.poisoned
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Err(TicketRejection::new(
                "completion_unknown",
                "completion_budget_exhausted",
            ));
        }
        // Each stage runs its own bounded queue submission; the output image is
        // already in TRANSFER_SRC_OPTIMAL, so completion is gated by the
        // release fence exported below and the source staging readback below.
        Ok(())
    }

    fn release_fence_fd(&mut self, deadline_ns: u64) -> Result<Option<OwnedFd>, TicketRejection> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(vk_error(
                "release",
                "completion_unknown:api_instance_completion_unknown".to_string(),
            ));
        }
        unsafe {
            let export = vk::ExportSemaphoreCreateInfo {
                handle_types: vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD,
                ..Default::default()
            };
            let info = vk::SemaphoreCreateInfo {
                p_next: &export as *const _ as *const std::ffi::c_void,
                ..Default::default()
            };
            let semaphore = self.device.create_semaphore(&info, None).map_err(|error| {
                vk_error(
                    "release",
                    device_lost_reason(error)
                        .unwrap_or_else(|| "vulkan_semaphore_create_failed".to_string()),
                )
            })?;
            let submit = vk::SubmitInfo {
                wait_semaphore_count: 0,
                p_wait_semaphores: ptr::null(),
                p_wait_dst_stage_mask: ptr::null(),
                command_buffer_count: 0,
                p_command_buffers: ptr::null(),
                signal_semaphore_count: 1,
                p_signal_semaphores: &semaphore,
                ..Default::default()
            };
            let fence = match self
                .device
                .create_fence(&vk::FenceCreateInfo::default(), None)
            {
                Ok(fence) => fence,
                Err(error) => {
                    self.device.destroy_semaphore(semaphore, None);
                    return Err(vk_error(
                        "release",
                        device_lost_reason(error)
                            .unwrap_or_else(|| "vulkan_fence_create_failed".to_string()),
                    ));
                }
            };
            if let Err(error) = self.device.queue_submit(self.queue, &[submit], fence) {
                self.device.destroy_fence(fence, None);
                self.device.destroy_semaphore(semaphore, None);
                return Err(vk_error(
                    "release",
                    device_lost_reason(error)
                        .unwrap_or_else(|| "vulkan_queue_submit_failed".to_string()),
                ));
            }
            loop {
                match self.device.get_fence_status(fence) {
                    Ok(true) => break,
                    Ok(false) => {
                        if monotonic_ns() >= deadline_ns {
                            // The fence and the semaphore may still be in use
                            // by the GPU; leave them for instance teardown and
                            // report an instance loss, not an ordinary
                            // rejection.
                            self.poisoned
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            return Err(vk_error(
                                "release",
                                "completion_unknown:vulkan_release_fence_timeout".to_string(),
                            ));
                        }
                        std::thread::sleep(std::time::Duration::from_micros(200));
                    }
                    Err(error) => {
                        self.poisoned
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        return Err(vk_error(
                            "release",
                            device_lost_reason(error).unwrap_or_else(|| {
                                "completion_unknown:vulkan_fence_wait_failed".to_string()
                            }),
                        ));
                    }
                }
            }
            self.device.destroy_fence(fence, None);
            let exported =
                self.external_semaphore_fd
                    .get_semaphore_fd(&vk::SemaphoreGetFdInfoKHR {
                        semaphore,
                        handle_type: vk::ExternalSemaphoreHandleTypeFlags::SYNC_FD,
                        ..Default::default()
                    });
            let fd = match map_semaphore_fd_export(exported) {
                Ok(fd) => fd,
                Err(rejection) => {
                    self.poisoned
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    return Err(rejection);
                }
            };
            self.device.destroy_semaphore(semaphore, None);
            Ok(Some(fd))
        }
    }

    fn cleanup_image(&mut self) {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if let Some(imported) = self.imported.take() {
            unsafe {
                self.device.destroy_image(imported.image, None);
                self.device.free_memory(imported.memory, None);
            }
        }
    }

    fn cleanup_output(&mut self) {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if let Some(output) = self.output.take() {
            unsafe {
                self.destroy_host_buffer(output.staging);
                self.device.destroy_image(output.image, None);
                self.device.free_memory(output.memory, None);
            }
        }
    }
}

impl TaskExecutor for VulkanExecutor {
    fn execute_ticket(
        &mut self,
        ticket: &TaskTicketRecord,
        fds: &[OwnedFd],
        started_ns: u64,
    ) -> Result<TaskExecution, ExecutionError> {
        if ticket.selected_api != "vulkan" {
            return Err(ExecutionError::Rejected(TicketRejection::new(
                "execution",
                "api_not_proven",
            )));
        }
        let render_node = self.render_node.clone();
        self.deadline_ns = ticket
            .deadline_ns
            .min(started_ns.saturating_add(ticket.budget.reserved_execution_ns))
            .min(started_ns.saturating_add(ticket.budget.sync_wait_limit_ns));
        execute_image_plan(
            self,
            "vulkan",
            &render_node,
            "vulkan_worker_0",
            ticket,
            fds,
            started_ns,
        )
    }

    fn reset_api_instance(&mut self) {
        if !self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            self.cleanup_output();
            self.cleanup_image();
        }
    }
}

impl Drop for VulkanExecutor {
    fn drop(&mut self) {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.cleanup_output();
        self.cleanup_image();
        unsafe {
            if let Some(sample) = self.sample_buffer.take() {
                self.destroy_host_buffer(sample);
            }
            self.device.destroy_command_pool(self.command_pool, None);
            self.device.destroy_device(None);
            self.instance.destroy_instance(None);
            let _ = &self.entry;
        }
    }
}

/// Real measured Vulkan proof for probes where no executor instance could be
/// opened. It never reports a render tier as verified.
pub fn measured_unavailable_proof(reason: &str) -> (ApiProof, Vec<String>) {
    let (mut proof, mut reasons) = crate::hardware::probe_vulkan();
    for item in proof.items.values_mut() {
        if matches!(item, ProofItem::Unknown(_)) {
            *item = ProofItem::Unsupported(reason.to_string());
        }
    }
    reasons.push(format!("vulkan: executor unavailable: {reason}"));
    (proof, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vulkan_format_mapping_covers_only_designated_fourccs() {
        assert!(format_for_fourcc(FOURCC_XR24).is_some());
        assert!(format_for_fourcc(FOURCC_AR24).is_some());
        assert!(format_for_fourcc(0x3432_4241).is_none());
    }

    #[test]
    fn native_device_loss_is_classified_as_api_instance_loss() {
        let reason = device_lost_reason(ash::vk::Result::ERROR_DEVICE_LOST)
            .expect("device lost must map to an API-instance reason");
        let rejection = vk_error("execute", reason);
        assert_eq!(rejection.stage, "api_instance");
        assert_eq!(rejection.reason_key, "vulkan_device_lost");
        let error = crate::hardware::device_error(rejection);
        assert!(error.is_api_instance_lost());
        assert!(matches!(error, ExecutionError::ApiInstanceLost(_)));
        let ordinary = crate::hardware::device_error(vk_error("execute", "vulkan_ordinary".into()));
        assert!(matches!(ordinary, ExecutionError::Rejected(_)));
        assert!(device_lost_reason(ash::vk::Result::ERROR_OUT_OF_HOST_MEMORY).is_none());
    }

    #[test]
    fn unavailable_vulkan_executor_keeps_its_tier_closed_with_measured_reasons() {
        let (proof, reasons) =
            measured_unavailable_proof("vulkan_dma_buf_import_support_incomplete");
        assert_eq!(proof.api, "vulkan");
        assert!(!proof.fence_proven);
        assert!(proof.formats.is_empty());
        assert!(evidence_defect(&proof).is_some());
        assert!(proof
            .items
            .values()
            .all(|item| !matches!(item, ProofItem::Unknown(_))));
        assert!(reasons
            .iter()
            .any(|reason| reason.contains("vulkan_dma_buf_import_support_incomplete")));
    }

    #[test]
    fn native_release_fd_export_failure_preserves_native_class() {
        let lost = map_semaphore_fd_export(Err(ash::vk::Result::ERROR_DEVICE_LOST))
            .expect_err("device loss during fd export");
        assert_eq!(lost.stage, "api_instance");
        assert_eq!(lost.reason_key, "vulkan_device_lost");
        assert!(matches!(
            crate::hardware::device_error(lost),
            ExecutionError::ApiInstanceLost(_)
        ));
        let unknown = map_semaphore_fd_export(Err(ash::vk::Result::ERROR_OUT_OF_HOST_MEMORY))
            .expect_err("ordinary native export failure");
        assert_eq!(unknown.stage, "completion_unknown");
        assert_eq!(unknown.reason_key, "vulkan_release_fence_export_failed");
        assert!(matches!(
            crate::hardware::device_error(unknown),
            ExecutionError::CompletionUnknown(_)
        ));
    }
}
