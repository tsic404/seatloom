//! Managed render Worker (M-13, C-95, AC-211/214/217): capability probe,
//! owned backend objects and ticket execution for one GPU.

pub mod executor;
pub mod hardware;
pub mod session;
pub mod software;
pub mod vulkan;
pub mod worker;
