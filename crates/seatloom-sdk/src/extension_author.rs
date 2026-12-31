//! Candidate extension-author interface exposed through the SDK.
//!
//! This facade re-exports the neutral authoring tools together with the host
//! semantic types their signatures name, so an external author can depend on
//! this SDK alone; it issues no deployment permit and requires no LUWE
//! application SDK or settings entry.

pub use seatloom_plugin_host::author::*;
pub use seatloom_plugin_host::limits::HostLimits;
pub use seatloom_plugin_host::manifest::CompatRange;
pub use seatloom_plugin_host::plan::AnimationCurve;
pub use seatloom_plugin_host::*;
