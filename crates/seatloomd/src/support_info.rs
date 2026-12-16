//! Support information entry shared by the daemon and the `seatloom-support`
//! tool.
//!
//! Two views exist on purpose. The static view describes the configured
//! deployment before any device is opened. The runtime view comes from the
//! running engine and is the authoritative one for "what is announced and
//! effective right now"; the static view marks configured, not probed, paths.

use seatloom_core::{capability, support, Engine, OutputConfig};

use crate::package;

pub fn tier_rows(input_enabled: bool) -> Vec<support::SupportTier> {
    support::all_tiers(input_enabled)
}

/// Static matrix for a configured (not started) deployment.
pub fn static_report(backend: &str, composition_mode: &str, outputs: &[OutputConfig]) -> String {
    let outputs: Vec<serde_json::Value> = outputs
        .iter()
        .map(|output| {
            serde_json::json!({
                "alias": output.alias,
                "width": output.width,
                "height": output.height,
                "refresh_min_mhz": output.refresh_min_mhz,
                "refresh_max_mhz": output.refresh_max_mhz,
                "refresh_announced": output.refresh_min_mhz != 0
                    && capability::refresh_announced(output.refresh_min_mhz)
                    && capability::refresh_announced(output.refresh_max_mhz),
                "modes": output.modes,
                "direct_scanout": output.direct_scanout,
                "plane_composition": output.plane_composition,
                "full_system_composition": output.full_system_composition,
            })
        })
        .collect();
    serde_json::json!({
        "schema": support::SUPPORT_SCHEMA_VERSION,
        "package": package::identity_json(),
        "announced": support::announced_wires(false),
        "tiers": tier_rows(false),
        "deployment": {
            "backend": backend,
            "composition_mode": composition_mode,
            "configured_only": true,
            "outputs": outputs,
        },
    })
    .to_string()
}

/// Runtime report from the running engine, with the package identity attached.
pub fn runtime_report(engine: &Engine) -> String {
    runtime_value(engine).to_string()
}

pub fn runtime_value(engine: &Engine) -> serde_json::Value {
    let report = engine.support_report();
    let mut value = serde_json::to_value(report).expect("support report serializes");
    if let Some(object) = value.as_object_mut() {
        object.insert("package".to_string(), package::identity_json());
    }
    value
}
