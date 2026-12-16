//! Build and package identity.
//!
//! The identity answers "which artifact is this": crate name, release version,
//! git commit, target triple and build profile. It carries no host path or
//! timestamp, so a rebuild of the same inputs reports the same identity.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct PackageIdentity {
    pub name: &'static str,
    pub version: &'static str,
    pub commit: &'static str,
    pub target: &'static str,
    pub profile: &'static str,
}

pub fn identity() -> PackageIdentity {
    PackageIdentity {
        name: env!("CARGO_PKG_NAME"),
        version: env!("SEATLOOM_PACKAGE_VERSION"),
        commit: env!("SEATLOOM_PACKAGE_COMMIT"),
        target: env!("SEATLOOM_PACKAGE_TARGET"),
        profile: env!("SEATLOOM_PACKAGE_PROFILE"),
    }
}

pub fn identity_json() -> serde_json::Value {
    serde_json::to_value(identity()).expect("package identity serializes")
}
