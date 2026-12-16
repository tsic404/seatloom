// Package identity is a build input, not a build timestamp: the packaging
// script sets the release version and git commit, and a plain `cargo build`
// keeps the crate version with an `unknown` commit. Repro builds of the same
// commit and version therefore produce the same identity.
fn main() {
    println!("cargo:rerun-if-env-changed=SEATLOOM_RELEASE_VERSION");
    println!("cargo:rerun-if-env-changed=SEATLOOM_GIT_COMMIT");
    let version = std::env::var("SEATLOOM_RELEASE_VERSION")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            std::env::var("CARGO_PKG_VERSION").expect("cargo sets the crate version")
        });
    let commit = std::env::var("SEATLOOM_GIT_COMMIT")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let target = std::env::var("TARGET").expect("cargo sets TARGET");
    let profile = std::env::var("PROFILE").expect("cargo sets PROFILE");
    println!("cargo:rustc-env=SEATLOOM_PACKAGE_VERSION={version}");
    println!("cargo:rustc-env=SEATLOOM_PACKAGE_COMMIT={commit}");
    println!("cargo:rustc-env=SEATLOOM_PACKAGE_TARGET={target}");
    println!("cargo:rustc-env=SEATLOOM_PACKAGE_PROFILE={profile}");
}
