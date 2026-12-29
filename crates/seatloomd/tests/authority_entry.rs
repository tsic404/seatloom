//! C-71-B1 formal-entry checks: the proof issuer and PAM executor is the
//! production `seatloomd --authority-instance` binary spawned through the
//! protected config, not a test authenticator.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use seatloom_core::{
    AuthDecision, AuthPermit, AuthPurpose, AuthRequest, AuthStage, Authenticator, AuthorityBinding,
    AuthorityProofOutcome, PamRuntimeView, RuntimeViewFile, Secret,
};
use seatloomd::authority::{AuthorityExecutable, ManagedAuthorityAuthenticator};
use seatloomd::deployment::DeploymentConfig;
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn shared_library() -> PathBuf {
    [
        "/usr/lib/libpam.so.0",
        "/lib/x86_64-linux-gnu/libpam.so.0",
        "/usr/lib/x86_64-linux-gnu/libpam.so.0",
        "/lib64/libpam.so.0",
        "/usr/lib64/libpam.so.0",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
    .expect("formal entry test requires the runtime libpam.so.0")
}

fn permit_module() -> PathBuf {
    [
        "/usr/lib/security/pam_permit.so",
        "/lib/x86_64-linux-gnu/security/pam_permit.so",
        "/usr/lib/x86_64-linux-gnu/security/pam_permit.so",
        "/lib64/security/pam_permit.so",
        "/usr/lib64/security/pam_permit.so",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
    .expect("formal entry test requires pam_permit.so")
}

fn service_asserting_module(dir: &Path) -> PathBuf {
    let compiler = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let source = dir.join("pam_service_assert.c");
    let output = dir.join("pam_service_assert.so");
    let library = shared_library();
    std::fs::write(
        &source,
        r#"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
typedef struct pam_handle pam_handle_t;
#define PAM_SERVICE 1
#define PAM_SUCCESS 0
#define PAM_AUTH_ERR 7
extern int pam_get_item(const pam_handle_t *, int, const void **);
static int service_matches(pam_handle_t *pamh, int argc, const char **argv) {
    const void *service = 0;
    if (argc < 1 || argv == 0 || argv[0] == 0) return PAM_AUTH_ERR;
    if (pam_get_item(pamh, PAM_SERVICE, &service) != PAM_SUCCESS) return PAM_AUTH_ERR;
    const char *actual = service == 0 ? "" : (const char *)service;
    if (argc >= 2 && argv[1] != 0) {
        int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            (void)write(fd, actual, strlen(actual));
            (void)write(fd, "\n", 1);
            close(fd);
        }
    }
    return strcmp(actual, argv[0]) == 0 ? PAM_SUCCESS : PAM_AUTH_ERR;
}
int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags;
    return service_matches(pamh, argc, argv);
}
int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
"#,
    )
    .expect("write PAM service assertion module source");
    let compiled = std::process::Command::new(&compiler)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&output)
        .arg(&source)
        .arg(&library)
        .output()
        .unwrap_or_else(|err| panic!("run {compiler} for PAM service assertion module: {err}"));
    assert!(
        compiled.status.success(),
        "compile PAM service assertion module against {}: {}\n{}",
        library.display(),
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    output
}

fn stub_pam_library_without_confdir(dir: &Path) -> PathBuf {
    let compiler = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let source = dir.join("stub_pam_no_confdir.c");
    let output = dir.join("libpam_no_confdir.so");
    std::fs::write(
        &source,
        r#"
#include <stddef.h>
typedef struct pam_handle pam_handle_t;
int pam_start(const char *s, const char *u, const void *c, pam_handle_t **h) { (void)s; (void)u; (void)c; *h = NULL; return 0; }
int pam_end(pam_handle_t *h, int s) { (void)h; (void)s; return 0; }
int pam_authenticate(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_acct_mgmt(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_setcred(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_open_session(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
int pam_close_session(pam_handle_t *h, int f) { (void)h; (void)f; return 0; }
"#,
    )
    .expect("write stub PAM library source");
    let compiled = std::process::Command::new(&compiler)
        .args(["-shared", "-fPIC", "-o"])
        .arg(&output)
        .arg(&source)
        .output()
        .unwrap_or_else(|err| panic!("run {compiler} for stub PAM library: {err}"));
    assert!(
        compiled.status.success(),
        "compile stub PAM library: {}\n{}",
        String::from_utf8_lossy(&compiled.stdout),
        String::from_utf8_lossy(&compiled.stderr)
    );
    output
}

fn monotonic_now_ns() -> u64 {
    let mut value = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `value` is a valid timespec for CLOCK_MONOTONIC.
    let result = unsafe { nix::libc::clock_gettime(nix::libc::CLOCK_MONOTONIC, &mut value) };
    assert_eq!(result, 0, "CLOCK_MONOTONIC unavailable");
    (value.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(value.tv_nsec as u64)
}

fn formal_deployment(dir: &Path) -> (DeploymentConfig, PathBuf, PathBuf) {
    let library = shared_library();
    let library_bytes = std::fs::read(&library).expect("library bytes");
    let module = dir.join("pam_fixture.so");
    std::fs::write(&module, b"fixture module").expect("module");
    let policy = dir.join("seatloom");
    let policy_text = format!(
        "auth required {}\naccount required {}\n",
        module.display(),
        module.display()
    );
    std::fs::write(&policy, &policy_text).expect("policy");
    let entry = dir.join("luwe-session");
    std::fs::write(&entry, b"#!/bin/sh\nexit 0\n").expect("entry");
    std::fs::set_permissions(&entry, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("entry mode");
    let service_uid = nix::unistd::Uid::effective().as_raw();
    let view = PamRuntimeView {
        library: RuntimeViewFile::new(&library, digest(&library_bytes)),
        service_policy: RuntimeViewFile::new(&policy, digest(policy_text.as_bytes())),
        included_policies: Vec::new(),
        modules: vec![RuntimeViewFile::new(&module, digest(b"fixture module"))],
    };
    let value = serde_json::json!({
        "generation": "gen-1",
        "anchor_executable": "/usr/local/bin/seatloomd",
        "anchor_entry": "session-bootstrap",
        "domain_host_executable": "/usr/libexec/seatloom-domain-host",
        "domain_host_display_min": 100,
        "domain_host_display_max": 999,
        "domain_host_attach_timeout_ms": 5000,
        "domain_host_stop_timeout_ms": 2000,
        "user_session_entry": entry.to_string_lossy(),
        "seat_unit_template": "seatloom-session-anchor@%i.service",
        "service_account": "seatloom",
        "service_uid": service_uid,
        "greeter_pam_service": "seatloom-greeter",
        "user_pam_service": "seatloom",
        "user_pam_runtime_view": serde_json::to_value(&view).expect("view"),
        "greeter_pam_runtime_view": {
            "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
            "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
            "included_policies": [],
            "modules": [{"path": "/usr/lib/security/pam_systemd.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}]
        },
        "greeter_pam_stack_verified": true,
        "channel_path": "/run/seatloom/runtime/anchor.sock",
        "channel_mode": 0o600,
        "systemd_version_min": 255,
        "logind_version_min": 255,
        "session_start_timeout_ms": 5000,
        "login_accept_timeout_ms": 3000,
        "take_control_timeout_ms": 1000,
        "avatar_authority": "org.freedesktop.Accounts",
        "avatar_formats": ["png"],
        "avatar_max_bytes": 262144,
        "avatar_max_pixels": 512,
        "release_tier": "managed",
        "seats": [
            {"logical_seat": "left", "system_seat": "seat-a", "card": "/dev/dri/card0"}
        ]
    });
    let config = DeploymentConfig::parse(&value.to_string()).expect("deployment config");
    let config_path = dir.join("deployment.json");
    std::fs::write(&config_path, value.to_string()).expect("write config");
    std::fs::set_permissions(
        &config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o400),
    )
    .expect("config mode");
    (config, config_path, module)
}

fn binding(attempt_id: u64) -> AuthorityBinding {
    AuthorityBinding {
        seat_id: 1,
        seat_generation: 1,
        view_generation: 1,
        attempt_id,
        config_generation: "gen-1".to_string(),
        pam_service: "seatloom".to_string(),
        deadline_monotonic_ns: monotonic_now_ns() + 5_000_000_000,
    }
}

fn rewrite_config(
    config_path: &Path,
    mutate: impl FnOnce(&mut serde_json::Value),
) -> DeploymentConfig {
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(config_path).expect("read config"))
            .expect("config json");
    mutate(&mut value);
    let text = value.to_string();
    std::fs::set_permissions(
        config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("config mode");
    std::fs::write(config_path, &text).expect("write config");
    std::fs::set_permissions(
        config_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o400),
    )
    .expect("config mode");
    DeploymentConfig::parse(&text).expect("deployment config")
}

fn prove_until_resolved(
    authenticator: &ManagedAuthorityAuthenticator,
    binding: &AuthorityBinding,
) -> AuthorityProofOutcome {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match authenticator.prove_authority(binding) {
            AuthorityProofOutcome::Pending if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            outcome => return outcome,
        }
    }
}

fn auth_request(binding: &AuthorityBinding) -> AuthRequest {
    AuthRequest {
        account: "alice".to_string(),
        secret: Secret::from_bytes(b"hunter2".to_vec()),
        seat_id: binding.seat_id,
        seat_generation: binding.seat_generation,
        challenge_id: 1,
        challenge_generation: 1,
        purpose: AuthPurpose::Login,
        pam_service: binding.pam_service.clone(),
        view_generation: binding.view_generation,
        attempt_id: binding.attempt_id,
        config_generation: binding.config_generation.clone(),
    }
}

#[test]
fn formal_binary_proves_and_starts_pam_until_the_runtime_fact_disappears() {
    let dir = tempfile::tempdir().expect("dir");
    let (config, config_path, module) = formal_deployment(dir.path());
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path,
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let live = binding(1);
    assert_eq!(
        prove_until_resolved(&authenticator, &live),
        AuthorityProofOutcome::Ready
    );
    assert!(authenticator.verify_authority(&live));
    assert!(authenticator.start(auth_request(&live)).is_ok());
    assert_eq!(authenticator.pam_starts(), 1);
    assert_eq!(authenticator.secret_deliveries(), 1);
    authenticator.invalidate_authority(live.attempt_id);

    std::fs::remove_file(&module).expect("remove runtime view module");
    let removed = binding(2);
    assert!(matches!(
        prove_until_resolved(&authenticator, &removed),
        AuthorityProofOutcome::Unavailable(_)
    ));
    assert!(!authenticator.verify_authority(&removed));
    assert!(authenticator.start(auth_request(&removed)).is_err());
    assert_eq!(authenticator.pam_starts(), 1);
    assert_eq!(authenticator.secret_deliveries(), 1);
}

#[test]
fn library_consistency_mismatch_refuses_before_challenge() {
    let dir = tempfile::tempdir().expect("dir");
    let (_config, config_path, _module) = formal_deployment(dir.path());
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["library"]["sha256"] =
            serde_json::Value::String("0".repeat(64));
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let refused = binding(1);
    assert!(matches!(
        prove_until_resolved(&authenticator, &refused),
        AuthorityProofOutcome::Unavailable(_)
    ));
    assert!(!authenticator.verify_authority(&refused));
    assert!(authenticator.start(auth_request(&refused)).is_err());
    assert_eq!(
        authenticator.pam_starts(),
        0,
        "a library consistency mismatch must not start PAM"
    );
    assert_eq!(
        authenticator.secret_deliveries(),
        0,
        "a library consistency mismatch must not deliver a secret"
    );
}

#[test]
fn effective_policy_mismatch_refuses_before_challenge() {
    let dir = tempfile::tempdir().expect("dir");
    let (_config, config_path, _module) = formal_deployment(dir.path());
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["service_policy"]["sha256"] =
            serde_json::Value::String("1".repeat(64));
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let refused = binding(1);
    assert!(matches!(
        prove_until_resolved(&authenticator, &refused),
        AuthorityProofOutcome::Unavailable(_)
    ));
    assert!(!authenticator.verify_authority(&refused));
    assert!(authenticator.start(auth_request(&refused)).is_err());
    assert_eq!(authenticator.pam_starts(), 0);
    assert_eq!(authenticator.secret_deliveries(), 0);
}

#[test]
fn relative_module_reference_refuses_before_challenge() {
    let dir = tempfile::tempdir().expect("dir");
    let (_config, config_path, module) = formal_deployment(dir.path());
    let module_name = module
        .file_name()
        .and_then(|name| name.to_str())
        .expect("module name");
    let relative_text = format!("auth required {module_name}\naccount required {module_name}\n");
    let policy_path = dir.path().join("seatloom");
    std::fs::write(&policy_path, &relative_text).expect("relative policy");
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["service_policy"]["sha256"] =
            serde_json::Value::String(digest(relative_text.as_bytes()));
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let refused = binding(1);
    assert!(matches!(
        prove_until_resolved(&authenticator, &refused),
        AuthorityProofOutcome::Unavailable(_)
    ));
    assert!(!authenticator.verify_authority(&refused));
    assert!(authenticator.start(auth_request(&refused)).is_err());
    assert_eq!(
        authenticator.pam_starts(),
        0,
        "a relative module reference must not reach PAM"
    );
    assert_eq!(
        authenticator.secret_deliveries(),
        0,
        "a relative module reference must not receive a secret"
    );
}

#[test]
fn missing_pam_start_capability_refuses_before_challenge() {
    let dir = tempfile::tempdir().expect("dir");
    let (_config, config_path, _module) = formal_deployment(dir.path());
    let stub = stub_pam_library_without_confdir(dir.path());
    let stub_bytes = std::fs::read(&stub).expect("stub bytes");
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["library"]["path"] =
            serde_json::Value::String(stub.to_string_lossy().into_owned());
        value["user_pam_runtime_view"]["library"]["sha256"] =
            serde_json::Value::String(digest(&stub_bytes));
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let refused = binding(1);
    assert!(matches!(
        prove_until_resolved(&authenticator, &refused),
        AuthorityProofOutcome::Unavailable(_)
    ));
    assert!(!authenticator.verify_authority(&refused));
    assert!(authenticator.start(auth_request(&refused)).is_err());
    assert_eq!(
        authenticator.pam_starts(),
        0,
        "a library without the start entry must not reach PAM"
    );
    assert_eq!(
        authenticator.secret_deliveries(),
        0,
        "a library without the start entry must not receive a secret"
    );
}

#[test]
fn runtime_view_change_after_ready_refuses_pam_start() {
    let dir = tempfile::tempdir().expect("dir");
    let (config, config_path, module) = formal_deployment(dir.path());
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let live = binding(1);
    assert_eq!(
        prove_until_resolved(&authenticator, &live),
        AuthorityProofOutcome::Ready
    );
    std::fs::write(&module, b"tampered module").expect("replace module");
    assert!(
        authenticator.start(auth_request(&live)).is_err(),
        "a runtime view changed after Ready must refuse PAM start"
    );
    assert_eq!(authenticator.pam_starts(), 0);
    assert_eq!(
        authenticator.secret_deliveries(),
        0,
        "a runtime view changed after Ready must not receive the secret"
    );
    assert!(!authenticator.verify_authority(&live));
}

#[test]
fn runtime_policy_change_after_ready_refuses_before_secret_delivery() {
    let dir = tempfile::tempdir().expect("dir");
    let (config, config_path, _module) = formal_deployment(dir.path());
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let live = binding(1);
    assert_eq!(
        prove_until_resolved(&authenticator, &live),
        AuthorityProofOutcome::Ready
    );
    let policy = dir.path().join("seatloom");
    let tampered = b"auth required /proc/self/fd/0\naccount required /proc/self/fd/0\n";
    std::fs::write(&policy, tampered).expect("replace policy");
    assert!(
        authenticator.start(auth_request(&live)).is_err(),
        "a policy view changed after Ready must refuse PAM start"
    );
    assert_eq!(authenticator.pam_starts(), 0);
    assert_eq!(
        authenticator.secret_deliveries(),
        0,
        "a policy view changed after Ready must not receive the secret"
    );
    assert!(!authenticator.verify_authority(&live));
}

struct AllowPermit;

impl AuthPermit for AllowPermit {
    fn permit(&mut self, _stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32> {
        Some(effect())
    }
}

struct CredentialsOnlyPermit {
    reached_credentials: bool,
}

impl AuthPermit for CredentialsOnlyPermit {
    fn permit(&mut self, stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32> {
        match stage {
            AuthStage::Credentials => {
                self.reached_credentials = true;
                Some(effect())
            }
            AuthStage::Session => None,
        }
    }
}

#[test]
fn formal_start_uses_the_verified_policy_instead_of_the_platform_default() {
    let module = permit_module();
    let dir = tempfile::tempdir().expect("dir");
    let (_config, config_path, _fixture) = formal_deployment(dir.path());
    let policy_text = format!(
        "auth required {}\naccount required {}\nsession required {}\n",
        module.display(),
        module.display(),
        module.display()
    );
    let policy = dir.path().join("seatloom");
    std::fs::write(&policy, &policy_text).expect("permit policy");
    let module_bytes = std::fs::read(&module).expect("permit module");
    let policy_digest = digest(policy_text.as_bytes());
    let module_digest = digest(&module_bytes);
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["service_policy"]["sha256"] =
            serde_json::Value::String(policy_digest);
        value["user_pam_runtime_view"]["modules"] = serde_json::json!([{
            "path": module.to_string_lossy(),
            "sha256": module_digest,
        }]);
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let live = binding(1);
    assert_eq!(
        prove_until_resolved(&authenticator, &live),
        AuthorityProofOutcome::Ready
    );
    let account = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .expect("user lookup")
        .expect("current user")
        .name;
    let mut request = auth_request(&live);
    request.account = account;
    let pending = authenticator.start(request).expect("PAM start");
    // CI does not grant the authority instance CAP_SETUID, so the session
    // stage fails closed. Stopping at credentials keeps the verified auth and
    // account policy observable without requiring that capability.
    let mut permit = CredentialsOnlyPermit {
        reached_credentials: false,
    };
    let decision = pending.finish(&mut permit);
    assert!(
        permit.reached_credentials,
        "the verified pam_permit policy must execute; default /etc/pam.d/other denies"
    );
    assert!(
        matches!(decision, AuthDecision::Unavailable(_)),
        "the verified pam_permit policy must execute; default /etc/pam.d/other denies"
    );
    assert_eq!(authenticator.pam_starts(), 1);
    assert_eq!(authenticator.secret_deliveries(), 1);
}

#[test]
fn formal_start_exposes_the_declared_pam_service_to_modules() {
    let dir = tempfile::tempdir().expect("dir");
    let module = service_asserting_module(dir.path());
    let (_config, config_path, _fixture) = formal_deployment(dir.path());
    let observed_service = dir.path().join("observed-service.txt");
    let policy_text = format!(
        "auth required {} seatloom {}\naccount required {} seatloom {}\nsession required {} seatloom {}\n",
        module.display(),
        observed_service.display(),
        module.display(),
        observed_service.display(),
        module.display(),
        observed_service.display(),
    );
    let policy = dir.path().join("seatloom");
    std::fs::write(&policy, &policy_text).expect("service policy");
    let module_bytes = std::fs::read(&module).expect("service module");
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["service_policy"]["sha256"] =
            serde_json::Value::String(digest(policy_text.as_bytes()));
        value["user_pam_runtime_view"]["modules"] = serde_json::json!([{
            "path": module.to_string_lossy(),
            "sha256": digest(&module_bytes),
        }]);
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let live = binding(1);
    assert_eq!(
        prove_until_resolved(&authenticator, &live),
        AuthorityProofOutcome::Ready
    );
    let account = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .expect("user lookup")
        .expect("current user")
        .name;
    let mut request = auth_request(&live);
    request.account = account;
    let pending = authenticator.start(request).expect("PAM start");
    // CI does not grant the authority instance CAP_SETUID, so the service
    // assertion is proved through the auth and account stages instead.
    let mut permit = CredentialsOnlyPermit {
        reached_credentials: false,
    };
    let decision = pending.finish(&mut permit);
    assert_eq!(
        std::fs::read_to_string(&observed_service).expect("observed service"),
        "seatloom\n",
        "the PAM module must see the exact declared service identity"
    );
    assert!(
        permit.reached_credentials,
        "the service-asserting module must observe the exact declared PAM_SERVICE"
    );
    let decision_label = match &decision {
        AuthDecision::Success { .. } => "success",
        AuthDecision::Denied => "denied",
        AuthDecision::Unavailable(_) => "unavailable",
    };
    assert!(
        matches!(decision, AuthDecision::Unavailable(_)),
        "the service-asserting module must observe the exact declared PAM_SERVICE: {decision_label}"
    );
    assert_eq!(authenticator.pam_starts(), 1);
    assert_eq!(authenticator.secret_deliveries(), 1);
}

#[test]
fn wrong_policy_service_is_rejected_by_the_same_module_assertion() {
    let dir = tempfile::tempdir().expect("dir");
    let module = service_asserting_module(dir.path());
    let (_config, config_path, _fixture) = formal_deployment(dir.path());
    let observed_service = dir.path().join("observed-service.txt");
    let wrong_service = "seatloom-wrong";
    let policy_text = format!(
        "auth required {} {wrong_service} {}\naccount required {} {wrong_service} {}\nsession required {} {wrong_service} {}\n",
        module.display(),
        observed_service.display(),
        module.display(),
        observed_service.display(),
        module.display(),
        observed_service.display(),
    );
    let policy = dir.path().join("seatloom");
    std::fs::write(&policy, &policy_text).expect("wrong-service policy");
    let module_bytes = std::fs::read(&module).expect("service module");
    let config = rewrite_config(&config_path, |value| {
        value["user_pam_runtime_view"]["service_policy"]["sha256"] =
            serde_json::Value::String(digest(policy_text.as_bytes()));
        value["user_pam_runtime_view"]["modules"] = serde_json::json!([{
            "path": module.to_string_lossy(),
            "sha256": digest(&module_bytes),
        }]);
    });
    let authenticator = ManagedAuthorityAuthenticator::new(
        config_path.clone(),
        AuthorityExecutable::for_binary(env!("CARGO_BIN_EXE_seatloomd")),
        &config,
    );
    let live = binding(1);
    assert_eq!(
        prove_until_resolved(&authenticator, &live),
        AuthorityProofOutcome::Ready
    );
    let account = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .expect("user lookup")
        .expect("current user")
        .name;
    let mut request = auth_request(&live);
    request.account = account;
    let pending = authenticator.start(request).expect("PAM start");
    let decision = pending.finish(&mut AllowPermit);
    let observed = std::fs::read_to_string(&observed_service).expect("observed service");
    assert_eq!(
        observed, "seatloom\n",
        "the module must observe the declared PAM_SERVICE identity"
    );
    assert_ne!(
        observed,
        format!("{wrong_service}\n"),
        "the counterexample must show the declaration differs from the observed service"
    );
    assert!(
        matches!(decision, AuthDecision::Denied),
        "a module expecting the wrong service must deny the transaction"
    );
    assert_eq!(authenticator.pam_starts(), 1);
    assert_eq!(authenticator.secret_deliveries(), 1);
}
