//! Narrow privileged anchor-start authorization boundary.
//!
//! systemd's `org.freedesktop.systemd1.manage-units` polkit action carries the
//! unit name and verb, but not the `StartUnit` mode. A polkit rule therefore
//! cannot distinguish `StartUnit(..., "fail")` from `StartUnit(..., "replace")`.
//! This module keeps the service account from calling systemd's manager
//! directly and routes the only production start request through a root-owned
//! broker socket. The broker accepts a request with a single configured anchor
//! unit and no mode/verb/unit choice, validates that unit against the protected
//! deployment config, then issues the fixed `StartUnit(..., "fail")` call.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::anchor::{
    peer_credentials, InstalledTemplate, PeerCredentials, StartUnitError, SystemdDbusClient,
    SystemdManager, UnitSnapshot,
};
use crate::deployment::DeploymentConfig;

pub const MAX_ANCHOR_START_REQUEST_BYTES: usize = 4 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Request accepted by the broker. Unknown fields are rejected so a caller
/// cannot ask for another verb, mode, unit or operation through this boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorStartOp {
    Start,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorStartRequest {
    pub op: AnchorStartOp,
    pub unit: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AnchorStartResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Anchor-start broker socket path derived from the protected channel directory.
pub fn anchor_start_socket_path(config: &DeploymentConfig) -> Result<PathBuf, String> {
    config
        .channel_path
        .parent()
        .map(|parent| parent.join("anchor-start.sock"))
        .ok_or_else(|| "unconfigured: protected channel path has no parent".to_string())
}

/// Issue the only authorized start request for a configured anchor instance.
pub fn start_anchor_unit_via_broker(socket: &Path, unit: &str) -> Result<String, StartUnitError> {
    let mut stream = UnixStream::connect(socket).map_err(|err| {
        StartUnitError::Refused(format!(
            "anchor start broker {} unavailable: {err}",
            socket.display()
        ))
    })?;
    stream
        .set_read_timeout(Some(REQUEST_TIMEOUT))
        .map_err(|err| StartUnitError::Unknown(format!("broker socket read timeout: {err}")))?;
    stream
        .set_write_timeout(Some(REQUEST_TIMEOUT))
        .map_err(|err| StartUnitError::Unknown(format!("broker socket write timeout: {err}")))?;
    let request = AnchorStartRequest {
        op: AnchorStartOp::Start,
        unit: unit.to_string(),
    };
    let encoded = serde_json::to_vec(&request)
        .map_err(|err| StartUnitError::Unknown(format!("encode anchor start request: {err}")))?;
    stream
        .write_all(&encoded)
        .map_err(|err| StartUnitError::Unknown(format!("broker socket write: {err}")))?;
    stream
        .write_all(b"\n")
        .map_err(|err| StartUnitError::Unknown(format!("broker socket write: {err}")))?;
    let response = read_anchor_start_response(&mut stream)?;
    if response.ok {
        response.job.ok_or_else(|| {
            StartUnitError::Unknown("broker accepted the request without a job receipt".to_string())
        })
    } else {
        Err(StartUnitError::Refused(response.error.unwrap_or_else(
            || "broker rejected the anchor start request".to_string(),
        )))
    }
}

fn read_anchor_start_response(
    stream: &mut UnixStream,
) -> Result<AnchorStartResponse, StartUnitError> {
    let mut body = Vec::new();
    let mut byte = [0u8; 1];
    while body.len() < MAX_ANCHOR_START_REQUEST_BYTES {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(StartUnitError::Unknown(
                    "broker closed the connection before answering".to_string(),
                ))
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                body.push(byte[0]);
            }
            Err(err) => {
                return Err(StartUnitError::Unknown(format!(
                    "read broker response: {err}"
                )))
            }
        }
    }
    if body.len() >= MAX_ANCHOR_START_REQUEST_BYTES {
        return Err(StartUnitError::Unknown(
            "broker response exceeded the bounded buffer".to_string(),
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|err| StartUnitError::Unknown(format!("decode broker response: {err}")))
}

/// The only process that may request a start: the configured service account.
fn foreign_peer(peer: &PeerCredentials, config: &DeploymentConfig) -> bool {
    peer.uid != config.service_uid
}

fn reject(stream: &mut UnixStream, reason: String) -> std::io::Result<()> {
    let response = AnchorStartResponse {
        ok: false,
        job: None,
        error: Some(reason),
    };
    stream.write_all(
        serde_json::to_vec(&response)
            .expect("encode bounded response")
            .as_slice(),
    )?;
    stream.write_all(b"\n")?;
    Ok(())
}

fn accept(stream: &mut UnixStream, job: String) -> std::io::Result<()> {
    let response = AnchorStartResponse {
        ok: true,
        job: Some(job),
        error: None,
    };
    stream.write_all(
        serde_json::to_vec(&response)
            .expect("encode bounded response")
            .as_slice(),
    )?;
    stream.write_all(b"\n")?;
    Ok(())
}

/// Validate a request against the protected deployment config and perform the
/// only start mode this boundary allows. A refusal makes zero `StartUnit`
/// calls; an allowed request always uses the fixed `fail` mode.
pub fn authorize_and_start(
    config: &DeploymentConfig,
    systemd: &dyn SystemdManager,
    request: &AnchorStartRequest,
) -> Result<String, StartUnitError> {
    if request.op != AnchorStartOp::Start {
        return Err(StartUnitError::Refused(format!(
            "anchor start broker only accepts the start operation, got {request:?}"
        )));
    }
    let configured = config.seats.iter().any(|seat| {
        config
            .unit_for_system_seat(&seat.system_seat)
            .ok()
            .as_deref()
            == Some(request.unit.as_str())
    });
    if !configured {
        return Err(StartUnitError::Refused(format!(
            "unit {} is not a configured anchor instance",
            request.unit
        )));
    }
    match systemd.unit_snapshot(None, &request.unit) {
        Ok(Some(snapshot)) if snapshot.is_active_or_queued() => {
            return Err(StartUnitError::Refused(format!(
                "unit {} is already active or queued",
                request.unit
            )));
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            return Err(StartUnitError::Refused(format!(
                "unit {} is not loadable from the protected template",
                request.unit
            )));
        }
        Err(err) => {
            return Err(StartUnitError::Unknown(format!(
                "unit snapshot for {}: {err}",
                request.unit
            )));
        }
    }
    let owner = systemd
        .manager_owner()
        .map_err(|err| StartUnitError::Unknown(format!("systemd authority: {err}")))?;
    systemd.start_unit_fail(Some(&owner), &request.unit)
}

pub fn serve_anchor_start_connection(
    stream: UnixStream,
    config: Arc<DeploymentConfig>,
    systemd: Arc<dyn SystemdManager>,
) -> std::io::Result<()> {
    let mut stream = stream;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let peer = peer_credentials(&stream)?;
    if foreign_peer(&peer, &config) {
        return reject(
            &mut stream,
            format!(
                "anchor start broker requires the configured service UID {}, got {}",
                config.service_uid, peer.uid
            ),
        );
    }
    let mut body = Vec::new();
    let mut byte = [0u8; 1];
    while body.len() < MAX_ANCHOR_START_REQUEST_BYTES {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Ok(());
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                body.push(byte[0]);
            }
            Err(err) => {
                return Err(err);
            }
        }
    }
    if body.len() >= MAX_ANCHOR_START_REQUEST_BYTES {
        return reject(
            &mut stream,
            "anchor start request exceeded the bounded buffer".to_string(),
        );
    }
    let request: AnchorStartRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(err) => {
            return reject(&mut stream, format!("invalid anchor start request: {err}"));
        }
    };
    match authorize_and_start(&config, systemd.as_ref(), &request) {
        Ok(job) => accept(&mut stream, job),
        Err(err) => reject(&mut stream, err.to_string()),
    }
}

fn inherited_listener() -> Option<UnixListener> {
    let listen_pid = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()?;
    if listen_pid != std::process::id() {
        return None;
    }
    let listen_fds = std::env::var("LISTEN_FDS").ok()?.parse::<usize>().ok()?;
    if listen_fds < 1 {
        return None;
    }
    use nix::sys::stat::{fstat, SFlag};
    use std::os::fd::FromRawFd;
    let stat = fstat(3).ok()?;
    if !SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFSOCK) {
        return None;
    }
    Some(unsafe { UnixListener::from_raw_fd(3) })
}

/// Run the privileged broker. In the packaged socket unit it accepts the
/// listening socket from systemd; a direct invocation binds the derived path.
pub fn run_anchor_start_broker(config_path: &Path) -> Result<(), String> {
    if nix::unistd::Uid::effective().as_raw() != 0 {
        return Err("unconfigured: the anchor start broker must run as root".to_string());
    }
    let config =
        DeploymentConfig::load_for_root_verification(config_path).map_err(|err| err.to_string())?;
    let service_user =
        crate::anchor::resolve_service_account(&config.service_account, config.service_uid)?;
    let socket = anchor_start_socket_path(&config)?;
    let inherited = inherited_listener();
    let bound_here = inherited.is_none();
    let listener = match inherited {
        Some(listener) => listener,
        None => {
            let parent = socket.parent().ok_or_else(|| {
                "unconfigured: anchor start socket path has no parent".to_string()
            })?;
            if !parent.exists() {
                return Err(format!(
                    "anchor start socket directory {} is missing",
                    parent.display()
                ));
            }
            UnixListener::bind(&socket)
                .map_err(|err| format!("bind anchor start socket {}: {err}", socket.display()))?
        }
    };
    if bound_here {
        nix::unistd::chown(
            &socket,
            Some(nix::unistd::Uid::from_raw(0)),
            Some(service_user.gid),
        )
        .map_err(|err| format!("chown anchor start socket {}: {err}", socket.display()))?;
    }
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))
        .map_err(|err| format!("set anchor start socket {} mode: {err}", socket.display()))?;
    let timeout = Duration::from_millis(config.take_control_timeout_ms);
    let systemd = Arc::new(
        SystemdDbusClient::connect_system(timeout)
            .map_err(|err| format!("systemd manager unavailable: {err}"))?,
    );
    let config = Arc::new(config);
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            break;
        };
        let config = config.clone();
        let systemd = systemd.clone();
        std::thread::Builder::new()
            .name("seatloom-anchor-start".to_string())
            .spawn(move || {
                let _ = serve_anchor_start_connection(stream, config, systemd);
            })
            .map_err(|err| format!("spawn anchor start connection: {err}"))?;
    }
    Ok(())
}

/// Production `SystemdManager` whose reads use the real manager but whose
/// start action goes through the broker boundary.
pub struct BrokerAuthorizedSystemd {
    inner: SystemdDbusClient,
    broker: PathBuf,
}

impl BrokerAuthorizedSystemd {
    pub fn new(inner: SystemdDbusClient, broker: PathBuf) -> Self {
        Self { inner, broker }
    }
}

impl SystemdManager for BrokerAuthorizedSystemd {
    fn manager_owner(&self) -> Result<String, String> {
        self.inner.manager_owner()
    }

    fn systemd_version(&self, owner: Option<&str>) -> Result<u32, String> {
        self.inner.systemd_version(owner)
    }

    fn start_unit_fail(&self, _owner: Option<&str>, unit: &str) -> Result<String, StartUnitError> {
        start_anchor_unit_via_broker(&self.broker, unit)
    }

    fn unit_snapshot(
        &self,
        owner: Option<&str>,
        unit: &str,
    ) -> Result<Option<UnitSnapshot>, String> {
        self.inner.unit_snapshot(owner, unit)
    }

    fn list_units(&self, owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
        self.inner.list_units(owner)
    }

    fn template_installation(
        &self,
        owner: Option<&str>,
        template: &str,
    ) -> Result<Option<InstalledTemplate>, String> {
        self.inner.template_installation(owner, template)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::InstalledTemplate;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeSystemd {
        snapshots: Mutex<HashMap<String, Option<UnitSnapshot>>>,
        starts: Mutex<Vec<String>>,
        owner: String,
    }

    impl FakeSystemd {
        fn new() -> Self {
            Self {
                snapshots: Mutex::new(HashMap::new()),
                starts: Mutex::new(Vec::new()),
                owner: ":1.1".to_string(),
            }
        }

        fn set_snapshot(&self, unit: &str, snapshot: Option<UnitSnapshot>) {
            self.snapshots
                .lock()
                .expect("snapshots")
                .insert(unit.to_string(), snapshot);
        }

        fn starts(&self) -> Vec<String> {
            self.starts.lock().expect("starts").clone()
        }
    }

    impl SystemdManager for FakeSystemd {
        fn manager_owner(&self) -> Result<String, String> {
            Ok(self.owner.clone())
        }

        fn systemd_version(&self, _owner: Option<&str>) -> Result<u32, String> {
            Ok(255)
        }

        fn start_unit_fail(
            &self,
            _owner: Option<&str>,
            unit: &str,
        ) -> Result<String, StartUnitError> {
            self.starts.lock().expect("starts").push(unit.to_string());
            Ok(format!(
                "/org/freedesktop/systemd1/job/{}",
                self.starts().len()
            ))
        }

        fn unit_snapshot(
            &self,
            _owner: Option<&str>,
            unit: &str,
        ) -> Result<Option<UnitSnapshot>, String> {
            Ok(self
                .snapshots
                .lock()
                .expect("snapshots")
                .get(unit)
                .cloned()
                .flatten())
        }

        fn list_units(&self, _owner: Option<&str>) -> Result<Vec<UnitSnapshot>, String> {
            Ok(Vec::new())
        }

        fn template_installation(
            &self,
            _owner: Option<&str>,
            _template: &str,
        ) -> Result<Option<InstalledTemplate>, String> {
            Ok(None)
        }
    }

    fn test_config() -> DeploymentConfig {
        let value = serde_json::json!({
            "generation": "gen-1",
            "anchor_executable": "/usr/local/bin/seatloomd",
            "anchor_entry": "session-anchor",
            "user_session_entry": "/usr/libexec/luwe-session",
            "domain_host_executable": "/usr/libexec/seatloom-domain-host",
            "domain_host_display_min": 100,
            "domain_host_display_max": 999,
            "domain_host_attach_timeout_ms": 5000,
            "domain_host_stop_timeout_ms": 2000,
            "seat_unit_template": "seatloom-session-anchor@%i.service",
            "service_account": "seatloom",
            "service_uid": 984,
            "greeter_pam_service": "seatloom-greeter",
            "user_pam_service": "seatloom",
            "user_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0".repeat(64)},
                "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1".repeat(64)},
                "included_policies": [],
                "modules": [{"path": "/usr/lib/security/pam_unix.so", "sha256": "2".repeat(64)}]
            },
            "greeter_pam_runtime_view": {
                "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0".repeat(64)},
                "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1".repeat(64)},
                "included_policies": [],
                "modules": [{"path": "/usr/lib/security/pam_systemd.so", "sha256": "2".repeat(64)}]
            },
            "greeter_pam_stack_verified": true,
            "channel_path": "/run/seatloom/runtime/anchor.sock",
            "channel_mode": 0o600,
            "systemd_version_min": 255,
            "logind_version_min": 255,
            "session_start_timeout_ms": 5000,
            "login_accept_timeout_ms": 1500,
            "take_control_timeout_ms": 1000,
            "avatar_authority": "org.freedesktop.Accounts",
            "avatar_formats": ["png"],
            "avatar_max_bytes": 262144,
            "avatar_max_pixels": 512,
            "release_tier": "managed",
            "seats": [
                {"logical_seat": "left", "system_seat": "seat0", "card": "/dev/dri/card0"}
            ]
        });
        DeploymentConfig::parse(&value.to_string()).expect("config")
    }

    fn inactive_snapshot(unit: &str) -> UnitSnapshot {
        UnitSnapshot {
            unit: unit.to_string(),
            load_state: "loaded".to_string(),
            active_state: "inactive".to_string(),
            sub_state: "dead".to_string(),
            invocation_id: None,
            main_pid: None,
            main_pid_start_time: None,
            job_id: None,
            job_type: None,
            job_path: None,
            fragment_path: None,
            drop_in_paths: Vec::new(),
            exec_start: None,
            services: None,
            dependencies: None,
        }
    }

    #[test]
    fn broker_only_starts_configured_inactive_units_with_fail() {
        let config = test_config();
        let systemd = FakeSystemd::new();
        systemd.set_snapshot(
            "seatloom-session-anchor@seat0.service",
            Some(inactive_snapshot("seatloom-session-anchor@seat0.service")),
        );
        let job = authorize_and_start(
            &config,
            &systemd,
            &AnchorStartRequest {
                op: AnchorStartOp::Start,
                unit: "seatloom-session-anchor@seat0.service".to_string(),
            },
        )
        .expect("configured inactive anchor start");
        assert!(job.starts_with("/org/freedesktop/systemd1/job/"));
        assert_eq!(
            systemd.starts(),
            vec!["seatloom-session-anchor@seat0.service".to_string()],
            "the only allowed start must issue exactly one fixed-fail StartUnit"
        );
    }

    #[test]
    fn broker_rejects_other_verb_mode_unit_and_active_unit_with_zero_starts() {
        let config = test_config();
        let systemd = FakeSystemd::new();
        systemd.set_snapshot(
            "seatloom-session-anchor@seat0.service",
            Some(inactive_snapshot("seatloom-session-anchor@seat0.service")),
        );
        let mut active = inactive_snapshot("seatloom-session-anchor@seat0.service");
        active.active_state = "active".to_string();
        systemd.set_snapshot("seatloom-session-anchor@seat0.service", Some(active));
        let mut wrong_unit = inactive_snapshot("seatloom-session-anchor@seat1.service");
        wrong_unit.unit = "seatloom-session-anchor@seat1.service".to_string();
        systemd.set_snapshot("seatloom-session-anchor@seat1.service", Some(wrong_unit));
        let cases = [
            AnchorStartRequest {
                op: AnchorStartOp::Start,
                unit: "seatloom-session-anchor@seat1.service".to_string(),
            },
            AnchorStartRequest {
                op: AnchorStartOp::Start,
                unit: "seatloom-session-anchor@seat0.service".to_string(),
            },
        ];
        for request in cases {
            let result = authorize_and_start(&config, &systemd, &request);
            assert!(
                result.is_err(),
                "{request:?} must be rejected at the boundary"
            );
        }
        assert!(
            systemd.starts().is_empty(),
            "all rejected requests must produce zero StartUnit calls"
        );
    }

    #[test]
    fn broker_request_rejects_unknown_mode_verb_or_unit_fields() {
        let raw_requests = [
            r#"{"op":"start","unit":"seatloom-session-anchor@seat0.service","mode":"replace"}"#,
            r#"{"op":"start","unit":"seatloom-session-anchor@seat0.service","verb":"stop"}"#,
            r#"{"op":"stop","unit":"seatloom-session-anchor@seat0.service"}"#,
            r#"{"op":"start","unit":"other.service"}"#,
        ];
        for raw in &raw_requests[..3] {
            assert!(
                serde_json::from_str::<AnchorStartRequest>(raw).is_err(),
                "raw boundary request must be rejected by the typed interface: {raw}"
            );
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = test_config();
        config.service_uid = nix::unistd::Uid::effective().as_raw();
        let config = Arc::new(config);
        let systemd = Arc::new(FakeSystemd::new());
        for (index, raw) in raw_requests.into_iter().enumerate() {
            let socket = dir.path().join(format!("broker-{index}.sock"));
            let listener = UnixListener::bind(&socket).expect("bind test broker");
            let serve = {
                let config = config.clone();
                let systemd = systemd.clone();
                std::thread::spawn(move || {
                    let (stream, _) = listener.accept().expect("accept test broker");
                    serve_anchor_start_connection(stream, config, systemd)
                        .expect("serve test broker");
                })
            };
            let mut stream = UnixStream::connect(&socket).expect("connect test broker");
            stream
                .write_all(raw.as_bytes())
                .expect("write test request");
            stream.write_all(b"\n").expect("write test newline");
            stream.flush().expect("flush test request");
            let response = read_anchor_start_response(&mut stream)
                .unwrap_or_else(|err| panic!("decode broker response for {raw}: {err}"));
            assert!(!response.ok, "raw request must be rejected: {raw}");
            serve.join().expect("serve thread");
        }
        assert!(
            systemd.starts().is_empty(),
            "invalid boundary requests must not reach StartUnit"
        );
    }
}
