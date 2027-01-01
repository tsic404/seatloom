//! TC-R6 platform-contract round: run the production systemd manager client
//! against a controlled org.freedesktop.systemd1 authority on an isolated
//! test bus.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use seatloomd::anchor::{
    classify_unknown_start_unit, ensure_logind_version, ensure_systemd_version,
    no_record_initial_state_proven, read_kernel_boot_id, reconcile_startup_record,
    reconcile_trusted_records_with_session_closer, start_anchor_unit, validate_effective_unit,
    InitialStateEvidence, InstalledTemplate, LiveProcess, LiveSession, LiveUnitInstance,
    OutputTarget, ReconcileEvidence, ReconcileOutcome, ReconciliationReport, RescueConfirmation,
    ScanoutSettlement, SessionLookup, StartPrerequisites, StartUnitError, StartUnitUnknownOutcome,
    StartupStage, SystemdDbusClient, SystemdManager, TrustedStartupRecord, TrustedStartupStore,
    UnitSnapshot, UnknownStartEvidence,
};
use seatloomd::anchor_start::{
    authorize_and_start, serve_anchor_start_connection, start_anchor_unit_via_broker,
    AnchorStartOp, AnchorStartRequest,
};
use seatloomd::deployment::DeploymentConfig;
use seatloomd::logind::LogindClient;
use zbus::interface;
use zbus::zvariant::OwnedObjectPath;
use zbus::{connection::Builder as ConnectionBuilder, Connection};

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const UNIT: &str = "seatloom-session-anchor@seat0.service";
const UNIT_PATH: &str =
    "/org/freedesktop/systemd1/unit/seatloom_2dsession_2danchor_40seat0_2eservice";
const MISSING_UNIT: &str = "seatloom-session-anchor@missing.service";
const WRONG_INVOCATION_UNIT: &str = "seatloom-session-anchor@wrong-invocation.service";
const WRONG_INVOCATION_PATH: &str = "/org/freedesktop/systemd1/unit/wrong_invocation_service";
const MISSING_STATE_UNIT: &str = "seatloom-session-anchor@missing-state.service";
const MISSING_STATE_PATH: &str = "/org/freedesktop/systemd1/unit/missing_state_service";
const MISSING_DEP_PATH: &str = "/org/freedesktop/systemd1/unit/missing_dep_service";
const WRONG_TYPE_DEP_PATH: &str = "/org/freedesktop/systemd1/unit/wrong_type_dep_service";
const FAIL_LOAD_UNIT: &str = "seatloom-session-anchor@fail-load.service";
const INVOCATION_ID: &str = "6f2f1c0a4b7d4c9e9a5b1f0e2d3c4b5a";
const INVOCATION_BYTES: [u8; 16] = [
    0x6f, 0x2f, 0x1c, 0x0a, 0x4b, 0x7d, 0x4c, 0x9e, 0x9a, 0x5b, 0x1f, 0x0e, 0x2d, 0x3c, 0x4b, 0x5a,
];
const JOB_PATH: &str = "/org/freedesktop/systemd1/job/42";
const TEMPLATE_SLICE: &str = "system-seatloom\\x2dsession\\x2danchor.slice";

type RawListedUnit = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

struct TestBus {
    child: Child,
    _stdout: BufReader<ChildStdout>,
    address: String,
}

impl TestBus {
    fn start() -> Self {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("dbus-daemon is required for the systemd platform-contract tests");
        let stdout = child.stdout.take().expect("dbus-daemon address pipe");
        let mut reader = BufReader::new(stdout);
        let mut address = String::new();
        reader
            .read_line(&mut address)
            .expect("read dbus-daemon address");
        let address = address.trim().to_string();
        assert!(!address.is_empty(), "dbus-daemon printed no address");
        TestBus {
            child,
            _stdout: reader,
            address,
        }
    }
}

impl Drop for TestBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum StartReply {
    Ok,
    Rejected(String),
    Timeout(String),
}

struct MockData {
    calls: Vec<String>,
    version: String,
    load_state: String,
    active_state: String,
    sub_state: String,
    invocation_id: [u8; 16],
    fragment_path: String,
    template_path: String,
    drop_in_paths: Vec<String>,
    exec_start_path: String,
    exec_start_argv: Vec<String>,
    service_user: String,
    service_group: String,
    dynamic_user: bool,
    supplementary_groups: Vec<String>,
    ambient_capabilities: u64,
    capability_bounding_set: u64,
    restart: String,
    kill_mode: String,
    collect_mode: String,
    inaccessible_paths: Vec<String>,
    slice: String,
    slice_unavailable: bool,
    standard_output: String,
    standard_error: String,
    standard_output_unavailable: bool,
    log_namespace: String,
    default_dependencies: bool,
    requisite: Vec<String>,
    after: Vec<String>,
    stop_propagated_from: Vec<String>,
    binds_to: Vec<String>,
    part_of: Vec<String>,
    wants: Vec<String>,
    requires: Vec<String>,
    wanted_by: Vec<String>,
    required_by: Vec<String>,
    bound_by: Vec<String>,
    consists_of: Vec<String>,
    requisite_of: Vec<String>,
    upheld_by: Vec<String>,
    triggered_by: Vec<String>,
    on_success_of: Vec<String>,
    on_failure_of: Vec<String>,
    reload_propagated_from: Vec<String>,
    main_pid: u32,
    job_id: u32,
    job_type: String,
    job_path: String,
    list_units_error: bool,
    list_units_omit_unit: bool,
    start_replies: VecDeque<StartReply>,
    receive_check: Option<ReceiveCheck>,
    receive_check_error: Option<String>,
    start_hook: Option<StartHook>,
    on_success_of_unavailable: bool,
    omit_on_success_of: bool,
    wrong_type_on_success_of: bool,
}

struct ReceiveCheck {
    parent: std::path::PathBuf,
    records: std::path::PathBuf,
    uid: u32,
    boot_id: String,
    expected: TrustedStartupRecord,
    baseline_inode: u64,
}

struct StartHook {
    reached: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

fn new_mock_data() -> Arc<Mutex<MockData>> {
    Arc::new(Mutex::new(MockData {
        calls: Vec::new(),
        version: "255.4".to_string(),
        load_state: "loaded".to_string(),
        active_state: "active".to_string(),
        sub_state: "running".to_string(),
        invocation_id: INVOCATION_BYTES,
        fragment_path: "/etc/systemd/system/seatloom-session-anchor@.service".to_string(),
        template_path: "/etc/systemd/system/seatloom-session-anchor@.service".to_string(),
        drop_in_paths: Vec::new(),
        exec_start_path: "/usr/local/bin/seatloomd".to_string(),
        exec_start_argv: vec![
            "/usr/local/bin/seatloomd".to_string(),
            "--session-bootstrap".to_string(),
            "--deployment-config".to_string(),
            "/etc/seatloom/deployment.json".to_string(),
            "--unit-instance".to_string(),
            UNIT.strip_suffix(".service").unwrap_or(UNIT).to_string(),
        ],
        service_user: "seatloom".to_string(),
        service_group: "seatloom".to_string(),
        dynamic_user: false,
        supplementary_groups: Vec::new(),
        ambient_capabilities: 1 << 7,
        capability_bounding_set: 1 << 7,
        restart: "no".to_string(),
        kill_mode: "control-group".to_string(),
        collect_mode: "inactive-or-failed".to_string(),
        inaccessible_paths: vec![
            "/run/seatloom/managed-sessions".to_string(),
            "/run/seatloom/rescue-consumed".to_string(),
        ],
        slice: TEMPLATE_SLICE.to_string(),
        slice_unavailable: false,
        standard_output: "journal".to_string(),
        standard_error: "inherit".to_string(),
        standard_output_unavailable: false,
        log_namespace: String::new(),
        default_dependencies: true,
        requisite: vec!["seatloomd.service".to_string()],
        after: vec![
            "seatloomd.service".to_string(),
            TEMPLATE_SLICE.to_string(),
            "sysinit.target".to_string(),
            "basic.target".to_string(),
            "systemd-journald.socket".to_string(),
        ],
        stop_propagated_from: vec!["seatloomd.service".to_string()],
        binds_to: Vec::new(),
        part_of: Vec::new(),
        wants: Vec::new(),
        requires: vec![TEMPLATE_SLICE.to_string(), "sysinit.target".to_string()],
        wanted_by: Vec::new(),
        required_by: Vec::new(),
        bound_by: Vec::new(),
        consists_of: Vec::new(),
        requisite_of: Vec::new(),
        upheld_by: Vec::new(),
        triggered_by: Vec::new(),
        on_success_of: Vec::new(),
        on_failure_of: Vec::new(),
        reload_propagated_from: Vec::new(),
        main_pid: std::process::id(),
        job_id: 7,
        job_type: "start".to_string(),
        job_path: "/org/freedesktop/systemd1/job/7".to_string(),
        list_units_error: false,
        list_units_omit_unit: false,
        start_replies: VecDeque::new(),
        receive_check: None,
        receive_check_error: None,
        start_hook: None,
        on_success_of_unavailable: false,
        omit_on_success_of: false,
        wrong_type_on_success_of: false,
    }))
}

fn record(data: &Arc<Mutex<MockData>>, call: impl Into<String>) {
    data.lock().expect("mock data").calls.push(call.into());
}

fn calls(data: &Arc<Mutex<MockData>>) -> Vec<String> {
    data.lock().expect("mock data").calls.clone()
}

fn mock_edge_vec<'a>(mock: &'a mut MockData, field: &str) -> &'a mut Vec<String> {
    match field {
        "WantedBy" => &mut mock.wanted_by,
        "RequiredBy" => &mut mock.required_by,
        "BoundBy" => &mut mock.bound_by,
        "ConsistsOf" => &mut mock.consists_of,
        "RequisiteOf" => &mut mock.requisite_of,
        "UpheldBy" => &mut mock.upheld_by,
        "TriggeredBy" => &mut mock.triggered_by,
        "OnSuccessOf" => &mut mock.on_success_of,
        "OnFailureOf" => &mut mock.on_failure_of,
        "ReloadPropagatedFrom" => &mut mock.reload_propagated_from,
        other => panic!("unknown mock edge property {other}"),
    }
}

fn anchor_template() -> String {
    "\
[Unit]
Description=Seatloom managed session anchor
Requisite=seatloomd.service
After=seatloomd.service
StopPropagatedFrom=seatloomd.service
CollectMode=inactive-or-failed

[Service]
ExecStart=/usr/local/bin/seatloomd --session-bootstrap --deployment-config /etc/seatloom/deployment.json --unit-instance %N
User=seatloom
Group=seatloom
AmbientCapabilities=CAP_SETUID
CapabilityBoundingSet=CAP_SETUID
KillMode=control-group
InaccessiblePaths=/run/seatloom/managed-sessions /run/seatloom/rescue-consumed
"
    .to_string()
}

fn deployment_config(service_uid: u32) -> DeploymentConfig {
    let value = serde_json::json!({
        "generation": "gen-1",
        "anchor_executable": "/usr/local/bin/seatloomd",
        "anchor_entry": "session-bootstrap",
        "user_session_entry": "/usr/libexec/luwe-session",
        "domain_host_executable": "/usr/libexec/seatloom-domain-host",
        "domain_host_display_min": 100,
        "domain_host_display_max": 999,
        "domain_host_attach_timeout_ms": 5000,
        "domain_host_stop_timeout_ms": 2000,
        "seat_unit_template": "seatloom-session-anchor@%i.service",
        "service_account": "seatloom",
        "service_uid": service_uid,
        "greeter_pam_service": "seatloom-greeter",
        "user_pam_service": "seatloom",
        "user_pam_runtime_view": {
            "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
            "service_policy": {"path": "/etc/pam.d/seatloom", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
            "included_policies": [],
            "modules": [
                {"path": "/usr/lib/security/pam_unix.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
            ]
        },
        "greeter_pam_runtime_view": {
            "library": {"path": "/usr/lib/libpam.so.0", "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
            "service_policy": {"path": "/etc/pam.d/seatloom-greeter", "sha256": "1111111111111111111111111111111111111111111111111111111111111111"},
            "included_policies": [],
            "modules": [
                {"path": "/usr/lib/security/pam_systemd.so", "sha256": "2222222222222222222222222222222222222222222222222222222222222222"}
            ]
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
    DeploymentConfig::parse(&value.to_string()).expect("deployment config")
}

struct MockManager {
    data: Arc<Mutex<MockData>>,
}

struct MockUnit {
    data: Arc<Mutex<MockData>>,
}

struct MockService {
    data: Arc<Mutex<MockData>>,
}

struct MockWrongInvocationUnit {
    _data: Arc<Mutex<MockData>>,
}

struct MockMissingStateUnit {
    _data: Arc<Mutex<MockData>>,
}

struct MockMissingDepUnit {
    data: Arc<Mutex<MockData>>,
}

struct MockWrongTypeDepUnit {
    data: Arc<Mutex<MockData>>,
}

macro_rules! mock_unit_interface {
    ($name:ident $(, $extra:item)?) => {
        #[interface(name = "org.freedesktop.systemd1.Unit")]
        impl $name {
            #[zbus(property, name = "LoadState")]
            fn load_state(&self) -> String {
                self.data.lock().expect("mock data").load_state.clone()
            }

            #[zbus(property, name = "ActiveState")]
            fn active_state(&self) -> String {
                self.data.lock().expect("mock data").active_state.clone()
            }

            #[zbus(property, name = "SubState")]
            fn sub_state(&self) -> String {
                self.data.lock().expect("mock data").sub_state.clone()
            }

            #[zbus(property, name = "InvocationID")]
            fn invocation_id(&self) -> Vec<u8> {
                self.data.lock().expect("mock data").invocation_id.to_vec()
            }

            #[zbus(property, name = "FragmentPath")]
            fn fragment_path(&self) -> String {
                self.data.lock().expect("mock data").fragment_path.clone()
            }

            #[zbus(property, name = "DropInPaths")]
            fn drop_in_paths(&self) -> Vec<String> {
                self.data.lock().expect("mock data").drop_in_paths.clone()
            }

            #[zbus(property, name = "CollectMode")]
            fn collect_mode(&self) -> String {
                self.data.lock().expect("mock data").collect_mode.clone()
            }

            #[zbus(property, name = "Requisite")]
            fn requisite(&self) -> Vec<String> {
                self.data.lock().expect("mock data").requisite.clone()
            }

            #[zbus(property, name = "After")]
            fn after(&self) -> Vec<String> {
                self.data.lock().expect("mock data").after.clone()
            }

            #[zbus(property, name = "StopPropagatedFrom")]
            fn stop_propagated_from(&self) -> Vec<String> {
                self.data
                    .lock()
                    .expect("mock data")
                    .stop_propagated_from
                    .clone()
            }

            #[zbus(property, name = "BindsTo")]
            fn binds_to(&self) -> Vec<String> {
                self.data.lock().expect("mock data").binds_to.clone()
            }

            #[zbus(property, name = "PartOf")]
            fn part_of(&self) -> Vec<String> {
                self.data.lock().expect("mock data").part_of.clone()
            }

            #[zbus(property, name = "Wants")]
            fn wants(&self) -> Vec<String> {
                self.data.lock().expect("mock data").wants.clone()
            }

            #[zbus(property, name = "Requires")]
            fn requires(&self) -> Vec<String> {
                self.data.lock().expect("mock data").requires.clone()
            }

            #[zbus(property, name = "WantedBy")]
            fn wanted_by(&self) -> Vec<String> {
                self.data.lock().expect("mock data").wanted_by.clone()
            }

            #[zbus(property, name = "RequiredBy")]
            fn required_by(&self) -> Vec<String> {
                self.data.lock().expect("mock data").required_by.clone()
            }

            #[zbus(property, name = "BoundBy")]
            fn bound_by(&self) -> Vec<String> {
                self.data.lock().expect("mock data").bound_by.clone()
            }

            #[zbus(property, name = "ConsistsOf")]
            fn consists_of(&self) -> Vec<String> {
                self.data.lock().expect("mock data").consists_of.clone()
            }

            #[zbus(property, name = "RequisiteOf")]
            fn requisite_of(&self) -> Vec<String> {
                self.data.lock().expect("mock data").requisite_of.clone()
            }

            #[zbus(property, name = "DefaultDependencies")]
            fn default_dependencies(&self) -> bool {
                self.data.lock().expect("mock data").default_dependencies
            }

            #[zbus(property, name = "UpheldBy")]
            fn upheld_by(&self) -> Vec<String> {
                self.data.lock().expect("mock data").upheld_by.clone()
            }

            #[zbus(property, name = "TriggeredBy")]
            fn triggered_by(&self) -> Vec<String> {
                self.data.lock().expect("mock data").triggered_by.clone()
            }

            #[zbus(property, name = "OnFailureOf")]
            fn on_failure_of(&self) -> Vec<String> {
                self.data.lock().expect("mock data").on_failure_of.clone()
            }

            #[zbus(property, name = "ReloadPropagatedFrom")]
            fn reload_propagated_from(&self) -> Vec<String> {
                self.data
                    .lock()
                    .expect("mock data")
                    .reload_propagated_from
                    .clone()
            }

            $($extra)?
        }
    };
}

mock_unit_interface!(MockMissingDepUnit);
mock_unit_interface!(
    MockWrongTypeDepUnit,
    #[zbus(property, name = "OnSuccessOf")]
    fn on_success_of(&self) -> String {
        "other.service".to_string()
    }
);

#[interface(name = "org.freedesktop.systemd1.Manager")]
impl MockManager {
    #[zbus(property, name = "Version")]
    fn version(&self) -> String {
        self.data.lock().expect("mock data").version.clone()
    }

    #[zbus(name = "StartUnit")]
    fn start_unit(&self, name: &str, mode: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        record(&self.data, format!("StartUnit({name}, {mode})"));
        let check = self.data.lock().expect("mock data").receive_check.take();
        if let Some(check) = check {
            let result = (|| -> Result<(), String> {
                let reader = TrustedStartupStore::open_verified(
                    &check.parent,
                    &check.records,
                    check.uid,
                    check.uid,
                    check.uid,
                    &check.boot_id,
                )
                .map_err(|err| format!("receive boundary reader: {err}"))?;
                let record = reader
                    .read(name)
                    .map_err(|err| format!("receive boundary read: {err}"))?;
                if record.as_ref() != Some(&check.expected) {
                    return Err(format!("receive boundary record mismatch: {record:?}"));
                }
                let path = check.records.join(format!("{name}.record"));
                let metadata = std::fs::metadata(&path)
                    .map_err(|err| format!("receive boundary metadata: {err}"))?;
                if metadata.ino() == check.baseline_inode {
                    return Err(format!(
                        "receive boundary still sees baseline inode {}",
                        metadata.ino()
                    ));
                }
                Ok(())
            })();
            if let Err(error) = result {
                self.data.lock().expect("mock data").receive_check_error = Some(error.clone());
                return Err(zbus::fdo::Error::Failed(error));
            }
        }
        let hook = self.data.lock().expect("mock data").start_hook.take();
        if let Some(hook) = hook {
            let _ = hook.reached.send(());
            hook.release
                .recv_timeout(Duration::from_secs(5))
                .expect("release StartUnit reply");
        }
        let mut data = self.data.lock().expect("mock data");
        match data.start_replies.pop_front() {
            Some(StartReply::Ok) => {
                assert_eq!(mode, "fail");
                Ok(OwnedObjectPath::try_from(JOB_PATH).expect("job path"))
            }
            Some(StartReply::Rejected(detail)) => Err(zbus::fdo::Error::Failed(detail)),
            Some(StartReply::Timeout(detail)) => Err(zbus::fdo::Error::Timeout(detail)),
            None => Err(zbus::fdo::Error::Failed(
                "mock has no StartUnit reply queued".to_string(),
            )),
        }
    }

    #[zbus(name = "LoadUnit")]
    fn load_unit(&self, name: &str) -> zbus::fdo::Result<OwnedObjectPath> {
        record(&self.data, format!("LoadUnit({name})"));
        let (omit_on_success_of, wrong_type_on_success_of) = {
            let data = self.data.lock().expect("mock data");
            (data.omit_on_success_of, data.wrong_type_on_success_of)
        };
        // systemd v257 refuses to load a bare template unit; only a concrete
        // instance can resolve an effective unit.
        if name.ends_with("@.service") {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "Unit {name} is a template"
            )));
        }
        if name == UNIT {
            if omit_on_success_of {
                return Ok(OwnedObjectPath::try_from(MISSING_DEP_PATH).expect("unit path"));
            }
            if wrong_type_on_success_of {
                return Ok(OwnedObjectPath::try_from(WRONG_TYPE_DEP_PATH).expect("unit path"));
            }
            return Ok(OwnedObjectPath::try_from(UNIT_PATH).expect("unit path"));
        }
        if name == WRONG_INVOCATION_UNIT {
            return Ok(OwnedObjectPath::try_from(WRONG_INVOCATION_PATH).expect("unit path"));
        }
        if name == MISSING_STATE_UNIT {
            return Ok(OwnedObjectPath::try_from(MISSING_STATE_PATH).expect("unit path"));
        }
        if name == FAIL_LOAD_UNIT {
            return Err(zbus::fdo::Error::Failed(
                "manager readback failed".to_string(),
            ));
        }
        Err(zbus::fdo::Error::Failed(format!("Unit {name} not loaded")))
    }

    #[zbus(name = "GetUnitFileState")]
    fn get_unit_file_state(&self, name: &str) -> zbus::fdo::Result<String> {
        record(&self.data, format!("GetUnitFileState({name})"));
        if name == "seatloom-session-anchor@.service" {
            Ok("static".to_string())
        } else {
            Err(zbus::fdo::Error::Failed(format!(
                "Unit file {name} not found"
            )))
        }
    }

    #[zbus(name = "ListUnitFiles")]
    fn list_unit_files(&self) -> zbus::fdo::Result<Vec<(String, String)>> {
        record(&self.data, "ListUnitFiles()");
        let path = self.data.lock().expect("mock data").template_path.clone();
        Ok(vec![(path, "static".to_string())])
    }

    #[zbus(name = "ListUnits")]
    fn list_units(&self) -> zbus::fdo::Result<Vec<RawListedUnit>> {
        record(&self.data, "ListUnits()");
        let data = self.data.lock().expect("mock data");
        if data.list_units_error {
            return Err(zbus::fdo::Error::Failed(
                "ListUnits readback failed".to_string(),
            ));
        }
        let mut units = vec![
            (
                UNIT.to_string(),
                "Seatloom managed session anchor".to_string(),
                data.load_state.clone(),
                data.active_state.clone(),
                data.sub_state.clone(),
                String::new(),
                OwnedObjectPath::try_from(UNIT_PATH).expect("unit path"),
                data.job_id,
                data.job_type.clone(),
                OwnedObjectPath::try_from(data.job_path.as_str()).expect("job path"),
            ),
            (
                "other.service".to_string(),
                "unrelated".to_string(),
                "loaded".to_string(),
                "inactive".to_string(),
                "dead".to_string(),
                String::new(),
                OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/other_service")
                    .expect("other path"),
                0,
                String::new(),
                OwnedObjectPath::try_from("/").expect("root path"),
            ),
        ];
        if data.list_units_omit_unit {
            units.retain(|unit| unit.0 != UNIT);
        }
        Ok(units)
    }
}

#[interface(name = "org.freedesktop.systemd1.Unit")]
impl MockUnit {
    #[zbus(property, name = "LoadState")]
    fn load_state(&self) -> String {
        self.data.lock().expect("mock data").load_state.clone()
    }

    #[zbus(property, name = "ActiveState")]
    fn active_state(&self) -> String {
        self.data.lock().expect("mock data").active_state.clone()
    }

    #[zbus(property, name = "SubState")]
    fn sub_state(&self) -> String {
        self.data.lock().expect("mock data").sub_state.clone()
    }

    #[zbus(property, name = "InvocationID")]
    fn invocation_id(&self) -> Vec<u8> {
        self.data.lock().expect("mock data").invocation_id.to_vec()
    }

    #[zbus(property, name = "FragmentPath")]
    fn fragment_path(&self) -> String {
        self.data.lock().expect("mock data").fragment_path.clone()
    }

    #[zbus(property, name = "DropInPaths")]
    fn drop_in_paths(&self) -> Vec<String> {
        self.data.lock().expect("mock data").drop_in_paths.clone()
    }

    #[zbus(property, name = "CollectMode")]
    fn collect_mode(&self) -> String {
        self.data.lock().expect("mock data").collect_mode.clone()
    }

    #[zbus(property, name = "Requisite")]
    fn requisite(&self) -> Vec<String> {
        self.data.lock().expect("mock data").requisite.clone()
    }

    #[zbus(property, name = "After")]
    fn after(&self) -> Vec<String> {
        self.data.lock().expect("mock data").after.clone()
    }

    #[zbus(property, name = "StopPropagatedFrom")]
    fn stop_propagated_from(&self) -> Vec<String> {
        self.data
            .lock()
            .expect("mock data")
            .stop_propagated_from
            .clone()
    }

    #[zbus(property, name = "BindsTo")]
    fn binds_to(&self) -> Vec<String> {
        self.data.lock().expect("mock data").binds_to.clone()
    }

    #[zbus(property, name = "PartOf")]
    fn part_of(&self) -> Vec<String> {
        self.data.lock().expect("mock data").part_of.clone()
    }

    #[zbus(property, name = "Wants")]
    fn wants(&self) -> Vec<String> {
        self.data.lock().expect("mock data").wants.clone()
    }

    #[zbus(property, name = "Requires")]
    fn requires(&self) -> Vec<String> {
        self.data.lock().expect("mock data").requires.clone()
    }

    #[zbus(property, name = "WantedBy")]
    fn wanted_by(&self) -> Vec<String> {
        self.data.lock().expect("mock data").wanted_by.clone()
    }

    #[zbus(property, name = "RequiredBy")]
    fn required_by(&self) -> Vec<String> {
        self.data.lock().expect("mock data").required_by.clone()
    }

    #[zbus(property, name = "BoundBy")]
    fn bound_by(&self) -> Vec<String> {
        self.data.lock().expect("mock data").bound_by.clone()
    }

    #[zbus(property, name = "ConsistsOf")]
    fn consists_of(&self) -> Vec<String> {
        self.data.lock().expect("mock data").consists_of.clone()
    }

    #[zbus(property, name = "RequisiteOf")]
    fn requisite_of(&self) -> Vec<String> {
        self.data.lock().expect("mock data").requisite_of.clone()
    }

    #[zbus(property, name = "DefaultDependencies")]
    fn default_dependencies(&self) -> bool {
        self.data.lock().expect("mock data").default_dependencies
    }

    #[zbus(property, name = "UpheldBy")]
    fn upheld_by(&self) -> Vec<String> {
        self.data.lock().expect("mock data").upheld_by.clone()
    }

    #[zbus(property, name = "TriggeredBy")]
    fn triggered_by(&self) -> Vec<String> {
        self.data.lock().expect("mock data").triggered_by.clone()
    }

    #[zbus(property, name = "OnSuccessOf")]
    fn on_success_of(&self) -> zbus::fdo::Result<Vec<String>> {
        let data = self.data.lock().expect("mock data");
        if data.on_success_of_unavailable {
            return Err(zbus::fdo::Error::Failed(
                "OnSuccessOf property is unavailable".to_string(),
            ));
        }
        Ok(data.on_success_of.clone())
    }

    #[zbus(property, name = "OnFailureOf")]
    fn on_failure_of(&self) -> Vec<String> {
        self.data.lock().expect("mock data").on_failure_of.clone()
    }

    #[zbus(property, name = "ReloadPropagatedFrom")]
    fn reload_propagated_from(&self) -> Vec<String> {
        self.data
            .lock()
            .expect("mock data")
            .reload_propagated_from
            .clone()
    }
}

#[interface(name = "org.freedesktop.systemd1.Service")]
impl MockService {
    #[zbus(property, name = "MainPID")]
    fn main_pid(&self) -> u32 {
        self.data.lock().expect("mock data").main_pid
    }

    #[zbus(property, name = "ExecStart")]
    #[allow(clippy::type_complexity)]
    fn exec_start(&self) -> Vec<(String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32)> {
        let data = self.data.lock().expect("mock data");
        vec![(
            data.exec_start_path.clone(),
            data.exec_start_argv.clone(),
            false,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )]
    }

    #[zbus(property, name = "User")]
    fn user(&self) -> String {
        self.data.lock().expect("mock data").service_user.clone()
    }

    #[zbus(property, name = "Group")]
    fn group(&self) -> String {
        self.data.lock().expect("mock data").service_group.clone()
    }

    #[zbus(property, name = "DynamicUser")]
    fn dynamic_user(&self) -> bool {
        self.data.lock().expect("mock data").dynamic_user
    }

    #[zbus(property, name = "SupplementaryGroups")]
    fn supplementary_groups(&self) -> Vec<String> {
        self.data
            .lock()
            .expect("mock data")
            .supplementary_groups
            .clone()
    }

    #[zbus(property, name = "AmbientCapabilities")]
    fn ambient_capabilities(&self) -> u64 {
        self.data.lock().expect("mock data").ambient_capabilities
    }

    #[zbus(property, name = "CapabilityBoundingSet")]
    fn capability_bounding_set(&self) -> u64 {
        self.data.lock().expect("mock data").capability_bounding_set
    }

    #[zbus(property, name = "Restart")]
    fn restart(&self) -> String {
        self.data.lock().expect("mock data").restart.clone()
    }

    #[zbus(property, name = "KillMode")]
    fn kill_mode(&self) -> String {
        self.data.lock().expect("mock data").kill_mode.clone()
    }

    #[zbus(property, name = "InaccessiblePaths")]
    fn inaccessible_paths(&self) -> Vec<String> {
        self.data
            .lock()
            .expect("mock data")
            .inaccessible_paths
            .clone()
    }

    #[zbus(property, name = "Slice")]
    fn slice(&self) -> zbus::fdo::Result<String> {
        let data = self.data.lock().expect("mock data");
        if data.slice_unavailable {
            return Err(zbus::fdo::Error::Failed(
                "Slice property is unavailable".to_string(),
            ));
        }
        Ok(data.slice.clone())
    }

    #[zbus(property, name = "StandardOutput")]
    fn standard_output(&self) -> zbus::fdo::Result<String> {
        let data = self.data.lock().expect("mock data");
        if data.standard_output_unavailable {
            return Err(zbus::fdo::Error::Failed(
                "StandardOutput property is unavailable".to_string(),
            ));
        }
        Ok(data.standard_output.clone())
    }

    #[zbus(property, name = "StandardError")]
    fn standard_error(&self) -> String {
        self.data.lock().expect("mock data").standard_error.clone()
    }

    #[zbus(property, name = "LogNamespace")]
    fn log_namespace(&self) -> String {
        self.data.lock().expect("mock data").log_namespace.clone()
    }
}

#[interface(name = "org.freedesktop.systemd1.Unit")]
impl MockWrongInvocationUnit {
    #[zbus(property, name = "LoadState")]
    fn load_state(&self) -> String {
        "loaded".to_string()
    }

    #[zbus(property, name = "ActiveState")]
    fn active_state(&self) -> String {
        "inactive".to_string()
    }

    #[zbus(property, name = "SubState")]
    fn sub_state(&self) -> String {
        "dead".to_string()
    }

    // The real systemd ABI is `ay`; a string property must be rejected.
    #[zbus(property, name = "InvocationID")]
    fn invocation_id(&self) -> String {
        INVOCATION_ID.to_string()
    }
}

#[interface(name = "org.freedesktop.systemd1.Unit")]
impl MockMissingStateUnit {
    #[zbus(property, name = "ActiveState")]
    fn active_state(&self) -> String {
        "inactive".to_string()
    }

    #[zbus(property, name = "SubState")]
    fn sub_state(&self) -> String {
        "dead".to_string()
    }

    #[zbus(property, name = "InvocationID")]
    fn invocation_id(&self) -> Vec<u8> {
        Vec::new()
    }

    #[zbus(property, name = "FragmentPath")]
    fn fragment_path(&self) -> String {
        "/etc/systemd/system/seatloom-session-anchor@.service".to_string()
    }

    #[zbus(property, name = "DropInPaths")]
    fn drop_in_paths(&self) -> Vec<String> {
        Vec::new()
    }
}

fn serve(
    runtime: &tokio::runtime::Runtime,
    address: &str,
    data: &Arc<Mutex<MockData>>,
) -> zbus::Result<Connection> {
    runtime.block_on(async {
        ConnectionBuilder::address(address)?
            .name("org.freedesktop.systemd1")?
            .serve_at(MANAGER_PATH, MockManager { data: data.clone() })?
            .serve_at(UNIT_PATH, MockUnit { data: data.clone() })?
            .serve_at(UNIT_PATH, MockService { data: data.clone() })?
            .serve_at(
                WRONG_INVOCATION_PATH,
                MockWrongInvocationUnit {
                    _data: data.clone(),
                },
            )?
            .serve_at(WRONG_INVOCATION_PATH, MockService { data: data.clone() })?
            .serve_at(
                MISSING_STATE_PATH,
                MockMissingStateUnit {
                    _data: data.clone(),
                },
            )?
            .serve_at(MISSING_STATE_PATH, MockService { data: data.clone() })?
            .serve_at(MISSING_DEP_PATH, MockMissingDepUnit { data: data.clone() })?
            .serve_at(MISSING_DEP_PATH, MockService { data: data.clone() })?
            .serve_at(
                WRONG_TYPE_DEP_PATH,
                MockWrongTypeDepUnit { data: data.clone() },
            )?
            .serve_at(WRONG_TYPE_DEP_PATH, MockService { data: data.clone() })?
            .build()
            .await
    })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("runtime")
}

struct ChangingAuthority {
    inner: SystemdDbusClient,
    owner_calls: std::sync::atomic::AtomicUsize,
}

impl SystemdManager for ChangingAuthority {
    fn manager_owner(&self) -> Result<String, String> {
        let real = self.inner.manager_owner()?;
        let calls = self.owner_calls.fetch_add(1, Ordering::SeqCst);
        if calls == 0 {
            Ok(real)
        } else {
            Ok(format!("{real}-changed"))
        }
    }

    fn systemd_version(&self, owner: Option<&str>) -> Result<u32, String> {
        self.inner.systemd_version(owner)
    }

    fn start_unit_fail(&self, owner: Option<&str>, unit: &str) -> Result<String, StartUnitError> {
        self.inner.start_unit_fail(owner, unit)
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

struct PausingManager {
    inner: SystemdDbusClient,
    snapshot_taken: std::sync::mpsc::Sender<()>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl SystemdManager for PausingManager {
    fn manager_owner(&self) -> Result<String, String> {
        self.inner.manager_owner()
    }

    fn systemd_version(&self, owner: Option<&str>) -> Result<u32, String> {
        self.inner.systemd_version(owner)
    }

    fn start_unit_fail(&self, owner: Option<&str>, unit: &str) -> Result<String, StartUnitError> {
        self.inner.start_unit_fail(owner, unit)
    }

    fn unit_snapshot(
        &self,
        owner: Option<&str>,
        unit: &str,
    ) -> Result<Option<UnitSnapshot>, String> {
        let snapshot = self.inner.unit_snapshot(owner, unit)?;
        let _ = self.snapshot_taken.send(());
        if let Some(release) = self.release.lock().expect("release channel").take() {
            let _ = release.recv_timeout(Duration::from_secs(5));
        }
        Ok(snapshot)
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

#[test]
fn configured_template_and_version_floor_gate_start_before_any_start_unit() {
    use std::os::unix::fs::PermissionsExt;

    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let directory = tempfile::tempdir().expect("tempdir");
    let fragment = directory.path().join("seatloom-session-anchor@.service");
    std::fs::write(&fragment, anchor_template()).expect("write template");
    std::fs::set_permissions(&fragment, std::fs::Permissions::from_mode(0o644))
        .expect("template mode");
    {
        let mut mock = data.lock().expect("mock data");
        let path = fragment.to_string_lossy().into_owned();
        mock.template_path = path.clone();
        mock.fragment_path = path;
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = deployment_config(uid);
    let config_path = std::path::Path::new("/etc/seatloom/deployment.json");
    let (record_dir, store) = record_store();
    let pre_record = before_start_record(UNIT, "seat0", uid);
    store.commit_and_read_back(&pre_record).expect("pre-start");
    let prerequisites = clean_start_prerequisites();
    let records_path = record_dir.path().join("managed-sessions");
    let baseline_inode = std::fs::metadata(records_path.join(format!("{UNIT}.record")))
        .expect("baseline record metadata")
        .ino();
    let boot_id = read_kernel_boot_id().expect("boot id");

    // The idle positive fixture has no explicit template Slice and carries
    // the template-exclusive slice that systemd derives for the instance.
    data.lock().expect("mock data").receive_check = Some(ReceiveCheck {
        parent: record_dir.path().to_path_buf(),
        records: records_path.clone(),
        uid,
        boot_id,
        expected: pre_record.clone(),
        baseline_inode,
    });
    data.lock()
        .expect("mock data")
        .start_replies
        .push_back(StartReply::Ok);
    let result = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    );
    let recorded = calls(&data);
    assert_eq!(
        recorded
            .iter()
            .filter(|call| call.starts_with("StartUnit("))
            .cloned()
            .collect::<Vec<_>>(),
        vec![format!("StartUnit({UNIT}, fail)")],
        "the idle positive fixture must issue exactly one StartUnit; result={result:?}"
    );
    let receive_error = data.lock().expect("mock data").receive_check_error.clone();
    assert!(
        receive_error.is_none(),
        "the StartUnit receive boundary must see this call's committed pre-record: {receive_error:?}"
    );
    assert_eq!(result.expect("positive fixture must start"), JOB_PATH);
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StopUnit(") && !call.starts_with("RestartUnit(")));
    data.lock().expect("mock data").calls.clear();

    // The deployment version floor is checked before any unit call can reach
    // StartUnit.
    data.lock().expect("mock data").version = "254.9".to_string();
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an unsupported systemd version must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(error
        .to_string()
        .contains("below the declared supported minimum"));
    data.lock().expect("mock data").version = "255.4".to_string();

    // An extra static-template constraint is refused before StartUnit.
    let mut extra_template = anchor_template();
    extra_template = extra_template.replace(
        "StopPropagatedFrom=seatloomd.service",
        "StopPropagatedFrom=seatloomd.service\nBindsTo=seatloomd.service",
    );
    std::fs::write(&fragment, extra_template).expect("write extra template");
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an extra template dependency must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(error.to_string().contains("BindsTo"));
    std::fs::write(&fragment, anchor_template()).expect("restore template");

    // An extra effective ordering dependency is refused before StartUnit.
    data.lock()
        .expect("mock data")
        .after
        .push("foo.service".to_string());
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an extra effective After dependency must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(
        error.to_string().contains("unexpected After=foo.service"),
        "unexpected error: {error}"
    );
    data.lock().expect("mock data").after.pop();

    // An extra effective-unit constraint is also refused before StartUnit.
    data.lock()
        .expect("mock data")
        .requisite
        .push("network.target".to_string());
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an extra effective dependency must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(
        error
            .to_string()
            .contains("exactly Requisite=seatloomd.service"),
        "unexpected error: {error}"
    );
    data.lock().expect("mock data").requisite.pop();

    // A reverse edge that would let another unit pull this instance is
    // refused before StartUnit.
    for (field, value) in [
        ("WantedBy", "graphical.target"),
        ("RequiredBy", "multi-user.target"),
        ("BoundBy", "other.service"),
        ("ConsistsOf", "other.service"),
        ("RequisiteOf", "other.service"),
        ("UpheldBy", "other.service"),
        ("TriggeredBy", "other.timer"),
        ("OnSuccessOf", "other.service"),
        ("OnFailureOf", "other.service"),
        ("ReloadPropagatedFrom", "other.service"),
    ] {
        {
            let mut mock = data.lock().expect("mock data");
            mock_edge_vec(&mut mock, field).push(value.to_string());
        }
        let error = start_anchor_unit(
            &client,
            &store,
            &config,
            config_path,
            "seat0",
            &prerequisites,
        )
        .expect_err("a reverse pull edge must be refused");
        assert!(calls(&data)
            .iter()
            .all(|call| !call.starts_with("StartUnit(")));
        assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
        assert!(
            error
                .to_string()
                .contains(&format!("must not be pulled by {field}")),
            "unexpected error: {error}"
        );
        {
            let mut mock = data.lock().expect("mock data");
            mock_edge_vec(&mut mock, field).clear();
        }
    }
    // A successful GetAll that omits OnSuccessOf must fail on the missing key
    // branch, not on a getter error or an implicit empty default.
    data.lock().expect("mock data").omit_on_success_of = true;
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("a missing OnSuccessOf property must not be treated as empty");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(
        error
            .to_string()
            .contains("missing required property OnSuccessOf"),
        "unexpected error: {error}"
    );
    assert!(!error.to_string().contains("is unavailable"), "{error}");
    data.lock().expect("mock data").omit_on_success_of = false;

    // An OnSuccessOf property of the wrong D-Bus type must fail on the type
    // conversion branch instead of being coerced to an empty list.
    data.lock().expect("mock data").wrong_type_on_success_of = true;
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("a mistyped OnSuccessOf property must not be treated as empty");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(
        error.to_string().contains("not a string array"),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains("OnSuccessOf"), "{error}");
    data.lock().expect("mock data").wrong_type_on_success_of = false;

    data.lock().expect("mock data").on_success_of_unavailable = true;
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an unavailable OnSuccessOf property must not be treated as empty");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(error.to_string().contains("OnSuccessOf"), "{error}");
    data.lock().expect("mock data").on_success_of_unavailable = false;

    // Changing the effective Slice and both matching edges to an undeclared
    // slice is refused before StartUnit even though the graph is consistent.
    {
        let mut mock = data.lock().expect("mock data");
        let replacement = "system-undeclared.slice".to_string();
        mock.slice = replacement.clone();
        for edge in &mut mock.after {
            if edge == TEMPLATE_SLICE {
                *edge = replacement.clone();
            }
        }
        for edge in &mut mock.requires {
            if edge == TEMPLATE_SLICE {
                *edge = replacement.clone();
            }
        }
    }
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an undeclared effective slice must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(
        error
            .to_string()
            .contains("does not match the verified template slice"),
        "unexpected error: {error}"
    );
    {
        let mut mock = data.lock().expect("mock data");
        mock.slice = TEMPLATE_SLICE.to_string();
        for edge in &mut mock.after {
            if edge == "system-undeclared.slice" {
                *edge = TEMPLATE_SLICE.to_string();
            }
        }
        for edge in &mut mock.requires {
            if edge == "system-undeclared.slice" {
                *edge = TEMPLATE_SLICE.to_string();
            }
        }
    }

    // Missing/empty authority properties are refused with zero StartUnit.
    data.lock().expect("mock data").slice.clear();
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an empty effective Slice must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(
        error.to_string().contains("empty Slice property"),
        "{error}"
    );
    data.lock().expect("mock data").slice = TEMPLATE_SLICE.to_string();
    data.lock().expect("mock data").slice_unavailable = true;
    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("an unavailable Slice property must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(error.to_string().contains("Slice"), "{error}");
    data.lock().expect("mock data").slice_unavailable = false;
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn journal_output_transport_drives_the_journald_ordering_edge() {
    use std::os::unix::fs::PermissionsExt;

    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let directory = tempfile::tempdir().expect("tempdir");
    let fragment = directory.path().join("seatloom-session-anchor@.service");
    std::fs::write(&fragment, anchor_template()).expect("write template");
    std::fs::set_permissions(&fragment, std::fs::Permissions::from_mode(0o644))
        .expect("template mode");
    {
        let mut mock = data.lock().expect("mock data");
        let path = fragment.to_string_lossy().into_owned();
        mock.template_path = path.clone();
        mock.fragment_path = path;
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = deployment_config(uid);
    let config_path = std::path::Path::new("/etc/seatloom/deployment.json");
    let (_record_dir, store) = record_store();
    let pre_record = before_start_record(UNIT, "seat0", uid);
    store.commit_and_read_back(&pre_record).expect("pre-start");
    let prerequisites = clean_start_prerequisites();
    let start = || {
        start_anchor_unit(
            &client,
            &store,
            &config,
            config_path,
            "seat0",
            &prerequisites,
        )
    };

    for (output, error) in [
        ("journal", "null"),
        ("null", "journal"),
        ("journal+console", "null"),
        ("null", "journal+console"),
        ("kmsg", "null"),
        ("null", "kmsg"),
        ("kmsg+console", "null"),
        ("null", "kmsg+console"),
    ] {
        {
            let mut mock = data.lock().expect("mock data");
            mock.standard_output = output.to_string();
            mock.standard_error = error.to_string();
            mock.calls.clear();
            mock.start_replies.push_back(StartReply::Ok);
        }
        let result = start();
        let recorded = calls(&data);
        assert_eq!(
            recorded
                .iter()
                .filter(|call| call.starts_with("StartUnit("))
                .cloned()
                .collect::<Vec<_>>(),
            vec![format!("StartUnit({UNIT}, fail)")],
            "journal output {output}/{error} must start once; result={result:?}"
        );
        assert_eq!(result.expect("journal output start"), JOB_PATH);
    }

    // Non-journal output without the journald edge starts once.
    {
        let mut mock = data.lock().expect("mock data");
        mock.standard_output = "null".to_string();
        mock.standard_error = "inherit".to_string();
        mock.after
            .retain(|value| value != "systemd-journald.socket");
        mock.calls.clear();
        mock.start_replies.push_back(StartReply::Ok);
    }
    let result = start();
    let recorded = calls(&data);
    assert_eq!(
        recorded
            .iter()
            .filter(|call| call.starts_with("StartUnit("))
            .cloned()
            .collect::<Vec<_>>(),
        vec![format!("StartUnit({UNIT}, fail)")],
        "non-journal output without the edge must start once; result={result:?}"
    );
    assert_eq!(result.expect("non-journal start"), JOB_PATH);

    // Non-journal output with a lingering journald edge is refused.
    data.lock()
        .expect("mock data")
        .after
        .push("systemd-journald.socket".to_string());
    data.lock().expect("mock data").calls.clear();
    let error = start().expect_err("non-journal output with journald edge must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(
        error
            .to_string()
            .contains("unexpected After=systemd-journald.socket"),
        "{error}"
    );

    // Journal output missing the required edge is refused.
    {
        let mut mock = data.lock().expect("mock data");
        mock.standard_output = "journal".to_string();
        mock.standard_error = "null".to_string();
        mock.after
            .retain(|value| value != "systemd-journald.socket");
        mock.calls.clear();
    }
    let error = start().expect_err("journal output missing edge must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(
        error
            .to_string()
            .contains("lacks After=systemd-journald.socket"),
        "{error}"
    );
    data.lock()
        .expect("mock data")
        .after
        .push("systemd-journald.socket".to_string());

    // Unknown/legacy output values are refused before StartUnit.
    for bad in ["journal-or-kmsg", "journal+foo", ""] {
        {
            let mut mock = data.lock().expect("mock data");
            mock.standard_output = bad.to_string();
            mock.standard_error = "null".to_string();
            mock.calls.clear();
        }
        let error = start().expect_err("invalid output value must be refused");
        assert!(calls(&data)
            .iter()
            .all(|call| !call.starts_with("StartUnit(")));
        assert!(error.to_string().contains("StandardOutput"), "{error}");
    }

    // Unavailable output property is refused.
    {
        let mut mock = data.lock().expect("mock data");
        mock.standard_output = "journal".to_string();
        mock.standard_error = "null".to_string();
        mock.standard_output_unavailable = true;
        mock.calls.clear();
    }
    let error = start().expect_err("unavailable output property must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(error.to_string().contains("StandardOutput"), "{error}");
    data.lock().expect("mock data").standard_output_unavailable = false;

    // Non-empty LogNamespace is refused even with ordinary journal output.
    {
        let mut mock = data.lock().expect("mock data");
        mock.log_namespace = "private".to_string();
        mock.calls.clear();
    }
    let error = start().expect_err("non-empty LogNamespace must be refused");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(error.to_string().contains("LogNamespace"), "{error}");
    data.lock().expect("mock data").log_namespace.clear();

    runtime.block_on(server.close()).expect("close server");
}

fn run_authority_after_slot_case(active_state: &str, sub_state: &str, job_id: u32, job_type: &str) {
    use std::os::unix::fs::PermissionsExt;

    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let directory = tempfile::tempdir().expect("tempdir");
    let fragment = directory.path().join("seatloom-session-anchor@.service");
    std::fs::write(&fragment, anchor_template()).expect("write template");
    std::fs::set_permissions(&fragment, std::fs::Permissions::from_mode(0o644))
        .expect("template mode");
    {
        let mut mock = data.lock().expect("mock data");
        let path = fragment.to_string_lossy().into_owned();
        mock.template_path = path.clone();
        mock.fragment_path = path;
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = deployment_config(uid);
    let config_path = std::path::Path::new("/etc/seatloom/deployment.json");
    let (_record_dir, store) = record_store();
    let pre_record = before_start_record(UNIT, "seat0", uid);
    store.commit_and_read_back(&pre_record).expect("pre-record");
    let prerequisites = clean_start_prerequisites();

    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    data.lock().expect("mock data").start_hook = Some(StartHook {
        reached: reached_tx,
        release: release_rx,
    });
    data.lock()
        .expect("mock data")
        .start_replies
        .push_back(StartReply::Ok);
    let helper_data = data.clone();
    let helper_active = active_state.to_string();
    let helper_sub = sub_state.to_string();
    let helper_type = job_type.to_string();
    let helper = std::thread::spawn(move || {
        reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("A reached StartUnit");
        {
            let mut mock = helper_data.lock().expect("mock data");
            mock.active_state = helper_active;
            mock.sub_state = helper_sub;
            mock.job_id = job_id;
            mock.job_type = helper_type;
        }
        release_tx.send(()).expect("release A reply");
    });

    let a = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect("A must start from the idle authority");
    assert_eq!(a, JOB_PATH);
    helper.join().expect("start hook helper");
    assert_eq!(
        store.read(UNIT).expect("read after A"),
        Some(pre_record.clone())
    );

    data.lock()
        .expect("mock data")
        .start_replies
        .push_back(StartReply::Ok);
    let b = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("B must be refused after A changed the authority to active/queued");
    assert!(matches!(b, StartUnitError::Refused(_)), "{b:?}");
    assert!(
        b.to_string()
            .contains("already has an active or queued instance"),
        "{b}"
    );
    assert!(!b.to_string().contains("startup slot busy"), "{b}");
    let starts = calls(&data)
        .into_iter()
        .filter(|call| call.starts_with("StartUnit("))
        .collect::<Vec<_>>();
    assert_eq!(
        starts,
        vec![format!("StartUnit({UNIT}, fail)")],
        "B must enter the free slot and be refused by authority, not send a second StartUnit"
    );
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn slot_authority_is_rechecked_after_entering_the_slot() {
    run_authority_after_slot_case("activating", "start-pre", 1, "start");
    run_authority_after_slot_case("active", "running", 0, "");
}

#[test]
fn stale_authority_snapshot_cannot_start_after_slot() {
    use std::os::unix::fs::PermissionsExt;

    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let directory = tempfile::tempdir().expect("tempdir");
    let fragment = directory.path().join("seatloom-session-anchor@.service");
    std::fs::write(&fragment, anchor_template()).expect("write template");
    std::fs::set_permissions(&fragment, std::fs::Permissions::from_mode(0o644))
        .expect("template mode");
    {
        let mut mock = data.lock().expect("mock data");
        let path = fragment.to_string_lossy().into_owned();
        mock.template_path = path.clone();
        mock.fragment_path = path;
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let address = bus.address.clone();
    let uid = nix::unistd::Uid::effective().as_raw();
    let config_path = std::path::PathBuf::from("/etc/seatloom/deployment.json");
    let (record_dir, store_a) = record_store();
    let pre_record = before_start_record(UNIT, "seat0", uid);
    store_a
        .commit_and_read_back(&pre_record)
        .expect("pre-record");
    let boot_id = read_kernel_boot_id().expect("boot id");
    let records_path = record_dir.path().join("managed-sessions");
    let store_b = TrustedStartupStore::open_verified(
        record_dir.path(),
        &records_path,
        uid,
        uid,
        uid,
        &boot_id,
    )
    .expect("second store");

    let (hook_reached_tx, hook_reached_rx) = std::sync::mpsc::channel();
    let (hook_release_tx, hook_release_rx) = std::sync::mpsc::channel();
    data.lock().expect("mock data").start_hook = Some(StartHook {
        reached: hook_reached_tx,
        release: hook_release_rx,
    });
    data.lock()
        .expect("mock data")
        .start_replies
        .push_back(StartReply::Ok);
    data.lock()
        .expect("mock data")
        .start_replies
        .push_back(StartReply::Ok);
    let hook_data = data.clone();
    let hook = std::thread::spawn(move || {
        hook_reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first StartUnit reached the hook");
        {
            let mut mock = hook_data.lock().expect("mock data");
            mock.active_state = "activating".to_string();
            mock.sub_state = "start-pre".to_string();
            mock.job_id = 1;
            mock.job_type = "start".to_string();
        }
        let _ = hook_release_tx.send(());
    });

    let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
    let (b_release_tx, b_release_rx) = std::sync::mpsc::channel();
    let b_address = address.clone();
    let b_config_path = config_path.clone();
    let b = std::thread::spawn(move || {
        let client = SystemdDbusClient::connect_address(&b_address, Duration::from_secs(2))
            .expect("B client");
        let manager = PausingManager {
            inner: client,
            snapshot_taken: snapshot_tx,
            release: Mutex::new(Some(b_release_rx)),
        };
        let config = deployment_config(uid);
        let prerequisites = clean_start_prerequisites();
        start_anchor_unit(
            &manager,
            &store_b,
            &config,
            &b_config_path,
            "seat0",
            &prerequisites,
        )
    });

    snapshot_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("B paused after taking its authority snapshot");
    let (a_result_tx, a_result_rx) = std::sync::mpsc::channel();
    let a_address = address.clone();
    let a_config_path = config_path.clone();
    let a = std::thread::spawn(move || {
        let client = SystemdDbusClient::connect_address(&a_address, Duration::from_secs(2))
            .expect("A client");
        let config = deployment_config(uid);
        let prerequisites = clean_start_prerequisites();
        let result = start_anchor_unit(
            &client,
            &store_a,
            &config,
            &a_config_path,
            "seat0",
            &prerequisites,
        );
        let _ = a_result_tx.send(result);
    });
    let _a_result = a_result_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("A finished attempting the slot");
    let _ = b_release_tx.send(());
    let b_result = b.join().expect("B thread");
    a.join().expect("A thread");
    hook.join().expect("hook thread");

    assert_eq!(b_result.expect("B must return the job receipt"), JOB_PATH);
    let starts = calls(&data)
        .into_iter()
        .filter(|call| call.starts_with("StartUnit("))
        .collect::<Vec<_>>();
    assert_eq!(
        starts,
        vec![format!("StartUnit({UNIT}, fail)")],
        "a stale authority snapshot taken before the slot must never start a second unit"
    );
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn start_anchor_unit_requires_record_settlement_and_stable_authority_before_start() {
    use std::os::unix::fs::PermissionsExt;

    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let directory = tempfile::tempdir().expect("tempdir");
    let fragment = directory.path().join("seatloom-session-anchor@.service");
    std::fs::write(&fragment, anchor_template()).expect("write template");
    std::fs::set_permissions(&fragment, std::fs::Permissions::from_mode(0o644))
        .expect("template mode");
    {
        let mut mock = data.lock().expect("mock data");
        let path = fragment.to_string_lossy().into_owned();
        mock.template_path = path.clone();
        mock.fragment_path = path;
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = deployment_config(uid);
    let config_path = std::path::Path::new("/etc/seatloom/deployment.json");
    let (_record_dir, store) = record_store();
    let prerequisites = clean_start_prerequisites();

    let error = start_anchor_unit(
        &client,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("a missing pre-start record must refuse the start");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(error.to_string().contains("missing pre-start record"));

    let pre_record = before_start_record(UNIT, "seat0", uid);
    store.commit_and_read_back(&pre_record).expect("pre-start");

    let mut unsettled = clean_start_prerequisites();
    unsettled
        .initial_state
        .as_mut()
        .expect("initial state")
        .device_shares_settled = false;
    let error = start_anchor_unit(&client, &store, &config, config_path, "seat0", &unsettled)
        .expect_err("unsettled old obligations must refuse the start");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(error
        .to_string()
        .contains("prior startup obligations are not settled"));

    let changing = ChangingAuthority {
        inner: client,
        owner_calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let error = start_anchor_unit(
        &changing,
        &store,
        &config,
        config_path,
        "seat0",
        &prerequisites,
    )
    .expect_err("a changed systemd authority must refuse the start");
    assert!(calls(&data)
        .iter()
        .all(|call| !call.starts_with("StartUnit(")));
    assert!(matches!(error, StartUnitError::Refused(_)), "{error:?}");
    assert!(error
        .to_string()
        .contains("systemd authority changed before StartUnit"));

    runtime.block_on(server.close()).expect("close server");
}

const TRUSTED_TEMPLATE_UNIT: &str = "seatloom-session-anchor@.service";
const TRUSTED_UNIT_INSTANCE: &str = "seatloom-session-anchor@seat\\x2da.service";

fn test_uid() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

fn record_store() -> (tempfile::TempDir, TrustedStartupStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
        .expect("parent mode");
    let records = dir.path().join("managed-sessions");
    std::fs::create_dir(&records).expect("records dir");
    std::fs::set_permissions(&records, std::fs::Permissions::from_mode(0o700))
        .expect("records mode");
    let boot_id = read_kernel_boot_id().expect("boot id");
    let uid = test_uid();
    let store = TrustedStartupStore::open_verified(dir.path(), &records, uid, uid, uid, &boot_id)
        .expect("verified store");
    (dir, store)
}

fn before_start_record(unit: &str, seat: &str, uid: u32) -> TrustedStartupRecord {
    TrustedStartupRecord {
        version: 1,
        boot_id: read_kernel_boot_id().expect("boot id"),
        stage: StartupStage::BeforeStartUnit,
        service_generation: 1,
        seat_probe_generation: 1,
        logical_seat_id: 1,
        system_seat: seat.to_string(),
        vt: None,
        expected_uid: uid,
        unit_instance: unit.to_string(),
        template_unit: TRUSTED_TEMPLATE_UNIT.to_string(),
        prior_unit_active: false,
        prior_job_pending: false,
        invocation_id: None,
        bootstrap_pid: None,
        bootstrap_start_time: None,
        anchor_pid: None,
        anchor_start_time: None,
        bus_id: None,
        logind_owner: None,
        bootstrap_invocation_verified: false,
        pam_allowed: false,
        session_id: None,
        session_path: None,
        session_user: None,
        session_seat: None,
        session_class: None,
        session_leader: None,
        session_scope: None,
        session_timestamp_monotonic: None,
        control_client_unique_name: None,
        control_bus_id: None,
        take_control_pending: false,
    }
}

fn started_record(unit: &str, seat: &str, uid: u32, pam_allowed: bool) -> TrustedStartupRecord {
    let mut record = before_start_record(unit, seat, uid);
    record.stage = StartupStage::Started;
    record.invocation_id = Some("inv-1".to_string());
    record.bootstrap_pid = Some(100);
    record.bootstrap_start_time = Some(1000);
    record.anchor_pid = Some(200);
    record.anchor_start_time = Some(2000);
    record.bus_id = Some("bus-1".to_string());
    record.logind_owner = Some(":1.42".to_string());
    record.bootstrap_invocation_verified = true;
    record.pam_allowed = pam_allowed;
    record
}

fn registered_record(unit: &str, seat: &str, uid: u32) -> TrustedStartupRecord {
    let mut record = started_record(unit, seat, uid, true);
    record.stage = StartupStage::Registered;
    record.session_id = Some("c1".to_string());
    record.session_path = Some("/org/freedesktop/login1/session/c1".to_string());
    record.session_user = Some(uid);
    record.session_seat = Some(seat.to_string());
    record.session_class = Some("greeter".to_string());
    record.session_leader = Some(200);
    record.session_scope = Some("session-c1.scope".to_string());
    record.session_timestamp_monotonic = Some(3000);
    record
}

fn control_pending_record(unit: &str, seat: &str, uid: u32) -> TrustedStartupRecord {
    let mut record = registered_record(unit, seat, uid);
    record.stage = StartupStage::ControlPending;
    record.take_control_pending = true;
    record.control_client_unique_name = Some(":1.100".to_string());
    record.control_bus_id = Some("bus-1".to_string());
    record
}

fn live_session(record: &TrustedStartupRecord, newly_created: bool) -> LiveSession {
    LiveSession {
        id: record
            .session_id
            .clone()
            .unwrap_or_else(|| "c1".to_string()),
        path: record
            .session_path
            .clone()
            .unwrap_or_else(|| "/org/freedesktop/login1/session/c1".to_string()),
        uid: record.expected_uid,
        seat: record.system_seat.clone(),
        class: "greeter".to_string(),
        leader: record.anchor_pid.unwrap_or(200),
        scope: record
            .session_scope
            .clone()
            .unwrap_or_else(|| "session-c1.scope".to_string()),
        timestamp_monotonic: record.session_timestamp_monotonic.unwrap_or(3000),
        newly_created_by_anchor: newly_created,
    }
}

fn live_unit_for(record: &TrustedStartupRecord) -> LiveUnitInstance {
    LiveUnitInstance {
        unit: record.unit_instance.clone(),
        invocation_id: record.invocation_id.clone(),
        main_pid: record.bootstrap_pid,
        main_pid_start_time: record.bootstrap_start_time,
        active: true,
        job_pending: false,
    }
}

fn live_process(pid: u32, start_time: u64) -> LiveProcess {
    LiveProcess {
        pid,
        start_time,
        pidfd_alive: true,
        pidfd_points_to_pid: true,
    }
}

fn clean_evidence() -> ReconcileEvidence {
    ReconcileEvidence {
        manager_authority_matches: true,
        logind_authority_matches: true,
        logind_readable: true,
        live_units: Vec::new(),
        start_job_quiescent: true,
        live_bootstrap: None,
        live_anchor: None,
        old_session: SessionLookup::Missing,
        reverse_lookup_session: None,
        pam_handle_live: false,
        control_client_disconnected: Some(true),
        device_shares_settled: true,
        copies_settled: true,
        scanout: ScanoutSettlement::Stopped,
        rescue: None,
    }
}

fn clean_initial_state() -> InitialStateEvidence {
    InitialStateEvidence {
        live_units: Vec::new(),
        start_job_quiescent: true,
        old_session: SessionLookup::Missing,
        control_request_absent: Some(true),
        device_shares_settled: true,
        copies_settled: true,
        scanout: ScanoutSettlement::Stopped,
        rescue: None,
    }
}

fn clean_start_prerequisites() -> StartPrerequisites {
    StartPrerequisites {
        reconciliation: ReconciliationReport::default(),
        initial_state: Some(clean_initial_state()),
    }
}

fn live_evidence(record: &TrustedStartupRecord) -> ReconcileEvidence {
    let mut evidence = clean_evidence();
    evidence.live_units = vec![live_unit_for(record)];
    evidence.start_job_quiescent = false;
    evidence.live_bootstrap = record
        .bootstrap_pid
        .zip(record.bootstrap_start_time)
        .map(|(pid, start)| live_process(pid, start));
    evidence.live_anchor = record
        .anchor_pid
        .zip(record.anchor_start_time)
        .map(|(pid, start)| live_process(pid, start));
    evidence.old_session = SessionLookup::Present(live_session(record, false));
    evidence
}

#[test]
fn trusted_record_store_commits_atomically_and_deletes_only_on_deletion() {
    let (dir, store) = record_store();
    let uid = test_uid();
    let record = before_start_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
    let stored = store.commit_and_read_back(&record).expect("commit");
    assert_eq!(stored, record);
    assert_eq!(store.directory(), dir.path().join("managed-sessions"));
    let listing = store.list().expect("list");
    assert_eq!(listing.finals.len(), 1);
    assert!(listing.finals[0].outcome.is_ok());
    assert!(listing.temporaries.is_empty());

    let mut second = record.clone();
    second.seat_probe_generation = 2;
    assert_eq!(
        store.commit_and_read_back(&second).expect("replace"),
        second
    );
    let listing = store.list().expect("list");
    assert_eq!(listing.finals.len(), 1);
    assert!(listing.temporaries.is_empty());
    assert!(store.delete(TRUSTED_UNIT_INSTANCE).expect("delete"));
    assert!(store
        .read(TRUSTED_UNIT_INSTANCE)
        .expect("read after delete")
        .is_none());
    assert!(!store.delete(TRUSTED_UNIT_INSTANCE).expect("second delete"));

    let final_path = store
        .directory()
        .join(format!("{TRUSTED_UNIT_INSTANCE}.record"));
    assert!(!final_path.exists());
    let mut wrong_version = second.clone();
    wrong_version.version = 2;
    assert!(store.commit(&wrong_version).is_err());
    let mut wrong_boot = second.clone();
    wrong_boot.boot_id = "another-boot".to_string();
    assert!(store.commit(&wrong_boot).is_err());
    store.commit_and_read_back(&second).expect("restore");
    let metadata = std::fs::metadata(&final_path).expect("final metadata");
    assert_eq!(metadata.uid(), uid);
    assert_eq!(metadata.mode() & 0o777, 0o600);
    std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o644))
        .expect("mode drift");
    assert!(store.read(TRUSTED_UNIT_INSTANCE).is_err());
    std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o600))
        .expect("restore mode");

    // Crash-left temporaries are removed only after the directory verifies;
    // final records survive cleanup.
    let temp = store.directory().join(".tmp-crash-1");
    std::fs::write(&temp, b"partial").expect("temp");
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600)).expect("temp mode");
    assert_eq!(
        store.cleanup_temporaries().expect("cleanup"),
        vec![".tmp-crash-1".to_string()]
    );
    assert!(!temp.exists());
    assert_eq!(
        store.read(TRUSTED_UNIT_INSTANCE).expect("read"),
        Some(second)
    );
}

#[test]
fn reconciliation_classifies_exited_released_and_quarantine() {
    let uid = test_uid();
    let pre = before_start_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
    let decision = reconcile_startup_record(&pre, &clean_evidence());
    assert_eq!(decision.outcome, ReconcileOutcome::Exited);
    assert!(decision.delete_record && !decision.may_signal_bootstrap);

    let mut active = clean_evidence();
    active.live_units = vec![live_unit_for(&pre)];
    assert_eq!(
        reconcile_startup_record(&pre, &active).outcome,
        ReconcileOutcome::Quarantine
    );

    let mut unknown_session = clean_evidence();
    unknown_session.old_session = SessionLookup::Unknown;
    assert_eq!(
        reconcile_startup_record(&pre, &unknown_session).outcome,
        ReconcileOutcome::Exited
    );
    let started_before_pam = started_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid, false);
    assert_eq!(
        reconcile_startup_record(&started_before_pam, &unknown_session).outcome,
        ReconcileOutcome::Quarantine
    );
    assert_eq!(
        reconcile_startup_record(&started_before_pam, &clean_evidence()).outcome,
        ReconcileOutcome::Exited
    );

    let mut unsettled = clean_evidence();
    unsettled.device_shares_settled = false;
    assert_eq!(
        reconcile_startup_record(&pre, &unsettled).outcome,
        ReconcileOutcome::Exited
    );
    let control_pending = control_pending_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
    assert_eq!(
        reconcile_startup_record(&control_pending, &unsettled).outcome,
        ReconcileOutcome::Quarantine
    );

    let registered = registered_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
    let decision = reconcile_startup_record(&registered, &clean_evidence());
    assert_eq!(decision.outcome, ReconcileOutcome::Released);
    assert!(decision.delete_record);

    let mut session_present = clean_evidence();
    session_present.old_session = SessionLookup::Present(live_session(&registered, false));
    let decision = reconcile_startup_record(&registered, &session_present);
    assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
    assert!(decision.retain_record);

    let created = started_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid, true);
    let mut created_live = live_evidence(&created);
    created_live.reverse_lookup_session = Some(live_session(&created, true));
    created_live.pam_handle_live = true;
    created_live.old_session = SessionLookup::Unknown;
    let decision = reconcile_startup_record(&created, &created_live);
    assert_eq!(decision.may_close_session.as_deref(), Some("c1"));
    assert_eq!(decision.outcome, ReconcileOutcome::Quarantine);
    assert!(!decision.delete_record);
}

#[test]
fn unknown_start_unit_branches_follow_the_reconciliation_table() {
    let uid = test_uid();
    let pre = before_start_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
    let evidence = |old_session: SessionLookup| UnknownStartEvidence {
        old_session,
        live_anchor: None,
        anchor_liveness_readable: true,
        control_client_disconnected: Some(true),
        device_shares_settled: true,
        copies_settled: true,
        scanout: ScanoutSettlement::Stopped,
        rescue: None,
    };
    let mut live = LiveUnitInstance {
        unit: TRUSTED_UNIT_INSTANCE.to_string(),
        invocation_id: Some("inv-7".to_string()),
        main_pid: Some(700),
        main_pid_start_time: Some(7000),
        active: true,
        job_pending: false,
    };
    assert_eq!(
        classify_unknown_start_unit(
            &pre,
            std::slice::from_ref(&live),
            false,
            Some(true),
            &evidence(SessionLookup::Missing),
        ),
        StartUnitUnknownOutcome::ContinueWithInstance {
            invocation_id: "inv-7".to_string(),
            bootstrap_pid: 700,
            bootstrap_start_time: 7000,
        }
    );
    let mut waiting_child = evidence(SessionLookup::Missing);
    waiting_child.live_anchor = Some(live_process(900, 9000));
    assert_eq!(
        classify_unknown_start_unit(
            &pre,
            std::slice::from_ref(&live),
            false,
            Some(true),
            &waiting_child,
        ),
        StartUnitUnknownOutcome::ContinueWithInstance {
            invocation_id: "inv-7".to_string(),
            bootstrap_pid: 700,
            bootstrap_start_time: 7000,
        }
    );
    let mut unreadable_live = evidence(SessionLookup::Missing);
    unreadable_live.anchor_liveness_readable = false;
    assert_eq!(
        classify_unknown_start_unit(
            &pre,
            std::slice::from_ref(&live),
            false,
            Some(true),
            &unreadable_live,
        ),
        StartUnitUnknownOutcome::ContinueWithInstance {
            invocation_id: "inv-7".to_string(),
            bootstrap_pid: 700,
            bootstrap_start_time: 7000,
        }
    );
    assert_eq!(
        classify_unknown_start_unit(
            &pre,
            &[live.clone(), live.clone()],
            false,
            Some(true),
            &evidence(SessionLookup::Missing),
        ),
        StartUnitUnknownOutcome::Quarantine
    );
    for pidfd_match in [Some(false), None] {
        assert_eq!(
            classify_unknown_start_unit(
                &pre,
                std::slice::from_ref(&live),
                false,
                pidfd_match,
                &evidence(SessionLookup::Missing),
            ),
            StartUnitUnknownOutcome::Quarantine
        );
    }
    let mut mismatched_anchor = evidence(SessionLookup::Missing);
    mismatched_anchor.live_anchor = Some(live_process(900, 9000));
    assert_eq!(
        classify_unknown_start_unit(
            &pre,
            std::slice::from_ref(&live),
            false,
            Some(false),
            &mismatched_anchor,
        ),
        StartUnitUnknownOutcome::Quarantine
    );
    assert_eq!(
        classify_unknown_start_unit(&pre, &[], false, None, &evidence(SessionLookup::Missing)),
        StartUnitUnknownOutcome::Quarantine
    );
    assert_eq!(
        classify_unknown_start_unit(&pre, &[], true, None, &evidence(SessionLookup::Unknown)),
        StartUnitUnknownOutcome::Exited
    );
    assert_eq!(
        classify_unknown_start_unit(&pre, &[], true, None, &evidence(SessionLookup::Missing)),
        StartUnitUnknownOutcome::Exited
    );
    let mut live_anchor = evidence(SessionLookup::Missing);
    live_anchor.live_anchor = Some(live_process(700, 7000));
    assert_eq!(
        classify_unknown_start_unit(&pre, &[], true, None, &live_anchor),
        StartUnitUnknownOutcome::Quarantine
    );
    let mut unreadable = evidence(SessionLookup::Missing);
    unreadable.anchor_liveness_readable = false;
    assert_eq!(
        classify_unknown_start_unit(&pre, &[], true, None, &unreadable),
        StartUnitUnknownOutcome::Quarantine
    );
    let started = started_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid, false);
    assert_eq!(
        classify_unknown_start_unit(&started, &[], true, None, &evidence(SessionLookup::Missing)),
        StartUnitUnknownOutcome::Quarantine
    );
    live.active = false;
}

#[test]
fn live_original_session_is_released_only_after_proven_handle_close() {
    let (dir, store) = record_store();
    let uid = test_uid();
    let record = registered_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
    store.commit_and_read_back(&record).expect("commit");
    let configured = vec![(TRUSTED_UNIT_INSTANCE.to_string(), "seat-a".to_string())];
    let closed = Arc::new(AtomicBool::new(false));
    let close_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let evidence_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let evidence_closed = closed.clone();
    let evidence_reads_counter = evidence_reads.clone();
    let final_record_path = dir
        .path()
        .join("managed-sessions")
        .join(format!("{TRUSTED_UNIT_INSTANCE}.record"));
    let evidence_for = move |evidence_record: &TrustedStartupRecord| {
        evidence_reads_counter.fetch_add(1, Ordering::SeqCst);
        let mut evidence = clean_evidence();
        if !evidence_closed.load(Ordering::SeqCst) {
            evidence.old_session = SessionLookup::Present(live_session(evidence_record, false));
            evidence.pam_handle_live = true;
            evidence.live_anchor = evidence_record
                .anchor_pid
                .zip(evidence_record.anchor_start_time)
                .map(|(pid, start)| live_process(pid, start));
        } else {
            assert!(
                final_record_path.exists(),
                "record must survive until the post-close authority readback"
            );
        }
        evidence
    };
    let closer_calls = close_calls.clone();
    let closer_closed = closed.clone();
    let boot_id = read_kernel_boot_id().expect("boot id");
    let close_readback = TrustedStartupStore::open_verified(
        dir.path(),
        &dir.path().join("managed-sessions"),
        uid,
        uid,
        uid,
        &boot_id,
    )
    .expect("readback store");
    let report = reconcile_trusted_records_with_session_closer(
        &store,
        &configured,
        &mut { evidence_for },
        &mut |closing_record, session_id| {
            closer_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(closing_record, &record);
            assert_eq!(session_id, "c1");
            assert!(close_readback
                .read(TRUSTED_UNIT_INSTANCE)
                .expect("read before close")
                .is_some());
            closer_closed.store(true, Ordering::SeqCst);
            true
        },
    )
    .expect("reconcile with closer");
    assert_eq!(close_calls.load(Ordering::SeqCst), 1);
    assert_eq!(evidence_reads.load(Ordering::SeqCst), 2);
    assert_eq!(
        report.deleted_records,
        vec![TRUSTED_UNIT_INSTANCE.to_string()]
    );
    assert!(report.quarantined_seats.is_empty());
    assert!(store.read(TRUSTED_UNIT_INSTANCE).expect("read").is_none());
}

#[test]
fn stale_anchor_identity_never_closes_or_deletes_original_session() {
    let run_case = |live_anchor: Option<LiveProcess>| {
        let (_dir, store) = record_store();
        let uid = test_uid();
        let record = registered_record(TRUSTED_UNIT_INSTANCE, "seat-a", uid);
        store.commit_and_read_back(&record).expect("commit");
        let configured = vec![(TRUSTED_UNIT_INSTANCE.to_string(), "seat-a".to_string())];
        let close_called = Arc::new(AtomicBool::new(false));
        let close_flag = close_called.clone();
        let report = reconcile_trusted_records_with_session_closer(
            &store,
            &configured,
            &mut |evidence_record| {
                let mut evidence = clean_evidence();
                evidence.old_session = SessionLookup::Present(live_session(evidence_record, false));
                evidence.pam_handle_live = true;
                evidence.live_anchor = live_anchor.clone();
                evidence
            },
            &mut |_record, _session_id| {
                close_flag.store(true, Ordering::SeqCst);
                true
            },
        )
        .expect("reconcile with stale anchor");
        assert!(!close_called.load(Ordering::SeqCst));
        assert!(report.deleted_records.is_empty());
        assert!(report.quarantined_seats.contains("seat-a"));
        assert_eq!(
            report.retained_records,
            vec![TRUSTED_UNIT_INSTANCE.to_string()]
        );
        assert!(store.read(TRUSTED_UNIT_INSTANCE).expect("read").is_some());
    };

    run_case(None);
    run_case(Some(live_process(201, 2000)));
    run_case(Some(live_process(200, 2001)));
    run_case(Some(LiveProcess {
        pid: 200,
        start_time: 2000,
        pidfd_alive: false,
        pidfd_points_to_pid: true,
    }));
}

#[test]
fn no_record_initial_state_requires_clean_obligations_and_rescue_proof() {
    let evidence = InitialStateEvidence {
        live_units: Vec::new(),
        start_job_quiescent: true,
        old_session: SessionLookup::Missing,
        control_request_absent: Some(true),
        device_shares_settled: true,
        copies_settled: true,
        scanout: ScanoutSettlement::Stopped,
        rescue: None,
    };
    assert!(no_record_initial_state_proven(&evidence));
    let mut unproven = evidence.clone();
    unproven.control_request_absent = None;
    assert!(!no_record_initial_state_proven(&unproven));
    let mut rescued = evidence.clone();
    rescued.control_request_absent = None;
    rescued.device_shares_settled = false;
    rescued.copies_settled = false;
    rescued.scanout = ScanoutSettlement::Unproven;
    rescued.rescue = Some(seatloomd::rescue::EmptyInitialStateProof {
        version: 3,
        nonce: "0123456789abcdef0123456789abcdef".to_string(),
        boot_id: "boot-1".to_string(),
        unit_instance: TRUSTED_UNIT_INSTANCE.to_string(),
        template_unit: "seatloom-session-anchor@.service".to_string(),
        logical_seat: "seat-a".to_string(),
        system_seat: "seat-a".to_string(),
        service_uid: test_uid(),
        config_generation: "gen-1".to_string(),
        card: std::path::PathBuf::from("/dev/dri/card0"),
        card_rdev: 1,
        systemd_owner: ":1.10".to_string(),
        logind_owner: ":1.5".to_string(),
        logind_bus_id: "bus-1".to_string(),
        control_request_absent: true,
        device_shares_settled: true,
        copies_settled: true,
        scanout_stopped: true,
        readback: "rescue readback".to_string(),
    });
    assert!(no_record_initial_state_proven(&rescued));
    rescued.old_session = SessionLookup::Unknown;
    assert!(!no_record_initial_state_proven(&rescued));
    let registered = registered_record(TRUSTED_UNIT_INSTANCE, "seat-a", test_uid());
    let rescue = RescueConfirmation {
        boot_id: registered.boot_id.clone(),
        unit_instance: registered.unit_instance.clone(),
        invocation_id: registered.invocation_id.clone(),
        service_generation: registered.service_generation,
        seat_probe_generation: registered.seat_probe_generation,
        outcome: ScanoutSettlement::SafeReplacement,
        readback: "safe frame verified".to_string(),
    };
    assert!(rescue.matches(&registered));
    let mut mismatched = rescue;
    mismatched.service_generation += 1;
    assert!(!mismatched.matches(&registered));
}

#[test]
fn logind_client_reads_systemd_manager_version_from_current_authority() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    data.lock().expect("mock data").version = "262.2-1-arch".to_string();
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = LogindClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("logind test connection");
    let version = client.systemd_manager_version().expect("systemd version");
    assert_eq!(version, 262);
    let config = deployment_config(nix::unistd::Uid::effective().as_raw());
    ensure_systemd_version(&config, version).expect("supported systemd");
    ensure_logind_version(&config, version).expect("supported logind");
    assert!(ensure_systemd_version(&config, 254).is_err());
    assert!(ensure_logind_version(&config, 254).is_err());
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn client_reads_manager_owner_unit_properties_and_jobs() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");

    assert_eq!(client.systemd_version(None).expect("version"), 255);
    let snapshot = client
        .unit_snapshot(None, UNIT)
        .expect("unit snapshot")
        .expect("loaded unit");
    assert_eq!(snapshot.unit, UNIT);
    assert_eq!(snapshot.load_state, "loaded");
    assert_eq!(snapshot.active_state, "active");
    assert_eq!(snapshot.sub_state, "running");
    assert_eq!(snapshot.invocation_id.as_deref(), Some(INVOCATION_ID));
    assert_eq!(
        snapshot.fragment_path.as_deref(),
        Some("/etc/systemd/system/seatloom-session-anchor@.service")
    );
    assert!(snapshot.drop_in_paths.is_empty());
    let services = snapshot.services.as_ref().expect("service properties");
    assert_eq!(services.user, "seatloom");
    assert_eq!(services.group, "seatloom");
    assert!(!services.dynamic_user);
    assert_eq!(services.restart, "no");
    assert_eq!(services.kill_mode, "control-group");
    assert_eq!(services.collect_mode, "inactive-or-failed");
    assert_eq!(services.slice, TEMPLATE_SLICE);
    assert_eq!(services.standard_output, OutputTarget::Journal);
    assert_eq!(services.standard_error, OutputTarget::Other);
    assert!(services.log_namespace.is_empty());
    let dependencies = snapshot
        .dependencies
        .as_ref()
        .expect("dependency properties");
    assert!(dependencies.default_dependencies);
    assert_eq!(dependencies.requisite, vec!["seatloomd.service"]);
    assert_eq!(
        dependencies.after,
        vec![
            "seatloomd.service",
            TEMPLATE_SLICE,
            "sysinit.target",
            "basic.target",
            "systemd-journald.socket"
        ]
    );
    assert_eq!(
        dependencies.requires,
        vec![TEMPLATE_SLICE, "sysinit.target"]
    );
    assert_eq!(dependencies.stop_propagated_from, vec!["seatloomd.service"]);
    assert!(dependencies.binds_to.is_empty());
    assert!(dependencies.part_of.is_empty());
    assert!(dependencies.wants.is_empty());
    assert!(dependencies.wanted_by.is_empty());
    assert!(dependencies.required_by.is_empty());
    assert!(dependencies.bound_by.is_empty());
    assert!(dependencies.consists_of.is_empty());
    assert!(dependencies.requisite_of.is_empty());
    assert!(dependencies.upheld_by.is_empty());
    assert!(dependencies.triggered_by.is_empty());
    assert!(dependencies.on_success_of.is_empty());
    assert!(dependencies.on_failure_of.is_empty());
    assert!(dependencies.reload_propagated_from.is_empty());
    validate_effective_unit(
        &snapshot,
        UNIT,
        "seatloom-session-anchor@%i.service",
        "/etc/systemd/system/seatloom-session-anchor@.service",
        TEMPLATE_SLICE,
        std::path::Path::new("/usr/local/bin/seatloomd"),
        std::path::Path::new("/etc/seatloom/deployment.json"),
        "seatloom",
    )
    .expect("packaged template resolves the effective unit");
    assert_eq!(snapshot.main_pid, Some(std::process::id()));
    assert_eq!(
        snapshot.main_pid_start_time,
        seatloomd::proc::process_start_time(std::process::id())
    );
    assert_eq!(snapshot.job_id, Some(7));
    assert_eq!(snapshot.job_type.as_deref(), Some("start"));
    assert_eq!(
        snapshot.job_path.as_deref(),
        Some("/org/freedesktop/systemd1/job/7")
    );
    assert!(client
        .unit_snapshot(None, MISSING_UNIT)
        .expect("missing unit query")
        .is_none());

    let listed = client.list_units(None).expect("listed units");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].unit, UNIT);
    assert_eq!(listed[0].invocation_id, None);
    assert_eq!(listed[0].main_pid, None);
    assert_eq!(listed[0].job_id, Some(7));
    assert_eq!(listed[1].unit, "other.service");
    assert_eq!(listed[1].job_id, None);
    assert_eq!(listed[1].job_type, None);
    assert_eq!(listed[1].job_path, None);

    let recorded = calls(&data);
    let load = recorded
        .iter()
        .position(|call| call == &format!("LoadUnit({UNIT})"))
        .expect("LoadUnit");
    let list = recorded
        .iter()
        .position(|call| call == "ListUnits()")
        .expect("ListUnits");
    assert!(load < list, "{recorded:?}");
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn template_installation_reads_the_same_fragment_and_refuses_symlinks() {
    use seatloomd::anchor::validate_installed_template;

    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let directory = tempfile::tempdir().expect("tempdir");
    let fragment = directory.path().join("seatloom-session-anchor@.service");
    let packaged = anchor_template();
    std::fs::write(&fragment, &packaged).expect("write fragment");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fragment, std::fs::Permissions::from_mode(0o644))
        .expect("fragment mode");
    data.lock().expect("mock data").template_path = fragment.to_string_lossy().into_owned();
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");

    let installed = client
        .template_installation(None, "seatloom-session-anchor@.service")
        .expect("template installation")
        .expect("installed template");
    assert_eq!(installed.path, fragment.to_string_lossy());
    assert_eq!(installed.unit_file_state, "static");
    assert_eq!(installed.fragment_text, packaged);
    assert_eq!(installed.fragment_mode, 0o644);
    validate_installed_template(
        &installed,
        installed.fragment_owner,
        "seatloom",
        std::path::Path::new("/usr/local/bin/seatloomd"),
        std::path::Path::new("/etc/seatloom/deployment.json"),
    )
    .expect("packaged template validates");
    assert!(
        client
            .template_installation(None, "other@.service")
            .expect("missing template query")
            .is_none(),
        "a missing template state must be reported as absent"
    );

    let decoy = directory.path().join("decoy.service");
    std::fs::write(&decoy, "[Unit]\n").expect("decoy");
    std::fs::remove_file(&fragment).expect("remove fragment");
    std::os::unix::fs::symlink(&decoy, &fragment).expect("symlink fragment");
    let error = client
        .template_installation(None, "seatloom-session-anchor@.service")
        .expect_err("a symlink fragment must never be followed");
    assert!(error.contains("template fragment"), "{error}");

    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn start_unit_requests_fail_mode_and_classifies_replies() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    {
        let mut mock = data.lock().expect("mock data");
        mock.start_replies.push_back(StartReply::Ok);
        mock.start_replies
            .push_back(StartReply::Rejected("Unit already active".to_string()));
        mock.start_replies
            .push_back(StartReply::Timeout("operation timed out".to_string()));
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");

    assert_eq!(
        client.start_unit_fail(None, UNIT).expect("started"),
        JOB_PATH
    );
    match client.start_unit_fail(None, UNIT) {
        Err(StartUnitError::Rejected(reason)) => {
            assert!(reason.contains("Unit already active"), "{reason}");
        }
        other => panic!("expected a rejected StartUnit, got {other:?}"),
    }
    match client.start_unit_fail(None, UNIT) {
        Err(StartUnitError::Unknown(reason)) => {
            assert!(reason.contains("Timeout"), "{reason}");
        }
        other => panic!("expected an unknown StartUnit receipt, got {other:?}"),
    }

    let recorded = calls(&data);
    let starts: Vec<_> = recorded
        .iter()
        .filter(|call| call.starts_with("StartUnit("))
        .collect();
    assert_eq!(
        starts,
        vec![
            &format!("StartUnit({UNIT}, fail)"),
            &format!("StartUnit({UNIT}, fail)"),
            &format!("StartUnit({UNIT}, fail)"),
        ],
        "{recorded:?}"
    );
    assert!(!recorded
        .iter()
        .any(|call| call.starts_with("StopUnit(") || call.starts_with("RestartUnit(")));
    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn client_rejects_wrong_property_types_missing_state_and_readback_failures() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");

    let wrong = client
        .unit_snapshot(None, WRONG_INVOCATION_UNIT)
        .expect_err("a string InvocationID must not satisfy the ay ABI");
    assert!(wrong.contains("InvocationID"), "{wrong}");

    let missing = client
        .unit_snapshot(None, MISSING_STATE_UNIT)
        .expect_err("missing LoadState must be refused, not defaulted");
    assert!(missing.contains("LoadState"), "{missing}");

    let load_failure = client
        .unit_snapshot(None, FAIL_LOAD_UNIT)
        .expect_err("LoadUnit failure must be an error");
    assert!(load_failure.contains("readback failed"), "{load_failure}");

    data.lock().expect("mock data").list_units_error = true;
    let list_failure = client
        .unit_snapshot(None, UNIT)
        .expect_err("ListUnits readback failure must be an error");
    assert!(list_failure.contains("ListUnits"), "{list_failure}");
    data.lock().expect("mock data").list_units_error = false;

    // systemd omits inactive template instances from ListUnits even though
    // LoadUnit and the unit properties prove exactly LoadState=loaded,
    // ActiveState=inactive, SubState=dead and no job.
    data.lock().expect("mock data").list_units_omit_unit = true;
    data.lock().expect("mock data").active_state = "inactive".to_string();
    data.lock().expect("mock data").sub_state = "dead".to_string();
    data.lock().expect("mock data").invocation_id = [0u8; 16];
    data.lock().expect("mock data").main_pid = 0;
    data.lock().expect("mock data").job_id = 0;
    data.lock().expect("mock data").job_type = String::new();
    data.lock().expect("mock data").job_path = "/".to_string();
    let inactive = client
        .unit_snapshot(None, UNIT)
        .expect("omitted inactive instance is still a loadable snapshot")
        .expect("loaded inactive template instance");
    assert_eq!(inactive.load_state, "loaded");
    assert_eq!(inactive.active_state, "inactive");
    assert_eq!(inactive.sub_state, "dead");
    assert!(inactive.job_id.is_none());
    assert!(inactive.job_type.is_none());
    data.lock().expect("mock data").list_units_omit_unit = false;
    data.lock().expect("mock data").active_state = "active".to_string();
    data.lock().expect("mock data").sub_state = "running".to_string();
    data.lock().expect("mock data").invocation_id = INVOCATION_BYTES;
    data.lock().expect("mock data").main_pid = std::process::id();
    data.lock().expect("mock data").job_id = 7;
    data.lock().expect("mock data").job_type = "start".to_string();
    data.lock().expect("mock data").job_path = "/org/freedesktop/systemd1/job/7".to_string();

    let snapshot = client
        .unit_snapshot(None, UNIT)
        .expect("snapshot")
        .expect("loaded");
    let mut conflicting = snapshot.clone();
    conflicting.fragment_path = Some("/etc/systemd/system/other.service".to_string());
    assert!(
        validate_effective_unit(
            &conflicting,
            UNIT,
            "seatloom-session-anchor@%i.service",
            "/etc/systemd/system/seatloom-session-anchor@.service",
            TEMPLATE_SLICE,
            std::path::Path::new("/usr/local/bin/seatloomd"),
            std::path::Path::new("/etc/seatloom/deployment.json"),
            "seatloom",
        )
        .is_err(),
        "a different effective unit file must be refused"
    );
    let mut drop_in = snapshot.clone();
    drop_in.drop_in_paths =
        vec!["/etc/systemd/system/seatloom-session-anchor@.service.d/override.conf".to_string()];
    assert!(
        validate_effective_unit(
            &drop_in,
            UNIT,
            "seatloom-session-anchor@%i.service",
            "/etc/systemd/system/seatloom-session-anchor@.service",
            TEMPLATE_SLICE,
            std::path::Path::new("/usr/local/bin/seatloomd"),
            std::path::Path::new("/etc/seatloom/deployment.json"),
            "seatloom",
        )
        .is_err(),
        "a conflicting drop-in must be refused"
    );

    let effective = snapshot;
    let mut replaced_executable = effective.clone();
    replaced_executable.exec_start.as_mut().expect("exec start")[0].path =
        "/usr/bin/true".to_string();
    assert!(
        validate_effective_unit(
            &replaced_executable,
            UNIT,
            "seatloom-session-anchor@%i.service",
            "/etc/systemd/system/seatloom-session-anchor@.service",
            TEMPLATE_SLICE,
            std::path::Path::new("/usr/local/bin/seatloomd"),
            std::path::Path::new("/etc/seatloom/deployment.json"),
            "seatloom",
        )
        .is_err(),
        "a replaced effective executable must be refused"
    );
    let mut replaced_config = effective.clone();
    replaced_config.exec_start.as_mut().expect("exec start")[0].argv[3] =
        "/etc/seatloom/other.json".to_string();
    assert!(
        validate_effective_unit(
            &replaced_config,
            UNIT,
            "seatloom-session-anchor@%i.service",
            "/etc/systemd/system/seatloom-session-anchor@.service",
            TEMPLATE_SLICE,
            std::path::Path::new("/usr/local/bin/seatloomd"),
            std::path::Path::new("/etc/seatloom/deployment.json"),
            "seatloom",
        )
        .is_err(),
        "a replaced deployment configuration argument must be refused"
    );
    let mut replaced_instance = effective.clone();
    replaced_instance.exec_start.as_mut().expect("exec start")[0].argv[5] =
        "seatloom-session-anchor@seat1".to_string();
    assert!(
        validate_effective_unit(
            &replaced_instance,
            UNIT,
            "seatloom-session-anchor@%i.service",
            "/etc/systemd/system/seatloom-session-anchor@.service",
            TEMPLATE_SLICE,
            std::path::Path::new("/usr/local/bin/seatloomd"),
            std::path::Path::new("/etc/seatloom/deployment.json"),
            "seatloom",
        )
        .is_err(),
        "an ExecStart instance for another Seat must be refused"
    );
    for (mutate, expected) in [
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").user = "root".to_string();
            }) as Box<dyn Fn(&mut UnitSnapshot)>,
            "runs as root/seatloom",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").dynamic_user = true;
            }),
            "DynamicUser",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .services
                    .as_mut()
                    .expect("services")
                    .supplementary_groups = vec!["video".to_string()];
            }),
            "supplementary groups",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").restart = "always".to_string();
            }),
            "Restart",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").kill_mode = "mixed".to_string();
            }),
            "KillMode",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").collect_mode = "inactive".to_string();
            }),
            "CollectMode",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .services
                    .as_mut()
                    .expect("services")
                    .inaccessible_paths
                    .clear();
            }),
            "hide /run/seatloom/managed-sessions",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .services
                    .as_mut()
                    .expect("services")
                    .inaccessible_paths
                    .retain(|path| *path != "/run/seatloom/rescue-consumed");
            }),
            "does not hide /run/seatloom/rescue-consumed",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").slice.clear();
            }),
            "no readable Slice",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").slice =
                    "system-undeclared.slice".to_string();
            }),
            "does not match the verified template slice",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services.as_mut().expect("services").log_namespace = "private".to_string();
            }),
            "LogNamespace=private",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .after
                    .push("foo.service".to_string());
            }),
            "unexpected After=foo.service",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .after
                    .retain(|value| value != "systemd-journald.socket");
            }),
            "lacks After=systemd-journald.socket",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .requires
                    .retain(|value| value != TEMPLATE_SLICE);
            }),
            "lacks Requires=",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .default_dependencies = false;
            }),
            "unexpected After=sysinit.target",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .requisite
                    .clear();
            }),
            "must have exactly Requisite=seatloomd.service",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .binds_to = vec!["seatloomd.service".to_string()];
            }),
            "must not set BindsTo",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.dependencies.as_mut().expect("dependencies").wants =
                    vec!["graphical.target".to_string()];
            }),
            "must not set Wants",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .requires = vec!["seatloomd.service".to_string()];
            }),
            "unexpected Requires",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .wanted_by = vec!["graphical.target".to_string()];
            }),
            "must not be pulled by WantedBy",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .required_by = vec!["multi-user.target".to_string()];
            }),
            "must not be pulled by RequiredBy",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .upheld_by = vec!["other.service".to_string()];
            }),
            "must not be pulled by UpheldBy",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .triggered_by = vec!["timer.service".to_string()];
            }),
            "must not be pulled by TriggeredBy",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .on_success_of = vec!["other.service".to_string()];
            }),
            "must not be pulled by OnSuccessOf",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .on_failure_of = vec!["other.service".to_string()];
            }),
            "must not be pulled by OnFailureOf",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot
                    .dependencies
                    .as_mut()
                    .expect("dependencies")
                    .reload_propagated_from = vec!["other.service".to_string()];
            }),
            "must not be pulled by ReloadPropagatedFrom",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.services = None;
            }),
            "no readable Service identity",
        ),
        (
            Box::new(|snapshot: &mut UnitSnapshot| {
                snapshot.dependencies = None;
            }),
            "no readable dependency",
        ),
    ] {
        let mut mutated = effective.clone();
        mutate(&mut mutated);
        let error = validate_effective_unit(
            &mutated,
            UNIT,
            "seatloom-session-anchor@%i.service",
            "/etc/systemd/system/seatloom-session-anchor@.service",
            TEMPLATE_SLICE,
            std::path::Path::new("/usr/local/bin/seatloomd"),
            std::path::Path::new("/etc/seatloom/deployment.json"),
            "seatloom",
        )
        .expect_err("mutated effective unit must be refused");
        assert!(error.contains(expected), "{expected}: {error}");
    }

    runtime.block_on(server.close()).expect("close server");
}

#[test]
fn anchor_start_broker_allows_configured_inactive_instance_and_uses_fail() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    {
        let mut mock = data.lock().expect("mock data");
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
        mock.start_replies.push_back(StartReply::Ok);
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = deployment_config(uid);
    let job = authorize_and_start(
        &config,
        &client,
        &AnchorStartRequest {
            op: AnchorStartOp::Start,
            unit: UNIT.to_string(),
        },
    )
    .expect("the configured inactive anchor may start once");
    assert_eq!(job, JOB_PATH);
    let starts: Vec<String> = calls(&data)
        .into_iter()
        .filter(|call| call.starts_with("StartUnit("))
        .collect();
    assert_eq!(
        starts,
        vec![format!("StartUnit({UNIT}, fail)")],
        "the controlled manager must observe exactly one fixed-fail StartUnit"
    );
    drop(server);
}

#[test]
fn anchor_start_broker_rejects_unknown_mode_verb_and_active_units_with_zero_start_unit_calls() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    {
        let mut mock = data.lock().expect("mock data");
        mock.active_state = "active".to_string();
        mock.sub_state = "running".to_string();
        mock.job_id = 7;
        mock.job_type = "start".to_string();
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = deployment_config(uid);

    for raw in [
        r#"{"op":"start","unit":"seatloom-session-anchor@seat0.service","mode":"replace"}"#,
        r#"{"op":"start","unit":"seatloom-session-anchor@seat0.service","verb":"stop"}"#,
        r#"{"op":"stop","unit":"seatloom-session-anchor@seat0.service"}"#,
    ] {
        assert!(
            serde_json::from_str::<AnchorStartRequest>(raw).is_err(),
            "typed broker request must not admit another mode or verb: {raw}"
        );
    }

    let unknown = authorize_and_start(
        &config,
        &client,
        &AnchorStartRequest {
            op: AnchorStartOp::Start,
            unit: "seatloom-session-anchor@seat1.service".to_string(),
        },
    );
    assert!(
        matches!(unknown, Err(StartUnitError::Refused(_))),
        "{unknown:?}"
    );
    let active = authorize_and_start(
        &config,
        &client,
        &AnchorStartRequest {
            op: AnchorStartOp::Start,
            unit: UNIT.to_string(),
        },
    );
    assert!(
        matches!(active, Err(StartUnitError::Refused(_))),
        "{active:?}"
    );
    assert!(
        calls(&data)
            .iter()
            .all(|call| !call.starts_with("StartUnit(")),
        "every rejected broker request must reach the controlled manager with zero StartUnit calls"
    );
    drop(server);
}

#[test]
fn anchor_start_broker_socket_serves_only_configured_inactive_start() {
    let bus = TestBus::start();
    let runtime = runtime();
    let data = new_mock_data();
    {
        let mut mock = data.lock().expect("mock data");
        mock.active_state = "inactive".to_string();
        mock.sub_state = "dead".to_string();
        mock.job_id = 0;
        mock.job_type.clear();
        mock.start_replies.push_back(StartReply::Ok);
    }
    let server = serve(&runtime, &bus.address, &data).expect("mock systemd");
    let client = SystemdDbusClient::connect_address(&bus.address, Duration::from_secs(2))
        .expect("client connection");
    let uid = nix::unistd::Uid::effective().as_raw();
    let config = Arc::new(deployment_config(uid));
    let systemd: Arc<dyn SystemdManager> = Arc::new(client);

    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("anchor-start.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind broker socket");
    let serve = std::thread::spawn({
        let config = config.clone();
        let systemd = systemd.clone();
        move || {
            let (stream, _) = listener.accept().expect("accept broker socket");
            serve_anchor_start_connection(stream, config, systemd).expect("serve broker socket");
        }
    });

    let job = start_anchor_unit_via_broker(&socket, UNIT)
        .expect("the real broker client must receive the fixed-fail job receipt");
    assert_eq!(job, JOB_PATH);
    serve.join().expect("serve thread");
    let starts: Vec<String> = calls(&data)
        .into_iter()
        .filter(|call| call.starts_with("StartUnit("))
        .collect();
    assert_eq!(
        starts,
        vec![format!("StartUnit({UNIT}, fail)")],
        "the socket broker must perform exactly one fixed-fail StartUnit"
    );
    drop(server);
}
