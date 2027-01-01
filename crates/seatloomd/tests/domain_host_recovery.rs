use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{kill, Signal};
use nix::unistd::{getgid, getuid, Pid};
use seatloom_core::{
    AuthDecision, AuthPermit, AuthRequest, Authenticator, LoginSession, OutputConfig,
    PendingAuthentication, PendingSession, SeatConfig, SessionError, SessionLaunch,
    SessionLauncher, UserIdentity,
};
use seatloom_domain_host::{
    restricted_xauthority_path, x11_socket_path, EndpointState, EndpointView, HostGeneration,
    HostLoss, HostScope, HostStart, LaunchId, LaunchRequest, PreparedLaunch, Protocol,
    SessionBinding, SessionRole, SupervisorBinding,
};
use seatloomd::anchor::{pidfd_is_alive, pidfd_open};
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::display_manager::{
    DisplayCommand, DisplayManager, DisplayManagerConfig, DisplayOutput,
};
use seatloomd::domain::SUPERVISOR_GENERATION;
use seatloomd::domain_supervision::DomainHostLaunch;
use seatloomd::proc::{
    observe_process_instance, process_group, process_start_time, process_uid,
    verify_process_instance, ProcessExit,
};
use seatloomd::server::{start_with_domain_host_launch, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
    supervisor: UnixStream,
    session: UnixStream,
    _display_range: (u32, u32),
}

fn fixture() -> Fixture {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    let display_min = 40_000 + (sequence as u32) * 50;
    let display_max = display_min + 20;
    let handle = start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 320, 240)],
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid: process::id(),
                start_time: process_start_time(process::id()).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        },
        DomainHostLaunch {
            executable: PathBuf::from(env!("CARGO_BIN_EXE_seatloom-domain-host")),
            settings_entry: None,
            display_min,
            display_max,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(3),
        },
    )
    .expect("daemon starts");
    let mut supervisor =
        UnixStream::connect(handle.control_path()).expect("supervisor control connect");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let session =
        UnixStream::connect(handle.session_control_path()).expect("session control connect");
    Fixture {
        _dir: dir,
        handle,
        supervisor,
        session,
        _display_range: (display_min, display_max),
    }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
}

fn json<T: serde::de::DeserializeOwned>(response: ControlResponse) -> T {
    let (ControlResponse::Host { json }
    | ControlResponse::Endpoints { json }
    | ControlResponse::Launch { json }) = response
    else {
        panic!("expected json response, got {response:?}");
    };
    serde_json::from_str(&json).expect("parse response")
}

fn err_code(response: ControlResponse) -> String {
    match response {
        ControlResponse::Err { error } => error,
        other => panic!("expected error, got {other:?}"),
    }
}

fn grant_login(fixture: &mut Fixture, login_instance: u64, domain: u64) {
    grant_login_generation(fixture, login_instance, 1, domain, getuid().as_raw());
}

fn grant_login_generation(
    fixture: &mut Fixture,
    login_instance: u64,
    login_generation: u32,
    domain: u64,
    uid: u32,
) {
    let response = control_call(
        &mut fixture.supervisor,
        ControlRequest::GrantLogin {
            login_instance,
            login_generation,
            domain,
            seat: 1,
            uid,
            authorized_outputs: None,
        },
    );
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "grant login failed: {response:?}"
    );
}

fn bind_session(fixture: &mut Fixture, login_instance: u64, domain: u64, session_instance: u64) {
    let pid = process::id();
    let group = process_group(pid).expect("session group");
    let response = control_call(
        &mut fixture.supervisor,
        ControlRequest::BindSessionRole {
            binding: SessionBinding {
                session_instance,
                login_instance,
                login_generation: 1,
                domain,
                uid: getuid().as_raw(),
                role: SessionRole::SessionLauncher,
                supervisor_instance: group,
                pid,
                start_time: process_start_time(pid).expect("session start"),
            },
        },
    );
    assert!(
        matches!(response, ControlResponse::Ok { .. }),
        "bind session failed: {response:?}"
    );
}

fn get_endpoints(
    fixture: &mut Fixture,
    login_instance: u64,
    domain: u64,
    session_instance: u64,
) -> ControlResponse {
    control_call(
        &mut fixture.session,
        ControlRequest::GetEndpoints {
            session_instance,
            login_instance,
            login_generation: 1,
            domain,
        },
    )
}

fn wait_ready(
    fixture: &mut Fixture,
    login_instance: u64,
    domain: u64,
    session_instance: u64,
    exclude: Option<HostGeneration>,
) -> EndpointView {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let ControlResponse::Endpoints { json } =
            get_endpoints(fixture, login_instance, domain, session_instance)
        {
            let view: EndpointView = serde_json::from_str(&json).expect("endpoints view");
            if view
                .endpoints
                .iter()
                .all(|endpoint| endpoint.state == EndpointState::Ready)
                && exclude.is_none_or(|generation| view.host_generation != generation)
            {
                return view;
            }
        }
        assert!(
            Instant::now() < deadline,
            "domain {domain} did not publish ready endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn current_host(
    fixture: &Fixture,
    domain: u64,
) -> Option<(seatloom_domain_host::ProcessIdentity, HostGeneration)> {
    let hosts = fixture.handle.domain_hosts();
    let guard = hosts.lock().expect("domain hosts");
    guard
        .current_host(domain)
        .and_then(|record| record.process.map(|process| (process, record.generation)))
}

fn wait_process_gone(identity: seatloom_domain_host::ProcessIdentity) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while verify_process_instance(identity.pid, identity.start_time, identity.uid) {
        assert!(
            Instant::now() < deadline,
            "old host process {} did not exit",
            identity.pid
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn wayland_address(view: &EndpointView) -> String {
    view.endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("wayland address")
}

fn x11_display(view: &EndpointView) -> String {
    view.endpoints
        .iter()
        .find(|endpoint| endpoint.protocol == Protocol::X11)
        .and_then(|endpoint| endpoint.address.clone())
        .expect("x11 display")
}

#[test]
fn supervisor_loss_rebuilds_once_and_exhausted_quota_stays_in_trusted_recovery() {
    let mut fixture = fixture();
    let login = 1_000_001;
    let domain = 1_000_001;
    let session = 7;
    grant_login(&mut fixture, login, domain);
    bind_session(&mut fixture, login, domain, session);
    let first = wait_ready(&mut fixture, login, domain, session, None);
    let (first_identity, first_generation) =
        current_host(&fixture, domain).expect("initial host installed");
    assert_eq!(first.host_generation, first_generation);
    let first_wayland = wayland_address(&first);
    let first_display = x11_display(&first);
    assert!(Path::new(&first_wayland).exists());

    // Register a launch against the first host generation so a stale launch
    // and slot can be checked after the replacement generation is current.
    let old_launch = LaunchId::random();
    let prepared: PreparedLaunch = json(control_call(
        &mut fixture.session,
        ControlRequest::PrepareLaunch {
            session_instance: session,
            request: LaunchRequest {
                login_instance: login,
                login_generation: 1,
                domain,
                launch_id: old_launch,
                host_generation: first.host_generation,
                authority_generation: first.authority_generation,
                revision: first.revision,
                endpoint: None,
            },
        },
    ));
    assert_eq!(prepared.host_generation, first.host_generation);

    // The supervisor reports the C-R9 loss: the daemon proves the old host
    // exited, deducts the login-generation quota and launches a replacement.
    let loss: HostLoss = json(control_call(
        &mut fixture.supervisor,
        ControlRequest::DomainHostLost {
            domain,
            lost_generation: first_generation,
        },
    ));
    assert_eq!(loss.lost_generation, first_generation);
    assert_eq!(loss.process, Some(first_identity));

    let second = wait_ready(&mut fixture, login, domain, session, Some(first_generation));
    let (second_identity, second_generation) =
        current_host(&fixture, domain).expect("replacement host installed");
    assert_eq!(second.host_generation, second_generation);
    assert_ne!(second_generation, first_generation);
    assert_ne!(second_identity.pid, first_identity.pid);
    wait_process_gone(first_identity);
    assert!(
        !Path::new(&first_wayland).exists(),
        "the old generation's Wayland socket must be removed"
    );
    let first_display_number: u32 = first_display
        .trim_start_matches(':')
        .parse()
        .expect("display number");
    assert!(
        !x11_socket_path(Path::new("/tmp/.X11-unix"), first_display_number).exists(),
        "the old generation's X11 socket must be removed"
    );
    let second_wayland = wayland_address(&second);
    let second_display = x11_display(&second);
    assert_ne!(second_wayland, first_wayland);
    assert_ne!(second_display, first_display);
    let scope = HostScope {
        login_instance: login,
        login_generation: 1,
        domain,
        seat: 1,
        uid: getuid().as_raw(),
    };
    assert!(Path::new(&restricted_xauthority_path(&scope)).exists());

    // The old launch and a replayed old loss only settle the old generation.
    assert_eq!(
        err_code(control_call(
            &mut fixture.session,
            ControlRequest::GetLaunch {
                session_instance: session,
                login_instance: login,
                login_generation: 1,
                domain,
                launch_id: old_launch,
            },
        )),
        "stale_generation"
    );
    let stale_loss = control_call(
        &mut fixture.supervisor,
        ControlRequest::DomainHostLost {
            domain,
            lost_generation: first_generation,
        },
    );
    assert_eq!(err_code(stale_loss), "stale_generation");
    assert!(verify_process_instance(
        second_identity.pid,
        second_identity.start_time,
        second_identity.uid
    ));
    assert_eq!(
        current_host(&fixture, domain)
            .expect("replacement still current")
            .1,
        second_generation
    );

    // Second loss of the same live login generation: the one automatic
    // rebuild is already used, so the domain stays in trusted recovery and
    // no old implementation is started.
    let second_loss: HostLoss = json(control_call(
        &mut fixture.supervisor,
        ControlRequest::DomainHostLost {
            domain,
            lost_generation: second_generation,
        },
    ));
    assert_eq!(second_loss.lost_generation, second_generation);
    wait_process_gone(second_identity);
    thread::sleep(Duration::from_millis(400));
    assert_eq!(
        err_code(get_endpoints(&mut fixture, login, domain, session)),
        "not_ready"
    );
    assert!(current_host(&fixture, domain).is_none());

    // A new explicit login (new login generation) gets a fresh quota.
    let new_login = 1_000_002;
    let new_domain = 1_000_002;
    grant_login(&mut fixture, new_login, new_domain);
    bind_session(&mut fixture, new_login, new_domain, 8);
    let fresh = wait_ready(&mut fixture, new_login, new_domain, 8, None);
    assert!(fresh
        .endpoints
        .iter()
        .all(|endpoint| endpoint.state == EndpointState::Ready));
}

#[test]
fn killed_host_rebuilds_without_disturbing_another_domains_host_and_logout_retires_it() {
    let mut fixture = fixture();
    let login_a = 2_000_001;
    let domain_a = 2_000_001;
    let login_b = 2_000_003;
    let domain_b = 2_000_003;
    grant_login(&mut fixture, login_a, domain_a);
    bind_session(&mut fixture, login_a, domain_a, 7);
    grant_login(&mut fixture, login_b, domain_b);
    bind_session(&mut fixture, login_b, domain_b, 8);
    let _a_first = wait_ready(&mut fixture, login_a, domain_a, 7, None);
    let b_first = wait_ready(&mut fixture, login_b, domain_b, 8, None);
    let (a_identity, a_generation) = current_host(&fixture, domain_a).expect("A host installed");
    let (b_identity, b_generation) = current_host(&fixture, domain_b).expect("B host installed");
    let b_wayland = wayland_address(&b_first);

    // Kill A's real host process without a DomainHostLost report. The host
    // lane EOF and process watcher must both converge on the same C-R9
    // settlement and launch a replacement.
    kill(Pid::from_raw(a_identity.pid as i32), Signal::SIGKILL).expect("kill A host");
    let a_second = wait_ready(&mut fixture, login_a, domain_a, 7, Some(a_generation));
    let (a_replacement, a_replacement_generation) =
        current_host(&fixture, domain_a).expect("A replacement installed");
    assert_eq!(a_second.host_generation, a_replacement_generation);
    assert_ne!(a_replacement_generation, a_generation);
    assert_ne!(a_replacement.pid, a_identity.pid);
    wait_process_gone(a_identity);

    // B's host process, generation and endpoints are untouched by A's loss
    // and replacement.
    let (b_now, b_generation_now) = current_host(&fixture, domain_b).expect("B host still current");
    assert_eq!(b_now, b_identity);
    assert_eq!(b_generation_now, b_generation);
    assert!(verify_process_instance(
        b_identity.pid,
        b_identity.start_time,
        b_identity.uid
    ));
    let b_view: EndpointView = json(get_endpoints(&mut fixture, login_b, domain_b, 8));
    assert_eq!(b_view.host_generation, b_generation);
    assert_eq!(b_view.endpoints, b_first.endpoints);
    assert!(Path::new(&b_wayland).exists());

    // An old A-generation loss report cannot retire B or A's successor.
    assert_eq!(
        err_code(control_call(
            &mut fixture.supervisor,
            ControlRequest::DomainHostLost {
                domain: domain_a,
                lost_generation: a_generation,
            },
        )),
        "stale_generation"
    );
    assert!(verify_process_instance(
        b_identity.pid,
        b_identity.start_time,
        b_identity.uid
    ));
    let a_view: EndpointView = json(get_endpoints(&mut fixture, login_a, domain_a, 7));
    assert_eq!(a_view.host_generation, a_replacement_generation);

    // Explicit logout retires B's host without rebuilding it.
    let retired = control_call(
        &mut fixture.supervisor,
        ControlRequest::RetireDomain {
            domain: domain_b,
            reason: "logout".to_string(),
        },
    );
    assert!(matches!(retired, ControlResponse::Host { .. }));
    wait_process_gone(b_identity);
    thread::sleep(Duration::from_millis(300));
    assert!(current_host(&fixture, domain_b).is_none());
    assert!(!Path::new(&b_wayland).exists());
    {
        let hosts = fixture.handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert!(guard.current_host(domain_b).is_none());
        assert!(guard.supervisor().scope(domain_b).is_none());
    }
    assert!(verify_process_instance(
        a_replacement.pid,
        a_replacement.start_time,
        a_replacement.uid
    ));
}

#[test]
fn missing_host_executable_leaves_the_domain_in_trusted_recovery() {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = tempfile::tempdir_in("/tmp").expect("temp dir");
    let display_min = 50_000 + (sequence as u32) * 50;
    let handle = start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 320, 240)],
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid: process::id(),
                start_time: process_start_time(process::id()).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        },
        DomainHostLaunch {
            executable: dir.path().join("no-such-seatloom-domain-host"),
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(2),
            stop_timeout: Duration::from_secs(1),
        },
    )
    .expect("daemon starts");
    let supervisor =
        UnixStream::connect(handle.control_path()).expect("supervisor control connect");
    let session =
        UnixStream::connect(handle.session_control_path()).expect("session control connect");
    let mut fixture = Fixture {
        _dir: dir,
        handle,
        supervisor,
        session,
        _display_range: (display_min, display_min + 20),
    };
    let login = 3_000_001;
    let domain = 3_000_001;
    grant_login(&mut fixture, login, domain);
    bind_session(&mut fixture, login, domain, 7);
    thread::sleep(Duration::from_millis(400));
    assert_eq!(
        err_code(get_endpoints(&mut fixture, login, domain, 7)),
        "not_ready"
    );
    assert!(current_host(&fixture, domain).is_none());
}

fn candidate_foreign_id() -> Option<u32> {
    let user = std::env::var("USER").ok()?;
    let text = fs::read_to_string("/etc/subuid").ok()?;
    for line in text.lines() {
        let mut parts = line.split(':');
        let (Some(name), Some(start), Some(count)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if name != user {
            continue;
        }
        let start = start.parse::<u32>().ok()?;
        let count = count.parse::<u32>().ok()?;
        if count > 0 && start != 0 && start != getuid().as_raw() {
            return Some(start);
        }
    }
    None
}

fn report_missing_foreign_uid_evidence(detail: &str) {
    eprintln!(
        "\nMISSING_EVIDENCE: domain_host_foreign_uid: {detail}\n\
         ::warning title=missing_evidence::foreign-UID supervised host proof could not run; \
         this run does not prove formal non-root foreign-UID host installation"
    );
}

fn drop_to_service_launch_caps() -> Result<(), String> {
    const CAP_SETGID: u32 = 6;
    const CAP_SETUID: u32 = 7;
    for capability in 0..=40u32 {
        if capability == CAP_SETGID || capability == CAP_SETUID {
            continue;
        }
        let result = unsafe {
            nix::libc::prctl(
                nix::libc::PR_CAPBSET_DROP,
                capability as nix::libc::c_ulong,
                0,
                0,
                0,
            )
        };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(nix::libc::EINVAL) {
                return Err(format!("drop bounding cap {capability}: {error}"));
            }
        }
    }
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let mask = (1u32 << CAP_SETUID) | (1u32 << CAP_SETGID);
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [
        CapData {
            effective: mask,
            permitted: mask,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    let result = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_capset,
            &mut header as *mut CapHeader,
            data.as_ptr(),
        )
    };
    if result != 0 {
        return Err(format!(
            "capset to CAP_SETUID|CAP_SETGID: {}",
            std::io::Error::last_os_error()
        ));
    }
    let status = fs::read_to_string("/proc/thread-self/status").map_err(|e| e.to_string())?;
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|value| u64::from_str_radix(value.trim(), 16).ok())
        .ok_or_else(|| "no effective capability mask".to_string())?;
    let expected = u64::from(mask);
    if effective != expected {
        return Err(format!(
            "effective caps {effective:#x}, expected {expected:#x}"
        ));
    }
    Ok(())
}

#[test]
fn foreign_uid_supervised_host_entry() {
    let Ok(foreign_uid) = std::env::var("SEATLOOM_FOREIGN_UID") else {
        return;
    };
    let foreign_uid: u32 = foreign_uid.parse().expect("foreign uid");
    let host_bin =
        PathBuf::from(std::env::var("SEATLOOM_FOREIGN_HOST_BIN").expect("staged host binary path"));
    let display_min: u32 = std::env::var("SEATLOOM_FOREIGN_DISPLAY_MIN")
        .expect("display min")
        .parse()
        .expect("display min number");
    assert_ne!(foreign_uid, 0);

    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "tmpfs", "/run/user"])
        .status();
    if !mounted.is_ok_and(|status| status.success()) {
        eprintln!("MISSING_EVIDENCE: domain_host_foreign_uid: mount tmpfs /run/user failed");
        process::exit(77);
    }
    if let Err(error) = fs::create_dir_all("/run/user/1")
        .map_err(|e| e.to_string())
        .and_then(|_| {
            std::os::unix::fs::chown("/run/user/1", Some(1), Some(1)).map_err(|e| e.to_string())
        })
        .and_then(|_| {
            fs::set_permissions("/run/user/1", fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())
        })
    {
        eprintln!("MISSING_EVIDENCE: domain_host_foreign_uid: runtime dir setup failed: {error}");
        process::exit(77);
    }
    if let Err(error) = drop_to_service_launch_caps() {
        eprintln!(
            "MISSING_EVIDENCE: domain_host_foreign_uid: capability constraint failed: {error}"
        );
        process::exit(77);
    }

    let dir = tempfile::tempdir_in("/tmp").expect("daemon runtime dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
    let pid = process::id();
    let handle = start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 320, 240)],
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid,
                start_time: process_start_time(pid).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        },
        DomainHostLaunch {
            executable: host_bin,
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(2),
        },
    )
    .expect("daemon starts");
    let login = 8_000_001;
    let domain = 8_000_001;
    let granted = handle.control_request(ControlRequest::GrantLogin {
        login_instance: login,
        login_generation: 1,
        domain,
        seat: 1,
        uid: 1,
        authorized_outputs: None,
    });
    assert!(
        matches!(granted, ControlResponse::Ok { .. }),
        "foreign-UID login grant failed: {granted:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let (identity, generation) = loop {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        if let Some(record) = guard.current_host(domain) {
            if let Some(process) = record.process {
                if record.endpoints.ready_protocols().len() == 2 {
                    break (process, record.generation);
                }
            }
        }
        drop(guard);
        assert!(
            Instant::now() < deadline,
            "foreign-UID host did not install and publish both endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(identity.uid, 1);
    assert_eq!(
        seatloomd::proc::process_uid(identity.pid),
        Some(1),
        "the supervised host must run as the mapped foreign UID"
    );
    assert!(verify_process_instance(
        identity.pid,
        identity.start_time,
        identity.uid
    ));
    let pidfd = pidfd_open(identity.pid).expect("pidfd for foreign host");
    assert!(
        pidfd_is_alive(pidfd.as_raw_fd()),
        "signal-free pidfd observation must see a healthy foreign-UID host"
    );
    assert_eq!(
        observe_process_instance(identity.pid, identity.start_time, Some(pidfd.as_raw_fd())),
        ProcessExit::Running
    );
    let signal_zero = kill(Pid::from_raw(identity.pid as i32), None::<Signal>);
    assert!(
        matches!(signal_zero, Err(nix::errno::Errno::EPERM)),
        "the constrained service must lack permission to signal the foreign-UID host: {signal_zero:?}"
    );
    let pidfd_zero = unsafe {
        nix::libc::syscall(
            nix::libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0 as nix::libc::c_int,
            std::ptr::null::<nix::libc::siginfo_t>(),
            0u32,
        )
    };
    assert_eq!(pidfd_zero, -1);
    assert_eq!(nix::errno::Errno::last(), nix::errno::Errno::EPERM);
    {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        let record = guard.current_host(domain).expect("current foreign host");
        assert_eq!(record.generation, generation);
        assert_eq!(record.renderer_generation, 1);
    }

    let retired = handle.control_request(ControlRequest::RetireDomain {
        domain,
        reason: "foreign-uid-test".to_string(),
    });
    assert!(
        matches!(
            retired,
            ControlResponse::Host { .. } | ControlResponse::Ok { .. }
        ),
        "retire request failed: {retired:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if observe_process_instance(identity.pid, identity.start_time, Some(pidfd.as_raw_fd()))
            == ProcessExit::Exited
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "foreign-UID host did not exit after its private lane closed"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !pidfd_is_alive(pidfd.as_raw_fd()),
        "the signal-free probe must observe the real exit"
    );
    {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert!(guard.current_host(domain).is_none());
    }
}

fn setup_foreign_namespace_runtime() -> bool {
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "tmpfs", "/run/user"])
        .status();
    if !mounted.is_ok_and(|status| status.success()) {
        eprintln!("MISSING_EVIDENCE: domain_host_foreign_uid: mount tmpfs /run/user failed");
        return false;
    }
    if let Err(error) = fs::create_dir_all("/run/user/1")
        .map_err(|e| e.to_string())
        .and_then(|_| {
            std::os::unix::fs::chown("/run/user/1", Some(1), Some(1)).map_err(|e| e.to_string())
        })
        .and_then(|_| {
            fs::set_permissions("/run/user/1", fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())
        })
    {
        eprintln!("MISSING_EVIDENCE: domain_host_foreign_uid: runtime dir setup failed: {error}");
        return false;
    }
    true
}

fn run_foreign_uid_entry(entry: &str, display_min: u32) -> bool {
    let Some(foreign_uid) = candidate_foreign_id() else {
        report_missing_foreign_uid_evidence("no subordinate UID is configured");
        return false;
    };
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    let staging = tempfile::tempdir_in("/tmp").expect("staging dir");
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755))
        .expect("staging dir mode");
    let staged_test = staging.path().join("domain-host-recovery-test");
    let staged_host = staging.path().join("seatloom-domain-host");
    fs::copy(
        std::env::current_exe().expect("test executable"),
        &staged_test,
    )
    .expect("stage test executable");
    fs::copy(env!("CARGO_BIN_EXE_seatloom-domain-host"), &staged_host)
        .expect("stage host executable");
    for path in [&staged_test, &staged_host] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("executable mode");
    }
    let status = Command::new("unshare")
        .args([
            "--user",
            &format!("--map-users=0:{uid}:1"),
            &format!("--map-users=1:{foreign_uid}:1"),
            &format!("--map-groups=0:{gid}:1"),
            &format!("--map-groups=1:{foreign_uid}:1"),
            "--mount",
            "--propagation",
            "private",
        ])
        .arg(&staged_test)
        .args(["--exact", entry, "--nocapture"])
        .env("SEATLOOM_FOREIGN_UID", foreign_uid.to_string())
        .env("SEATLOOM_FOREIGN_HOST_BIN", &staged_host)
        .env("SEATLOOM_FOREIGN_TEST_BIN", &staged_test)
        .env("SEATLOOM_FOREIGN_DIR", staging.path())
        .env("SEATLOOM_FOREIGN_DISPLAY_MIN", display_min.to_string())
        .status()
        .expect("run foreign-UID namespace test");
    if status.code() == Some(101) {
        panic!("foreign-UID test failed inside the namespace: {status}");
    }
    if !status.success() {
        report_missing_foreign_uid_evidence(&format!(
            "user/mount namespace unavailable or entry skipped: {status}"
        ));
        return false;
    }
    true
}

#[test]
fn foreign_uid_supervised_host_installs_and_observes_exit_without_signal_permission() {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    run_foreign_uid_entry(
        "foreign_uid_supervised_host_entry",
        60_000 + (sequence as u32) * 50,
    );
}

#[test]
fn foreign_uid_supervisor_does_not_treat_invisible_procfs_as_exit() {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    run_foreign_uid_entry(
        "foreign_uid_invisible_procfs_entry",
        59_000 + (sequence as u32) * 50,
    );
}

#[test]
fn unknown_proc_stat_external_host_is_never_signalled() {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    run_foreign_uid_entry(
        "unknown_proc_stat_external_host_entry",
        57_000 + (sequence as u32) * 50,
    );
}

#[test]
fn foreign_uid_formal_logout_closes_protocol_peer_and_cleans_the_retired_generation() {
    let sequence = NEXT.fetch_add(1, Ordering::SeqCst);
    run_foreign_uid_entry(
        "foreign_uid_formal_logout_entry",
        58_000 + (sequence as u32) * 50,
    );
}

type MountReply = mpsc::Sender<Result<(), String>>;

/// A helper thread created before the daemon thread drops its capabilities.
/// It keeps CAP_SYS_ADMIN in the workspace user namespace and can mount a
/// tmpfs over one `/proc/<pid>` entry so the daemon observes an alive pidfd
/// with an invisible procfs entry.
fn spawn_proc_mount_helper() -> (
    mpsc::Sender<(bool, u32, MountReply)>,
    thread::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel::<(bool, u32, MountReply)>();
    let handle = thread::spawn(move || {
        while let Ok((hide, pid, reply)) = rx.recv() {
            let target = std::ffi::CString::new(format!("/proc/{pid}")).expect("proc path");
            let result = if hide {
                let source = std::ffi::CString::new("tmpfs").expect("tmpfs");
                let fstype = std::ffi::CString::new("tmpfs").expect("tmpfs");
                let rc = unsafe {
                    nix::libc::mount(
                        source.as_ptr(),
                        target.as_ptr(),
                        fstype.as_ptr(),
                        0,
                        std::ptr::null(),
                    )
                };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(format!(
                        "mount tmpfs over /proc/{pid}: {}",
                        std::io::Error::last_os_error()
                    ))
                }
            } else {
                let rc = unsafe { nix::libc::umount2(target.as_ptr(), nix::libc::MNT_DETACH) };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(format!(
                        "umount /proc/{pid}: {}",
                        std::io::Error::last_os_error()
                    ))
                }
            };
            let _ = reply.send(result);
        }
    });
    (tx, handle)
}

/// Helper that keeps CAP_SYS_ADMIN in the workspace user namespace and binds
/// `/dev/null` over only `/proc/<pid>/stat`, leaving `/proc/<pid>/status`
/// readable. The daemon then sees a matching UID with an unreadable stat, the
/// exact observation gap that must never authorise a signal.
fn spawn_proc_stat_mount_helper() -> (
    mpsc::Sender<(bool, u32, MountReply)>,
    thread::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel::<(bool, u32, MountReply)>();
    let handle = thread::spawn(move || {
        while let Ok((hide, pid, reply)) = rx.recv() {
            let target = std::ffi::CString::new(format!("/proc/{pid}/stat")).expect("stat path");
            let result = if hide {
                let source = std::ffi::CString::new("/dev/null").expect("dev null");
                let rc = unsafe {
                    nix::libc::mount(
                        source.as_ptr(),
                        target.as_ptr(),
                        std::ptr::null(),
                        nix::libc::MS_BIND,
                        std::ptr::null(),
                    )
                };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(format!(
                        "bind /dev/null over /proc/{pid}/stat: {}",
                        std::io::Error::last_os_error()
                    ))
                }
            } else {
                let rc = unsafe { nix::libc::umount2(target.as_ptr(), nix::libc::MNT_DETACH) };
                if rc == 0 {
                    Ok(())
                } else {
                    Err(format!(
                        "umount /proc/{pid}/stat: {}",
                        std::io::Error::last_os_error()
                    ))
                }
            };
            let _ = reply.send(result);
        }
    });
    (tx, handle)
}

#[test]
fn foreign_uid_invisible_procfs_entry() {
    let Ok(foreign_uid) = std::env::var("SEATLOOM_FOREIGN_UID") else {
        return;
    };
    let foreign_uid: u32 = foreign_uid.parse().expect("foreign uid");
    assert_ne!(foreign_uid, 0);
    let staged_dir = PathBuf::from(std::env::var("SEATLOOM_FOREIGN_DIR").expect("staged dir"));
    let display_min: u32 = std::env::var("SEATLOOM_FOREIGN_DISPLAY_MIN")
        .expect("display min")
        .parse()
        .expect("display min number");
    if !setup_foreign_namespace_runtime() {
        process::exit(77);
    }
    // Keep CAP_SYS_ADMIN on this helper thread while the daemon thread drops
    // to the formal service capability set.
    let (mount_tx, _mount_thread) = spawn_proc_mount_helper();
    if let Err(error) = drop_to_service_launch_caps() {
        eprintln!(
            "MISSING_EVIDENCE: domain_host_foreign_uid: capability constraint failed: {error}"
        );
        process::exit(77);
    }
    let candidate = staged_dir.join(format!("candidate-host-{display_min}.sh"));
    fs::write(&candidate, "#!/bin/sh\nexec sleep 4\n").expect("write candidate script");
    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o755)).expect("candidate mode");
    let dir = tempfile::tempdir_in("/tmp").expect("daemon runtime dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
    let pid = process::id();
    let handle = start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 320, 240)],
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid,
                start_time: process_start_time(pid).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        },
        DomainHostLaunch {
            executable: candidate,
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_millis(150),
        },
    )
    .expect("daemon starts");
    let login = 8_100_001;
    let domain = 8_100_001;
    assert!(matches!(
        handle.control_request(ControlRequest::GrantLogin {
            login_instance: login,
            login_generation: 1,
            domain,
            seat: 1,
            uid: 1,
            authorized_outputs: None,
        }),
        ControlResponse::Ok { .. }
    ));
    let deadline = Instant::now() + Duration::from_secs(10);
    let (identity, generation) = loop {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        if let Some(process) = guard.current_host(domain).and_then(|record| record.process) {
            break (
                process,
                guard.current_host(domain).expect("record").generation,
            );
        }
        drop(guard);
        assert!(
            Instant::now() < deadline,
            "candidate host did not install under supervision"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let pidfd = pidfd_open(identity.pid).expect("pidfd for candidate host");
    assert_eq!(
        observe_process_instance(identity.pid, identity.start_time, Some(pidfd.as_raw_fd())),
        ProcessExit::Running
    );
    assert!(process_start_time(identity.pid).is_some());

    let (reply_tx, reply_rx) = mpsc::channel();
    mount_tx
        .send((true, identity.pid, reply_tx))
        .expect("request hide");
    reply_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("hide reply")
        .expect("hide procfs");
    assert!(
        process_start_time(identity.pid).is_none(),
        "the procfs stat entry must be invisible"
    );
    assert!(pidfd_is_alive(pidfd.as_raw_fd()));

    // The real control path reports the host lost. The process is still alive
    // and cannot be signalled by the constrained service, so an unproven exit
    // must not clean paths or rebuild.
    let loss = handle.control_request(ControlRequest::DomainHostLost {
        domain,
        lost_generation: generation,
    });
    assert!(
        matches!(loss, ControlResponse::Host { .. }),
        "host loss report failed: {loss:?}"
    );
    thread::sleep(Duration::from_millis(800));
    assert!(
        pidfd_is_alive(pidfd.as_raw_fd()),
        "the still-live candidate must not be treated as exited"
    );
    {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert!(
            guard.current_host(domain).is_none(),
            "an unproven exit must not install a replacement host"
        );
        assert!(
            guard.supervisor().scope(domain).is_some(),
            "unproven exit must stay in trusted recovery"
        );
    }
    assert_eq!(
        observe_process_instance(identity.pid, identity.start_time, Some(pidfd.as_raw_fd())),
        ProcessExit::Unknown,
        "an alive pidfd with an invisible procfs entry is unknown, never exited"
    );

    let (reply_tx, reply_rx) = mpsc::channel();
    mount_tx
        .send((false, identity.pid, reply_tx))
        .expect("request unhide");
    reply_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("unhide reply")
        .expect("unhide procfs");
    assert!(verify_process_instance(
        identity.pid,
        identity.start_time,
        identity.uid
    ));
    assert_eq!(
        observe_process_instance(identity.pid, identity.start_time, Some(pidfd.as_raw_fd())),
        ProcessExit::Running
    );
}

#[test]
fn unknown_proc_stat_external_host_entry() {
    let Ok(foreign_uid) = std::env::var("SEATLOOM_FOREIGN_UID") else {
        return;
    };
    let foreign_uid: u32 = foreign_uid.parse().expect("foreign uid");
    assert_ne!(foreign_uid, 0);
    let staged_dir = PathBuf::from(std::env::var("SEATLOOM_FOREIGN_DIR").expect("staged dir"));
    let display_min: u32 = std::env::var("SEATLOOM_FOREIGN_DISPLAY_MIN")
        .expect("display min")
        .parse()
        .expect("display min number");
    if !setup_foreign_namespace_runtime() {
        process::exit(77);
    }
    let (mount_tx, _mount_thread) = spawn_proc_stat_mount_helper();
    if let Err(error) = drop_to_service_launch_caps() {
        eprintln!(
            "MISSING_EVIDENCE: domain_host_foreign_uid: capability constraint failed: {error}"
        );
        process::exit(77);
    }
    let dir = tempfile::tempdir_in("/tmp").expect("daemon runtime dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
    let pid = process::id();
    let uid = getuid().as_raw();
    let handle = start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 320, 240)],
            },
            authority_uid: uid,
            trusted_supervisor: Some(SupervisorBinding {
                pid,
                start_time: process_start_time(pid).expect("supervisor start"),
                uid,
            }),
        },
        DomainHostLaunch {
            executable: staged_dir.join("unused-managed-host"),
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_millis(150),
        },
    )
    .expect("daemon starts");

    let mut supervisor =
        UnixStream::connect(handle.control_path()).expect("supervisor control connect");
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::BindSupervisor {
                generation: SUPERVISOR_GENERATION,
            },
        ),
        ControlResponse::Ok { .. }
    ));
    let login_instance = 8_300_001;
    let domain = 8_300_001;
    assert!(matches!(
        control_call(
            &mut supervisor,
            ControlRequest::GrantLogin {
                login_instance,
                login_generation: 1,
                domain,
                seat: 1,
                uid,
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));

    let mut host = Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn external host");
    let host_pid = host.id();
    let host_start = process_start_time(host_pid).expect("host start");
    let host_group = process_group(host_pid).expect("host group");
    assert_eq!(process_uid(host_pid), Some(uid));
    let start: HostStart = json(control_call(
        &mut supervisor,
        ControlRequest::StartDomainHost {
            domain,
            process_pid: host_pid,
            process_start_time: host_start,
            process_uid: uid,
            supervised_instance: host_group,
        },
    ));

    let (reply_tx, reply_rx) = mpsc::channel();
    mount_tx
        .send((true, host_pid, reply_tx))
        .expect("request stat hide");
    reply_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("hide reply")
        .expect("hide stat");
    assert!(
        process_start_time(host_pid).is_none(),
        "the stat entry must be unreadable"
    );
    assert_eq!(
        process_uid(host_pid),
        Some(uid),
        "status must still expose the matching UID"
    );
    assert_eq!(
        observe_process_instance(host_pid, host_start, None),
        ProcessExit::Unknown,
        "an unreadable stat with a live pid is unknown, never exited"
    );

    let loss = control_call(
        &mut supervisor,
        ControlRequest::DomainHostLost {
            domain,
            lost_generation: start.host_generation,
        },
    );
    assert!(
        matches!(loss, ControlResponse::Host { .. }),
        "host loss report failed: {loss:?}"
    );

    // Longer than the full SIGTERM/SIGKILL stop window.
    thread::sleep(Duration::from_millis(800));
    assert!(
        host.try_wait().expect("try wait").is_none(),
        "an unknown process observation must never signal the recorded instance"
    );
    assert_eq!(
        observe_process_instance(host_pid, host_start, None),
        ProcessExit::Unknown,
        "the live external host must stay unproven, never settled as exited"
    );
    {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert!(
            guard.current_host(domain).is_none(),
            "the lost generation was settled"
        );
        assert!(
            guard.supervisor().scope(domain).is_some(),
            "an unproven external exit must stay in trusted recovery"
        );
    }

    let (reply_tx, reply_rx) = mpsc::channel();
    mount_tx
        .send((false, host_pid, reply_tx))
        .expect("request stat unhide");
    reply_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("unhide reply")
        .expect("unhide stat");
    assert_eq!(
        observe_process_instance(host_pid, host_start, None),
        ProcessExit::Running,
        "the same process instance is still running after unhide"
    );
    let _ = host.kill();
    let _ = host.wait();
}

struct ForeignUidAuth;
struct ForeignUidPendingAuth;

impl PendingAuthentication for ForeignUidPendingAuth {
    fn finish(self: Box<Self>, permit: &mut dyn AuthPermit) -> AuthDecision {
        let mut opened = || 0;
        if permit
            .permit(seatloom_core::AuthStage::Credentials, &mut opened)
            .is_none()
            || permit
                .permit(seatloom_core::AuthStage::Session, &mut opened)
                .is_none()
        {
            return AuthDecision::Unavailable("attempt is no longer current".to_string());
        }
        AuthDecision::Success {
            identity: UserIdentity {
                name: "daemon".to_string(),
                uid: 1,
                gid: 1,
                home: PathBuf::from("/"),
                shell: PathBuf::from("/bin/sh"),
                pam_env: Vec::new(),
            },
            session: None,
        }
    }
}

impl Authenticator for ForeignUidAuth {
    fn start(&self, _request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
        Ok(Box::new(ForeignUidPendingAuth))
    }
}

struct ForeignUidLauncher;
struct ForeignUidPendingSession {
    child: Option<std::process::Child>,
}

impl SessionLauncher for ForeignUidLauncher {
    fn spawn(&self, _request: &SessionLaunch) -> Result<Box<dyn PendingSession>, SessionError> {
        let child = Command::new("/bin/sleep")
            .arg("4")
            .uid(1)
            .gid(1)
            .spawn()
            .map_err(|error| SessionError::Unavailable(format!("spawn session: {error}")))?;
        Ok(Box::new(ForeignUidPendingSession { child: Some(child) }))
    }
}

impl PendingSession for ForeignUidPendingSession {
    fn pid(&self) -> u32 {
        self.child.as_ref().expect("session child").id()
    }

    fn finish(
        mut self: Box<Self>,
        credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
    ) -> Result<Box<dyn LoginSession>, SessionError> {
        let pid = self.child.as_ref().expect("session child").id();
        let start_time = process_start_time(pid)
            .ok_or_else(|| SessionError::Unavailable("session start time".to_string()))?;
        let _ = credential(pid, start_time).map_err(SessionError::Unavailable)?;
        Ok(Box::new(ForeignUidSession {
            child: self.child.take(),
        }))
    }

    fn terminate(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct ForeignUidSession {
    child: Option<std::process::Child>,
}

impl LoginSession for ForeignUidSession {
    fn pid(&self) -> u32 {
        self.child.as_ref().expect("session child").id()
    }

    fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, SessionError> {
        self.child
            .as_mut()
            .expect("session child")
            .try_wait()
            .map_err(|error| SessionError::Io(error.to_string()))
    }

    fn terminate(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn foreign_key_code(character: char) -> Option<u32> {
    Some(match character {
        'a' => 30,
        'c' => 46,
        'e' => 18,
        'h' => 35,
        'i' => 23,
        'l' => 38,
        'n' => 49,
        'r' => 19,
        't' => 20,
        'u' => 22,
        '1' => 2,
        '2' => 3,
        '3' => 4,
        '4' => 5,
        '5' => 6,
        '6' => 7,
        '7' => 8,
        '8' => 9,
        '9' => 10,
        '0' => 11,
        _ => return None,
    })
}

fn press_foreign_key(manager: &mut DisplayManager, code: u32) {
    let challenge = manager.view().challenge();
    let (challenge_id, challenge_generation) = challenge
        .map(|challenge| (challenge.id, challenge.generation))
        .unwrap_or((0, 0));
    for pressed in [true, false] {
        manager.handle_event(&seatloomd::control::TrustedInputEvent {
            challenge_id,
            challenge_generation,
            device_id: 1,
            kind: "key".to_string(),
            code,
            pressed,
            x: 0,
            y: 0,
            contact_id: 0,
            phase: "none".to_string(),
        });
    }
}

fn type_foreign_text(manager: &mut DisplayManager, text: &str) {
    for character in text.chars() {
        if let Some(code) = foreign_key_code(character) {
            press_foreign_key(manager, code);
        }
    }
}

fn submit_foreign_credentials(manager: &mut DisplayManager, account: &str) {
    type_foreign_text(manager, account);
    press_foreign_key(manager, 28);
    type_foreign_text(manager, "hunter2");
    press_foreign_key(manager, 28);
}

#[test]
fn foreign_uid_session_helper_entry() {
    let Ok(socket) = std::env::var("SEATLOOM_SESSION_CTL") else {
        return;
    };
    let request_json = std::env::var("SEATLOOM_SESSION_REQUEST").expect("session request");
    let result = PathBuf::from(std::env::var("SEATLOOM_SESSION_RESULT").expect("session result"));
    let done = PathBuf::from(std::env::var("SEATLOOM_SESSION_DONE").expect("session done"));
    let request: ControlRequest = serde_json::from_str(&request_json).expect("parse request");
    let mut stream = UnixStream::connect(socket).expect("session control connect");
    write_request(&mut stream, &request).expect("write prepare launch");
    let response = read_response(&mut stream)
        .expect("read prepare response")
        .expect("prepare response");
    fs::write(
        &result,
        serde_json::to_string(&response).expect("response json"),
    )
    .expect("write result");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

#[test]
fn foreign_uid_protocol_peer_entry() {
    let Ok(wayland) = std::env::var("SEATLOOM_PEER_WAYLAND") else {
        return;
    };
    let gate = PathBuf::from(std::env::var("SEATLOOM_PEER_GATE").expect("gate"));
    let ready = PathBuf::from(std::env::var("SEATLOOM_PEER_READY").expect("ready"));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !gate.exists() {
        assert!(Instant::now() < deadline, "app peer gate timeout");
        thread::sleep(Duration::from_millis(5));
    }
    let mut stream =
        exercise_wayland(Path::new(&wayland)).expect("real confirmed Wayland handshake");
    fs::write(&ready, b"ready").expect("write ready");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => process::exit(42),
        other => panic!("protocol peer must observe EOF, got {other:?}"),
    }
}

fn wl_message(object: u32, opcode: u32, payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&object.to_ne_bytes());
    out.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
    out.extend_from_slice(payload);
    out
}

fn wl_string(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let length = bytes.len() + 1;
    let mut out = Vec::new();
    out.extend_from_slice(&(length as u32).to_ne_bytes());
    out.extend_from_slice(bytes);
    out.push(0);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn wl_u32(payload: &[u8], offset: usize) -> Option<u32> {
    let bytes = payload.get(offset..offset + 4)?;
    Some(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn wl_string_at(payload: &[u8], offset: usize) -> Option<(String, usize)> {
    let length = wl_u32(payload, offset)? as usize;
    if length == 0 {
        return None;
    }
    let body_end = offset.checked_add(4)?.checked_add(length)?;
    let body = payload.get(offset + 4..body_end)?;
    if *body.last()? != 0 {
        return None;
    }
    let value = std::str::from_utf8(&body[..body.len() - 1])
        .ok()?
        .to_string();
    Some((value, offset + ((4 + length + 3) & !3)))
}

fn read_wl(stream: &mut UnixStream) -> io::Result<(u32, u32, Vec<u8>)> {
    let mut header = [0u8; 8];
    stream.read_exact(&mut header)?;
    let object = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
    let word = u32::from_ne_bytes([header[4], header[5], header[6], header[7]]);
    let size = (word >> 16) as usize;
    let opcode = word & 0xffff;
    if !(8..=4096).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Wayland message",
        ));
    }
    let mut payload = vec![0u8; size - 8];
    stream.read_exact(&mut payload)?;
    Ok((object, opcode, payload))
}

fn exercise_wayland(socket: &Path) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(&wl_message(1, 0, &2u32.to_ne_bytes()))?;
    let mut saw_done = false;
    let mut saw_delete = false;
    while !(saw_done && saw_delete) {
        let (object, opcode, payload) = read_wl(&mut stream)?;
        if object == 2 && opcode == 0 {
            assert!(wl_u32(&payload, 0).unwrap_or(0) != 0);
            saw_done = true;
        } else if object == 1 && opcode == 1 {
            saw_delete = true;
        }
    }
    stream.write_all(&wl_message(1, 1, &3u32.to_ne_bytes()))?;
    let (object, opcode, global) = read_wl(&mut stream)?;
    assert_eq!((object, opcode), (3, 0));
    let name = wl_u32(&global, 0).expect("global name");
    let (interface, next) = wl_string_at(&global, 4).expect("global interface");
    let version = wl_u32(&global, next).expect("global version");
    assert_eq!(interface, "wl_compositor");
    let mut bind = Vec::new();
    bind.extend_from_slice(&name.to_ne_bytes());
    bind.extend_from_slice(&wl_string(&interface));
    bind.extend_from_slice(&version.min(4).to_ne_bytes());
    bind.extend_from_slice(&4u32.to_ne_bytes());
    stream.write_all(&wl_message(3, 0, &bind))?;
    stream.write_all(&wl_message(4, 0, &5u32.to_ne_bytes()))?;
    stream.write_all(&wl_message(5, 3, &6u32.to_ne_bytes()))?;
    stream.write_all(&wl_message(5, 6, &[]))?;
    let mut callback_done = false;
    let mut callback_deleted = false;
    while !(callback_done && callback_deleted) {
        let (object, opcode, payload) = read_wl(&mut stream)?;
        if object == 6 && opcode == 0 {
            assert!(wl_u32(&payload, 0).unwrap_or(0) != 0);
            callback_done = true;
        } else if object == 1 && opcode == 1 {
            callback_deleted = true;
        }
    }
    Ok(stream)
}

#[test]
fn foreign_uid_formal_logout_entry() {
    let Ok(foreign_uid) = std::env::var("SEATLOOM_FOREIGN_UID") else {
        return;
    };
    let foreign_uid: u32 = foreign_uid.parse().expect("foreign uid");
    assert_ne!(foreign_uid, 0);
    let host_bin =
        PathBuf::from(std::env::var("SEATLOOM_FOREIGN_HOST_BIN").expect("host binary path"));
    let test_bin =
        PathBuf::from(std::env::var("SEATLOOM_FOREIGN_TEST_BIN").expect("test binary path"));
    let staged_dir = PathBuf::from(std::env::var("SEATLOOM_FOREIGN_DIR").expect("staged dir"));
    let display_min: u32 = std::env::var("SEATLOOM_FOREIGN_DISPLAY_MIN")
        .expect("display min")
        .parse()
        .expect("display min number");
    if !setup_foreign_namespace_runtime() {
        process::exit(77);
    }
    if let Err(error) = drop_to_service_launch_caps() {
        eprintln!(
            "MISSING_EVIDENCE: domain_host_foreign_uid: capability constraint failed: {error}"
        );
        process::exit(77);
    }
    let dir = tempfile::tempdir_in("/tmp").expect("daemon runtime dir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("runtime dir mode");
    let pid = process::id();
    let handle = start_with_domain_host_launch(
        DaemonConfig {
            producer_socket: dir.path().join("producer.sock"),
            control_socket: dir.path().join("control.sock"),
            seat: SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            },
            authority_uid: getuid().as_raw(),
            trusted_supervisor: Some(SupervisorBinding {
                pid,
                start_time: process_start_time(pid).expect("supervisor start"),
                uid: getuid().as_raw(),
            }),
        },
        DomainHostLaunch {
            executable: host_bin,
            settings_entry: None,
            display_min,
            display_max: display_min + 20,
            attach_timeout: Duration::from_secs(5),
            stop_timeout: Duration::from_secs(2),
        },
    )
    .expect("daemon starts");

    let mut manager = DisplayManager::with_authority(
        handle.engine(),
        vec![DisplayOutput {
            output_id: 1,
            width: 640,
            height: 480,
        }],
        DisplayManagerConfig {
            host_label: "foreign-logout".to_string(),
            seat_name: "seat0".to_string(),
            pam_service: "seatloom".to_string(),
            session_command: Some(PathBuf::from("/usr/libexec/seatloom-session")),
            session_args: Vec::new(),
            input_available: true,
            rescue_available: false,
            osk_available: false,
            preparation_timeout: Duration::from_secs(5),
            auth_timeout: Duration::from_secs(5),
            login_accept_timeout: Duration::from_secs(5),
            config_generation: "deployment".to_string(),
        },
        Some(Arc::new(ForeignUidAuth) as Arc<dyn Authenticator>),
        Some(Arc::new(ForeignUidLauncher) as Arc<dyn SessionLauncher>),
        handle.trusted_input_handle(),
        Some(handle.display_commands()),
        handle.revocation_authority(),
    );
    manager.set_domain_hosts(handle.domain_hosts());
    manager.start().expect("display manager start");
    submit_foreign_credentials(&mut manager, "alice");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        manager.poll();
        if manager.greeter_phase() == seatloom_core::GreeterPhase::Preparing
            && manager.active_session().is_some()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "foreign-UID login did not reach preparing: {:?}",
            manager.greeter_phase()
        );
        thread::sleep(Duration::from_millis(10));
    }
    let login = 1u64;
    let domain = 1u64;
    let deadline = Instant::now() + Duration::from_secs(15);
    let (
        host_identity,
        host_generation,
        wayland_path,
        x11_path,
        xauthority_path,
        authority_generation,
        revision,
    ) = loop {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        if let Some(record) = guard.current_host(domain) {
            if let Some(identity) = record.process {
                let public = record.endpoints.public();
                if public
                    .iter()
                    .filter(|endpoint| endpoint.state == EndpointState::Ready)
                    .count()
                    == 2
                {
                    let wayland = public
                        .iter()
                        .find(|endpoint| endpoint.protocol == Protocol::Wayland)
                        .and_then(|endpoint| endpoint.address.clone())
                        .expect("wayland address");
                    let x11_display: u32 = public
                        .iter()
                        .find(|endpoint| endpoint.protocol == Protocol::X11)
                        .and_then(|endpoint| endpoint.address.clone())
                        .expect("x11 address")
                        .trim_start_matches(':')
                        .parse()
                        .expect("x11 display");
                    let xauthority = public
                        .iter()
                        .find(|endpoint| endpoint.protocol == Protocol::X11)
                        .and_then(|endpoint| endpoint.xauthority_path.clone())
                        .expect("xauthority path");
                    let authority = guard.authority_view(domain);
                    break (
                        identity,
                        record.generation,
                        PathBuf::from(wayland),
                        x11_socket_path(Path::new("/tmp/.X11-unix"), x11_display),
                        PathBuf::from(xauthority),
                        authority.authority_generation,
                        authority.revision,
                    );
                }
            }
        }
        drop(guard);
        assert!(
            Instant::now() < deadline,
            "supervised foreign host did not publish both endpoints"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(host_identity.uid, 1);

    let artifacts = staged_dir.join(format!("artifacts-{display_min}"));
    fs::create_dir_all(&artifacts).expect("artifacts dir");
    fs::set_permissions(&artifacts, fs::Permissions::from_mode(0o777)).expect("artifacts mode");
    let result = artifacts.join("session-result.json");
    let session_done = artifacts.join("session-done");
    let _ = fs::remove_file(&result);
    let _ = fs::remove_file(&session_done);
    let prepare = ControlRequest::PrepareLaunch {
        session_instance: 7,
        request: LaunchRequest {
            login_instance: login,
            login_generation: 1,
            domain,
            launch_id: LaunchId::random(),
            host_generation,
            authority_generation,
            revision,
            endpoint: None,
        },
    };
    let mut session_child = Command::new(&test_bin)
        .args(["--exact", "foreign_uid_session_helper_entry", "--nocapture"])
        .env("SEATLOOM_SESSION_CTL", handle.session_control_path())
        .env(
            "SEATLOOM_SESSION_REQUEST",
            serde_json::to_string(&prepare).expect("prepare json"),
        )
        .env("SEATLOOM_SESSION_RESULT", &result)
        .env("SEATLOOM_SESSION_DONE", &session_done)
        .uid(1)
        .gid(1)
        .spawn()
        .expect("spawn session helper");
    let session_pid = session_child.id();
    let binding = SessionBinding {
        session_instance: 7,
        login_instance: login,
        login_generation: 1,
        domain,
        uid: 1,
        role: SessionRole::SessionLauncher,
        supervisor_instance: process_group(session_pid).expect("session group"),
        pid: session_pid,
        start_time: process_start_time(session_pid).expect("session start"),
    };
    let bound = handle.control_request(ControlRequest::BindSessionRole { binding });
    assert!(
        matches!(bound, ControlResponse::Ok { .. }),
        "bind session failed: {bound:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !result.exists() {
        assert!(
            Instant::now() < deadline,
            "session helper did not prepare the launch"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let response: ControlResponse =
        serde_json::from_str(&fs::read_to_string(&result).expect("session helper result"))
            .expect("parse prepare response");
    let prepared: PreparedLaunch = match response {
        ControlResponse::Launch { json } => serde_json::from_str(&json).expect("prepared launch"),
        other => panic!("prepare launch failed: {other:?}"),
    };

    let gate = artifacts.join("app-gate");
    let ready = artifacts.join("app-ready");
    let _ = fs::remove_file(&gate);
    let _ = fs::remove_file(&ready);
    let mut app_peer = Command::new(&test_bin)
        .args(["--exact", "foreign_uid_protocol_peer_entry", "--nocapture"])
        .env("SEATLOOM_PEER_WAYLAND", &wayland_path)
        .env("SEATLOOM_PEER_GATE", &gate)
        .env("SEATLOOM_PEER_READY", &ready)
        .uid(1)
        .gid(1)
        .spawn()
        .expect("spawn protocol peer");
    let app_pid = app_peer.id();
    let confirmed = handle.control_request(ControlRequest::ConfirmLaunch {
        slot: prepared.launch_slot,
        process_pid: app_pid,
        process_start_time: process_start_time(app_pid).expect("app start"),
        process_uid: 1,
        supervised_instance: process_group(app_pid).expect("app group"),
    });
    assert!(
        matches!(confirmed, ControlResponse::Ok { .. }),
        "confirm launch failed: {confirmed:?}"
    );
    fs::write(&gate, b"go").expect("open app gate");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "protocol peer did not complete its handshake"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // Drive the real display-manager logout entry. The settled generation's
    // private lane closes; the host exits, the connected protocol peer sees
    // EOF, both listeners and its authority file disappear, and no successor
    // is rebuilt.
    assert!(
        handle.display_commands().enqueue(DisplayCommand::Logout),
        "queue logout"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        manager.poll();
        let state = handle.engine().lock().expect("engine").system().state();
        if !matches!(
            state,
            seatloom_core::SeatState::Preparing | seatloom_core::SeatState::Desktop
        ) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "display-manager logout did not commit"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = app_peer.try_wait().expect("try wait app peer") {
            assert_eq!(
                status.code(),
                Some(42),
                "protocol peer must observe real EOF after logout: {status}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connected protocol peer did not observe EOF after logout"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while verify_process_instance(
        host_identity.pid,
        host_identity.start_time,
        host_identity.uid,
    ) {
        assert!(
            Instant::now() < deadline,
            "foreign-UID host did not exit after logout"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while wayland_path.exists() || x11_path.exists() || xauthority_path.exists() {
        assert!(
            Instant::now() < deadline,
            "retired host paths were not removed: wayland={} x11={} xauthority={}",
            wayland_path.exists(),
            x11_path.exists(),
            xauthority_path.exists()
        );
        thread::sleep(Duration::from_millis(20));
    }
    {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert!(guard.current_host(domain).is_none());
        assert!(guard.supervisor().scope(domain).is_none());
    }
    thread::sleep(Duration::from_millis(300));
    {
        let hosts = handle.domain_hosts();
        let guard = hosts.lock().expect("domain hosts");
        assert!(
            guard.current_host(domain).is_none(),
            "logout must not rebuild the retired host"
        );
    }
    let engine = handle.engine();
    let engine = engine.lock().expect("engine");
    assert!(!engine.input_gate(domain).ordinary_input_open);
    assert!(engine.active_producer(domain).is_none());
    drop(engine);
    let _ = fs::write(&session_done, b"done");
    let _ = session_child.wait();
    let _ = app_peer.wait();
}
