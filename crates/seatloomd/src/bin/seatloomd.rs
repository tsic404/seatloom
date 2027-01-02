use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use seatloom_core::{
    Authenticator, BackendError, DrmKmsBackend, DrmKmsDevice, HeadlessBackend, LibInputSource,
    OutputConfig, PresentationBackend, SeatConfig, SeatDevice, SeatDeviceOpener, SeatSession,
    SessionEvent, SessionRequest, SystemClock,
};
use seatloomd::deployment::DeploymentConfig;
use seatloomd::display_manager::{DisplayManagerConfig, DisplayOutput};
use seatloomd::multi_seat::{
    device_identity, logical_seats, shared_card_seats, SeatRuntime, SeatSpec, SeatSupervisor,
};
use seatloomd::{
    apply_composition_mode, input_startup_for_devices, pump_input, InputStartup,
    DEFAULT_COMPOSITION_MODE,
};
#[derive(Debug, Parser, Clone)]
#[command(
    name = "seatloomd",
    version,
    about = "Seatloom system compositor daemon"
)]
struct Args {
    /// Producer protocol endpoint path.
    #[arg(long, default_value = "/run/seatloom/runtime/producer.sock")]
    producer_socket: PathBuf,

    /// Control-plane endpoint path.
    #[arg(long, default_value = "/run/seatloom/runtime/control.sock")]
    control_socket: PathBuf,

    /// Protected input authority endpoint path. Managed deployments use the
    /// fixed system path when this option is omitted; the legacy local path
    /// exposes the authority endpoint only when explicitly requested.
    #[arg(long)]
    input_authority_socket: Option<PathBuf>,

    /// UID allowed to call the control plane.
    #[arg(long, default_value_t = seatloomd::server::default_authority_uid())]
    authority_uid: u32,

    /// Complete deployment list of Seatloom logical Seats. Repeatable; there
    /// is no implicit seat0 and Seat names are not logind/udev identities.
    #[arg(long = "seat", value_name = "NAME")]
    seat: Vec<String>,

    /// Optional allowlist filter over discovered/deployment Seats. Empty uses
    /// the complete discovered set; unmatched names are refused.
    #[arg(long = "seat-name", value_name = "NAME")]
    seat_name: Vec<String>,

    /// Per-Seat DRM card override as SEAT=PATH (repeatable).
    #[arg(long = "seat-device", value_name = "SEAT=PATH")]
    seat_device: Vec<String>,

    /// Output as `alias=WIDTHxHEIGHT`, repeatable.
    #[arg(long, value_delimiter = ',', default_value = "primary=1920x1080")]
    output: Vec<String>,

    /// Output backend: auto, drm or headless.
    #[arg(long, default_value = "auto")]
    backend: String,

    /// Presentation path advertised to the engine: direct, plane or full.
    #[arg(long, default_value = DEFAULT_COMPOSITION_MODE)]
    composition_mode: String,

    /// DRM card node used by the real KMS backend.
    #[arg(long, default_value = "/dev/dri/card0")]
    drm_device: PathBuf,

    /// Device session backend: auto, libseat or none.
    #[arg(long, default_value = "auto")]
    session: String,

    /// Input backend: auto, libinput or none.
    #[arg(long, default_value = "auto")]
    input: String,

    /// Optional file written with `ready` once both endpoints are listening.
    #[arg(long)]
    ready_file: Option<PathBuf>,

    /// Attempt to enable a capability tier (repeatable). A tier that is not
    /// frozen and proven is refused and the daemon does not start with it.
    #[arg(long = "enable-tier", value_name = "TIER")]
    enable_tier: Vec<String>,

    /// Print the build and package identity as JSON, then exit.
    #[arg(long)]
    package_identity: bool,

    /// Print the support matrix for the configured deployment as JSON, then
    /// exit. The running daemon reports the authoritative view on its control
    /// plane.
    #[arg(long)]
    support_info: bool,

    /// Run the built-in display manager: present the trusted Greeter on the
    /// operating output and authenticate through the system login authority.
    #[arg(long)]
    display_manager: bool,

    /// PAM service used by the built-in display manager.
    #[arg(long, default_value = "seatloom")]
    pam_service: String,

    /// Deployment-configured session supervisor launched after login.
    /// Required with `--display-manager`; seatloom has no built-in default.
    #[arg(long)]
    session_command: Option<PathBuf>,

    /// Extra argument passed to the session agent (repeatable).
    #[arg(long = "session-arg", value_name = "ARG")]
    session_args: Vec<String>,

    /// Host label shown beside the trusted Seat identity.
    #[arg(long)]
    host_label: Option<String>,

    /// Protected release deployment configuration for the managed display
    /// manager path (C-R6-P). Required with `--display-manager`; missing or
    /// invalid values fail closed as `unconfigured` with no defaults.
    #[arg(long)]
    deployment_config: Option<PathBuf>,

    /// Narrow per-Seat session-anchor entry. Reads the supervised startup
    /// invocation from `INVOCATION_ID` (or the supervisor test variable) and
    /// exits after the handoff.
    #[arg(long)]
    session_anchor: bool,

    /// Narrow bootstrap entry launched by the static per-seat template. It
    /// spawns the anchor, holds its pidfd and releases PAM only after the
    /// supervisor committed the started record.
    #[arg(long)]
    session_bootstrap: bool,

    /// Full systemd unit instance name passed by the template (`%N`).
    #[arg(long)]
    unit_instance: Option<String>,
}

fn parse_outputs(specs: &[String]) -> Vec<OutputConfig> {
    let mut outputs = Vec::new();
    for spec in specs {
        let (alias, geometry) = spec
            .split_once('=')
            .unwrap_or_else(|| panic!("output {spec} must be alias=WIDTHxHEIGHT"));
        let (width, height) = geometry
            .split_once('x')
            .unwrap_or_else(|| panic!("output {spec} geometry must be WIDTHxHEIGHT"));
        let width: u32 = width
            .parse()
            .unwrap_or_else(|err| panic!("output {spec} width is invalid: {err}"));
        let height: u32 = height
            .parse()
            .unwrap_or_else(|err| panic!("output {spec} height is invalid: {err}"));
        outputs.push(OutputConfig::standard(alias, width, height));
    }
    outputs
}
/// Evaluate `--enable-tier` requests against the effective state this process
/// can know before any input device is opened. `input.v1` is negotiated from
/// the live input state at connect time, so it is refused here as
/// `not_effective` instead of reported enabled.
fn apply_tier_requests(requests: &[String]) -> Result<Vec<String>, String> {
    let mut accepted = Vec::new();
    for wire in requests {
        let decision = seatloom_core::TierDecision::from_request(wire, false);
        if decision.announced {
            accepted.push(decision.wire.clone());
            continue;
        }
        return Err(format!(
            "capability {} refused: not announced status={} reason={} (unlift: {}); omit --enable-tier to run the proven buffer.v1 path",
            decision.wire,
            decision.status,
            decision.reason.unwrap_or("unknown"),
            decision.unlift
        ));
    }
    Ok(accepted)
}

fn drm_backend(
    device: &Path,
    outputs: &[OutputConfig],
    opener: Option<SeatDeviceOpener>,
    clock: Arc<SystemClock>,
) -> Result<Box<dyn PresentationBackend>, BackendError> {
    let opener = opener.map(|opener| {
        Arc::new(move |path: &Path| opener.open_device(path))
            as Arc<dyn Fn(&Path) -> Result<SeatDevice, BackendError> + Send + Sync>
    });
    let device = DrmKmsDevice::open(device, outputs, clock.clone(), opener)?;
    Ok(Box::new(DrmKmsBackend::new(Box::new(device), clock)))
}

fn apply_session_disabled(
    engine: &mut seatloom_core::Engine,
    mut stop_scanout: impl FnMut(&mut seatloom_core::Engine, u64) -> Result<(), BackendError>,
    mut set_session: impl FnMut(&mut seatloom_core::Engine, bool) -> Result<(), BackendError>,
) -> bool {
    let mut stop_failed = false;
    for output_id in engine.output_ids() {
        if stop_scanout(engine, output_id).is_err() {
            stop_failed = true;
        }
    }
    let disabled = match set_session(engine, false) {
        Ok(()) => true,
        Err(err) => {
            eprintln!("seatloomd: session disable: {err}");
            false
        }
    };
    if disabled && !stop_failed {
        let step = engine.system_mut().suspend();
        step.state == seatloom_core::SeatState::Paused
    } else {
        // A failed stop or disable leaves the device state unproven. The
        // design requires quarantine, not a fabricated Paused/recovered Seat.
        engine.system_mut().quarantine();
        for output_id in engine.output_ids() {
            engine.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
        }
        false
    }
}

fn apply_session_enabled(
    engine: &mut seatloom_core::Engine,
    mut set_session: impl FnMut(&mut seatloom_core::Engine, bool) -> Result<(), BackendError>,
) -> bool {
    match set_session(engine, true) {
        Ok(()) => true,
        Err(err) => {
            eprintln!("seatloomd: session enable: {err}");
            false
        }
    }
}

fn apply_session_event(
    engine: &mut seatloom_core::Engine,
    event: SessionEvent,
    defer_resume: bool,
    stop_scanout: impl FnMut(&mut seatloom_core::Engine, u64) -> Result<(), BackendError>,
    set_session: impl FnMut(&mut seatloom_core::Engine, bool) -> Result<(), BackendError>,
) -> SessionOutcome {
    match event {
        SessionEvent::Disabled => {
            let healthy = apply_session_disabled(engine, stop_scanout, set_session);
            SessionOutcome {
                healthy,
                device_reprobed: false,
                device_generation: engine.system().device_generation(),
                pending_resume: None,
            }
        }
        SessionEvent::Enabled => {
            let device_reprobed = apply_session_enabled(engine, set_session);
            let generation = engine.system().device_generation() + u32::from(device_reprobed);
            let has_login = engine.system().lifecycle().authorized_login().is_some();
            let target = if has_login {
                seatloom_core::ResumeTarget::Recovering
            } else {
                seatloom_core::ResumeTarget::Greeter
            };
            let proof = seatloom_core::DeviceResumeProof {
                device_reprobed,
                new_device_generation: generation,
            };
            let pending_resume = if defer_resume {
                let step = engine.resume_prepare(proof, target);
                (step.state == seatloom_core::SeatState::Paused && step.reason.is_none())
                    .then_some((target, engine.system().device_generation()))
            } else {
                engine.resume(proof, target);
                None
            };
            SessionOutcome {
                healthy: device_reprobed,
                device_reprobed,
                device_generation: engine.system().device_generation(),
                pending_resume,
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SessionOutcome {
    healthy: bool,
    device_reprobed: bool,
    device_generation: u32,
    pending_resume: Option<(seatloom_core::ResumeTarget, u32)>,
}

/// Resolve the startup output configuration shared by `main` and its unit
/// test, so the default CLI policy is exercised without spawning a process.
fn resolve_outputs(args: &Args) -> Result<Vec<OutputConfig>, &'static str> {
    let mut outputs = parse_outputs(&args.output);
    apply_composition_mode(&mut outputs, &args.composition_mode)?;
    Ok(outputs)
}
fn main() {
    let args = Args::parse();
    let outputs = match resolve_outputs(&args) {
        Ok(outputs) => outputs,
        Err(err) => {
            eprintln!("seatloomd: {err}");
            std::process::exit(1);
        }
    };
    if args.package_identity {
        println!("{}", seatloomd::package::identity_json());
        return;
    }
    if args.support_info {
        println!(
            "{}",
            seatloomd::support_info::static_report(&args.backend, &args.composition_mode, &outputs)
        );
        return;
    }
    if args.session_bootstrap {
        let config_path = match args.deployment_config.as_deref() {
            Some(path) if !path.as_os_str().is_empty() => path.to_path_buf(),
            _ => {
                eprintln!(
                    "seatloomd: unconfigured: --session-bootstrap requires --deployment-config from the release"
                );
                std::process::exit(2);
            }
        };
        let unit_instance = match args.unit_instance.clone() {
            Some(value) if !value.is_empty() => value,
            _ => {
                eprintln!(
                    "seatloomd: --session-bootstrap requires --unit-instance from the installed template"
                );
                std::process::exit(2);
            }
        };
        if let Err(err) = seatloomd::anchor::run_bootstrap(&config_path, unit_instance) {
            eprintln!("seatloomd: session bootstrap failed: {err}");
            std::process::exit(1);
        }
        return;
    }
    if args.session_anchor {
        let config_path = match args.deployment_config.as_deref() {
            Some(path) if !path.as_os_str().is_empty() => path.to_path_buf(),
            _ => {
                eprintln!(
                    "seatloomd: unconfigured: --session-anchor requires --deployment-config from the release"
                );
                std::process::exit(2);
            }
        };
        let startup_instance = std::env::var("INVOCATION_ID")
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                std::env::var("SEATLOOM_STARTUP_INSTANCE")
                    .ok()
                    .filter(|value| !value.is_empty())
            });
        let Some(startup_instance) = startup_instance else {
            eprintln!("seatloomd: --session-anchor requires INVOCATION_ID from systemd");
            std::process::exit(2);
        };
        if let Err(err) = seatloomd::anchor::run_anchor(&config_path, startup_instance) {
            eprintln!("seatloomd: session anchor failed: {err}");
            std::process::exit(1);
        }
        return;
    }
    if args.display_manager {
        let config_path = match args.deployment_config.as_deref() {
            Some(path) if !path.as_os_str().is_empty() => path.to_path_buf(),
            _ => {
                eprintln!(
                    "seatloomd: unconfigured: --display-manager requires --deployment-config from the release"
                );
                std::process::exit(2);
            }
        };
        let session_command = match args.session_command.as_deref() {
            Some(command) if !command.as_os_str().is_empty() => command.to_path_buf(),
            _ => {
                eprintln!(
                    "seatloomd: unconfigured: --display-manager requires --session-command pointing to the deployment's session supervisor"
                );
                std::process::exit(2);
            }
        };
        let config = match DeploymentConfig::load(&config_path) {
            Ok(config) => config,
            Err(err) => {
                eprintln!("seatloomd: {err}");
                std::process::exit(2);
            }
        };
        let auth = match seatloom_core::PamAuthenticator::new(&config.user_pam_service) {
            Ok(auth) => Arc::new(auth),
            Err(err) => {
                eprintln!("seatloomd: unconfigured: human login PAM service: {err}");
                std::process::exit(2);
            }
        };
        let result = seatloomd::managed::run_managed_daemon(
            &config_path,
            outputs,
            args.producer_socket.clone(),
            args.control_socket.clone(),
            args.authority_uid,
            Some(auth),
            None,
            session_command,
            args.session_args.clone(),
            args.ready_file.clone(),
            None,
            Some(args.input_authority_socket.clone().unwrap_or_else(|| {
                PathBuf::from(seatloomd::input_authority::INPUT_AUTHORITY_SOCKET)
            })),
        );
        if let Err(err) = result {
            eprintln!("seatloomd: managed deployment failed: {err}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(err) = apply_tier_requests(&args.enable_tier) {
        eprintln!("seatloomd: {err}");
        std::process::exit(2);
    }
    let clock = Arc::new(SystemClock);
    let mut configured_seats = args.seat.clone();
    if configured_seats.is_empty() {
        if let Ok(value) = std::env::var("SEATLOOM_SEATS") {
            configured_seats = value
                .split(',')
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
                .collect();
        }
    }
    let mut specs = match logical_seats(&configured_seats, &args.seat_name) {
        Ok(specs) => specs,
        Err(err) => {
            eprintln!("seatloomd: {err}");
            std::process::exit(2);
        }
    };
    // Restart reconciliation (C-87-R4/R6): a seat whose previous life was
    // removed is re-admitted under a fresh opaque reference and generation,
    // quarantined while the old removal obligations are still unsettled.
    let seat_state = match seatloomd::seat_state::SeatStateStore::open(&args.control_socket) {
        Ok(store) => Arc::new(std::sync::Mutex::new(store)),
        Err(err) => {
            eprintln!("seatloomd: seat state unavailable: {err}");
            std::process::exit(1);
        }
    };
    let mut admissions = std::collections::BTreeMap::new();
    for spec in specs.iter_mut() {
        let admission = seat_state
            .lock()
            .expect("seat state lock")
            .admit(&spec.name);
        spec.seat_id = admission.seat_id;
        admissions.insert(spec.name.clone(), admission);
    }
    let seat_ledger = match seatloomd::seat_state::SeatLedger::start(seat_state.clone()) {
        Ok(ledger) => Arc::new(ledger),
        Err(err) => {
            eprintln!("seatloomd: seat ledger unavailable: {err}");
            std::process::exit(1);
        }
    };
    let card_overrides = parse_seat_devices(&args.seat_device);
    let initial_total = specs.len();
    let physical_requested = args.backend != "headless" || args.input != "none";
    if physical_requested && initial_total > 1 {
        for spec in &specs {
            if !card_overrides.contains_key(&spec.name) {
                eprintln!(
                    "seatloomd: physical multi-Seat deployment requires a DRM mapping for every Seat (missing {}); set --seat-device or SEATLOOM_SEAT_DEVICES",
                    spec.name
                );
                std::process::exit(2);
            }
        }
    }
    let cards = specs
        .iter()
        .map(|spec| {
            if args.backend == "headless" {
                (spec.seat_id, None)
            } else {
                let card = card_overrides.get(&spec.name).cloned().or_else(|| {
                    if initial_total <= 1 && card_overrides.is_empty() {
                        Some(args.drm_device.clone())
                    } else {
                        None
                    }
                });
                (spec.seat_id, card.map(|card| device_identity(&card)))
            }
        })
        .collect::<Vec<_>>();
    let shared_cards = shared_card_seats(&cards);
    // The formal `--display-manager` path returns through `managed::` before
    // this point; this legacy path never authenticates.
    let auth: Option<Arc<dyn Authenticator>> = None;
    let host_label = args.host_label.clone().unwrap_or_else(|| {
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "local".to_string())
    });
    let total = specs.len();
    let internal_authority_uid = nix::unistd::Uid::effective().as_raw();
    // The device session is a host-wide optional physical device-access chain,
    // never the identity or count of Seatloom logical Seats.
    let host_session: Option<Arc<std::sync::Mutex<SeatSession>>> = if args.session == "none" {
        None
    } else {
        match SeatSession::open_host() {
            Ok(session) => Some(Arc::new(std::sync::Mutex::new(session))),
            Err(err) if args.session == "libseat" => {
                eprintln!("seatloomd: host device session unavailable: {err}");
                std::process::exit(1);
            }
            Err(err) => {
                eprintln!(
                    "seatloomd: host device session unavailable ({err}); logical Seats use deployment device permissions"
                );
                None
            }
        }
    };
    let launcher = SeatLauncher {
        args: args.clone(),
        outputs: outputs.clone(),
        clock: clock.clone(),
        auth: auth.clone(),
        host_label: host_label.clone(),
        internal_authority_uid,
        card_overrides,
        host_session: host_session.clone(),
    };
    let mut supervisor = SeatSupervisor::new(args.control_socket.clone(), args.authority_uid);
    let mut workers = Vec::new();
    let mut announced = Vec::new();
    let mut any_input_enabled = false;
    let mut any_greeter_ready = false;
    for spec in &specs {
        let admission = admissions.get(&spec.name).cloned();
        let quarantined = shared_cards.contains(&spec.seat_id)
            || admission
                .as_ref()
                .is_some_and(|admission| admission.quarantined);
        if let Some(outcome) = launcher.launch(spec, total, quarantined) {
            if let Some(admission) = admission.as_ref() {
                if admission.seat_generation > 1 {
                    let engine = outcome.runtime.engine();
                    let mut engine = engine.lock().expect("engine lock");
                    if !engine.reissue_generation(admission.seat_generation - 1) {
                        eprintln!(
                            "seatloomd: seat {}: could not install generation {}",
                            spec.name, admission.seat_generation
                        );
                    }
                }
            }
            outcome.runtime.attach_seat_ledger(seat_ledger.clone());
            add_seat(
                &mut supervisor,
                &mut workers,
                &mut announced,
                &mut any_input_enabled,
                &mut any_greeter_ready,
                spec,
                outcome,
            );
        }
    }
    if supervisor.seats().count() == 0 {
        eprintln!("seatloomd: no proven Seat could be started");
        std::process::exit(1);
    }
    if let Err(err) = supervisor.start_public_control() {
        eprintln!("seatloomd: control endpoint: {err}");
        std::process::exit(1);
    }
    if let Some(socket) = args.input_authority_socket.as_deref() {
        if let Err(err) = supervisor.start_input_authority(socket) {
            eprintln!("seatloomd: input authority endpoint: {err}");
            std::process::exit(1);
        }
    }
    if let Some(path) = args.ready_file.as_deref() {
        let input_state = if any_input_enabled {
            "enabled"
        } else {
            "disabled"
        };
        let greeter = if !args.display_manager || any_greeter_ready {
            "ready"
        } else {
            "unavailable"
        };
        let _ = std::fs::write(
            path,
            format!(
                "ready\ninput={input_state}\ngreeter={greeter}\nseats={}\n",
                supervisor.seats().count()
            ),
        );
    }
    println!(
        "seatloomd: listening control={} seats={}",
        args.control_socket.display(),
        supervisor.seats().count()
    );
    for line in &announced {
        println!("{line}");
    }
    let first = supervisor
        .seats()
        .next()
        .expect("at least one Seat")
        .engine();
    let tiers = first
        .lock()
        .expect("engine lock")
        .announced_capabilities()
        .join(" ");
    println!("seatloomd: capability tiers announced: {tiers}");

    std::thread::Builder::new()
        .name("seatloomd-signal".to_string())
        .spawn(|| {
            for sig in [nix::libc::SIGTERM, nix::libc::SIGINT] {
                // SAFETY: a simple signal handler that only stores a boolean is
                // async-signal-safe.
                unsafe {
                    let _ = nix::libc::signal(
                        sig,
                        stop_handler as *const () as nix::libc::sighandler_t,
                    );
                }
            }
            while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })
        .expect("spawn signal thread");
    while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    supervisor.stop();
    for worker in workers {
        let _ = worker.join();
    }
}

struct LaunchOutcome {
    runtime: SeatRuntime,
    session: Option<Arc<std::sync::Mutex<SeatSession>>>,
    input_source: Option<LibInputSource>,
    input_enabled: bool,
    greeter_ready: bool,
}

struct SeatLauncher {
    args: Args,
    outputs: Vec<OutputConfig>,
    clock: Arc<SystemClock>,
    auth: Option<Arc<dyn Authenticator>>,
    host_label: String,
    internal_authority_uid: u32,
    card_overrides: std::collections::BTreeMap<String, PathBuf>,
    host_session: Option<Arc<std::sync::Mutex<SeatSession>>>,
}

impl SeatLauncher {
    fn card_path(&self, seat_name: &str, total_hint: usize) -> Option<PathBuf> {
        if self.args.backend == "headless" {
            return None;
        }
        if let Some(path) = self.card_overrides.get(seat_name) {
            return Some(path.clone());
        }
        // A physical multi-Seat deployment must map every Seat explicitly;
        // falling back to one global card would fabricate a shared-card
        // conflict for independent Seats or silently hide it for duplicates.
        if total_hint <= 1 && self.card_overrides.is_empty() {
            return Some(self.args.drm_device.clone());
        }
        None
    }

    fn card_identity(
        &self,
        seat_name: &str,
        total_hint: usize,
    ) -> Option<seatloomd::multi_seat::DeviceIdentity> {
        self.card_path(seat_name, total_hint)
            .map(|path| device_identity(&path))
    }

    fn open_drm_backend(
        &self,
        card: &Path,
        outputs: &mut Vec<OutputConfig>,
    ) -> Result<(Box<dyn PresentationBackend>, bool), BackendError> {
        if let Some(session) = &self.host_session {
            let attempt_outputs = outputs.clone();
            match drm_backend(
                card,
                &attempt_outputs,
                Some(session.lock().expect("host session").opener()),
                self.clock.clone(),
            ) {
                Ok(backend) => {
                    *outputs = attempt_outputs;
                    return Ok((backend, true));
                }
                Err(err) => {
                    eprintln!(
                        "seatloomd: host device session DRM open failed for {} ({err}); trying deployment device permissions",
                        card.display()
                    );
                }
            }
        }
        let direct_outputs = outputs.clone();
        let backend = drm_backend(card, &direct_outputs, None, self.clock.clone())?;
        *outputs = direct_outputs;
        Ok((backend, false))
    }

    fn launch(
        &self,
        spec: &SeatSpec,
        total_hint: usize,
        quarantined: bool,
    ) -> Option<LaunchOutcome> {
        let physical = self.args.backend != "headless" || self.args.input != "none";
        let card = match self.card_path(&spec.name, total_hint) {
            Some(card) => card,
            None if physical => {
                eprintln!(
                    "seatloomd: seat {}: no DRM mapping for physical Seat; provide --seat-device or SEATLOOM_SEAT_DEVICES for every Seat",
                    spec.name
                );
                return None;
            }
            None => PathBuf::from("headless"),
        };
        let mut seat_outputs = self.outputs.clone();
        let mut used_host_session = false;
        let backend: Box<dyn PresentationBackend> = if quarantined {
            eprintln!(
                "seatloomd: seat {} starts quarantined (shared DRM card {} or unsettled removal obligations)",
                spec.name,
                card.display()
            );
            Box::new(HeadlessBackend::new(self.clock.clone()))
        } else {
            match self.args.backend.as_str() {
                "headless" => {
                    eprintln!(
                        "seatloomd: seat {}: headless stand-in selected; no physical KMS evidence",
                        spec.name
                    );
                    Box::new(HeadlessBackend::new(self.clock.clone()))
                }
                "drm" => match self.open_drm_backend(&card, &mut seat_outputs) {
                    Ok((backend, used_host)) => {
                        used_host_session = used_host;
                        backend
                    }
                    Err(err) => {
                        eprintln!(
                            "seatloomd: seat {}: DRM backend unavailable: {err}",
                            spec.name
                        );
                        return None;
                    }
                },
                "auto" => match self.open_drm_backend(&card, &mut seat_outputs) {
                    Ok((backend, used_host)) => {
                        used_host_session = used_host;
                        backend
                    }
                    Err(err) => {
                        eprintln!(
                            "seatloomd: seat {}: real DRM backend unavailable ({err}); falling back to headless stand-in (no physical evidence)",
                            spec.name
                        );
                        Box::new(HeadlessBackend::new(self.clock.clone()))
                    }
                },
                other => {
                    eprintln!("seatloomd: unknown backend {other}");
                    std::process::exit(1);
                }
            }
        };
        let opener = if used_host_session {
            self.host_session
                .as_ref()
                .map(|session| session.lock().expect("host session").opener())
        } else {
            None
        };
        let mut input_source = None;
        let input_startup = if quarantined || self.args.input == "none" {
            InputStartup::Disabled
        } else {
            match LibInputSource::open(&spec.name, opener) {
                Ok(mut source) => {
                    let devices = source
                        .probe_devices(std::time::Duration::from_millis(250))
                        .unwrap_or_default();
                    let policy = input_startup_for_devices(&self.args.input, devices);
                    if devices == 0 {
                        eprintln!(
                            "seatloomd: seat {}: libinput loaded but no input device could be opened; input routing {}",
                            spec.name,
                            if policy == InputStartup::Fatal {
                                "unavailable"
                            } else {
                                "disabled"
                            }
                        );
                    }
                    if policy == InputStartup::Fatal {
                        return None;
                    }
                    if policy == InputStartup::Enabled {
                        input_source = Some(source);
                    }
                    policy
                }
                Err(err) => {
                    let policy = input_startup_for_devices(&self.args.input, 0);
                    if policy == InputStartup::Fatal {
                        eprintln!("seatloomd: seat {}: libinput unavailable: {err}", spec.name);
                        return None;
                    }
                    eprintln!(
                        "seatloomd: seat {}: libinput unavailable ({err}); input routing disabled",
                        spec.name
                    );
                    policy
                }
            }
        };
        let display_outputs = seat_outputs
            .iter()
            .enumerate()
            .map(|(index, output)| DisplayOutput {
                output_id: index as u64 + 1,
                width: output.width,
                height: output.height,
            })
            .collect::<Vec<_>>();
        let display = if self.args.display_manager {
            Some((
                DisplayManagerConfig {
                    host_label: self.host_label.clone(),
                    seat_name: spec.name.clone(),
                    pam_service: self.args.pam_service.clone(),
                    session_command: self.args.session_command.clone(),
                    session_args: self.args.session_args.clone(),
                    input_available: input_startup == InputStartup::Enabled,
                    rescue_available: false,
                    osk_available: false,
                    preparation_timeout: std::time::Duration::from_secs(15),
                    auth_timeout: std::time::Duration::from_secs(30),
                    login_accept_timeout: std::time::Duration::from_secs(30),
                    config_generation: "legacy".to_string(),
                },
                self.auth.clone(),
                None,
                true,
            ))
        } else {
            None
        };
        let producer_socket =
            seat_producer_path(&self.args.producer_socket, spec.seat_id, total_hint);
        let control_socket = seat_internal_control_path(&self.args.control_socket, spec.seat_id);
        let device_card = self
            .card_identity(&spec.name, total_hint)
            .map(|identity| identity.key().to_string());
        let runtime = match SeatRuntime::start(
            spec.clone(),
            SeatConfig {
                seat_id: spec.seat_id,
                outputs: seat_outputs,
            },
            display_outputs,
            backend,
            producer_socket,
            control_socket,
            self.internal_authority_uid,
            self.args.display_manager,
            display,
            quarantined,
            None,
            device_card,
            Some(seatloomd::domain::self_binding()),
            None,
        ) {
            Ok(runtime) => runtime,
            Err(err) => {
                eprintln!("seatloomd: seat {}: {err}", spec.name);
                return None;
            }
        };
        runtime.set_input_enabled(input_startup == InputStartup::Enabled);
        let greeter_ready = runtime.greeter_phase() == Some(seatloom_core::GreeterPhase::Ready);
        Some(LaunchOutcome {
            runtime,
            session: if used_host_session {
                self.host_session.clone()
            } else {
                None
            },
            input_source,
            input_enabled: input_startup == InputStartup::Enabled,
            greeter_ready,
        })
    }
}

fn add_seat(
    supervisor: &mut SeatSupervisor,
    workers: &mut Vec<std::thread::JoinHandle<()>>,
    announced: &mut Vec<String>,
    any_input_enabled: &mut bool,
    any_greeter_ready: &mut bool,
    spec: &SeatSpec,
    outcome: LaunchOutcome,
) {
    *any_input_enabled |= outcome.input_enabled;
    *any_greeter_ready |= outcome.greeter_ready;
    announced.push(format!(
        "seatloomd: seat={} id={} producer={} state={}",
        spec.name,
        spec.seat_id,
        outcome.runtime.producer_path().display(),
        outcome.runtime.state().label()
    ));
    if let Some(session) = outcome.session {
        workers.push(spawn_session_worker(
            spec.seat_id,
            outcome.runtime.engine(),
            session,
        ));
    }
    if let Some(source) = outcome.input_source {
        workers.push(spawn_input_worker(
            spec.seat_id,
            outcome.runtime.input_sink(),
            source,
        ));
    }
    supervisor.add(outcome.runtime);
}

fn parse_seat_devices(entries: &[String]) -> std::collections::BTreeMap<String, PathBuf> {
    let mut devices = std::collections::BTreeMap::new();
    if let Ok(deployment) = std::env::var("SEATLOOM_SEAT_DEVICES") {
        for entry in deployment.split(',') {
            let entry = entry.trim();
            if let Some((seat, path)) = entry.split_once('=') {
                if !seat.is_empty() && !path.is_empty() {
                    devices.insert(seat.to_string(), PathBuf::from(path));
                }
            }
        }
    }
    for entry in entries {
        if let Some((seat, path)) = entry.split_once('=') {
            devices.insert(seat.to_string(), PathBuf::from(path));
        }
    }
    devices
}

fn seat_producer_path(base: &Path, seat_id: u64, total: usize) -> PathBuf {
    if total <= 1 {
        base.to_path_buf()
    } else {
        let mut path = base.as_os_str().to_os_string();
        path.push(format!(".seat-{seat_id}"));
        PathBuf::from(path)
    }
}

fn seat_internal_control_path(base: &Path, seat_id: u64) -> PathBuf {
    let mut path = base.as_os_str().to_os_string();
    path.push(format!(".seat-{seat_id}.internal"));
    PathBuf::from(path)
}

fn spawn_session_worker(
    seat_id: u64,
    engine: Arc<std::sync::Mutex<seatloom_core::Engine>>,
    session: Arc<std::sync::Mutex<SeatSession>>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name(format!("seatloomd-session-{seat_id}"))
        .spawn(move || {
            while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                let events = {
                    let guard = session.lock().expect("host session");
                    let mut events = Vec::new();
                    while let Ok(event) = guard.events().try_recv() {
                        events.push(event);
                    }
                    events
                };
                for event in events {
                    match event {
                        SessionEvent::Disabled => {
                            let outcome = {
                                let mut engine = engine.lock().expect("engine lock");
                                apply_session_event(
                                    &mut engine,
                                    SessionEvent::Disabled,
                                    false,
                                    |engine, output_id| {
                                        engine.stop_output_scanout(output_id).map(|_| ())
                                    },
                                    |engine, enabled| {
                                        let backend = engine.backend_handle();
                                        if enabled {
                                            engine.begin_session_enable().run(&backend)
                                        } else {
                                            let epoch = engine.session_enable_epoch();
                                            engine
                                                .claim_session_disable(epoch)
                                                .map_or(Ok(()), |transition| {
                                                    transition.run(&backend)
                                                })
                                        }
                                    },
                                )
                            };
                            if !outcome.healthy {
                                eprintln!(
                                    "seatloomd: seat {seat_id}: session transition incomplete; keeping the Seat isolated (device_generation={})",
                                    outcome.device_generation
                                );
                            }
                            if let Err(err) = session
                                .lock()
                                .expect("host session")
                                .request(SessionRequest::AcknowledgeDisable)
                            {
                                eprintln!("seatloomd: seat {seat_id}: acknowledge disable: {err}");
                            }
                        }
                        SessionEvent::Enabled => {
                            let outcome = {
                                let mut engine = engine.lock().expect("engine lock");
                                apply_session_event(
                                    &mut engine,
                                    SessionEvent::Enabled,
                                    false,
                                    |engine, output_id| {
                                        engine.stop_output_scanout(output_id).map(|_| ())
                                    },
                                    |engine, enabled| {
                                        let backend = engine.backend_handle();
                                        if enabled {
                                            engine.begin_session_enable().run(&backend)
                                        } else {
                                            let epoch = engine.session_enable_epoch();
                                            engine
                                                .claim_session_disable(epoch)
                                                .map_or(Ok(()), |transition| {
                                                    transition.run(&backend)
                                                })
                                        }
                                    },
                                )
                            };
                            if !outcome.healthy {
                                eprintln!(
                                    "seatloomd: seat {seat_id}: session transition incomplete; keeping the Seat isolated (device_generation={})",
                                    outcome.device_generation
                                );
                            }
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })
        .expect("spawn session monitor")
}

fn spawn_input_worker(
    seat_id: u64,
    sink: seatloomd::DeviceInputSink,
    mut source: LibInputSource,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name(format!("seatloomd-input-{seat_id}"))
        .spawn(move || {
            while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                match pump_input(
                    &mut source,
                    &sink,
                    seat_id,
                    std::time::Duration::from_millis(100),
                ) {
                    Ok(_) => {}
                    Err(err) => {
                        eprintln!("seatloomd: seat {seat_id}: libinput: {err}");
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
            }
        })
        .expect("spawn input monitor")
}

/// Async-signal-safe stop flag used by the signal handler.
static STOPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// SAFETY: the handler only writes an atomic boolean and performs no other
/// work.
extern "C" fn stop_handler(_signal: nix::libc::c_int) {
    STOPPING.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::sync::Mutex;

    use nix::unistd::{pipe, write};
    use seatloom_core::{
        BackendDecision, BackendError, BackendFrame, CredentialSigner, Engine, EngineConfig,
        FlipEvidence, HandleOutcome, Inbound, IssueRequest, LoginGrant, ManualClock, OutputConfig,
        PeerIdentity, PresentationBackend, PresentationPath, ProbedPaths, ScanoutStopEvidence,
        SeatConfig, StaticProcessVerifier, FOURCC_XR24,
    };
    use seatloom_protocol::{
        ActivateProducer, BufferDescriptor, BufferRegistered, Hello, Message, PlaneDesc, Reason,
        Rect, SubmitBuffer, VersionRange,
    };

    const SEAT: u64 = 1;
    const LOGIN: u64 = 42;
    const DOMAIN: u64 = 7;
    const PID: u32 = 100;
    const START: u64 = 555;
    const UID: u32 = 1000;
    const WIDTH: u32 = 640;
    const HEIGHT: u32 = 480;
    const STRIDE: u32 = WIDTH * 4;

    struct ProbeRecoveryBackend {
        probed: Arc<Mutex<ProbedPaths>>,
        next_probed: Arc<Mutex<ProbedPaths>>,
        submits: Arc<Mutex<Vec<PresentationPath>>>,
        next_frame: u64,
    }

    impl PresentationBackend for ProbeRecoveryBackend {
        fn submit(&mut self, frame: &BackendFrame, _storage: &[BorrowedFd<'_>]) -> BackendDecision {
            self.submits.lock().expect("submits").push(frame.path);
            match frame.path {
                PresentationPath::DirectScanout => BackendDecision::Rejected(Reason::Unsupported),
                PresentationPath::FullSystemComposition => {
                    let output_frame_id = self.next_frame;
                    self.next_frame += 1;
                    BackendDecision::Presented(FlipEvidence::FlipConfirmed {
                        path: frame.path,
                        output_frame_id,
                        monotonic_time_ns: output_frame_id,
                        scanout_complete: false,
                        copy_complete: true,
                        layer_ids: frame.trusted_layer_ids.clone(),
                        submission_sequence: frame.snapshot_id,
                    })
                }
                _ => BackendDecision::Rejected(Reason::Unsupported),
            }
        }

        fn probed_paths(&self, output_id: u64) -> Option<ProbedPaths> {
            (output_id == 1).then(|| *self.probed.lock().expect("probed"))
        }

        fn set_session_enabled(&mut self, enabled: bool) -> Result<(), BackendError> {
            if enabled {
                *self.probed.lock().expect("probed") =
                    *self.next_probed.lock().expect("next probe");
            }
            Ok(())
        }

        fn stop_scanout(
            &mut self,
            output_id: u64,
            output_generation: u32,
        ) -> Result<ScanoutStopEvidence, BackendError> {
            Ok(ScanoutStopEvidence {
                output_id,
                output_generation,
                crtc_id: 1,
                crtc_active: false,
                planes: Vec::new(),
                observed_at_ns: 0,
            })
        }
    }

    fn ready_fence() -> OwnedFd {
        let (read, write_end) = pipe().expect("pipe");
        write(write_end.as_fd(), b"x").expect("signal fence");
        drop(write_end);
        read
    }

    struct ProbeHarness {
        engine: Engine,
        conn: u64,
        requests: HashMap<u64, u64>,
        next_probed: Arc<Mutex<ProbedPaths>>,
        submits: Arc<Mutex<Vec<PresentationPath>>>,
    }

    impl ProbeHarness {
        fn new(initial: ProbedPaths) -> Self {
            let probed = Arc::new(Mutex::new(initial));
            let next_probed = Arc::new(Mutex::new(initial));
            let submits = Arc::new(Mutex::new(Vec::new()));
            let clock = Arc::new(ManualClock::new(1_000_000_000));
            let verifier = Arc::new(StaticProcessVerifier::new());
            verifier.add(PID, START, UID);
            let mut outputs = vec![OutputConfig::standard("primary", WIDTH, HEIGHT)];
            apply_composition_mode(&mut outputs, "direct").expect("direct mode");
            let mut engine = Engine::new(
                EngineConfig::new(SeatConfig {
                    seat_id: SEAT,
                    outputs,
                }),
                clock,
                verifier,
                CredentialSigner::new([7u8; 32], 3),
                Box::new(ProbeRecoveryBackend {
                    probed,
                    next_probed: next_probed.clone(),
                    submits: submits.clone(),
                    next_frame: 1,
                }),
            )
            .expect("engine");
            engine
                .grant_login(LoginGrant {
                    login_instance: LOGIN,
                    login_generation: 1,
                    domain: DOMAIN,
                    seat: SEAT,
                    uid: UID,
                    authorized_outputs: None,
                })
                .expect("grant");
            let conn = engine.open_connection(PeerIdentity {
                pid: PID,
                uid: UID,
                gid: UID,
                start_time: Some(START),
            });
            let mut harness = ProbeHarness {
                engine,
                conn,
                requests: HashMap::new(),
                next_probed,
                submits,
            };
            harness.hello();
            let credential = harness
                .engine
                .issue_credential(IssueRequest {
                    login_instance: LOGIN,
                    login_generation: 1,
                    process_pid: PID,
                    process_start_time: START,
                    role: 1,
                    purpose: 1,
                    domain: DOMAIN,
                    seat: SEAT,
                })
                .expect("credential");
            let outcome = harness.send(Message::ActivateProducer(ActivateProducer { credential }));
            assert!(matches!(outcome.out[0].message, Message::ProducerActive(_)));
            harness
        }

        fn next_request(&mut self) -> u64 {
            let entry = self.requests.entry(self.conn).or_insert(0);
            *entry += 1;
            *entry
        }

        fn send_with(&mut self, message: Message, fds: Vec<OwnedFd>) -> HandleOutcome {
            let request_id = self.next_request();
            self.engine.handle(
                self.conn,
                Inbound {
                    message,
                    request_id,
                    generation: 0,
                    fds,
                },
            )
        }

        fn send(&mut self, message: Message) -> HandleOutcome {
            self.send_with(message, Vec::new())
        }

        fn hello(&mut self) {
            let outcome = self.send(Message::Hello(Hello {
                versions: vec![VersionRange {
                    major: 1,
                    minor_min: 0,
                    minor_max: 2,
                }],
                required: vec!["buffer.v1".to_string()],
                optional: Vec::new(),
            }));
            assert!(matches!(outcome.out[0].message, Message::Welcome(_)));
        }

        fn register_buffer(&mut self) -> (u64, u32) {
            let file = tempfile::tempfile().expect("temp file");
            file.set_len((STRIDE as u64) * (HEIGHT as u64))
                .expect("size");
            let outcome = self.send_with(
                Message::RegisterBuffer(BufferDescriptor {
                    width: WIDTH,
                    height: HEIGHT,
                    fourcc: FOURCC_XR24,
                    modifier: 0,
                    planes: vec![PlaneDesc {
                        fd_slot: 0,
                        offset: 0,
                        stride: STRIDE,
                    }],
                    sync_type: 1,
                }),
                vec![file.into()],
            );
            match outcome.out[0].message.clone() {
                Message::BufferRegistered(BufferRegistered {
                    buffer_id,
                    buffer_generation,
                }) => (buffer_id, buffer_generation),
                other => panic!("expected buffer registered, got {other:?}"),
            }
        }

        fn submit(
            &mut self,
            frame_id: u64,
            buffer_id: u64,
            buffer_generation: u32,
            output_generation: u32,
            capability_generation: u32,
        ) -> HandleOutcome {
            self.send_with(
                Message::SubmitBuffer(SubmitBuffer {
                    frame_id,
                    output_id: 1,
                    output_generation,
                    capability_generation,
                    buffer_id,
                    buffer_generation,
                    content_revision: frame_id,
                    damage: vec![Rect {
                        x: 0,
                        y: 0,
                        width: WIDTH as i32,
                        height: HEIGHT as i32,
                    }],
                    desired_present_time_ns: None,
                    acquire_fence_slot: 0,
                    color_space: Some("srgb".to_string()),
                    transfer_function: Some("srgb".to_string()),
                    transform: Some(0),
                    host_generation: None,
                    launch_id: None,
                    window: None,
                    view: None,
                    host_hit_revision: None,
                }),
                vec![ready_fence()],
            )
        }

        fn recover(&mut self, next: ProbedPaths) {
            *self.next_probed.lock().expect("next probe") = next;
            let backend_disable = self.engine.backend_handle();
            let disabled = apply_session_event(
                &mut self.engine,
                SessionEvent::Disabled,
                false,
                |engine, output_id| engine.stop_output_scanout(output_id).map(|_| ()),
                move |engine, _| {
                    let epoch = engine.session_enable_epoch();
                    engine
                        .claim_session_disable(epoch)
                        .map_or(Ok(()), |transition| transition.run(&backend_disable))
                },
            );
            assert!(disabled.healthy, "session disable must pause cleanly");
            let backend_enable = self.engine.backend_handle();
            let enabled = apply_session_event(
                &mut self.engine,
                SessionEvent::Enabled,
                false,
                |engine, output_id| engine.stop_output_scanout(output_id).map(|_| ()),
                move |engine, _| {
                    let transition = engine.begin_session_enable();
                    transition.run(&backend_enable)
                },
            );
            assert!(enabled.healthy, "session enable must recover");
            assert!(enabled.device_reprobed);
        }
    }

    fn presents(outcome: &HandleOutcome) -> bool {
        outcome
            .out
            .iter()
            .any(|wire| matches!(wire.message, Message::Presented(_)))
    }

    #[test]
    fn session_reprobe_updates_capabilities_and_fallback_admission() {
        let mut h = ProbeHarness::new(ProbedPaths {
            plane_composition: true,
            full_system_composition: true,
        });
        let report = h.engine.support_report();
        assert_eq!(report.outputs[0].generation, 1);
        assert!(report.outputs[0].direct_scanout);
        assert!(!report.outputs[0].plane_composition);
        assert!(report.outputs[0].full_system_composition);
        let layer = h
            .engine
            .show_trusted_layer(
                1,
                seatloom_core::TrustedLayerKind::LockScreen,
                1,
                true,
                true,
            )
            .expect("trusted layer");
        assert!(
            h.engine
                .system()
                .trusted_requirement(1)
                .composition_representable
        );
        let _ = h.engine.hide_trusted_layer(1, layer.layer_id);
        let (buffer, buffer_generation) = h.register_buffer();
        let first = h.submit(1, buffer, buffer_generation, 1, 1);
        assert!(presents(&first));
        assert_eq!(
            *h.submits.lock().expect("submits"),
            vec![
                PresentationPath::DirectScanout,
                PresentationPath::FullSystemComposition
            ]
        );
        h.submits.lock().expect("submits").clear();

        // true -> false withdrawals must reach the new generation's report,
        // trusted composition basis and fallback admission.
        h.recover(ProbedPaths {
            plane_composition: true,
            full_system_composition: false,
        });
        let report = h.engine.support_report();
        assert_eq!(report.outputs[0].generation, 2);
        assert!(report.outputs[0].direct_scanout);
        assert!(!report.outputs[0].plane_composition);
        assert!(!report.outputs[0].full_system_composition);
        let layer = h
            .engine
            .show_trusted_layer(
                1,
                seatloom_core::TrustedLayerKind::LockScreen,
                1,
                true,
                true,
            )
            .expect("trusted layer");
        assert!(
            !h.engine
                .system()
                .trusted_requirement(1)
                .composition_representable
        );
        let _ = h.engine.hide_trusted_layer(1, layer.layer_id);
        let (buffer2, buffer_generation2) = h.register_buffer();
        let second = h.submit(2, buffer2, buffer_generation2, 2, 2);
        assert!(!presents(&second));
        assert_eq!(
            *h.submits.lock().expect("submits"),
            vec![PresentationPath::DirectScanout],
            "withdrawn full composition must not admit the fallback"
        );
        h.submits.lock().expect("submits").clear();

        // false -> true restoration must re-enable capability and fallback on
        // the new generation while the explicit direct mode keeps plane off.
        h.recover(ProbedPaths {
            plane_composition: true,
            full_system_composition: true,
        });
        let report = h.engine.support_report();
        assert_eq!(report.outputs[0].generation, 3);
        assert!(report.outputs[0].direct_scanout);
        assert!(!report.outputs[0].plane_composition);
        assert!(report.outputs[0].full_system_composition);
        let layer = h
            .engine
            .show_trusted_layer(
                1,
                seatloom_core::TrustedLayerKind::LockScreen,
                1,
                true,
                true,
            )
            .expect("trusted layer");
        assert!(
            h.engine
                .system()
                .trusted_requirement(1)
                .composition_representable
        );
        let _ = h.engine.hide_trusted_layer(1, layer.layer_id);
        let (buffer3, buffer_generation3) = h.register_buffer();
        let third = h.submit(3, buffer3, buffer_generation3, 3, 3);
        assert!(presents(&third));
        assert_eq!(
            *h.submits.lock().expect("submits"),
            vec![
                PresentationPath::DirectScanout,
                PresentationPath::FullSystemComposition
            ]
        );
    }

    #[test]
    fn output_specs_parse_to_the_expected_geometry() {
        let outputs = parse_outputs(&[
            "primary=640x480".to_string(),
            "secondary=1280x720".to_string(),
        ]);
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[0].width, 640);
        assert_eq!(outputs[0].height, 480);
        assert_eq!(outputs[1].alias, "secondary");
    }

    #[test]
    fn composition_mode_sets_path_capabilities() {
        let mut outputs = vec![OutputConfig::standard("primary", 640, 480)];
        apply_composition_mode(&mut outputs, "direct").expect("direct mode");
        assert!(outputs[0].direct_scanout);
        assert!(!outputs[0].plane_composition);
        assert!(outputs[0].full_system_composition);
        apply_composition_mode(&mut outputs, "full").expect("full mode");
        assert!(!outputs[0].direct_scanout);
        assert!(outputs[0].full_system_composition);
        apply_composition_mode(&mut outputs, "plane").expect("plane mode");
        assert!(outputs[0].plane_composition);
        assert!(apply_composition_mode(&mut outputs, "invalid").is_err());
    }

    #[test]
    fn default_cli_configuration_applies_direct_and_fallback() {
        let args = Args::try_parse_from(["seatloomd", "--output", "primary=640x480"])
            .expect("parse default arguments");
        assert_eq!(args.composition_mode, DEFAULT_COMPOSITION_MODE);
        let outputs = resolve_outputs(&args).expect("resolve startup outputs");
        assert_eq!(outputs.len(), 1);
        assert!(outputs[0].direct_scanout);
        assert!(!outputs[0].plane_composition);
        assert!(outputs[0].full_system_composition);
    }

    #[test]
    fn missing_drm_device_is_reported_by_the_backend_constructor() {
        let clock = Arc::new(SystemClock);
        let outputs = [OutputConfig::standard("primary", 640, 480)];
        let result = drm_backend(
            Path::new("/definitely/missing/seatloom-card"),
            &outputs,
            None,
            clock,
        );
        assert!(result.is_err());
    }
    fn session_test_engine() -> seatloom_core::Engine {
        seatloom_core::Engine::new(
            seatloom_core::EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            Arc::new(seatloom_core::ManualClock::new(1)),
            Arc::new(seatloom_core::StaticProcessVerifier::new()),
            seatloom_core::CredentialSigner::new([9u8; 32], 1),
            Box::new(HeadlessBackend::new(Arc::new(SystemClock))),
        )
        .expect("engine")
    }

    #[test]
    fn session_disable_scanout_failure_quarantines_without_pausing() {
        let mut engine = session_test_engine();
        let generation = engine.system().device_generation();
        let outcome = apply_session_event(
            &mut engine,
            SessionEvent::Disabled,
            false,
            |_, _| Err(BackendError::Unavailable("stop failed".to_string())),
            |_, _| Ok(()),
        );
        assert!(!outcome.healthy);
        assert_eq!(
            engine.system().state(),
            seatloom_core::SeatState::Quarantined
        );
        assert!(engine.is_output_quarantined(1));

        // A later successful enable must not fabricate a resume while the
        // device release is unproven.
        let enable = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            false,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(enable.device_reprobed);
        assert_ne!(
            engine.system().state(),
            seatloom_core::SeatState::Recovering
        );
        assert_eq!(engine.system().device_generation(), generation);
    }

    #[test]
    fn session_disable_callback_failure_quarantines_without_pausing() {
        let mut engine = session_test_engine();
        let outcome = apply_session_event(
            &mut engine,
            SessionEvent::Disabled,
            false,
            |_, _| Ok(()),
            |_, _| Err(BackendError::Unavailable("disable failed".to_string())),
        );
        assert!(!outcome.healthy);
        assert_ne!(engine.system().state(), seatloom_core::SeatState::Paused);
        assert_eq!(
            engine.system().state(),
            seatloom_core::SeatState::Quarantined
        );
        assert!(engine.is_output_quarantined(1));
    }

    #[test]
    fn session_resume_uses_the_real_device_generation_after_disable() {
        let mut engine = session_test_engine();
        let generation = engine.system().device_generation();
        let disabled = apply_session_event(
            &mut engine,
            SessionEvent::Disabled,
            false,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(disabled.healthy);
        assert_eq!(engine.system().state(), seatloom_core::SeatState::Paused);

        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            false,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(enabled.healthy);
        assert!(enabled.device_reprobed);
        // Without an authorized login the resumed Seat goes straight back to
        // the Greeter; recovery is only for an existing login.
        assert_eq!(engine.system().state(), seatloom_core::SeatState::Greeter);
        assert_eq!(engine.system().device_generation(), generation + 1);
        assert_eq!(enabled.device_generation, generation + 1);
        assert_eq!(engine.output_generation(1), Some(2));
    }

    #[test]
    fn deferred_resume_withholds_greeter_state_and_challenge_until_presentation() {
        let mut engine = session_test_engine();
        assert!(
            apply_session_event(
                &mut engine,
                SessionEvent::Disabled,
                false,
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
            .healthy
        );
        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            true,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(enabled.healthy);
        assert_eq!(
            enabled.pending_resume,
            Some((
                seatloom_core::ResumeTarget::Greeter,
                engine.system().device_generation()
            ))
        );
        assert_eq!(engine.system().state(), seatloom_core::SeatState::Paused);
        assert_eq!(engine.system().lifecycle().challenge_generation(), 0);
        let generation = engine.system().device_generation();
        let step = engine.resume_finish(seatloom_core::ResumeTarget::Greeter, generation);
        assert_eq!(step.state, seatloom_core::SeatState::Greeter);
        assert_eq!(engine.system().lifecycle().challenge_generation(), 1);
    }

    #[test]
    fn deferred_resume_failure_does_not_publish_greeter_or_challenge() {
        let mut engine = session_test_engine();
        assert!(
            apply_session_event(
                &mut engine,
                SessionEvent::Disabled,
                false,
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
            .healthy
        );
        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            true,
            |_, _| Err(BackendError::Unavailable("reopen failed".to_string())),
            |_, _| Err(BackendError::Unavailable("reopen failed".to_string())),
        );
        assert!(!enabled.healthy);
        assert_eq!(enabled.pending_resume, None);
        assert_eq!(
            engine.system().state(),
            seatloom_core::SeatState::Quarantined
        );
        assert_eq!(engine.system().lifecycle().challenge_generation(), 0);
    }

    #[test]
    fn session_resume_with_an_authorized_login_enters_recovery() {
        let mut engine = session_test_engine();
        engine
            .grant_login(seatloom_core::LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            })
            .expect("grant");
        assert_eq!(engine.system().state(), seatloom_core::SeatState::Preparing);
        assert!(
            apply_session_event(
                &mut engine,
                SessionEvent::Disabled,
                false,
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
            .healthy
        );
        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            false,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(enabled.healthy);
        assert_eq!(
            engine.system().state(),
            seatloom_core::SeatState::Recovering
        );
    }

    #[test]
    fn session_resume_with_an_authorized_login_waits_for_the_safe_surface() {
        let mut engine = session_test_engine();
        engine
            .grant_login(seatloom_core::LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: 1000,
                authorized_outputs: None,
            })
            .expect("grant");
        assert!(
            apply_session_event(
                &mut engine,
                SessionEvent::Disabled,
                false,
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
            .healthy
        );
        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            true,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(enabled.healthy);
        assert_eq!(engine.system().state(), seatloom_core::SeatState::Paused);
        assert_eq!(
            enabled.pending_resume,
            Some((
                seatloom_core::ResumeTarget::Recovering,
                enabled.device_generation
            ))
        );
        assert!(engine.system().lifecycle().authorized_login().is_some());
    }

    #[test]
    fn session_enable_failure_quarantines_instead_of_recovering() {
        let mut engine = session_test_engine();
        assert!(
            apply_session_event(
                &mut engine,
                SessionEvent::Disabled,
                false,
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
            .healthy
        );
        let generation = engine.system().device_generation();
        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            false,
            |_, _| Err(BackendError::Unavailable("reopen failed".to_string())),
            |_, _| Err(BackendError::Unavailable("reopen failed".to_string())),
        );
        assert!(!enabled.healthy);
        assert!(!enabled.device_reprobed);
        assert_eq!(
            engine.system().state(),
            seatloom_core::SeatState::Quarantined
        );
        assert_eq!(engine.system().device_generation(), generation);
    }

    #[test]
    fn tier_requests_accept_only_announced_tiers() {
        assert_eq!(
            apply_tier_requests(&["buffer.v1".to_string()]).expect("announced"),
            vec!["buffer.v1".to_string()]
        );
        let err = apply_tier_requests(&["scene.v1".to_string()]).expect_err("candidate");
        assert!(err.contains("scene.v1 refused"), "{err}");
        assert!(err.contains("unlift"), "{err}");
        let err = apply_tier_requests(&["nope".to_string()]).expect_err("unknown");
        assert!(err.contains("reason=unknown"), "{err}");
        let err = apply_tier_requests(&["input.v1".to_string()]).expect_err("not effective");
        assert!(err.contains("input.v1 refused"), "{err}");
        assert!(err.contains("reason=not_effective"), "{err}");
    }

    #[test]
    fn auto_input_failure_is_observable_degradation() {
        assert_eq!(input_startup_for_devices("auto", 0), InputStartup::Disabled);
        assert_eq!(
            input_startup_for_devices("libinput", 0),
            InputStartup::Fatal
        );
        assert_eq!(input_startup_for_devices("none", 0), InputStartup::Disabled);
        assert_eq!(input_startup_for_devices("auto", 2), InputStartup::Enabled);
    }
}
