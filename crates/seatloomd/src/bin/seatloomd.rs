use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use seatloom_core::{
    BackendError, DrmKmsBackend, DrmKmsDevice, HeadlessBackend, LibInputSource, OutputConfig,
    PresentationBackend, SeatConfig, SeatDevice, SeatDeviceOpener, SeatSession, SessionEvent,
    SessionRequest, SystemClock,
};
use seatloomd::{
    apply_input_startup, input_startup_for_devices, pump_input, start_with_backend, DaemonConfig,
    InputStartup,
};
#[derive(Debug, Parser)]
#[command(
    name = "seatloomd",
    version,
    about = "Seatloom system compositor daemon"
)]
struct Args {
    /// Producer protocol endpoint path.
    #[arg(long, default_value = "/run/seatloom/producer.sock")]
    producer_socket: PathBuf,

    /// Control-plane endpoint path.
    #[arg(long, default_value = "/run/seatloom/control.sock")]
    control_socket: PathBuf,

    /// UID allowed to call the control plane.
    #[arg(long, default_value_t = seatloomd::server::default_authority_uid())]
    authority_uid: u32,

    /// Seat id.
    #[arg(long, default_value_t = 1)]
    seat_id: u64,

    /// Output as `alias=WIDTHxHEIGHT`, repeatable.
    #[arg(long, value_delimiter = ',', default_value = "primary=1920x1080")]
    output: Vec<String>,

    /// Output backend: auto, drm or headless.
    #[arg(long, default_value = "auto")]
    backend: String,

    /// Presentation path advertised to the engine: direct, plane or full.
    #[arg(long, default_value = "direct")]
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

    /// Linux seat name for libseat/libinput.
    #[arg(long, default_value = "seat0")]
    seat_name: String,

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

fn apply_composition_mode(outputs: &mut [OutputConfig], mode: &str) -> Result<(), &'static str> {
    match mode {
        "direct" => {
            for output in outputs {
                output.direct_scanout = true;
                output.plane_composition = false;
                output.full_system_composition = false;
            }
        }
        "plane" => {
            for output in outputs {
                output.direct_scanout = false;
                output.plane_composition = true;
                output.full_system_composition = true;
            }
        }
        "full" => {
            for output in outputs {
                output.direct_scanout = false;
                output.plane_composition = false;
                output.full_system_composition = true;
            }
        }
        _ => return Err("composition mode must be direct, plane or full"),
    }
    Ok(())
}

fn drm_backend(
    device: &Path,
    outputs: &mut [OutputConfig],
    opener: Option<SeatDeviceOpener>,
    clock: Arc<SystemClock>,
) -> Result<Box<dyn PresentationBackend>, BackendError> {
    let opener = opener.map(|opener| {
        Arc::new(move |path: &Path| opener.open_device(path))
            as Arc<dyn Fn(&Path) -> Result<SeatDevice, BackendError> + Send + Sync>
    });
    let device = DrmKmsDevice::open(device, outputs, clock.clone(), opener)?;
    tighten_plane_capabilities(outputs, |output_id| {
        device.supports_plane_composition(output_id)
    });
    Ok(Box::new(DrmKmsBackend::new(Box::new(device), clock)))
}

/// Advertising plane composition is a probe fact: an output without a probed
/// overlay plane keeps the full-system fallback only.
fn tighten_plane_capabilities(outputs: &mut [OutputConfig], supports: impl Fn(u64) -> bool) {
    for (index, output) in outputs.iter_mut().enumerate() {
        output.plane_composition &= supports(index as u64 + 1);
    }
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
            }
        }
        SessionEvent::Enabled => {
            let device_reprobed = apply_session_enabled(engine, set_session);
            let generation = engine.system().device_generation() + u32::from(device_reprobed);
            engine.resume(
                seatloom_core::DeviceResumeProof {
                    device_reprobed,
                    new_device_generation: generation,
                },
                seatloom_core::ResumeTarget::Recovering,
            );
            SessionOutcome {
                healthy: device_reprobed,
                device_reprobed,
                device_generation: engine.system().device_generation(),
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SessionOutcome {
    healthy: bool,
    device_reprobed: bool,
    device_generation: u32,
}

fn main() {
    let args = Args::parse();
    let mut outputs = parse_outputs(&args.output);
    if let Err(err) = apply_composition_mode(&mut outputs, &args.composition_mode) {
        eprintln!("seatloomd: {err}");
        std::process::exit(1);
    }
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
    // A closed tier is refused here, before any device is opened: an explicit
    // enable request either starts the announced set or does not start.
    if let Err(err) = apply_tier_requests(&args.enable_tier) {
        eprintln!("seatloomd: {err}");
        std::process::exit(2);
    }
    let clock = Arc::new(SystemClock);

    let mut session = None;
    if args.session != "none" {
        match SeatSession::open(&args.seat_name) {
            Ok(opened) => session = Some(opened),
            Err(err) if args.session == "libseat" => {
                eprintln!("seatloomd: libseat unavailable: {err}");
                std::process::exit(1);
            }
            Err(err) => {
                eprintln!(
                    "seatloomd: libseat unavailable ({err}); continuing without session authority"
                );
            }
        }
    }
    let opener = session.as_ref().map(SeatSession::opener);
    let mut input_source: Option<LibInputSource> = None;
    let input_startup = if args.input == "none" {
        InputStartup::Disabled
    } else {
        match LibInputSource::open(&args.seat_name, opener.clone()) {
            Ok(mut source) => {
                // A libinput context only proves the library and seat name:
                // every device node may still be unreadable (EACCES). Probe the
                // seat so readiness reflects the devices that actually opened.
                let devices = source
                    .probe_devices(std::time::Duration::from_millis(250))
                    .unwrap_or_default();
                let policy = input_startup_for_devices(&args.input, devices);
                if devices == 0 {
                    eprintln!(
                        "seatloomd: libinput loaded but no input device could be opened; \
                         input routing {}",
                        if policy == InputStartup::Fatal {
                            "unavailable"
                        } else {
                            "disabled"
                        }
                    );
                }
                if policy == InputStartup::Fatal {
                    std::process::exit(1);
                }
                input_source = Some(source);
                policy
            }
            Err(err) => {
                let policy = input_startup_for_devices(&args.input, 0);
                if policy == InputStartup::Fatal {
                    eprintln!("seatloomd: libinput unavailable: {err}");
                    std::process::exit(1);
                }
                eprintln!("seatloomd: libinput unavailable ({err}); input routing disabled");
                policy
            }
        }
    };

    let (backend, selected_backend): (Box<dyn PresentationBackend>, &'static str) =
        match args.backend.as_str() {
            "headless" => {
                eprintln!("seatloomd: headless stand-in selected; no physical KMS evidence");
                (Box::new(HeadlessBackend::new(clock.clone())), "headless")
            }
            "drm" => match drm_backend(
                &args.drm_device,
                &mut outputs,
                opener.clone(),
                clock.clone(),
            ) {
                Ok(backend) => (backend, "drm"),
                Err(err) => {
                    eprintln!("seatloomd: DRM backend unavailable: {err}");
                    std::process::exit(1);
                }
            },
            "auto" => match drm_backend(
                &args.drm_device,
                &mut outputs,
                opener.clone(),
                clock.clone(),
            ) {
                Ok(backend) => (backend, "drm"),
                Err(err) => {
                    eprintln!(
                        "seatloomd: real DRM backend unavailable ({err}); \
                         falling back to headless stand-in (no physical evidence)"
                    );
                    (Box::new(HeadlessBackend::new(clock.clone())), "headless")
                }
            },
            other => {
                eprintln!("seatloomd: unknown backend {other}");
                std::process::exit(1);
            }
        };

    let config = DaemonConfig {
        producer_socket: args.producer_socket,
        control_socket: args.control_socket,
        seat: SeatConfig {
            seat_id: args.seat_id,
            outputs: outputs.clone(),
        },
        authority_uid: args.authority_uid,
    };
    let handle = match start_with_backend(config, backend) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("seatloomd: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = apply_input_startup(&handle, input_startup, args.ready_file.as_deref()) {
        eprintln!("seatloomd: cannot publish startup state: {err}");
        std::process::exit(1);
    }
    println!(
        "seatloomd: listening producer={} control={} backend={}",
        handle.producer_path().display(),
        handle.control_path().display(),
        selected_backend
    );
    let announced = handle
        .engine()
        .lock()
        .expect("engine lock")
        .announced_capabilities()
        .join(" ");
    println!("seatloomd: capability tiers announced: {announced}");

    let mut workers = Vec::new();
    if let Some(session) = session {
        let engine = handle.engine();
        let seat_id = args.seat_id;
        workers.push(
            std::thread::Builder::new()
                .name("seatloomd-session".to_string())
                .spawn(move || {
                    while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                        while let Ok(event) = session.events().try_recv() {
                            let mut engine = engine.lock().expect("engine lock");
                            let was_disabled = matches!(event, SessionEvent::Disabled);
                            let outcome = apply_session_event(
                                &mut engine,
                                event,
                                |engine, output_id| {
                                    engine.stop_output_scanout(output_id).map(|_| ())
                                },
                                |engine, enabled| engine.set_session_enabled(enabled),
                            );
                            if !outcome.healthy {
                                eprintln!(
                                    "seatloomd: session transition incomplete; keeping the Seat isolated (device_generation={})",
                                    outcome.device_generation
                                );
                            }
                            drop(engine);
                            if was_disabled {
                                if let Err(err) = session.request(SessionRequest::AcknowledgeDisable)
                                {
                                    eprintln!("seatloomd: acknowledge disable: {err}");
                                }
                            }
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    let _ = seat_id;
                })
                .expect("spawn session monitor"),
        );
    }

    if let Some(mut source) = input_source {
        let sink = handle.device_input();
        let seat_id = args.seat_id;
        workers.push(
            std::thread::Builder::new()
                .name("seatloomd-input".to_string())
                .spawn(move || {
                    while !STOPPING.load(std::sync::atomic::Ordering::SeqCst) {
                        // Device access changes after startup; the shared pump
                        // publishes the count the worker actually observes.
                        match pump_input(
                            &mut source,
                            &sink,
                            seat_id,
                            std::time::Duration::from_millis(100),
                        ) {
                            Ok(_) => {}
                            Err(err) => {
                                eprintln!("seatloomd: libinput: {err}");
                                std::thread::sleep(std::time::Duration::from_millis(100));
                            }
                        }
                    }
                })
                .expect("spawn input monitor"),
        );
    }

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
    handle.stop();
    for worker in workers {
        let _ = worker.join();
    }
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
        apply_composition_mode(&mut outputs, "full").expect("full mode");
        assert!(!outputs[0].direct_scanout);
        assert!(outputs[0].full_system_composition);
        apply_composition_mode(&mut outputs, "plane").expect("plane mode");
        assert!(outputs[0].plane_composition);
        assert!(apply_composition_mode(&mut outputs, "invalid").is_err());
    }

    #[test]
    fn missing_drm_device_is_reported_by_the_backend_constructor() {
        let clock = Arc::new(SystemClock);
        let mut outputs = [OutputConfig::standard("primary", 640, 480)];
        let result = drm_backend(
            Path::new("/definitely/missing/seatloom-card"),
            &mut outputs,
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
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(disabled.healthy);
        assert_eq!(engine.system().state(), seatloom_core::SeatState::Paused);

        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(enabled.healthy);
        assert!(enabled.device_reprobed);
        assert_eq!(
            engine.system().state(),
            seatloom_core::SeatState::Recovering
        );
        assert_eq!(engine.system().device_generation(), generation + 1);
        assert_eq!(enabled.device_generation, generation + 1);
        assert_eq!(engine.output_generation(1), Some(2));
    }

    #[test]
    fn session_enable_failure_quarantines_instead_of_recovering() {
        let mut engine = session_test_engine();
        assert!(
            apply_session_event(
                &mut engine,
                SessionEvent::Disabled,
                |_, _| Ok(()),
                |_, _| Ok(()),
            )
            .healthy
        );
        let generation = engine.system().device_generation();
        let enabled = apply_session_event(
            &mut engine,
            SessionEvent::Enabled,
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

    #[test]
    fn daemon_tightens_plane_composition_to_probed_capability() {
        let mut outputs = vec![OutputConfig::standard("primary", 64, 48)];
        apply_composition_mode(&mut outputs, "plane").expect("plane mode");
        tighten_plane_capabilities(&mut outputs, |_| false);
        assert!(!outputs[0].plane_composition);
        assert!(outputs[0].full_system_composition);
        apply_composition_mode(&mut outputs, "plane").expect("plane mode");
        tighten_plane_capabilities(&mut outputs, |output_id| output_id == 1);
        assert!(outputs[0].plane_composition);
    }
}
