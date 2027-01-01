//! System supervision of managed LUWE domain host processes (C-PD1/C-R9).
//!
//! In the managed deployment `seatloomd` is the trusted system supervisor: it
//! launches `seatloom-domain-host` in the login UID's restricted process domain,
//! holds a pidfd for that exact process instance, and drives the C-R9
//! automatic-rebuild quota. The ledger seals a lost generation first; this
//! worker then proves the old process exited or isolates it, deducts the
//! login-generation creation quota, launches the replacement and installs its
//! real process identity. Quota exhaustion or unproven exit/permission leaves
//! only the trusted recovery path, with no fallback to the old implementation.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::signal::Signal;
use nix::unistd::{Uid, User};
use seatloom_core::Engine;
use seatloom_domain_host::{
    restricted_xauthority_path, x11_socket_path, DomainHostService, HostGeneration, HostLoss,
    HostScope, ProcessIdentity,
};

use crate::anchor::{pidfd_open, pidfd_process, pidfd_signal};
use crate::proc::{
    observe_process_instance, process_group, process_start_time, process_uid, ProcessExit,
};

const X11_SOCKET_DIR: &str = "/tmp/.X11-unix";
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Release-owned domain host launch values from the protected deployment
/// configuration. The executable path and display allocation are deployment
/// values, never selected by a runtime requester.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainHostLaunch {
    pub executable: PathBuf,
    pub settings_entry: Option<PathBuf>,
    pub display_min: u32,
    pub display_max: u32,
    pub attach_timeout: Duration,
    pub stop_timeout: Duration,
}

impl DomainHostLaunch {
    pub fn from_deployment(config: &crate::deployment::DeploymentConfig) -> Self {
        DomainHostLaunch {
            executable: config.domain_host_executable.clone(),
            settings_entry: config.settings_entry.clone(),
            display_min: config.domain_host_display_min,
            display_max: config.domain_host_display_max,
            attach_timeout: Duration::from_millis(config.domain_host_attach_timeout_ms),
            stop_timeout: Duration::from_millis(config.domain_host_stop_timeout_ms),
        }
    }
}

enum SupervisionCommand {
    StartLogin {
        domain: u64,
        scope: HostScope,
    },
    HostLost {
        domain: u64,
        lost_generation: HostGeneration,
        process: Option<ProcessIdentity>,
    },
    Retire {
        domain: u64,
    },
    ProcessExited {
        domain: u64,
        identity: ProcessIdentity,
    },
    Shutdown,
}

/// Cloneable handle used by the control plane to drive host supervision.
/// Without a launch configuration (legacy or unit-test daemons) commands are
/// no-ops and no supervisor thread is started.
pub struct DomainHostSupervision {
    command: Option<Mutex<Sender<SupervisionCommand>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DomainHostSupervision {
    pub fn disabled() -> Arc<Self> {
        Arc::new(DomainHostSupervision {
            command: None,
            worker: Mutex::new(None),
        })
    }

    pub fn start(
        launch: Option<DomainHostLaunch>,
        host_control_socket: PathBuf,
        service: Weak<Mutex<DomainHostService>>,
        engine: Option<Weak<Mutex<Engine>>>,
    ) -> Arc<Self> {
        let Some(launch) = launch else {
            return Self::disabled();
        };
        let (sender, receiver) = mpsc::channel();
        let worker = Worker {
            launch,
            host_control_socket,
            service,
            engine,
            hosts: HashMap::new(),
            handled_losses: HashMap::new(),
            last_display: HashMap::new(),
            sender: sender.clone(),
            #[cfg(test)]
            before_install: None,
        };
        let handle = thread::Builder::new()
            .name("seatloom-domain-supervisor".to_string())
            .spawn(move || worker.run(receiver))
            .expect("spawn domain host supervisor");
        Arc::new(DomainHostSupervision {
            command: Some(Mutex::new(sender)),
            worker: Mutex::new(Some(handle)),
        })
    }

    pub fn start_login(&self, scope: HostScope) {
        self.send(SupervisionCommand::StartLogin {
            domain: scope.domain,
            scope,
        });
    }

    pub fn host_lost(&self, domain: u64, loss: &HostLoss) {
        self.send(SupervisionCommand::HostLost {
            domain,
            lost_generation: loss.lost_generation,
            process: loss.process,
        });
    }

    pub fn retire(&self, domain: u64) {
        self.send(SupervisionCommand::Retire { domain });
    }

    pub fn shutdown(&self) {
        self.send(SupervisionCommand::Shutdown);
        if let Some(handle) = self.worker.lock().expect("worker lock").take() {
            let _ = handle.join();
        }
    }

    fn send(&self, command: SupervisionCommand) {
        let Some(sender) = self.command.as_ref() else {
            return;
        };
        if let Ok(sender) = sender.lock() {
            let _ = sender.send(command);
        }
    }
}

struct LaunchedHost {
    scope: HostScope,
    identity: ProcessIdentity,
    pidfd: OwnedFd,
    exited: Arc<AtomicBool>,
    generation: HostGeneration,
    wayland_socket: PathBuf,
    display_number: u32,
}

struct SpawnedHost {
    child: Child,
    identity: ProcessIdentity,
    pidfd: OwnedFd,
}

struct Worker {
    launch: DomainHostLaunch,
    host_control_socket: PathBuf,
    service: Weak<Mutex<DomainHostService>>,
    engine: Option<Weak<Mutex<Engine>>>,
    hosts: HashMap<u64, LaunchedHost>,
    handled_losses: HashMap<u64, HostGeneration>,
    last_display: HashMap<u64, u32>,
    sender: Sender<SupervisionCommand>,
    #[cfg(test)]
    before_install: Option<Box<dyn FnOnce() + Send>>,
}

impl Worker {
    fn run(mut self, receiver: Receiver<SupervisionCommand>) {
        while let Ok(command) = receiver.recv() {
            match command {
                SupervisionCommand::StartLogin { domain, scope } => {
                    self.start_login(domain, scope);
                }
                SupervisionCommand::HostLost {
                    domain,
                    lost_generation,
                    process,
                } => self.recover_after_loss(domain, lost_generation, process),
                SupervisionCommand::Retire { domain } => self.retire(domain),
                SupervisionCommand::ProcessExited { domain, identity } => {
                    self.process_exited(domain, identity);
                }
                SupervisionCommand::Shutdown => break,
            }
        }
        self.stop_all();
    }

    fn start_login(&mut self, domain: u64, scope: HostScope) {
        if self.hosts.contains_key(&domain) {
            return;
        }
        let Some(service) = self.service.upgrade() else {
            return;
        };
        let ready = {
            let guard = service.lock().expect("domain host lock");
            guard.supervisor().scope(domain) == Some(scope) && guard.current_host(domain).is_none()
        };
        if ready {
            self.spawn_replacement(domain, scope, false);
        }
    }

    /// C-R9 recovery after a host loss: the ledger already sealed the lost
    /// generation. Prove the old process exited or isolate it, clean its
    /// stale paths, deduct the same login-generation quota and launch the
    /// replacement. Any failed proof or quota refusal stays in trusted
    /// recovery with no old implementation fallback.
    fn recover_after_loss(
        &mut self,
        domain: u64,
        lost_generation: HostGeneration,
        process: Option<ProcessIdentity>,
    ) {
        if self.handled_losses.get(&domain) == Some(&lost_generation) {
            return;
        }
        self.handled_losses.insert(domain, lost_generation);
        let scope = self.live_scope(domain);
        if let Some(old) = self.hosts.remove(&domain) {
            if !self.stop_and_prove_exit(&old) {
                // Keep tracking a still-live host so a later real exit can
                // still clean its paths instead of dropping the record.
                self.hosts.insert(domain, old);
                eprintln!(
                    "seatloomd: domain {domain}: old host exit unproven after C-R9 loss; staying in trusted recovery"
                );
                return;
            }
            self.cleanup_paths(&old);
        }
        let Some(scope) = scope else {
            return;
        };
        if let Some(identity) = process {
            if !self.prove_external_exit(identity) {
                eprintln!(
                    "seatloomd: domain {domain}: attached host exit unproven after C-R9 loss; staying in trusted recovery"
                );
                return;
            }
        }
        self.spawn_replacement(domain, scope, true);
    }

    fn retire(&mut self, domain: u64) {
        self.handled_losses.remove(&domain);
        let Some(old) = self.hosts.get(&domain) else {
            return;
        };
        if self.stop_and_prove_exit(old) {
            if let Some(old) = self.hosts.remove(&domain) {
                self.cleanup_paths(&old);
            }
        }
    }

    /// The watcher observed the child exit. If the ledger still holds that
    /// generation as current (for example a crash before the private channel
    /// opened), settle it here so C-R9 recovery still runs.
    fn process_exited(&mut self, domain: u64, identity: ProcessIdentity) {
        let Some(generation) = self
            .hosts
            .get(&domain)
            .filter(|host| host.identity == identity)
            .map(|host| host.generation)
        else {
            return;
        };
        let ledger_current = self.service.upgrade().is_some_and(|service| {
            service
                .lock()
                .expect("domain host lock")
                .current_host(domain)
                .is_some_and(|record| record.generation == generation)
        });
        if ledger_current {
            let settled = self.service.upgrade().and_then(|service| {
                let mut guard = service.lock().expect("domain host lock");
                guard
                    .host_lost(crate::domain::self_peer(), domain, generation)
                    .ok()
            });
            if let Some(loss) = settled {
                if let Some(engine) = self.engine.as_ref().and_then(Weak::upgrade) {
                    if let Ok(mut engine) = engine.lock() {
                        engine.host_lost(domain);
                    }
                }
                self.recover_after_loss(domain, loss.lost_generation, loss.process);
                return;
            }
        }
        // The generation was already sealed (loss or retirement) and its
        // process has now actually exited. Clean up its stale paths and drop
        // tracking; do not rebuild after an explicit retirement.
        self.handled_losses.remove(&domain);
        if let Some(host) = self.hosts.remove(&domain) {
            self.cleanup_paths(&host);
        }
        let _ = generation;
    }

    fn spawn_replacement(&mut self, domain: u64, scope: HostScope, recovering: bool) {
        let Some(service) = self.service.upgrade() else {
            return;
        };
        {
            let guard = service.lock().expect("domain host lock");
            if guard.supervisor().scope(domain) != Some(scope)
                || guard.current_host(domain).is_some()
            {
                return;
            }
        }
        let (renderer_generation, proof) = {
            let engine = self.engine.as_ref().and_then(Weak::upgrade);
            if recovering {
                let Some(engine) = engine else {
                    eprintln!(
                        "seatloomd: domain {domain}: C-R9 recovery has no engine evidence; staying in trusted recovery"
                    );
                    return;
                };
                let mut guard = engine.lock().expect("engine lock");
                match guard.prepare_host_recovery(
                    domain,
                    scope.login_instance,
                    scope.login_generation,
                    scope.seat,
                    scope.uid,
                ) {
                    Ok(proof) => (proof.renderer_generation, Some(proof)),
                    Err(error) => {
                        eprintln!(
                            "seatloomd: domain {domain}: C-R9 recovery evidence refused ({error:?}); staying in trusted recovery"
                        );
                        return;
                    }
                }
            } else if let Some(engine) = engine {
                (
                    engine
                        .lock()
                        .expect("engine lock")
                        .renderer_generation_for(domain),
                    None,
                )
            } else {
                (1, None)
            }
        };
        let used: HashSet<u32> = self
            .hosts
            .values()
            .filter(|host| host.scope.domain != domain)
            .map(|host| host.display_number)
            .collect();
        let Some(display_number) = self.allocate_display(domain, &used) else {
            eprintln!(
                "seatloomd: domain {domain}: no free X11 display in the configured range; staying in trusted recovery"
            );
            return;
        };
        let reservation = {
            let mut guard = service.lock().expect("domain host lock");
            match guard.reserve_supervised_host(
                crate::domain::self_peer(),
                domain,
                renderer_generation,
            ) {
                Ok(reservation) => reservation,
                Err(error) => {
                    eprintln!(
                        "seatloomd: domain {domain}: C-R9 host creation refused ({error:?}); staying in trusted recovery"
                    );
                    return;
                }
            }
        };
        let runtime_dir = PathBuf::from(format!(
            "/run/user/{}/luwe/login-{}-{}/domain-{}",
            scope.uid, scope.login_instance, scope.login_generation, scope.domain
        ));
        let wayland_socket =
            runtime_dir.join(format!("wayland-{}", reservation.instance_generation));
        let spawned = match spawn_host_process(
            &self.launch,
            &self.host_control_socket,
            domain,
            &scope,
            display_number,
            &wayland_socket,
        ) {
            Ok(spawned) => spawned,
            Err(error) => {
                eprintln!(
                    "seatloomd: domain {domain}: C-R9 host launch failed ({error}); staying in trusted recovery"
                );
                return;
            }
        };
        #[cfg(test)]
        if let Some(hook) = self.before_install.take() {
            hook();
        }
        let identity = spawned.identity;
        let installed = if recovering {
            let proof = proof.expect("recovering spawn always has a proof");
            let engine = self
                .engine
                .as_ref()
                .and_then(Weak::upgrade)
                .expect("recovery requires the engine");
            let mut engine_guard = engine.lock().expect("engine lock");
            if let Err(error) = engine_guard.confirm_host_recovery_install(domain, &proof) {
                eprintln!(
                    "seatloomd: domain {domain}: attachment or security evidence changed before install ({error:?}); staying in trusted recovery"
                );
                drop(engine_guard);
                terminate_spawned(spawned, self.launch.stop_timeout);
                return;
            }
            // Keep the one cross-account order Engine -> Hosts while the
            // replacement is installed under the same proof.
            let mut hosts_guard = service.lock().expect("domain host lock");
            match hosts_guard.install_supervised_host(
                crate::domain::self_peer(),
                reservation.clone(),
                identity,
            ) {
                Ok(start) => {
                    engine_guard.host_replacement_started(domain, start.host_generation.as_bytes());
                    Ok(start)
                }
                Err(error) => Err(error),
            }
        } else {
            let mut hosts_guard = service.lock().expect("domain host lock");
            hosts_guard.install_supervised_host(
                crate::domain::self_peer(),
                reservation.clone(),
                identity,
            )
        };
        match installed {
            Ok(start) => {
                let mut child = spawned.child;
                let sender = self.sender.clone();
                let exited = Arc::new(AtomicBool::new(false));
                let exited_watcher = exited.clone();
                thread::Builder::new()
                    .name(format!("seatloom-domain-host-{domain}"))
                    .spawn(move || {
                        let _ = child.wait();
                        exited_watcher.store(true, Ordering::SeqCst);
                        let _ = sender.send(SupervisionCommand::ProcessExited { domain, identity });
                    })
                    .expect("spawn domain host watcher");
                self.last_display.insert(domain, display_number);
                self.hosts.insert(
                    domain,
                    LaunchedHost {
                        scope,
                        identity,
                        pidfd: spawned.pidfd,
                        exited,
                        generation: start.host_generation,
                        wayland_socket,
                        display_number,
                    },
                );
            }
            Err(error) => {
                eprintln!(
                    "seatloomd: domain {domain}: C-R9 replacement host refused ({error:?}); staying in trusted recovery"
                );
                terminate_spawned(spawned, self.launch.stop_timeout);
            }
        }
    }

    fn live_scope(&self, domain: u64) -> Option<HostScope> {
        let service = self.service.upgrade()?;
        let guard = service.lock().expect("domain host lock");
        guard.supervisor().scope(domain)
    }

    fn allocate_display(&self, domain: u64, used: &HashSet<u32>) -> Option<u32> {
        let span = self
            .launch
            .display_max
            .checked_sub(self.launch.display_min)?
            .checked_add(1)?;
        let start = (domain % u64::from(span)) as u32;
        for step in 0..span {
            let number = self.launch.display_min + ((start + step) % span);
            if self.last_display.get(&domain) == Some(&number) {
                continue;
            }
            if used.contains(&number) {
                continue;
            }
            if x11_socket_path(Path::new(X11_SOCKET_DIR), number).exists() {
                continue;
            }
            return Some(number);
        }
        None
    }

    fn stop_and_prove_exit(&self, host: &LaunchedHost) -> bool {
        let pidfd = host.pidfd.as_raw_fd();
        if self.wait_for_exit(host, self.launch.stop_timeout) {
            return true;
        }
        let _ = pidfd_signal(pidfd, Signal::SIGTERM);
        if self.wait_for_exit(host, self.launch.stop_timeout) {
            return true;
        }
        let _ = pidfd_signal(pidfd, Signal::SIGKILL);
        self.wait_for_exit(host, self.launch.stop_timeout)
    }

    fn wait_for_exit(&self, host: &LaunchedHost, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if launched_host_exited(host) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(EXIT_POLL_INTERVAL);
        }
    }

    /// An externally attached host (reported through `StartDomainHost`) has
    /// no local Child handle; prove exit from `/proc` and `pidfd` directly.
    fn prove_external_exit(&self, identity: ProcessIdentity) -> bool {
        let pid = identity.pid;
        let start = identity.start_time;
        let pidfd = match pidfd_open(pid) {
            Ok(pidfd) => pidfd,
            // The kernel proved no live process currently holds this PID.
            Err(error) if error.raw_os_error() == Some(nix::libc::ESRCH) => return true,
            Err(_) => return false,
        };
        if pidfd_process(pidfd.as_raw_fd()).ok() != Some(pid) {
            return false;
        }
        let observed = observe_process_instance(pid, start, Some(pidfd.as_raw_fd()));
        // The UID check only matters for a verified live instance; an
        // observation gap must never reach the signal path.
        let uid_matches =
            matches!(observed, ProcessExit::Running) && process_uid(pid) == Some(identity.uid);
        match external_exit_verdict(observed, uid_matches) {
            ExternalExitVerdict::Settle => return true,
            ExternalExitVerdict::SignalAndWait => {}
            ExternalExitVerdict::Reject => return false,
        }
        let _ = pidfd_signal(pidfd.as_raw_fd(), Signal::SIGTERM);
        if wait_pidfd_exit(pid, start, pidfd.as_raw_fd(), self.launch.stop_timeout) {
            return true;
        }
        let _ = pidfd_signal(pidfd.as_raw_fd(), Signal::SIGKILL);
        wait_pidfd_exit(pid, start, pidfd.as_raw_fd(), self.launch.stop_timeout)
    }

    fn cleanup_paths(&self, host: &LaunchedHost) {
        let _ = std::fs::remove_file(&host.wayland_socket);
        let _ = std::fs::remove_file(x11_socket_path(
            Path::new(X11_SOCKET_DIR),
            host.display_number,
        ));
        let _ = std::fs::remove_file(restricted_xauthority_path(&host.scope));
    }

    fn stop_all(&mut self) {
        let hosts: Vec<_> = self.hosts.drain().map(|(_, host)| host).collect();
        for host in hosts {
            if !launched_host_exited(&host) {
                let pidfd = host.pidfd.as_raw_fd();
                let _ = pidfd_signal(pidfd, Signal::SIGTERM);
                if !self.wait_for_exit(&host, self.launch.stop_timeout) {
                    let _ = pidfd_signal(pidfd, Signal::SIGKILL);
                    let _ = self.wait_for_exit(&host, self.launch.stop_timeout);
                }
            }
            self.cleanup_paths(&host);
        }
    }
}

fn launched_host_exited(host: &LaunchedHost) -> bool {
    host.exited.load(Ordering::SeqCst)
        || pidfd_exited(
            host.identity.pid,
            host.identity.start_time,
            host.pidfd.as_raw_fd(),
        )
}

fn wait_pidfd_exit(
    pid: u32,
    start_time: u64,
    pidfd: std::os::fd::RawFd,
    timeout: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if pidfd_exited(pid, start_time, pidfd) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(EXIT_POLL_INTERVAL);
    }
}

fn pidfd_exited(pid: u32, start_time: u64, pidfd: std::os::fd::RawFd) -> bool {
    matches!(
        observe_process_instance(pid, start_time, Some(pidfd)),
        ProcessExit::Exited
    )
}

fn spawn_host_process(
    launch: &DomainHostLaunch,
    host_control_socket: &Path,
    domain: u64,
    scope: &HostScope,
    display_number: u32,
    wayland_socket: &Path,
) -> io::Result<SpawnedHost> {
    if !launch.executable.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "domain host executable must be an absolute path",
        ));
    }
    let current_uid = Uid::effective().as_raw();
    let (gid, account_name) = if scope.uid != current_uid {
        let user = User::from_uid(Uid::from_raw(scope.uid))
            .map_err(|error| io::Error::other(format!("login account lookup: {error}")))?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("login UID {} has no local account", scope.uid),
                )
            })?;
        let name = CString::new(user.name).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "login account name contains a NUL byte",
            )
        })?;
        (user.gid.as_raw(), Some(name))
    } else {
        (0, None)
    };
    let runtime_root = PathBuf::from(format!("/run/user/{}", scope.uid));
    let mut command = Command::new(&launch.executable);
    command
        .arg("--domain")
        .arg(domain.to_string())
        .arg("--host-control-socket")
        .arg(host_control_socket)
        .arg("--wayland-socket")
        .arg(wayland_socket)
        .arg("--x11-display")
        .arg(format!(":{display_number}"))
        .arg("--attach-timeout-ms")
        .arg(launch.attach_timeout.as_millis().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env(
            "XDG_RUNTIME_DIR",
            runtime_root.to_string_lossy().into_owned(),
        )
        // The service account does not have DAC override; Rust changes the
        // working directory before `pre_exec` drops to the login UID, so a
        // login-only runtime directory would fail with EACCES. Only enter it
        // when the service UID already matches the login UID.
        .current_dir(if scope.uid == current_uid && runtime_root.is_dir() {
            runtime_root
        } else {
            PathBuf::from("/")
        });
    let uid = scope.uid;
    // SAFETY: the pre-exec closure only calls async-signal-safe libc calls:
    // setsid, initgroups, setgid and setuid.
    unsafe {
        command.pre_exec(move || {
            if nix::libc::setsid() < 0 {
                return Err(io::Error::other(format!(
                    "setsid: {}",
                    io::Error::last_os_error()
                )));
            }
            if current_uid != uid {
                let name = account_name.as_ref().expect("resolved login account");
                if nix::libc::initgroups(name.as_ptr(), gid) < 0 {
                    return Err(io::Error::other(format!(
                        "initgroups: {}",
                        io::Error::last_os_error()
                    )));
                }
                if nix::libc::setgid(gid) < 0 {
                    return Err(io::Error::other(format!(
                        "setgid: {}",
                        io::Error::last_os_error()
                    )));
                }
                if nix::libc::setuid(uid) < 0 {
                    return Err(io::Error::other(format!(
                        "setuid: {}",
                        io::Error::last_os_error()
                    )));
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), format!("spawn domain host: {error}")))?;
    let pid = child.id();
    let Some(start_time) = process_start_time(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "launched domain host has no kernel start time",
        ));
    };
    let Some(observed_uid) = process_uid(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("launched domain host has no kernel UID"));
    };
    let Some(pgrp) = process_group(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "launched domain host has no kernel process group",
        ));
    };
    if observed_uid != scope.uid || pgrp != u64::from(pid) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launched domain host is not in its own login process group",
        ));
    }
    let pidfd = match pidfd_open(pid) {
        Ok(pidfd) => pidfd,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                error.kind(),
                format!("pidfd_open domain host: {error}"),
            ));
        }
    };
    if observe_process_instance(pid, start_time, Some(pidfd.as_raw_fd())) != ProcessExit::Running
        || pidfd_process(pidfd.as_raw_fd()).ok() != Some(pid)
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "launched domain host pidfd does not prove the process instance",
        ));
    }
    Ok(SpawnedHost {
        child,
        identity: ProcessIdentity {
            pid,
            start_time,
            uid: scope.uid,
            supervised_instance: pgrp,
        },
        pidfd,
    })
}

fn terminate_spawned(mut spawned: SpawnedHost, timeout: Duration) {
    let pidfd = spawned.pidfd.as_raw_fd();
    if !pidfd_exited(spawned.identity.pid, spawned.identity.start_time, pidfd) {
        let _ = pidfd_signal(pidfd, Signal::SIGTERM);
        if !wait_pidfd_exit(
            spawned.identity.pid,
            spawned.identity.start_time,
            pidfd,
            timeout,
        ) {
            let _ = pidfd_signal(pidfd, Signal::SIGKILL);
            let _ = wait_pidfd_exit(
                spawned.identity.pid,
                spawned.identity.start_time,
                pidfd,
                timeout,
            );
        }
    }
    // If the target runs as another UID and the supervisor may not signal it,
    // never block the worker joining; once it exits, the reaper collects it.
    match spawned.child.try_wait() {
        Ok(Some(_)) => {}
        _ => {
            let mut child = spawned.child;
            thread::spawn(move || {
                let _ = child.wait();
            });
        }
    }
}

/// Decision for proving an externally attached host exited. Only an
/// explicitly verified live instance (running with the recorded start time)
/// may be signalled; an observation gap is never exit evidence and never
/// reaches the signal path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalExitVerdict {
    Settle,
    SignalAndWait,
    Reject,
}

fn external_exit_verdict(observed: ProcessExit, uid_matches: bool) -> ExternalExitVerdict {
    match observed {
        ProcessExit::Exited => ExternalExitVerdict::Settle,
        ProcessExit::Unknown => ExternalExitVerdict::Reject,
        ProcessExit::Running if uid_matches => ExternalExitVerdict::SignalAndWait,
        ProcessExit::Running => ExternalExitVerdict::Reject,
    }
}

/// The child the system supervisor created for a session's registered launch
/// slot, together with the kernel identity it read back after creation.
pub(crate) struct SpawnedApp {
    pub child: Child,
    pub identity: ProcessIdentity,
}

/// Environment entries a session may pass through to its application. Login
/// identity variables, dynamic-loader controls and the session's own
/// credential/control descriptors are set by the supervisor, never by the
/// requester.
const RESERVED_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "XDG_RUNTIME_DIR",
    "SEATLOOM_CREDENTIAL_FD",
    "SEATLOOM_SEAT",
    "SEATLOOM_SEAT_GENERATION",
    "SEATLOOM_LOGIN_INSTANCE",
    "SEATLOOM_LOGIN_GENERATION",
    "SEATLOOM_DOMAIN",
    "SEATLOOM_PAM_SERVICE",
    "SEATLOOM_SESSION_INSTANCE",
    "SEATLOOM_SESSION_CONTROL_SOCKET",
];

fn sanitized_app_env(environment: &[(String, String)]) -> io::Result<Vec<(String, String)>> {
    let mut cleaned = Vec::new();
    for (key, value) in environment {
        if key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid launch environment entry",
            ));
        }
        if key.starts_with("LD_") || RESERVED_ENV.contains(&key.as_str()) {
            continue;
        }
        cleaned.push((key.clone(), value.clone()));
    }
    Ok(cleaned)
}

/// Spawn the application process for a session's registered launch slot as the
/// login UID, inside the exact supervised process group the domain ledger bound
/// to that session. The caller receives the kernel identity read back after
/// creation; the session never supplies a PID.
pub(crate) fn spawn_supervised_app(
    program: &str,
    args: &[String],
    environment: &[(String, String)],
    uid: u32,
    supervised_instance: u64,
) -> io::Result<SpawnedApp> {
    let environment = sanitized_app_env(environment)?;
    spawn_supervised_process(program, args, &environment, uid, supervised_instance)
}

/// Spawn the fixed Settings process with supervisor-owned reserved variables
/// (session control socket, login and domain identity). The requester never
/// contributes these keys; only the named reserved set is accepted here.
pub(crate) fn spawn_supervised_settings(
    program: &str,
    environment: &[(String, String)],
    uid: u32,
    supervised_instance: u64,
) -> io::Result<SpawnedApp> {
    for (key, value) in environment {
        if !RESERVED_ENV.contains(&key.as_str()) || value.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid supervisor environment entry",
            ));
        }
    }
    spawn_supervised_process(program, &[], environment, uid, supervised_instance)
}

fn spawn_supervised_process(
    program: &str,
    args: &[String],
    environment: &[(String, String)],
    uid: u32,
    supervised_instance: u64,
) -> io::Result<SpawnedApp> {
    let program_path = Path::new(program);
    if !program_path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch program must be an absolute path",
        ));
    }
    if supervised_instance == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launch target has no supervised process group",
        ));
    }
    let current_uid = Uid::effective().as_raw();
    let (gid, account_name, login_name, home, shell) = if uid != current_uid {
        let user = User::from_uid(Uid::from_raw(uid))
            .map_err(|error| io::Error::other(format!("login account lookup: {error}")))?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("login UID {uid} has no local account"),
                )
            })?;
        let name = CString::new(user.name.clone()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "login account name contains a NUL byte",
            )
        })?;
        (
            user.gid.as_raw(),
            Some(name),
            user.name,
            user.dir,
            user.shell,
        )
    } else {
        let fallback_home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        let fallback_shell = std::env::var_os("SHELL")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/bin/sh"));
        let fallback_user = std::env::var("USER").unwrap_or_else(|_| uid.to_string());
        match User::from_uid(Uid::from_raw(uid)).ok().flatten() {
            Some(user) => (user.gid.as_raw(), None, user.name, user.dir, user.shell),
            None => (0, None, fallback_user, fallback_home, fallback_shell),
        }
    };
    let runtime_root = PathBuf::from(format!("/run/user/{uid}"));
    let mut command = Command::new(program_path);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &home)
        .env("USER", &login_name)
        .env("LOGNAME", &login_name)
        .env("SHELL", &shell)
        .env(
            "XDG_RUNTIME_DIR",
            runtime_root.to_string_lossy().into_owned(),
        )
        .envs(environment.iter().cloned())
        .current_dir(if home.is_dir() {
            home.clone()
        } else {
            PathBuf::from("/")
        });
    // SAFETY: the pre-exec closure only calls async-signal-safe libc calls:
    // setpgid, initgroups, setgid and setuid.
    unsafe {
        command.pre_exec(move || {
            if nix::libc::setpgid(0, supervised_instance as i32) < 0 {
                return Err(io::Error::other(format!(
                    "setpgid: {}",
                    io::Error::last_os_error()
                )));
            }
            if current_uid != uid {
                let name = account_name.as_ref().expect("resolved login account");
                if nix::libc::initgroups(name.as_ptr(), gid) < 0 {
                    return Err(io::Error::other(format!(
                        "initgroups: {}",
                        io::Error::last_os_error()
                    )));
                }
                if nix::libc::setgid(gid) < 0 {
                    return Err(io::Error::other(format!(
                        "setgid: {}",
                        io::Error::last_os_error()
                    )));
                }
                if nix::libc::setuid(uid) < 0 {
                    return Err(io::Error::other(format!(
                        "setuid: {}",
                        io::Error::last_os_error()
                    )));
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), format!("spawn application: {error}")))?;
    let pid = child.id();
    let Some(start_time) = process_start_time(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "launched application has no kernel start time",
        ));
    };
    let Some(observed_uid) = process_uid(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other("launched application has no kernel UID"));
    };
    let Some(pgrp) = process_group(pid) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::other(
            "launched application has no kernel process group",
        ));
    };
    if observed_uid != uid || pgrp != supervised_instance {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "launched application is not in the session's supervised process group",
        ));
    }
    Ok(SpawnedApp {
        child,
        identity: ProcessIdentity {
            pid,
            start_time,
            uid,
            supervised_instance: pgrp,
        },
    })
}

/// Reap a confirmed application child so it does not stay a zombie until the
/// daemon exits.
pub(crate) fn reap_supervised_app(mut child: Child) {
    let _ = thread::Builder::new()
        .name("seatloom-app-reaper".to_string())
        .spawn(move || {
            let _ = child.wait();
        });
}

/// Stop a child the supervisor created but could not confirm.
pub(crate) fn terminate_supervised_app(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_core::{
        CredentialSigner, EngineConfig, HeadlessBackend, LoginGrant, OutputConfig, SeatConfig,
        SystemClock,
    };
    use seatloom_domain_host::{
        DomainHostService, ProcessProbe, SupervisorBinding, SystemHostClock,
    };

    #[test]
    fn external_exit_verdict_never_signals_an_unverified_instance() {
        // An observation gap is never exit evidence and never reaches the
        // signal path, even when the observed UID happens to match.
        assert_eq!(
            external_exit_verdict(ProcessExit::Unknown, true),
            ExternalExitVerdict::Reject
        );
        assert_eq!(
            external_exit_verdict(ProcessExit::Unknown, false),
            ExternalExitVerdict::Reject
        );
        // Only a verified live instance (running with matching start time)
        // may be signalled, and only when its UID matches the recorded one.
        assert_eq!(
            external_exit_verdict(ProcessExit::Running, true),
            ExternalExitVerdict::SignalAndWait
        );
        assert_eq!(
            external_exit_verdict(ProcessExit::Running, false),
            ExternalExitVerdict::Reject
        );
        assert_eq!(
            external_exit_verdict(ProcessExit::Exited, true),
            ExternalExitVerdict::Settle
        );
        assert_eq!(
            external_exit_verdict(ProcessExit::Exited, false),
            ExternalExitVerdict::Settle
        );
    }

    struct TestProbe;

    impl ProcessProbe for TestProbe {
        fn alive(&self, pid: u32, start_time: u64, uid: u32) -> bool {
            crate::proc::verify_process_instance(pid, start_time, uid)
        }

        fn in_group(&self, pid: u32, start_time: u64, uid: u32, supervised_instance: u64) -> bool {
            crate::proc::verify_process_group(pid, start_time, uid, supervised_instance)
        }
    }

    fn test_engine(uid: u32, domain: u64) -> Arc<Mutex<Engine>> {
        let clock = Arc::new(SystemClock);
        let mut engine = Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 320, 240)],
            }),
            clock.clone(),
            Arc::new(crate::proc::ProcVerifier),
            CredentialSigner::random(1),
            Box::new(HeadlessBackend::new(clock)),
        )
        .expect("engine");
        engine
            .grant_login(LoginGrant {
                login_instance: 1,
                login_generation: 1,
                domain,
                seat: 1,
                uid,
                authorized_outputs: None,
            })
            .expect("grant login");
        Arc::new(Mutex::new(engine))
    }

    #[test]
    fn replacement_install_refuses_when_attachment_changes_after_the_recovery_proof() {
        let uid = Uid::effective().as_raw();
        let domain = 77;
        let engine = test_engine(uid, domain);
        let scope = HostScope {
            login_instance: 1,
            login_generation: 1,
            domain,
            seat: 1,
            uid,
        };
        let service = Arc::new(Mutex::new(DomainHostService::new(
            Arc::new(SystemHostClock),
            Arc::new(TestProbe),
            crate::domain::SUPERVISOR_GENERATION,
            Some(SupervisorBinding {
                pid: std::process::id(),
                start_time: process_start_time(std::process::id()).expect("own start"),
                uid,
            }),
        )));
        let peer = crate::domain::self_peer();
        service
            .lock()
            .expect("service")
            .bind_supervisor(peer, crate::domain::SUPERVISOR_GENERATION)
            .expect("bind supervisor");
        service
            .lock()
            .expect("service")
            .register_login(scope)
            .expect("register login");
        engine.lock().expect("engine").host_lost(domain);

        let dir = tempfile::tempdir().expect("tempdir");
        let script = dir.path().join("candidate-host.sh");
        std::fs::write(&script, "#!/bin/sh\nexec sleep 10\n").expect("write script");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
                .expect("script mode");
        }
        let (sender, _receiver) = mpsc::channel();
        let hook_engine = engine.clone();
        let mut worker = Worker {
            launch: DomainHostLaunch {
                executable: script,
                settings_entry: None,
                display_min: 63_000,
                display_max: 63_010,
                attach_timeout: Duration::from_millis(200),
                stop_timeout: Duration::from_millis(200),
            },
            host_control_socket: dir.path().join("host.sock"),
            service: Arc::downgrade(&service),
            engine: Some(Arc::downgrade(&engine)),
            hosts: HashMap::new(),
            handled_losses: HashMap::new(),
            last_display: HashMap::new(),
            sender,
            before_install: Some(Box::new(move || {
                // Detach after the recovery proof was admitted and before the
                // replacement process is installed.
                let _ = hook_engine
                    .lock()
                    .expect("engine")
                    .revoke_domain(domain, seatloom_protocol::Reason::Unavailable);
            })),
        };
        worker.spawn_replacement(domain, scope, true);
        let guard = service.lock().expect("service");
        assert!(
            guard.current_host(domain).is_none(),
            "a detached domain must not install the replacement host under the old proof"
        );
    }
}
