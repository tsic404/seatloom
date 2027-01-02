use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use seatloom_protocol::{EffectRef, Format, Rect};
use thiserror::Error;

pub type ConnectionId = u64;
pub type ProducerId = u64;
pub type DomainId = u64;
pub type OutputId = u64;
pub type BufferId = u64;
pub type TicketId = u64;
pub type SnapshotId = u64;

/// Monotonic and wall clocks, injectable for deterministic tests.
pub trait Clock: Send + Sync {
    fn unix_ns(&self) -> u64;
    fn mono_ns(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_ns(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    }

    fn mono_ns(&self) -> u64 {
        static START: std::sync::LazyLock<std::time::Instant> =
            std::sync::LazyLock::new(std::time::Instant::now);
        START.elapsed().as_nanos() as u64
    }
}

/// Test clock with manually advanced time.
#[derive(Debug)]
pub struct ManualClock {
    unix_ns: AtomicU64,
    mono_ns: AtomicU64,
}

impl ManualClock {
    pub fn new(unix_ns: u64) -> Self {
        ManualClock {
            unix_ns: AtomicU64::new(unix_ns),
            mono_ns: AtomicU64::new(0),
        }
    }

    pub fn advance(&self, delta_ns: u64) {
        self.unix_ns.fetch_add(delta_ns, Ordering::SeqCst);
        self.mono_ns.fetch_add(delta_ns, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn unix_ns(&self) -> u64 {
        self.unix_ns.load(Ordering::SeqCst)
    }

    fn mono_ns(&self) -> u64 {
        self.mono_ns.load(Ordering::SeqCst)
    }
}

/// Kernel peer identity observed on the producer socket. The process start
/// time is read from `/proc` by the daemon and forms the process instance used
/// in launch proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time: Option<u64>,
}

/// Verifies a system service manager's process start proof. The daemon reads
/// `/proc/<pid>/stat`; tests inject fixed facts.
pub trait ProcessVerifier: Send + Sync {
    fn verify(&self, pid: u32, start_time: u64, uid: u32) -> bool;
}

/// Test verifier backed by a fixed table of `(pid, start_time, uid)`.
#[derive(Debug, Default, Clone)]
pub struct StaticProcessVerifier {
    entries: Arc<Mutex<HashMap<u32, (u64, u32)>>>,
}

impl StaticProcessVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, pid: u32, start_time: u64, uid: u32) {
        self.entries
            .lock()
            .expect("verifier lock")
            .insert(pid, (start_time, uid));
    }

    pub fn remove(&self, pid: u32) {
        self.entries.lock().expect("verifier lock").remove(&pid);
    }
}

impl ProcessVerifier for StaticProcessVerifier {
    fn verify(&self, pid: u32, start_time: u64, uid: u32) -> bool {
        self.entries
            .lock()
            .expect("verifier lock")
            .get(&pid)
            .is_some_and(|(entry_start, entry_uid)| *entry_start == start_time && *entry_uid == uid)
    }
}

/// Configured output. Generations and ids are assigned by the engine.
///
/// The three presentation paths are capability flags: a path is only offered
/// when it has been probed and verified for this device combination. The
/// headless stand-in verifies direct scanout only; plane composition and full
/// system composition require device evidence that the headless backend does
/// not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputConfig {
    pub alias: String,
    pub width: u32,
    pub height: u32,
    pub logical: Rect,
    pub scale_num: u32,
    pub scale_den: u32,
    pub transform: u16,
    pub color_formats: Vec<String>,
    pub color_spaces: Vec<String>,
    pub transfer_functions: Vec<String>,
    pub refresh_min_mhz: u32,
    pub refresh_max_mhz: u32,
    pub formats: Vec<Format>,
    pub sync_types: Vec<u16>,
    pub modes: Vec<String>,
    pub budget: u64,
    pub effects: Vec<EffectRef>,
    pub direct_scanout: bool,
    pub plane_composition: bool,
    pub full_system_composition: bool,
}

impl OutputConfig {
    /// A full-screen headless output accepting XR24/AR24 buffers with explicit
    /// fence sync. It advertises no refresh timing (0/0) because stage 0 has
    /// no physical refresh or VRR evidence.
    pub fn standard(alias: &str, width: u32, height: u32) -> Self {
        OutputConfig {
            alias: alias.to_string(),
            width,
            height,
            logical: Rect {
                x: 0,
                y: 0,
                width: width as i32,
                height: height as i32,
            },
            scale_num: 1,
            scale_den: 1,
            transform: 0,
            color_formats: vec!["rgb".to_string()],
            color_spaces: vec!["srgb".to_string()],
            transfer_functions: vec!["srgb".to_string()],
            refresh_min_mhz: 0,
            refresh_max_mhz: 0,
            formats: vec![
                Format {
                    fourcc: FOURCC_XR24,
                    modifier: 0,
                },
                Format {
                    fourcc: FOURCC_AR24,
                    modifier: 0,
                },
            ],
            sync_types: vec![SYNC_TYPE_FILE],
            modes: vec!["buffer".to_string()],
            budget: 4 * 1024 * 1024,
            effects: Vec::new(),
            direct_scanout: true,
            plane_composition: false,
            full_system_composition: false,
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.alias.is_empty() {
            return Err(ConfigError::InvalidOutput);
        }
        if self.width == 0 || self.height == 0 {
            return Err(ConfigError::InvalidOutput);
        }
        if self.logical.width <= 0 || self.logical.height <= 0 {
            return Err(ConfigError::InvalidOutput);
        }
        if self.scale_num == 0 || self.scale_den == 0 {
            return Err(ConfigError::InvalidOutput);
        }
        if self.refresh_min_mhz > self.refresh_max_mhz {
            return Err(ConfigError::InvalidOutput);
        }
        // Announcing a tier turns it into a promise. A presentation mode
        // without a proven table row stays closed even when a configuration
        // sets it, so no deployment can leak a candidate or unverified tier.
        // A configured refresh window is timing information for producers
        // (C-90), not a refresh-tier promise: the `refresh.*` tiers stay in
        // the closed table and a producer still has to measure any claim.
        for mode in &self.modes {
            if !crate::capability::mode_announced(mode) {
                return Err(ConfigError::UnannouncedMode(mode.clone()));
            }
        }
        Ok(())
    }
}

pub const FOURCC_XR24: u32 = 0x3432_5258;
pub const FOURCC_AR24: u32 = 0x3432_5241;
/// Explicit sync-file acquire fence.
pub const SYNC_TYPE_FILE: u16 = 1;

#[derive(Debug, Clone)]
pub struct OutputState {
    pub output_id: u64,
    pub config: OutputConfig,
    pub generation: u32,
    pub capability_generation: u32,
}

/// M-4's current output evidence for one output generation. The daemon
/// intersects this with the Worker's offscreen probe combinations before it
/// publishes or issues a render ticket; a Worker probe never proves terminal
/// reachability on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M4OutputEvidence {
    pub output_id: u64,
    pub output_generation: u64,
    pub formats: Vec<(u32, u64)>,
    pub sync_types: Vec<u16>,
    pub full_system_composition: bool,
    pub plane_composition: bool,
    pub direct_scanout: bool,
    pub terminal_ready: bool,
    pub trusted_layer_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatConfig {
    pub seat_id: u64,
    pub outputs: Vec<OutputConfig>,
}

impl SeatConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.outputs.is_empty() {
            return Err(ConfigError::EmptySeat);
        }
        let mut seen = std::collections::HashSet::new();
        for output in &self.outputs {
            output.validate()?;
            if !seen.insert(output.alias.clone()) {
                return Err(ConfigError::DuplicateAlias(output.alias.clone()));
            }
        }
        Ok(())
    }
}

/// Engine tuning knobs. Defaults follow the protocol draft limits.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub seat: SeatConfig,
    pub credential_ttl_ns: u64,
    pub max_outstanding_requests: usize,
    pub frame_queue_limit: usize,
    pub max_dimension: u32,
    pub max_planes: usize,
    pub max_damage_rects: usize,
}

impl EngineConfig {
    pub fn new(seat: SeatConfig) -> Self {
        EngineConfig {
            seat,
            credential_ttl_ns: 30_000_000_000,
            max_outstanding_requests: 64,
            frame_queue_limit: 2,
            max_dimension: 16384,
            max_planes: 4,
            max_damage_rects: 64,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        self.seat.validate()?;
        if self.credential_ttl_ns == 0 || self.credential_ttl_ns > 30_000_000_000 {
            return Err(ConfigError::InvalidCredentialTtl);
        }
        if self.max_outstanding_requests == 0 || self.frame_queue_limit == 0 {
            return Err(ConfigError::InvalidLimits);
        }
        if self.max_dimension == 0 || self.max_planes == 0 || self.max_damage_rects == 0 {
            return Err(ConfigError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("seat has no outputs")]
    EmptySeat,
    #[error("duplicate output alias {0}")]
    DuplicateAlias(String),
    #[error("invalid output configuration")]
    InvalidOutput,
    #[error("credential ttl must be between 1ns and 30s")]
    InvalidCredentialTtl,
    #[error("engine limits must be nonzero")]
    InvalidLimits,
    #[error("presentation mode {0} is not announced")]
    UnannouncedMode(String),
}

/// Login grant recorded by the system control plane after the login authority
/// proves a login instance. `authorized_outputs` narrows the domain's output
/// view; `None` authorizes every current output of the seat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginGrant {
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: DomainId,
    pub seat: u64,
    pub uid: u32,
    pub authorized_outputs: Option<Vec<String>>,
}

/// Request for a one-time registration credential. The service manager's
/// process proof is supplied as `(process_pid, process_start_time)` and
/// verified by the engine against the operating system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub login_instance: u64,
    pub login_generation: u32,
    pub process_pid: u32,
    pub process_start_time: u64,
    pub role: u16,
    pub purpose: u16,
    pub domain: DomainId,
    pub seat: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ControlError {
    #[error("seat or domain is unavailable")]
    Unavailable,
    #[error("grant already exists")]
    AlreadyExists,
    #[error("invalid grant")]
    Invalid,
}

/// Events produced by a control-plane operation, addressed to a producer
/// connection.
#[derive(Debug, Clone)]
pub struct DeliveredEvents {
    pub connection: ConnectionId,
    pub events: Vec<WireMessage>,
}

/// A message plus the header fields needed to frame it on the wire.
#[derive(Debug, Clone)]
pub struct WireMessage {
    pub message: seatloom_protocol::Message,
    pub request_id: u64,
    pub generation: u32,
}
