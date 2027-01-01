//! Protected endpoint query and launch association contracts.
//!
//! These are the records returned through the C-R2 control port after role and
//! generation checks. A session supplies only its own references; the system
//! matches them against the supervised binding recorded earlier. Launch
//! results advance only on real process, presentation and input-gate proofs.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::endpoint::{Protocol, PublicEndpoint};
use crate::generation::{EndpointRef, HostGeneration, LaunchId, LaunchSlot};
use crate::host::{ProcessIdentity, ProcessProofSource};

pub const PROFILE_LUWE_MANAGED: &str = "luwe_managed";
pub const ROLE_SEATLOOM_DOMAIN: &str = "seatloom_domain";
pub const LAUNCH_SLOT_TTL_NS: u64 = 30_000_000_000;

/// Publisher and version reported by the protected endpoint query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Publisher {
    pub profile: String,
    pub role: String,
}

impl Publisher {
    pub fn managed() -> Self {
        Publisher {
            profile: PROFILE_LUWE_MANAGED.to_string(),
            role: ROLE_SEATLOOM_DOMAIN.to_string(),
        }
    }

    pub fn is_managed(&self) -> bool {
        self.profile == PROFILE_LUWE_MANAGED && self.role == ROLE_SEATLOOM_DOMAIN
    }
}

/// Role bound to a supervised session process. Applications and agents
/// cannot query with the same UID alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRole {
    SessionLauncher,
    SystemOps,
    Settings,
}

/// Protected channel through which one request arrived. The daemon derives
/// this from the listening socket and the kernel-provided peer credentials;
/// it is never a request field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlChannel {
    Supervisor,
    Host,
    Session,
}

/// Kernel-authenticated peer behind one protected control connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlPeer {
    pub channel: ControlChannel,
    pub pid: u32,
    pub start_time: u64,
    pub uid: u32,
}

/// Trusted startup identity allowed to bind the supervisor role. The daemon
/// is configured with this identity by its protected launcher; without it the
/// supervisor role stays closed even for a same-UID caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisorBinding {
    pub pid: u32,
    pub start_time: u64,
    pub uid: u32,
}

/// Process identity reported by the supervisor for one prepared slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupervisedProcess {
    pub slot: LaunchSlot,
    pub identity: ProcessIdentity,
    pub source: ProcessProofSource,
}

/// Supervised role binding for a session process. Established from a
/// supervised start proof, including the real process instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBinding {
    pub session_instance: u64,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub uid: u32,
    pub role: SessionRole,
    pub supervisor_instance: u64,
    pub pid: u32,
    pub start_time: u64,
}

/// Generation pair that makes a query view current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityView {
    pub authority_generation: u32,
    pub revision: u64,
}

/// Protected endpoint view returned to the login's verified session launcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointView {
    pub publisher: Publisher,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub authority_generation: u32,
    pub revision: u64,
    pub endpoints: Vec<PublicEndpoint>,
}

/// One protected launch registration request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchRequest {
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub launch_id: LaunchId,
    pub host_generation: HostGeneration,
    pub authority_generation: u32,
    pub revision: u64,
    pub endpoint: Option<EndpointRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchPhase {
    Registered,
    Dispatched,
    Presented,
    Interactive,
    Failed,
    Unknown,
}

impl LaunchPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            LaunchPhase::Registered => "registered",
            LaunchPhase::Dispatched => "dispatched",
            LaunchPhase::Presented => "presented",
            LaunchPhase::Interactive => "interactive",
            LaunchPhase::Failed => "failed",
            LaunchPhase::Unknown => "unknown",
        }
    }
}

/// Result of registering a launch. `already_registered` marks an idempotent
/// replay of the identical request; the one-time slot remains consumed once
/// used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparedLaunch {
    pub launch_slot: LaunchSlot,
    pub launch_id: LaunchId,
    pub host_generation: HostGeneration,
    pub expires_at_mono_ns: u64,
    pub already_registered: bool,
}

/// Read-back view of one launch. First-window fields are populated only after
/// real presentation proofs; `interactive` requires the current input gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchView {
    pub launch_id: LaunchId,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub phase: LaunchPhase,
    pub endpoint: Option<EndpointRef>,
    pub protocol: Option<Protocol>,
    pub window: Option<u64>,
    pub view: Option<u64>,
    pub layout_generation: Option<LaunchId>,
    pub frame_id: Option<u64>,
    pub presented_at_ns: Option<u64>,
    pub renderer_generation: Option<u64>,
    pub presentation_sequence: Option<u64>,
    pub interactive: bool,
    pub failure: Option<String>,
}

/// System-side presentation commit for one window, correlated with the host's
/// window facts. Renderer completion alone cannot construct this evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentationCommit {
    pub launch_id: LaunchId,
    pub host_generation: HostGeneration,
    pub renderer_generation: u64,
    pub endpoint: EndpointRef,
    pub protocol: Protocol,
    pub owner: ProcessIdentity,
    pub window: u64,
    pub view: u64,
    pub layout_generation: LaunchId,
    pub frame_id: u64,
    pub presented_at_ns: u64,
    pub frame_revision: u64,
    pub host_hit_revision: u64,
    pub output_id: u64,
    pub output_generation: u32,
}

/// Actual presentation receipt from the system commit ledger. The daemon
/// obtains this from the real presentation path; the control request never
/// supplies a boolean claiming presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemPresentationReceipt {
    pub domain: u64,
    pub producer_id: u64,
    pub authorization_generation: u32,
    pub renderer_generation: u64,
    pub presentation_sequence: u64,
    pub frame_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    /// Actual layout generation in force when the frame flipped, as carried
    /// by the system presentation receipt.
    pub layout_generation: u32,
    pub presented_at_ns: u64,
    pub route_generation: u32,
    pub first_frame_proven: bool,
    /// Content revision and geometry of the frame the system actually
    /// presented. Never supplied by the presentation request.
    pub content_revision: u64,
    pub width: u32,
    pub height: u32,
    /// Digest of the pixels the system actually flipped. It must equal the
    /// digest of the application buffer the host observed for this window
    /// revision, not merely its declared size.
    pub content_digest: u64,
    /// Host-verified window identity carried by the frame that actually
    /// flipped. `None` means the frame had no Host binding and cannot prove a
    /// first window.
    pub host_generation: Option<HostGeneration>,
    pub launch_id: Option<LaunchId>,
    pub window: u64,
    pub view: u64,
    pub host_hit_revision: u64,
}

/// Map the system's actual layout generation into the opaque 128-bit token
/// C-R8 reports for a presented launch. The value occupies the low four bytes
/// big-endian and the remaining bytes stay zero, so the read-back token is a
/// verifiable one-to-one mapping of the flipped layout.
pub fn layout_generation_token(generation: u32) -> LaunchId {
    let mut bytes = [0u8; 16];
    bytes[12..16].copy_from_slice(&generation.to_be_bytes());
    LaunchId::from_bytes(bytes).unwrap_or(LaunchId::ZERO)
}

/// Recover the system layout generation from a C-R8 layout token.
pub fn layout_generation_from_token(token: LaunchId) -> Option<u32> {
    let bytes = token.as_bytes();
    if bytes[..12].iter().any(|byte| *byte != 0) {
        return None;
    }
    let value = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    (value != 0).then_some(value)
}

/// Current ordinary input gate read from the system seat. The daemon derives
/// it from the real input router; the control request never supplies a
/// boolean claiming the gate is open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputGateEvidence {
    pub domain: Option<u64>,
    pub producer_id: Option<u64>,
    pub input_route_generation: u64,
    pub ordinary_input_open: bool,
    pub first_frame_proven: bool,
    pub presented_frame_id: Option<u64>,
    pub presentation_sequence: u64,
}

/// Current endpoint references the host must admit application peers for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEndpointAccess {
    pub endpoint: EndpointRef,
    pub protocol: Protocol,
}

/// One confirmed launch association the host may admit a protocol peer for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedLaunchAccess {
    pub launch_id: LaunchId,
    pub process: ProcessIdentity,
    pub endpoints: Vec<EndpointRef>,
}

/// Protected host-channel read-back of the endpoint and confirmed-launch
/// associations the current host generation must enforce on real protocol
/// peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAppAccess {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub endpoints: Vec<HostEndpointAccess>,
    pub launches: Vec<ConfirmedLaunchAccess>,
}

/// Window fact the host observed from a real confirmed application peer on
/// one endpoint (a Wayland buffer commit or an X11 mapped window). The system
/// presentation commit must match this same fact; a caller cannot invent the
/// window or view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostWindowFact {
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub launch_id: LaunchId,
    pub endpoint: EndpointRef,
    pub protocol: Protocol,
    pub owner: ProcessIdentity,
    pub window: u64,
    pub view: u64,
    /// Monotonic revision of content committed to this same window/view. The
    /// first commit is 1 and every later commit on the same surface advances
    /// it; the window and view references stay stable.
    pub revision: u64,
    /// Presentation geometry reported with this revision.
    pub width: u32,
    pub height: u32,
    /// Frame content revision the submitting peer declared for this commit.
    pub content_revision: u64,
    /// Digest of the committed application pixels, so a presented frame can
    /// prove it carries the content this window actually produced.
    pub content_digest: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LaunchError {
    #[error("endpoint is not ready")]
    NotReady,
    #[error("caller is not authorized for this operation")]
    NotAuthorized,
    #[error("launch or domain is not available")]
    NotAvailable,
    #[error("caller has no authenticated role")]
    Unauthenticated,
    #[error("authority is unavailable")]
    AuthorityUnavailable,
    #[error("automatic host rebuild quota is exhausted")]
    RecoveryExhausted,
    #[error("generation is stale")]
    StaleGeneration,
    #[error("launch id is already used with a different registration")]
    Conflict,
    #[error("launch slot has expired")]
    Expired,
    #[error("request is invalid")]
    Invalid,
}

impl LaunchError {
    pub fn code(&self) -> &'static str {
        match self {
            LaunchError::NotReady => "not_ready",
            LaunchError::NotAuthorized => "not_authorized",
            LaunchError::NotAvailable => "not_available",
            LaunchError::Unauthenticated => "unauthenticated",
            LaunchError::AuthorityUnavailable => "authority_unavailable",
            LaunchError::RecoveryExhausted => "recovery_exhausted",
            LaunchError::StaleGeneration => "stale_generation",
            LaunchError::Conflict => "conflict",
            LaunchError::Expired => "expired",
            LaunchError::Invalid => "invalid",
        }
    }
}

/// Internal slot registration. It is bound to the session instance, launch
/// id, login/domain/host generation and allowed endpoints, and expires 30
/// seconds after registration.
#[derive(Debug, Clone)]
pub(crate) struct SlotRecord {
    pub slot: LaunchSlot,
    pub session_instance: u64,
    pub launch_id: LaunchId,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub authority_generation: u32,
    pub allowed_endpoints: Vec<EndpointRef>,
    pub expires_mono_ns: u64,
    pub consumed: bool,
}

impl SlotRecord {
    pub fn is_expired(&self, now_mono_ns: u64) -> bool {
        now_mono_ns >= self.expires_mono_ns
    }
}

/// Internal launch registration and staged result.
#[derive(Debug, Clone)]
pub(crate) struct LaunchRecord {
    pub launch_id: LaunchId,
    pub session_instance: u64,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub host_generation: HostGeneration,
    pub requested_endpoint: Option<EndpointRef>,
    pub allowed_endpoints: Vec<EndpointRef>,
    pub slot: LaunchSlot,
    pub phase: LaunchPhase,
    pub process: Option<ProcessIdentity>,
    pub endpoint: Option<EndpointRef>,
    pub protocol: Option<Protocol>,
    pub window: Option<u64>,
    pub view: Option<u64>,
    pub layout_generation: Option<LaunchId>,
    pub frame_id: Option<u64>,
    pub presented_at_ns: Option<u64>,
    pub producer_id: Option<u64>,
    pub renderer_generation: Option<u64>,
    pub frame_revision: Option<u64>,
    pub host_hit_revision: Option<u64>,
    pub presentation_sequence: u64,
    pub window_fact: Option<HostWindowFact>,
    pub interactive: bool,
    pub failure: Option<String>,
}

impl LaunchRecord {
    pub fn view(&self) -> LaunchView {
        let presented = matches!(
            self.phase,
            LaunchPhase::Presented | LaunchPhase::Interactive
        );
        LaunchView {
            launch_id: self.launch_id,
            login_instance: self.login_instance,
            login_generation: self.login_generation,
            domain: self.domain,
            host_generation: self.host_generation,
            phase: self.phase,
            endpoint: self.endpoint,
            protocol: self.protocol,
            window: if presented { self.window } else { None },
            view: if presented { self.view } else { None },
            layout_generation: if presented {
                self.layout_generation
            } else {
                None
            },
            frame_id: if presented { self.frame_id } else { None },
            presented_at_ns: if presented {
                self.presented_at_ns
            } else {
                None
            },
            renderer_generation: if presented {
                self.renderer_generation
            } else {
                None
            },
            presentation_sequence: presented.then_some(self.presentation_sequence),
            interactive: self.interactive,
            failure: self.failure.clone(),
        }
    }

    pub fn same_registration(&self, request: &LaunchRequest) -> bool {
        self.login_instance == request.login_instance
            && self.login_generation == request.login_generation
            && self.domain == request.domain
            && self.host_generation == request.host_generation
            && self.requested_endpoint == request.endpoint
    }
}
