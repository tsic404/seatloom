//! Admission for the announced capability surface.
//!
//! The current protocol announces exactly one submission mode: a complete
//! producer-owned Buffer per frame. Scene, Render Graph and restricted Shader
//! are candidate clauses with no wire message, X11 acceleration, guest window
//! export and cross-GPU zero copy have no evidence on this surface, and an
//! output that advertises no measured refresh interval cannot carry a refresh
//! claim. This module turns each of those into a stable refusal or an explicit
//! fallback to the announced Buffer path, so the example never degrades into
//! an unannounced tier.

use seatloom_protocol::{Capabilities, Format, OutputView};

pub const BUFFER_CAPABILITY: &str = "buffer.v1";
pub const INPUT_CAPABILITY: &str = "input.v1";
pub const SCENE_CAPABILITY: &str = "scene.v1";
pub const GRAPH_CAPABILITY: &str = "graph.v1";
pub const SHADER_CAPABILITY: &str = "shader.v1";
pub const BUFFER_MODE: &str = "buffer";
pub const SCENE_MODE: &str = "scene";
pub const GRAPH_MODE: &str = "graph";
pub const SHADER_MODE: &str = "shader";

/// A submission or acceleration tier this compositor can be asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// One complete producer-owned image.
    Buffer,
    /// Restricted Scene snapshot (candidate clauses, no wire message yet).
    Scene,
    /// Render Graph execution (candidate clauses, no wire message yet).
    Graph,
    /// Restricted Shader effect (candidate clauses, no wire message yet).
    Shader,
    /// X11 DRI3 accelerated drawable.
    X11Dri3,
    /// X11 GLX accelerated drawable.
    X11Glx,
    /// Zero-copy import of a buffer that lives on another GPU.
    CrossGpuZeroCopy,
    /// Per-window export of a guest (VM or remote) window.
    GuestWindowExport,
    /// An output that belongs to a second Seat. One activation binds exactly
    /// one Seat and the protocol has no message to address another, so this
    /// remains unproven on this surface.
    SecondSeat,
}

impl Tier {
    pub fn label(self) -> &'static str {
        match self {
            Tier::Buffer => "buffer",
            Tier::Scene => "scene",
            Tier::Graph => "graph",
            Tier::Shader => "shader",
            Tier::X11Dri3 => "x11_dri3",
            Tier::X11Glx => "x11_glx",
            Tier::CrossGpuZeroCopy => "cross_gpu_zero_copy",
            Tier::GuestWindowExport => "guest_window_export",
            Tier::SecondSeat => "second_seat",
        }
    }

    fn capability(self) -> Option<&'static str> {
        match self {
            Tier::Buffer => Some(BUFFER_CAPABILITY),
            Tier::Scene => Some(SCENE_CAPABILITY),
            Tier::Graph => Some(GRAPH_CAPABILITY),
            Tier::Shader => Some(SHADER_CAPABILITY),
            Tier::X11Dri3
            | Tier::X11Glx
            | Tier::CrossGpuZeroCopy
            | Tier::GuestWindowExport
            | Tier::SecondSeat => None,
        }
    }

    fn mode(self) -> Option<&'static str> {
        match self {
            Tier::Buffer => Some(BUFFER_MODE),
            Tier::Scene => Some(SCENE_MODE),
            Tier::Graph => Some(GRAPH_MODE),
            Tier::Shader => Some(SHADER_MODE),
            Tier::X11Dri3
            | Tier::X11Glx
            | Tier::CrossGpuZeroCopy
            | Tier::GuestWindowExport
            | Tier::SecondSeat => None,
        }
    }
}

/// Why a tier could not be used as requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The connection or output snapshot does not announce this tier.
    NotAnnounced,
    /// The server announces the tier but this protocol has no message for it,
    /// so the example cannot express it without inventing a wire contract.
    NotRepresentable,
    /// The path would need a zero-copy or device-local import that has no
    /// evidence on this surface.
    UnverifiedCopy,
    /// The output advertises no measured refresh interval, so no refresh or
    /// present-time claim can be derived.
    UnmeasuredRefresh,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::NotAnnounced => "not_announced",
            Refusal::NotRepresentable => "not_representable",
            Refusal::UnverifiedCopy => "unverified_copy",
            Refusal::UnmeasuredRefresh => "unmeasured_refresh",
        }
    }
}

/// What the example will do with a tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Announced and implemented by this example.
    Admitted,
    /// Refused, with the announced complete-Buffer path used instead.
    FallbackToBuffer(Refusal),
    /// Refused with no usable alternative.
    Refused(Refusal),
}

/// What one activated connection and one output generation announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    pub capabilities: Vec<String>,
    pub modes: Vec<String>,
    pub refresh_min_mhz: u32,
    pub refresh_max_mhz: u32,
}

impl Announced {
    /// Build the announced surface from the connection's negotiated
    /// capabilities and the output's capability snapshot.
    pub fn new(negotiated: &[String], view: &OutputView, capabilities: &Capabilities) -> Self {
        Announced {
            capabilities: negotiated.to_vec(),
            modes: capabilities.modes.clone(),
            refresh_min_mhz: view.refresh_min_mhz,
            refresh_max_mhz: view.refresh_max_mhz,
        }
    }

    /// A tier is announced only when the connection negotiated its capability
    /// and the output snapshot lists its mode; neither half is inferred.
    pub fn announces(&self, tier: Tier) -> bool {
        let (Some(capability), Some(mode)) = (tier.capability(), tier.mode()) else {
            return false;
        };
        self.capabilities.iter().any(|value| value == capability)
            && self.modes.iter().any(|value| value == mode)
    }

    /// Modes this connection and output actually announce.
    pub fn announced_modes(&self) -> Vec<&str> {
        [Tier::Buffer, Tier::Scene, Tier::Graph, Tier::Shader]
            .into_iter()
            .filter(|tier| self.announces(*tier))
            .filter_map(|tier| tier.mode())
            .collect()
    }

    pub fn refresh(&self) -> Refresh {
        if self.refresh_min_mhz == 0 && self.refresh_max_mhz == 0 {
            Refresh::Unmeasured
        } else {
            Refresh::Measured {
                min_mhz: self.refresh_min_mhz,
                max_mhz: self.refresh_max_mhz,
            }
        }
    }

    /// Decide a tier. `required` means the caller cannot continue without it,
    /// so the only honest outcome is a refusal; otherwise the example falls
    /// back to the announced Buffer path.
    pub fn admit(&self, tier: Tier, required: bool) -> Admission {
        match tier {
            Tier::Buffer => {
                if self.announces(Tier::Buffer) {
                    Admission::Admitted
                } else {
                    Admission::Refused(Refusal::NotAnnounced)
                }
            }
            Tier::Scene | Tier::Graph | Tier::Shader => {
                // Candidates are never used even if a peer starts advertising
                // them: their wire behaviour is not frozen and this example has
                // no message to send.
                let refusal = if self.announces(tier) {
                    Refusal::NotRepresentable
                } else {
                    Refusal::NotAnnounced
                };
                if required {
                    Admission::Refused(refusal)
                } else {
                    Admission::FallbackToBuffer(refusal)
                }
            }
            Tier::X11Dri3 | Tier::X11Glx | Tier::GuestWindowExport | Tier::SecondSeat => {
                Admission::Refused(Refusal::NotRepresentable)
            }
            Tier::CrossGpuZeroCopy => {
                if required {
                    Admission::Refused(Refusal::UnverifiedCopy)
                } else {
                    Admission::FallbackToBuffer(Refusal::UnverifiedCopy)
                }
            }
        }
    }

    /// The example never derives a present time from an unmeasured interval and
    /// has no shared clock with the system compositor, so a requested refresh
    /// rate is either refused or dropped before the frame is submitted.
    /// `requested_hz` is the only place the caller's hertz is converted; the
    /// advertised interval is already in millihertz.
    pub fn plan_present_time(&self, requested_hz: Option<u32>) -> Result<Option<u64>, Refusal> {
        let Some(hz) = requested_hz else {
            return Ok(None);
        };
        // C-100: a producer may rely only on a capability the connection
        // actually negotiated. The `refresh.<rate>` tiers stay closed until
        // physical evidence exists, so a configured output window is timing
        // information, never an authorisation to claim a frame time. The
        // caller falls back to the proven Buffer path.
        let tier = format!("refresh.{hz}");
        if !self.capabilities.iter().any(|value| value == &tier) {
            return Err(Refusal::UnmeasuredRefresh);
        }
        let requested_mhz = hz.saturating_mul(1000);
        match self.refresh() {
            Refresh::Unmeasured => Err(Refusal::UnmeasuredRefresh),
            Refresh::Measured { min_mhz, max_mhz } => {
                if (min_mhz..=max_mhz).contains(&requested_mhz) {
                    Ok(None)
                } else {
                    Err(Refusal::UnmeasuredRefresh)
                }
            }
        }
    }

    /// Check an import against the output's advertised formats and sync types
    /// before the descriptor is sent. A format, modifier or sync type that the
    /// snapshot does not carry never reaches the server as a guess.
    pub fn admit_import(
        &self,
        formats: &[Format],
        sync_types: &[u16],
        fourcc: u32,
        modifier: u64,
        sync_type: u16,
    ) -> Result<(), Refusal> {
        let format_ok = formats
            .iter()
            .any(|format| format.fourcc == fourcc && format.modifier == modifier);
        if format_ok && sync_types.contains(&sync_type) {
            Ok(())
        } else {
            Err(Refusal::NotAnnounced)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    Unmeasured,
    Measured { min_mhz: u32, max_mhz: u32 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use seatloom_protocol::{EffectRef, Rect};

    fn view() -> OutputView {
        OutputView {
            alias: "primary".to_string(),
            output_id: 1,
            output_generation: 1,
            width: 640,
            height: 480,
            logical: Rect {
                x: 0,
                y: 0,
                width: 640,
                height: 480,
            },
            scale_num: 1,
            scale_den: 1,
            transform: 0,
            color_formats: vec!["rgb".to_string()],
            color_spaces: vec!["srgb".to_string()],
            transfer_functions: vec!["srgb".to_string()],
            refresh_min_mhz: 0,
            refresh_max_mhz: 0,
            layout_generation: 1,
            effects: Vec::<EffectRef>::new(),
        }
    }

    fn caps(modes: &[&str]) -> Capabilities {
        Capabilities {
            output_id: 1,
            output_generation: 1,
            capability_generation: 1,
            formats: vec![Format {
                fourcc: 0x3432_5258,
                modifier: 0,
            }],
            sync_types: vec![1],
            modes: modes.iter().map(|mode| mode.to_string()).collect(),
            budget: 0,
            effects: Vec::new(),
            capabilities: vec!["buffer.v1".to_string()],
            negotiated_generation: 1,
        }
    }

    fn announced() -> Announced {
        Announced::new(
            &[BUFFER_CAPABILITY.to_string(), INPUT_CAPABILITY.to_string()],
            &view(),
            &caps(&[BUFFER_MODE]),
        )
    }

    #[test]
    fn buffer_is_the_only_announced_mode() {
        let surface = announced();
        assert_eq!(surface.announced_modes(), ["buffer"]);
        assert_eq!(surface.admit(Tier::Buffer, true), Admission::Admitted);
    }

    #[test]
    fn candidate_modes_fall_back_to_buffer_when_optional() {
        let surface = announced();
        for tier in [Tier::Scene, Tier::Graph, Tier::Shader] {
            assert_eq!(
                surface.admit(tier, false),
                Admission::FallbackToBuffer(Refusal::NotAnnounced),
                "{tier:?} must fall back to the announced Buffer path"
            );
        }
    }

    #[test]
    fn candidate_modes_are_refused_when_required() {
        let surface = announced();
        for tier in [Tier::Scene, Tier::Graph, Tier::Shader] {
            assert_eq!(
                surface.admit(tier, true),
                Admission::Refused(Refusal::NotAnnounced),
                "{tier:?} must not be advertised as available"
            );
        }
    }

    #[test]
    fn an_announced_candidate_is_still_not_representable() {
        let surface = Announced::new(
            &[
                BUFFER_CAPABILITY.to_string(),
                SCENE_CAPABILITY.to_string(),
                GRAPH_CAPABILITY.to_string(),
                SHADER_CAPABILITY.to_string(),
            ],
            &view(),
            &caps(&[BUFFER_MODE, SCENE_MODE, GRAPH_MODE, SHADER_MODE]),
        );
        for tier in [Tier::Scene, Tier::Graph, Tier::Shader] {
            assert_eq!(
                surface.admit(tier, false),
                Admission::FallbackToBuffer(Refusal::NotRepresentable),
                "{tier:?} has no wire message, so announcing it must not make it usable"
            );
        }
    }

    #[test]
    fn hardware_paths_without_evidence_are_refused() {
        let surface = announced();
        for tier in [Tier::X11Dri3, Tier::X11Glx, Tier::GuestWindowExport] {
            assert_eq!(
                surface.admit(tier, false),
                Admission::Refused(Refusal::NotRepresentable)
            );
        }
        assert_eq!(
            surface.admit(Tier::CrossGpuZeroCopy, false),
            Admission::FallbackToBuffer(Refusal::UnverifiedCopy)
        );
        assert_eq!(
            surface.admit(Tier::CrossGpuZeroCopy, true),
            Admission::Refused(Refusal::UnverifiedCopy)
        );
    }

    #[test]
    fn a_buffer_mode_that_is_not_negotiated_is_refused() {
        let surface = Announced::new(&[], &view(), &caps(&[]));
        assert_eq!(
            surface.admit(Tier::Buffer, true),
            Admission::Refused(Refusal::NotAnnounced)
        );
        assert!(surface.announced_modes().is_empty());
    }

    #[test]
    fn refresh_without_a_measured_interval_is_refused() {
        let surface = announced();
        assert_eq!(surface.refresh(), Refresh::Unmeasured);
        assert_eq!(
            surface.plan_present_time(Some(60)),
            Err(Refusal::UnmeasuredRefresh)
        );
        assert_eq!(surface.plan_present_time(None), Ok(None));
    }

    #[test]
    fn a_configured_window_alone_never_authorises_a_refresh_claim() {
        let mut output = view();
        output.refresh_min_mhz = 59_000;
        output.refresh_max_mhz = 144_000;
        let surface = Announced::new(
            &[BUFFER_CAPABILITY.to_string()],
            &output,
            &caps(&[BUFFER_MODE]),
        );
        assert_eq!(
            surface.refresh(),
            Refresh::Measured {
                min_mhz: 59_000,
                max_mhz: 144_000
            },
            "the window stays available as timing information"
        );
        // No refresh tier is negotiated, so every claim is refused and the
        // caller falls back to Buffer.
        assert_eq!(
            surface.plan_present_time(Some(60)),
            Err(Refusal::UnmeasuredRefresh)
        );
        assert_eq!(
            surface.plan_present_time(Some(144)),
            Err(Refusal::UnmeasuredRefresh)
        );
    }

    #[test]
    fn a_negotiated_refresh_tier_authorises_a_claim_inside_the_window() {
        let mut output = view();
        output.refresh_min_mhz = 59_000;
        output.refresh_max_mhz = 144_000;
        let surface = Announced::new(
            &[BUFFER_CAPABILITY.to_string(), "refresh.60".to_string()],
            &output,
            &caps(&[BUFFER_MODE]),
        );
        assert_eq!(surface.plan_present_time(Some(60)), Ok(None));
        assert_eq!(
            surface.plan_present_time(Some(144)),
            Err(Refusal::UnmeasuredRefresh),
            "only the negotiated tier is usable"
        );
    }

    #[test]
    fn an_import_outside_the_snapshot_is_refused() {
        let capabilities = caps(&[BUFFER_MODE]);
        assert_eq!(
            announced().admit_import(
                &capabilities.formats,
                &capabilities.sync_types,
                0x3432_5258,
                0,
                1
            ),
            Ok(())
        );
        assert_eq!(
            announced().admit_import(
                &capabilities.formats,
                &capabilities.sync_types,
                0x3231_564e,
                0,
                1
            ),
            Err(Refusal::NotAnnounced)
        );
        assert_eq!(
            announced().admit_import(
                &capabilities.formats,
                &capabilities.sync_types,
                0x3432_5258,
                2,
                1
            ),
            Err(Refusal::NotAnnounced),
            "a modifier the snapshot does not carry is not a verified import"
        );
        assert_eq!(
            announced().admit_import(
                &capabilities.formats,
                &capabilities.sync_types,
                0x3432_5258,
                0,
                2
            ),
            Err(Refusal::NotAnnounced)
        );
    }
}
