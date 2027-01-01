//! Per-output, per-frame presentation selection state machine.
//!
//! A frame moves strictly through
//! `no_target → authorized → snapshot_ready → queued → executing →
//! {direct_scanout | plane_composition | full_system_composition} →
//! flip_confirmed → readers_settled → reusable`, and any revocation request
//! moves a live frame into `revoking`.
//!
//! Path selection is made by the system for the current output generation
//! and frame. It checks complete pixel coverage, format/modifier, color,
//! transform, synchronization, authorization and trusted-layer composition.
//! Trusted content is never removed to preserve a fast path.

use std::collections::HashSet;

use seatloom_protocol::{Format, Reason, Rect};
use serde::Serialize;

use crate::ledger::ConsumerKind;
use crate::trusted_ui::TrustedRequirement;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationState {
    NoTarget,
    Authorized,
    SnapshotReady,
    Queued,
    Executing,
    DirectScanout,
    PlaneComposition,
    FullSystemComposition,
    FlipConfirmed,
    ReadersSettled,
    Reusable,
    Revoking,
}

impl PresentationState {
    pub fn label(self) -> &'static str {
        match self {
            PresentationState::NoTarget => "no_target",
            PresentationState::Authorized => "authorized",
            PresentationState::SnapshotReady => "snapshot_ready",
            PresentationState::Queued => "queued",
            PresentationState::Executing => "executing",
            PresentationState::DirectScanout => "direct_scanout",
            PresentationState::PlaneComposition => "plane_composition",
            PresentationState::FullSystemComposition => "full_system_composition",
            PresentationState::FlipConfirmed => "flip_confirmed",
            PresentationState::ReadersSettled => "readers_settled",
            PresentationState::Reusable => "reusable",
            PresentationState::Revoking => "revoking",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresentationPath {
    DirectScanout,
    PlaneComposition,
    FullSystemComposition,
}

impl PresentationPath {
    pub fn as_state(self) -> PresentationState {
        match self {
            PresentationPath::DirectScanout => PresentationState::DirectScanout,
            PresentationPath::PlaneComposition => PresentationState::PlaneComposition,
            PresentationPath::FullSystemComposition => PresentationState::FullSystemComposition,
        }
    }

    /// Reader tickets that must settle before storage can become reusable.
    pub fn readers(self) -> &'static [ConsumerKind] {
        match self {
            PresentationPath::DirectScanout => &[ConsumerKind::Scanout],
            PresentationPath::PlaneComposition => &[ConsumerKind::Scanout],
            PresentationPath::FullSystemComposition => &[ConsumerKind::Copy, ConsumerKind::Scanout],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutputCapabilities {
    pub output_id: u64,
    pub output_generation: u32,
    pub capability_generation: u32,
    pub layout_generation: u32,
    pub width: u32,
    pub height: u32,
    pub transform: u16,
    pub color_formats: bool,
    pub sync_types: bool,
    pub direct_scanout: bool,
    pub plane_composition: bool,
    pub full_system_composition: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameCandidate {
    pub frame_id: u64,
    pub output_id: u64,
    pub output_generation: u32,
    pub capability_generation: u32,
    pub layout_generation: u32,
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub sync_type: u16,
    pub damage: Vec<Rect>,
    pub color_space: String,
    pub transfer_function: String,
    pub transform: u16,
    pub authorization_valid: bool,
    pub acquire_sync_ready: bool,
    /// True only when the storage handed to the terminal is a DMA-BUF the KMS
    /// importer can consume. Worker products are memfd copies and stay on the
    /// CPU full-composition route.
    pub storage_scanout_importable: bool,
    pub trusted: TrustedRequirement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputFormats<'a> {
    pub formats: &'a [Format],
    pub sync_types: &'a [u16],
    pub color_spaces: &'a [String],
    pub transfer_functions: &'a [String],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionFailure {
    Unauthorized,
    GenerationStale,
    IncompleteCoverage,
    UnsupportedFormat,
    ColorMismatch,
    TransformMismatch,
    SyncUnsupported,
    NotReady,
    TrustedCoverageUnproven,
    PathUnavailable,
}

impl SelectionFailure {
    pub fn reason(self) -> Reason {
        match self {
            SelectionFailure::Unauthorized | SelectionFailure::GenerationStale => {
                Reason::Unavailable
            }
            SelectionFailure::IncompleteCoverage => Reason::ResyncRequired,
            SelectionFailure::UnsupportedFormat
            | SelectionFailure::ColorMismatch
            | SelectionFailure::TransformMismatch
            | SelectionFailure::SyncUnsupported => Reason::Unsupported,
            SelectionFailure::NotReady => Reason::NotReady,
            SelectionFailure::TrustedCoverageUnproven | SelectionFailure::PathUnavailable => {
                Reason::Unavailable
            }
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            SelectionFailure::Unauthorized => "authorization not current",
            SelectionFailure::GenerationStale => "output generation stale",
            SelectionFailure::IncompleteCoverage => "frame does not cover full output",
            SelectionFailure::UnsupportedFormat => "format or modifier unsupported",
            SelectionFailure::ColorMismatch => "color description unsupported",
            SelectionFailure::TransformMismatch => "transform unsupported",
            SelectionFailure::SyncUnsupported => "sync type unsupported",
            SelectionFailure::NotReady => "acquire synchronization not ready",
            SelectionFailure::TrustedCoverageUnproven => "trusted coverage cannot be proven",
            SelectionFailure::PathUnavailable => "no verified presentation path",
        }
    }

    /// Failures that require sealing ordinary input and isolating the
    /// affected output because safe coverage or a path cannot be proven.
    pub fn requires_isolation(self) -> bool {
        matches!(
            self,
            SelectionFailure::TrustedCoverageUnproven | SelectionFailure::PathUnavailable
        )
    }
}

pub fn select_path(
    caps: &OutputCapabilities,
    formats: OutputFormats<'_>,
    candidate: &FrameCandidate,
) -> Result<PresentationPath, SelectionFailure> {
    if !candidate.authorization_valid {
        return Err(SelectionFailure::Unauthorized);
    }
    if candidate.output_id != caps.output_id
        || candidate.output_generation != caps.output_generation
        || candidate.capability_generation != caps.capability_generation
        || candidate.layout_generation != caps.layout_generation
    {
        return Err(SelectionFailure::GenerationStale);
    }
    if candidate.width != caps.width || candidate.height != caps.height || candidate.width == 0 {
        return Err(SelectionFailure::IncompleteCoverage);
    }
    if !damage_covers_full_frame(candidate.width, candidate.height, &candidate.damage) {
        return Err(SelectionFailure::IncompleteCoverage);
    }
    if !formats
        .formats
        .iter()
        .any(|format| format.fourcc == candidate.fourcc && format.modifier == candidate.modifier)
    {
        return Err(SelectionFailure::UnsupportedFormat);
    }
    if !caps.color_formats
        || !formats
            .color_spaces
            .iter()
            .any(|space| space == &candidate.color_space)
        || !formats
            .transfer_functions
            .iter()
            .any(|transfer| transfer == &candidate.transfer_function)
    {
        return Err(SelectionFailure::ColorMismatch);
    }
    if candidate.transform != caps.transform {
        return Err(SelectionFailure::TransformMismatch);
    }
    if !caps.sync_types || !formats.sync_types.contains(&candidate.sync_type) {
        return Err(SelectionFailure::SyncUnsupported);
    }
    if !candidate.acquire_sync_ready {
        return Err(SelectionFailure::NotReady);
    }

    if candidate.trusted.present {
        // Trusted content must never be removed to keep a fast path.
        if candidate.trusted.blocking && !candidate.trusted.opaque_full_coverage {
            return Err(SelectionFailure::TrustedCoverageUnproven);
        }
        if caps.plane_composition
            && candidate.storage_scanout_importable
            && candidate.trusted.plane_representable
        {
            return Ok(PresentationPath::PlaneComposition);
        }
        if caps.full_system_composition && candidate.trusted.composition_representable {
            return Ok(PresentationPath::FullSystemComposition);
        }
        return Err(SelectionFailure::TrustedCoverageUnproven);
    }

    if caps.direct_scanout && candidate.storage_scanout_importable {
        return Ok(PresentationPath::DirectScanout);
    }
    if caps.full_system_composition {
        return Ok(PresentationPath::FullSystemComposition);
    }
    if caps.plane_composition && candidate.storage_scanout_importable {
        return Ok(PresentationPath::PlaneComposition);
    }
    Err(SelectionFailure::PathUnavailable)
}

pub(crate) fn damage_covers_full_frame(width: u32, height: u32, damage: &[Rect]) -> bool {
    if damage.is_empty() {
        return false;
    }
    let mut covered = HashSet::new();
    // Exact full-frame coverage by non-overlapping rectangles: total area
    // equals the frame area after validating non-negative valid rectangles.
    let mut area: u64 = 0;
    for (index, rect) in damage.iter().enumerate() {
        if rect.x < 0 || rect.y < 0 || rect.width <= 0 || rect.height <= 0 {
            return false;
        }
        if rect.x as u64 + rect.width as u64 > width as u64
            || rect.y as u64 + rect.height as u64 > height as u64
        {
            return false;
        }
        for other in damage.iter().skip(index + 1) {
            if overlaps(rect, other) {
                return false;
            }
        }
        area += rect.width as u64 * rect.height as u64;
    }
    let full = width as u64 * height as u64;
    if area != full {
        return false;
    }
    // Area equality with non-overlapping in-bounds rectangles is sufficient;
    // the set is kept to make the coverage invariant explicit for readers.
    covered.insert((0i32, 0i32));
    !covered.is_empty()
}

fn overlaps(a: &Rect, b: &Rect) -> bool {
    a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationFlow {
    pub output_id: u64,
    pub output_generation: u32,
    pub frame_id: u64,
    state: PresentationState,
    path: Option<PresentationPath>,
    revoked: bool,
}

impl PresentationFlow {
    pub fn new(output_id: u64, output_generation: u32, frame_id: u64) -> Self {
        PresentationFlow {
            output_id,
            output_generation,
            frame_id,
            state: PresentationState::NoTarget,
            path: None,
            revoked: false,
        }
    }

    pub fn state(&self) -> PresentationState {
        self.state
    }

    pub fn path(&self) -> Option<PresentationPath> {
        self.path
    }

    pub fn advance(&mut self, next: PresentationState) -> Result<(), FlowError> {
        if next == PresentationState::Revoking {
            return self.revoke();
        }
        let allowed = matches!(
            (self.state, next),
            (PresentationState::NoTarget, PresentationState::Authorized)
                | (
                    PresentationState::Authorized,
                    PresentationState::SnapshotReady
                )
                | (PresentationState::SnapshotReady, PresentationState::Queued)
                | (PresentationState::Queued, PresentationState::Executing)
                | (
                    PresentationState::Executing,
                    PresentationState::DirectScanout
                )
                | (
                    PresentationState::Executing,
                    PresentationState::PlaneComposition
                )
                | (
                    PresentationState::Executing,
                    PresentationState::FullSystemComposition
                )
                | (
                    PresentationState::DirectScanout,
                    PresentationState::FlipConfirmed
                )
                | (
                    PresentationState::PlaneComposition,
                    PresentationState::FlipConfirmed
                )
                | (
                    PresentationState::FullSystemComposition,
                    PresentationState::FlipConfirmed
                )
                | (
                    PresentationState::FlipConfirmed,
                    PresentationState::ReadersSettled
                )
                | (
                    PresentationState::ReadersSettled,
                    PresentationState::Reusable
                )
        );
        if !allowed {
            return Err(FlowError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        if let Some(path) = PresentationPath::from_state(next) {
            self.path = Some(path);
        }
        self.state = next;
        Ok(())
    }

    pub fn begin_path(&mut self, path: PresentationPath) -> Result<(), FlowError> {
        self.advance(path.as_state())
    }

    pub fn revoke(&mut self) -> Result<(), FlowError> {
        match self.state {
            PresentationState::Reusable => Err(FlowError::AlreadyReusable),
            PresentationState::Revoking => Err(FlowError::AlreadyRevoking),
            _ => {
                self.revoked = true;
                self.state = PresentationState::Revoking;
                Ok(())
            }
        }
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }
}

impl PresentationPath {
    fn from_state(state: PresentationState) -> Option<PresentationPath> {
        match state {
            PresentationState::DirectScanout => Some(PresentationPath::DirectScanout),
            PresentationState::PlaneComposition => Some(PresentationPath::PlaneComposition),
            PresentationState::FullSystemComposition => {
                Some(PresentationPath::FullSystemComposition)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FlowError {
    #[error("invalid presentation transition {} -> {}", from.label(), to.label())]
    InvalidTransition {
        from: PresentationState,
        to: PresentationState,
    },
    #[error("frame is already reusable")]
    AlreadyReusable,
    #[error("frame is already revoking")]
    AlreadyRevoking,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FOURCC_AR24, FOURCC_XR24};
    use crate::trusted_ui::TrustedRequirement;

    fn caps() -> OutputCapabilities {
        OutputCapabilities {
            output_id: 1,
            output_generation: 7,
            capability_generation: 9,
            layout_generation: 4,
            width: 640,
            height: 480,
            transform: 0,
            color_formats: true,
            sync_types: true,
            direct_scanout: true,
            plane_composition: false,
            full_system_composition: false,
        }
    }

    fn formats() -> (Vec<Format>, Vec<u16>, Vec<String>, Vec<String>) {
        (
            vec![
                Format {
                    fourcc: FOURCC_XR24,
                    modifier: 0,
                },
                Format {
                    fourcc: FOURCC_AR24,
                    modifier: 1,
                },
            ],
            vec![1],
            vec!["srgb".to_string()],
            vec!["srgb".to_string()],
        )
    }

    fn candidate() -> FrameCandidate {
        FrameCandidate {
            storage_scanout_importable: true,
            frame_id: 5,
            output_id: 1,
            output_generation: 7,
            capability_generation: 9,
            layout_generation: 4,
            width: 640,
            height: 480,
            fourcc: FOURCC_XR24,
            modifier: 0,
            sync_type: 1,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: 640,
                height: 480,
            }],
            color_space: "srgb".to_string(),
            transfer_function: "srgb".to_string(),
            transform: 0,
            authorization_valid: true,
            acquire_sync_ready: true,
            trusted: TrustedRequirement::none(),
        }
    }

    fn select(
        caps: &OutputCapabilities,
        candidate: &FrameCandidate,
    ) -> Result<PresentationPath, SelectionFailure> {
        let (f, s, cs, tf) = formats();
        select_path(
            caps,
            OutputFormats {
                formats: &f,
                sync_types: &s,
                color_spaces: &cs,
                transfer_functions: &tf,
            },
            candidate,
        )
    }

    fn trusted(blocking: bool, opaque: bool, plane: bool, composition: bool) -> TrustedRequirement {
        TrustedRequirement {
            present: true,
            blocking,
            opaque_full_coverage: opaque,
            plane_representable: plane,
            composition_representable: composition,
            layer_ids: vec![1],
        }
    }

    #[test]
    fn non_importable_product_storage_skips_direct_and_plane_scanout() {
        let caps = OutputCapabilities {
            plane_composition: true,
            full_system_composition: true,
            ..caps()
        };
        let mut product = candidate();
        product.storage_scanout_importable = false;
        assert_eq!(
            select(&caps, &product),
            Ok(PresentationPath::FullSystemComposition)
        );
        let mut direct_only = caps;
        direct_only.full_system_composition = false;
        assert_eq!(
            select(&direct_only, &product),
            Err(SelectionFailure::PathUnavailable)
        );
    }

    #[test]
    fn direct_scanout_requires_complete_matching_frame_and_no_trusted_ui() {
        let caps = caps();
        assert_eq!(
            select(&caps, &candidate()),
            Ok(PresentationPath::DirectScanout)
        );
        assert_eq!(
            PresentationPath::DirectScanout.readers(),
            &[ConsumerKind::Scanout]
        );

        let mut bad = candidate();
        bad.authorization_valid = false;
        assert_eq!(select(&caps, &bad), Err(SelectionFailure::Unauthorized));
        assert_eq!(SelectionFailure::Unauthorized.reason(), Reason::Unavailable);

        let mut bad = candidate();
        bad.output_generation = 6;
        assert_eq!(select(&caps, &bad), Err(SelectionFailure::GenerationStale));

        let mut bad = candidate();
        bad.width = 320;
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::IncompleteCoverage)
        );

        let mut bad = candidate();
        bad.damage = vec![Rect {
            x: 0,
            y: 0,
            width: 320,
            height: 480,
        }];
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::IncompleteCoverage)
        );

        // Overlapping rectangles with matching total area are not coverage.
        let mut bad = candidate();
        bad.damage = vec![
            Rect {
                x: 0,
                y: 0,
                width: 400,
                height: 480,
            },
            Rect {
                x: 300,
                y: 0,
                width: 340,
                height: 480,
            },
        ];
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::IncompleteCoverage)
        );

        let mut bad = candidate();
        bad.damage = vec![Rect {
            x: -1,
            y: 0,
            width: 641,
            height: 480,
        }];
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::IncompleteCoverage)
        );

        let mut bad = candidate();
        bad.fourcc = FOURCC_AR24;
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::UnsupportedFormat)
        );

        let mut bad = candidate();
        bad.modifier = 2;
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::UnsupportedFormat)
        );

        let mut bad = candidate();
        bad.color_space = "display-p3".to_string();
        assert_eq!(select(&caps, &bad), Err(SelectionFailure::ColorMismatch));

        let mut bad = candidate();
        bad.transfer_function = "pq".to_string();
        assert_eq!(select(&caps, &bad), Err(SelectionFailure::ColorMismatch));

        let mut bad = candidate();
        bad.transform = 1;
        assert_eq!(
            select(&caps, &bad),
            Err(SelectionFailure::TransformMismatch)
        );

        let mut bad = candidate();
        bad.sync_type = 9;
        assert_eq!(select(&caps, &bad), Err(SelectionFailure::SyncUnsupported));

        let mut bad = candidate();
        bad.acquire_sync_ready = false;
        assert_eq!(select(&caps, &bad), Err(SelectionFailure::NotReady));
        assert_eq!(SelectionFailure::NotReady.reason(), Reason::NotReady);

        let mut no_color = caps;
        no_color.color_formats = false;
        assert_eq!(
            select(&no_color, &candidate()),
            Err(SelectionFailure::ColorMismatch)
        );
        let mut no_sync = caps;
        no_sync.sync_types = false;
        assert_eq!(
            select(&no_sync, &candidate()),
            Err(SelectionFailure::SyncUnsupported)
        );
    }

    #[test]
    fn trusted_content_never_selects_direct_scanout_or_losses_layers() {
        let mut caps = caps();
        let mut with_trusted = candidate();
        with_trusted.trusted = trusted(true, true, true, true);

        // Even with direct scanout available, trusted content is present:
        // plane composition is chosen only when verified.
        caps.plane_composition = true;
        assert_eq!(
            select(&caps, &with_trusted),
            Ok(PresentationPath::PlaneComposition)
        );
        assert_eq!(
            PresentationPath::PlaneComposition.readers(),
            &[ConsumerKind::Scanout]
        );

        // Hardware plane composition unavailable or unverified falls back to
        // full system composition; the trusted layer is not removed.
        caps.plane_composition = false;
        caps.full_system_composition = true;
        assert_eq!(
            select(&caps, &with_trusted),
            Ok(PresentationPath::FullSystemComposition)
        );
        assert_eq!(
            PresentationPath::FullSystemComposition.readers(),
            &[ConsumerKind::Copy, ConsumerKind::Scanout]
        );

        let mut unverified_plane = with_trusted.clone();
        unverified_plane.trusted.plane_representable = false;
        caps.plane_composition = true;
        assert_eq!(
            select(&caps, &unverified_plane),
            Ok(PresentationPath::FullSystemComposition)
        );
        // Hardware plane composition is unverified and full system
        // composition is unavailable: reject rather than dropping the
        // trusted layer to keep the fast path.
        caps.full_system_composition = false;
        let failure = select(&caps, &unverified_plane).expect_err("trusted unrepresentable");
        assert_eq!(failure, SelectionFailure::TrustedCoverageUnproven);
        assert!(failure.requires_isolation());

        // Blocking trusted content without an opaque occluding layer cannot
        // prove coverage even when composition paths exist.
        caps.plane_composition = true;
        caps.full_system_composition = true;
        let mut uncovered = crate::trusted_ui::TrustedRequirement {
            present: true,
            blocking: true,
            opaque_full_coverage: false,
            plane_representable: true,
            composition_representable: true,
            layer_ids: vec![1],
        };
        let mut trusted_candidate = with_trusted.clone();
        trusted_candidate.trusted = uncovered.clone();
        assert_eq!(
            select(&caps, &trusted_candidate),
            Err(SelectionFailure::TrustedCoverageUnproven)
        );

        // A non-blocking popup does not require opaque coverage, but still
        // uses composition instead of direct scanout.
        uncovered.blocking = false;
        trusted_candidate.trusted = uncovered;
        assert_eq!(
            select(&caps, &trusted_candidate),
            Ok(PresentationPath::PlaneComposition)
        );

        let mut no_paths = caps;
        no_paths.direct_scanout = false;
        no_paths.plane_composition = false;
        no_paths.full_system_composition = false;
        assert_eq!(
            select(&no_paths, &candidate()),
            Err(SelectionFailure::PathUnavailable)
        );
        // Without direct scanout, verified fallbacks can still present an
        // ordinary frame.
        caps.direct_scanout = false;
        caps.full_system_composition = true;
        assert_eq!(
            select(&caps, &candidate()),
            Ok(PresentationPath::FullSystemComposition)
        );
        caps.full_system_composition = false;
        caps.plane_composition = true;
        assert_eq!(
            select(&caps, &candidate()),
            Ok(PresentationPath::PlaneComposition)
        );
    }

    #[test]
    fn state_machine_enforces_order_and_revocation() {
        let mut flow = PresentationFlow::new(1, 7, 5);
        assert_eq!(flow.state(), PresentationState::NoTarget);
        assert_eq!(
            flow.advance(PresentationState::Queued),
            Err(FlowError::InvalidTransition {
                from: PresentationState::NoTarget,
                to: PresentationState::Queued
            })
        );
        assert!(flow.advance(PresentationState::Authorized).is_ok());
        assert!(flow.advance(PresentationState::SnapshotReady).is_ok());
        assert!(flow.advance(PresentationState::Queued).is_ok());
        assert!(flow.advance(PresentationState::Executing).is_ok());
        assert_eq!(
            flow.advance(PresentationState::Reusable),
            Err(FlowError::InvalidTransition {
                from: PresentationState::Executing,
                to: PresentationState::Reusable
            })
        );
        flow.begin_path(PresentationPath::FullSystemComposition)
            .expect("path");
        assert_eq!(flow.state(), PresentationState::FullSystemComposition);
        assert_eq!(flow.path(), Some(PresentationPath::FullSystemComposition));
        assert!(flow.advance(PresentationState::FlipConfirmed).is_ok());
        assert!(flow.advance(PresentationState::ReadersSettled).is_ok());
        assert!(flow.advance(PresentationState::Reusable).is_ok());
        assert_eq!(flow.revoke(), Err(FlowError::AlreadyReusable));
        assert_eq!(flow.state(), PresentationState::Reusable);

        // Revocation from any live state enters revoking and is idempotent
        // only as an error; it is never a shortcut to reusable.
        for path in [
            PresentationPath::DirectScanout,
            PresentationPath::PlaneComposition,
            PresentationPath::FullSystemComposition,
        ] {
            let mut flow = PresentationFlow::new(1, 7, 6);
            flow.advance(PresentationState::Authorized).unwrap();
            flow.advance(PresentationState::SnapshotReady).unwrap();
            flow.advance(PresentationState::Queued).unwrap();
            flow.advance(PresentationState::Executing).unwrap();
            flow.begin_path(path).unwrap();
            flow.advance(PresentationState::FlipConfirmed).unwrap();
            flow.advance(PresentationState::ReadersSettled).unwrap();
            assert!(flow.revoke().is_ok());
            assert!(flow.is_revoked());
            assert_eq!(flow.state(), PresentationState::Revoking);
            assert_eq!(flow.revoke(), Err(FlowError::AlreadyRevoking));
            assert_eq!(
                flow.advance(PresentationState::Reusable),
                Err(FlowError::InvalidTransition {
                    from: PresentationState::Revoking,
                    to: PresentationState::Reusable
                })
            );
        }
        let mut flow = PresentationFlow::new(1, 7, 6);
        assert!(flow.revoke().is_ok());
        assert!(flow.advance(PresentationState::Revoking).is_err());
    }
}
