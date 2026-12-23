//! End-point write gate for trusted content and isolated outputs.
//!
//! Ordinary Worker results and producer frames may only be admitted when the
//! chosen path preserves the complete trusted layer stack above ordinary
//! content. An output whose safe coverage or path is unproven is quarantined
//! until it is re-probed under a new output generation.

use std::collections::HashMap;

use thiserror::Error;

use crate::presentation::PresentationPath;
use crate::trusted_ui::TrustedRequirement;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    TrustedCoverageUnproven,
    StopScanUnproven,
    UnknownCommitOutcome,
    DeviceReset,
    VtYieldUnproven,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WriteGateError {
    #[error("output generation is quarantined")]
    OutputQuarantined,
    #[error("ordinary candidates are withdrawn while no current renderer is approved")]
    CandidateRevoked,
    #[error("ordinary frame cannot use direct scanout while trusted UI is visible")]
    TrustedDirectScanout,
    #[error("trusted UI cannot be proven on hardware plane composition")]
    TrustedPlaneUnproven,
    #[error("trusted UI cannot be proven in full system composition")]
    TrustedCompositionUnproven,
    #[error("trusted UI coverage is not proven")]
    TrustedCoverageUnproven,
}

#[derive(Debug, Default)]
pub struct WriteGate {
    quarantined: HashMap<(u64, u32), QuarantineReason>,
}

impl WriteGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn quarantine(&mut self, output_id: u64, output_generation: u32, reason: QuarantineReason) {
        self.quarantined
            .insert((output_id, output_generation), reason);
    }

    pub fn is_quarantined(&self, output_id: u64, output_generation: u32) -> bool {
        self.quarantined
            .contains_key(&(output_id, output_generation))
    }

    pub fn quarantine_reason(
        &self,
        output_id: u64,
        output_generation: u32,
    ) -> Option<QuarantineReason> {
        self.quarantined
            .get(&(output_id, output_generation))
            .copied()
    }

    pub fn quarantined_count(&self) -> usize {
        self.quarantined.len()
    }

    /// Release an output generation from quarantine only after the caller
    /// has re-probed it into a newer generation.
    pub fn release_generation(&mut self, output_id: u64, output_generation: u32) {
        self.quarantined
            .retain(|(id, generation), _| !(*id == output_id && *generation <= output_generation));
    }

    /// Recheck the final commit against the trusted layer requirement.
    pub fn admit(
        &self,
        output_id: u64,
        output_generation: u32,
        path: PresentationPath,
        trusted: &TrustedRequirement,
    ) -> Result<(), WriteGateError> {
        if self.is_quarantined(output_id, output_generation) {
            return Err(WriteGateError::OutputQuarantined);
        }
        if trusted.present {
            if path == PresentationPath::DirectScanout {
                return Err(WriteGateError::TrustedDirectScanout);
            }
            if trusted.blocking && !trusted.opaque_full_coverage {
                return Err(WriteGateError::TrustedCoverageUnproven);
            }
            match path {
                PresentationPath::PlaneComposition if !trusted.plane_representable => {
                    return Err(WriteGateError::TrustedPlaneUnproven);
                }
                PresentationPath::FullSystemComposition if !trusted.composition_representable => {
                    return Err(WriteGateError::TrustedCompositionUnproven);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted(blocking: bool, opaque: bool, plane: bool, composition: bool) -> TrustedRequirement {
        TrustedRequirement {
            present: true,
            blocking,
            opaque_full_coverage: opaque,
            plane_representable: plane,
            composition_representable: composition,
            layer_ids: vec![11],
        }
    }

    #[test]
    fn ordinary_worker_cannot_cover_trusted_layers() {
        let gate = WriteGate::new();
        let requirement = trusted(true, true, true, true);
        assert_eq!(
            gate.admit(1, 7, PresentationPath::DirectScanout, &requirement),
            Err(WriteGateError::TrustedDirectScanout)
        );
        assert_eq!(
            gate.admit(1, 7, PresentationPath::PlaneComposition, &requirement),
            Ok(())
        );
        assert_eq!(
            gate.admit(1, 7, PresentationPath::FullSystemComposition, &requirement),
            Ok(())
        );
        // With no trusted UI direct scanout is allowed.
        assert_eq!(
            gate.admit(
                1,
                7,
                PresentationPath::DirectScanout,
                &TrustedRequirement::none()
            ),
            Ok(())
        );

        let uncovered = trusted(true, false, true, true);
        assert_eq!(
            gate.admit(1, 7, PresentationPath::PlaneComposition, &uncovered),
            Err(WriteGateError::TrustedCoverageUnproven)
        );

        let no_plane = trusted(true, true, false, true);
        assert_eq!(
            gate.admit(1, 7, PresentationPath::PlaneComposition, &no_plane),
            Err(WriteGateError::TrustedPlaneUnproven)
        );
        let no_composition = trusted(true, true, true, false);
        assert_eq!(
            gate.admit(
                1,
                7,
                PresentationPath::FullSystemComposition,
                &no_composition
            ),
            Err(WriteGateError::TrustedCompositionUnproven)
        );

        // Non-blocking popups do not require opaque coverage.
        let popup = trusted(false, false, true, true);
        assert_eq!(
            gate.admit(1, 7, PresentationPath::PlaneComposition, &popup),
            Ok(())
        );
    }

    #[test]
    fn quarantined_output_generation_rejects_commits_until_reprobed() {
        let mut gate = WriteGate::new();
        gate.quarantine(1, 7, QuarantineReason::TrustedCoverageUnproven);
        assert!(gate.is_quarantined(1, 7));
        assert_eq!(
            gate.quarantine_reason(1, 7),
            Some(QuarantineReason::TrustedCoverageUnproven)
        );
        assert_eq!(gate.quarantined_count(), 1);
        assert_eq!(
            gate.admit(
                1,
                7,
                PresentationPath::DirectScanout,
                &TrustedRequirement::none()
            ),
            Err(WriteGateError::OutputQuarantined)
        );
        assert!(!gate.is_quarantined(1, 8));

        // Reprobed generation accepts commits and clears old quarantine.
        gate.release_generation(1, 8);
        assert_eq!(gate.quarantined_count(), 0);
        assert_eq!(
            gate.admit(
                1,
                8,
                PresentationPath::DirectScanout,
                &TrustedRequirement::none()
            ),
            Ok(())
        );
    }
}
