//! How this example reports what it observed.
//!
//! A `PRESENTED` event is a protocol receipt from the system compositor. The
//! producer protocol never carries backend internals, so this client cannot
//! observe a KMS flip, a vblank or plane state. The backend label is therefore
//! declared by the operator and every receipt says so; no line of output may
//! read as physical presentation evidence.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendLabel {
    /// The daemon runs a headless or virtual output backend.
    StandIn,
    /// The operator declares that the daemon runs the DRM/KMS backend.
    DrmDeclared,
}

impl BackendLabel {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "stand-in" | "standin" | "headless" => Some(BackendLabel::StandIn),
            "drm" | "drm-declared" | "kms" => Some(BackendLabel::DrmDeclared),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            BackendLabel::StandIn => "stand-in",
            BackendLabel::DrmDeclared => "drm-declared",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationEvidence {
    pub backend: BackendLabel,
}

impl PresentationEvidence {
    pub fn new(backend: BackendLabel) -> Self {
        PresentationEvidence { backend }
    }

    /// Whether this example holds physical presentation evidence. It never
    /// does: flip, vblank and scanout records stay inside the system
    /// compositor and are not part of the producer protocol.
    pub fn is_physical(self) -> bool {
        false
    }

    pub fn describe(self) -> String {
        match self.backend {
            BackendLabel::StandIn => "protocol receipt only; backend label=stand-in \
(virtual/headless stand-in, not a physical output); no KMS/flip evidence is observed by this \
client"
                .to_string(),
            BackendLabel::DrmDeclared => "protocol receipt only; backend label=drm-declared \
(operator declaration); physical flip/vblank evidence remains with the daemon and is not \
observed by this client"
                .to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stand_in_evidence_is_named_as_a_stand_in_and_never_physical() {
        let evidence = PresentationEvidence::new(BackendLabel::StandIn);
        let text = evidence.describe();
        assert!(!evidence.is_physical());
        assert!(text.contains("stand-in"), "{text}");
        assert!(text.contains("no KMS/flip evidence"), "{text}");
        assert!(text.contains("not a physical output"), "{text}");
    }

    #[test]
    fn a_declared_drm_backend_does_not_become_client_evidence() {
        let evidence = PresentationEvidence::new(BackendLabel::DrmDeclared);
        let text = evidence.describe();
        assert!(!evidence.is_physical());
        assert!(text.contains("drm-declared"), "{text}");
        assert!(text.contains("not observed by this client"), "{text}");
    }

    #[test]
    fn labels_parse_to_the_documented_spellings() {
        assert_eq!(BackendLabel::parse("headless"), Some(BackendLabel::StandIn));
        assert_eq!(BackendLabel::parse("stand-in"), Some(BackendLabel::StandIn));
        assert_eq!(BackendLabel::parse("drm"), Some(BackendLabel::DrmDeclared));
        assert_eq!(BackendLabel::parse("vulkan"), None);
        assert_eq!(BackendLabel::StandIn.code(), "stand-in");
    }
}
