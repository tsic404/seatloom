//! Version and capability negotiation between the compositor and the host.
//!
//! Both sides report bounded major/minor version sets and required/optional
//! capability IDs. The highest common version and that version's capability
//! intersection are selected; unknown optional capabilities stay off, and a
//! missing required capability or no common version leaves the instance
//! disabled with base behavior continuing.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::identity::{CapabilityId, SessionGeneration, SessionReference};
use crate::limits::HostLimits;

/// Well-known capability identifiers used by the session table.
pub mod ids {
    pub const ENTRY_DECORATION: &str = "entry.decoration";
    pub const ENTRY_LAYOUT: &str = "entry.layout";
    pub const ENTRY_ANIMATION: &str = "entry.animation";
    pub const ENTRY_GESTURE: &str = "entry.gesture";
    pub const ENTRY_POLICY: &str = "entry.policy";
    pub const ENTRY_EFFECT: &str = "entry.effect";
    pub const FIELD_SURFACE: &str = "field.surface";
    pub const FIELD_VISIBLE_RECT: &str = "field.visible_rect";
    pub const FIELD_OUTPUT_VIEW: &str = "field.output_view";
    pub const FIELD_FOCUS: &str = "field.focus";
    pub const PIXEL_READ: &str = "pixel.read";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OfferError {
    #[error("duplicate version {0:?}")]
    DuplicateVersion(Version),
    #[error("duplicate capability {0}")]
    DuplicateCapability(CapabilityId),
    #[error("capability {0} is both required and optional")]
    ConflictingCapability(CapabilityId),
    #[error("version offer has {count} versions, limit is {limit}")]
    TooManyVersions { count: usize, limit: usize },
    #[error("capability offer has {count} capabilities, limit is {limit}")]
    TooManyCapabilities { count: usize, limit: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VersionSet {
    versions: Vec<Version>,
}

impl VersionSet {
    pub fn new(versions: Vec<Version>) -> Result<Self, OfferError> {
        let mut seen = BTreeSet::new();
        for version in &versions {
            if !seen.insert(*version) {
                return Err(OfferError::DuplicateVersion(*version));
            }
        }
        Ok(Self { versions })
    }

    pub fn versions(&self) -> &[Version] {
        &self.versions
    }

    pub fn is_empty(&self) -> bool {
        self.versions.is_empty()
    }

    pub fn highest_common(&self, other: &Self) -> Option<Version> {
        self.versions
            .iter()
            .filter(|version| other.versions.contains(version))
            .max()
            .copied()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CapabilityOffer {
    required: Vec<CapabilityId>,
    optional: Vec<CapabilityId>,
}

impl CapabilityOffer {
    pub fn new(
        required: Vec<CapabilityId>,
        optional: Vec<CapabilityId>,
    ) -> Result<Self, OfferError> {
        let mut seen = BTreeSet::new();
        for id in &required {
            if !seen.insert(id.clone()) {
                return Err(OfferError::DuplicateCapability(id.clone()));
            }
        }
        for id in &optional {
            if required.contains(id) {
                return Err(OfferError::ConflictingCapability(id.clone()));
            }
            if !seen.insert(id.clone()) {
                return Err(OfferError::DuplicateCapability(id.clone()));
            }
        }
        Ok(Self { required, optional })
    }

    pub fn required(&self) -> &[CapabilityId] {
        &self.required
    }

    pub fn optional(&self) -> &[CapabilityId] {
        &self.optional
    }

    pub fn contains(&self, id: &CapabilityId) -> bool {
        self.required.contains(id) || self.optional.contains(id)
    }

    pub fn len(&self) -> usize {
        self.required.len() + self.optional.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn validate_limits(&self, limits: &HostLimits) -> Result<(), OfferError> {
        if self.len() > limits.max_capabilities_per_offer {
            return Err(OfferError::TooManyCapabilities {
                count: self.len(),
                limit: limits.max_capabilities_per_offer,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiationOffer {
    pub versions: VersionSet,
    pub capabilities: CapabilityOffer,
}

impl NegotiationOffer {
    pub fn new(versions: VersionSet, capabilities: CapabilityOffer) -> Self {
        Self {
            versions,
            capabilities,
        }
    }

    pub fn validate(&self, limits: &HostLimits) -> Result<(), OfferError> {
        let count = self.versions.versions().len();
        if count > limits.max_versions_per_offer {
            return Err(OfferError::TooManyVersions {
                count,
                limit: limits.max_versions_per_offer,
            });
        }
        self.capabilities.validate_limits(limits)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegotiationRejection {
    NoCommonVersion,
    MissingRequired { missing: Vec<CapabilityId> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegotiationResult {
    Enabled {
        version: Version,
        capabilities: Vec<CapabilityId>,
    },
    Disabled {
        reason: NegotiationRejection,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Negotiation {
    pub session: SessionReference,
    pub session_generation: SessionGeneration,
    pub result: NegotiationResult,
}

impl Negotiation {
    pub fn enabled(&self) -> bool {
        matches!(self.result, NegotiationResult::Enabled { .. })
    }

    pub fn version(&self) -> Option<Version> {
        match &self.result {
            NegotiationResult::Enabled { version, .. } => Some(*version),
            NegotiationResult::Disabled { .. } => None,
        }
    }

    pub fn capabilities(&self) -> &[CapabilityId] {
        match &self.result {
            NegotiationResult::Enabled { capabilities, .. } => capabilities,
            NegotiationResult::Disabled { .. } => &[],
        }
    }

    pub fn allows(&self, capability: &CapabilityId) -> bool {
        self.capabilities().contains(capability)
    }
}

pub fn negotiate(
    host: &NegotiationOffer,
    compositor: &NegotiationOffer,
    session: SessionReference,
    session_generation: SessionGeneration,
    limits: &HostLimits,
) -> Result<Negotiation, OfferError> {
    host.validate(limits)?;
    compositor.validate(limits)?;
    let result = match host.versions.highest_common(&compositor.versions) {
        None => NegotiationResult::Disabled {
            reason: NegotiationRejection::NoCommonVersion,
        },
        Some(version) => {
            let common: BTreeSet<CapabilityId> = host
                .capabilities
                .required()
                .iter()
                .chain(host.capabilities.optional())
                .filter(|id| compositor.capabilities.contains(id))
                .cloned()
                .collect();
            let required: BTreeSet<CapabilityId> = host
                .capabilities
                .required()
                .iter()
                .chain(compositor.capabilities.required())
                .cloned()
                .collect();
            let missing: Vec<CapabilityId> = required.difference(&common).cloned().collect();
            if missing.is_empty() {
                NegotiationResult::Enabled {
                    version,
                    capabilities: common.into_iter().collect(),
                }
            } else {
                NegotiationResult::Disabled {
                    reason: NegotiationRejection::MissingRequired { missing },
                }
            }
        }
    };
    Ok(Negotiation {
        session,
        session_generation,
        result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(text: &str) -> CapabilityId {
        CapabilityId::new(text).expect("valid capability")
    }

    fn offer(versions: &[(u32, u32)], required: &[&str], optional: &[&str]) -> NegotiationOffer {
        NegotiationOffer::new(
            VersionSet::new(
                versions
                    .iter()
                    .map(|(major, minor)| Version::new(*major, *minor))
                    .collect(),
            )
            .expect("unique versions"),
            CapabilityOffer::new(
                required.iter().map(|text| id(text)).collect(),
                optional.iter().map(|text| id(text)).collect(),
            )
            .expect("valid offer"),
        )
    }

    fn session() -> (SessionReference, SessionGeneration) {
        (
            SessionReference::from_raw(1).expect("non-zero"),
            SessionGeneration::from_raw(1).expect("non-zero"),
        )
    }

    #[test]
    fn selects_highest_common_version_and_capability_intersection() {
        let host = offer(
            &[(0, 1), (0, 2)],
            &["field.focus"],
            &["field.visible_rect", "entry.decoration", "host.only"],
        );
        let compositor = offer(
            &[(0, 2), (0, 3)],
            &["entry.decoration"],
            &["field.focus", "field.visible_rect", "compositor.only"],
        );
        let (reference, generation) = session();
        let negotiation = negotiate(
            &host,
            &compositor,
            reference,
            generation,
            &HostLimits::default(),
        )
        .expect("valid offers");
        assert!(negotiation.enabled());
        assert_eq!(negotiation.version(), Some(Version::new(0, 2)));
        let capabilities = negotiation.capabilities();
        assert!(capabilities.contains(&id("field.focus")));
        assert!(capabilities.contains(&id("entry.decoration")));
        assert!(capabilities.contains(&id("field.visible_rect")));
        assert!(!capabilities.contains(&id("host.only")));
        assert!(!capabilities.contains(&id("compositor.only")));
        assert!(negotiation.allows(&id("field.focus")));
    }

    #[test]
    fn missing_required_capability_disables_the_instance() {
        let host = offer(&[(0, 1)], &["field.focus"], &[]);
        let compositor = offer(&[(0, 1)], &["entry.decoration"], &[]);
        let (reference, generation) = session();
        let negotiation = negotiate(
            &host,
            &compositor,
            reference,
            generation,
            &HostLimits::default(),
        )
        .expect("valid offers");
        assert!(!negotiation.enabled());
        assert_eq!(negotiation.version(), None);
        assert!(negotiation.capabilities().is_empty());
        assert_eq!(
            negotiation.result,
            NegotiationResult::Disabled {
                reason: NegotiationRejection::MissingRequired {
                    missing: vec![id("entry.decoration"), id("field.focus")],
                },
            }
        );
    }

    #[test]
    fn no_common_version_disables_without_capability_diagnostics() {
        let host = offer(&[(1, 0)], &[], &["field.focus"]);
        let compositor = offer(&[(2, 0)], &[], &["field.focus"]);
        let (reference, generation) = session();
        let negotiation = negotiate(
            &host,
            &compositor,
            reference,
            generation,
            &HostLimits::default(),
        )
        .expect("valid offers");
        assert!(!negotiation.enabled());
        assert_eq!(
            negotiation.result,
            NegotiationResult::Disabled {
                reason: NegotiationRejection::NoCommonVersion,
            }
        );
    }

    #[test]
    fn empty_offers_disable_and_invalid_offers_are_rejected() {
        let empty = NegotiationOffer::new(
            VersionSet::new(Vec::new()).expect("empty"),
            CapabilityOffer::new(Vec::new(), Vec::new()).expect("empty"),
        );
        let host = offer(&[(0, 1)], &[], &[]);
        let (reference, generation) = session();
        let negotiation = negotiate(&host, &empty, reference, generation, &HostLimits::default())
            .expect("empty offers are bounded");
        assert!(!negotiation.enabled());

        assert_eq!(
            VersionSet::new(vec![Version::new(0, 1), Version::new(0, 1)]),
            Err(OfferError::DuplicateVersion(Version::new(0, 1)))
        );
        assert_eq!(
            CapabilityOffer::new(vec![id("a")], vec![id("a")]),
            Err(OfferError::ConflictingCapability(id("a")))
        );
        assert_eq!(
            CapabilityOffer::new(vec![id("a"), id("a")], Vec::new()),
            Err(OfferError::DuplicateCapability(id("a")))
        );

        let limits = HostLimits {
            max_versions_per_offer: 1,
            ..HostLimits::default()
        };
        let wide = offer(&[(0, 1), (0, 2)], &[], &[]);
        assert_eq!(
            negotiate(&wide, &empty, reference, generation, &limits),
            Err(OfferError::TooManyVersions { count: 2, limit: 1 })
        );

        let limits = HostLimits {
            max_capabilities_per_offer: 1,
            ..HostLimits::default()
        };
        let wide = offer(&[(0, 1)], &[], &["a", "b"]);
        assert_eq!(
            negotiate(&wide, &empty, reference, generation, &limits),
            Err(OfferError::TooManyCapabilities { count: 2, limit: 1 })
        );
    }
}
