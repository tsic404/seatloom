//! Target binding and capability projections granted by the compositor.
//!
//! A manifest request, a bound target and a successful negotiation are never
//! authorization by themselves. The compositor supplies the target reference
//! and generation for the current session and a projection limiting instance,
//! entry, allowed fields and actions, object set, purpose, capability
//! generation and expiry. Out-of-domain, nonexistent and revoked targets all
//! resolve to unavailable without distinguishing existence.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::identity::{
    ActionId, CapabilityGeneration, ConfigRevision, EntryId, InstanceGeneration, InstanceReference,
    MonotonicTick, ObjectReference, Purpose, SessionGeneration, SessionReference, TargetGeneration,
    TargetReference,
};
use crate::manifest::{PackageVersion, ViewField};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityProjection {
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub entry: EntryId,
    pub allowed_fields: Vec<ViewField>,
    pub allowed_actions: Vec<ActionId>,
    pub allowed_objects: Vec<ObjectReference>,
    pub purpose: Purpose,
    pub capability_generation: CapabilityGeneration,
    pub expires_at: MonotonicTick,
}

impl CapabilityProjection {
    pub fn allows_field(&self, field: ViewField) -> bool {
        self.allowed_fields.contains(&field)
    }

    pub fn allows_action(&self, action: &ActionId) -> bool {
        self.allowed_actions.contains(action)
    }

    pub fn allows_object(&self, object: ObjectReference) -> bool {
        self.allowed_objects.contains(&object)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub package_version: PackageVersion,
    pub instance: InstanceReference,
    pub instance_generation: InstanceGeneration,
    pub config_revision: ConfigRevision,
    pub target: TargetReference,
    pub target_generation: TargetGeneration,
    pub projection: CapabilityProjection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAvailability {
    Available { generation: TargetGeneration },
    Unavailable,
}

/// Compositor-owned directory of targets available in the current session.
#[derive(Debug, Clone)]
pub struct SessionTargetDirectory {
    session: SessionReference,
    session_generation: SessionGeneration,
    targets: BTreeMap<TargetReference, TargetGeneration>,
}

impl SessionTargetDirectory {
    pub fn new(session: SessionReference, session_generation: SessionGeneration) -> Self {
        Self {
            session,
            session_generation,
            targets: BTreeMap::new(),
        }
    }

    pub fn session(&self) -> SessionReference {
        self.session
    }

    pub fn session_generation(&self) -> SessionGeneration {
        self.session_generation
    }

    pub fn register(&mut self, target: TargetReference, generation: TargetGeneration) {
        self.targets.insert(target, generation);
    }

    pub fn revoke(&mut self, target: TargetReference) {
        self.targets.remove(&target);
    }

    pub fn resolve(
        &self,
        target: TargetReference,
        generation: TargetGeneration,
    ) -> TargetAvailability {
        match self.targets.get(&target) {
            Some(current) if *current == generation => TargetAvailability::Available {
                generation: *current,
            },
            _ => TargetAvailability::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_limits_fields_actions_and_objects() {
        let projection = CapabilityProjection {
            instance: InstanceReference::from_raw(1).expect("non-zero"),
            instance_generation: InstanceGeneration::from_raw(1).expect("non-zero"),
            entry: EntryId::new("focus-border").expect("valid"),
            allowed_fields: vec![ViewField::Focus, ViewField::VisibleRect],
            allowed_actions: vec![ActionId::new("click").expect("valid")],
            allowed_objects: vec![ObjectReference::from_raw(10).expect("non-zero")],
            purpose: Purpose::new("decoration").expect("valid"),
            capability_generation: CapabilityGeneration::from_raw(1).expect("non-zero"),
            expires_at: MonotonicTick::new(100),
        };
        assert!(projection.allows_field(ViewField::Focus));
        assert!(!projection.allows_field(ViewField::OutputView));
        assert!(projection.allows_action(&ActionId::new("click").expect("valid")));
        assert!(!projection.allows_action(&ActionId::new("drag").expect("valid")));
        assert!(projection.allows_object(ObjectReference::from_raw(10).expect("non-zero")));
        assert!(!projection.allows_object(ObjectReference::from_raw(11).expect("non-zero")));
    }

    #[test]
    fn target_directory_treats_missing_revoked_and_stale_as_unavailable() {
        let session = SessionReference::from_raw(1).expect("non-zero");
        let generation = SessionGeneration::from_raw(1).expect("non-zero");
        let mut directory = SessionTargetDirectory::new(session, generation);
        let target = TargetReference::from_raw(5).expect("non-zero");
        let target_generation = TargetGeneration::from_raw(3).expect("non-zero");
        directory.register(target, target_generation);
        assert_eq!(
            directory.resolve(target, target_generation),
            TargetAvailability::Available {
                generation: target_generation
            }
        );
        assert_eq!(
            directory.resolve(target, TargetGeneration::from_raw(4).expect("non-zero")),
            TargetAvailability::Unavailable,
            "stale target generation is unavailable"
        );
        directory.revoke(target);
        let revoked = directory.resolve(target, target_generation);
        let nonexistent = directory.resolve(
            TargetReference::from_raw(6).expect("non-zero"),
            target_generation,
        );
        assert_eq!(revoked, TargetAvailability::Unavailable);
        assert_eq!(nonexistent, TargetAvailability::Unavailable);
        assert_eq!(revoked, nonexistent);
        assert_eq!(directory.session(), session);
        assert_eq!(directory.session_generation(), generation);
    }
}
