//! Worker-owned backend object session (AC-217, C-95).
//!
//! EGL/Vulkan objects belong to the GPU Worker and never cross a generation
//! boundary. An API-instance-only rebuild keeps the Worker process and
//! `worker_generation` alive, drops the old objects and reports the rebuild
//! so the control plane can revoke unstarted tickets before re-probing.

use std::collections::BTreeSet;

use seatloom_protocol::worker::{
    ApiInstanceRebuildNotice, GenerationBinding, OwnedObjectDescriptor,
};

pub struct WorkerSession {
    binding: Option<GenerationBinding>,
    capability_revision: u64,
    objects: Vec<OwnedObjectDescriptor>,
    apis: BTreeSet<String>,
    rebuild_pending: bool,
}

impl Default for WorkerSession {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerSession {
    pub fn new() -> Self {
        Self {
            binding: None,
            capability_revision: 0,
            objects: Vec::new(),
            apis: BTreeSet::new(),
            rebuild_pending: false,
        }
    }

    pub fn binding(&self) -> Option<GenerationBinding> {
        self.binding
    }

    pub fn capability_revision(&self) -> u64 {
        self.capability_revision
    }

    #[cfg(test)]
    pub fn retained(&self) -> &[OwnedObjectDescriptor] {
        &self.objects
    }

    pub fn owns(&self, kind: &str, binding: &GenerationBinding) -> bool {
        self.objects
            .iter()
            .any(|object| object.kind == kind && &object.binding == binding)
    }

    pub fn owns_api(&self, api: &str, binding: &GenerationBinding) -> bool {
        self.binding.as_ref() == Some(binding) && self.apis.contains(api)
    }

    pub fn set_proven_apis(&mut self, apis: impl IntoIterator<Item = String>) {
        self.apis = apis.into_iter().collect();
    }

    pub fn rebuild_pending(&self) -> bool {
        self.rebuild_pending
    }

    pub fn mark_rebuild_pending(&mut self) {
        self.rebuild_pending = true;
    }

    /// Accept a new probe for `binding`. Any prior generation's backend
    /// objects are discarded first; when only the API instance changed, the
    /// returned notice tells the control plane why old tickets must be sealed.
    pub fn begin_probe(
        &mut self,
        binding: GenerationBinding,
        capability_revision: u64,
    ) -> Option<ApiInstanceRebuildNotice> {
        let notice = match self.binding {
            Some(previous) if previous != binding => {
                let reason_key =
                    if previous.api_instance_generation != binding.api_instance_generation {
                        "api_instance_rebuild"
                    } else if previous.worker_generation != binding.worker_generation {
                        "worker_rebuild"
                    } else {
                        "authority_or_gpu_generation_changed"
                    };
                Some(ApiInstanceRebuildNotice {
                    previous,
                    new_api_instance_generation: binding.api_instance_generation,
                    reason_key: reason_key.to_string(),
                })
            }
            _ => None,
        };
        self.objects.clear();
        self.apis.clear();
        self.rebuild_pending = false;
        self.binding = Some(binding);
        self.capability_revision = capability_revision;
        notice
    }

    pub fn retain(&mut self, objects: Vec<OwnedObjectDescriptor>) {
        self.objects = objects;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(api_instance_generation: u64) -> GenerationBinding {
        GenerationBinding {
            authority_generation: 4,
            gpu_generation: 2,
            topology_generation: 1,
            worker_generation: 3,
            api_instance_generation,
        }
    }

    fn descriptor(kind: &str, binding: &GenerationBinding) -> OwnedObjectDescriptor {
        OwnedObjectDescriptor {
            kind: kind.to_string(),
            binding: *binding,
        }
    }

    #[test]
    fn api_instance_only_rebuild_drops_old_objects_and_reports_notice() {
        let mut session = WorkerSession::new();
        let first = binding(7);
        assert!(session.begin_probe(first, 5).is_none());
        session.retain(vec![descriptor("egl_display", &first)]);
        assert!(session.owns("egl_display", &first));

        let second = binding(8);
        let notice = session.begin_probe(second, 6).expect("rebuild notice");
        assert_eq!(notice.previous, first);
        assert_eq!(notice.new_api_instance_generation, 8);
        assert_eq!(notice.reason_key, "api_instance_rebuild");
        assert!(!session.owns("egl_display", &first));
        assert!(session.retained().is_empty());

        session.retain(vec![descriptor("egl_display", &second)]);
        assert!(session.owns("egl_display", &second));
    }

    #[test]
    fn unchanged_binding_keeps_session_without_rebuild_notice() {
        let mut session = WorkerSession::new();
        let current = binding(9);
        assert!(session.begin_probe(current, 2).is_none());
        assert!(session.begin_probe(current, 3).is_none());
        assert_eq!(session.capability_revision(), 3);
    }

    #[test]
    fn worker_rebuild_is_reported_when_worker_generation_changes() {
        let mut session = WorkerSession::new();
        let first = binding(4);
        session.begin_probe(first, 1);
        let mut second = first;
        second.worker_generation += 1;
        let notice = session.begin_probe(second, 2).expect("rebuild notice");
        assert_eq!(notice.reason_key, "worker_rebuild");
    }
}
