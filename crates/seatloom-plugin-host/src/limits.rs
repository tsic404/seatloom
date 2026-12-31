//! Host-side limits for manifests, plans, queues and instances.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLimits {
    pub max_entries_per_package: usize,
    pub max_nodes_per_plan: u32,
    pub max_params_per_plan: u32,
    pub max_graph_depth: u32,
    pub max_memory_bytes: u64,
    pub max_call_millis: u64,
    pub max_queue_depth: usize,
    pub max_instances: usize,
    pub max_versions_per_offer: usize,
    pub max_capabilities_per_offer: usize,
    pub max_snapshot_objects: usize,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_entries_per_package: 16,
            max_nodes_per_plan: 32,
            max_params_per_plan: 64,
            max_graph_depth: 8,
            max_memory_bytes: 16 * 1024 * 1024,
            max_call_millis: 250,
            max_queue_depth: 16,
            max_instances: 8,
            max_versions_per_offer: 8,
            max_capabilities_per_offer: 64,
            max_snapshot_objects: 256,
        }
    }
}
