//! Support information entry shared by the daemon and the `seatloom-support`
//! tool.
//!
//! Two views exist on purpose. The static view describes the configured
//! deployment before any device is opened. The runtime view comes from the
//! running engine and is the authoritative one for "what is announced and
//! effective right now"; the static view marks configured, not probed, paths.

use seatloom_core::{capability, support, Clock, Engine, OutputConfig, SystemClock};

use crate::package;
use crate::render_plane::RenderPlane;

pub fn tier_rows(availability: support::TierAvailability) -> Vec<support::SupportTier> {
    support::all_tiers(availability)
}

/// Static matrix for a configured (not started) deployment.
pub fn static_report(backend: &str, composition_mode: &str, outputs: &[OutputConfig]) -> String {
    let outputs: Vec<serde_json::Value> = outputs
        .iter()
        .map(|output| {
            serde_json::json!({
                "alias": output.alias,
                "width": output.width,
                "height": output.height,
                "refresh_min_mhz": output.refresh_min_mhz,
                "refresh_max_mhz": output.refresh_max_mhz,
                "refresh_announced": output.refresh_min_mhz != 0
                    && capability::refresh_announced(output.refresh_min_mhz)
                    && capability::refresh_announced(output.refresh_max_mhz),
                "modes": output.modes,
                "direct_scanout": output.direct_scanout,
                "plane_composition": output.plane_composition,
                "full_system_composition": output.full_system_composition,
            })
        })
        .collect();
    serde_json::json!({
        "schema": support::SUPPORT_SCHEMA_VERSION,
        "package": package::identity_json(),
        "announced": support::announced_wires(support::TierAvailability::default()),
        "tiers": tier_rows(support::TierAvailability::default()),
        "deployment": {
            "backend": backend,
            "composition_mode": composition_mode,
            "configured_only": true,
            "outputs": outputs,
        },
    })
    .to_string()
}

/// Runtime report from the running engine with the current C-111 capability
/// snapshot attached in the same JSON object.
pub fn runtime_report(
    engine: &Engine,
    render_plane: Option<&RenderPlane>,
    system_seat: &str,
) -> String {
    runtime_value(engine, render_plane, system_seat).to_string()
}

pub fn runtime_value(
    engine: &Engine,
    render_plane: Option<&RenderPlane>,
    system_seat: &str,
) -> serde_json::Value {
    runtime_value_with_snapshot(engine, snapshot(engine, render_plane, system_seat))
}

pub fn runtime_value_with_snapshot(
    engine: &Engine,
    snapshot: support::CapabilitySnapshot,
) -> serde_json::Value {
    let report = engine.support_report();
    let mut value = serde_json::to_value(report).expect("support report serializes");
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "capability_snapshot".to_string(),
            serde_json::to_value(snapshot).expect("capability snapshot serializes"),
        );
    }
    value
}

pub fn runtime_report_with_snapshot(
    engine: &Engine,
    snapshot: support::CapabilitySnapshot,
) -> String {
    runtime_value_with_snapshot(engine, snapshot).to_string()
}

pub fn capability_snapshot_json(
    engine: &Engine,
    render_plane: Option<&RenderPlane>,
    system_seat: &str,
) -> String {
    capability_snapshot_json_from(&snapshot(engine, render_plane, system_seat))
}

pub fn capability_snapshot_json_from(snapshot: &support::CapabilitySnapshot) -> String {
    serde_json::to_string(snapshot).expect("capability snapshot serializes")
}

#[derive(Debug, Clone)]
pub(crate) struct SeatSnapshotSource {
    seat: support::SeatSnapshot,
    backends: Vec<support::BackendSnapshot>,
    errors: Vec<support::SnapshotError>,
    capability_revision: u64,
    generated_at_monotonic_ns: u64,
}

impl SeatSnapshotSource {
    pub(crate) fn backend_count(&self) -> u64 {
        self.backends.len() as u64
    }
}

pub fn snapshot(
    engine: &Engine,
    render_plane: Option<&RenderPlane>,
    system_seat: &str,
) -> support::CapabilitySnapshot {
    aggregate_snapshot(vec![snapshot_source(engine, render_plane, system_seat, 0)])
}

pub(crate) fn snapshot_source(
    engine: &Engine,
    render_plane: Option<&RenderPlane>,
    system_seat: &str,
    backend_index_offset: u64,
) -> SeatSnapshotSource {
    let seat_generation = u64::from(engine.system().lifecycle().seat_generation());
    let managed_session_count = engine.login_count() as u64;
    let current_generation = (managed_session_count > 0)
        .then(|| format!("seat-{}-gen-{}", engine.seat_id(), seat_generation));
    let seat = support::SeatSnapshot {
        system_seat: system_seat.to_string(),
        state: engine.system().state().label().to_string(),
        seat_generation,
        managed_session_count,
        current_generation,
    };

    let mut backends = Vec::new();
    let mut errors = Vec::new();
    if let Some(plane) = render_plane {
        for (index, candidate) in plane.snapshot_candidates().into_iter().enumerate() {
            let backend = backend_snapshot(
                &candidate,
                backend_index_offset + index as u64 + 1,
                engine,
                plane,
                system_seat,
            );
            match backend.proof.status.as_str() {
                "unknown" => errors.push(support::SnapshotError {
                    code: "backend_unverified".to_string(),
                    stage: backend.proof.failure_stage.clone().unwrap_or_default(),
                    backend_id: Some(backend.backend_id.clone()),
                    detail: None,
                }),
                "unsupported" => errors.push(support::SnapshotError {
                    code: "backend_unsupported".to_string(),
                    stage: backend.proof.failure_stage.clone().unwrap_or_default(),
                    backend_id: Some(backend.backend_id.clone()),
                    detail: None,
                }),
                _ => {}
            }
            backends.push(backend);
        }
    }
    SeatSnapshotSource {
        seat,
        backends,
        errors,
        capability_revision: render_plane.map_or(1, |plane| plane.capability_revision()),
        generated_at_monotonic_ns: engine.mono_now(),
    }
}

pub(crate) fn aggregate_snapshot(sources: Vec<SeatSnapshotSource>) -> support::CapabilitySnapshot {
    let capability_revision = sources
        .iter()
        .map(|source| source.capability_revision)
        .max()
        .unwrap_or(1);
    let generated_at_monotonic_ns = sources
        .iter()
        .map(|source| source.generated_at_monotonic_ns)
        .max()
        .unwrap_or_else(|| SystemClock.mono_ns());
    let mut seats = Vec::with_capacity(sources.len());
    let mut backends = Vec::new();
    let mut errors = Vec::new();
    for source in sources {
        seats.push(source.seat);
        backends.extend(source.backends);
        errors.extend(source.errors);
    }
    let managed_sessions = seats.iter().map(|seat| seat.managed_session_count).sum();
    let mut snapshot = support::CapabilitySnapshot {
        schema_version: support::CAPABILITY_SNAPSHOT_SCHEMA_VERSION,
        capability_revision,
        generated_at_monotonic_ns,
        seat_count: seats.len() as u64,
        managed_sessions,
        seats,
        backends,
        errors,
    };
    if snapshot.validate().is_err() {
        snapshot.backends.clear();
        snapshot.errors = vec![support::SnapshotError {
            code: "snapshot_incomplete".to_string(),
            stage: "snapshot".to_string(),
            backend_id: None,
            detail: None,
        }];
    }
    snapshot
}

fn backend_snapshot(
    candidate: &crate::render_plane::RenderSnapshotCandidate,
    index: u64,
    engine: &Engine,
    plane: &RenderPlane,
    system_seat: &str,
) -> support::BackendSnapshot {
    let mut formats = Vec::new();
    let mut sync_types = Vec::new();
    let mut effects = Vec::new();
    let mut proof = support::BackendProof {
        fence_proven: false,
        acquire_proven: false,
        release_proven: false,
        effects: Vec::new(),
        status: "unknown".to_string(),
        failure_stage: Some("worker".to_string()),
    };
    let mut resource_limits = support::BackendResourceLimits {
        max_width: 0,
        max_height: 0,
    };
    if let Some(api_proof) = &candidate.proof {
        proof.fence_proven = api_proof.fence_proven;
        proof.acquire_proven = api_proof.acquire_proven;
        proof.release_proven = api_proof.release_proven;
        formats = api_proof
            .formats
            .iter()
            .map(|format| support::BackendFormat {
                fourcc: format.fourcc,
                modifier: format.modifier,
            })
            .collect();
        let mut invalid_sync = false;
        for sync in &api_proof.sync_types {
            if *sync == 1 {
                sync_types.push(*sync);
            } else {
                invalid_sync = true;
            }
        }
        let mut invalid_effect = false;
        for effect in &api_proof.effects {
            if support::PROOF_EFFECTS.contains(&effect.as_str()) {
                effects.push(effect.clone());
            } else {
                invalid_effect = true;
            }
        }
        proof.effects = effects;
        resource_limits.max_width = api_proof.max_width;
        resource_limits.max_height = api_proof.max_height;
        let defect = if !api_proof.fence_proven {
            Some("fence")
        } else if !api_proof.acquire_proven {
            Some("acquire")
        } else if !api_proof.release_proven {
            Some("release")
        } else if formats.is_empty() {
            Some("formats")
        } else if sync_types.is_empty() || invalid_sync {
            Some("sync")
        } else if api_proof.max_width == 0 || api_proof.max_height == 0 {
            Some("size")
        } else if invalid_effect {
            Some("effects")
        } else {
            None
        };
        match defect {
            Some(stage) => {
                proof.status = "unknown".to_string();
                proof.failure_stage = Some(stage.to_string());
            }
            None => {
                proof.status = "verified".to_string();
                proof.failure_stage = None;
            }
        }
        if candidate.api != api_proof.api {
            proof.status = "unknown".to_string();
            proof.failure_stage = Some("worker".to_string());
        }
    }
    if matches!(
        candidate.worker_state,
        Some(crate::gpu_workers::WorkerState::Failed)
            | Some(crate::gpu_workers::WorkerState::Isolated)
            | Some(crate::gpu_workers::WorkerState::Stopped)
    ) {
        proof.status = "unsupported".to_string();
        proof.failure_stage = Some("worker".to_string());
    }
    let outputs = candidate
        .outputs
        .iter()
        .filter_map(|output_id| {
            engine
                .output_generation(*output_id)
                .map(|generation| support::BackendOutput {
                    system_seat: system_seat.to_string(),
                    output_id: *output_id,
                    generation: u64::from(generation),
                    reachable: plane.output_reachable(*output_id),
                })
        })
        .collect();
    support::BackendSnapshot {
        backend_id: format!("backend-{}-{index}", candidate.kind),
        kind: candidate.kind.to_string(),
        domain_ownership: candidate.domain_ownership.to_string(),
        domain_count: candidate.domain_count,
        generation: candidate.generation,
        gpu_generation: candidate.gpu_generation,
        topology_generation: candidate.topology_generation,
        worker_generation: candidate.worker_generation,
        api: candidate.api.label().to_string(),
        driver_version: None,
        formats,
        sync_types,
        color_conversion: Vec::new(),
        outputs,
        resource_limits,
        proof,
        render_worker_profiles: support::RenderWorkerProfiles {
            count: candidate.profile_count,
            selected: candidate.profile_selected.clone(),
            source: candidate.profile_source.map(str::to_string),
        },
    }
}

pub fn zero_seat_snapshot_json() -> String {
    serde_json::to_string(&zero_seat_snapshot()).expect("zero-seat snapshot serializes")
}

fn zero_seat_snapshot() -> support::CapabilitySnapshot {
    support::CapabilitySnapshot {
        schema_version: support::CAPABILITY_SNAPSHOT_SCHEMA_VERSION,
        capability_revision: 1,
        generated_at_monotonic_ns: SystemClock.mono_ns(),
        seat_count: 0,
        managed_sessions: 0,
        seats: Vec::new(),
        backends: Vec::new(),
        errors: Vec::new(),
    }
}

pub fn zero_seat_report() -> String {
    let snapshot = zero_seat_snapshot();
    debug_assert!(snapshot.validate().is_ok());
    serde_json::json!({
        "schema": support::SUPPORT_SCHEMA_VERSION,
        "backend": "none",
        "announced": support::announced_wires(support::TierAvailability::default()),
        "tiers": tier_rows(support::TierAvailability::default()),
        "refused": [],
        "seat": {
            "seat_id": 0,
            "state": "empty",
            "device_generation": 0,
            "input_sealed": true,
            "quarantined_outputs": [],
        },
        "outputs": [],
        "capability_snapshot": snapshot,
    })
    .to_string()
}
