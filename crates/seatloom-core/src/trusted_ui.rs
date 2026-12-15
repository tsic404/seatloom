//! Trusted system UI state and coverage facts.
//!
//! The control plane owns the trusted layer stack for each output. Layers are
//! visible only above ordinary content (`visible_order > 0`) with unique
//! intra-output order, and the stack carries at most one Greeter view and one
//! lock-screen view per Seat. Coverage is proven only by an opaque full-output
//! trusted layer that was confirmed by actual presentation evidence.

use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustedLayerKind {
    SafetyBase,
    Greeter,
    LockScreen,
    Recovery,
    BlockingMessage,
    SystemConsole,
    TrustedStatusBar,
    NonBlockingMessage,
}

impl TrustedLayerKind {
    pub fn is_primary_view(self) -> bool {
        matches!(
            self,
            TrustedLayerKind::Greeter | TrustedLayerKind::LockScreen
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedLayerSpec {
    pub kind: TrustedLayerKind,
    pub visible_order: u32,
    pub opaque: bool,
    pub covers_output: bool,
    /// The layer content has been verified for independent trusted hardware
    /// plane composition.
    pub hardware_plane_verified: bool,
    /// The layer content has been verified for inclusion in a full system
    /// composition frame.
    pub composition_verified: bool,
}

impl TrustedLayerSpec {
    pub fn opaque_full(kind: TrustedLayerKind, visible_order: u32) -> Self {
        TrustedLayerSpec {
            kind,
            visible_order,
            opaque: true,
            covers_output: true,
            hardware_plane_verified: true,
            composition_verified: true,
        }
    }

    pub fn card(kind: TrustedLayerKind, visible_order: u32) -> Self {
        TrustedLayerSpec {
            kind,
            visible_order,
            opaque: false,
            covers_output: false,
            hardware_plane_verified: true,
            composition_verified: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedLayer {
    pub layer_id: u64,
    pub kind: TrustedLayerKind,
    pub output_id: u64,
    pub output_generation: u32,
    pub visible_order: u32,
    pub opaque: bool,
    pub covers_output: bool,
    pub hardware_plane_verified: bool,
    pub composition_verified: bool,
    pub displayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRequirement {
    pub present: bool,
    /// At least one layer that must occlude ordinary content is present.
    pub blocking: bool,
    pub opaque_full_coverage: bool,
    pub plane_representable: bool,
    pub composition_representable: bool,
    pub layer_ids: Vec<u64>,
}

impl TrustedRequirement {
    pub fn none() -> Self {
        TrustedRequirement {
            present: false,
            blocking: false,
            opaque_full_coverage: false,
            plane_representable: true,
            composition_representable: true,
            layer_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrustedUiError {
    #[error("visible order must be above ordinary content (0)")]
    InvalidVisibleOrder,
    #[error("visible order is already used on this output")]
    DuplicateVisibleOrder,
    #[error("this trusted layer kind is already shown on the output")]
    DuplicateKind,
    #[error("only one Greeter or lock-screen view may be active for a Seat")]
    DuplicatePrimaryView,
    #[error("non-blocking system messages cannot obscure trusted status or controls")]
    NonBlockingObscuresTrusted,
    #[error("trusted layer output generation is stale")]
    StaleOutputGeneration,
    #[error("unknown trusted layer")]
    UnknownLayer,
}

#[derive(Debug, Default)]
pub struct TrustedUiState {
    layers: Vec<TrustedLayer>,
    next_layer_id: u64,
}

impl TrustedUiState {
    pub fn new() -> Self {
        TrustedUiState {
            layers: Vec::new(),
            next_layer_id: 1,
        }
    }

    pub fn show_layer(
        &mut self,
        output_id: u64,
        output_generation: u32,
        spec: TrustedLayerSpec,
    ) -> Result<TrustedLayer, TrustedUiError> {
        if spec.visible_order == 0 {
            return Err(TrustedUiError::InvalidVisibleOrder);
        }
        if self
            .layers
            .iter()
            .any(|layer| layer.output_id == output_id && layer.visible_order == spec.visible_order)
        {
            return Err(TrustedUiError::DuplicateVisibleOrder);
        }
        if spec.kind == TrustedLayerKind::NonBlockingMessage {
            if spec.opaque || spec.covers_output {
                return Err(TrustedUiError::NonBlockingObscuresTrusted);
            }
            if self.layers.iter().any(|layer| {
                layer.output_id == output_id && layer.visible_order <= spec.visible_order
            }) {
                return Err(TrustedUiError::NonBlockingObscuresTrusted);
            }
        } else if self.layers.iter().any(|layer| {
            layer.output_id == output_id
                && layer.kind == TrustedLayerKind::NonBlockingMessage
                && layer.visible_order >= spec.visible_order
        }) {
            return Err(TrustedUiError::NonBlockingObscuresTrusted);
        }
        if self
            .layers
            .iter()
            .any(|layer| layer.output_id == output_id && layer.kind == spec.kind)
        {
            return Err(TrustedUiError::DuplicateKind);
        }
        if spec.kind.is_primary_view()
            && self.layers.iter().any(|layer| layer.kind.is_primary_view())
        {
            return Err(TrustedUiError::DuplicatePrimaryView);
        }
        let output_layers: Vec<&TrustedLayer> = self
            .layers
            .iter()
            .filter(|layer| layer.output_id == output_id)
            .collect();
        if spec.kind == TrustedLayerKind::NonBlockingMessage {
            if spec.opaque || spec.covers_output {
                return Err(TrustedUiError::NonBlockingObscuresTrusted);
            }
            if output_layers
                .iter()
                .any(|layer| layer.visible_order <= spec.visible_order)
            {
                return Err(TrustedUiError::NonBlockingObscuresTrusted);
            }
        } else if output_layers.iter().any(|layer| {
            layer.kind == TrustedLayerKind::NonBlockingMessage
                && layer.visible_order >= spec.visible_order
        }) {
            return Err(TrustedUiError::NonBlockingObscuresTrusted);
        }

        let layer_id = self.next_layer_id;
        self.next_layer_id += 1;
        let layer = TrustedLayer {
            layer_id,
            kind: spec.kind,
            output_id,
            output_generation,
            visible_order: spec.visible_order,
            opaque: spec.opaque,
            covers_output: spec.covers_output,
            hardware_plane_verified: spec.hardware_plane_verified,
            composition_verified: spec.composition_verified,
            displayed: false,
        };
        self.layers.push(layer.clone());
        Ok(layer)
    }

    pub fn hide_layer(&mut self, output_id: u64, layer_id: u64) -> Option<TrustedLayer> {
        let index = self
            .layers
            .iter()
            .position(|layer| layer.output_id == output_id && layer.layer_id == layer_id)?;
        Some(self.layers.remove(index))
    }

    pub fn layers(&self, output_id: u64) -> Vec<&TrustedLayer> {
        let mut layers: Vec<&TrustedLayer> = self
            .layers
            .iter()
            .filter(|layer| layer.output_id == output_id)
            .collect();
        layers.sort_by_key(|layer| layer.visible_order);
        layers
    }

    pub fn all_layers(&self) -> &[TrustedLayer] {
        &self.layers
    }

    pub fn layer(&self, output_id: u64, layer_id: u64) -> Option<&TrustedLayer> {
        self.layers
            .iter()
            .find(|layer| layer.output_id == output_id && layer.layer_id == layer_id)
    }

    pub fn requirement(&self, output_id: u64) -> TrustedRequirement {
        let layers = self.layers(output_id);
        if layers.is_empty() {
            return TrustedRequirement::none();
        }
        TrustedRequirement {
            present: true,
            blocking: layers
                .iter()
                .any(|layer| layer.kind != TrustedLayerKind::NonBlockingMessage),
            opaque_full_coverage: layers
                .iter()
                .any(|layer| layer.opaque && layer.covers_output),
            plane_representable: layers.iter().all(|layer| layer.hardware_plane_verified),
            composition_representable: layers.iter().all(|layer| layer.composition_verified),
            layer_ids: layers.iter().map(|layer| layer.layer_id).collect(),
        }
    }

    /// Confirm that a flip actually displayed the given set of trusted layers
    /// for this output generation. Unknown, stale or unlisted layers fail.
    pub fn confirm_displayed(
        &mut self,
        output_id: u64,
        output_generation: u32,
        layer_ids: &[u64],
    ) -> bool {
        let active: Vec<u64> = self
            .layers
            .iter()
            .filter(|layer| layer.output_id == output_id)
            .map(|layer| layer.layer_id)
            .collect();
        if active.is_empty() {
            return false;
        }
        if active.len() != layer_ids.len() || active.iter().any(|id| !layer_ids.contains(id)) {
            return false;
        }
        if self.layers.iter().any(|layer| {
            layer.output_id == output_id
                && (layer.output_generation != output_generation
                    || !layer_ids.contains(&layer.layer_id))
        }) {
            return false;
        }
        for layer in &mut self.layers {
            if layer.output_id == output_id && layer_ids.contains(&layer.layer_id) {
                layer.displayed = true;
            }
        }
        true
    }

    /// Trusted coverage is proven only by an opaque full-output trusted
    /// layer (or a stack containing one) whose actual presentation includes
    /// the entire active layer set for the current output generation.
    pub fn proven_coverage(&self, output_id: u64, output_generation: u32) -> bool {
        let layers = self.layers(output_id);
        if layers.is_empty() {
            return false;
        }
        if layers
            .iter()
            .any(|layer| layer.output_generation != output_generation || !layer.displayed)
        {
            return false;
        }
        layers
            .iter()
            .any(|layer| layer.opaque && layer.covers_output)
    }

    /// Drop every trusted layer for an output whose generation changed. Old
    /// generation layers cannot prove coverage for the new output.
    pub fn invalidate_output(&mut self, output_id: u64, output_generation: u32) -> usize {
        let before = self.layers.len();
        self.layers.retain(|layer| {
            !(layer.output_id == output_id && layer.output_generation != output_generation)
        });
        before - self.layers.len()
    }

    /// Remove all layers of a kind across outputs (used when the single
    /// Greeter/lock view closes).
    pub fn hide_kind_globally(&mut self, kind: TrustedLayerKind) -> usize {
        let before = self.layers.len();
        self.layers.retain(|layer| layer.kind != kind);
        before - self.layers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: TrustedLayerKind, order: u32) -> TrustedLayerSpec {
        TrustedLayerSpec::opaque_full(kind, order)
    }

    #[test]
    fn trusted_layers_keep_unique_visible_order_and_primary_occluder() {
        let mut ui = TrustedUiState::new();
        assert_eq!(
            ui.show_layer(1, 1, spec(TrustedLayerKind::Greeter, 0)),
            Err(TrustedUiError::InvalidVisibleOrder)
        );
        let greeter = ui
            .show_layer(1, 1, spec(TrustedLayerKind::Greeter, 10))
            .expect("show greeter");
        assert_eq!(greeter.kind, TrustedLayerKind::Greeter);
        assert_eq!(
            ui.show_layer(1, 1, spec(TrustedLayerKind::Recovery, 10)),
            Err(TrustedUiError::DuplicateVisibleOrder)
        );
        assert_eq!(
            ui.show_layer(1, 1, spec(TrustedLayerKind::Greeter, 20)),
            Err(TrustedUiError::DuplicateKind)
        );
        // A second Greeter or a lock screen for the same Seat is rejected.
        assert_eq!(
            ui.show_layer(2, 1, spec(TrustedLayerKind::Greeter, 10)),
            Err(TrustedUiError::DuplicatePrimaryView)
        );
        assert_eq!(
            ui.show_layer(1, 1, spec(TrustedLayerKind::LockScreen, 20)),
            Err(TrustedUiError::DuplicatePrimaryView)
        );

        // Safe base and card stack in visible order, card above base.
        let base = ui
            .show_layer(1, 1, spec(TrustedLayerKind::SafetyBase, 1))
            .expect("base");
        let card = ui
            .show_layer(1, 1, TrustedLayerSpec::card(TrustedLayerKind::Recovery, 30))
            .expect("card");
        let order: Vec<u32> = ui
            .layers(1)
            .iter()
            .map(|layer| layer.visible_order)
            .collect();
        assert_eq!(order, vec![1, 10, 30]);
        let req = ui.requirement(1);
        assert!(req.present);
        assert!(req.opaque_full_coverage);
        assert!(req.plane_representable);
        assert!(req.composition_representable);
        assert_eq!(
            req.layer_ids,
            vec![base.layer_id, greeter.layer_id, card.layer_id]
        );
        assert_eq!(ui.requirement(99), TrustedRequirement::none());
    }

    #[test]
    fn non_blocking_messages_stay_below_trusted_status() {
        let mut ui = TrustedUiState::new();
        let toast = TrustedLayerSpec {
            kind: TrustedLayerKind::NonBlockingMessage,
            visible_order: 3,
            opaque: false,
            covers_output: false,
            hardware_plane_verified: true,
            composition_verified: true,
        };
        let _ = ui.show_layer(1, 1, toast).expect("toast below status");
        assert_eq!(
            ui.show_layer(
                1,
                1,
                TrustedLayerSpec {
                    kind: TrustedLayerKind::NonBlockingMessage,
                    visible_order: 4,
                    opaque: true,
                    covers_output: true,
                    hardware_plane_verified: true,
                    composition_verified: true,
                }
            ),
            Err(TrustedUiError::NonBlockingObscuresTrusted)
        );
        let status = ui
            .show_layer(
                1,
                1,
                TrustedLayerSpec::card(TrustedLayerKind::TrustedStatusBar, 5),
            )
            .expect("status above toast");
        assert_eq!(status.visible_order, 5);
        // Another trusted layer cannot be placed below an existing toast.
        assert_eq!(
            ui.show_layer(
                1,
                1,
                TrustedLayerSpec::card(TrustedLayerKind::BlockingMessage, 2)
            ),
            Err(TrustedUiError::NonBlockingObscuresTrusted)
        );
    }

    #[test]
    fn coverage_requires_real_displayed_opaque_layer_for_current_generation() {
        let mut ui = TrustedUiState::new();
        let card = ui
            .show_layer(1, 1, TrustedLayerSpec::card(TrustedLayerKind::Recovery, 20))
            .expect("card");
        assert!(!ui.requirement(1).opaque_full_coverage);
        assert!(!ui.proven_coverage(1, 1));
        // A card-only stack cannot prove opaque coverage even when displayed.
        assert!(ui.confirm_displayed(1, 1, &[card.layer_id]));
        assert!(!ui.proven_coverage(1, 1));

        ui.hide_layer(1, card.layer_id).expect("hide card");
        let base = ui
            .show_layer(1, 1, spec(TrustedLayerKind::SafetyBase, 1))
            .expect("base");
        let card = ui
            .show_layer(1, 1, TrustedLayerSpec::card(TrustedLayerKind::Recovery, 20))
            .expect("card");
        // Not yet displayed: no coverage proof.
        assert!(!ui.proven_coverage(1, 1));
        // Missing a layer of the active set does not confirm.
        assert!(!ui.confirm_displayed(1, 1, &[base.layer_id]));
        // Wrong generation does not confirm.
        assert!(!ui.confirm_displayed(1, 2, &[base.layer_id, card.layer_id]));
        assert!(ui.confirm_displayed(1, 1, &[base.layer_id, card.layer_id]));
        assert!(ui.proven_coverage(1, 1));
        assert!(!ui.proven_coverage(1, 2));

        // New output generation invalidates old layers and proof.
        let removed = ui.invalidate_output(1, 2);
        assert_eq!(removed, 2);
        assert!(ui.layers(1).is_empty());
        assert!(!ui.proven_coverage(1, 2));
        assert_eq!(ui.invalidate_output(1, 2), 0);

        ui.show_layer(1, 2, spec(TrustedLayerKind::SafetyBase, 1))
            .expect("new base");
        assert_eq!(ui.hide_kind_globally(TrustedLayerKind::SafetyBase), 1);
        assert!(ui.layers(1).is_empty());
        assert_eq!(ui.hide_layer(1, 999), None);
        assert_eq!(ui.layer(1, 999), None);
        assert!(!ui.confirm_displayed(1, 2, &[]));
        assert_eq!(ui.all_layers().len(), 0);
    }
}
