//! Session view projection published by the compositor to the host.
//!
//! The compositor owns the current snapshot revision and the allowed objects.
//! Window and Surface entries keep their own opaque references and category.
//! The host projects only allowed objects and granted fields; an omitted field
//! means unavailable and is never default-filled. Protocol raw IDs, pixels,
//! authentication, raw devices and trusted UI never enter a snapshot.

use serde::{Deserialize, Deserializer, Serialize};

use crate::identity::{ObjectGeneration, ObjectReference, OutputViewReference, SnapshotRevision};
use crate::limits::HostLimits;
use crate::manifest::ViewField;
use crate::permit::CapabilityProjection;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ViewError {
    #[error("snapshot has {count} objects, limit is {limit}")]
    TooManyObjects { count: usize, limit: usize },
    #[error("rectangle origin must be finite")]
    NonFiniteCoordinate,
    #[error("rectangle extent must be finite and non-negative")]
    InvalidExtent,
}

/// Rectangle in the session output's finite logical-pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct LogicalRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl LogicalRect {
    pub fn new(x: f64, y: f64, width: f64, height: f64) -> Result<Self, ViewError> {
        if !x.is_finite() || !y.is_finite() {
            return Err(ViewError::NonFiniteCoordinate);
        }
        if !width.is_finite() || !height.is_finite() || width < 0.0 || height < 0.0 {
            return Err(ViewError::InvalidExtent);
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }
}

impl<'de> Deserialize<'de> for LogicalRect {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawRect {
            x: f64,
            y: f64,
            width: f64,
            height: f64,
        }
        let raw = RawRect::deserialize(deserializer)?;
        Self::new(raw.x, raw.y, raw.width, raw.height).map_err(serde::de::Error::custom)
    }
}

/// Opaque Surface reference associated with a Window or Surface object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SurfaceReference {
    pub object: ObjectReference,
    pub generation: ObjectGeneration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectCategory {
    Window,
    Surface,
}

/// Full compositor-side object facts for the current snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewObject {
    pub reference: ObjectReference,
    pub generation: ObjectGeneration,
    pub category: ObjectCategory,
    pub surface: Option<SurfaceReference>,
    pub visible_rect: Option<LogicalRect>,
    pub output_view: Option<OutputViewReference>,
    pub focus: Option<bool>,
}

impl ViewObject {
    fn project(&self, projection: &CapabilityProjection) -> ExtensionObject {
        ExtensionObject {
            reference: self.reference,
            generation: self.generation,
            category: self.category,
            surface: projection
                .allows_field(ViewField::Surface)
                .then_some(self.surface)
                .flatten(),
            visible_rect: projection
                .allows_field(ViewField::VisibleRect)
                .then_some(self.visible_rect)
                .flatten(),
            output_view: projection
                .allows_field(ViewField::OutputView)
                .then_some(self.output_view)
                .flatten(),
            focus: projection
                .allows_field(ViewField::Focus)
                .then_some(self.focus)
                .flatten(),
        }
    }
}

/// Current session facts owned by the compositor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub revision: SnapshotRevision,
    pub objects: Vec<ViewObject>,
}

impl SessionSnapshot {
    pub fn new(revision: SnapshotRevision, objects: Vec<ViewObject>) -> Self {
        Self { revision, objects }
    }

    pub fn revision(&self) -> SnapshotRevision {
        self.revision
    }

    pub fn objects(&self) -> &[ViewObject] {
        &self.objects
    }

    /// Keep only allowed objects and granted fields. Omitted fields stay absent.
    pub fn project(
        &self,
        projection: &CapabilityProjection,
        limits: &HostLimits,
    ) -> Result<ExtensionView, ViewError> {
        if self.objects.len() > limits.max_snapshot_objects {
            return Err(ViewError::TooManyObjects {
                count: self.objects.len(),
                limit: limits.max_snapshot_objects,
            });
        }
        let objects = self
            .objects
            .iter()
            .filter(|object| projection.allows_object(object.reference))
            .map(|object| object.project(projection))
            .collect();
        Ok(ExtensionView {
            snapshot_revision: self.revision,
            objects,
        })
    }
}

/// Object as seen by an extension: only granted fields are present.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionObject {
    pub reference: ObjectReference,
    pub generation: ObjectGeneration,
    pub category: ObjectCategory,
    pub surface: Option<SurfaceReference>,
    pub visible_rect: Option<LogicalRect>,
    pub output_view: Option<OutputViewReference>,
    pub focus: Option<bool>,
}

impl ExtensionObject {
    pub fn has_field(&self, field: ViewField) -> bool {
        match field {
            ViewField::Surface => self.surface.is_some(),
            ViewField::VisibleRect => self.visible_rect.is_some(),
            ViewField::OutputView => self.output_view.is_some(),
            ViewField::Focus => self.focus.is_some(),
        }
    }

    pub fn missing_fields(&self, required: &[ViewField]) -> Option<ViewField> {
        required
            .iter()
            .copied()
            .find(|field| !self.has_field(*field))
    }
}

/// Projected session view delivered to an extension instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionView {
    pub snapshot_revision: SnapshotRevision,
    pub objects: Vec<ExtensionObject>,
}

impl ExtensionView {
    pub fn snapshot_revision(&self) -> SnapshotRevision {
        self.snapshot_revision
    }

    pub fn objects(&self) -> &[ExtensionObject] {
        &self.objects
    }

    pub fn object(&self, reference: ObjectReference) -> Option<&ExtensionObject> {
        self.objects
            .iter()
            .find(|object| object.reference == reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{
        ActionId, CapabilityGeneration, EntryId, InstanceGeneration, InstanceReference,
        MonotonicTick, Purpose,
    };

    fn projection(fields: Vec<ViewField>, objects: Vec<ObjectReference>) -> CapabilityProjection {
        CapabilityProjection {
            instance: InstanceReference::from_raw(1).expect("non-zero"),
            instance_generation: InstanceGeneration::from_raw(1).expect("non-zero"),
            entry: EntryId::new("focus-border").expect("valid"),
            allowed_fields: fields,
            allowed_actions: vec![ActionId::new("click").expect("valid")],
            allowed_objects: objects,
            purpose: Purpose::new("decoration").expect("valid"),
            capability_generation: CapabilityGeneration::from_raw(1).expect("non-zero"),
            expires_at: MonotonicTick::new(100),
        }
    }

    fn object(raw: u64, focus: bool) -> ViewObject {
        ViewObject {
            reference: ObjectReference::from_raw(raw).expect("non-zero"),
            generation: ObjectGeneration::from_raw(raw).expect("non-zero"),
            category: ObjectCategory::Window,
            surface: Some(SurfaceReference {
                object: ObjectReference::from_raw(raw + 100).expect("non-zero"),
                generation: ObjectGeneration::from_raw(1).expect("non-zero"),
            }),
            visible_rect: Some(LogicalRect::new(1.0, 2.0, 30.0, 40.0).expect("valid rect")),
            output_view: Some(OutputViewReference::from_raw(9).expect("non-zero")),
            focus: Some(focus),
        }
    }

    #[test]
    fn projection_keeps_only_allowed_objects_and_fields() {
        let allowed = ObjectReference::from_raw(1).expect("non-zero");
        let hidden = ObjectReference::from_raw(2).expect("non-zero");
        let snapshot = SessionSnapshot::new(
            SnapshotRevision::from_raw(4).expect("non-zero"),
            vec![object(1, true), object(2, false)],
        );
        let projection = projection(
            vec![ViewField::Focus, ViewField::VisibleRect],
            vec![allowed],
        );
        let view = snapshot
            .project(&projection, &HostLimits::default())
            .expect("within limits");
        assert_eq!(view.snapshot_revision().raw(), 4);
        assert_eq!(view.objects().len(), 1);
        let visible = view.object(allowed).expect("allowed object is present");
        assert_eq!(visible.focus, Some(true));
        assert_eq!(
            visible.visible_rect,
            Some(LogicalRect::new(1.0, 2.0, 30.0, 40.0).expect("valid rect"))
        );
        assert!(view.object(hidden).is_none());
        assert!(visible.surface.is_none(), "ungranted surface is omitted");
        assert!(
            visible.output_view.is_none(),
            "ungranted output view is omitted"
        );
        assert!(!visible.has_field(ViewField::Surface));
        assert!(visible.has_field(ViewField::Focus));
        assert_eq!(
            visible.missing_fields(&[ViewField::Focus, ViewField::Surface]),
            Some(ViewField::Surface)
        );
    }

    #[test]
    fn empty_object_grant_yields_no_objects() {
        let snapshot = SessionSnapshot::new(
            SnapshotRevision::from_raw(1).expect("non-zero"),
            vec![object(1, true)],
        );
        let view = snapshot
            .project(&projection(Vec::new(), Vec::new()), &HostLimits::default())
            .expect("within limits");
        assert!(view.objects().is_empty());
    }

    #[test]
    fn snapshot_object_limit_and_rect_validation() {
        let snapshot = SessionSnapshot::new(
            SnapshotRevision::from_raw(1).expect("non-zero"),
            vec![object(1, true), object(2, false)],
        );
        let limits = HostLimits {
            max_snapshot_objects: 1,
            ..HostLimits::default()
        };
        assert_eq!(
            snapshot.project(&projection(Vec::new(), Vec::new()), &limits),
            Err(ViewError::TooManyObjects { count: 2, limit: 1 })
        );

        assert_eq!(
            LogicalRect::new(f64::NAN, 0.0, 1.0, 1.0),
            Err(ViewError::NonFiniteCoordinate)
        );
        assert_eq!(
            LogicalRect::new(0.0, f64::INFINITY, 1.0, 1.0),
            Err(ViewError::NonFiniteCoordinate)
        );
        assert_eq!(
            LogicalRect::new(0.0, 0.0, -1.0, 1.0),
            Err(ViewError::InvalidExtent)
        );
        assert_eq!(
            LogicalRect::new(0.0, 0.0, 1.0, f64::NAN),
            Err(ViewError::InvalidExtent)
        );
        let rect = LogicalRect::new(0.0, 0.0, 0.0, 0.0).expect("zero extent is non-negative");
        let encoded = serde_json::to_string(&rect).expect("encode");
        let decoded: LogicalRect = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, rect);
        let bad = r#"{"x":0.0,"y":0.0,"width":-2.0,"height":1.0}"#;
        assert!(serde_json::from_str::<LogicalRect>(bad).is_err());
    }
}
