//! Logical layout geometry shared by every window in one domain.
//!
//! Rectangles are half-open in both axes (`left <= x < right`, `top <= y <
//! bottom`) and may carry negative origins. Window input regions use the same
//! coordinate space, so a hit test never depends on pixel or effect masks.

use serde::{Deserialize, Serialize};

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    pub const fn new(x: i32, y: i32) -> Self {
        Point { x, y }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Size {
    pub width: u32,
    pub height: u32,
}

impl Size {
    pub const fn new(width: u32, height: u32) -> Self {
        Size { width, height }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.width <= 0 || self.height <= 0
    }

    pub fn contains(&self, point: Point) -> bool {
        if self.is_empty() {
            return false;
        }
        let left = self.x as i64;
        let top = self.y as i64;
        let right = left + self.width as i64;
        let bottom = top + self.height as i64;
        let x = point.x as i64;
        let y = point.y as i64;
        x >= left && x < right && y >= top && y < bottom
    }

    pub fn contains_rect(&self, other: Rect) -> bool {
        if other.is_empty() {
            return false;
        }
        let left = self.x as i64;
        let top = self.y as i64;
        let right = left + self.width as i64;
        let bottom = top + self.height as i64;
        let other_right = other.x as i64 + other.width as i64;
        let other_bottom = other.y as i64 + other.height as i64;
        other.x as i64 >= left
            && other.y as i64 >= top
            && other_right <= right
            && other_bottom <= bottom
    }

    pub fn intersection(&self, other: &Rect) -> Option<Rect> {
        let left = self.x.max(other.x) as i64;
        let top = self.y.max(other.y) as i64;
        let right = (self.x as i64 + self.width as i64).min(other.x as i64 + other.width as i64);
        let bottom = (self.y as i64 + self.height as i64).min(other.y as i64 + other.height as i64);
        if right <= left || bottom <= top {
            return None;
        }
        Some(Rect::new(
            left as i32,
            top as i32,
            (right - left) as i32,
            (bottom - top) as i32,
        ))
    }

    pub fn translated(&self, point: Point) -> Rect {
        Rect::new(
            self.x.saturating_add(point.x),
            self.y.saturating_add(point.y),
            self.width,
            self.height,
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    #[default]
    Normal,
    Rotate90,
    Rotate180,
    Rotate270,
    Flipped,
    FlippedRotate90,
    FlippedRotate180,
    FlippedRotate270,
}

impl Transform {
    pub fn apply(&self, width: u32, height: u32) -> Size {
        match self {
            Transform::Normal
            | Transform::Rotate180
            | Transform::Flipped
            | Transform::FlippedRotate180 => Size::new(width, height),
            Transform::Rotate90
            | Transform::Rotate270
            | Transform::FlippedRotate90
            | Transform::FlippedRotate270 => Size::new(height, width),
        }
    }
}

/// Convert a buffer size in pixels to logical layout units.
pub fn logical_size(buffer: Size, scale: u32, transform: Transform) -> Size {
    let scale = scale.max(1);
    let scaled = Size::new(buffer.width.div_ceil(scale), buffer.height.div_ceil(scale));
    transform.apply(scaled.width, scaled.height)
}

/// An additive/subtractive rectangle set as committed by a client.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    adds: Vec<Rect>,
    subtracts: Vec<Rect>,
}

impl Region {
    pub fn new() -> Self {
        Region::default()
    }

    pub fn from_rect(rect: Rect) -> Self {
        let mut region = Region::new();
        region.add(rect);
        region
    }

    pub fn add(&mut self, rect: Rect) {
        if !rect.is_empty() {
            self.adds.push(rect);
        }
    }

    pub fn subtract(&mut self, rect: Rect) {
        if !rect.is_empty() {
            self.subtracts.push(rect);
        }
    }

    pub fn adds(&self) -> &[Rect] {
        &self.adds
    }

    pub fn subtracts(&self) -> &[Rect] {
        &self.subtracts
    }

    pub fn contains(&self, point: Point) -> bool {
        self.adds.iter().any(|rect| rect.contains(point))
            && !self.subtracts.iter().any(|rect| rect.contains(point))
    }

    pub fn is_empty(&self) -> bool {
        self.adds.is_empty()
    }
}

#[cfg(test)]
#[path = "geometry_tests.rs"]
mod tests;
