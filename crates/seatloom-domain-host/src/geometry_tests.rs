use super::*;

#[test]
fn half_open_rect_excludes_far_edges() {
    let rect = Rect::new(-10, -10, 20, 20);
    assert!(rect.contains(Point::new(-10, -10)));
    assert!(rect.contains(Point::new(9, 9)));
    assert!(!rect.contains(Point::new(10, 0)));
    assert!(!rect.contains(Point::new(0, 10)));
    assert!(!rect.contains(Point::new(-11, 0)));
}

#[test]
fn empty_rect_contains_nothing() {
    let rect = Rect::new(0, 0, 0, 10);
    assert!(rect.is_empty());
    assert!(!rect.contains(Point::new(0, 0)));
    assert!(!rect.contains_rect(Rect::new(0, 0, 1, 1)));
}

#[test]
fn rect_intersection_and_containment() {
    let outer = Rect::new(0, 0, 100, 100);
    let inner = Rect::new(10, 10, 20, 20);
    assert!(outer.contains_rect(inner));
    assert_eq!(outer.intersection(&inner), Some(inner));
    assert_eq!(
        outer.intersection(&Rect::new(90, 90, 20, 20)),
        Some(Rect::new(90, 90, 10, 10))
    );
    assert_eq!(outer.intersection(&Rect::new(100, 0, 10, 10)), None);
    assert_eq!(
        inner.translated(Point::new(-20, 5)),
        Rect::new(-10, 15, 20, 20)
    );
}

#[test]
fn region_subtraction_stays_outside_hit_test() {
    let mut region = Region::new();
    region.add(Rect::new(0, 0, 100, 100));
    region.subtract(Rect::new(10, 10, 20, 20));
    assert!(region.contains(Point::new(5, 5)));
    assert!(!region.contains(Point::new(15, 15)));
    assert_eq!(region.adds().len(), 1);
    assert_eq!(region.subtracts().len(), 1);
    assert!(Region::from_rect(Rect::new(0, 0, 0, 0)).is_empty());
}

#[test]
fn buffer_scale_and_transform_produce_logical_size() {
    assert_eq!(
        logical_size(Size::new(100, 50), 2, Transform::Rotate90),
        Size::new(25, 50)
    );
    assert_eq!(
        logical_size(Size::new(100, 50), 0, Transform::Flipped),
        Size::new(100, 50)
    );
    assert_eq!(Transform::Rotate180.apply(3, 4), Size::new(3, 4));
}
