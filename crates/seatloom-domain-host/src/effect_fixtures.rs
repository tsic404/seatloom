//! Synthetic fixtures and reference interpretation for package vectors.
//!
//! The fixture set, probe names and probe coordinates are fixed by the effect
//! package verification contract; packages can only choose a fixture and list
//! expectations for its fixed probes. Author-provided vector results are
//! therefore checked against this independent pixel model instead of being
//! trusted as self-description.

use std::collections::BTreeMap;

use crate::effect_package::{ArgValue, Expectation, FixtureKind, NodeKind, ParamValue, PlanNode};

const SCALE: f64 = 1.0;
const TARGET_START: i32 = 16;
const TARGET_END: i32 = 48;
const OUTPUT_SIZE: i32 = 64;
const BLOCK_X: (i32, i32) = (28, 44);
const BLOCK_Y: (i32, i32) = (20, 44);
const TOLERANCE: f64 = 1.0 / 255.0 + 1e-6;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Uniform,
    Contrast,
}

type Pixel = [f64; 4];

const WHITE: Pixel = [1.0, 1.0, 1.0, 1.0];
const BLACK: Pixel = [0.0, 0.0, 0.0, 1.0];
const GREY: Pixel = [0.5, 0.5, 0.5, 1.0];
const TRANSPARENT: Pixel = [0.0, 0.0, 0.0, 0.0];

pub(crate) fn check_vector(
    fixture: FixtureKind,
    nodes: &[PlanNode],
    params: &BTreeMap<String, ParamValue>,
    checks: &[(String, Expectation)],
) -> Result<(), String> {
    for (probe, expect) in checks {
        let coords = probe_coords(fixture, probe)?;
        let context = probe_context(fixture, probe);
        if coords.len() > 1 && matches!(expect, Expectation::Rgba(_)) {
            return Err(format!(
                "probe `{probe}` is a probe group and cannot expect one RGBA value"
            ));
        }
        let mut deltas = Vec::new();
        for (x, y) in &coords {
            let baseline = baseline_pixel(fixture, context, *x, *y);
            let post = evaluate_pixel(fixture, context, nodes, params, *x, *y, baseline);
            deltas.push((baseline, post));
        }
        match expect {
            Expectation::Rgba(expected) => {
                let (_, post) = deltas[0];
                if !pixel_close(post, *expected) {
                    return Err(format!(
                        "probe `{probe}` expected {expected:?} but produced {post:?}"
                    ));
                }
            }
            Expectation::Unchanged => {
                if !deltas.iter().all(|(base, post)| pixel_close(*base, *post)) {
                    return Err(format!("probe `{probe}` changed but expected unchanged"));
                }
            }
            Expectation::Changed => {
                if !deltas.iter().any(|(base, post)| !pixel_close(*base, *post)) {
                    return Err(format!("probe `{probe}` did not change"));
                }
            }
            Expectation::Darkened => {
                let meets = |(base, post): &(Pixel, Pixel)| {
                    let not_lighter = post[0] <= base[0] + TOLERANCE
                        && post[1] <= base[1] + TOLERANCE
                        && post[2] <= base[2] + TOLERANCE;
                    let strictly_darker = base[0] - post[0] > TOLERANCE
                        || base[1] - post[1] > TOLERANCE
                        || base[2] - post[2] > TOLERANCE;
                    not_lighter && strictly_darker
                };
                if coords.len() > 1 {
                    if !deltas.iter().any(meets) {
                        return Err(format!("probe `{probe}` was not darkened"));
                    }
                } else if !deltas.iter().all(meets) {
                    return Err(format!("probe `{probe}` was not darkened"));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn fixture_probes(fixture: FixtureKind) -> &'static [&'static str] {
    match fixture {
        FixtureKind::FocusOnV1 | FixtureKind::FocusOffV1 => &["rim", "center"],
        FixtureKind::ShapeV1 => &["corner", "center", "outside", "far"],
        FixtureKind::BlurV1 => &["center", "edge", "far"],
    }
}

fn probe_coords(fixture: FixtureKind, probe: &str) -> Result<Vec<(i32, i32)>, String> {
    let coords = match (fixture, probe) {
        (FixtureKind::FocusOnV1 | FixtureKind::FocusOffV1, "rim") => vec![(16, 32)],
        (FixtureKind::FocusOnV1 | FixtureKind::FocusOffV1, "center") => vec![(32, 32)],
        (FixtureKind::ShapeV1, "corner") => vec![(16, 16)],
        (FixtureKind::ShapeV1, "center") => vec![(32, 32)],
        (FixtureKind::ShapeV1, "outside") => vec![(32, 49)],
        (FixtureKind::ShapeV1, "far") => vec![(1, 1)],
        (FixtureKind::BlurV1, "center") => vec![(32, 32)],
        (FixtureKind::BlurV1, "far") => vec![(1, 1)],
        (FixtureKind::BlurV1, "edge") => vec![(27, 32), (44, 32), (32, 19), (32, 44)],
        _ => return Err(format!("unknown probe `{probe}` for the selected fixture")),
    };
    Ok(coords)
}

fn probe_context(fixture: FixtureKind, probe: &str) -> Context {
    match (fixture, probe) {
        (FixtureKind::BlurV1, "center") => Context::Uniform,
        (FixtureKind::BlurV1, _) => Context::Contrast,
        _ => Context::Uniform,
    }
}

fn in_target(x: i32, y: i32) -> bool {
    (TARGET_START..TARGET_END).contains(&x) && (TARGET_START..TARGET_END).contains(&y)
}

fn context_pixel(context: Context, x: i32, y: i32) -> Pixel {
    match context {
        Context::Uniform => GREY,
        Context::Contrast => {
            if (BLOCK_X.0..BLOCK_X.1).contains(&x) && (BLOCK_Y.0..BLOCK_Y.1).contains(&y) {
                WHITE
            } else {
                BLACK
            }
        }
    }
}

fn baseline_pixel(fixture: FixtureKind, context: Context, x: i32, y: i32) -> Pixel {
    match fixture {
        FixtureKind::BlurV1 => context_pixel(context, x, y),
        FixtureKind::FocusOnV1 | FixtureKind::FocusOffV1 | FixtureKind::ShapeV1 => {
            if in_target(x, y) {
                BLACK
            } else {
                WHITE
            }
        }
    }
}

fn is_focused(fixture: FixtureKind) -> bool {
    matches!(fixture, FixtureKind::FocusOnV1)
}

fn evaluate_pixel(
    fixture: FixtureKind,
    context: Context,
    nodes: &[PlanNode],
    params: &BTreeMap<String, ParamValue>,
    x: i32,
    y: i32,
    baseline: Pixel,
) -> Pixel {
    let mut pixel = baseline;
    for node in nodes {
        let args = resolve_args(node, params);
        match node.node {
            NodeKind::FocusOutline => {
                if !is_focused(fixture) || !in_target(x, y) {
                    continue;
                }
                let width = number(&args, "width_dp") * SCALE;
                if width <= 0.0 {
                    continue;
                }
                let left = x as f64 + 0.5 - TARGET_START as f64;
                let right = TARGET_END as f64 - (x as f64 + 0.5);
                let top = y as f64 + 0.5 - TARGET_START as f64;
                let bottom = TARGET_END as f64 - (y as f64 + 0.5);
                let distance = left.min(right).min(top).min(bottom);
                if distance < width {
                    let color = rgba(&args, "color_rgba");
                    pixel = source_over(color, pixel);
                }
            }
            NodeKind::RoundClip => {
                if !in_target(x, y) {
                    continue;
                }
                let radius = number(&args, "radius_dp") * SCALE;
                if rounded_rect_contains(x as f64 + 0.5, y as f64 + 0.5, radius) {
                    pixel = BLACK;
                } else {
                    pixel = WHITE;
                }
            }
            NodeKind::Shadow => {
                if in_target(x, y) {
                    continue;
                }
                let blur = number(&args, "blur_radius_dp") * SCALE;
                let offset_x = number(&args, "offset_x_dp") * SCALE;
                let offset_y = number(&args, "offset_y_dp") * SCALE;
                let spread = number(&args, "spread_dp") * SCALE;
                let coverage = shadow_coverage(
                    x as f64 + 0.5,
                    y as f64 + 0.5,
                    blur,
                    offset_x,
                    offset_y,
                    spread,
                );
                if coverage <= 0.0 {
                    continue;
                }
                let color = rgba(&args, "color_rgba");
                let scaled = [
                    color[0] * coverage,
                    color[1] * coverage,
                    color[2] * coverage,
                    color[3] * coverage,
                ];
                pixel = source_over(scaled, pixel);
            }
            NodeKind::BackdropBlur => {
                if !in_target(x, y) {
                    continue;
                }
                let radius = number(&args, "radius_dp") * SCALE;
                let intensity = number(&args, "intensity");
                if radius <= 0.0 || intensity <= 0.0 {
                    continue;
                }
                let filtered = box_filter(context, x, y, radius);
                let mix = |a: f64, b: f64| a + (b - a) * intensity;
                pixel = [
                    mix(pixel[0], filtered[0]),
                    mix(pixel[1], filtered[1]),
                    mix(pixel[2], filtered[2]),
                    mix(pixel[3], filtered[3]),
                ];
            }
        }
    }
    pixel
}

fn resolve_args(
    node: &PlanNode,
    params: &BTreeMap<String, ParamValue>,
) -> BTreeMap<String, ParamValue> {
    let mut resolved = BTreeMap::new();
    for (name, value) in &node.args {
        let value = match value {
            ArgValue::Literal(value) => value.clone(),
            ArgValue::Param(param) => params
                .get(param)
                .cloned()
                .unwrap_or(ParamValue::Number(f64::NAN)),
        };
        resolved.insert(name.clone(), value);
    }
    resolved
}

fn number(args: &BTreeMap<String, ParamValue>, name: &str) -> f64 {
    match args.get(name) {
        Some(ParamValue::Number(value)) => *value,
        _ => 0.0,
    }
}

fn rgba(args: &BTreeMap<String, ParamValue>, name: &str) -> Pixel {
    match args.get(name) {
        Some(ParamValue::Rgba(value)) => *value,
        _ => TRANSPARENT,
    }
}

fn source_over(src: Pixel, dst: Pixel) -> Pixel {
    let alpha = src[3];
    let inv = 1.0 - alpha;
    [
        src[0] + dst[0] * inv,
        src[1] + dst[1] * inv,
        src[2] + dst[2] * inv,
        alpha + dst[3] * inv,
    ]
}

fn rounded_rect_contains(px: f64, py: f64, radius: f64) -> bool {
    let start = TARGET_START as f64;
    let end = TARGET_END as f64;
    if !(start..end).contains(&px) || !(start..end).contains(&py) {
        return false;
    }
    let inner_min = start + radius;
    let inner_max = end - radius;
    let cx = px.clamp(inner_min, inner_max);
    let cy = py.clamp(inner_min, inner_max);
    let dx = px - cx;
    let dy = py - cy;
    dx * dx + dy * dy <= radius * radius + 1e-9
}

fn shadow_coverage(px: f64, py: f64, blur: f64, offset_x: f64, offset_y: f64, spread: f64) -> f64 {
    let x0 = TARGET_START as f64 + offset_x - spread;
    let x1 = TARGET_END as f64 + offset_x + spread;
    let y0 = TARGET_START as f64 + offset_y - spread;
    let y1 = TARGET_END as f64 + offset_y + spread;
    let inside = |x: f64, y: f64| x >= x0 && x < x1 && y >= y0 && y < y1;
    if blur <= 0.0 {
        return if inside(px, py) { 1.0 } else { 0.0 };
    }
    let radius = blur.ceil() as i32;
    let base_x = px.floor() as i32;
    let base_y = py.floor() as i32;
    let mut total = 0.0;
    let mut count = 0.0;
    for sy in (base_y - radius)..=(base_y + radius) {
        for sx in (base_x - radius)..=(base_x + radius) {
            count += 1.0;
            if inside(sx as f64 + 0.5, sy as f64 + 0.5) {
                total += 1.0;
            }
        }
    }
    total / count
}

fn box_filter(context: Context, x: i32, y: i32, radius: f64) -> Pixel {
    let span = radius.ceil() as i32;
    let mut sum = [0.0; 4];
    let mut count = 0.0;
    for sy in (y - span)..=(y + span) {
        for sx in (x - span)..=(x + span) {
            // Samples beyond the output clamp to the nearest visible edge of
            // the same output rather than leaking into an adjacent output.
            let sx = sx.clamp(0, OUTPUT_SIZE - 1);
            let sy = sy.clamp(0, OUTPUT_SIZE - 1);
            let sample = context_pixel(context, sx, sy);
            for channel in 0..4 {
                sum[channel] += sample[channel];
            }
            count += 1.0;
        }
    }
    [
        sum[0] / count,
        sum[1] / count,
        sum[2] / count,
        sum[3] / count,
    ]
}

fn pixel_close(a: Pixel, b: Pixel) -> bool {
    (0..4).all(|channel| (a[channel] - b[channel]).abs() <= TOLERANCE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect_package::parse_package;

    fn local_sample() -> Vec<u8> {
        include_bytes!("../tests/fixtures/focus-outline-sample.json").to_vec()
    }

    #[test]
    fn sample_vector_matches_the_reference_interpretation() {
        let package = parse_package(&local_sample()).unwrap();
        let vector = &package.vectors[0];
        let nodes = package.variant_nodes(vector.variant).unwrap();
        let merged = package.merged_params(&vector.params);
        check_vector(vector.fixture, nodes, &merged, &vector.checks).unwrap();
    }

    #[test]
    fn blur_edge_group_requires_at_least_one_adjacent_change() {
        let nodes = vec![PlanNode {
            node: NodeKind::BackdropBlur,
            args: BTreeMap::from([
                (
                    "radius_dp".to_string(),
                    ArgValue::Literal(ParamValue::Number(4.0)),
                ),
                (
                    "intensity".to_string(),
                    ArgValue::Literal(ParamValue::Number(1.0)),
                ),
            ]),
        }];
        let params = BTreeMap::new();
        check_vector(
            FixtureKind::BlurV1,
            &nodes,
            &params,
            &[("edge".to_string(), Expectation::Changed)],
        )
        .unwrap();
        let error = check_vector(
            FixtureKind::BlurV1,
            &nodes,
            &params,
            &[("edge".to_string(), Expectation::Unchanged)],
        )
        .unwrap_err();
        assert!(error.contains("changed but expected unchanged"));
    }
}
