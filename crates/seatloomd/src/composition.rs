//! Presentation path requests declared by the daemon's composition mode.
//! Backends tighten these flags to the paths verified for each output.

use seatloom_core::OutputConfig;

/// Default output policy. Direct scanout is preferred whenever the current
/// frame and output satisfy the direct-scanout conditions; otherwise the
/// system redraws the same snapshot through verified full-system composition.
pub const DEFAULT_COMPOSITION_MODE: &str = "direct";

pub fn apply_composition_mode(
    outputs: &mut [OutputConfig],
    mode: &str,
) -> Result<(), &'static str> {
    match mode {
        "direct" => {
            for output in outputs {
                output.direct_scanout = true;
                output.plane_composition = false;
                // A direct attempt known not to have committed must be able to
                // redraw through base composition; the backend probe clears
                // this if the output cannot present an XRGB8888 target.
                output.full_system_composition = true;
            }
        }
        "plane" => {
            for output in outputs {
                output.direct_scanout = false;
                output.plane_composition = true;
                output.full_system_composition = true;
            }
        }
        "full" => {
            for output in outputs {
                output.direct_scanout = false;
                output.plane_composition = false;
                output.full_system_composition = true;
            }
        }
        _ => return Err("composition mode must be direct, plane or full"),
    }
    Ok(())
}
