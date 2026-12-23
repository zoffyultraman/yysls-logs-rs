//! Piecewise physical/attribute resistance multiplier and linear defense gain model.
//!
//! Faithful Rust port of `resources/modules/domain/physical-resistance.cjs`.

/// Exact piecewise resistance multiplier `F(s)` matching PC199..232:
/// - `s < 0`:      `1.0 - s / 200.0`
/// - `0 <= s <= 75`: `1.0 - s / 100.0`
/// - `s > 75`:     `25.0 / (s + 25.0)`
#[inline]
pub fn physical_resistance_multiplier(signal: f64) -> Option<f64> {
    if !signal.is_finite() {
        return None;
    }
    let m = if signal < 0.0 {
        1.0 - signal / 200.0
    } else if signal > 75.0 {
        25.0 / (signal + 25.0)
    } else {
        1.0 - signal / 100.0
    };
    m.is_finite().then_some(m)
}

/// Linear W_DEF defense-reduction multiplier (`defenseDamageGainPerPoint = 0.000155`).
#[inline]
pub fn defense_multiplier(
    base_defense: f64,
    all_reduction: f64,
    ext_reduction: f64,
    per_point: f64,
) -> Option<f64> {
    if !base_defense.is_finite() || base_defense <= 0.0 || all_reduction >= 1.0 {
        return None;
    }
    let with_effect = 1.0 + base_defense * all_reduction * per_point;
    let without_ext = 1.0 + base_defense * (all_reduction - ext_reduction) * per_point;
    let ratio = with_effect / without_ext;
    (ratio.is_finite() && ratio > 0.0).then_some(ratio)
}
