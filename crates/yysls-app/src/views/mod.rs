pub mod boss_hp_overlay;
pub mod buff_overlay;
pub mod dps_overlay;
pub mod uploader_window;

pub fn rgb_alpha(hex_rgb: u32, alpha: f32) -> gpui::Rgba {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u32;
    gpui::rgba((hex_rgb << 8) | a)
}
