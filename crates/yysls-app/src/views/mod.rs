pub mod overlay_canvas;
pub mod uploader_window;

use gpui::{Rgba, rgba};

/// Visual palette tailored for 《燕云十六声》 bright martial-arts scenes
/// (玄黑半透 + 淡金 / 青玉 + 琥珀 / 红预警).
#[derive(Debug, Clone, Copy)]
pub struct HudTheme {
    /// `0x0E11168C` (~55% 透明玄黑底)
    pub bg_panel: Rgba,
    /// `0x0A0D12CC` (~80% 深玄黑底：极简胶囊条 / 气竭胶囊 / 配置控制条)
    pub bg_panel_deep: Rgba,
    /// `0xFFFFFF08` (3% 白，隔行微区分)
    pub bg_row_alt: Rgba,
    /// `0xFFFFFF18` (1px 极细半透白边)
    pub border: Rgba,
    /// `0xF5F7FAFF` (主文字 / 技能名)
    pub text_primary: Rgba,
    /// `0xA6B0BFFF` (次要文字 / 百分比 / 原始 DPS)
    pub text_secondary: Rgba,
    /// `0xE8C47CFF` (淡金：总秒伤、rDPS、核心高亮)
    pub accent_gold: Rgba,
    /// `0x52C4B8CC` (青玉：状态点、进度条主色)
    pub accent_jade: Rgba,
    /// `0xF59E0BFF` (琥珀：临近压机制预警)
    pub alert_amber: Rgba,
    /// `0xEF4444FF` (红：Buff 即将断档 <3s)
    pub alert_red: Rgba,
}

impl Default for HudTheme {
    fn default() -> Self {
        Self {
            bg_panel: rgba(0x0E11_168C),
            bg_panel_deep: rgba(0x0A0D_12CC),
            bg_row_alt: rgba(0xFFFF_FF08),
            border: rgba(0xFFFF_FF18),
            text_primary: rgba(0xF5F7_FAFF),
            text_secondary: rgba(0xA6B0_BFFF),
            accent_gold: rgba(0xE8C4_7CFF),
            accent_jade: rgba(0x52C4_B8CC),
            alert_amber: rgba(0xF59E_0BFF),
            alert_red: rgba(0xEF44_44FF),
        }
    }
}

pub fn rgb_alpha(hex_rgb: u32, alpha: f32) -> Rgba {
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u32;
    rgba((hex_rgb << 8) | a)
}
