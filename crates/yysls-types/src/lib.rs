use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Compact 64-bit entity/actor identifier representing the 16-character lowercase hex
/// SHA-256 prefix used across YyslsLogs wire events, ledgers, and upload archives.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ActorId(pub u64);

impl ActorId {
    pub fn from_hex_16(s: &str) -> Option<Self> {
        if s.len() != 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(s, 16).ok().map(Self)
    }

    pub fn to_hex_16(self) -> String {
        format!("{:016x}", self.0)
    }
}

impl fmt::Debug for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActorId({:016x})", self.0)
    }
}

impl fmt::Display for ActorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

impl Serialize for ActorId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex_16())
    }
}

impl<'de> Deserialize<'de> for ActorId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex_16(&s)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid 16-hex ActorId: {s}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BuffNo(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SkillId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CalcpointId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LiupaiId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ElementChannel {
    Physical = 0,
    A = 1,
    B = 2,
    C = 3,
    D = 4,
    E = 5,
}

/// Win32 click-through mechanism tested in Phase 0 over DX12 borderless games.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ClickThroughMode {
    /// Mode A: WS_EX_TRANSPARENT + WM_NCHITTEST -> HTTRANSPARENT (preserves DirectComposition
    /// without touching WS_EX_LAYERED).
    HitTestTransparent = 0,
    /// Mode B: WS_EX_LAYERED | WS_EX_TRANSPARENT (classic Win32 passthrough).
    LayeredTransparent = 1,
}

impl ClickThroughMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::LayeredTransparent,
            _ => Self::HitTestTransparent,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::HitTestTransparent => "模式 A (HitTest)",
            Self::LayeredTransparent => "模式 B (Layered)",
        }
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::HitTestTransparent => Self::LayeredTransparent,
            Self::LayeredTransparent => Self::HitTestTransparent,
        }
    }
}

/// Hot-reloadable overlay appearance settings (`theme.json` beside the executable).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OverlayTheme {
    pub font_family: String,
    pub dps_bg: String,
    pub dps_header: String,
    pub dps_row_height: f32,
    pub school_bar_alpha: f32,
    pub buff_bg: String,
    pub boss_hp_real: String,
    pub boss_hp_fake: String,
}

impl Default for OverlayTheme {
    fn default() -> Self {
        Self {
            font_family: "Microsoft YaHei UI".to_string(),
            dps_bg: "#0d1117cc".to_string(),
            dps_header: "#161b22e6".to_string(),
            dps_row_height: 26.0,
            school_bar_alpha: 0.42,
            buff_bg: "#11151cd8".to_string(),
            boss_hp_real: "#c93b3b".to_string(),
            boss_hp_fake: "#3b82c9".to_string(),
        }
    }
}

impl OverlayTheme {
    pub fn load_from_path(path: &std::path::Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn dps_bg_rgba(&self) -> u32 {
        parse_hex_rgba(&self.dps_bg).unwrap_or(0x0d1117cc)
    }

    pub fn dps_header_rgba(&self) -> u32 {
        parse_hex_rgba(&self.dps_header).unwrap_or(0x161b22e6)
    }

    pub fn buff_bg_rgba(&self) -> u32 {
        parse_hex_rgba(&self.buff_bg).unwrap_or(0x11151cd8)
    }

    pub fn boss_hp_real_rgb(&self) -> u32 {
        parse_hex_rgb(&self.boss_hp_real).unwrap_or(0xc93b3b)
    }

    pub fn boss_hp_fake_rgb(&self) -> u32 {
        parse_hex_rgb(&self.boss_hp_fake).unwrap_or(0x3b82c9)
    }
}

pub fn parse_hex_rgba(s: &str) -> Option<u32> {
    let hex = s.trim().trim_start_matches('#');
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        8 => u32::from_str_radix(hex, 16).ok(),
        6 => u32::from_str_radix(hex, 16).ok().map(|rgb| (rgb << 8) | 0xff),
        _ => None,
    }
}

pub fn parse_hex_rgb(s: &str) -> Option<u32> {
    let hex = s.trim().trim_start_matches('#');
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        6 => u32::from_str_radix(hex, 16).ok(),
        8 => hex.get(..6).and_then(|rgb| u32::from_str_radix(rgb, 16).ok()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_id_hex_roundtrip() {
        let id = ActorId::from_hex_16("0123456789abcdef").unwrap();
        assert_eq!(id.to_hex_16(), "0123456789abcdef");
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"0123456789abcdef\"");
        let back: ActorId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn actor_id_rejects_bad_length() {
        assert!(ActorId::from_hex_16("abcd").is_none());
        assert!(ActorId::from_hex_16("zzzzzzzzzzzzzzzz").is_none());
    }

    #[test]
    fn actor_id_rejects_leading_sign_and_non_hex_16_byte_inputs() {
        for bad in [
            "+123456789abcdef",
            "-123456789abcdef",
            " 123456789abcdef",
            "123456789abcdef ",
            "0123456789abcde+",
            "0123456789abc红",
        ] {
            assert_eq!(ActorId::from_hex_16(bad), None, "from_hex_16({bad:?})");
            let quoted = format!("\"{bad}\"");
            assert!(
                serde_json::from_str::<ActorId>(&quoted).is_err(),
                "Deserialize ActorId({quoted})"
            );
        }
        assert_eq!(
            ActorId::from_hex_16("0123456789ABCDEF"),
            Some(ActorId(0x0123_4567_89ab_cdef))
        );
    }

    #[test]
    fn overlay_theme_parses_hex_colors() {
        let t = OverlayTheme::default();
        assert_eq!(t.dps_bg_rgba(), 0x0d1117cc);
        assert_eq!(t.boss_hp_real_rgb(), 0xc93b3b);
        assert_eq!(parse_hex_rgba("#112233"), Some(0x112233ff));
        assert_eq!(parse_hex_rgb("#112233cc"), Some(0x112233));
    }

    #[test]
    fn hex_parsers_reject_non_ascii_eight_byte_strings_without_panicking() {
        // 8-byte UTF-8 inputs whose byte offset 6 falls mid-character
        for bad in [
            "#ff000红",
            "ff000红",
            "1测试2",
            "#1测试2",
            "红绿",
            "#红绿",
            "+12345",
            "+1234567",
            "#ff0000zz",
        ] {
            assert_eq!(parse_hex_rgb(bad), None, "parse_hex_rgb({bad:?})");
            assert_eq!(parse_hex_rgba(bad), None, "parse_hex_rgba({bad:?})");
        }

        let theme = OverlayTheme {
            boss_hp_real: "#ff000红".to_string(),
            boss_hp_fake: "1测试2".to_string(),
            dps_bg: "#ff000红".to_string(),
            ..OverlayTheme::default()
        };
        assert_eq!(theme.boss_hp_real_rgb(), 0xc93b3b);
        assert_eq!(theme.boss_hp_fake_rgb(), 0x3b82c9);
        assert_eq!(theme.dps_bg_rgba(), 0x0d1117cc);
    }
}
