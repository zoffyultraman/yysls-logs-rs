//! Unified Full-Screen Transparent Overlay Canvas (`OverlayCanvasView`).
//!
//! Renders all 3 independent widgets (DPS/rDPS, Buff Monitor, Boss HP/Qi) inside a single
//! full-screen transparent frameless GPUI window with:
//! - Combat mode (`locked = true`): 100% mouse click-through, zero frames/toolbars/buttons,
//!   auto-collapsing DPS capsule when idle, auto-hiding empty Buff & Boss HP panels.
//! - Config mode (`locked = false`): smooth pure-GPUI drag & width resize for every widget
//!   (zero Win32 WndProc re-entrancy!), independent per-widget UI scaling (`75% ~ 200%`),
//!   resolution-independent percentage coordinates persisted to `%APPDATA%\YyslsLogs\overlay-layout.json`,
//!   and Chinese IME Buff search.
//! - Palette: 玄黑半透 (`0x0E11168C`) + 淡金 (`0xE8C47CFF`) + 青玉 (`0x52C4B8CC`) + tabular monospace numbers.

use crate::live_engine::{
    ActiveBuffCard, ArchivedFightSnapshot, BossHpMarker, BossHpUiSnapshot, BuffUiSnapshot,
    DpsCombatantRow, DpsUiSnapshot, MonitorTargetItem, SecondaryBarKind, SecondaryHpBar,
};
use crate::tray_hotkeys::{AppCommand, WidgetKind};
use crate::updater::{CURRENT_VERSION, UpdateUiState};
use crate::views::{HudTheme, rgb_alpha};
use crate::win32_overlay::{CombatHotZone, LogicalRect, SharedCombatHotZone};
use async_channel::Sender;
use gpui::prelude::*;
use gpui::{
    Context, Entity, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Window, div, px,
    rgb, rgba,
};
use gpui_component::input::{Input, InputEvent, InputState};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use yysls_config::MonitorBuffCatalog;
use yysls_storage::session_store::atomic_write_json;
use yysls_types::OverlayTheme;

const MONO_FONT: &str = "Consolas";
const MIN_SCALE: f32 = 0.75;
const MAX_SCALE: f32 = 2.00;
const SCALE_STEP: f32 = 0.10;
const MARKER_HIT_RADIUS_PX: f32 = 12.0;

/// Native game Boss HP bar height (red HP bar ONLY, excluding the cyan Qi bar below it).
/// Measured 1:1 on 4K (3840x2160): game red HP bar = 20px physical (0.0093 * screen_h).
/// Because screen_h is DPI-scaled logical height, 0.0093 * screen_h matches the game's
/// physical red HP bar height identically across 100% / 125% / 150% Windows DPI scaling.
pub fn boss_hp_base_track_height(screen_h: f32) -> f32 {
    (screen_h * 0.0093).clamp(13.5, 28.0)
}

/// Fixed top zone height above the Boss HP track (holds marker % badges & Qi/exhaustion pill).
/// Kept strictly identical between Config Mode and Combat Mode so toggling Alt+L shifts
/// the HP track by 0.0 pixels.
pub fn boss_hp_top_zone_height(track_h: f32) -> f32 {
    (track_h * 1.35).clamp(20.0, 28.0)
}

/// Native game Boss HP bar width (red HP bar ONLY).
/// Measured 1:1 on 4K (3840x2160): game red HP bar = 1366px physical (0.356 * screen_w),
/// capped by 0.633 * screen_h so ultrawide monitors still match the game's 16:9 HUD width.
pub fn boss_hp_default_width(screen_w: f32, screen_h: f32) -> f32 {
    (screen_w * 0.356).min(screen_h * 0.633).max(300.0)
}

#[derive(Debug, Clone, PartialEq)]
pub enum MarkerRightClickAction {
    Add(f32),
    Remove(String),
}

pub fn marker_rel_x(percent: f32, split: bool, is_real: bool) -> f32 {
    if split {
        if is_real {
            0.5 - percent / 200.0
        } else {
            0.5 + percent / 200.0
        }
    } else {
        percent / 100.0
    }
}

pub fn percent_from_track_x(
    click_x: f32,
    track_left: f32,
    track_w: f32,
    split: bool,
    drag_side: Option<bool>,
) -> f32 {
    if track_w <= 1.0 {
        return 50.0;
    }
    let rel = ((click_x - track_left) / track_w).clamp(0.0, 1.0);
    let raw = match (split, drag_side) {
        (false, _) => rel * 100.0,
        (true, Some(true)) => (1.0 - 2.0 * rel) * 100.0,
        (true, Some(false)) => (2.0 * rel - 1.0) * 100.0,
        (true, None) => (2.0 * rel - 1.0).abs() * 100.0,
    };
    (raw.clamp(0.1, 99.9) * 10.0).round() / 10.0
}

/// Resolve a right-click directly on the Boss HP track:
/// - If an existing marker lies within `MARKER_HIT_RADIUS_PX` of `click_x`, remove the nearest one.
/// - Otherwise add a new marker right at `click_x`.
pub fn resolve_boss_marker_right_click(
    click_x: f32,
    track_left: f32,
    track_w: f32,
    split: bool,
    markers: &[BossHpMarker],
) -> Option<MarkerRightClickAction> {
    if track_w <= 1.0 {
        return None;
    }
    let mut nearest: Option<(f32, &str)> = None;
    for m in markers {
        let dist = if split {
            let xr = track_left + marker_rel_x(m.percent, true, true) * track_w;
            let xf = track_left + marker_rel_x(m.percent, true, false) * track_w;
            (click_x - xr).abs().min((click_x - xf).abs())
        } else {
            let xm = track_left + marker_rel_x(m.percent, false, true) * track_w;
            (click_x - xm).abs()
        };
        if dist <= MARKER_HIT_RADIUS_PX && nearest.is_none_or(|(best, _)| dist < best) {
            nearest = Some((dist, m.id.as_str()));
        }
    }
    if let Some((_, id)) = nearest {
        return Some(MarkerRightClickAction::Remove(id.to_string()));
    }
    let pct = percent_from_track_x(click_x, track_left, track_w, split, None);
    Some(MarkerRightClickAction::Add(pct))
}

/// Place the Qi/exhaustion pill as close to the horizontal center as possible
/// without overlapping existing marker `%` badges in the top zone.
pub fn place_qi_pill_left(w_px: f32, pill_w: f32, obstacles: &[(f32, f32)]) -> f32 {
    let half = (pill_w * 0.5).min(w_px * 0.5);
    let center = w_px * 0.5;
    let mut sorted: Vec<(f32, f32)> = obstacles.to_vec();
    sorted.sort_by(|a, b| a.0.total_cmp(&b.0));

    let mut left = 2.0_f32;
    let mut best_center = center;
    let mut best_dist = f32::INFINITY;
    let mut widest_gap = -1.0_f32;

    for (ob_l, ob_r) in sorted
        .into_iter()
        .chain(std::iter::once((w_px - 2.0, w_px)))
    {
        let right = ob_l - 3.0;
        let gap = right - left;
        if gap >= pill_w {
            let x = center.clamp(left + half, right - half);
            let dist = (center - x).abs();
            if dist < best_dist {
                best_dist = dist;
                best_center = x;
            }
        } else if best_dist.is_infinite() && gap > widest_gap {
            widest_gap = gap;
            best_center = ((left + right) * 0.5).clamp(half, (w_px - half).max(half));
        }
        left = left.max(ob_r + 3.0);
    }
    (best_center - half).clamp(0.0, (w_px - pill_w).max(0.0))
}

fn format_marker_pct(pct: f32) -> String {
    if (pct - pct.round()).abs() < 0.05 {
        format!("{}%", pct.round() as i32)
    } else {
        format!("{pct:.1}%")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FightMenuItem {
    /// `None` = live / latest fight; `Some(i)` = `history[i]`.
    pub selection: Option<usize>,
    pub badge: String,
    pub title: String,
    pub duration: String,
    pub is_active: bool,
}

/// Build a clean, deduplicated newest-first fight list for the DPS header switcher dropdown.
pub fn build_fight_menu_items(
    current: Option<&ArchivedFightSnapshot>,
    history: &[ArchivedFightSnapshot],
    selected_history_idx: Option<usize>,
) -> Vec<FightMenuItem> {
    let mut items = Vec::new();
    let cur_id = current.map(|c| c.id.as_str());
    let last_hist_idx = history.len().checked_sub(1);
    let cur_matches_last_hist = current
        .zip(last_hist_idx.and_then(|i| history.get(i)))
        .is_some_and(|(c, h)| c.id == h.id);

    if let Some(cur) = current {
        let is_active = selected_history_idx.is_none()
            || (cur_matches_last_hist && selected_history_idx == last_hist_idx);
        items.push(FightMenuItem {
            selection: None,
            badge: if cur_matches_last_hist {
                "最新".to_string()
            } else {
                "当前".to_string()
            },
            title: cur.title.clone(),
            duration: cur
                .duration_secs
                .map(format_duration)
                .unwrap_or_else(|| "时长待结算".to_string()),
            is_active,
        });
    }

    for (idx, f) in history.iter().enumerate().rev() {
        if cur_id == Some(f.id.as_str()) {
            continue;
        }
        let is_latest_fallback = current.is_none() && last_hist_idx == Some(idx);
        let is_active =
            selected_history_idx == Some(idx) || (is_latest_fallback && selected_history_idx.is_none());
        items.push(FightMenuItem {
            selection: if is_latest_fallback { None } else { Some(idx) },
            badge: if is_latest_fallback {
                "最新".to_string()
            } else {
                format!("#{}", idx + 1)
            },
            title: f.title.clone(),
            duration: f
                .duration_secs
                .map(format_duration)
                .unwrap_or_else(|| "时长待结算".to_string()),
            is_active,
        });
    }
    items
}

/// Right-click quick-cycle helper: advances to the next fight in the menu (wrapping to newest).
pub fn next_cycled_fight_selection(items: &[FightMenuItem]) -> Option<usize> {
    if items.len() <= 1 {
        return items.first().and_then(|it| it.selection);
    }
    let cur_pos = items.iter().position(|it| it.is_active).unwrap_or(0);
    let next_pos = (cur_pos + 1) % items.len();
    items[next_pos].selection
}

/// Compute a comfortable initial UI scale based on GPUI logical screen width:
/// - `<= 1960` (1080p @ 100%): `1.00` (100%)
/// - `2560` (2K @ 100% or 4K @ 150%): `1.20` (120%)
/// - `3072` (4K @ 125%): `1.30` (130%)
/// - `3840` (4K @ 100%): `1.50` (150%)
pub fn auto_scale_for_screen(screen_w: f32) -> f32 {
    let raw = if screen_w <= 1960.0 {
        1.0
    } else {
        (screen_w / 1920.0).powf(0.58).clamp(1.0, 1.60)
    };
    (raw * 20.0).round() / 20.0
}

fn snap_scale(s: f32) -> f32 {
    let clamped = s.clamp(MIN_SCALE, MAX_SCALE);
    (clamped * 20.0).round() / 20.0
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct WidgetLayout {
    #[serde(rename = "xPct")]
    pub x_pct: f32,
    #[serde(rename = "yPct")]
    pub y_pct: f32,
    #[serde(rename = "wPct")]
    pub w_pct: f32,
    pub scale: f32,
}

impl WidgetLayout {
    pub fn x_px(&self, screen_w: f32) -> f32 {
        self.x_pct * screen_w
    }

    pub fn y_px(&self, screen_h: f32) -> f32 {
        self.y_pct * screen_h
    }

    pub fn w_px(&self, screen_w: f32) -> f32 {
        self.w_pct * screen_w
    }

    pub fn adjust_scale(&mut self, delta: f32, screen_w: f32, min_base_w: f32, max_base_w: f32) {
        let old = self.scale.clamp(MIN_SCALE, MAX_SCALE);
        let next = snap_scale(old + delta);
        if (next - old).abs() < 0.001 {
            return;
        }
        let ratio = next / old;
        let sw = screen_w.max(800.0);
        let next_w_px = (self.w_px(sw) * ratio)
            .clamp((min_base_w * next).min(sw * 0.92), (max_base_w * next).min(sw * 0.95));
        self.scale = next;
        self.w_pct = next_w_px / sw;
    }
}

/// Legacy schemaVersion 1 pixel layout for automatic migration to percentage schemaVersion 2.
#[derive(Debug, Clone, Copy, Deserialize)]
struct LegacyWidgetRectV1 {
    x: f32,
    y: f32,
    w: f32,
}

#[derive(Debug, Clone, Deserialize)]
struct LegacyOverlayLayoutV1 {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    dps: LegacyWidgetRectV1,
    buff: LegacyWidgetRectV1,
    #[serde(rename = "bossHp")]
    boss_hp: LegacyWidgetRectV1,
    #[serde(rename = "showDps", default = "default_true")]
    show_dps: bool,
    #[serde(rename = "showBuff", default = "default_true")]
    show_buff: bool,
    #[serde(rename = "showBossHp", default = "default_true")]
    show_boss_hp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverlayLayout {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub dps: WidgetLayout,
    pub buff: WidgetLayout,
    #[serde(rename = "bossHp")]
    pub boss_hp: WidgetLayout,
    #[serde(rename = "showDps", default = "default_true")]
    pub show_dps: bool,
    #[serde(rename = "showBuff", default = "default_true")]
    pub show_buff: bool,
    #[serde(rename = "showBossHp", default = "default_true")]
    pub show_boss_hp: bool,
}

fn default_true() -> bool {
    true
}

impl OverlayLayout {
    /// Safe default percentage layout avoiding game's top-left training UI, bottom-left chat box,
    /// and bottom-right skill bar, with automatic 1080p/2K/4K initial UI scale for DPS/Buff
    /// and 1:1 native game red-HP-bar geometry for Boss HP.
    pub fn default_for_screen(screen_w: f32, screen_h: f32) -> Self {
        let sw = screen_w.max(1280.0);
        let sh = screen_h.max(720.0);
        let s = auto_scale_for_screen(sw);

        let dps_w_pct = (496.0 * s / sw).clamp(0.20, 0.45);
        let buff_w_pct = (308.0 * s / sw).clamp(0.14, 0.32);

        let boss_track_w = boss_hp_default_width(sw, sh);
        let boss_w_pct = (boss_track_w / sw).clamp(0.20, 0.75);
        let boss_track_h = boss_hp_base_track_height(sh);
        let boss_top_offset = boss_hp_top_zone_height(boss_track_h) + 3.0;
        let boss_y_pct = (0.0472 - boss_top_offset / sh).clamp(0.005, 0.20);

        Self {
            schema_version: 3,
            dps: WidgetLayout {
                x_pct: 0.015,
                y_pct: 0.20,
                w_pct: dps_w_pct,
                scale: s,
            },
            buff: WidgetLayout {
                x_pct: (1.0 - buff_w_pct - 0.015).max(0.55),
                y_pct: 0.20,
                w_pct: buff_w_pct,
                scale: s,
            },
            boss_hp: WidgetLayout {
                x_pct: ((1.0 - boss_w_pct) * 0.5).max(0.02),
                y_pct: boss_y_pct,
                w_pct: boss_w_pct,
                scale: 1.0,
            },
            show_dps: true,
            show_buff: true,
            show_boss_hp: true,
        }
    }

    pub fn load_or_default(data_dir: &Path, screen_w: f32, screen_h: f32) -> (Self, bool) {
        let path = data_dir.join("overlay-layout.json");
        if let Ok(raw) = fs::read(&path) {
            if let Ok(mut parsed) = serde_json::from_slice::<OverlayLayout>(&raw) {
                if parsed.schema_version == 3 {
                    parsed.clamp(screen_w, screen_h);
                    return (parsed, true);
                }
                if parsed.schema_version == 2 {
                    // Seamless v2 -> v3 migration:
                    // Keep DPS & Buff positions/scales intact, strip v1.0.0's inner 14*s side grips
                    // from boss_hp so the red track stays pixel-aligned horizontally, and reset
                    // boss_hp.scale to 1.0 so track height immediately matches the game's red HP bar 1:1.
                    let sw = screen_w.max(800.0);
                    let old_s = parsed.boss_hp.scale.clamp(MIN_SCALE, MAX_SCALE);
                    let old_x = parsed.boss_hp.x_px(sw);
                    let old_w = parsed.boss_hp.w_px(sw);
                    let inner_w = (old_w - 28.0 * old_s).max(260.0);
                    let inner_x = old_x + 14.0 * old_s;
                    parsed.boss_hp.x_pct = inner_x / sw;
                    parsed.boss_hp.w_pct = inner_w / sw;
                    parsed.boss_hp.scale = 1.0;
                    parsed.schema_version = 3;
                    parsed.clamp(screen_w, screen_h);
                    parsed.save(data_dir);
                    return (parsed, true);
                }
            }
            if let Ok(v1) = serde_json::from_slice::<LegacyOverlayLayoutV1>(&raw) {
                if v1.schema_version == 1 {
                    let sw = screen_w.max(800.0);
                    let sh = screen_h.max(600.0);
                    let s = auto_scale_for_screen(sw);
                    let boss_w = boss_hp_default_width(sw, sh);
                    let mut migrated = Self {
                        schema_version: 3,
                        dps: WidgetLayout {
                            x_pct: v1.dps.x / sw,
                            y_pct: v1.dps.y / sh,
                            w_pct: (v1.dps.w * s).max(460.0 * s) / sw,
                            scale: s,
                        },
                        buff: WidgetLayout {
                            x_pct: v1.buff.x / sw,
                            y_pct: v1.buff.y / sh,
                            w_pct: (v1.buff.w * s).max(296.0 * s) / sw,
                            scale: s,
                        },
                        boss_hp: WidgetLayout {
                            x_pct: ((sw - boss_w) * 0.5) / sw,
                            y_pct: v1.boss_hp.y / sh,
                            w_pct: boss_w / sw,
                            scale: 1.0,
                        },
                        show_dps: v1.show_dps,
                        show_buff: v1.show_buff,
                        show_boss_hp: v1.show_boss_hp,
                    };
                    migrated.clamp(screen_w, screen_h);
                    migrated.save(data_dir);
                    return (migrated, true);
                }
            }
        }
        (Self::default_for_screen(screen_w, screen_h), false)
    }

    pub fn save(&self, data_dir: &Path) {
        let _ = atomic_write_json(&data_dir.join("overlay-layout.json"), self);
    }

    pub fn clamp(&mut self, screen_w: f32, screen_h: f32) {
        let sw = screen_w.max(800.0);
        let sh = screen_h.max(600.0);

        let clamp_widget = |w: &mut WidgetLayout, min_base_w: f32, max_base_w: f32| {
            w.scale = snap_scale(if w.scale.is_finite() { w.scale } else { 1.0 });
            let min_w_pct = ((min_base_w * w.scale) / sw).clamp(0.10, 0.90);
            let max_w_pct = ((max_base_w * w.scale) / sw).clamp(min_w_pct, 0.96);
            w.w_pct = if w.w_pct.is_finite() {
                w.w_pct.clamp(min_w_pct, max_w_pct)
            } else {
                min_w_pct
            };
            let max_x_pct = (1.0 - 100.0 / sw).clamp(0.05, 0.95);
            let max_y_pct = (1.0 - 50.0 / sh).clamp(0.05, 0.95);
            w.x_pct = if w.x_pct.is_finite() {
                w.x_pct.clamp(0.0, max_x_pct)
            } else {
                0.02
            };
            w.y_pct = if w.y_pct.is_finite() {
                w.y_pct.clamp(0.0, max_y_pct)
            } else {
                0.10
            };
        };

        clamp_widget(&mut self.dps, 380.0, 920.0);
        clamp_widget(&mut self.buff, 230.0, 620.0);

        // Boss HP width tracks native screen proportion (not tied to height scale),
        // so allow spanning cleanly up to 92% of any 1080p/2K/4K/5K screen.
        self.boss_hp.scale = snap_scale(if self.boss_hp.scale.is_finite() {
            self.boss_hp.scale
        } else {
            1.0
        });
        let boss_min_w_pct = (260.0 / sw).clamp(0.10, 0.90);
        self.boss_hp.w_pct = if self.boss_hp.w_pct.is_finite() {
            self.boss_hp.w_pct.clamp(boss_min_w_pct, 0.92)
        } else {
            (boss_hp_default_width(sw, sh) / sw).clamp(boss_min_w_pct, 0.92)
        };
        let max_x_pct = (1.0 - 100.0 / sw).clamp(0.05, 0.95);
        let max_y_pct = (1.0 - 40.0 / sh).clamp(0.05, 0.95);
        self.boss_hp.x_pct = if self.boss_hp.x_pct.is_finite() {
            self.boss_hp.x_pct.clamp(0.0, max_x_pct)
        } else {
            ((1.0 - self.boss_hp.w_pct) * 0.5).max(0.02)
        };
        self.boss_hp.y_pct = if self.boss_hp.y_pct.is_finite() {
            self.boss_hp.y_pct.clamp(0.0, max_y_pct)
        } else {
            0.03
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DpsTab {
    Damage,
    Qi,
}

const BUFF_QUICK_GROUPS: [(&str, &str, &str); 5] = [
    ("group:shuogu", "self", "烁鼓"),
    ("group:lin", "self", "增伤·霖"),
    ("group:xueji", "self", "血祭"),
    ("group:bengjie", "self", "崩解"),
    ("10208233", "self", "四时无常调息"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetScope {
    SelfBuff,
    BossDebuffOwn,
    BossDebuffAll,
}

impl TargetScope {
    fn target_str(self) -> &'static str {
        match self {
            Self::SelfBuff => "self",
            Self::BossDebuffOwn | Self::BossDebuffAll => "boss",
        }
    }

    fn own_only(self) -> Option<bool> {
        match self {
            Self::SelfBuff => None,
            Self::BossDebuffOwn => Some(true),
            Self::BossDebuffAll => Some(false),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DragTarget {
    MoveDps,
    ResizeDpsRight,
    MoveBuff,
    ResizeBuffRight,
    MoveBossHp,
    ResizeBossHpLeft,
    ResizeBossHpRight,
}

#[derive(Debug, Clone, Copy)]
struct ActiveDrag {
    target: DragTarget,
    start_x: f32,
    start_y: f32,
    orig: WidgetLayout,
}

#[derive(Debug, Clone)]
struct ActiveMarkerDrag {
    id: String,
    split: bool,
    is_real: bool,
    percent: f32,
}

pub struct OverlayCanvasView {
    data_dir: PathBuf,
    screen_w: f32,
    screen_h: f32,
    layout: OverlayLayout,
    active_drag: Option<ActiveDrag>,
    active_marker_drag: Option<ActiveMarkerDrag>,

    locked: bool,
    pending_blur: bool,
    npcap_missing: bool,
    update_state: UpdateUiState,
    hud: HudTheme,
    theme: OverlayTheme,
    npcap_summary: String,
    digest_summary: String,
    cmd_tx: Sender<AppCommand>,

    // DPS state
    dps_tab: DpsTab,
    privacy_mask: bool,
    demo_mode: bool,
    selected_history_idx: Option<usize>,
    fight_menu_open: bool,
    combat_hotzone: SharedCombatHotZone,
    dps_live: DpsUiSnapshot,
    demo_fight: ArchivedFightSnapshot,

    // Buff state
    buff_editing: bool,
    buff_scope: TargetScope,
    buff_query: String,
    buff_search_input: Entity<InputState>,
    buff_catalog: Arc<MonitorBuffCatalog>,
    buff_live: BuffUiSnapshot,

    // Boss HP state
    boss_preview_split: Option<bool>,
    boss_live: BossHpUiSnapshot,
}

impl OverlayCanvasView {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        data_dir: PathBuf,
        screen_w: f32,
        screen_h: f32,
        initial_layout: OverlayLayout,
        initial_locked: bool,
        npcap_missing: bool,
        theme: OverlayTheme,
        npcap_summary: String,
        digest_summary: String,
        buff_catalog: Arc<MonitorBuffCatalog>,
        initial_buff: BuffUiSnapshot,
        initial_boss: BossHpUiSnapshot,
        combat_hotzone: SharedCombatHotZone,
        cmd_tx: Sender<AppCommand>,
    ) -> Self {
        let buff_search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("输入中文 Buff 名或 ID（如：烁鼓 / 四时 / 10208233）")
        });
        cx.subscribe(&buff_search_input, |this, state, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.buff_query = state.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        Self {
            data_dir,
            screen_w: screen_w.max(800.0),
            screen_h: screen_h.max(600.0),
            layout: initial_layout,
            active_drag: None,
            active_marker_drag: None,
            locked: initial_locked,
            pending_blur: false,
            npcap_missing,
            update_state: UpdateUiState::Idle,
            hud: HudTheme::default(),
            theme,
            npcap_summary,
            digest_summary,
            cmd_tx,
            dps_tab: DpsTab::Damage,
            privacy_mask: false,
            demo_mode: false,
            selected_history_idx: None,
            fight_menu_open: false,
            combat_hotzone,
            dps_live: DpsUiSnapshot {
                status_label: "等待游戏启动".to_string(),
                status_detail: "启动《燕云十六声》并进入角色后自动采集".to_string(),
                capture_live: false,
                current: None,
                history: Vec::new(),
            },
            demo_fight: sample_demo_fight(),
            buff_editing: false,
            buff_scope: TargetScope::SelfBuff,
            buff_query: String::new(),
            buff_search_input,
            buff_catalog,
            buff_live: initial_buff,
            boss_preview_split: None,
            boss_live: initial_boss,
        }
    }

    pub fn set_locked(&mut self, locked: bool, cx: &mut Context<Self>) {
        self.locked = locked;
        self.fight_menu_open = false;
        if locked {
            self.pending_blur = true;
            self.active_drag = None;
            self.active_marker_drag = None;
            self.buff_editing = false;
            self.layout.save(&self.data_dir);
        }
        cx.notify();
    }

    pub fn close_fight_menu(&mut self, cx: &mut Context<Self>) {
        if self.fight_menu_open {
            self.fight_menu_open = false;
            cx.notify();
        }
    }

    pub fn set_theme(&mut self, theme: OverlayTheme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    pub fn set_update_state(&mut self, state: UpdateUiState, cx: &mut Context<Self>) {
        self.update_state = state;
        cx.notify();
    }

    pub fn set_widget_visible(&mut self, kind: WidgetKind, visible: bool, cx: &mut Context<Self>) {
        match kind {
            WidgetKind::Dps => self.layout.show_dps = visible,
            WidgetKind::Buff => self.layout.show_buff = visible,
            WidgetKind::BossHp => self.layout.show_boss_hp = visible,
        }
        self.layout.save(&self.data_dir);
        cx.notify();
    }

    pub fn reset_layout(&mut self, cx: &mut Context<Self>) {
        self.layout = OverlayLayout::default_for_screen(self.screen_w, self.screen_h);
        self.layout.save(&self.data_dir);
        cx.notify();
    }

    fn adjust_widget_scale(&mut self, kind: WidgetKind, delta: f32, cx: &mut Context<Self>) {
        let sw = self.screen_w;
        match kind {
            WidgetKind::Dps => self.layout.dps.adjust_scale(delta, sw, 380.0, 920.0),
            WidgetKind::Buff => self.layout.buff.adjust_scale(delta, sw, 230.0, 620.0),
            WidgetKind::BossHp => {
                // Fine-tune Boss HP height/font scale WITHOUT disturbing aligned track width/position!
                self.layout.boss_hp.scale = snap_scale(self.layout.boss_hp.scale + delta);
            }
        }
        self.layout.clamp(self.screen_w, self.screen_h);
        self.layout.save(&self.data_dir);
        cx.notify();
    }

    fn handle_boss_hp_right_click(&mut self, click_x: f32, split: bool) {
        if self.locked {
            return;
        }
        let track_left = self.layout.boss_hp.x_px(self.screen_w);
        let track_w = self.layout.boss_hp.w_px(self.screen_w);
        if let Some(action) = resolve_boss_marker_right_click(
            click_x,
            track_left,
            track_w,
            split,
            &self.boss_live.markers,
        ) {
            match action {
                MarkerRightClickAction::Add(pct) => {
                    let _ = self.cmd_tx.send_blocking(AppCommand::AddBossMarker(pct));
                }
                MarkerRightClickAction::Remove(id) => {
                    let _ = self.cmd_tx.send_blocking(AppCommand::RemoveBossMarker(id));
                }
            }
        }
    }

    pub fn update_all_live(
        &mut self,
        dps: Option<DpsUiSnapshot>,
        buff: BuffUiSnapshot,
        boss: BossHpUiSnapshot,
        cx: &mut Context<Self>,
    ) {
        if let Some(d) = dps {
            if d.current.is_some() || !d.history.is_empty() {
                self.demo_mode = false;
            }
            if let Some(idx) = self.selected_history_idx {
                if idx >= d.history.len() {
                    self.selected_history_idx = None;
                }
            }
            self.dps_live = d;
        }
        self.buff_live = buff;
        if boss.has_live_boss {
            self.boss_preview_split = None;
        }
        self.boss_live = boss;
        cx.notify();
    }

    fn begin_drag(&mut self, target: DragTarget, ev: &MouseDownEvent) {
        if self.locked {
            return;
        }
        let orig = match target {
            DragTarget::MoveDps | DragTarget::ResizeDpsRight => self.layout.dps,
            DragTarget::MoveBuff | DragTarget::ResizeBuffRight => self.layout.buff,
            DragTarget::MoveBossHp
            | DragTarget::ResizeBossHpLeft
            | DragTarget::ResizeBossHpRight => self.layout.boss_hp,
        };
        self.active_drag = Some(ActiveDrag {
            target,
            start_x: f32::from(ev.position.x),
            start_y: f32::from(ev.position.y),
            orig,
        });
    }

    fn handle_mouse_move(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        if self.active_marker_drag.is_some() {
            if self.locked || ev.pressed_button != Some(MouseButton::Left) {
                if let Some(done) = self.active_marker_drag.take() {
                    let _ = self.cmd_tx.send_blocking(AppCommand::UpdateBossMarker {
                        id: done.id,
                        percent: done.percent,
                    });
                }
                cx.notify();
                return;
            }
            let track_left = self.layout.boss_hp.x_px(self.screen_w);
            let track_w = self.layout.boss_hp.w_px(self.screen_w);
            if let Some(ref mut md) = self.active_marker_drag {
                let side = if md.split { Some(md.is_real) } else { None };
                let next_pct = percent_from_track_x(
                    f32::from(ev.position.x),
                    track_left,
                    track_w,
                    md.split,
                    side,
                );
                if (next_pct - md.percent).abs() > 0.01 {
                    md.percent = next_pct;
                    cx.notify();
                }
            }
            return;
        }

        let Some(drag) = self.active_drag else {
            return;
        };
        if self.locked || ev.pressed_button != Some(MouseButton::Left) {
            self.active_drag = None;
            self.layout.save(&self.data_dir);
            cx.notify();
            return;
        }
        let sw = self.screen_w.max(800.0);
        let sh = self.screen_h.max(600.0);
        let dx_pct = (f32::from(ev.position.x) - drag.start_x) / sw;
        let dy_pct = (f32::from(ev.position.y) - drag.start_y) / sh;

        match drag.target {
            DragTarget::MoveDps => {
                self.layout.dps.x_pct = drag.orig.x_pct + dx_pct;
                self.layout.dps.y_pct = drag.orig.y_pct + dy_pct;
            }
            DragTarget::ResizeDpsRight => {
                self.layout.dps.w_pct = drag.orig.w_pct + dx_pct;
            }
            DragTarget::MoveBuff => {
                self.layout.buff.x_pct = drag.orig.x_pct + dx_pct;
                self.layout.buff.y_pct = drag.orig.y_pct + dy_pct;
            }
            DragTarget::ResizeBuffRight => {
                self.layout.buff.w_pct = drag.orig.w_pct + dx_pct;
            }
            DragTarget::MoveBossHp => {
                self.layout.boss_hp.x_pct = drag.orig.x_pct + dx_pct;
                self.layout.boss_hp.y_pct = drag.orig.y_pct + dy_pct;
            }
            DragTarget::ResizeBossHpRight => {
                self.layout.boss_hp.w_pct = drag.orig.w_pct + dx_pct;
            }
            DragTarget::ResizeBossHpLeft => {
                let min_pct = (260.0 / sw).clamp(0.10, 0.90);
                let max_pct = 0.92;
                let new_w_pct = (drag.orig.w_pct - dx_pct).clamp(min_pct, max_pct);
                let applied_dx = drag.orig.w_pct - new_w_pct;
                self.layout.boss_hp.x_pct = drag.orig.x_pct + applied_dx;
                self.layout.boss_hp.w_pct = new_w_pct;
            }
        }
        self.layout.clamp(sw, sh);
        cx.notify();
    }

    fn handle_mouse_up(&mut self, cx: &mut Context<Self>) {
        let mut changed = false;
        if let Some(done) = self.active_marker_drag.take() {
            let _ = self.cmd_tx.send_blocking(AppCommand::UpdateBossMarker {
                id: done.id,
                percent: done.percent,
            });
            changed = true;
        }
        if self.active_drag.take().is_some() {
            self.layout.save(&self.data_dir);
            changed = true;
        }
        if changed {
            cx.notify();
        }
    }

    fn display_label_for_item(&self, item: &MonitorTargetItem) -> String {
        let base = match item.key.as_str() {
            "group:shuogu" => "烁鼓（组）".to_string(),
            "group:lin" => "增伤·霖（组）".to_string(),
            "group:bengjie" => "崩解（组）".to_string(),
            "group:xueji" => "血祭（组）".to_string(),
            other => {
                if let Some(name) = other.strip_prefix("name:") {
                    let count = self
                        .buff_catalog
                        .entries
                        .binary_search_by(|e| e.display_name.as_str().cmp(name))
                        .ok()
                        .map(|idx| self.buff_catalog.entries[idx].ids.len())
                        .or_else(|| {
                            self.buff_catalog
                                .entries
                                .iter()
                                .find(|e| e.display_name == name)
                                .map(|e| e.ids.len())
                        })
                        .unwrap_or(0);
                    if count > 1 {
                        format!("{name}（全{count}个ID）")
                    } else {
                        format!("{name}（组）")
                    }
                } else {
                    other
                        .parse::<u32>()
                        .ok()
                        .and_then(|id| self.buff_catalog.name_of(id))
                        .map(|n| format!("{n} ({other})"))
                        .unwrap_or_else(|| format!("ID {other}"))
                }
            }
        };
        if item.target == "boss" {
            format!("首领 · {base}")
        } else {
            format!("自身 · {base}")
        }
    }

    fn render_scale_controls(
        &self,
        kind: WidgetKind,
        scale: f32,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let hud = self.hud;
        let ui_s = scale.clamp(0.9, 1.45);
        let pct_label = format!("{}%", (scale * 100.0).round() as i32);
        div()
            .flex()
            .items_center()
            .gap(px(2.0 * ui_s))
            .child(
                hud_pill_scaled("-", false, hud, ui_s).on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.adjust_widget_scale(kind, -SCALE_STEP, cx);
                    }),
                ),
            )
            .child(
                div()
                    .px(px(3.5 * ui_s))
                    .font_family(MONO_FONT)
                    .text_size(px(10.0 * ui_s))
                    .text_color(hud.accent_gold)
                    .child(pct_label),
            )
            .child(
                hud_pill_scaled("+", false, hud, ui_s).on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        this.adjust_widget_scale(kind, SCALE_STEP, cx);
                    }),
                ),
            )
    }

    fn render_config_bar(&self, _cx: &mut Context<Self>) -> gpui::Div {
        let hud = self.hud;
        let s = auto_scale_for_screen(self.screen_w).clamp(1.0, 1.35);
        let sp = |v: f32| px(v * s);

        let tx_lock = self.cmd_tx.clone();
        let tx_reset = self.cmd_tx.clone();
        let tx_npcap = self.cmd_tx.clone();
        let tx_upd = self.cmd_tx.clone();
        let tx_up = self.cmd_tx.clone();
        let tx_quit = self.cmd_tx.clone();
        let tx_dps = self.cmd_tx.clone();
        let tx_buff = self.cmd_tx.clone();
        let tx_boss = self.cmd_tx.clone();

        let update_pill = match &self.update_state {
            UpdateUiState::Idle => hud_pill_scaled(format!("v{CURRENT_VERSION} 检查更新"), false, hud, s)
                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                    cx.stop_propagation();
                    let _ = tx_upd.send_blocking(AppCommand::CheckForUpdates { manual: true });
                }),
            UpdateUiState::Checking => hud_pill_scaled("检查更新中…", false, hud, s),
            UpdateUiState::UpToDate => hud_pill_scaled(format!("v{CURRENT_VERSION} 最新"), false, hud, s)
                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                    cx.stop_propagation();
                    let _ = tx_upd.send_blocking(AppCommand::CheckForUpdates { manual: true });
                }),
            UpdateUiState::Available(info) => div()
                .px(sp(7.0))
                .py(sp(2.0))
                .rounded(sp(4.0))
                .cursor_pointer()
                .text_size(sp(10.5))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .bg(rgba(0xE8C4_7C38))
                .border_1()
                .border_color(hud.accent_gold)
                .text_color(hud.accent_gold)
                .child(format!("热更新 v{}", info.version))
                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                    cx.stop_propagation();
                    let _ = tx_upd.send_blocking(AppCommand::ApplyAvailableUpdate);
                }),
            UpdateUiState::Downloading {
                version,
                progress_pct,
            } => div()
                .px(sp(7.0))
                .py(sp(2.0))
                .rounded(sp(4.0))
                .text_size(sp(10.5))
                .bg(rgba(0x52C4_B833))
                .border_1()
                .border_color(hud.accent_jade)
                .text_color(hud.text_primary)
                .child(format!("下载 v{version} {progress_pct}%")),
            UpdateUiState::Applying { version } => div()
                .px(sp(7.0))
                .py(sp(2.0))
                .rounded(sp(4.0))
                .text_size(sp(10.5))
                .bg(rgba(0x52C4_B844))
                .border_1()
                .border_color(hud.accent_jade)
                .text_color(hud.text_primary)
                .child(format!("更新 v{version} 重启中…")),
            UpdateUiState::Failed(_) => div()
                .px(sp(7.0))
                .py(sp(2.0))
                .rounded(sp(4.0))
                .cursor_pointer()
                .text_size(sp(10.5))
                .bg(rgba(0xF59E_0B33))
                .border_1()
                .border_color(hud.alert_amber)
                .text_color(hud.alert_amber)
                .child("更新失败 · 重试")
                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                    cx.stop_propagation();
                    let _ = tx_upd.send_blocking(AppCommand::CheckForUpdates { manual: true });
                }),
        };

        div()
            .absolute()
            .top(sp(6.0))
            .left_0()
            .right_0()
            .flex()
            .justify_center()
            .child(
                div()
                    .px(sp(12.0))
                    .py(sp(4.0))
                    .rounded(px(999.0))
                    .bg(hud.bg_panel_deep)
                    .border_1()
                    .border_color(hud.accent_jade)
                    .flex()
                    .items_center()
                    .gap(sp(8.0))
                    .text_size(sp(11.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(sp(6.0))
                            .child(div().w(sp(7.0)).h(sp(7.0)).rounded(sp(4.0)).bg(hud.accent_jade))
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(hud.text_primary)
                                    .child("配置态 · 拖动位置 / 独立缩放 -+ / 拖边缘调宽"),
                            ),
                    )
                    .child(
                        // Fire ToggleLock on mouse_up so GPUI releases Win32 mouse capture cleanly
                        // before switching into WS_EX_LAYERED | WS_EX_TRANSPARENT Combat Mode!
                        hud_pill_scaled("进入战斗态 (Alt+L)", true, hud, s)
                            .on_mouse_down(MouseButton::Left, |_, window, cx| {
                                window.blur(cx);
                                cx.stop_propagation();
                            })
                            .on_mouse_up(MouseButton::Left, move |_, window, cx| {
                                window.blur(cx);
                                cx.stop_propagation();
                                let _ = tx_lock.send_blocking(AppCommand::ToggleLock);
                            }),
                    )
                    .child(
                        hud_pill_scaled("DPS", self.layout.show_dps, hud, s).on_mouse_down(
                            MouseButton::Left,
                            move |_, _, cx| {
                                cx.stop_propagation();
                                let _ = tx_dps
                                    .send_blocking(AppCommand::ToggleWidgetVisible(WidgetKind::Dps));
                            },
                        ),
                    )
                    .child(
                        hud_pill_scaled("Buff", self.layout.show_buff, hud, s).on_mouse_down(
                            MouseButton::Left,
                            move |_, _, cx| {
                                cx.stop_propagation();
                                let _ = tx_buff.send_blocking(AppCommand::ToggleWidgetVisible(
                                    WidgetKind::Buff,
                                ));
                            },
                        ),
                    )
                    .child(
                        hud_pill_scaled("血条", self.layout.show_boss_hp, hud, s).on_mouse_down(
                            MouseButton::Left,
                            move |_, _, cx| {
                                cx.stop_propagation();
                                let _ = tx_boss.send_blocking(AppCommand::ToggleWidgetVisible(
                                    WidgetKind::BossHp,
                                ));
                            },
                        ),
                    )
                    .child(hud_pill_scaled("重置布局", false, hud, s).on_mouse_down(
                        MouseButton::Left,
                        move |_, _, cx| {
                            cx.stop_propagation();
                            let _ = tx_reset.send_blocking(AppCommand::ResetLayout);
                        },
                    ))
                    .when(self.npcap_missing, |bar| {
                        bar.child(
                            div()
                                .px(sp(7.0))
                                .py(sp(2.0))
                                .rounded(sp(4.0))
                                .cursor_pointer()
                                .text_size(sp(10.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .bg(rgba(0xF59E_0B33))
                                .border_1()
                                .border_color(hud.alert_amber)
                                .text_color(hud.alert_amber)
                                .child("下载 Npcap 驱动")
                                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                    cx.stop_propagation();
                                    let _ = tx_npcap.send_blocking(AppCommand::OpenNpcapDownload);
                                }),
                        )
                    })
                    .child(update_pill)
                    .child(hud_pill_scaled("上传工作台", false, hud, s).on_mouse_down(
                        MouseButton::Left,
                        move |_, _, cx| {
                            cx.stop_propagation();
                            let _ = tx_up.send_blocking(AppCommand::OpenUploaderWindow);
                        },
                    ))
                    .child(hud_pill_scaled("退出", false, hud, s).on_mouse_down(
                        MouseButton::Left,
                        move |_, _, cx| {
                            cx.stop_propagation();
                            let _ = tx_quit.send_blocking(AppCommand::Quit);
                        },
                    )),
            )
    }

    fn render_dps_widget(&self, cx: &mut Context<Self>) -> gpui::Div {
        let hud = self.hud;
        let locked = self.locked;
        let tab = self.dps_tab;
        let privacy = self.privacy_mask;
        let demo_mode = self.demo_mode;
        let wl = self.layout.dps;
        let s = wl.scale;
        let sp = |v: f32| px(v * s);
        let x_px = wl.x_px(self.screen_w);
        let y_px = wl.y_px(self.screen_h);
        let w_px = wl.w_px(self.screen_w);

        let history_len = self.dps_live.history.len();
        let selected_hist = self.selected_history_idx;

        let active_fight: Option<&ArchivedFightSnapshot> = if demo_mode {
            Some(&self.demo_fight)
        } else if let Some(idx) = selected_hist {
            self.dps_live.history.get(idx)
        } else {
            self.dps_live
                .current
                .as_ref()
                .or_else(|| self.dps_live.history.last())
        };

        let dot_color = if self.dps_live.capture_live {
            hud.accent_jade
        } else {
            hud.accent_gold
        };

        // Combat mode with no fight data yet -> auto-collapse into sleek minimal capsule pill!
        if locked && active_fight.is_none() {
            return div()
                .absolute()
                .left(px(x_px))
                .top(px(y_px))
                .px(sp(11.0))
                .py(sp(5.5))
                .rounded(px(999.0))
                .bg(hud.bg_panel_deep)
                .border_1()
                .border_color(hud.border)
                .flex()
                .items_center()
                .gap(sp(7.0))
                .child(div().w(sp(7.0)).h(sp(7.0)).rounded(sp(4.0)).bg(dot_color))
                .child(
                    div()
                        .text_size(sp(11.5))
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(hud.text_primary)
                        .child(format!("燕云 Logs · {}", self.dps_live.status_label)),
                )
                .child(
                    div()
                        .text_size(sp(10.0))
                        .text_color(hud.text_secondary)
                        .child("Alt+L 配置"),
                )
                .when_some(
                    match &self.update_state {
                        UpdateUiState::Available(info) => Some(info.version.clone()),
                        _ => None,
                    },
                    |pill, ver| {
                        pill.child(
                            div()
                                .px(sp(5.0))
                                .py(sp(1.0))
                                .rounded(sp(3.0))
                                .bg(rgba(0xE8C4_7C33))
                                .text_size(sp(9.5))
                                .text_color(hud.accent_gold)
                                .child(format!("新版 v{ver}")),
                        )
                    },
                );
        }

        let header_title = match active_fight {
            Some(f) => {
                if let Some(idx) = selected_hist {
                    format!("{} [{}/{}]", f.title, idx + 1, history_len)
                } else if demo_mode {
                    format!("{} [预览]", f.title)
                } else {
                    f.title.clone()
                }
            }
            None => self.dps_live.status_label.clone(),
        };
        let duration_text = match active_fight {
            Some(f) => match f.duration_secs {
                Some(secs) => format_duration(secs),
                None => "时长待结算".to_string(),
            },
            None => "--:--".to_string(),
        };
        let has_duration = active_fight.and_then(|f| f.duration_secs).is_some();

        let mut rows: Vec<&DpsCombatantRow> = active_fight
            .map(|f| {
                f.rows
                    .iter()
                    .filter(|r| tab == DpsTab::Damage || !r.is_mechanic)
                    .collect()
            })
            .unwrap_or_default();

        match tab {
            DpsTab::Damage => {
                rows.sort_by(|a, b| {
                    a.is_mechanic
                        .cmp(&b.is_mechanic)
                        .then_with(|| b.total_damage.total_cmp(&a.total_damage))
                        .then_with(|| b.rdps.total_cmp(&a.rdps))
                });
            }
            DpsTab::Qi => {
                rows.sort_by(|a, b| {
                    b.qi_total
                        .unwrap_or(-1.0)
                        .total_cmp(&a.qi_total.unwrap_or(-1.0))
                        .then_with(|| b.total_damage.total_cmp(&a.total_damage))
                });
            }
        }

        let max_val = match tab {
            DpsTab::Damage => rows
                .iter()
                .map(|r| r.total_damage)
                .fold(1.0_f64, f64::max),
            DpsTab::Qi => rows
                .iter()
                .filter_map(|r| r.qi_total)
                .fold(0.0_f64, f64::max),
        };
        let qi_data_unavailable =
            tab == DpsTab::Qi && !rows.is_empty() && rows.iter().all(|r| r.qi_total.is_none());

        let ctl_s = s.clamp(0.9, 1.45);
        let col_rank_w = sp(24.0);
        let col_total_w = sp(78.0);
        let col_rate_w = sp(70.0);
        let col_rdps_w = sp(78.0);

        div()
            .absolute()
            .left(px(x_px))
            .top(px(y_px))
            .w(px(w_px))
            .rounded(sp(6.0))
            .overflow_hidden()
            .bg(hud.bg_panel)
            .border_1()
            .border_color(if locked { hud.border } else { hud.accent_jade })
            .flex()
            .flex_col()
            .when(!locked, |el| {
                el.on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.begin_drag(DragTarget::MoveDps, ev);
                    }),
                )
            })
            // Slim Header Bar
            .child(
                div()
                    .min_h(sp(30.0))
                    .px(sp(9.0))
                    .py(sp(3.0))
                    .bg(rgba(0x090C_1199))
                    .border_b_1()
                    .border_color(hud.border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(sp(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(sp(6.0))
                            .when(!locked, |d| {
                                d.child(
                                    div()
                                        .text_size(sp(10.5))
                                        .text_color(hud.accent_jade)
                                        .child("⋮⋮"),
                                )
                            })
                            // Clickable Boss Title Pill (Red-box area):
                            // Left-click toggles fight history switcher dropdown;
                            // Right-click quick-cycles through saved pulls!
                            .child(
                                div()
                                    .px(sp(6.0))
                                    .py(sp(2.0))
                                    .rounded(sp(4.0))
                                    .cursor_pointer()
                                    .bg(if self.fight_menu_open {
                                        rgba(0xE8C4_7C28)
                                    } else {
                                        rgba(0xFFFF_FF08)
                                    })
                                    .border_1()
                                    .border_color(if self.fight_menu_open {
                                        hud.accent_gold
                                    } else {
                                        rgba(0xFFFF_FF14)
                                    })
                                    .flex()
                                    .items_center()
                                    .gap(sp(5.5))
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .on_mouse_up(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            if !this.demo_mode
                                                && (this.dps_live.current.is_some()
                                                    || !this.dps_live.history.is_empty())
                                            {
                                                this.fight_menu_open = !this.fight_menu_open;
                                                cx.notify();
                                            }
                                        }),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            if !this.demo_mode {
                                                let items = build_fight_menu_items(
                                                    this.dps_live.current.as_ref(),
                                                    &this.dps_live.history,
                                                    this.selected_history_idx,
                                                );
                                                if items.len() > 1 {
                                                    this.selected_history_idx =
                                                        next_cycled_fight_selection(&items);
                                                    this.fight_menu_open = false;
                                                    cx.notify();
                                                }
                                            }
                                        }),
                                    )
                                    .child(
                                        div().w(sp(7.0)).h(sp(7.0)).rounded(sp(4.0)).bg(dot_color),
                                    )
                                    .child(
                                        div()
                                            .text_size(sp(12.5))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(hud.accent_gold)
                                            .child(header_title),
                                    )
                                    .when(active_fight.is_some() && !demo_mode, |pill| {
                                        pill.child(
                                            div()
                                                .text_size(sp(10.0))
                                                .text_color(if self.fight_menu_open {
                                                    hud.accent_gold
                                                } else {
                                                    hud.text_secondary
                                                })
                                                .child(if self.fight_menu_open {
                                                    "▴"
                                                } else {
                                                    "▾"
                                                }),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .font_family(MONO_FONT)
                                    .text_size(sp(11.5))
                                    .text_color(hud.text_secondary)
                                    .child(duration_text),
                            ),
                    )
                    // Config-only toolbar controls (hidden cleanly in combat mode!)
                    .when(!locked, |hdr| {
                        hdr.child(
                            div()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .justify_end()
                                .gap(px(3.0 * ctl_s))
                                .when(history_len > 0 && !demo_mode, |el| {
                                    el.child(hud_pill_scaled("◀", false, hud, ctl_s).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            if this.dps_live.history.is_empty() {
                                                return;
                                            }
                                            this.selected_history_idx =
                                                match this.selected_history_idx {
                                                    None => {
                                                        let last = this.dps_live.history.len() - 1;
                                                        let same_as_cur = this
                                                            .dps_live
                                                            .current
                                                            .as_ref()
                                                            .is_some_and(|c| {
                                                                c.id == this.dps_live.history[last]
                                                                    .id
                                                            });
                                                        if same_as_cur && last > 0 {
                                                            Some(last - 1)
                                                        } else {
                                                            Some(last)
                                                        }
                                                    }
                                                    Some(0) => Some(0),
                                                    Some(i) => Some(i - 1),
                                                };
                                            cx.notify();
                                        }),
                                    ))
                                    .when(selected_hist.is_some(), |el| {
                                        el.child(
                                            hud_pill_scaled("▶", false, hud, ctl_s).on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    if let Some(i) = this.selected_history_idx {
                                                        if i + 1 < this.dps_live.history.len() {
                                                            this.selected_history_idx = Some(i + 1);
                                                        } else {
                                                            this.selected_history_idx = None;
                                                        }
                                                    }
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            hud_pill_scaled("回当前", true, hud, ctl_s)
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        this.selected_history_idx = None;
                                                        cx.notify();
                                                    }),
                                                ),
                                        )
                                    })
                                })
                                .child(
                                    hud_pill_scaled("伤害", tab == DpsTab::Damage, hud, ctl_s)
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.dps_tab = DpsTab::Damage;
                                                cx.notify();
                                            }),
                                        ),
                                )
                                .child(
                                    hud_pill_scaled("真气", tab == DpsTab::Qi, hud, ctl_s)
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.dps_tab = DpsTab::Qi;
                                                cx.notify();
                                            }),
                                        ),
                                )
                                .child(
                                    hud_pill_scaled(
                                        if privacy { "已脱敏" } else { "脱敏" },
                                        privacy,
                                        hud,
                                        ctl_s,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.privacy_mask = !this.privacy_mask;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .when(
                                    demo_mode
                                        || (self.dps_live.current.is_none()
                                            && self.dps_live.history.is_empty()),
                                    |el| {
                                        el.child(
                                            hud_pill_scaled(
                                                if demo_mode { "关示例" } else { "示例" },
                                                demo_mode,
                                                hud,
                                                ctl_s,
                                            )
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.demo_mode = !this.demo_mode;
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                    },
                                )
                                .child(self.render_scale_controls(WidgetKind::Dps, s, cx))
                                // Right-edge width resize grip
                                .child(
                                    div()
                                        .pl(px(3.0 * ctl_s))
                                        .cursor_ew_resize()
                                        .text_size(px(11.5 * ctl_s))
                                        .text_color(hud.accent_jade)
                                        .child("⇔")
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                                cx.stop_propagation();
                                                this.begin_drag(DragTarget::ResizeDpsRight, ev);
                                            }),
                                        ),
                                ),
                        )
                    })
                    .when(locked, |hdr| {
                        let right_tag = if history_len > 0 {
                            if tab == DpsTab::Damage {
                                format!("已存 {history_len} 场 · 总伤")
                            } else {
                                format!("已存 {history_len} 场 · 真气")
                            }
                        } else if tab == DpsTab::Damage {
                            "总伤".to_string()
                        } else {
                            "真气".to_string()
                        };
                        hdr.child(
                            div()
                                .text_size(sp(10.5))
                                .text_color(hud.text_secondary)
                                .child(right_tag),
                        )
                    }),
            )
            // Column Header
            .child(
                div()
                    .h(sp(22.0))
                    .px(sp(9.0))
                    .bg(rgba(0x0000_0036))
                    .border_b_1()
                    .border_color(hud.border)
                    .flex()
                    .items_center()
                    .text_size(sp(10.5))
                    .text_color(hud.text_secondary)
                    .child(div().w(col_rank_w).flex_shrink_0().child("#"))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .child("侠客 / 武学"),
                    )
                    .child(
                        div()
                            .w(col_total_w)
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_right()
                            .child(if tab == DpsTab::Damage { "总伤害" } else { "真气输出" }),
                    )
                    .child(
                        div()
                            .w(col_rate_w)
                            .flex_shrink_0()
                            .whitespace_nowrap()
                            .text_right()
                            .child(if tab == DpsTab::Damage { "秒伤" } else { "真气 DPS" }),
                    )
                    .when(tab == DpsTab::Damage, |el| {
                        el.child(
                            div()
                                .w(col_rdps_w)
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .text_right()
                                .child("rDPS"),
                        )
                    }),
            )
            // Rows
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(sp(1.5))
                    .p(sp(3.5))
                    .when(qi_data_unavailable, |el| {
                        el.child(
                            div()
                                .px(sp(7.0))
                                .py(sp(4.0))
                                .mb(sp(2.0))
                                .rounded(sp(3.5))
                                .bg(rgba(0x3D26_0880))
                                .border_1()
                                .border_color(rgba(0xF59E_0B55))
                                .text_size(sp(10.5))
                                .text_color(hud.alert_amber)
                                .child("真气：数据待验证 · 游戏协议暂未下发逐人真气输出（不使用气血 hurt 代替）"),
                        )
                    })
                    .when(rows.is_empty(), |el| {
                        el.py(sp(16.0))
                            .items_center()
                            .justify_center()
                            .child(
                                div()
                                    .text_size(sp(12.5))
                                    .text_color(hud.text_secondary)
                                    .child(self.dps_live.status_label.clone()),
                            )
                            .child(
                                div()
                                    .text_size(sp(10.5))
                                    .text_color(rgba(0x8A95_A6CC))
                                    .child(self.dps_live.status_detail.clone()),
                            )
                    })
                    .children(rows.into_iter().enumerate().map(|(row_i, row)| {
                        let ratio = match tab {
                            DpsTab::Damage => (row.total_damage / max_val).clamp(0.03, 1.0),
                            DpsTab::Qi => match row.qi_total {
                                Some(v) if max_val > 0.0 => (v / max_val).clamp(0.03, 1.0),
                                _ => 0.0,
                            },
                        };
                        let display_rank = row_i + 1;
                        let display_name = if row.is_mechanic {
                            row.name.clone()
                        } else if privacy {
                            format!("侠客 #{display_rank}")
                        } else {
                            row.name.clone()
                        };
                        let (col_total, col_rate, col_rdps) = match tab {
                            DpsTab::Damage => (
                                format_compact(row.total_damage),
                                if row.is_mechanic {
                                    "-".to_string()
                                } else if has_duration {
                                    format_rate(row.dps)
                                } else {
                                    "---".to_string()
                                },
                                if has_duration {
                                    format_rate(row.rdps)
                                } else {
                                    "---".to_string()
                                },
                            ),
                            DpsTab::Qi => {
                                let (qt, qd) =
                                    format_qi_cells(row.qi_total, row.qi_dps, has_duration);
                                (qt, qd, String::new())
                            }
                        };

                        let is_self_row = row.is_self;

                        div()
                            .relative()
                            .h(sp(28.0))
                            .rounded(sp(3.5))
                            .overflow_hidden()
                            .bg(if is_self_row {
                                rgba(0xE8C4_7C1E)
                            } else if row_i % 2 == 1 {
                                hud.bg_row_alt
                            } else {
                                rgba(0x0000_0000)
                            })
                            .when(is_self_row, |el| {
                                el.border_1().border_color(rgba(0xE8C4_7C88))
                            })
                            .flex()
                            .items_center()
                            .px(sp(6.5))
                            // Soft school bar fill (keeps text contrast razor-sharp)
                            .child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left_0()
                                    .w(gpui::relative(ratio as f32))
                                    .bg(rgb_alpha(
                                        row.school_rgb,
                                        if is_self_row { 0.36 } else { 0.28 },
                                    )),
                            )
                            // Crisp left school-color accent strip
                            .child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left_0()
                                    .w(sp(3.0))
                                    .bg(if is_self_row && privacy {
                                        hud.accent_gold
                                    } else {
                                        rgb(row.school_rgb)
                                    }),
                            )
                            .child(
                                div()
                                    .relative()
                                    .w_full()
                                    .pl(sp(3.5))
                                    .flex()
                                    .items_center()
                                    .text_size(sp(12.5))
                                    .child(
                                        div()
                                            .w(sp(22.0))
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .font_family(MONO_FONT)
                                            .text_size(sp(11.5))
                                            .when(is_self_row, |d| {
                                                d.font_weight(gpui::FontWeight::BOLD)
                                            })
                                            .text_color(if is_self_row {
                                                hud.accent_gold
                                            } else {
                                                hud.text_secondary
                                            })
                                            .child(if row.is_mechanic {
                                                "机".to_string()
                                            } else {
                                                format!("{display_rank}")
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .items_center()
                                            .gap(sp(5.5))
                                            .overflow_hidden()
                                            .whitespace_nowrap()
                                            .child(
                                                div()
                                                    .whitespace_nowrap()
                                                    .font_weight(if is_self_row {
                                                        gpui::FontWeight::SEMIBOLD
                                                    } else {
                                                        gpui::FontWeight::MEDIUM
                                                    })
                                                    .text_color(if is_self_row {
                                                        hud.accent_gold
                                                    } else {
                                                        hud.text_primary
                                                    })
                                                    .child(display_name),
                                            )
                                            .when(is_self_row, |el| {
                                                el.child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .whitespace_nowrap()
                                                        .px(sp(4.0))
                                                        .rounded(sp(2.5))
                                                        .bg(rgba(0xE8C4_7C38))
                                                        .border_1()
                                                        .border_color(rgba(0xE8C4_7C77))
                                                        .text_size(sp(9.5))
                                                        .font_weight(gpui::FontWeight::BOLD)
                                                        .text_color(hud.accent_gold)
                                                        .child("我"),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .whitespace_nowrap()
                                                    .text_size(sp(10.5))
                                                    .text_color(hud.text_secondary)
                                                    .child(row.school_name.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w(col_total_w)
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .font_family(MONO_FONT)
                                            .text_size(sp(12.0))
                                            .text_right()
                                            .when(is_self_row, |d| {
                                                d.font_weight(gpui::FontWeight::SEMIBOLD)
                                            })
                                            .text_color(if is_self_row {
                                                hud.text_primary
                                            } else {
                                                hud.text_secondary
                                            })
                                            .child(col_total),
                                    )
                                    .child(
                                        div()
                                            .w(col_rate_w)
                                            .flex_shrink_0()
                                            .whitespace_nowrap()
                                            .font_family(MONO_FONT)
                                            .text_size(sp(12.0))
                                            .text_right()
                                            .when(is_self_row, |d| {
                                                d.font_weight(gpui::FontWeight::SEMIBOLD)
                                            })
                                            .text_color(if is_self_row {
                                                hud.text_primary
                                            } else {
                                                hud.text_secondary
                                            })
                                            .child(col_rate),
                                    )
                                    .when(tab == DpsTab::Damage, |el| {
                                        let rdps_color = if row.rdps_delta > 300.0 {
                                            hud.accent_jade
                                        } else {
                                            hud.accent_gold
                                        };
                                        el.child(
                                            div()
                                                .w(col_rdps_w)
                                                .flex_shrink_0()
                                                .whitespace_nowrap()
                                                .font_family(MONO_FONT)
                                                .text_size(sp(12.5))
                                                .text_right()
                                                .font_weight(gpui::FontWeight::BOLD)
                                                .text_color(rdps_color)
                                                .child(col_rdps),
                                        )
                                    }),
                            )
                    })),
            )
            // Config-only diagnostics strip (zero footer clutter during combat!)
            .when(!locked, |el| {
                el.child(
                    div()
                        .h(sp(22.0))
                        .px(sp(8.0))
                        .bg(rgba(0x0000_0048))
                        .border_t_1()
                        .border_color(hud.border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(sp(10.0))
                        .text_color(hud.text_secondary)
                        .child(self.npcap_summary.clone())
                        .child(self.digest_summary.clone()),
                )
            })
    }

    fn render_buff_widget(&self, cx: &mut Context<Self>) -> Option<gpui::Div> {
        let hud = self.hud;
        let locked = self.locked;
        let editing = self.buff_editing && !locked;

        // Combat mode with no active buffs -> 0 pixels on screen!
        if locked && self.buff_live.cards.is_empty() {
            return None;
        }

        let wl = self.layout.buff;
        let s = wl.scale;
        let sp = |v: f32| px(v * s);
        let ctl_s = s.clamp(0.9, 1.45);
        let x_px = wl.x_px(self.screen_w);
        let y_px = wl.y_px(self.screen_h);
        let w_px = wl.w_px(self.screen_w);

        let cur_scope = self.buff_scope;
        let tx_root = self.cmd_tx.clone();
        let trimmed_query = self.buff_query.trim();
        let exact_numeric_id: Option<u32> = if editing
            && !trimmed_query.is_empty()
            && trimmed_query.bytes().all(|b| b.is_ascii_digit())
        {
            trimmed_query.parse::<u32>().ok().filter(|&id| id > 0)
        } else {
            None
        };
        let matches = if editing {
            self.buff_catalog
                .search(&self.buff_query, 8)
                .into_iter()
                .map(|e| {
                    let key = if e.ids.len() > 1 {
                        format!("name:{}", e.display_name)
                    } else {
                        e.primary_id.to_string()
                    };
                    (e.display_name.clone(), e.primary_id, e.ids.len(), key)
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let exact_id_option: Option<(u32, Option<String>)> = exact_numeric_id.and_then(|exact_id| {
            let already_single = matches
                .iter()
                .any(|(_, primary_id, count, _)| *count == 1 && *primary_id == exact_id);
            if already_single {
                None
            } else {
                Some((
                    exact_id,
                    self.buff_catalog.name_of(exact_id).map(|s| s.to_string()),
                ))
            }
        });

        Some(
            div()
                .absolute()
                .left(px(x_px))
                .top(px(y_px))
                .w(px(w_px))
                .flex()
                .flex_col()
                .gap(sp(4.0))
                .when(!locked, |el| {
                    el.p(sp(6.0))
                        .rounded(sp(6.0))
                        .bg(hud.bg_panel)
                        .border_1()
                        .border_color(hud.accent_jade)
                        .when(!editing, |d| {
                            d.on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    this.begin_drag(DragTarget::MoveBuff, ev);
                                }),
                            )
                        })
                })
                // Config-mode toolbar
                .when(!locked, |el| {
                    el.child(
                        div()
                            .min_h(sp(26.0))
                            .px(sp(6.0))
                            .py(sp(2.0))
                            .rounded(sp(4.0))
                            .bg(rgba(0xFFFF_FF0C))
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(sp(4.0))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                    cx.stop_propagation();
                                    this.begin_drag(DragTarget::MoveBuff, ev);
                                }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(sp(5.0))
                                    .child(
                                        div()
                                            .text_size(sp(10.5))
                                            .text_color(hud.accent_jade)
                                            .child("⋮⋮"),
                                    )
                                    .child(
                                        div()
                                            .text_size(sp(11.5))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(hud.text_primary)
                                            .child(format!(
                                                "Buff 监控 ({})",
                                                self.buff_live.selection.len()
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0 * ctl_s))
                                    .child(
                                        hud_pill_scaled(
                                            if editing { "完成" } else { "设置" },
                                            editing,
                                            hud,
                                            ctl_s,
                                        )
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.buff_editing = !this.buff_editing;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(self.render_scale_controls(WidgetKind::Buff, s, cx))
                                    .child(
                                        div()
                                            .cursor_ew_resize()
                                            .text_size(px(11.5 * ctl_s))
                                            .text_color(hud.accent_jade)
                                            .child("⇔")
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                                    cx.stop_propagation();
                                                    this.begin_drag(
                                                        DragTarget::ResizeBuffRight,
                                                        ev,
                                                    );
                                                }),
                                            ),
                                    ),
                            ),
                    )
                })
                // Identity conflict selector & pin switcher/reset (config mode only)
                .when(
                    !locked
                        && (self.buff_live.identity_conflict
                            || self.buff_live.pinned_self_actor.is_some()),
                    |el| {
                        let pinned_id = self.buff_live.pinned_self_actor;
                        let active_id = self.buff_live.active_self_actor;
                        let tx_clear = tx_root.clone();
                        el.child(
                            div()
                                .px(sp(6.0))
                                .py(sp(4.0))
                                .rounded(sp(4.0))
                                .bg(rgba(0x3D26_08CC))
                                .border_1()
                                .border_color(hud.alert_amber)
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(sp(4.0))
                                .child(
                                    div()
                                        .text_size(sp(10.5))
                                        .text_color(hud.alert_amber)
                                        .child(if pinned_id.is_some() {
                                            "本人已锁:"
                                        } else {
                                            "锁定本人:"
                                        }),
                                )
                                .children(self.buff_live.identity_candidates.iter().map(|cand| {
                                    let is_sel = active_id == Some(cand.actor_id);
                                    let is_pinned = pinned_id == Some(cand.actor_id);
                                    let tx = tx_root.clone();
                                    let aid = cand.actor_id;
                                    hud_pill_scaled(cand.label.clone(), is_sel, hud, ctl_s)
                                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                            cx.stop_propagation();
                                            let next = if is_pinned { None } else { Some(aid) };
                                            let _ = tx.send_blocking(AppCommand::PinSelfActor(next));
                                        })
                                }))
                                .when(pinned_id.is_some(), |bar| {
                                    bar.child(
                                        hud_pill_scaled("重置自动", false, hud, ctl_s)
                                            .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                                cx.stop_propagation();
                                                let _ = tx_clear
                                                    .send_blocking(AppCommand::PinSelfActor(None));
                                            }),
                                    )
                                }),
                        )
                    },
                )
                // Live Active Buff Cards (partitioned: upper Jade Self-Buffs / lower Cinnabar Boss-Debuffs)
                .when(!editing, |el| {
                    let (self_cards, boss_cards) = partition_buff_cards(&self.buff_live.cards);
                    let has_self = !self_cards.is_empty();
                    let has_boss = !boss_cards.is_empty();
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(sp(4.0))
                            .when(!has_self && !has_boss && !locked, |empty| {
                                empty.child(
                                    div()
                                        .p(sp(10.0))
                                        .rounded(sp(4.0))
                                        .bg(rgba(0x080B_1099))
                                        .text_size(sp(11.5))
                                        .text_color(hud.text_secondary)
                                        .child("暂无生效中的监控 Buff（战斗态空闲自动隐藏）"),
                                )
                            })
                            .when(has_self, |col| {
                                col.child(
                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap(sp(4.0))
                                        .child(render_buff_section_header(false, self_cards.len(), s))
                                        .children(
                                            self_cards
                                                .into_iter()
                                                .map(|card| render_buff_card(card, hud, s)),
                                        ),
                                )
                            })
                            .when(has_boss, |col| {
                                col.child(
                                    div()
                                        .when(has_self, |d| d.mt(sp(5.0)))
                                        .flex()
                                        .flex_col()
                                        .gap(sp(4.0))
                                        .child(render_buff_section_header(true, boss_cards.len(), s))
                                        .children(
                                            boss_cards
                                                .into_iter()
                                                .map(|card| render_buff_card(card, hud, s)),
                                        ),
                                )
                            }),
                    )
                })
                // Config-mode Chinese / ID IME Editor
                .when(editing, |el| {
                    let boss_own_active = cur_scope == TargetScope::BossDebuffOwn;
                    let boss_all_active = cur_scope == TargetScope::BossDebuffAll;
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(sp(5.0))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(sp(4.0))
                                    .child(
                                        hud_pill_scaled(
                                            "自身 Buff",
                                            cur_scope == TargetScope::SelfBuff,
                                            hud,
                                            ctl_s,
                                        )
                                        .whitespace_nowrap()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.buff_scope = TargetScope::SelfBuff;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                    .child(
                                        div()
                                            .px(px(6.5 * ctl_s))
                                            .py(px(2.0 * ctl_s))
                                            .rounded(px(4.0 * ctl_s))
                                            .cursor_pointer()
                                            .whitespace_nowrap()
                                            .text_size(px(10.5 * ctl_s))
                                            .bg(if boss_own_active {
                                                rgba(0xE8C4_7C38)
                                            } else {
                                                rgba(0xFFFF_FF10)
                                            })
                                            .border_1()
                                            .border_color(if boss_own_active {
                                                hud.accent_gold
                                            } else {
                                                hud.border
                                            })
                                            .text_color(if boss_own_active {
                                                hud.accent_gold
                                            } else {
                                                hud.text_secondary
                                            })
                                            .child("首领 Debuff · 仅我")
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.buff_scope = TargetScope::BossDebuffOwn;
                                                    cx.notify();
                                                }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .px(px(6.5 * ctl_s))
                                            .py(px(2.0 * ctl_s))
                                            .rounded(px(4.0 * ctl_s))
                                            .cursor_pointer()
                                            .whitespace_nowrap()
                                            .text_size(px(10.5 * ctl_s))
                                            .bg(if boss_all_active {
                                                rgba(0xF973_1644)
                                            } else {
                                                rgba(0xFFFF_FF10)
                                            })
                                            .border_1()
                                            .border_color(if boss_all_active {
                                                rgba(0xF973_16CC)
                                            } else {
                                                hud.border
                                            })
                                            .text_color(if boss_all_active {
                                                rgba(0xFDBA_74FF)
                                            } else {
                                                hud.text_secondary
                                            })
                                            .child("首领 Debuff · 全队")
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.buff_scope = TargetScope::BossDebuffAll;
                                                    cx.notify();
                                                }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap(sp(4.0))
                                    .children(BUFF_QUICK_GROUPS.into_iter().map(
                                        |(k, tgt, label)| {
                                            let tx = tx_root.clone();
                                            let key = k.to_string();
                                            let target = tgt.to_string();
                                            hud_pill_scaled(format!("+ {label}"), false, hud, ctl_s)
                                                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                                    cx.stop_propagation();
                                                    let _ = tx.send_blocking(
                                                        AppCommand::AddMonitorTarget {
                                                            key: key.clone(),
                                                            target: target.clone(),
                                                            own_only: None,
                                                        },
                                                    );
                                                })
                                        },
                                    )),
                            )
                            .child(Input::new(&self.buff_search_input))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(sp(2.5))
                                    .when_some(exact_id_option, |list, (exact_id, known_name)| {
                                        let tx = tx_root.clone();
                                        let scope_str = cur_scope.target_str().to_string();
                                        let scope_own_only = cur_scope.own_only();
                                        let label = match known_name {
                                            Some(name) => format!("+ 精确 ID {exact_id} · {name}"),
                                            None => format!("+ 精确 ID {exact_id}（自定义）"),
                                        };
                                        list.child(
                                            div()
                                                .px(sp(7.0))
                                                .py(sp(3.5))
                                                .rounded(sp(4.0))
                                                .cursor_pointer()
                                                .bg(rgba(0x52C4_B824))
                                                .border_1()
                                                .border_color(rgba(0x52C4_B870))
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .text_size(sp(11.5))
                                                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                                    cx.stop_propagation();
                                                    let _ = tx.send_blocking(
                                                        AppCommand::AddMonitorTarget {
                                                            key: exact_id.to_string(),
                                                            target: scope_str.clone(),
                                                            own_only: scope_own_only,
                                                        },
                                                    );
                                                })
                                                .child(
                                                    div().text_color(hud.accent_jade).child(label),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(MONO_FONT)
                                                        .text_size(sp(10.5))
                                                        .text_color(hud.text_secondary)
                                                        .child("仅此 ID"),
                                                ),
                                        )
                                    })
                                    .children(matches.into_iter().map(
                                        |(name, id, count, add_key)| {
                                            let tx = tx_root.clone();
                                            let scope_str = cur_scope.target_str().to_string();
                                            let scope_own_only = cur_scope.own_only();
                                            div()
                                                .px(sp(7.0))
                                                .py(sp(3.5))
                                                .rounded(sp(4.0))
                                                .cursor_pointer()
                                                .bg(rgba(0xFFFF_FF0E))
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .text_size(sp(11.5))
                                                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                                    cx.stop_propagation();
                                                    let _ = tx.send_blocking(
                                                        AppCommand::AddMonitorTarget {
                                                            key: add_key.clone(),
                                                            target: scope_str.clone(),
                                                            own_only: scope_own_only,
                                                        },
                                                    );
                                                })
                                                .child(
                                                    div().text_color(hud.text_primary).child(name),
                                                )
                                                .child(
                                                    div()
                                                        .font_family(MONO_FONT)
                                                        .text_size(sp(10.5))
                                                        .text_color(hud.text_secondary)
                                                        .child(if count > 1 {
                                                            format!("全部 {count} 个 ID · 含 {id}")
                                                        } else {
                                                            format!("ID {id}")
                                                        }),
                                                )
                                        },
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap(sp(4.0))
                                    .pt(sp(4.0))
                                    .border_t_1()
                                    .border_color(hud.border)
                                    .children(self.buff_live.selection.iter().enumerate().map(
                                        |(idx, item)| {
                                            let tx_rm = tx_root.clone();
                                            let key = item.key.clone();
                                            let tgt = item.target.clone();
                                            let is_boss = item.target == "boss";
                                            let label = self.display_label_for_item(item);
                                            if is_boss {
                                                let own_only = self
                                                    .buff_live
                                                    .selection_own_only
                                                    .get(idx)
                                                    .copied()
                                                    .unwrap_or_else(|| {
                                                        item.own_only.unwrap_or(true)
                                                    });
                                                let tx_toggle = tx_root.clone();
                                                let key_toggle = key.clone();
                                                let tgt_toggle = tgt.clone();
                                                div()
                                                    .pl(px(6.5 * ctl_s))
                                                    .pr(px(3.5 * ctl_s))
                                                    .py(px(1.5 * ctl_s))
                                                    .rounded(px(4.0 * ctl_s))
                                                    .text_size(px(10.5 * ctl_s))
                                                    .bg(rgba(0xF973_1628))
                                                    .border_1()
                                                    .border_color(rgba(0xF973_1688))
                                                    .text_color(rgba(0xFDBA_74FF))
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(4.0 * ctl_s))
                                                    .child(div().whitespace_nowrap().child(label))
                                                    .child(
                                                        div()
                                                            .px(px(4.5 * ctl_s))
                                                            .py(px(0.5 * ctl_s))
                                                            .rounded(px(3.0 * ctl_s))
                                                            .cursor_pointer()
                                                            .whitespace_nowrap()
                                                            .text_size(px(9.5 * ctl_s))
                                                            .font_weight(gpui::FontWeight::BOLD)
                                                            .bg(if own_only {
                                                                rgba(0xE8C4_7C38)
                                                            } else {
                                                                rgba(0xF973_162E)
                                                            })
                                                            .border_1()
                                                            .border_color(if own_only {
                                                                hud.accent_gold
                                                            } else {
                                                                rgba(0xF973_1678)
                                                            })
                                                            .text_color(if own_only {
                                                                hud.accent_gold
                                                            } else {
                                                                rgba(0xFDBA_74CC)
                                                            })
                                                            .child(if own_only {
                                                                "仅我"
                                                            } else {
                                                                "全队"
                                                            })
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                move |_, _, cx| {
                                                                    cx.stop_propagation();
                                                                    let _ = tx_toggle.send_blocking(
                                                                        AppCommand::ToggleMonitorTargetOwnOnly {
                                                                            key: key_toggle.clone(),
                                                                            target: tgt_toggle.clone(),
                                                                        },
                                                                    );
                                                                },
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .px(px(3.5 * ctl_s))
                                                            .py(px(0.5 * ctl_s))
                                                            .rounded(px(3.0 * ctl_s))
                                                            .cursor_pointer()
                                                            .whitespace_nowrap()
                                                            .text_color(rgba(0xFDBA_74DD))
                                                            .child("×")
                                                            .on_mouse_down(
                                                                MouseButton::Left,
                                                                move |_, _, cx| {
                                                                    cx.stop_propagation();
                                                                    let _ = tx_rm.send_blocking(
                                                                        AppCommand::RemoveMonitorTarget {
                                                                            key: key.clone(),
                                                                            target: tgt.clone(),
                                                                        },
                                                                    );
                                                                },
                                                            ),
                                                    )
                                            } else {
                                                div()
                                                    .px(px(6.5 * ctl_s))
                                                    .py(px(2.0 * ctl_s))
                                                    .rounded(px(4.0 * ctl_s))
                                                    .cursor_pointer()
                                                    .text_size(px(10.5 * ctl_s))
                                                    .bg(rgba(0x52C4_B822))
                                                    .border_1()
                                                    .border_color(rgba(0x52C4_B866))
                                                    .text_color(rgba(0x8AE6_DCFF))
                                                    .child(format!("{label} ×"))
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        move |_, _, cx| {
                                                            cx.stop_propagation();
                                                            let _ = tx_rm.send_blocking(
                                                                AppCommand::RemoveMonitorTarget {
                                                                    key: key.clone(),
                                                                    target: tgt.clone(),
                                                                },
                                                            );
                                                        },
                                                    )
                                            }
                                        },
                                    )),
                            ),
                    )
                }),
        )
    }

    fn render_boss_hp_widget(&self, cx: &mut Context<Self>) -> Option<gpui::Div> {
        let hud = self.hud;
        let locked = self.locked;

        // Combat mode with no live boss -> 0 pixels on screen!
        if locked && !self.boss_live.has_live_boss {
            return None;
        }

        let wl = self.layout.boss_hp;
        let boss_scale = wl.scale.clamp(MIN_SCALE, MAX_SCALE);
        let ctl_s = auto_scale_for_screen(self.screen_w).clamp(0.95, 1.30);
        let x_px = wl.x_px(self.screen_w);
        let y_px = wl.y_px(self.screen_h);
        let w_px = wl.w_px(self.screen_w);

        // Match ONLY the game's original red HP bar height (excluding the cyan Qi bar below it).
        // Both top_zone_h and track_h are 100% invariant between Config Mode and Combat Mode
        // so switching Alt+L never shifts the bar by a single pixel!
        let track_h = (boss_hp_base_track_height(self.screen_h) * boss_scale).clamp(11.0, 44.0);
        let top_zone_h = boss_hp_top_zone_height(track_h);
        let pct_font = (track_h * 0.70).clamp(9.5, 16.0);
        let hp_font = (track_h * 0.64).clamp(9.0, 14.5);
        let name_font = (track_h * 0.65).clamp(9.0, 14.5);
        let badge_font = (top_zone_h * 0.44).clamp(9.0, 11.5);
        let badge_h = (top_zone_h * 0.76).clamp(15.0, 21.0);
        let badge_w = (badge_font * 3.5 + 8.0).clamp(32.0, 50.0);

        let split = if self.boss_live.has_live_boss {
            self.boss_live.split_mode
        } else {
            self.boss_preview_split.unwrap_or(self.boss_live.split_mode)
        };
        let real_pct = self.boss_live.real_pct;
        let fake_pct = self.boss_live.fake_pct;
        let tx_root = self.cmd_tx.clone();

        // Build rendered marker list (incorporating any live marker badge drag preview)
        let mut marker_entries: Vec<(String, f32, f32, bool, f32, bool)> = Vec::new();
        let mut badge_obstacles: Vec<(f32, f32)> = Vec::new();
        for m in &self.boss_live.markers {
            let (eff_pct, is_dragging) = match &self.active_marker_drag {
                Some(md) if md.id == m.id => (md.percent, true),
                _ => (m.percent, false),
            };
            let sides: &[(bool, f32)] = if split {
                &[(true, real_pct), (false, fake_pct)]
            } else {
                &[(true, real_pct)]
            };
            for &(is_real, cur_hp_pct) in sides {
                let pos = marker_rel_x(eff_pct, split, is_real).clamp(0.0, 1.0);
                let center_x = pos * w_px;
                let badge_left = (center_x - badge_w * 0.5).clamp(0.0, (w_px - badge_w).max(0.0));
                badge_obstacles.push((badge_left, badge_left + badge_w));
                marker_entries.push((m.id.clone(), eff_pct, pos, is_real, cur_hp_pct, is_dragging));
            }
        }

        // Check if approaching any threshold marker (within <= 5% above marker -> amber alert!)
        let approaching_marker = self.boss_live.has_live_boss
            && self.boss_live.markers.iter().any(|m| {
                let d_real = real_pct - m.percent;
                let d_fake = fake_pct - m.percent;
                (d_real > 0.0 && d_real <= 5.0) || (split && d_fake > 0.0 && d_fake <= 5.0)
            });

        let has_qi_data = self.boss_live.qi_weak || self.boss_live.qi_current.is_some();
        let show_qi_pill = !locked || has_qi_data;
        let qi_pill = if self.boss_live.qi_weak {
            if self.boss_live.qi_extra_secs > 0.05 {
                format!(
                    "气竭 {:.1}s (+{:.1}s)",
                    self.boss_live.qi_remaining_secs, self.boss_live.qi_extra_secs
                )
            } else {
                format!("气竭 {:.1}s", self.boss_live.qi_remaining_secs)
            }
        } else if let Some(qi) = self.boss_live.qi_current {
            format!("真气 {:.1}", qi)
        } else {
            "真气 --".to_string()
        };
        let qi_font = (top_zone_h * 0.48).clamp(9.5, 12.0);
        let qi_pill_w = ((qi_pill.chars().count() as f32 * (qi_font * 0.78)) + 20.0)
            .clamp(68.0, (w_px * 0.42).max(68.0));
        let qi_left = place_qi_pill_left(w_px, qi_pill_w, &badge_obstacles);

        let exact_hp_text = match (self.boss_live.real_hp, self.boss_live.real_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!("{} / {}", format_exact_hp(hp), format_exact_hp(max))
            }
            _ => String::new(),
        };
        let real_shield_disp =
            calc_shield_display(self.boss_live.real_shield, self.boss_live.real_shield_max);
        let fake_shield_disp =
            calc_shield_display(self.boss_live.fake_shield, self.boss_live.fake_shield_max);
        let has_any_shield =
            real_shield_disp.is_some() || (split && fake_shield_disp.is_some());

        let split_real_text = format_split_hp_text(
            "真",
            real_pct,
            self.boss_live.real_hp,
            self.boss_live.real_hp_max,
            real_shield_disp.as_ref(),
        );
        let split_fake_text = format_split_hp_text(
            "假",
            fake_pct,
            self.boss_live.fake_hp,
            self.boss_live.fake_hp_max,
            fake_shield_disp.as_ref(),
        );

        let tick_entries = marker_entries.clone();
        let show_left_name = w_px >= 420.0;

        Some(
            div()
                .absolute()
                .left(px(x_px))
                .top(px(y_px))
                .w(px(w_px))
                .flex()
                .flex_col()
                // Row 1: Fixed-height Top Zone (Floating marker % badges + collision-avoided Qi pill)
                // Always exact same height in Config & Combat modes so HP track never jumps vertically!
                .child(
                    div()
                        .relative()
                        .w_full()
                        .h(px(top_zone_h))
                        // Collision-avoided Qi / Exhaustion Pill
                        .when(show_qi_pill, |zone| {
                            zone.child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left(px(qi_left))
                                    .w(px(qi_pill_w))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(1.5))
                                            .rounded(px(999.0))
                                            .bg(hud.bg_panel_deep)
                                            .border_1()
                                            .border_color(if self.boss_live.qi_weak {
                                                hud.alert_amber
                                            } else {
                                                hud.accent_jade
                                            })
                                            .font_family(MONO_FONT)
                                            .text_size(px(qi_font))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(if self.boss_live.qi_weak {
                                                hud.alert_amber
                                            } else {
                                                hud.accent_jade
                                            })
                                            .child(qi_pill),
                                    ),
                            )
                        })
                        // Floating Marker % Badges positioned directly above each vertical tick line
                        .children(marker_entries.into_iter().map(
                            |(id, pct, pos, is_real, cur_hp_pct, is_dragging)| {
                                let center_x = pos * w_px;
                                let badge_left =
                                    (center_x - badge_w * 0.5).clamp(0.0, (w_px - badge_w).max(0.0));
                                let delta = if self.boss_live.has_live_boss {
                                    cur_hp_pct - pct
                                } else {
                                    99.0
                                };
                                let (bg_col, border_col, text_col) = if is_dragging {
                                    (hud.accent_gold, rgba(0xFFF0_A8FF), rgba(0x0E11_16FF))
                                } else if delta <= 0.0 {
                                    (rgba(0x1218_20CC), rgba(0x94A3_B888), rgba(0xCBD5_E1AA))
                                } else if delta <= 5.0 {
                                    (rgba(0x521F_08EB), hud.alert_amber, rgba(0xFFF2_D6FF))
                                } else {
                                    (rgba(0x0E11_16E0), hud.accent_gold, hud.accent_gold)
                                };
                                let id_drag = id.clone();
                                let id_rm = id;
                                let tx_rm = tx_root.clone();

                                div()
                                    .absolute()
                                    .bottom(px(1.0))
                                    .left(px(badge_left))
                                    .w(px(badge_w))
                                    .h(px(badge_h))
                                    .rounded(px(3.0))
                                    .bg(bg_col)
                                    .border_1()
                                    .border_color(border_col)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .font_family(MONO_FONT)
                                    .text_size(px(badge_font))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(text_col)
                                    .when(!locked, |b| {
                                        b.cursor_ew_resize()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.active_marker_drag =
                                                        Some(ActiveMarkerDrag {
                                                            id: id_drag.clone(),
                                                            split,
                                                            is_real,
                                                            percent: pct,
                                                        });
                                                    cx.notify();
                                                }),
                                            )
                                            .on_mouse_down(MouseButton::Right, move |_, _, cx| {
                                                cx.stop_propagation();
                                                let _ = tx_rm.send_blocking(
                                                    AppCommand::RemoveBossMarker(id_rm.clone()),
                                                );
                                            })
                                    })
                                    .child(format_marker_pct(pct))
                            },
                        )),
                )
                // Row 2: Main HP Track (matches game's red HP bar 1:1; side grips sit OUTSIDE
                // via absolute positioning so width & position never shift by even 1px on Alt+L!)
                .child(
                    div()
                        .relative()
                        .mt(px(3.0))
                        .w_full()
                        .h(px(track_h))
                        // Left width resize grip (overlaid OUTSIDE left edge in Config Mode only)
                        .when(!locked, |row| {
                            row.child(
                                div()
                                    .absolute()
                                    .top(px(-2.0))
                                    .bottom(px(-2.0))
                                    .left(px(-14.0))
                                    .w(px(14.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_ew_resize()
                                    .text_size(px(11.0 * ctl_s))
                                    .text_color(hud.accent_jade)
                                    .child("⋮")
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                            cx.stop_propagation();
                                            this.begin_drag(DragTarget::ResizeBossHpLeft, ev);
                                        }),
                                    ),
                            )
                        })
                        // Right width resize grip (overlaid OUTSIDE right edge in Config Mode only)
                        .when(!locked, |row| {
                            row.child(
                                div()
                                    .absolute()
                                    .top(px(-2.0))
                                    .bottom(px(-2.0))
                                    .right(px(-14.0))
                                    .w(px(14.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_ew_resize()
                                    .text_size(px(11.0 * ctl_s))
                                    .text_color(hud.accent_jade)
                                    .child("⋮")
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                            cx.stop_propagation();
                                            this.begin_drag(DragTarget::ResizeBossHpRight, ev);
                                        }),
                                    ),
                            )
                        })
                        // Inner Red HP Track (100% of w_px x track_h)
                        .child(
                            div()
                                .relative()
                                .size_full()
                                .rounded(px(2.0))
                                .overflow_hidden()
                                .bg(hud.bg_panel_deep)
                                .border_1()
                                .border_color(if approaching_marker {
                                    hud.alert_amber
                                } else if has_any_shield {
                                    rgba(0xFACC_15EE)
                                } else if !locked {
                                    hud.accent_jade
                                } else {
                                    hud.border
                                })
                                .when(!locked, |el| {
                                    el.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                                            cx.stop_propagation();
                                            this.begin_drag(DragTarget::MoveBossHp, ev);
                                        }),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Right,
                                        cx.listener(move |this, ev: &MouseDownEvent, _, cx| {
                                            cx.stop_propagation();
                                            this.handle_boss_hp_right_click(
                                                f32::from(ev.position.x),
                                                split,
                                            );
                                        }),
                                    )
                                })
                                .when(!split, |el| {
                                    let shield_active = real_shield_disp.is_some();
                                    el.child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left_0()
                                            .w(gpui::relative((real_pct / 100.0).clamp(0.0, 1.0)))
                                            .bg(rgb(self.theme.boss_hp_real_rgb())),
                                    )
                                    // Golden-yellow Boss shield bar shrinking symmetrically from both sides toward center
                                    .when_some(real_shield_disp.as_ref(), |d, (spct, _)| {
                                        let (left, w) = calc_centered_shield_span(*spct, 0.0, 1.0);
                                        d.child(render_centered_shield_bar(left, w))
                                    })
                                    // Boss name anchored cleanly on the left when wide enough
                                    .when(show_left_name, |d| {
                                        d.child(
                                            div()
                                                .absolute()
                                                .top_0()
                                                .bottom_0()
                                                .left(px(8.0))
                                                .flex()
                                                .items_center()
                                                .child(
                                                    div()
                                                        .when(shield_active, |name_pill| {
                                                            name_pill
                                                                .px(px(5.0))
                                                                .rounded(px(2.0))
                                                                .bg(rgba(0x0B0E_1494))
                                                        })
                                                        .text_size(px(name_font))
                                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                                        .text_color(hud.text_primary)
                                                        .child(self.boss_live.boss_name.clone()),
                                                ),
                                        )
                                    })
                                    // Percentage + exact HP (and `/ shield% (cur / max)` when active) dead-center
                                    .child(
                                        div()
                                            .relative()
                                            .size_full()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(5.5))
                                                    .font_family(MONO_FONT)
                                                    .when(shield_active, |scrim| {
                                                        scrim
                                                            .px(px(7.0))
                                                            .rounded(px(3.0))
                                                            .bg(rgba(0x0B0E_14AA))
                                                    })
                                                    .when(shield_active, |d| {
                                                        d.child(
                                                            div()
                                                                .font_family(
                                                                    self.theme.font_family.clone(),
                                                                )
                                                                .text_size(px(hp_font))
                                                                .font_weight(
                                                                    gpui::FontWeight::SEMIBOLD,
                                                                )
                                                                .text_color(rgba(0xFECA_CAFF))
                                                                .child("气血"),
                                                        )
                                                    })
                                                    .child(
                                                        div()
                                                            .text_size(px(pct_font))
                                                            .font_weight(gpui::FontWeight::BOLD)
                                                            .text_color(if approaching_marker {
                                                                hud.alert_amber
                                                            } else {
                                                                hud.accent_gold
                                                            })
                                                            .child(format!("{real_pct:.1}%")),
                                                    )
                                                    .when(!exact_hp_text.is_empty(), |d| {
                                                        d.child(
                                                            div()
                                                                .text_size(px(hp_font))
                                                                .font_weight(
                                                                    gpui::FontWeight::MEDIUM,
                                                                )
                                                                .text_color(hud.text_primary)
                                                                .child(format!(
                                                                    "({exact_hp_text})"
                                                                )),
                                                        )
                                                    })
                                                    .when_some(
                                                        real_shield_disp.as_ref(),
                                                        |d, (spct, sexact)| {
                                                            d.child(
                                                                div()
                                                                    .text_size(px(pct_font))
                                                                    .font_weight(
                                                                        gpui::FontWeight::BOLD,
                                                                    )
                                                                    .text_color(rgba(0xFDE0_47CC))
                                                                    .child("/"),
                                                            )
                                                            .child(
                                                                div()
                                                                    .font_family(
                                                                        self.theme
                                                                            .font_family
                                                                            .clone(),
                                                                    )
                                                                    .text_size(px(hp_font))
                                                                    .font_weight(
                                                                        gpui::FontWeight::SEMIBOLD,
                                                                    )
                                                                    .text_color(rgba(0xFDE0_47FF))
                                                                    .child("护盾"),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(pct_font))
                                                                    .font_weight(
                                                                        gpui::FontWeight::BOLD,
                                                                    )
                                                                    .text_color(rgba(0xFDE0_47FF))
                                                                    .child(format!("{spct:.1}%")),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(hp_font))
                                                                    .font_weight(
                                                                        gpui::FontWeight::MEDIUM,
                                                                    )
                                                                    .text_color(rgba(0xFEF9_C3FF))
                                                                    .child(format!("({sexact})")),
                                                            )
                                                        },
                                                    ),
                                            ),
                                    )
                                })
                                .when(split, |el| {
                                    let left_w = ((real_pct / 100.0) * 0.5).clamp(0.0, 0.5);
                                    let right_w = ((fake_pct / 100.0) * 0.5).clamp(0.0, 0.5);
                                    let real_has_shield = real_shield_disp.is_some();
                                    let fake_has_shield = fake_shield_disp.is_some();
                                    el.child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5 - left_w))
                                            .w(gpui::relative(left_w))
                                            .bg(rgb(self.theme.boss_hp_real_rgb())),
                                    )
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5))
                                            .w(gpui::relative(right_w))
                                            .bg(rgb(self.theme.boss_hp_fake_rgb())),
                                    )
                                    .when_some(real_shield_disp.as_ref(), |d, (spct, _)| {
                                        let (left, w) = calc_centered_shield_span(*spct, 0.0, 0.5);
                                        d.child(render_centered_shield_bar(left, w))
                                    })
                                    .when_some(fake_shield_disp.as_ref(), |d, (spct, _)| {
                                        let (left, w) = calc_centered_shield_span(*spct, 0.5, 0.5);
                                        d.child(render_centered_shield_bar(left, w))
                                    })
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5))
                                            .w(px(2.0))
                                            .bg(hud.accent_gold),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .size_full()
                                            .flex()
                                            .items_center()
                                            .font_family(MONO_FONT)
                                            .text_size(px(hp_font))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(hud.text_primary)
                                            .child(
                                                div()
                                                    .w(gpui::relative(0.5))
                                                    .flex()
                                                    .justify_center()
                                                    .child(
                                                        div()
                                                            .when(real_has_shield, |s| {
                                                                s.px(px(6.0))
                                                                    .rounded(px(3.0))
                                                                    .bg(rgba(0x0B0E_14AA))
                                                            })
                                                            .child(split_real_text),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .w(gpui::relative(0.5))
                                                    .flex()
                                                    .justify_center()
                                                    .child(
                                                        div()
                                                            .when(fake_has_shield, |s| {
                                                                s.px(px(6.0))
                                                                    .rounded(px(3.0))
                                                                    .bg(rgba(0x0B0E_14AA))
                                                            })
                                                            .child(split_fake_text),
                                                    ),
                                            ),
                                    )
                                })
                                // High-contrast vertical threshold marker ticks slicing across the HP bar
                                .children(tick_entries.into_iter().map(
                                    |(_, pct, pos, _, cur_hp_pct, is_dragging)| {
                                        let delta = if self.boss_live.has_live_boss {
                                            cur_hp_pct - pct
                                        } else {
                                            99.0
                                        };
                                        let core_color = if is_dragging {
                                            rgba(0xFFF0_A8FF)
                                        } else if delta <= 0.0 {
                                            rgba(0x94A3_B899)
                                        } else if delta <= 5.0 {
                                            hud.alert_amber
                                        } else {
                                            hud.accent_gold
                                        };
                                        let tick_left =
                                            (pos * w_px - 2.0).clamp(0.0, (w_px - 4.0).max(0.0));
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(px(tick_left))
                                            .w(px(4.0))
                                            .bg(rgba(0x0000_0099))
                                            .flex()
                                            .justify_center()
                                            .child(div().w(px(2.0)).h_full().bg(core_color))
                                    },
                                )),
                        ),
                )
                // Row 2.5: Compact secondary sub-bars BELOW the game's cyan Qi bar gap
                // (never alters Row 1 or Row 2 vertical position!)
                .when(!self.boss_live.secondary_bars.is_empty(), |el| {
                    el.child(render_secondary_bars_row(
                        &self.boss_live.secondary_bars,
                        w_px,
                        track_h,
                        (boss_scale * ctl_s).clamp(0.85, 1.60),
                        hud,
                    ))
                })
                // Row 3: Config-only mini strip BELOW the HP track (disappears completely in Combat
                // Mode so the game's cyan Qi bar below stays 100% unobstructed and HP track never jumps!)
                .when(!locked, |el| {
                    el.child(
                        div()
                            .mt(px(5.0))
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0 * ctl_s))
                                    .when(!self.boss_live.has_live_boss, |d| {
                                        d.child(
                                            hud_pill_scaled(
                                                if split { "双血条" } else { "单血条" },
                                                split,
                                                hud,
                                                ctl_s,
                                            )
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.boss_preview_split = Some(!split);
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                    })
                                    .child(self.render_scale_controls(
                                        WidgetKind::BossHp,
                                        boss_scale,
                                        cx,
                                    )),
                            )
                            .child(
                                div()
                                    .px(px(7.0 * ctl_s))
                                    .py(px(2.0 * ctl_s))
                                    .rounded(px(4.0 * ctl_s))
                                    .bg(hud.bg_panel_deep)
                                    .border_1()
                                    .border_color(hud.border)
                                    .text_size(px(10.0 * ctl_s))
                                    .text_color(hud.text_secondary)
                                    .child("右键血条：空白处增标记 / 标记处删除 · 拖数字微调"),
                            ),
                    )
                }),
        )
    }
    fn compute_combat_hotzone(&self) -> CombatHotZone {
        if !self.layout.show_dps || self.demo_mode {
            return CombatHotZone::default();
        }
        let has_fight = self.dps_live.current.is_some() || !self.dps_live.history.is_empty();
        if !has_fight {
            return CombatHotZone::default();
        }

        let wl = self.layout.dps;
        let s = wl.scale;
        let x_px = wl.x_px(self.screen_w);
        let y_px = wl.y_px(self.screen_h);
        let w_px = wl.w_px(self.screen_w);
        let header_h = 32.0 * s;

        let active_title_len = self
            .selected_history_idx
            .and_then(|i| self.dps_live.history.get(i))
            .or(self.dps_live.current.as_ref())
            .or_else(|| self.dps_live.history.last())
            .map(|f| f.title.chars().count())
            .unwrap_or(6);
        let est_title_w = ((active_title_len as f32) * (13.0 * s) + 56.0 * s)
            .clamp((130.0 * s).min(w_px * 0.72), (w_px * 0.74).max(130.0 * s));

        let title_rect = Some(LogicalRect {
            left: x_px,
            top: y_px,
            right: x_px + est_title_w,
            bottom: y_px + header_h + 2.0 * s,
        });

        let dropdown_rect = if self.fight_menu_open {
            let items = build_fight_menu_items(
                self.dps_live.current.as_ref(),
                &self.dps_live.history,
                self.selected_history_idx,
            );
            let shown = items.len().clamp(1, 12);
            let dropdown_w = (w_px * 0.88).clamp((240.0 * s).min(w_px), w_px);
            let extra_hint = if items.len() <= 1 { 26.0 * s } else { 0.0 };
            let dropdown_h = (shown as f32) * (31.0 * s) + 16.0 * s + extra_hint;
            Some(LogicalRect {
                left: x_px,
                top: y_px + header_h - 2.0,
                right: x_px + dropdown_w,
                bottom: y_px + header_h + dropdown_h + 6.0 * s,
            })
        } else {
            None
        };

        CombatHotZone {
            title_rect,
            dropdown_rect,
        }
    }

    fn render_fight_menu_dropdown(&self, cx: &mut Context<Self>) -> Option<gpui::Div> {
        if !self.fight_menu_open || !self.layout.show_dps || self.demo_mode {
            return None;
        }
        let items = build_fight_menu_items(
            self.dps_live.current.as_ref(),
            &self.dps_live.history,
            self.selected_history_idx,
        );
        if items.is_empty() {
            return None;
        }

        let hud = self.hud;
        let wl = self.layout.dps;
        let s = wl.scale;
        let sp = |v: f32| px(v * s);
        let x_px = wl.x_px(self.screen_w);
        let y_px = wl.y_px(self.screen_h);
        let w_px = wl.w_px(self.screen_w);
        let dropdown_w = (w_px * 0.88).clamp((240.0 * s).min(w_px), w_px);
        let single_only = items.len() <= 1;

        Some(
            div()
                .absolute()
                .left(px(x_px))
                .top(px(y_px + 31.0 * s))
                .w(px(dropdown_w))
                .p(sp(5.0))
                .rounded(sp(6.0))
                .bg(hud.bg_panel_deep)
                .border_1()
                .border_color(hud.accent_gold)
                .flex()
                .flex_col()
                .gap(sp(2.5))
                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                .children(items.into_iter().take(12).map(|item| {
                    let target_sel = item.selection;
                    let active = item.is_active;
                    div()
                        .h(sp(28.0))
                        .px(sp(7.0))
                        .rounded(sp(4.0))
                        .cursor_pointer()
                        .bg(if active {
                            rgba(0xE8C4_7C28)
                        } else {
                            rgba(0xFFFF_FF08)
                        })
                        .border_1()
                        .border_color(if active {
                            hud.accent_gold
                        } else {
                            rgba(0xFFFF_FF10)
                        })
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(sp(6.0))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .on_mouse_up(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                cx.stop_propagation();
                                this.selected_history_idx = target_sel;
                                this.fight_menu_open = false;
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(sp(6.0))
                                .overflow_hidden()
                                .child(
                                    div()
                                        .px(sp(4.5))
                                        .py(sp(1.0))
                                        .rounded(sp(3.0))
                                        .bg(if active {
                                            rgba(0xE8C4_7C38)
                                        } else {
                                            rgba(0x52C4_B828)
                                        })
                                        .font_family(MONO_FONT)
                                        .text_size(sp(10.0))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(if active {
                                            hud.accent_gold
                                        } else {
                                            hud.accent_jade
                                        })
                                        .child(item.badge),
                                )
                                .child(
                                    div()
                                        .text_size(sp(11.5))
                                        .font_weight(if active {
                                            gpui::FontWeight::SEMIBOLD
                                        } else {
                                            gpui::FontWeight::MEDIUM
                                        })
                                        .text_color(if active {
                                            hud.accent_gold
                                        } else {
                                            hud.text_primary
                                        })
                                        .child(item.title),
                                ),
                        )
                        .child(
                            div()
                                .font_family(MONO_FONT)
                                .text_size(sp(10.5))
                                .text_color(hud.text_secondary)
                                .child(item.duration),
                        )
                }))
                .when(single_only, |menu| {
                    menu.child(
                        div()
                            .px(sp(6.0))
                            .pt(sp(3.0))
                            .border_t_1()
                            .border_color(hud.border)
                            .text_size(sp(10.0))
                            .text_color(hud.text_secondary)
                            .child("重开或团灭后自动归档新场次 · 右键标题可快速切换"),
                    )
                }),
        )
    }
}

impl Render for OverlayCanvasView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.pending_blur {
            self.pending_blur = false;
            window.blur(cx);
        }
        let locked = self.locked;
        let font = self.theme.font_family.clone();

        if let Ok(mut hz) = self.combat_hotzone.lock() {
            *hz = self.compute_combat_hotzone();
        }

        div()
            .relative()
            .size_full()
            .font_family(font)
            .text_color(self.hud.text_primary)
            // Always 100% transparent canvas background in BOTH Combat & Config modes
            // so the live game remains completely visible behind all 3 panels.
            .bg(gpui::transparent_black())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    if this.fight_menu_open {
                        this.fight_menu_open = false;
                        cx.notify();
                    }
                }),
            )
            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                this.handle_mouse_move(ev, cx);
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _, cx| {
                    this.handle_mouse_up(cx);
                }),
            )
            .when(!locked, |el| el.child(self.render_config_bar(cx)))
            .when(self.layout.show_dps, |el| {
                el.child(self.render_dps_widget(cx))
            })
            .when(self.layout.show_buff, |el| {
                if let Some(w) = self.render_buff_widget(cx) {
                    el.child(w)
                } else {
                    el
                }
            })
            .when(self.layout.show_boss_hp, |el| {
                if let Some(w) = self.render_boss_hp_widget(cx) {
                    el.child(w)
                } else {
                    el
                }
            })
            .when_some(self.render_fight_menu_dropdown(cx), |el, menu| {
                el.child(menu)
            })
    }
}

fn hud_pill_scaled(
    label: impl Into<String>,
    active: bool,
    hud: HudTheme,
    scale: f32,
) -> gpui::Div {
    let s = scale.clamp(0.8, 1.8);
    div()
        .px(px(6.5 * s))
        .py(px(2.0 * s))
        .rounded(px(4.0 * s))
        .cursor_pointer()
        .text_size(px(10.5 * s))
        .bg(if active {
            rgba(0x52C4_B844)
        } else {
            rgba(0xFFFF_FF10)
        })
        .border_1()
        .border_color(if active { hud.accent_jade } else { hud.border })
        .text_color(if active {
            hud.text_primary
        } else {
            hud.text_secondary
        })
        .child(label.into())
}

fn format_duration(secs: f64) -> String {
    let clean = if secs.is_finite() {
        secs.max(0.0)
    } else {
        0.0
    };
    let tenths = (clean * 10.0).round() as u64;
    let mins = tenths / 600;
    let rem = tenths % 600;
    format!("{mins:02}:{:02}.{}", rem / 10, rem % 10)
}

fn format_compact(val: f64) -> String {
    if val >= 100_000_000.0 {
        format!("{:.2}亿", val / 100_000_000.0)
    } else if val >= 10_000.0 {
        format!("{:.1}万", val / 10_000.0)
    } else {
        format!("{:.0}", val)
    }
}

fn format_compact_hp(val: f64) -> String {
    let clean = if val.is_finite() { val.max(0.0) } else { 0.0 };
    if clean >= 100_000_000.0 {
        format!("{:.2}亿", clean / 100_000_000.0)
    } else if clean >= 1_000_000.0 {
        format!("{:.0}万", clean / 10_000.0)
    } else if clean >= 10_000.0 {
        format!("{:.1}万", clean / 10_000.0)
    } else {
        format!("{:.0}", clean)
    }
}

fn format_secondary_bar_text(bar: &SecondaryHpBar) -> String {
    let pct = if bar.pct.is_finite() {
        bar.pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    format!("{} · {:.1}% ({})", bar.label, pct, format_compact_hp(bar.hp))
}

fn render_secondary_bars_row(
    bars: &[SecondaryHpBar],
    w_px: f32,
    track_h: f32,
    scale: f32,
    hud: HudTheme,
) -> gpui::Div {
    let sub_h = (16.0 * scale).clamp(14.0, 22.0);
    let sub_font = (sub_h * 0.64).clamp(9.5, 13.0);
    let gap_top = (track_h * 1.15).max(16.0);

    div()
        .w(px(w_px))
        .mt(px(gap_top))
        .flex()
        .items_center()
        .gap(px(6.0))
        .children(bars.iter().take(4).map(|bar| {
            let fill_rgb = match bar.kind {
                SecondaryBarKind::Add => 0xd9534f,
                SecondaryBarKind::HealTarget => 0x38b28b,
                SecondaryBarKind::Mechanic => 0x9b6bd6,
            };
            let fill_ratio = if bar.pct.is_finite() {
                (bar.pct / 100.0).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            let shield_ratio = bar
                .shield_pct
                .filter(|sp| sp.is_finite() && *sp > 0.0 && bar.shield > 0.5)
                .map(|sp| (sp / 100.0).clamp(0.0, 1.0) as f32);
            let text = format_secondary_bar_text(bar);

            div()
                .relative()
                .flex_1()
                .min_w_0()
                .h(px(sub_h))
                .rounded(px(3.0))
                .overflow_hidden()
                .bg(rgba(0x0E11_16C8))
                .border_1()
                .border_color(rgb_alpha(fill_rgb, 0.78))
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .left_0()
                        .w(gpui::relative(fill_ratio))
                        .bg(rgb_alpha(fill_rgb, 0.85)),
                )
                .when_some(shield_ratio, |d, sr| {
                    d.child(
                        div()
                            .absolute()
                            .top_0()
                            .left_0()
                            .w(gpui::relative(sr))
                            .h(px(2.0))
                            .bg(rgba(0xFDE0_47EE)),
                    )
                })
                .child(
                    div()
                        .relative()
                        .size_full()
                        .px(px(5.0))
                        .flex()
                        .items_center()
                        .justify_center()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .font_family(MONO_FONT)
                        .text_size(px(sub_font))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(hud.text_primary)
                        .child(text),
                )
        }))
}

fn format_rate(val: f64) -> String {
    if val >= 10_000.0 {
        format!("{:.2}万", val / 10_000.0)
    } else {
        format!("{:.0}", val)
    }
}

fn format_qi_cells(
    qi_total: Option<f64>,
    qi_dps: Option<f64>,
    has_duration: bool,
) -> (String, String) {
    let total_str = match qi_total {
        Some(v) => format_compact(v),
        None => "—".to_string(),
    };
    let rate_str = match qi_dps {
        Some(v) if has_duration => format_rate(v),
        Some(_) => "---".to_string(),
        None => "—".to_string(),
    };
    (total_str, rate_str)
}

fn format_exact_hp(val: f64) -> String {
    let n = val.max(0.0).round() as u64;
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn calc_shield_display(cur: Option<f64>, max: Option<f64>) -> Option<(f32, String)> {
    let (c, m) = (cur?, max?);
    if !c.is_finite() || !m.is_finite() || c <= 0.5 || m <= 0.5 {
        return None;
    }
    let pct = ((c / m).clamp(0.0, 1.0) * 100.0) as f32;
    let exact = format!("{} / {}", format_exact_hp(c), format_exact_hp(m));
    Some((pct, exact))
}

/// Computes `(left, width)` in relative `[0.0, 1.0]` coordinates so the golden shield bar
/// shrinks symmetrically from BOTH edges toward the center of `[span_start, span_start + span_width]`.
fn calc_centered_shield_span(pct: f32, span_start: f32, span_width: f32) -> (f32, f32) {
    let ratio = (pct / 100.0).clamp(0.0, 1.0);
    let w = (ratio * span_width).clamp(0.0, span_width);
    let left = span_start + (span_width - w) * 0.5;
    (left, w)
}

fn render_centered_shield_bar(left: f32, w: f32) -> gpui::Div {
    div()
        .absolute()
        .top_0()
        .bottom_0()
        .left(gpui::relative(left))
        .w(gpui::relative(w))
        .bg(rgba(0xD493_12B8))
        .child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .right_0()
                .h(px(2.0))
                .bg(rgba(0xFDE0_47F0)),
        )
        .child(
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .left_0()
                .w(px(2.0))
                .bg(rgba(0xFEF0_8AFF)),
        )
        .child(
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .right_0()
                .w(px(2.0))
                .bg(rgba(0xFEF0_8AFF)),
        )
}

/// Partitions active buff cards into `(self_buffs, boss_debuffs)` while preserving order.
fn partition_buff_cards<'a>(
    cards: &'a [ActiveBuffCard],
) -> (Vec<&'a ActiveBuffCard>, Vec<&'a ActiveBuffCard>) {
    let mut self_cards = Vec::new();
    let mut boss_cards = Vec::new();
    for card in cards {
        if card.is_boss {
            boss_cards.push(card);
        } else {
            self_cards.push(card);
        }
    }
    (self_cards, boss_cards)
}

fn render_buff_section_header(is_boss: bool, count: usize, scale: f32) -> gpui::Div {
    let sp = |v: f32| px(v * scale);
    let (dot_col, text_col, line_col, title) = if is_boss {
        (
            rgba(0xF973_16FF),
            rgba(0xFDBA_74EE),
            rgba(0xF973_1648),
            format!("首领减益 ({count})"),
        )
    } else {
        (
            rgba(0x52C4_B8FF),
            rgba(0x7EE8_DCEE),
            rgba(0x52C4_B83D),
            format!("自身增益 ({count})"),
        )
    };
    div()
        .h(sp(15.0))
        .px(sp(3.0))
        .flex()
        .items_center()
        .gap(sp(5.0))
        .child(
            div()
                .w(sp(5.5))
                .h(sp(5.5))
                .rounded(if is_boss { sp(1.0) } else { sp(3.0) })
                .bg(dot_col),
        )
        .child(
            div()
                .text_size(sp(10.0))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(text_col)
                .child(title),
        )
        .child(div().flex_1().h(px(1.0)).bg(line_col))
}

fn render_buff_card(card: &ActiveBuffCard, hud: HudTheme, scale: f32) -> gpui::Div {
    let sp = |v: f32| px(v * scale);
    let progress = if card.remaining_known {
        (card.remaining_secs / card.duration_secs).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let urgent_red = card.remaining_known && card.remaining_secs < 3.0;
    let warn_amber = card.remaining_known && !urgent_red && card.remaining_secs < 6.0;

    let (card_bg, bar_color, border_col, time_color, track_bg, badge_bg, badge_border, badge_fg, badge_label, detail_fg) =
        if card.is_boss {
            let bar = if urgent_red {
                hud.alert_red
            } else if warn_amber {
                rgba(0xFBBF_24FF)
            } else {
                rgba(0xF973_16FF)
            };
            let border = if urgent_red {
                hud.alert_red
            } else if warn_amber {
                rgba(0xFBBF_2499)
            } else {
                rgba(0xF973_1670)
            };
            let time = if urgent_red {
                hud.alert_red
            } else if warn_amber {
                rgba(0xFBBF_24FF)
            } else {
                hud.text_primary
            };
            (
                rgba(0x2210_11CC),
                bar,
                border,
                time,
                rgba(0xF973_1622),
                rgba(0xF973_1638),
                rgba(0xF973_1688),
                rgba(0xFDBA_74FF),
                "首领",
                rgba(0xFDBA_74BB),
            )
        } else {
            let bar = if urgent_red {
                hud.alert_red
            } else if warn_amber {
                hud.alert_amber
            } else {
                hud.accent_jade
            };
            let border = if urgent_red {
                hud.alert_red
            } else if warn_amber {
                hud.alert_amber
            } else {
                rgba(0x52C4_B852)
            };
            let time = if urgent_red {
                hud.alert_red
            } else if warn_amber {
                hud.alert_amber
            } else {
                hud.text_primary
            };
            (
                rgba(0x0C15_1BC4),
                bar,
                border,
                time,
                rgba(0xFFFF_FF18),
                rgba(0x52C4_B82C),
                rgba(0x52C4_B866),
                rgba(0x7EE8_DCFF),
                "自身",
                hud.text_secondary,
            )
        };

    let title_str = match card.stacks {
        Some(st) if st > 1 => format!("{} ×{st}", card.title),
        _ => card.title.clone(),
    };

    div()
        .h(sp(42.0))
        .px(sp(9.5))
        .rounded(sp(5.0))
        .bg(card_bg)
        .border_1()
        .border_color(border_col)
        .flex()
        .flex_col()
        .justify_center()
        .gap(sp(4.5))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(sp(6.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(sp(5.0))
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(sp(3.5))
                                .h(sp(16.0))
                                .rounded(sp(2.0))
                                .bg(bar_color),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .whitespace_nowrap()
                                .px(sp(4.5))
                                .py(sp(0.5))
                                .rounded(sp(3.0))
                                .bg(badge_bg)
                                .border_1()
                                .border_color(badge_border)
                                .text_size(sp(9.5))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(badge_fg)
                                .child(badge_label),
                        )
                        .child(
                            div()
                                .whitespace_nowrap()
                                .text_size(sp(12.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(hud.text_primary)
                                .child(title_str),
                        )
                        .when(card.is_boss && card.own_only, |row| {
                            row.child(
                                div()
                                    .flex_shrink_0()
                                    .whitespace_nowrap()
                                    .px(sp(4.0))
                                    .py(sp(0.5))
                                    .rounded(sp(3.0))
                                    .bg(rgba(0xE8C4_7C33))
                                    .border_1()
                                    .border_color(rgba(0xE8C4_7C88))
                                    .text_size(sp(9.5))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(hud.accent_gold)
                                    .child("仅我"),
                            )
                        })
                        .when(!card.detail.is_empty(), |row| {
                            row.child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_size(sp(10.5))
                                    .text_color(detail_fg)
                                    .child(card.detail.clone()),
                            )
                        }),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .whitespace_nowrap()
                        .font_family(MONO_FONT)
                        .text_size(sp(13.5))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(if card.remaining_known {
                            time_color
                        } else {
                            hud.text_secondary
                        })
                        .child(if card.remaining_known {
                            format!("{:.1}s", card.remaining_secs)
                        } else {
                            "--".to_string()
                        }),
                ),
        )
        .child(
            div()
                .h(sp(3.0))
                .w_full()
                .rounded(sp(2.0))
                .bg(track_bg)
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .w(gpui::relative(progress))
                        .bg(bar_color),
                ),
        )
}

fn format_split_hp_text(
    side: &str,
    hp_pct: f32,
    hp: Option<f64>,
    hp_max: Option<f64>,
    shield: Option<&(f32, String)>,
) -> String {
    let hp_core = match (hp, hp_max) {
        (Some(cur), Some(max)) if max > 0.0 => {
            format!("{hp_pct:.1}% ({} / {})", format_exact_hp(cur), format_exact_hp(max))
        }
        _ => format!("{hp_pct:.1}%"),
    };
    match shield {
        Some((spct, sexact)) => format!("{side} 气血 {hp_core} / 护盾 {spct:.1}% ({sexact})"),
        None => format!("{side} {hp_core}"),
    }
}

fn sample_demo_fight() -> ArchivedFightSnapshot {
    ArchivedFightSnapshot {
        id: "demo".to_string(),
        title: "观澜使（挑战竞速）".to_string(),
        difficulty_mode: "challenge".to_string(),
        duration_secs: Some(165.3),
        rdps_status: "estimated".to_string(),
        rows: vec![
            DpsCombatantRow {
                rank: 1,
                actor_id: None,
                name: "青衫剑客".to_string(),
                school_name: "积矩九剑".to_string(),
                school_rgb: 0x6fb3e8,
                total_damage: 11_420_000.0,
                dps: 69_086.0,
                rdps: 63_420.0,
                rdps_delta: -5_666.0,
                qi_total: None,
                qi_dps: None,
                is_mechanic: false,
                is_self: true,
            },
            DpsCombatantRow {
                rank: 2,
                actor_id: None,
                name: "长枪破阵".to_string(),
                school_name: "九曲惊神枪".to_string(),
                school_rgb: 0xe8d06f,
                total_damage: 9_850_000.0,
                dps: 59_588.0,
                rdps: 61_920.0,
                rdps_delta: 2_332.0,
                qi_total: None,
                qi_dps: None,
                is_mechanic: false,
                is_self: false,
            },
            DpsCombatantRow {
                rank: 3,
                actor_id: None,
                name: "陌刀断浪".to_string(),
                school_name: "十方破阵".to_string(),
                school_rgb: 0xe0703c,
                total_damage: 8_910_000.0,
                dps: 53_901.0,
                rdps: 56_810.0,
                rdps_delta: 2_909.0,
                qi_total: None,
                qi_dps: None,
                is_mechanic: false,
                is_self: false,
            },
            DpsCombatantRow {
                rank: 4,
                actor_id: None,
                name: "青囊素问".to_string(),
                school_name: "明川药典".to_string(),
                school_rgb: 0x7fd68a,
                total_damage: 1_940_000.0,
                dps: 11_736.0,
                rdps: 18_450.0,
                rdps_delta: 6_714.0,
                qi_total: None,
                qi_dps: None,
                is_mechanic: false,
                is_self: false,
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_scale_matches_1080p_2k_and_4k_resolutions() {
        assert!((auto_scale_for_screen(1920.0) - 1.00).abs() < 1e-6);
        assert!((auto_scale_for_screen(2560.0) - 1.20).abs() < 1e-6);
        assert!((auto_scale_for_screen(3072.0) - 1.30).abs() < 1e-6);
        assert!((auto_scale_for_screen(3840.0) - 1.50).abs() < 1e-6);
    }

    #[test]
    fn widget_scale_adjusts_width_proportionally_and_clamps() {
        let mut lay = OverlayLayout::default_for_screen(3840.0, 2160.0);
        assert!((lay.dps.scale - 1.50).abs() < 1e-6);
        // Boss HP starts at 1.00 (1:1 match to game's red HP bar height & width)
        assert!((lay.boss_hp.scale - 1.00).abs() < 1e-6);
        assert!((lay.boss_hp.w_px(3840.0) - 1367.0).abs() < 5.0);
        let w_before = lay.dps.w_px(3840.0);
        lay.dps.adjust_scale(0.10, 3840.0, 380.0, 920.0);
        assert!((lay.dps.scale - 1.60).abs() < 1e-6);
        assert!(lay.dps.w_px(3840.0) > w_before);
        // Independent scaling does not affect buff or boss_hp
        assert!((lay.buff.scale - 1.50).abs() < 1e-6);
        assert!((lay.boss_hp.scale - 1.00).abs() < 1e-6);
    }

    #[test]
    fn boss_hp_track_matches_native_game_red_bar_only() {
        // 4K@100% (3840x2160): game red HP bar = 1366x20px (excluding Qi bar)
        assert!((boss_hp_default_width(3840.0, 2160.0) - 1367.0).abs() < 2.0);
        assert!((boss_hp_base_track_height(2160.0) - 20.1).abs() < 0.2);
        // 4K@125% (3072x1728 logical): 16.07 logical * 1.25 DPI = 20.09px physical!
        assert!((boss_hp_base_track_height(1728.0) * 1.25 - 20.1).abs() < 0.2);
        // 4K@150% (2560x1440 logical): 13.5 logical * 1.50 DPI = 20.25px physical!
        assert!((boss_hp_base_track_height(1440.0) * 1.50 - 20.25).abs() < 0.2);
    }

    #[test]
    fn right_click_boss_hp_adds_on_empty_and_removes_on_existing_marker() {
        let markers = vec![
            BossHpMarker {
                id: "m_80".to_string(),
                percent: 80.0,
            },
            BossHpMarker {
                id: "m_30".to_string(),
                percent: 30.0,
            },
        ];
        // Track spans x = 100..1100 (width = 1000)
        // Right-click empty spot at 55% (x = 650) -> Add(55.0)
        assert_eq!(
            resolve_boss_marker_right_click(650.0, 100.0, 1000.0, false, &markers),
            Some(MarkerRightClickAction::Add(55.0))
        );
        // Right-click near 80% marker (x = 900, click at 907 within 12px) -> Remove("m_80")
        assert_eq!(
            resolve_boss_marker_right_click(907.0, 100.0, 1000.0, false, &markers),
            Some(MarkerRightClickAction::Remove("m_80".to_string()))
        );
        // Split mode: 80% sits at real=10% (x=200) and fake=90% (x=1000)
        assert_eq!(
            resolve_boss_marker_right_click(204.0, 100.0, 1000.0, true, &markers),
            Some(MarkerRightClickAction::Remove("m_80".to_string()))
        );
        // Split mode empty spot at x = 850 (rel=0.75 -> fake 50%) -> Add(50.0)
        assert_eq!(
            resolve_boss_marker_right_click(850.0, 100.0, 1000.0, true, &markers),
            Some(MarkerRightClickAction::Add(50.0))
        );
    }

    #[test]
    fn migrates_v2_and_legacy_v1_layouts_to_v3() {
        let dir = std::env::temp_dir().join(format!(
            "yysls_layout_mig_{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = fs::create_dir_all(&dir);
        let legacy = serde_json::json!({
            "schemaVersion": 1,
            "dps": { "x": 38.4, "y": 432.0, "w": 468.0 },
            "buff": { "x": 3400.0, "y": 432.0, "w": 296.0 },
            "bossHp": { "x": 1620.0, "y": 90.0, "w": 600.0 },
            "showDps": true,
            "showBuff": false,
            "showBossHp": true
        });
        fs::write(dir.join("overlay-layout.json"), legacy.to_string()).unwrap();
        let (loaded, existed) = OverlayLayout::load_or_default(&dir, 3840.0, 2160.0);
        assert!(existed);
        assert_eq!(loaded.schema_version, 3);
        assert!((loaded.dps.x_pct - 0.01).abs() < 1e-3);
        assert!((loaded.dps.y_pct - 0.20).abs() < 1e-3);
        assert!((loaded.dps.scale - 1.50).abs() < 1e-6);
        assert!((loaded.boss_hp.scale - 1.00).abs() < 1e-6);
        assert!(!loaded.show_buff);

        // Also test v2 -> v3 migration preserves DPS/Buff scale and strips inner Boss HP grip pad
        let v2 = serde_json::json!({
            "schemaVersion": 2,
            "dps": { "xPct": 0.02, "yPct": 0.25, "wPct": 0.22, "scale": 1.3 },
            "buff": { "xPct": 0.80, "yPct": 0.25, "wPct": 0.14, "scale": 1.3 },
            "bossHp": { "xPct": 0.30, "yPct": 0.05, "wPct": 0.38, "scale": 1.3 },
            "showDps": true,
            "showBuff": true,
            "showBossHp": true
        });
        fs::write(dir.join("overlay-layout.json"), v2.to_string()).unwrap();
        let (migrated, existed2) = OverlayLayout::load_or_default(&dir, 3072.0, 1728.0);
        assert!(existed2);
        assert_eq!(migrated.schema_version, 3);
        assert!((migrated.dps.scale - 1.30).abs() < 1e-6);
        assert!((migrated.boss_hp.scale - 1.00).abs() < 1e-6);
        assert!(migrated.boss_hp.w_pct < 0.38);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fight_menu_deduplicates_current_and_cycles_cleanly() {
        let mk = |id: &str, title: &str, secs: f64| ArchivedFightSnapshot {
            id: id.to_string(),
            title: title.to_string(),
            difficulty_mode: "normal".to_string(),
            duration_secs: Some(secs),
            rows: Vec::new(),
            rdps_status: "estimated".to_string(),
        };
        let f1 = mk("f1", "茧中老人（普通模式）", 120.0);
        let f2 = mk("f2", "枕月（普通模式）", 177.0);
        let history = vec![f1, f2.clone()];

        // When current matches history.last(), it must NOT duplicate f2
        let items = build_fight_menu_items(Some(&f2), &history, None);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].badge, "最新");
        assert_eq!(items[0].selection, None);
        assert!(items[0].is_active);
        assert_eq!(items[1].badge, "#1");
        assert_eq!(items[1].selection, Some(0));
        assert!(!items[1].is_active);

        // Quick right-click cycle advances from latest (None) -> #1 (Some(0)) -> back to None
        assert_eq!(next_cycled_fight_selection(&items), Some(0));
        let items_on_old = build_fight_menu_items(Some(&f2), &history, Some(0));
        assert!(items_on_old[1].is_active);
        assert_eq!(next_cycled_fight_selection(&items_on_old), None);
    }

    #[test]
    fn shield_display_matches_hp_exact_format_and_hides_when_broken() {
        let shield =
            calc_shield_display(Some(1_608_921.0), Some(1_954_947.0)).expect("active shield");
        assert!((shield.0 - 82.3).abs() < 0.05);
        assert_eq!(shield.1, "1,608,921 / 1,954,947");
        assert_eq!(calc_shield_display(Some(0.0), Some(1_954_947.0)), None);
        assert_eq!(calc_shield_display(None, Some(1_954_947.0)), None);

        assert_eq!(
            format_split_hp_text(
                "真",
                42.5,
                Some(26_500_000.0),
                Some(62_331_505.0),
                Some(&shield),
            ),
            "真 气血 42.5% (26,500,000 / 62,331,505) / 护盾 82.3% (1,608,921 / 1,954,947)"
        );
        assert_eq!(
            format_split_hp_text("真", 100.0, Some(62_331_505.0), Some(62_331_505.0), None),
            "真 100.0% (62,331,505 / 62,331,505)"
        );

        // Shield shrinks symmetrically from both ends toward center
        let (l_full, w_full) = calc_centered_shield_span(100.0, 0.0, 1.0);
        assert!((l_full - 0.0).abs() < 1e-6 && (w_full - 1.0).abs() < 1e-6);
        let (l_60, w_60) = calc_centered_shield_span(60.0, 0.0, 1.0);
        assert!((l_60 - 0.2).abs() < 1e-6 && (w_60 - 0.6).abs() < 1e-6);
        let (l_split_r, w_split_r) = calc_centered_shield_span(60.0, 0.0, 0.5);
        assert!((l_split_r - 0.1).abs() < 1e-6 && (w_split_r - 0.3).abs() < 1e-6);
        let (l_split_f, w_split_f) = calc_centered_shield_span(60.0, 0.5, 0.5);
        assert!((l_split_f - 0.6).abs() < 1e-6 && (w_split_f - 0.3).abs() < 1e-6);
    }

    #[test]
    fn unverified_qi_cells_display_dash_instead_of_hurt_placeholder() {
        assert_eq!(
            format_qi_cells(None, None, true),
            ("—".to_string(), "—".to_string())
        );
        assert_eq!(
            format_qi_cells(Some(1_000.0), Some(100.0), true),
            ("1000".to_string(), "100".to_string())
        );
        assert_eq!(
            format_qi_cells(Some(1_000.0), Some(100.0), false),
            ("1000".to_string(), "---".to_string())
        );
    }

    #[test]
    fn format_duration_rounds_tenths_before_splitting_minutes() {
        assert_eq!(format_duration(0.0), "00:00.0");
        assert_eq!(format_duration(-3.5), "00:00.0");
        assert_eq!(format_duration(59.94), "00:59.9");
        assert_eq!(format_duration(59.96), "01:00.0");
        assert_eq!(format_duration(119.99), "02:00.0");
        assert_eq!(format_duration(165.3), "02:45.3");
    }

    #[test]
    fn partitions_self_buffs_and_boss_debuffs_separately() {
        let mk = |key: &str, is_boss: bool, own_only: bool| ActiveBuffCard {
            key: key.to_string(),
            title: key.to_string(),
            detail: String::new(),
            remaining_secs: 10.0,
            remaining_known: true,
            duration_secs: 15.0,
            stacks: None,
            accent_rgb: 0x52c4b8,
            is_boss,
            own_only,
            estimated: false,
        };
        let cards = vec![
            mk("boss:431307", true, true),
            mk("self:shuogu", false, false),
            mk("boss:10245461", true, false),
            mk("self:lin", false, false),
        ];
        let (self_cards, boss_cards) = partition_buff_cards(&cards);
        let self_keys: Vec<&str> = self_cards.iter().map(|c| c.key.as_str()).collect();
        let boss_keys: Vec<&str> = boss_cards.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(self_keys, vec!["self:shuogu", "self:lin"]);
        assert_eq!(boss_keys, vec!["boss:431307", "boss:10245461"]);
        assert!(boss_cards[0].own_only);
        assert!(!boss_cards[1].own_only);
    }

    #[test]
    fn buff_editor_target_scope_and_quick_group_bengjie_target_self() {
        assert_eq!(TargetScope::SelfBuff.target_str(), "self");
        assert_eq!(TargetScope::SelfBuff.own_only(), None);
        assert_eq!(TargetScope::BossDebuffOwn.target_str(), "boss");
        assert_eq!(TargetScope::BossDebuffOwn.own_only(), Some(true));
        assert_eq!(TargetScope::BossDebuffAll.target_str(), "boss");
        assert_eq!(TargetScope::BossDebuffAll.own_only(), Some(false));

        let bengjie = BUFF_QUICK_GROUPS
            .iter()
            .find(|(k, _, _)| *k == "group:bengjie")
            .expect("group:bengjie quick preset");
        assert_eq!(bengjie.1, "self");
        assert_eq!(bengjie.2, "崩解");
    }

    #[test]
    fn secondary_bar_compact_hp_and_label_format_cleanly() {
        assert_eq!(format_compact_hp(2_020_000.0), "202万");
        assert_eq!(format_compact_hp(109_094_778.0), "1.09亿");
        assert_eq!(format_compact_hp(818_211.0), "81.8万");
        assert_eq!(format_compact_hp(9_500.0), "9500");

        let bar = SecondaryHpBar {
            actor_id: yysls_types::ActorId(0xA101),
            label: "小怪 1".to_string(),
            hp: 2_020_000.0,
            hp_max: 3_140_000.0,
            pct: 64.3312,
            shield: 0.0,
            shield_pct: None,
            kind: SecondaryBarKind::Add,
        };
        assert_eq!(format_secondary_bar_text(&bar), "小怪 1 · 64.3% (202万)");
    }
}
