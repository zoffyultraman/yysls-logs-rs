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
    ArchivedFightSnapshot, BossHpUiSnapshot, BuffUiSnapshot, DpsCombatantRow, DpsUiSnapshot,
    MonitorTargetItem,
};
use crate::tray_hotkeys::{AppCommand, WidgetKind};
use crate::updater::{CURRENT_VERSION, UpdateUiState};
use crate::views::{HudTheme, rgb_alpha};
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
    /// and bottom-right skill bar, with automatic 1080p/2K/4K initial UI scale.
    pub fn default_for_screen(screen_w: f32, screen_h: f32) -> Self {
        let sw = screen_w.max(1280.0);
        let _sh = screen_h.max(720.0);
        let s = auto_scale_for_screen(sw);

        let dps_w_pct = (496.0 * s / sw).clamp(0.20, 0.45);
        let buff_w_pct = (308.0 * s / sw).clamp(0.14, 0.32);
        let boss_w_pct = (640.0 * s / sw).clamp(0.26, 0.58);

        Self {
            schema_version: 2,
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
                x_pct: ((1.0 - boss_w_pct) * 0.5).max(0.05),
                y_pct: 0.042,
                w_pct: boss_w_pct,
                scale: s,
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
                if parsed.schema_version == 2 {
                    parsed.clamp(screen_w, screen_h);
                    return (parsed, true);
                }
            }
            if let Ok(v1) = serde_json::from_slice::<LegacyOverlayLayoutV1>(&raw) {
                if v1.schema_version == 1 {
                    let sw = screen_w.max(800.0);
                    let sh = screen_h.max(600.0);
                    let s = auto_scale_for_screen(sw);
                    let mut migrated = Self {
                        schema_version: 2,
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
                            x_pct: v1.boss_hp.x / sw,
                            y_pct: v1.boss_hp.y / sh,
                            w_pct: (v1.boss_hp.w * s).max(580.0 * s) / sw,
                            scale: s,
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
        clamp_widget(&mut self.boss_hp, 300.0, 1400.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DpsTab {
    Damage,
    Qi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetScope {
    SelfBuff,
    BossDebuff,
}

impl TargetScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::SelfBuff => "self",
            Self::BossDebuff => "boss",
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

pub struct OverlayCanvasView {
    data_dir: PathBuf,
    screen_w: f32,
    screen_h: f32,
    layout: OverlayLayout,
    active_drag: Option<ActiveDrag>,

    locked: bool,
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
            locked: initial_locked,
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
        if locked {
            self.active_drag = None;
            self.buff_editing = false;
            self.layout.save(&self.data_dir);
        }
        cx.notify();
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
                let old_w_pct = self.layout.boss_hp.w_pct;
                self.layout.boss_hp.adjust_scale(delta, sw, 300.0, 1400.0);
                // Keep Boss HP bar centered around its horizontal midpoint as it scales!
                let dw = self.layout.boss_hp.w_pct - old_w_pct;
                self.layout.boss_hp.x_pct -= dw * 0.5;
            }
        }
        self.layout.clamp(self.screen_w, self.screen_h);
        self.layout.save(&self.data_dir);
        cx.notify();
    }

    pub fn update_all_live(
        &mut self,
        dps: Option<DpsUiSnapshot>,
        buff: BuffUiSnapshot,
        boss: BossHpUiSnapshot,
        cx: &mut Context<Self>,
    ) {
        if let Some(d) = dps {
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
                let s = drag.orig.scale;
                let min_pct = ((300.0 * s) / sw).clamp(0.10, 0.90);
                let max_pct = ((1400.0 * s) / sw).clamp(min_pct, 0.96);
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
        if self.active_drag.take().is_some() {
            self.layout.save(&self.data_dir);
            cx.notify();
        }
    }

    fn display_label_for_item(&self, item: &MonitorTargetItem) -> String {
        let base = match item.key.as_str() {
            "group:shuogu" => "烁鼓（组）".to_string(),
            "group:lin" => "增伤·霖（组）".to_string(),
            "group:bengjie" => "崩解（组）".to_string(),
            "group:xueji" => "血祭（组）".to_string(),
            other => other
                .parse::<u32>()
                .ok()
                .and_then(|id| self.buff_catalog.name_of(id))
                .map(|n| format!("{n} ({other})"))
                .unwrap_or_else(|| format!("ID {other}")),
        };
        if item.target == "boss" {
            format!("Boss · {base}")
        } else {
            base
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
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .on_mouse_up(MouseButton::Left, move |_, _, cx| {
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

        let rows: Vec<&DpsCombatantRow> = active_fight
            .map(|f| {
                f.rows
                    .iter()
                    .filter(|r| tab == DpsTab::Damage || !r.is_mechanic)
                    .collect()
            })
            .unwrap_or_default();

        let max_val = match tab {
            DpsTab::Damage => {
                if has_duration {
                    rows.iter()
                        .map(|r| r.rdps.max(r.dps))
                        .fold(1.0_f64, f64::max)
                } else {
                    rows.iter()
                        .map(|r| r.total_damage)
                        .fold(1.0_f64, f64::max)
                }
            }
            DpsTab::Qi => rows.iter().map(|r| r.qi_total).fold(1.0_f64, f64::max),
        };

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
                            .child(div().w(sp(7.0)).h(sp(7.0)).rounded(sp(4.0)).bg(dot_color))
                            .child(
                                div()
                                    .text_size(sp(12.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(hud.accent_gold)
                                    .child(header_title),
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
                                    self.dps_live.current.is_none()
                                        && self.dps_live.history.is_empty(),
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
                                format!("已存 {history_len} 场 · rDPS")
                            } else {
                                format!("已存 {history_len} 场 · 真气")
                            }
                        } else if tab == DpsTab::Damage {
                            "rDPS".to_string()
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
                    .child(div().w(col_rank_w).child("#"))
                    .child(div().flex_1().child("侠客 / 武学"))
                    .child(
                        div()
                            .w(col_total_w)
                            .text_right()
                            .child(if tab == DpsTab::Damage { "总伤害" } else { "真气总计" }),
                    )
                    .child(
                        div()
                            .w(col_rate_w)
                            .text_right()
                            .child(if tab == DpsTab::Damage { "秒伤" } else { "秒真气" }),
                    )
                    .when(tab == DpsTab::Damage, |el| {
                        el.child(div().w(col_rdps_w).text_right().child("rDPS"))
                    }),
            )
            // Rows
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(sp(1.5))
                    .p(sp(3.5))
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
                            DpsTab::Damage => {
                                let v = if has_duration {
                                    row.rdps.max(row.dps)
                                } else {
                                    row.total_damage
                                };
                                (v / max_val).clamp(0.03, 1.0)
                            }
                            DpsTab::Qi => (row.qi_total / max_val).clamp(0.03, 1.0),
                        };
                        let display_name = if row.is_mechanic {
                            row.name.clone()
                        } else if privacy {
                            format!("侠客 #{}", row.rank)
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
                            DpsTab::Qi => (
                                format_compact(row.qi_total),
                                if has_duration {
                                    format_rate(row.qi_dps)
                                } else {
                                    "---".to_string()
                                },
                                String::new(),
                            ),
                        };

                        div()
                            .relative()
                            .h(sp(28.0))
                            .rounded(sp(3.5))
                            .overflow_hidden()
                            .bg(if row_i % 2 == 1 {
                                hud.bg_row_alt
                            } else {
                                rgba(0x0000_0000)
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
                                    .bg(rgb_alpha(row.school_rgb, 0.28)),
                            )
                            // Crisp left school-color accent strip
                            .child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left_0()
                                    .w(sp(3.0))
                                    .bg(rgb(row.school_rgb)),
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
                                            .font_family(MONO_FONT)
                                            .text_size(sp(11.5))
                                            .text_color(hud.text_secondary)
                                            .child(if row.is_mechanic {
                                                "机".to_string()
                                            } else {
                                                format!("{}", row.rank)
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .flex()
                                            .items_center()
                                            .gap(sp(5.5))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .font_weight(gpui::FontWeight::MEDIUM)
                                                    .text_color(if row.is_self && !privacy {
                                                        hud.accent_gold
                                                    } else {
                                                        hud.text_primary
                                                    })
                                                    .child(display_name),
                                            )
                                            .when(row.is_self && !privacy, |el| {
                                                el.child(
                                                    div()
                                                        .px(sp(4.0))
                                                        .rounded(sp(2.5))
                                                        .bg(rgba(0xE8C4_7C33))
                                                        .text_size(sp(9.5))
                                                        .text_color(hud.accent_gold)
                                                        .child("我"),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .text_size(sp(10.5))
                                                    .text_color(hud.text_secondary)
                                                    .child(row.school_name.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w(col_total_w)
                                            .font_family(MONO_FONT)
                                            .text_size(sp(12.0))
                                            .text_right()
                                            .text_color(hud.text_secondary)
                                            .child(col_total),
                                    )
                                    .child(
                                        div()
                                            .w(col_rate_w)
                                            .font_family(MONO_FONT)
                                            .text_size(sp(12.0))
                                            .text_right()
                                            .text_color(hud.text_secondary)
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
        let matches = if editing {
            self.buff_catalog
                .search(&self.buff_query, 8)
                .into_iter()
                .map(|e| (e.display_name.clone(), e.primary_id, e.ids.len()))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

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
                // Identity conflict selector (config mode only)
                .when(!locked && self.buff_live.identity_conflict, |el| {
                    let active_id = self.buff_live.active_self_actor;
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
                                    .child("锁定本人:"),
                            )
                            .children(self.buff_live.identity_candidates.iter().map(|cand| {
                                let is_sel = active_id == Some(cand.actor_id);
                                let tx = tx_root.clone();
                                let aid = cand.actor_id;
                                hud_pill_scaled(cand.label.clone(), is_sel, hud, ctl_s)
                                    .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                        cx.stop_propagation();
                                        let _ = tx.send_blocking(AppCommand::PinSelfActor(aid));
                                    })
                            })),
                    )
                })
                // Live Active Buff Cards
                .when(!editing, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(sp(4.5))
                            .when(self.buff_live.cards.is_empty() && !locked, |empty| {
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
                            .children(self.buff_live.cards.iter().map(|card| {
                                let progress =
                                    (card.remaining_secs / card.duration_secs).clamp(0.0, 1.0);
                                let urgent_red = card.remaining_secs < 3.0;
                                let warn_amber = !urgent_red && card.remaining_secs < 6.0;
                                let bar_color = if urgent_red {
                                    hud.alert_red
                                } else if warn_amber {
                                    hud.alert_amber
                                } else {
                                    hud.accent_jade
                                };
                                let time_color = if urgent_red {
                                    hud.alert_red
                                } else if warn_amber {
                                    hud.alert_amber
                                } else {
                                    hud.text_primary
                                };
                                let border_col = if urgent_red {
                                    hud.alert_red
                                } else if warn_amber {
                                    hud.alert_amber
                                } else {
                                    hud.border
                                };
                                let title_str = match card.stacks {
                                    Some(s) if s > 1 => format!("{} ×{s}", card.title),
                                    _ => card.title.clone(),
                                };
                                div()
                                    .h(sp(42.0))
                                    .px(sp(9.5))
                                    .rounded(sp(5.0))
                                    .bg(hud.bg_panel)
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
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(sp(5.5))
                                                    .child(
                                                        div()
                                                            .w(sp(3.0))
                                                            .h(sp(15.0))
                                                            .rounded(sp(2.0))
                                                            .bg(bar_color),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(sp(12.5))
                                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                                            .text_color(hud.text_primary)
                                                            .child(title_str),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(sp(10.5))
                                                            .text_color(if card.is_boss {
                                                                hud.alert_amber
                                                            } else {
                                                                hud.text_secondary
                                                            })
                                                            .child(if card.is_boss {
                                                                format!("Boss · {}", card.detail)
                                                            } else {
                                                                card.detail.clone()
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .font_family(MONO_FONT)
                                                    .text_size(sp(13.5))
                                                    .font_weight(gpui::FontWeight::BOLD)
                                                    .text_color(time_color)
                                                    .child(format!("{:.1}s", card.remaining_secs)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .h(sp(3.0))
                                            .w_full()
                                            .rounded(sp(2.0))
                                            .bg(rgba(0xFFFF_FF18))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .h_full()
                                                    .w(gpui::relative(progress))
                                                    .bg(bar_color),
                                            ),
                                    )
                            })),
                    )
                })
                // Config-mode Chinese / ID IME Editor
                .when(editing, |el| {
                    let quick_groups = [
                        ("group:shuogu", "self", "烁鼓"),
                        ("group:lin", "self", "增伤·霖"),
                        ("group:xueji", "self", "血祭"),
                        ("group:bengjie", "boss", "Boss·崩解"),
                        ("10208233", "self", "四时无常调息"),
                    ];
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
                                    .items_center()
                                    .gap(sp(5.0))
                                    .child(
                                        hud_pill_scaled(
                                            "自身 Buff",
                                            cur_scope == TargetScope::SelfBuff,
                                            hud,
                                            ctl_s,
                                        )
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
                                        hud_pill_scaled(
                                            "Boss Debuff",
                                            cur_scope == TargetScope::BossDebuff,
                                            hud,
                                            ctl_s,
                                        )
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.buff_scope = TargetScope::BossDebuff;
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
                                    .children(quick_groups.into_iter().map(|(k, tgt, label)| {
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
                                                    },
                                                );
                                            })
                                    })),
                            )
                            .child(Input::new(&self.buff_search_input))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(sp(2.5))
                                    .children(matches.into_iter().map(|(name, id, count)| {
                                        let tx = tx_root.clone();
                                        let scope_str = cur_scope.as_str().to_string();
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
                                                        key: id.to_string(),
                                                        target: scope_str.clone(),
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
                                                        format!("ID {id} (+{})", count - 1)
                                                    } else {
                                                        format!("ID {id}")
                                                    }),
                                            )
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap(sp(4.0))
                                    .pt(sp(4.0))
                                    .border_t_1()
                                    .border_color(hud.border)
                                    .children(self.buff_live.selection.iter().map(|item| {
                                        let tx = tx_root.clone();
                                        let key = item.key.clone();
                                        let tgt = item.target.clone();
                                        let label = self.display_label_for_item(item);
                                        hud_pill_scaled(format!("{label} ×"), false, hud, ctl_s)
                                            .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                                cx.stop_propagation();
                                                let _ = tx.send_blocking(
                                                    AppCommand::RemoveMonitorTarget {
                                                        key: key.clone(),
                                                        target: tgt.clone(),
                                                    },
                                                );
                                            })
                                    })),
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
        let s = wl.scale;
        let sp = |v: f32| px(v * s);
        let ctl_s = s.clamp(0.9, 1.45);
        let x_px = wl.x_px(self.screen_w);
        let y_px = wl.y_px(self.screen_h);
        let w_px = wl.w_px(self.screen_w);

        let split = if self.boss_live.has_live_boss {
            self.boss_live.split_mode
        } else {
            self.boss_preview_split.unwrap_or(self.boss_live.split_mode)
        };
        let real_pct = self.boss_live.real_pct;
        let fake_pct = self.boss_live.fake_pct;
        let tx_root = self.cmd_tx.clone();

        // Check if approaching any threshold marker (within <= 5% above marker -> amber alert!)
        let approaching_marker = self.boss_live.has_live_boss
            && self.boss_live.markers.iter().any(|m| {
                let d_real = real_pct - m.percent;
                let d_fake = fake_pct - m.percent;
                (d_real > 0.0 && d_real <= 5.0) || (split && d_fake > 0.0 && d_fake <= 5.0)
            });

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

        let exact_hp_text = match (self.boss_live.real_hp, self.boss_live.real_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!("{} / {}", format_exact_hp(hp), format_exact_hp(max))
            }
            _ => String::new(),
        };
        let split_real_text = match (self.boss_live.real_hp, self.boss_live.real_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!(
                    "真 {real_pct:.1}% ({} / {})",
                    format_exact_hp(hp),
                    format_exact_hp(max)
                )
            }
            _ => format!("真 {real_pct:.1}%"),
        };
        let split_fake_text = match (self.boss_live.fake_hp, self.boss_live.fake_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!(
                    "假 {fake_pct:.1}% ({} / {})",
                    format_exact_hp(hp),
                    format_exact_hp(max)
                )
            }
            _ => format!("假 {fake_pct:.1}%"),
        };

        let next_preset = [80.0_f32, 70.0, 60.0, 50.0, 40.0, 30.0, 20.0, 10.0]
            .into_iter()
            .find(|&p| self.boss_live.markers.iter().all(|m| (m.percent - p).abs() > 0.5))
            .unwrap_or(50.0);

        Some(
            div()
                .absolute()
                .left(px(x_px))
                .top(px(y_px))
                .w(px(w_px))
                .flex()
                .flex_col()
                .gap(sp(3.5))
                .when(!locked, |el| {
                    el.on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            this.begin_drag(DragTarget::MoveBossHp, ev);
                        }),
                    )
                })
                // Top Qi Pill + Config-only Marker & Scale Controls
                .child(
                    div()
                        .min_h(sp(24.0))
                        .px(sp(14.0))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(sp(6.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.0 * ctl_s))
                                .when(!locked && !self.boss_live.has_live_boss, |el| {
                                    el.child(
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
                                .when(!locked && self.boss_live.markers.len() < 16, |el| {
                                    let tx = tx_root.clone();
                                    el.child(
                                        hud_pill_scaled(
                                            format!("+标记 {next_preset:.0}%"),
                                            false,
                                            hud,
                                            ctl_s,
                                        )
                                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                            cx.stop_propagation();
                                            let _ = tx.send_blocking(AppCommand::AddBossMarker(
                                                next_preset,
                                            ));
                                        }),
                                    )
                                })
                                .when(!locked, |el| {
                                    el.child(self.render_scale_controls(WidgetKind::BossHp, s, cx))
                                }),
                        )
                        // Center Qi / Exhaustion Pill
                        .child(
                            div()
                                .px(sp(10.0))
                                .py(sp(2.0))
                                .rounded(px(999.0))
                                .bg(hud.bg_panel_deep)
                                .border_1()
                                .border_color(if self.boss_live.qi_weak {
                                    hud.alert_amber
                                } else {
                                    hud.accent_jade
                                })
                                .font_family(MONO_FONT)
                                .text_size(sp(11.0))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(if self.boss_live.qi_weak {
                                    hud.alert_amber
                                } else {
                                    hud.accent_jade
                                })
                                .child(qi_pill),
                        )
                        // Config-only Marker Chips (left-click -5%, right-click delete)
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(3.0 * ctl_s))
                                .when(!locked, |el| {
                                    el.children(self.boss_live.markers.iter().take(5).map(|m| {
                                        let tx_rm = tx_root.clone();
                                        let tx_adj = tx_root.clone();
                                        let id_rm = m.id.clone();
                                        let id_adj = m.id.clone();
                                        let next_p = if m.percent > 5.0 {
                                            m.percent - 5.0
                                        } else {
                                            95.0
                                        };
                                        div()
                                            .px(px(5.0 * ctl_s))
                                            .py(px(1.5 * ctl_s))
                                            .rounded(px(3.0 * ctl_s))
                                            .bg(hud.bg_panel_deep)
                                            .border_1()
                                            .border_color(hud.accent_gold)
                                            .font_family(MONO_FONT)
                                            .text_size(px(10.0 * ctl_s))
                                            .text_color(hud.accent_gold)
                                            .cursor_pointer()
                                            .child(format!("{:.0}%", m.percent))
                                            .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                                cx.stop_propagation();
                                                let _ = tx_adj.send_blocking(
                                                    AppCommand::UpdateBossMarker {
                                                        id: id_adj.clone(),
                                                        percent: next_p,
                                                    },
                                                );
                                            })
                                            .on_mouse_down(MouseButton::Right, move |_, _, cx| {
                                                cx.stop_propagation();
                                                let _ = tx_rm.send_blocking(
                                                    AppCommand::RemoveBossMarker(id_rm.clone()),
                                                );
                                            })
                                    }))
                                }),
                        ),
                )
                // Main HP Track + Optional Config-mode Left/Right Width Grips
                .child(
                    div()
                        .h(sp(30.0))
                        .w_full()
                        .flex()
                        .items_center()
                        .when(!locked, |row| {
                            row.child(
                                div()
                                    .w(sp(14.0))
                                    .h_full()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_ew_resize()
                                    .text_size(sp(11.5))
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
                        .child(
                            div()
                                .relative()
                                .flex_1()
                                .h(sp(28.0))
                                .rounded(sp(4.0))
                                .overflow_hidden()
                                .bg(hud.bg_panel_deep)
                                .border_1()
                                .border_color(if approaching_marker {
                                    hud.alert_amber
                                } else if !locked {
                                    hud.accent_jade
                                } else {
                                    hud.border
                                })
                                .when(!split, |el| {
                                    el.child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left_0()
                                            .w(gpui::relative((real_pct / 100.0).clamp(0.0, 1.0)))
                                            .bg(rgb(self.theme.boss_hp_real_rgb())),
                                    )
                                    // Boss name anchored subtly on the left
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(sp(10.0))
                                            .flex()
                                            .items_center()
                                            .text_size(sp(12.0))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(hud.text_primary)
                                            .child(self.boss_live.boss_name.clone()),
                                    )
                                    // Percentage + exact HP value dead-center in the HP bar
                                    .child(
                                        div()
                                            .relative()
                                            .size_full()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .gap(sp(8.0))
                                            .font_family(MONO_FONT)
                                            .child(
                                                div()
                                                    .text_size(sp(13.0))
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
                                                        .text_size(sp(11.5))
                                                        .font_weight(gpui::FontWeight::MEDIUM)
                                                        .text_color(hud.text_primary)
                                                        .child(format!("({exact_hp_text})")),
                                                )
                                            }),
                                    )
                                })
                                .when(split, |el| {
                                    let left_w = ((real_pct / 100.0) * 0.5).clamp(0.0, 0.5);
                                    let right_w = ((fake_pct / 100.0) * 0.5).clamp(0.0, 0.5);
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
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5))
                                            .w(sp(2.0))
                                            .bg(hud.accent_gold),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .size_full()
                                            .flex()
                                            .items_center()
                                            .font_family(MONO_FONT)
                                            .text_size(sp(11.5))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(hud.text_primary)
                                            .child(
                                                div()
                                                    .w(gpui::relative(0.5))
                                                    .flex()
                                                    .justify_center()
                                                    .child(split_real_text),
                                            )
                                            .child(
                                                div()
                                                    .w(gpui::relative(0.5))
                                                    .flex()
                                                    .justify_center()
                                                    .child(split_fake_text),
                                            ),
                                    )
                                })
                                // Threshold Marker Ticks
                                .children(self.boss_live.markers.iter().flat_map(|m| {
                                    let positions: Vec<(f32, f32)> = if split {
                                        vec![
                                            (0.5 - m.percent / 200.0, real_pct),
                                            (0.5 + m.percent / 200.0, fake_pct),
                                        ]
                                    } else {
                                        vec![(m.percent / 100.0, real_pct)]
                                    };
                                    let id_rm = m.id.clone();
                                    let tx_rm = tx_root.clone();
                                    positions.into_iter().map(move |(pos, cur_pct)| {
                                        let delta = cur_pct - m.percent;
                                        let color = if delta <= 0.0 {
                                            rgba(0x6474_8BCC)
                                        } else if delta <= 5.0 {
                                            hud.alert_amber
                                        } else {
                                            hud.accent_gold
                                        };
                                        let id_inner = id_rm.clone();
                                        let tx_inner = tx_rm.clone();
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(pos.clamp(0.0, 1.0)))
                                            .w(sp(2.5))
                                            .bg(color)
                                            .on_mouse_down(MouseButton::Right, move |_, _, cx| {
                                                cx.stop_propagation();
                                                let _ = tx_inner.send_blocking(
                                                    AppCommand::RemoveBossMarker(id_inner.clone()),
                                                );
                                            })
                                    })
                                })),
                        )
                        .when(!locked, |row| {
                            row.child(
                                div()
                                    .w(sp(14.0))
                                    .h_full()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_ew_resize()
                                    .text_size(sp(11.5))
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
                        }),
                ),
        )
    }
}

impl Render for OverlayCanvasView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let font = self.theme.font_family.clone();

        div()
            .relative()
            .size_full()
            .font_family(font)
            .text_color(self.hud.text_primary)
            // Always 100% transparent canvas background in BOTH Combat & Config modes
            // so the live game remains completely visible behind all 3 panels.
            .bg(gpui::transparent_black())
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
    let total = secs.max(0.0);
    let mins = (total / 60.0).floor() as u64;
    let rem = total - (mins as f64) * 60.0;
    format!("{mins:02}:{rem:04.1}")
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

fn format_rate(val: f64) -> String {
    if val >= 10_000.0 {
        format!("{:.2}万", val / 10_000.0)
    } else {
        format!("{:.0}", val)
    }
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
                qi_total: 420_000.0,
                qi_dps: 2_540.0,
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
                qi_total: 510_000.0,
                qi_dps: 3_085.0,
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
                qi_total: 690_000.0,
                qi_dps: 4_174.0,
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
                qi_total: 98_000.0,
                qi_dps: 592.0,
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
        let w_before = lay.dps.w_px(3840.0);
        lay.dps.adjust_scale(0.10, 3840.0, 380.0, 920.0);
        assert!((lay.dps.scale - 1.60).abs() < 1e-6);
        assert!(lay.dps.w_px(3840.0) > w_before);
        // Independent scaling does not affect buff or boss_hp
        assert!((lay.buff.scale - 1.50).abs() < 1e-6);
        assert!((lay.boss_hp.scale - 1.50).abs() < 1e-6);
    }

    #[test]
    fn migrates_legacy_v1_pixel_layout_to_v2_percentage_layout() {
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
        assert_eq!(loaded.schema_version, 2);
        assert!((loaded.dps.x_pct - 0.01).abs() < 1e-3);
        assert!((loaded.dps.y_pct - 0.20).abs() < 1e-3);
        assert!((loaded.dps.scale - 1.50).abs() < 1e-6);
        assert!(!loaded.show_buff);
        let _ = fs::remove_dir_all(&dir);
    }
}
