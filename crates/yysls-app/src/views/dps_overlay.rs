use crate::live_engine::{ArchivedFightSnapshot, DpsCombatantRow, DpsUiSnapshot};
use crate::tray_hotkeys::AppCommand;
use crate::views::rgb_alpha;
use crate::win32_overlay::Win32OverlayHandle;
use async_channel::Sender;
use gpui::prelude::*;
use gpui::{Context, MouseButton, Window, div, px, rgb, rgba};
use yysls_types::{ClickThroughMode, OverlayTheme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpsTab {
    Damage,
    Qi,
}

pub struct DpsOverlayView {
    tab: DpsTab,
    locked: bool,
    privacy_mask: bool,
    demo_mode: bool,
    /// `None` = follow live current fight; `Some(idx)` = viewing `live.history[idx]`.
    selected_history_idx: Option<usize>,
    click_mode: ClickThroughMode,
    theme: OverlayTheme,
    npcap_summary: String,
    digest_summary: String,
    overlay_handle: Option<Win32OverlayHandle>,
    cmd_tx: Sender<AppCommand>,
    live: DpsUiSnapshot,
    demo_fight: ArchivedFightSnapshot,
}

impl DpsOverlayView {
    pub fn new(
        theme: OverlayTheme,
        click_mode: ClickThroughMode,
        npcap_summary: String,
        digest_summary: String,
        cmd_tx: Sender<AppCommand>,
    ) -> Self {
        Self {
            tab: DpsTab::Damage,
            locked: false,
            privacy_mask: false,
            demo_mode: false,
            selected_history_idx: None,
            click_mode,
            theme,
            npcap_summary,
            digest_summary,
            overlay_handle: None,
            cmd_tx,
            live: DpsUiSnapshot {
                status_label: "等待游戏启动".to_string(),
                status_detail: "启动游戏并进入角色后自动采集".to_string(),
                capture_live: false,
                current: None,
                history: Vec::new(),
            },
            demo_fight: sample_demo_fight(),
        }
    }

    pub fn set_overlay_handle(&mut self, handle: Win32OverlayHandle) {
        self.overlay_handle = Some(handle);
    }

    pub fn set_locked(&mut self, locked: bool, cx: &mut Context<Self>) {
        self.locked = locked;
        cx.notify();
    }

    pub fn set_click_mode(&mut self, mode: ClickThroughMode, cx: &mut Context<Self>) {
        self.click_mode = mode;
        cx.notify();
    }

    pub fn set_theme(&mut self, theme: OverlayTheme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    pub fn update_live(&mut self, snapshot: DpsUiSnapshot, cx: &mut Context<Self>) {
        if let Some(idx) = self.selected_history_idx {
            if idx >= snapshot.history.len() {
                self.selected_history_idx = None;
            }
        }
        self.live = snapshot;
        cx.notify();
    }
}

impl Render for DpsOverlayView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let tab = self.tab;
        let privacy = self.privacy_mask;
        let demo_mode = self.demo_mode;
        let mode = self.click_mode;
        let bar_alpha = self.theme.school_bar_alpha;
        let row_h = self.theme.dps_row_height;
        let font = self.theme.font_family.clone();
        let drag_handle = self.overlay_handle.clone();
        let tx_mode = self.cmd_tx.clone();
        let tx_lock = self.cmd_tx.clone();
        let history_len = self.live.history.len();
        let selected_hist = self.selected_history_idx;

        let active_fight: Option<&ArchivedFightSnapshot> = if demo_mode {
            Some(&self.demo_fight)
        } else if let Some(idx) = selected_hist {
            self.live.history.get(idx)
        } else {
            self.live
                .current
                .as_ref()
                .or_else(|| self.live.history.last())
        };

        let header_title = match active_fight {
            Some(f) => {
                if let Some(idx) = selected_hist {
                    format!("{} [历史 {}/{}]", f.title, idx + 1, history_len)
                } else if demo_mode {
                    format!("{} [预览]", f.title)
                } else {
                    f.title.clone()
                }
            }
            None => self.live.status_label.clone(),
        };

        let duration_text = active_fight
            .map(|f| format_duration(f.duration_secs))
            .unwrap_or_else(|| "--:--".to_string());

        let rows: Vec<&DpsCombatantRow> = active_fight
            .map(|f| {
                f.rows
                    .iter()
                    .filter(|r| tab == DpsTab::Damage || !r.is_mechanic)
                    .collect()
            })
            .unwrap_or_default();

        let max_val = match tab {
            DpsTab::Damage => rows
                .iter()
                .map(|r| r.rdps.max(r.dps))
                .fold(1.0_f64, f64::max),
            DpsTab::Qi => rows
                .iter()
                .map(|r| r.qi_total)
                .fold(1.0_f64, f64::max),
        };

        let status_dot_color = if self.live.capture_live {
            rgb(0x4fbf9a)
        } else {
            rgb(0xf5cf83)
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .font_family(font)
            .bg(rgba(self.theme.dps_bg_rgba()))
            .border_1()
            .border_color(if locked {
                rgba(0x70dece44)
            } else {
                rgba(0xffffff26)
            })
            .rounded(px(6.0))
            .overflow_hidden()
            .text_color(rgb(0xf0f4f8))
            .when(!locked, |el| {
                let dh = drag_handle.clone();
                el.on_mouse_down(MouseButton::Left, move |_, _, _| {
                    if let Some(h) = &dh {
                        h.begin_drag();
                    }
                })
            })
            // Header Bar
            .child(
                div()
                    .h(px(34.0))
                    .px(px(10.0))
                    .bg(rgba(self.theme.dps_header_rgba()))
                    .border_b_1()
                    .border_color(rgba(0xffffff18))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded(px(4.0))
                                    .bg(status_dot_color),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xf5cf83))
                                    .child(header_title),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(0x9fb0c2))
                                    .child(duration_text),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            // History navigation pills (up to last 20 fights)
                            .when(history_len > 0 && !demo_mode, |el| {
                                el.child(small_pill("◀", false).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        if this.live.history.is_empty() {
                                            return;
                                        }
                                        this.selected_history_idx = match this.selected_history_idx {
                                            None => Some(this.live.history.len() - 1),
                                            Some(0) => Some(0),
                                            Some(i) => Some(i - 1),
                                        };
                                        cx.notify();
                                    }),
                                ))
                                .when(selected_hist.is_some(), |el| {
                                    el.child(small_pill("▶", false).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            if let Some(i) = this.selected_history_idx {
                                                if i + 1 < this.live.history.len() {
                                                    this.selected_history_idx = Some(i + 1);
                                                } else {
                                                    this.selected_history_idx = None;
                                                }
                                            }
                                            cx.notify();
                                        }),
                                    ))
                                    .child(small_pill("回当前", true).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.selected_history_idx = None;
                                            cx.notify();
                                        }),
                                    ))
                                })
                            })
                            .child(tab_button("伤害", tab == DpsTab::Damage).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.tab = DpsTab::Damage;
                                    cx.notify();
                                }),
                            ))
                            .child(tab_button("真气", tab == DpsTab::Qi).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.tab = DpsTab::Qi;
                                    cx.notify();
                                }),
                            ))
                            .child(
                                small_pill(if privacy { "已脱敏" } else { "脱敏" }, privacy)
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.privacy_mask = !this.privacy_mask;
                                            cx.notify();
                                        }),
                                    ),
                            )
                            .when(self.live.current.is_none() && self.live.history.is_empty(), |el| {
                                el.child(
                                    small_pill(if demo_mode { "退出预览" } else { "示例" }, demo_mode)
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.demo_mode = !this.demo_mode;
                                                cx.notify();
                                            }),
                                        ),
                                )
                            })
                            .child(
                                small_pill(
                                    mode.label(),
                                    mode == ClickThroughMode::LayeredTransparent,
                                )
                                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                    cx.stop_propagation();
                                    let _ = tx_mode.send_blocking(AppCommand::ToggleClickThroughMode);
                                }),
                            )
                            .child(
                                small_pill(if locked { "已穿透" } else { "锁定" }, locked)
                                    .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                        cx.stop_propagation();
                                        let _ = tx_lock.send_blocking(AppCommand::ToggleMainLock);
                                    }),
                            ),
                    ),
            )
            // Table Column Header
            .child(
                div()
                    .h(px(22.0))
                    .px(px(10.0))
                    .bg(rgba(0x00000044))
                    .border_b_1()
                    .border_color(rgba(0xffffff12))
                    .flex()
                    .items_center()
                    .text_size(px(11.0))
                    .text_color(rgb(0x8fa1b5))
                    .child(div().w(px(28.0)).child("#"))
                    .child(div().flex_1().child("角色 / 武学流派"))
                    .child(
                        div()
                            .w(px(88.0))
                            .text_right()
                            .child(if tab == DpsTab::Damage { "总伤害" } else { "真气总计" }),
                    )
                    .child(
                        div()
                            .w(px(76.0))
                            .text_right()
                            .child(if tab == DpsTab::Damage { "秒伤" } else { "秒真气" }),
                    )
                    .when(tab == DpsTab::Damage, |el| {
                        el.child(div().w(px(88.0)).text_right().child("rDPS"))
                    }),
            )
            // Combatant Rows OR Waiting Placeholder
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .p(px(4.0))
                    .when(rows.is_empty(), |el| {
                        el.items_center()
                            .justify_center()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .text_color(rgb(0x9fb0c2))
                                    .child(self.live.status_label.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(rgb(0x6e8094))
                                    .child(self.live.status_detail.clone()),
                            )
                    })
                    .children(rows.into_iter().map(|row| {
                        let ratio = match tab {
                            DpsTab::Damage => ((row.rdps.max(row.dps)) / max_val).clamp(0.03, 1.0),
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
                                } else {
                                    format_rate(row.dps)
                                },
                                format_rate(row.rdps),
                            ),
                            DpsTab::Qi => (
                                format_compact(row.qi_total),
                                format_rate(row.qi_dps),
                                String::new(),
                            ),
                        };

                        div()
                            .relative()
                            .h(px(row_h))
                            .rounded(px(3.0))
                            .overflow_hidden()
                            .bg(rgba(0xffffff08))
                            .flex()
                            .items_center()
                            .px(px(6.0))
                            .child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left_0()
                                    .w(gpui::relative(ratio as f32))
                                    .bg(rgb_alpha(row.school_rgb, bar_alpha)),
                            )
                            .child(
                                div()
                                    .relative()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.5))
                                    .child(
                                        div()
                                            .w(px(28.0))
                                            .text_color(rgb(0xb8c5d4))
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
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .font_weight(gpui::FontWeight::MEDIUM)
                                                    .when(row.is_self && !privacy, |el| {
                                                        el.text_color(rgb(0xf5cf83))
                                                    })
                                                    .child(display_name),
                                            )
                                            .when(row.is_self && !privacy, |el| {
                                                el.child(
                                                    div()
                                                        .px(px(4.0))
                                                        .rounded(px(3.0))
                                                        .bg(rgba(0xf5cf8333))
                                                        .text_size(px(9.5))
                                                        .text_color(rgb(0xf5cf83))
                                                        .child("我"),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .text_size(px(10.5))
                                                    .text_color(rgb(0xcbd5e1))
                                                    .child(row.school_name.clone()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w(px(88.0))
                                            .text_right()
                                            .text_color(rgb(0xe2e8f0))
                                            .child(col_total),
                                    )
                                    .child(
                                        div()
                                            .w(px(76.0))
                                            .text_right()
                                            .text_color(rgb(0xcbd5e1))
                                            .child(col_rate),
                                    )
                                    .when(tab == DpsTab::Damage, |el| {
                                        let rdps_color = if row.rdps_delta > 50.0 {
                                            rgb(0x70dece)
                                        } else if row.rdps_delta < -50.0 {
                                            rgb(0xf5cf83)
                                        } else {
                                            rgb(0xffffff)
                                        };
                                        el.child(
                                            div()
                                                .w(px(88.0))
                                                .text_right()
                                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                                .text_color(rdps_color)
                                                .child(col_rdps),
                                        )
                                    }),
                            )
                    })),
            )
            // Compact Footer Status Strip
            .child(
                div()
                    .h(px(24.0))
                    .px(px(10.0))
                    .bg(rgba(0x00000060))
                    .border_t_1()
                    .border_color(rgba(0xffffff14))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(10.5))
                    .text_color(rgb(0x8fa1b5))
                    .child(self.npcap_summary.clone())
                    .child(self.digest_summary.clone()),
            )
    }
}

fn tab_button(label: &'static str, active: bool) -> gpui::Div {
    div()
        .px(px(8.0))
        .py(px(2.0))
        .rounded(px(4.0))
        .cursor_pointer()
        .text_size(px(11.0))
        .bg(if active {
            rgba(0x70dece44)
        } else {
            rgba(0xffffff12)
        })
        .border_1()
        .border_color(if active {
            rgba(0x70dece99)
        } else {
            rgba(0xffffff18)
        })
        .text_color(if active {
            rgb(0xffffff)
        } else {
            rgb(0xb8c5d4)
        })
        .child(label)
}

fn small_pill(label: impl Into<String>, active: bool) -> gpui::Div {
    div()
        .px(px(6.0))
        .py(px(2.0))
        .rounded(px(4.0))
        .cursor_pointer()
        .text_size(px(10.5))
        .bg(if active {
            rgba(0x4fbf9a55)
        } else {
            rgba(0xffffff14)
        })
        .text_color(if active {
            rgb(0xffffff)
        } else {
            rgb(0xcbd5e1)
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

fn sample_demo_fight() -> ArchivedFightSnapshot {
    ArchivedFightSnapshot {
        id: "demo".to_string(),
        title: "愁铃客（挑战模式）".to_string(),
        difficulty_mode: "challenge".to_string(),
        duration_secs: 165.3,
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
            DpsCombatantRow {
                rank: 5,
                actor_id: None,
                name: "机制 · 血祭".to_string(),
                school_name: "机制独立贡献".to_string(),
                school_rgb: 0xff9aba,
                total_damage: 1_860_000.0,
                dps: 0.0,
                rdps: 11_252.0,
                rdps_delta: 11_252.0,
                qi_total: 0.0,
                qi_dps: 0.0,
                is_mechanic: true,
                is_self: false,
            },
        ],
    }
}
