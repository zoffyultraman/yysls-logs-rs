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

#[derive(Clone)]
struct SampleCombatant {
    rank: usize,
    name: &'static str,
    school_name: &'static str,
    school_rgb: u32,
    total_damage: u64,
    dps: f64,
    rdps: f64,
    qi_total: u64,
    qi_dps: f64,
    is_mechanic: bool,
}

pub struct DpsOverlayView {
    tab: DpsTab,
    locked: bool,
    privacy_mask: bool,
    click_mode: ClickThroughMode,
    theme: OverlayTheme,
    npcap_summary: String,
    digest_summary: String,
    overlay_handle: Option<Win32OverlayHandle>,
    cmd_tx: Sender<AppCommand>,
    rows: Vec<SampleCombatant>,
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
            click_mode,
            theme,
            npcap_summary,
            digest_summary,
            overlay_handle: None,
            cmd_tx,
            rows: sample_combatants(),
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
}

impl Render for DpsOverlayView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let tab = self.tab;
        let privacy = self.privacy_mask;
        let mode = self.click_mode;
        let bar_alpha = self.theme.school_bar_alpha;
        let row_h = self.theme.dps_row_height;
        let font = self.theme.font_family.clone();
        let drag_handle = self.overlay_handle.clone();
        let tx_mode = self.cmd_tx.clone();
        let tx_lock = self.cmd_tx.clone();

        let max_val = match tab {
            DpsTab::Damage => self
                .rows
                .iter()
                .map(|r| r.rdps.max(r.dps))
                .fold(1.0_f64, f64::max),
            DpsTab::Qi => self
                .rows
                .iter()
                .filter(|r| !r.is_mechanic)
                .map(|r| r.qi_total as f64)
                .fold(1.0_f64, f64::max),
        };

        let visible_rows: Vec<&SampleCombatant> = self
            .rows
            .iter()
            .filter(|r| tab == DpsTab::Damage || !r.is_mechanic)
            .collect();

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
            // Draggable Header Bar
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
                    .gap(px(8.0))
                    .on_mouse_down(MouseButton::Left, move |_, _, _| {
                        if let Some(h) = &drag_handle {
                            h.begin_drag();
                        }
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xf5cf83))
                                    .child("愁铃客 · 挑战 [Phase 0 预览]"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(rgb(0x9fb0c2))
                                    .child("02:45.3"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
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
                            .child(
                                small_pill(mode.label(), mode == ClickThroughMode::LayeredTransparent)
                                    .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                        cx.stop_propagation();
                                        let _ = tx_mode.send_blocking(AppCommand::ToggleClickThroughMode);
                                    }),
                            )
                            .child(
                                small_pill(
                                    if locked { "已穿透 (F8)" } else { "锁定穿透" },
                                    locked,
                                )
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
                    .child(div().w(px(30.0)).child("#"))
                    .child(div().flex_1().child("角色 / 武学流派"))
                    .child(
                        div()
                            .w(px(90.0))
                            .text_right()
                            .child(if tab == DpsTab::Damage { "总伤害" } else { "真气总计" }),
                    )
                    .child(
                        div()
                            .w(px(80.0))
                            .text_right()
                            .child(if tab == DpsTab::Damage { "秒伤" } else { "秒真气" }),
                    )
                    .when(tab == DpsTab::Damage, |el| {
                        el.child(div().w(px(84.0)).text_right().child("rDPS"))
                    }),
            )
            // Combatant Rows
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .p(px(4.0))
                    .children(visible_rows.into_iter().map(|row| {
                        let ratio = match tab {
                            DpsTab::Damage => ((row.rdps.max(row.dps)) / max_val).clamp(0.03, 1.0),
                            DpsTab::Qi => ((row.qi_total as f64) / max_val).clamp(0.03, 1.0),
                        };
                        let display_name = if row.is_mechanic {
                            row.name.to_string()
                        } else if privacy {
                            format!("侠客 #{}", row.rank)
                        } else {
                            row.name.to_string()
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
                            // Full-height school color gauge bar
                            .child(
                                div()
                                    .absolute()
                                    .top_0()
                                    .bottom_0()
                                    .left_0()
                                    .w(gpui::relative(ratio as f32))
                                    .bg(rgb_alpha(row.school_rgb, bar_alpha)),
                            )
                            // Foreground text columns
                            .child(
                                div()
                                    .relative()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .text_size(px(12.5))
                                    .child(
                                        div()
                                            .w(px(30.0))
                                            .text_color(rgb(0xb8c5d4))
                                            .child(if row.is_mechanic {
                                                "★".to_string()
                                            } else {
                                                row.rank.to_string()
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
                                                    .text_color(rgb(0xffffff))
                                                    .child(display_name),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.5))
                                                    .text_color(rgb(0xcbd5e1))
                                                    .child(row.school_name),
                                            ),
                                    )
                                    .child(div().w(px(90.0)).text_right().child(
                                        if tab == DpsTab::Damage {
                                            format_compact(row.total_damage)
                                        } else {
                                            format_compact(row.qi_total)
                                        },
                                    ))
                                    .child(div().w(px(80.0)).text_right().child(
                                        if tab == DpsTab::Damage {
                                            format!("{:.0}", row.dps)
                                        } else {
                                            format!("{:.1}", row.qi_dps)
                                        },
                                    ))
                                    .when(tab == DpsTab::Damage, |el| {
                                        el.child(
                                            div()
                                                .w(px(84.0))
                                                .text_right()
                                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                                .text_color(rgb(0xffe099))
                                                .child(format!("{:.0}", row.rdps)),
                                        )
                                    }),
                            )
                    })),
            )
            // Bottom Diagnostic Strip (Real Npcap Probe + Real SHA-256 Digest Check)
            .child(
                div()
                    .h(px(24.0))
                    .px(px(10.0))
                    .bg(rgba(0x00000066))
                    .border_t_1()
                    .border_color(rgba(0xffffff14))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(10.5))
                    .text_color(rgb(0x95a8bd))
                    .child(self.npcap_summary.clone())
                    .child(self.digest_summary.clone()),
            )
    }
}

fn tab_button(label: &'static str, active: bool) -> gpui::Div {
    div()
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(3.0))
        .text_size(px(11.0))
        .cursor_pointer()
        .bg(if active {
            rgba(0x4fbf9a55)
        } else {
            rgba(0xffffff12)
        })
        .text_color(if active { rgb(0xffffff) } else { rgb(0xb8c5d4) })
        .child(label)
}

fn small_pill(label: &str, highlighted: bool) -> gpui::Div {
    div()
        .px(px(6.0))
        .py(px(2.0))
        .rounded(px(3.0))
        .text_size(px(10.5))
        .cursor_pointer()
        .bg(if highlighted {
            rgba(0xf5cf8344)
        } else {
            rgba(0xffffff10)
        })
        .text_color(if highlighted {
            rgb(0xffe4a3)
        } else {
            rgb(0xb8c5d4)
        })
        .child(label.to_string())
}

fn format_compact(n: u64) -> String {
    if n >= 10_000 {
        format!("{:.2}万", n as f64 / 10_000.0)
    } else {
        n.to_string()
    }
}

fn sample_combatants() -> Vec<SampleCombatant> {
    vec![
        SampleCombatant {
            rank: 1,
            name: "青衫客",
            school_name: "积矩九剑",
            school_rgb: 0x6fb3e8,
            total_damage: 4_826_300,
            dps: 29_197.0,
            rdps: 27_410.0,
            qi_total: 18_420,
            qi_dps: 111.4,
            is_mechanic: false,
        },
        SampleCombatant {
            rank: 2,
            name: "惊鸿影",
            school_name: "九曲惊神枪",
            school_rgb: 0xe8d06f,
            total_damage: 4_510_800,
            dps: 27_288.0,
            rdps: 28_950.0,
            qi_total: 22_910,
            qi_dps: 138.6,
            is_mechanic: false,
        },
        SampleCombatant {
            rank: 3,
            name: "雪落无声",
            school_name: "斩雪刀法",
            school_rgb: 0xe8a05a,
            total_damage: 4_195_200,
            dps: 25_379.0,
            rdps: 24_620.0,
            qi_total: 16_300,
            qi_dps: 98.6,
            is_mechanic: false,
        },
        SampleCombatant {
            rank: 4,
            name: "夜雨微澜",
            school_name: "泥犁三垢",
            school_rgb: 0x9a7fe0,
            total_damage: 3_884_100,
            dps: 23_497.0,
            rdps: 23_180.0,
            qi_total: 14_750,
            qi_dps: 89.2,
            is_mechanic: false,
        },
        SampleCombatant {
            rank: 5,
            name: "杏林春暖",
            school_name: "明川药典",
            school_rgb: 0x7fd68a,
            total_damage: 1_240_500,
            dps: 7_504.0,
            rdps: 11_940.0,
            qi_total: 8_120,
            qi_dps: 49.1,
            is_mechanic: false,
        },
        SampleCombatant {
            rank: 6,
            name: "血祭",
            school_name: "机制归因",
            school_rgb: 0xbd5a76,
            total_damage: 0,
            dps: 0.0,
            rdps: 3_420.0,
            qi_total: 0,
            qi_dps: 0.0,
            is_mechanic: true,
        },
    ]
}
