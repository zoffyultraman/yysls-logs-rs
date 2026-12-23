use crate::live_engine::BossHpUiSnapshot;
use crate::tray_hotkeys::AppCommand;
use crate::win32_overlay::{HorizontalResizeEdge, Win32OverlayHandle};
use async_channel::Sender;
use gpui::prelude::*;
use gpui::{Context, MouseButton, Window, div, px, rgb, rgba};
use yysls_types::OverlayTheme;

pub struct BossHpOverlayView {
    locked: bool,
    preview_split_override: Option<bool>,
    live: BossHpUiSnapshot,
    theme: OverlayTheme,
    overlay_handle: Option<Win32OverlayHandle>,
    cmd_tx: Sender<AppCommand>,
}

impl BossHpOverlayView {
    pub fn new(
        initial_live: BossHpUiSnapshot,
        theme: OverlayTheme,
        cmd_tx: Sender<AppCommand>,
    ) -> Self {
        Self {
            locked: false,
            preview_split_override: None,
            live: initial_live,
            theme,
            overlay_handle: None,
            cmd_tx,
        }
    }

    pub fn set_overlay_handle(&mut self, handle: Win32OverlayHandle) {
        self.overlay_handle = Some(handle);
    }

    pub fn set_locked(&mut self, locked: bool, cx: &mut Context<Self>) {
        self.locked = locked;
        cx.notify();
    }

    pub fn set_theme(&mut self, theme: OverlayTheme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    pub fn update_live(&mut self, live: BossHpUiSnapshot, cx: &mut Context<Self>) {
        if live.has_live_boss {
            self.preview_split_override = None;
        }
        self.live = live;
        cx.notify();
    }
}

impl Render for BossHpOverlayView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let split = if self.live.has_live_boss {
            self.live.split_mode
        } else {
            self.preview_split_override.unwrap_or(self.live.split_mode)
        };
        let real_pct = self.live.real_pct;
        let fake_pct = self.live.fake_pct;
        let font = self.theme.font_family.clone();
        let drag_h = self.overlay_handle.clone();
        let left_h = self.overlay_handle.clone();
        let right_h = self.overlay_handle.clone();
        let tx_root = self.cmd_tx.clone();

        let qi_pill = if self.live.qi_weak {
            if self.live.qi_extra_secs > 0.05 {
                format!(
                    "气竭 {:.1}秒 +{:.1}秒",
                    self.live.qi_remaining_secs, self.live.qi_extra_secs
                )
            } else {
                format!("气竭 {:.1}秒", self.live.qi_remaining_secs)
            }
        } else if let Some(qi) = self.live.qi_current {
            format!("真气 {:.1}", qi)
        } else {
            "真气 --".to_string()
        };

        let hp_label = match (self.live.real_hp, self.live.real_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!(
                    "{real_pct:.1}%  ({} / {})",
                    format_exact_hp(hp),
                    format_exact_hp(max)
                )
            }
            _ => format!("{real_pct:.1}%"),
        };
        let split_real_label = match (self.live.real_hp, self.live.real_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!("真 {real_pct:.1}% ({} / {})", format_exact_hp(hp), format_exact_hp(max))
            }
            _ => format!("真 {real_pct:.1}%"),
        };
        let split_fake_label = match (self.live.fake_hp, self.live.fake_hp_max) {
            (Some(hp), Some(max)) if max > 0.0 => {
                format!("假 {fake_pct:.1}% ({} / {})", format_exact_hp(hp), format_exact_hp(max))
            }
            _ => format!("假 {fake_pct:.1}%"),
        };

        // Pick next suggested marker threshold not yet present
        let next_preset = [80.0_f32, 70.0, 60.0, 50.0, 40.0, 30.0, 20.0, 10.0]
            .into_iter()
            .find(|&p| self.live.markers.iter().all(|m| (m.percent - p).abs() > 0.5))
            .unwrap_or(50.0);

        div()
            .size_full()
            .flex()
            .flex_col()
            .font_family(font)
            .bg(rgba(0x00000000))
            .text_color(rgb(0xffffff))
            .when(!locked, |el| {
                let dh = drag_h.clone();
                el.on_mouse_down(MouseButton::Left, move |_, _, _| {
                    if let Some(h) = &dh {
                        h.begin_drag();
                    }
                })
            })
            // Top 22px Zone: Left Mode/Marker Controls + Center Qi Pill + Right Marker Chips (collision-safe!)
            .child(
                div()
                    .h(px(22.0))
                    .px(px(14.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .when(!locked && !self.live.has_live_boss, |el| {
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(3.0))
                                        .bg(rgba(0x11151cd8))
                                        .border_1()
                                        .border_color(rgba(0xffffff26))
                                        .text_size(px(10.0))
                                        .cursor_pointer()
                                        .child(if split { "双血条" } else { "单血条" })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                this.preview_split_override = Some(!split);
                                                cx.notify();
                                            }),
                                        ),
                                )
                            })
                            .when(!locked && self.live.markers.len() < 16, |el| {
                                let tx = tx_root.clone();
                                el.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(3.0))
                                        .bg(rgba(0x11151cd8))
                                        .border_1()
                                        .border_color(rgba(0xffd16666))
                                        .text_size(px(10.0))
                                        .text_color(rgb(0xffd166))
                                        .cursor_pointer()
                                        .child(format!("+标记 {next_preset:.0}%"))
                                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                            cx.stop_propagation();
                                            let _ = tx.send_blocking(AppCommand::AddBossMarker(
                                                next_preset,
                                            ));
                                        }),
                                )
                            }),
                    )
                    // Center Qi / Exhaustion Pill
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(1.0))
                            .rounded(px(9.0))
                            .bg(if self.live.qi_weak {
                                rgba(0x3a240be8)
                            } else {
                                rgba(0x0c2838e8)
                            })
                            .border_1()
                            .border_color(if self.live.qi_weak {
                                rgb(0xffb84d)
                            } else {
                                rgb(0x63d7f5)
                            })
                            .text_size(px(10.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(if self.live.qi_weak {
                                rgb(0xffd27a)
                            } else {
                                rgb(0x8be9ff)
                            })
                            .child(qi_pill),
                    )
                    // Right marker pills (right-click or left-click × when unlocked to delete; left-click steps -5%)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .when(!locked, |el| {
                                el.children(self.live.markers.iter().take(5).map(|m| {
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
                                        .px(px(5.0))
                                        .py(px(1.0))
                                        .rounded(px(3.0))
                                        .bg(rgba(0x11151cd8))
                                        .border_1()
                                        .border_color(rgba(0xffd16655))
                                        .text_size(px(9.5))
                                        .text_color(rgb(0xffd166))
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
            // Bottom 32px Zone: Left Resize Grip + HP Track + Right Resize Grip
            .child(
                div()
                    .h(px(32.0))
                    .w_full()
                    .flex()
                    .items_center()
                    // Left Horizontal Resize Grip
                    .child(
                        div()
                            .w(px(12.0))
                            .h_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .when(!locked, |el| {
                                el.cursor_ew_resize()
                                    .text_size(px(10.0))
                                    .text_color(rgb(0x9fb0c2))
                                    .child("⋮")
                                    .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                        cx.stop_propagation();
                                        if let Some(h) = &left_h {
                                            h.begin_horizontal_resize(HorizontalResizeEdge::Left);
                                        }
                                    })
                            }),
                    )
                    // Main HP Track
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .h(px(26.0))
                            .rounded(px(4.0))
                            .overflow_hidden()
                            .bg(rgba(0x0c1018e0))
                            .border_1()
                            .border_color(rgba(0xfff0c855))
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
                                .child(
                                    div()
                                        .relative()
                                        .size_full()
                                        .px(px(10.0))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .text_size(px(12.0))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .child(self.live.boss_name.clone())
                                        .child(hp_label),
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
                                        .w(px(2.0))
                                        .bg(rgb(0xfff0c8)),
                                )
                                .child(
                                    div()
                                        .relative()
                                        .size_full()
                                        .px(px(8.0))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .text_size(px(11.0))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .child(split_real_label)
                                        .child(split_fake_label),
                                )
                            })
                            // Threshold Marker Ticks
                            .children(self.live.markers.iter().flat_map(|m| {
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
                                        rgb(0x64748b)
                                    } else if delta <= 5.0 {
                                        rgb(0xff9f43)
                                    } else {
                                        rgb(0xffd166)
                                    };
                                    let id_inner = id_rm.clone();
                                    let tx_inner = tx_rm.clone();
                                    div()
                                        .absolute()
                                        .top_0()
                                        .bottom_0()
                                        .left(gpui::relative(pos.clamp(0.0, 1.0)))
                                        .w(px(2.5))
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
                    // Right Horizontal Resize Grip
                    .child(
                        div()
                            .w(px(12.0))
                            .h_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .when(!locked, |el| {
                                el.cursor_ew_resize()
                                    .text_size(px(10.0))
                                    .text_color(rgb(0x9fb0c2))
                                    .child("⋮")
                                    .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                        cx.stop_propagation();
                                        if let Some(h) = &right_h {
                                            h.begin_horizontal_resize(HorizontalResizeEdge::Right);
                                        }
                                    })
                            }),
                    ),
            )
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
