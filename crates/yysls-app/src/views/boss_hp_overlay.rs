use crate::win32_overlay::{HorizontalResizeEdge, Win32OverlayHandle};
use gpui::prelude::*;
use gpui::{Context, MouseButton, Window, div, px, rgb, rgba};
use yysls_types::OverlayTheme;

pub struct BossHpOverlayView {
    locked: bool,
    split_mode: bool,
    real_hp_pct: f32,
    fake_hp_pct: f32,
    markers: Vec<f32>,
    qi_weak: bool,
    qi_remaining_secs: f32,
    theme: OverlayTheme,
    overlay_handle: Option<Win32OverlayHandle>,
}

impl BossHpOverlayView {
    pub fn new(theme: OverlayTheme) -> Self {
        Self {
            locked: false,
            split_mode: true,
            real_hp_pct: 68.4,
            fake_hp_pct: 54.2,
            markers: vec![70.0, 50.0, 30.0],
            qi_weak: true,
            qi_remaining_secs: 9.4,
            theme,
            overlay_handle: None,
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
}

impl Render for BossHpOverlayView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let split = self.split_mode;
        let real_pct = self.real_hp_pct;
        let fake_pct = self.fake_hp_pct;
        let font = self.theme.font_family.clone();
        let drag_h = self.overlay_handle.clone();
        let left_h = self.overlay_handle.clone();
        let right_h = self.overlay_handle.clone();

        let qi_pill = if self.qi_weak {
            format!("气竭 {:.1}秒 +1.6秒", self.qi_remaining_secs)
        } else {
            "真气 42.5".to_string()
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .font_family(font)
            .bg(rgba(0x00000000))
            .text_color(rgb(0xffffff))
            // Top 22px Zone: Boss Qi / Exhaustion Pill + Mode Toggle (when unlocked)
            .child(
                div()
                    .h(px(22.0))
                    .px(px(16.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .when(!locked, |el| {
                                el.px(px(6.0))
                                    .py(px(1.0))
                                    .rounded(px(3.0))
                                    .bg(rgba(0x11151cd8))
                                    .border_1()
                                    .border_color(rgba(0xffffff26))
                                    .text_size(px(10.0))
                                    .cursor_pointer()
                                    .child(if split { "愁铃客双条" } else { "单血条" })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            cx.stop_propagation();
                                            this.split_mode = !this.split_mode;
                                            cx.notify();
                                        }),
                                    )
                            }),
                    )
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(1.0))
                            .rounded(px(9.0))
                            .bg(if self.qi_weak {
                                rgba(0x3a240be8)
                            } else {
                                rgba(0x0c2838e8)
                            })
                            .border_1()
                            .border_color(if self.qi_weak {
                                rgb(0xffb84d)
                            } else {
                                rgb(0x63d7f5)
                            })
                            .text_size(px(10.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(if self.qi_weak {
                                rgb(0xffd27a)
                            } else {
                                rgb(0x8be9ff)
                            })
                            .child(qi_pill),
                    )
                    .child(div().w(px(60.0))),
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
                    // Main HP Track (draggable when unlocked)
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
                            .on_mouse_down(MouseButton::Left, move |_, _, _| {
                                if let Some(h) = &drag_h {
                                    h.begin_drag();
                                }
                            })
                            // Single Boss Bar OR Choulingke 50/50 Dual Bar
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
                                        .child("愁铃客 · 真身")
                                        .child(format!("1,710.0万 / 2,500.0万  ({real_pct:.1}%)")),
                                )
                            })
                            .when(split, |el| {
                                let left_w = ((real_pct / 100.0) * 0.5).clamp(0.0, 0.5);
                                let right_w = ((fake_pct / 100.0) * 0.5).clamp(0.0, 0.5);
                                el
                                    // Left half (Real) anchored to center seam (drains left -> center)
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5 - left_w))
                                            .w(gpui::relative(left_w))
                                            .bg(rgb(self.theme.boss_hp_real_rgb())),
                                    )
                                    // Right half (Fake) anchored to center seam (drains right -> center)
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5))
                                            .w(gpui::relative(right_w))
                                            .bg(rgb(self.theme.boss_hp_fake_rgb())),
                                    )
                                    // Center 2px gold seam
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .bottom_0()
                                            .left(gpui::relative(0.5))
                                            .w(px(2.0))
                                            .bg(rgb(0xfff0c8)),
                                    )
                                    // Text overlay for both halves
                                    .child(
                                        div()
                                            .relative()
                                            .size_full()
                                            .px(px(8.0))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .text_size(px(11.5))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .child(format!("真 {real_pct:.1}%"))
                                            .child(format!("假 {fake_pct:.1}%")),
                                    )
                            })
                            // Threshold Marker Ticks
                            .children(self.markers.iter().flat_map(|&m| {
                                let positions: Vec<(f32, f32)> = if split {
                                    vec![(0.5 - m / 200.0, real_pct), (0.5 + m / 200.0, fake_pct)]
                                } else {
                                    vec![(m / 100.0, real_pct)]
                                };
                                positions.into_iter().map(move |(pos, cur_pct)| {
                                    let delta = cur_pct - m;
                                    let color = if delta <= 0.0 {
                                        rgb(0x64748b)
                                    } else if delta <= 5.0 {
                                        rgb(0xff9f43)
                                    } else {
                                        rgb(0xffd166)
                                    };
                                    div()
                                        .absolute()
                                        .top_0()
                                        .bottom_0()
                                        .left(gpui::relative(pos.clamp(0.0, 1.0)))
                                        .w(px(2.0))
                                        .bg(color)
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
