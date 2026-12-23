use crate::views::rgb_alpha;
use crate::win32_overlay::Win32OverlayHandle;
use gpui::prelude::*;
use gpui::{Context, Entity, MouseButton, Window, div, px, rgb, rgba};
use gpui_component::input::{Input, InputEvent, InputState};
use std::sync::Arc;
use yysls_config::MonitorBuffCatalog;
use yysls_types::OverlayTheme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetScope {
    SelfBuff,
    BossDebuff,
}

#[derive(Clone)]
struct SelectedBuff {
    name: String,
    primary_id: u32,
    scope: TargetScope,
}

#[derive(Clone)]
struct DemoBuffCard {
    title: &'static str,
    detail: &'static str,
    remaining_secs: f32,
    duration_secs: f32,
    accent_rgb: u32,
    scope: TargetScope,
}

pub struct BuffOverlayView {
    locked: bool,
    editing: bool,
    scope: TargetScope,
    query: String,
    search_input: Entity<InputState>,
    catalog: Arc<MonitorBuffCatalog>,
    selected: Vec<SelectedBuff>,
    demo_cards: Vec<DemoBuffCard>,
    theme: OverlayTheme,
    overlay_handle: Option<Win32OverlayHandle>,
}

impl BuffOverlayView {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        catalog: Arc<MonitorBuffCatalog>,
        theme: OverlayTheme,
    ) -> Self {
        let search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("输入中文 Buff 名或 ID（如：烁鼓 / 四时 / 10208233）")
        });

        cx.subscribe(&search_input, |this, state, event: &InputEvent, cx| {
            if matches!(event, InputEvent::Change) {
                this.query = state.read(cx).value().to_string();
                cx.notify();
            }
        })
        .detach();

        Self {
            locked: false,
            editing: false,
            scope: TargetScope::SelfBuff,
            query: String::new(),
            search_input,
            catalog,
            selected: vec![
                SelectedBuff {
                    name: "烁鼓".to_string(),
                    primary_id: 200228,
                    scope: TargetScope::SelfBuff,
                },
                SelectedBuff {
                    name: "四时无常调息".to_string(),
                    primary_id: 10208233,
                    scope: TargetScope::SelfBuff,
                },
                SelectedBuff {
                    name: "易伤".to_string(),
                    primary_id: 200201,
                    scope: TargetScope::BossDebuff,
                },
            ],
            demo_cards: vec![
                DemoBuffCard {
                    title: "烁鼓",
                    detail: "+12% 攻击",
                    remaining_secs: 11.4,
                    duration_secs: 15.0,
                    accent_rgb: 0x70dece,
                    scope: TargetScope::SelfBuff,
                },
                DemoBuffCard {
                    title: "增伤·霖",
                    detail: "+24% 增伤",
                    remaining_secs: 7.2,
                    duration_secs: 12.0,
                    accent_rgb: 0x88caff,
                    scope: TargetScope::SelfBuff,
                },
                DemoBuffCard {
                    title: "血祭",
                    detail: "+25% 独立增伤",
                    remaining_secs: 3.1,
                    duration_secs: 10.0,
                    accent_rgb: 0xff9aba,
                    scope: TargetScope::SelfBuff,
                },
                DemoBuffCard {
                    title: "四时无常调息",
                    detail: "估算 · 30秒调息",
                    remaining_secs: 21.8,
                    duration_secs: 30.0,
                    accent_rgb: 0xf5cf83,
                    scope: TargetScope::BossDebuff,
                },
            ],
            theme,
            overlay_handle: None,
        }
    }

    pub fn set_overlay_handle(&mut self, handle: Win32OverlayHandle) {
        self.overlay_handle = Some(handle);
    }

    pub fn set_locked(&mut self, locked: bool, cx: &mut Context<Self>) {
        self.locked = locked;
        if locked {
            self.editing = false;
        }
        cx.notify();
    }

    pub fn set_theme(&mut self, theme: OverlayTheme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }
}

impl Render for BuffOverlayView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let editing = self.editing && !locked;
        let drag_handle = self.overlay_handle.clone();
        let font = self.theme.font_family.clone();

        let matches = if editing {
            self.catalog
                .search(&self.query, 8)
                .into_iter()
                .map(|e| (e.display_name.clone(), e.primary_id, e.ids.len()))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .font_family(font)
            .text_color(rgb(0xf4f7fb))
            .bg(if locked {
                rgba(0x00000000)
            } else {
                rgba(self.theme.buff_bg_rgba())
            })
            .when(!locked, |el| {
                el.border_1()
                    .border_color(rgba(0xffffff24))
                    .rounded(px(6.0))
                    .p(px(6.0))
            })
            .gap(px(5.0))
            // Unlocked Toolbar (hidden completely when click-through locked!)
            .when(!locked, |el| {
                el.child(
                    div()
                        .h(px(26.0))
                        .px(px(6.0))
                        .rounded(px(4.0))
                        .bg(rgba(0xffffff10))
                        .flex()
                        .items_center()
                        .justify_between()
                        .on_mouse_down(MouseButton::Left, move |_, _, _| {
                            if let Some(h) = &drag_handle {
                                h.begin_drag();
                            }
                        })
                        .child(
                            div()
                                .text_size(px(11.5))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(rgb(0xdbe5f0))
                                .child(format!(
                                    "Buff 提示 · 词库 {} 条",
                                    self.catalog.raw_count
                                )),
                        )
                        .child(
                            div()
                                .px(px(7.0))
                                .py(px(2.0))
                                .rounded(px(3.0))
                                .cursor_pointer()
                                .text_size(px(11.0))
                                .bg(if editing {
                                    rgba(0x4fbf9a66)
                                } else {
                                    rgba(0xffffff1a)
                                })
                                .child(if editing { "完成" } else { "设置 / 中文检索" })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.editing = !this.editing;
                                        cx.notify();
                                    }),
                                ),
                        ),
                )
            })
            // Active Buff Cards (or IME Settings Editor)
            .when(!editing, |el| {
                el.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .children(self.demo_cards.iter().map(|card| {
                            let progress = (card.remaining_secs / card.duration_secs).clamp(0.0, 1.0);
                            let time_color = if card.remaining_secs <= 2.0 {
                                rgb(0xff907e)
                            } else if card.remaining_secs <= 4.0 {
                                rgb(0xffda87)
                            } else {
                                rgb(0xffffff)
                            };
                            div()
                                .h(px(44.0))
                                .px(px(10.0))
                                .rounded(px(5.0))
                                .bg(rgba(0x10151ee0))
                                .border_1()
                                .border_color(rgb_alpha(card.accent_rgb, 0.45))
                                .flex()
                                .flex_col()
                                .justify_center()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .text_size(px(12.5))
                                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                                        .text_color(rgb(card.accent_rgb))
                                                        .child(card.title),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(rgb(0xaab8c8))
                                                        .child(if card.scope == TargetScope::BossDebuff {
                                                            format!("Boss · {}", card.detail)
                                                        } else {
                                                            card.detail.to_string()
                                                        }),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .text_size(px(13.0))
                                                .font_weight(gpui::FontWeight::BOLD)
                                                .text_color(time_color)
                                                .child(format!("{:.1}s", card.remaining_secs)),
                                        ),
                                )
                                .child(
                                    div()
                                        .h(px(3.0))
                                        .w_full()
                                        .rounded(px(2.0))
                                        .bg(rgba(0xffffff1a))
                                        .overflow_hidden()
                                        .child(
                                            div()
                                                .h_full()
                                                .w(gpui::relative(progress))
                                                .bg(rgb(card.accent_rgb)),
                                        ),
                                )
                        })),
                )
            })
            .when(editing, |el| {
                let scope = self.scope;
                el.child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .p(px(6.0))
                        .rounded(px(4.0))
                        .bg(rgba(0x0b0f17eb))
                        // Scope Switch
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .text_size(px(11.0))
                                .child("添加对象:")
                                .child(scope_btn("自身 Buff", scope == TargetScope::SelfBuff).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.scope = TargetScope::SelfBuff;
                                        cx.notify();
                                    }),
                                ))
                                .child(scope_btn("Boss Debuff", scope == TargetScope::BossDebuff).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.scope = TargetScope::BossDebuff;
                                        cx.notify();
                                    }),
                                )),
                        )
                        // Native IME-capable Search Input (gpui-component)
                        .child(Input::new(&self.search_input))
                        // Live Match Results
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .children(matches.into_iter().map(|(name, id, count)| {
                                    let add_name = name.clone();
                                    div()
                                        .px(px(6.0))
                                        .py(px(3.0))
                                        .rounded(px(3.0))
                                        .bg(rgba(0xffffff0c))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .text_size(px(11.5))
                                        .child(format!("{name}  (ID: {id}, 合并 {count} 项)"))
                                        .child(div().text_color(rgb(0x70dece)).child("+ 添加"))
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                let already = this
                                                    .selected
                                                    .iter()
                                                    .any(|s| s.primary_id == id && s.scope == this.scope);
                                                if !already {
                                                    this.selected.push(SelectedBuff {
                                                        name: add_name.clone(),
                                                        primary_id: id,
                                                        scope: this.scope,
                                                    });
                                                    cx.notify();
                                                }
                                            }),
                                        )
                                })),
                        )
                        // Selected Buff Chips
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(px(4.0))
                                .pt(px(2.0))
                                .children(self.selected.iter().enumerate().map(|(idx, item)| {
                                    let tag = match item.scope {
                                        TargetScope::SelfBuff => "自",
                                        TargetScope::BossDebuff => "Boss",
                                    };
                                    div()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(3.0))
                                        .bg(rgba(0x4fbf9a33))
                                        .text_size(px(11.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
                                        .child(format!("[{tag}] {}", item.name))
                                        .child(
                                            div()
                                                .cursor_pointer()
                                                .text_color(rgb(0xff907e))
                                                .child("×")
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _, cx| {
                                                        if idx < this.selected.len() {
                                                            this.selected.remove(idx);
                                                            cx.notify();
                                                        }
                                                    }),
                                                ),
                                        )
                                })),
                        ),
                )
            })
    }
}

fn scope_btn(label: &'static str, active: bool) -> gpui::Div {
    div()
        .px(px(7.0))
        .py(px(2.0))
        .rounded(px(3.0))
        .cursor_pointer()
        .bg(if active {
            rgba(0xf5cf8344)
        } else {
            rgba(0xffffff12)
        })
        .text_color(if active { rgb(0xffe4a3) } else { rgb(0xb8c5d4) })
        .child(label)
}
