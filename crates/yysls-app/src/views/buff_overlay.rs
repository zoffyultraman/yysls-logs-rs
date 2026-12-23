use crate::live_engine::{BuffUiSnapshot, MonitorTargetItem};
use crate::tray_hotkeys::AppCommand;
use crate::views::rgb_alpha;
use crate::win32_overlay::Win32OverlayHandle;
use async_channel::Sender;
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

impl TargetScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::SelfBuff => "self",
            Self::BossDebuff => "boss",
        }
    }
}

pub struct BuffOverlayView {
    locked: bool,
    editing: bool,
    scope: TargetScope,
    query: String,
    search_input: Entity<InputState>,
    catalog: Arc<MonitorBuffCatalog>,
    live: BuffUiSnapshot,
    theme: OverlayTheme,
    overlay_handle: Option<Win32OverlayHandle>,
    cmd_tx: Sender<AppCommand>,
}

impl BuffOverlayView {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        catalog: Arc<MonitorBuffCatalog>,
        initial_live: BuffUiSnapshot,
        theme: OverlayTheme,
        cmd_tx: Sender<AppCommand>,
    ) -> Self {
        let search_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("输入中文 Buff 名或 ID（如：烁鼓 / 四时 / 10208233）")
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
        if locked {
            self.editing = false;
        }
        cx.notify();
    }

    pub fn set_theme(&mut self, theme: OverlayTheme, cx: &mut Context<Self>) {
        self.theme = theme;
        cx.notify();
    }

    pub fn update_live(&mut self, live: BuffUiSnapshot, cx: &mut Context<Self>) {
        self.live = live;
        cx.notify();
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
                .and_then(|id| self.catalog.name_of(id))
                .map(|n| format!("{n} ({other})"))
                .unwrap_or_else(|| format!("ID {other}")),
        };
        if item.target == "boss" {
            format!("Boss · {base}")
        } else {
            base
        }
    }
}

impl Render for BuffOverlayView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let locked = self.locked;
        let editing = self.editing && !locked;
        let drag_handle = self.overlay_handle.clone();
        let font = self.theme.font_family.clone();
        let cur_scope = self.scope;
        let tx_root = self.cmd_tx.clone();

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
                let dh_root = drag_handle.clone();
                el.border_1()
                    .border_color(rgba(0xffffff24))
                    .rounded(px(6.0))
                    .p(px(6.0))
                    .when(!editing, |d| {
                        d.on_mouse_down(MouseButton::Left, move |_, _, _| {
                            if let Some(h) = &dh_root {
                                h.begin_drag();
                            }
                        })
                    })
            })
            .gap(px(5.0))
            // Unlocked Toolbar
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
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            cx.stop_propagation();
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
                                    "Buff 提示 · 监控 {} 项",
                                    self.live.selection.len()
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
                                .child(if editing { "完成" } else { "设置 / 检索" })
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
            // Identity Conflict Selector (only shown when multiple own-buff actors observed & unlocked)
            .when(!locked && self.live.identity_conflict, |el| {
                let active_id = self.live.active_self_actor;
                el.child(
                    div()
                        .px(px(6.0))
                        .py(px(4.0))
                        .rounded(px(4.0))
                        .bg(rgba(0x4a2f08cc))
                        .border_1()
                        .border_color(rgba(0xffb84d88))
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(rgb(0xffd27a))
                                .child("检测到多角色，点击锁定本人:"),
                        )
                        .children(self.live.identity_candidates.iter().map(|cand| {
                            let is_sel = active_id == Some(cand.actor_id);
                            let tx = tx_root.clone();
                            let aid = cand.actor_id;
                            div()
                                .px(px(6.0))
                                .py(px(1.5))
                                .rounded(px(3.0))
                                .cursor_pointer()
                                .text_size(px(10.5))
                                .bg(if is_sel {
                                    rgba(0x4fbf9a88)
                                } else {
                                    rgba(0xffffff1c)
                                })
                                .child(cand.label.clone())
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
                        .gap(px(4.0))
                        .when(self.live.cards.is_empty() && !locked, |empty| {
                            empty.child(
                                div()
                                    .p(px(10.0))
                                    .rounded(px(4.0))
                                    .bg(rgba(0x0c101899))
                                    .text_size(px(11.0))
                                    .text_color(rgb(0x8fa1b5))
                                    .child("暂无生效中的监控 Buff（进战触发后实时倒计时）"),
                            )
                        })
                        .children(self.live.cards.iter().map(|card| {
                            let progress =
                                (card.remaining_secs / card.duration_secs).clamp(0.0, 1.0);
                            let time_color = if card.remaining_secs <= 2.0 {
                                rgb(0xff907e)
                            } else if card.remaining_secs <= 4.0 {
                                rgb(0xffda87)
                            } else {
                                rgb(0xffffff)
                            };
                            let title_str = match card.stacks {
                                Some(s) if s > 1 => format!("{} ×{s}", card.title),
                                _ => card.title.clone(),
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
                                                        .child(title_str),
                                                )
                                                .child(
                                                    div()
                                                        .text_size(px(10.5))
                                                        .text_color(rgb(0xaab8c8))
                                                        .child(if card.is_boss {
                                                            format!("Boss · {}", card.detail)
                                                        } else {
                                                            card.detail.clone()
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
            // Settings & Chinese/ID IME Search Editor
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
                        .gap(px(6.0))
                        // Scope switcher
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(scope_pill("自身 Buff", cur_scope == TargetScope::SelfBuff).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.scope = TargetScope::SelfBuff;
                                        cx.notify();
                                    }),
                                ))
                                .child(scope_pill("Boss Debuff", cur_scope == TargetScope::BossDebuff).on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.scope = TargetScope::BossDebuff;
                                        cx.notify();
                                    }),
                                )),
                        )
                        // Quick built-in group buttons
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(px(4.0))
                                .children(quick_groups.into_iter().map(|(k, tgt, label)| {
                                    let tx = tx_root.clone();
                                    let key = k.to_string();
                                    let target = tgt.to_string();
                                    div()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(3.0))
                                        .cursor_pointer()
                                        .bg(rgba(0x70dece28))
                                        .border_1()
                                        .border_color(rgba(0x70dece55))
                                        .text_size(px(10.5))
                                        .child(format!("+ {label}"))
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
                        // IME Search Input
                        .child(Input::new(&self.search_input))
                        // Search Results (click to add & persist to monitor-targets.json)
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .children(matches.into_iter().map(|(name, id, count)| {
                                    let tx = tx_root.clone();
                                    let scope_str = cur_scope.as_str().to_string();
                                    div()
                                        .px(px(8.0))
                                        .py(px(4.0))
                                        .rounded(px(4.0))
                                        .cursor_pointer()
                                        .bg(rgba(0xffffff0f))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .text_size(px(11.5))
                                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                            cx.stop_propagation();
                                            let _ = tx.send_blocking(
                                                AppCommand::AddMonitorTarget {
                                                    key: id.to_string(),
                                                    target: scope_str.clone(),
                                                },
                                            );
                                        })
                                        .child(name)
                                        .child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(rgb(0x8fa1b5))
                                                .child(if count > 1 {
                                                    format!("ID {id} (+{} 同名)", count - 1)
                                                } else {
                                                    format!("ID {id}")
                                                }),
                                        )
                                })),
                        )
                        // Active Selection Chips (click to remove)
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(px(4.0))
                                .pt(px(4.0))
                                .border_t_1()
                                .border_color(rgba(0xffffff18))
                                .children(self.live.selection.iter().map(|item| {
                                    let tx = tx_root.clone();
                                    let key = item.key.clone();
                                    let tgt = item.target.clone();
                                    let label = self.display_label_for_item(item);
                                    div()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(3.0))
                                        .cursor_pointer()
                                        .bg(rgba(0xffffff1a))
                                        .text_size(px(10.5))
                                        .child(format!("{label} ×"))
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
            })
    }
}

fn scope_pill(label: &'static str, active: bool) -> gpui::Div {
    div()
        .px(px(8.0))
        .py(px(2.5))
        .rounded(px(4.0))
        .cursor_pointer()
        .text_size(px(11.0))
        .bg(if active {
            rgba(0x70dece44)
        } else {
            rgba(0xffffff14)
        })
        .border_1()
        .border_color(if active {
            rgba(0x70dece99)
        } else {
            rgba(0xffffff1a)
        })
        .child(label)
}
