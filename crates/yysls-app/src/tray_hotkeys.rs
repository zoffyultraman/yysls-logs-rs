use crate::logging::log_line;
use async_channel::Sender;
use global_hotkey::hotkey::{Code, HotKey, Modifiers};
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use std::path::Path;
use std::sync::Arc;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WidgetKind {
    Dps,
    Buff,
    BossHp,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AppCommand {
    ToggleCanvasVisible,
    ToggleLock,
    SetCombatHotZoneInteractive(bool),
    CloseFightMenu,
    ToggleWidgetVisible(WidgetKind),
    ResetLayout,
    ReloadTheme,
    OpenUploaderWindow,
    OpenNpcapDownload,
    CheckForUpdates { manual: bool },
    ApplyAvailableUpdate,
    PinSelfActor(Option<yysls_types::ActorId>),
    AddMonitorTarget {
        key: String,
        target: String,
        own_only: Option<bool>,
    },
    ToggleMonitorTargetOwnOnly {
        key: String,
        target: String,
    },
    RemoveMonitorTarget {
        key: String,
        target: String,
    },
    AddBossMarker(f32),
    UpdateBossMarker { id: String, percent: f32 },
    RemoveBossMarker(String),
    Quit,
}

pub struct TrayAndHotkeys {
    _tray: Option<TrayIcon>,
    _hotkey_mgr: Option<GlobalHotKeyManager>,
    pub lock_item: Option<CheckMenuItem>,
    pub show_dps_item: Option<CheckMenuItem>,
    pub show_buff_item: Option<CheckMenuItem>,
    pub show_boss_item: Option<CheckMenuItem>,
    pub update_item: Option<MenuItem>,
}

impl TrayAndHotkeys {
    pub fn init(
        resources_dir: Option<&Path>,
        initial_locked: bool,
        show_dps: bool,
        show_buff: bool,
        show_boss: bool,
        tx: Sender<AppCommand>,
    ) -> Self {
        let icon = load_tray_icon(resources_dir);
        let menu = Menu::new();

        let item_lock = CheckMenuItem::new(
            "战斗态（全屏穿透）/ 配置态 (Alt+L / Ctrl+Shift+F8)",
            true,
            initial_locked,
            None,
        );
        let item_toggle_vis = MenuItem::new("显示 / 隐藏全部浮窗 (Ctrl+Shift+F9)", true, None);
        let item_show_dps = CheckMenuItem::new("显示 DPS / rDPS 面板", true, show_dps, None);
        let item_show_buff = CheckMenuItem::new("显示 Buff 监控面板", true, show_buff, None);
        let item_show_boss = CheckMenuItem::new("显示 首领血条 / 真气条", true, show_boss, None);
        let item_reset_layout = MenuItem::new("重置 3 个面板默认位置", true, None);
        let item_reload_theme = MenuItem::new("重新加载 theme.json", true, None);
        let item_open_uploader = MenuItem::new("打开上传工作台", true, None);
        let item_open_npcap = MenuItem::new("安装 / 更新 Npcap 驱动 (npcap.com)", true, None);
        let item_check_update = MenuItem::new(
            format!("检查热更新 (当前 v{})", env!("CARGO_PKG_VERSION")),
            true,
            None,
        );
        let item_quit = MenuItem::new("退出 (Ctrl+Shift+F10)", true, None);

        let _ = menu.append(&item_lock);
        let _ = menu.append(&item_toggle_vis);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_show_dps);
        let _ = menu.append(&item_show_buff);
        let _ = menu.append(&item_show_boss);
        let _ = menu.append(&item_reset_layout);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_reload_theme);
        let _ = menu.append(&item_open_uploader);
        let _ = menu.append(&item_open_npcap);
        let _ = menu.append(&item_check_update);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit);

        let ids = MenuIds {
            lock: item_lock.id().clone(),
            toggle_vis: item_toggle_vis.id().clone(),
            show_dps: item_show_dps.id().clone(),
            show_buff: item_show_buff.id().clone(),
            show_boss: item_show_boss.id().clone(),
            reset_layout: item_reset_layout.id().clone(),
            reload_theme: item_reload_theme.id().clone(),
            open_uploader: item_open_uploader.id().clone(),
            open_npcap: item_open_npcap.id().clone(),
            check_update: item_check_update.id().clone(),
            quit: item_quit.id().clone(),
        };

        let tx_menu = tx.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |ev: MenuEvent| {
            let cmd = if ev.id == ids.lock {
                Some(AppCommand::ToggleLock)
            } else if ev.id == ids.toggle_vis {
                Some(AppCommand::ToggleCanvasVisible)
            } else if ev.id == ids.show_dps {
                Some(AppCommand::ToggleWidgetVisible(WidgetKind::Dps))
            } else if ev.id == ids.show_buff {
                Some(AppCommand::ToggleWidgetVisible(WidgetKind::Buff))
            } else if ev.id == ids.show_boss {
                Some(AppCommand::ToggleWidgetVisible(WidgetKind::BossHp))
            } else if ev.id == ids.reset_layout {
                Some(AppCommand::ResetLayout)
            } else if ev.id == ids.reload_theme {
                Some(AppCommand::ReloadTheme)
            } else if ev.id == ids.open_uploader {
                Some(AppCommand::OpenUploaderWindow)
            } else if ev.id == ids.open_npcap {
                Some(AppCommand::OpenNpcapDownload)
            } else if ev.id == ids.check_update {
                Some(AppCommand::CheckForUpdates { manual: true })
            } else if ev.id == ids.quit {
                Some(AppCommand::Quit)
            } else {
                None
            };
            if let Some(cmd) = cmd {
                let _ = tx_menu.send_blocking(cmd);
            }
        })));

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(format!(
                "燕云 Logs v{} (Rust + GPUI) · Alt+L 切换战斗/配置态",
                env!("CARGO_PKG_VERSION")
            ))
            .with_icon(icon)
            .build()
            .map_err(|e| log_line(&format!("TrayIconBuilder error: {e}")))
            .ok();

        let hotkey_mgr = match GlobalHotKeyManager::new() {
            Ok(mgr) => {
                let hk_alt_l = HotKey::new(Some(Modifiers::ALT), Code::KeyL);
                let hk_lock_f8 = HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::F8);
                let hk_vis = HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::F9);
                let hk_quit = HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::F10);

                let id_alt_l = hk_alt_l.id();
                let id_lock_f8 = hk_lock_f8.id();
                let id_vis = hk_vis.id();
                let id_quit = hk_quit.id();

                if let Err(e) = mgr.register(hk_alt_l) {
                    log_line(&format!("Failed to register Alt+L: {e}"));
                }
                if let Err(e) = mgr.register(hk_lock_f8) {
                    log_line(&format!("Failed to register Ctrl+Shift+F8: {e}"));
                }
                if let Err(e) = mgr.register(hk_vis) {
                    log_line(&format!("Failed to register Ctrl+Shift+F9: {e}"));
                }
                if let Err(e) = mgr.register(hk_quit) {
                    log_line(&format!("Failed to register Ctrl+Shift+F10: {e}"));
                }

                GlobalHotKeyEvent::set_event_handler(Some(move |ev: GlobalHotKeyEvent| {
                    if ev.state != HotKeyState::Pressed {
                        return;
                    }
                    let cmd = if ev.id == id_alt_l || ev.id == id_lock_f8 {
                        Some(AppCommand::ToggleLock)
                    } else if ev.id == id_vis {
                        Some(AppCommand::ToggleCanvasVisible)
                    } else if ev.id == id_quit {
                        Some(AppCommand::Quit)
                    } else {
                        None
                    };
                    if let Some(cmd) = cmd {
                        let _ = tx.send_blocking(cmd);
                    }
                }));

                log_line("Registered global hotkeys: Alt+L, Ctrl+Shift+F8/F9/F10");
                Some(mgr)
            }
            Err(e) => {
                log_line(&format!("GlobalHotKeyManager error: {e}"));
                None
            }
        };

        Self {
            _tray: tray,
            _hotkey_mgr: hotkey_mgr,
            lock_item: Some(item_lock),
            show_dps_item: Some(item_show_dps),
            show_buff_item: Some(item_show_buff),
            show_boss_item: Some(item_show_boss),
            update_item: Some(item_check_update),
        }
    }
}

struct MenuIds {
    lock: MenuId,
    toggle_vis: MenuId,
    show_dps: MenuId,
    show_buff: MenuId,
    show_boss: MenuId,
    reset_layout: MenuId,
    reload_theme: MenuId,
    open_uploader: MenuId,
    open_npcap: MenuId,
    check_update: MenuId,
    quit: MenuId,
}

fn load_tray_icon(resources_dir: Option<&Path>) -> Icon {
    if let Some(dir) = resources_dir {
        let png_path = dir.join("assets/collector.png");
        if let Ok(img) = image::open(&png_path) {
            let rgba = img
                .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
                .to_rgba8();
            if let Ok(icon) = Icon::from_rgba(rgba.into_raw(), 32, 32) {
                return icon;
            }
        }
    }
    const EMBEDDED_ICON_PNG: &[u8] = include_bytes!("../../../resources/assets/collector.png");
    if let Ok(img) = image::load_from_memory(EMBEDDED_ICON_PNG) {
        let rgba = img
            .resize_exact(32, 32, image::imageops::FilterType::Lanczos3)
            .to_rgba8();
        if let Ok(icon) = Icon::from_rgba(rgba.into_raw(), 32, 32) {
            return icon;
        }
    }
    let mut pixels = Vec::with_capacity(16 * 16 * 4);
    for _ in 0..(16 * 16) {
        pixels.extend_from_slice(&[0x52, 0xc4, 0xb8, 0xff]);
    }
    Icon::from_rgba(pixels, 16, 16).expect("fallback 16x16 RGBA tray icon")
}
