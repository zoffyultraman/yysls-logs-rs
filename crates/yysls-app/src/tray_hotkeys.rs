use crate::logging::log_line;
use async_channel::Sender;
use global_hotkey::hotkey::{Code, HotKey, Modifiers};
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use std::path::Path;
use std::sync::Arc;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[derive(Debug, Clone, PartialEq)]
pub enum AppCommand {
    ToggleMainVisible,
    ToggleMainLock,
    ToggleBuffVisible,
    ToggleBuffLock,
    ToggleBossHpVisible,
    ToggleBossHpLock,
    ToggleClickThroughMode,
    ReloadTheme,
    OpenUploaderWindow,
    PinSelfActor(yysls_types::ActorId),
    AddMonitorTarget { key: String, target: String },
    RemoveMonitorTarget { key: String, target: String },
    AddBossMarker(f32),
    UpdateBossMarker { id: String, percent: f32 },
    RemoveBossMarker(String),
    Quit,
}

pub struct TrayAndHotkeys {
    _tray: Option<TrayIcon>,
    _hotkey_mgr: Option<GlobalHotKeyManager>,
    pub lock_main_item: Option<CheckMenuItem>,
    pub lock_buff_item: Option<CheckMenuItem>,
    pub lock_boss_item: Option<CheckMenuItem>,
}

impl TrayAndHotkeys {
    pub fn init(resources_dir: Option<&Path>, tx: Sender<AppCommand>) -> Self {
        let icon = load_tray_icon(resources_dir);
        let menu = Menu::new();

        let item_toggle_main = MenuItem::new("显示 / 隐藏主 DPS 窗 (Ctrl+Shift+F9)", true, None);
        let item_lock_main =
            CheckMenuItem::new("锁定 / 鼠标穿透主 DPS 窗 (Ctrl+Shift+F8)", true, false, None);
        let item_toggle_buff = MenuItem::new("显示 / 隐藏 Buff 提示窗", true, None);
        let item_lock_buff = CheckMenuItem::new("锁定 / 鼠标穿透 Buff 提示窗", true, false, None);
        let item_toggle_boss = MenuItem::new("显示 / 隐藏 Boss 血条窗", true, None);
        let item_lock_boss = CheckMenuItem::new("锁定 / 鼠标穿透 Boss 血条窗", true, false, None);
        let item_toggle_mode = MenuItem::new("切换穿透模式（A: HitTest / B: Layered）", true, None);
        let item_reload_theme = MenuItem::new("重新加载 theme.json", true, None);
        let item_open_uploader = MenuItem::new("打开上传工作台 (预览)", true, None);
        let item_quit = MenuItem::new("退出 (Ctrl+Shift+F10)", true, None);

        let _ = menu.append(&item_toggle_main);
        let _ = menu.append(&item_lock_main);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_toggle_buff);
        let _ = menu.append(&item_lock_buff);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_toggle_boss);
        let _ = menu.append(&item_lock_boss);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_toggle_mode);
        let _ = menu.append(&item_reload_theme);
        let _ = menu.append(&item_open_uploader);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit);

        let ids = MenuIds {
            toggle_main: item_toggle_main.id().clone(),
            lock_main: item_lock_main.id().clone(),
            toggle_buff: item_toggle_buff.id().clone(),
            lock_buff: item_lock_buff.id().clone(),
            toggle_boss: item_toggle_boss.id().clone(),
            lock_boss: item_lock_boss.id().clone(),
            toggle_mode: item_toggle_mode.id().clone(),
            reload_theme: item_reload_theme.id().clone(),
            open_uploader: item_open_uploader.id().clone(),
            quit: item_quit.id().clone(),
        };

        let tx_menu = tx.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |ev: MenuEvent| {
            let cmd = if ev.id == ids.toggle_main {
                Some(AppCommand::ToggleMainVisible)
            } else if ev.id == ids.lock_main {
                Some(AppCommand::ToggleMainLock)
            } else if ev.id == ids.toggle_buff {
                Some(AppCommand::ToggleBuffVisible)
            } else if ev.id == ids.lock_buff {
                Some(AppCommand::ToggleBuffLock)
            } else if ev.id == ids.toggle_boss {
                Some(AppCommand::ToggleBossHpVisible)
            } else if ev.id == ids.lock_boss {
                Some(AppCommand::ToggleBossHpLock)
            } else if ev.id == ids.toggle_mode {
                Some(AppCommand::ToggleClickThroughMode)
            } else if ev.id == ids.reload_theme {
                Some(AppCommand::ReloadTheme)
            } else if ev.id == ids.open_uploader {
                Some(AppCommand::OpenUploaderWindow)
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
            .with_tooltip("燕云 Logs (Rust + GPUI)")
            .with_icon(icon)
            .build()
            .map_err(|e| log_line(&format!("TrayIconBuilder error: {e}")))
            .ok();

        let hotkey_mgr = match GlobalHotKeyManager::new() {
            Ok(mgr) => {
                let hk_lock = HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::F8);
                let hk_vis = HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::F9);
                let hk_quit = HotKey::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::F10);

                let id_lock = hk_lock.id();
                let id_vis = hk_vis.id();
                let id_quit = hk_quit.id();

                if let Err(e) = mgr.register(hk_lock) {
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
                    let cmd = if ev.id == id_lock {
                        Some(AppCommand::ToggleMainLock)
                    } else if ev.id == id_vis {
                        Some(AppCommand::ToggleMainVisible)
                    } else if ev.id == id_quit {
                        Some(AppCommand::Quit)
                    } else {
                        None
                    };
                    if let Some(cmd) = cmd {
                        let _ = tx.send_blocking(cmd);
                    }
                }));

                log_line("Registered global hotkeys: Ctrl+Shift+F8/F9/F10");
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
            lock_main_item: Some(item_lock_main),
            lock_buff_item: Some(item_lock_buff),
            lock_boss_item: Some(item_lock_boss),
        }
    }
}

struct MenuIds {
    toggle_main: MenuId,
    lock_main: MenuId,
    toggle_buff: MenuId,
    lock_buff: MenuId,
    toggle_boss: MenuId,
    lock_boss: MenuId,
    toggle_mode: MenuId,
    reload_theme: MenuId,
    open_uploader: MenuId,
    quit: MenuId,
}

fn load_tray_icon(resources_dir: Option<&Path>) -> Icon {
    if let Some(dir) = resources_dir {
        let png_path = dir.join("assets/collector.png");
        if let Ok(img) = image::open(&png_path) {
            let rgba = img.resize_exact(32, 32, image::imageops::FilterType::Lanczos3).to_rgba8();
            if let Ok(icon) = Icon::from_rgba(rgba.into_raw(), 32, 32) {
                return icon;
            }
        }
    }
    // Fallback solid teal 16x16 icon so tray creation never panics.
    let mut pixels = Vec::with_capacity(16 * 16 * 4);
    for _ in 0..(16 * 16) {
        pixels.extend_from_slice(&[0x4f, 0xbf, 0x9a, 0xff]);
    }
    Icon::from_rgba(pixels, 16, 16).expect("fallback 16x16 RGBA tray icon")
}
