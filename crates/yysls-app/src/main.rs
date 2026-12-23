#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod live_engine;
mod logging;
mod tray_hotkeys;
mod views;
mod win32_overlay;

use crate::live_engine::LiveOverlayEngine;
use crate::logging::{init_logging, log_line};
use crate::tray_hotkeys::{AppCommand, TrayAndHotkeys};
use crate::views::boss_hp_overlay::BossHpOverlayView;
use crate::views::buff_overlay::BuffOverlayView;
use crate::views::dps_overlay::DpsOverlayView;
use crate::views::uploader_window::UploaderWindowView;
use crate::win32_overlay::{OverlayRole, SingleInstanceGuard, Win32OverlayHandle, attach_overlay};
use chrono::Utc;
use gpui::prelude::*;
use gpui::{
    App, Bounds, Entity, QuitMode, WindowBackgroundAppearance, WindowBounds, WindowDecorations,
    WindowKind, WindowOptions, point, px, size,
};
use gpui_component::Root;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use yysls_capture::session::{CaptureServiceEvent, CaptureServiceHandle};
use yysls_config::{MonitorBuffCatalog, resolve_resources_dir, verify_core_digests};
use yysls_storage::session_store::default_data_dir;
use yysls_types::{ClickThroughMode, OverlayTheme};

enum UiLoopMsg {
    Command(AppCommand),
    Capture(CaptureServiceEvent),
    CountdownTick,
}

fn main() {
    init_logging();

    let is_uploader = std::env::args().any(|a| a == "--uploader" || a == "--generate-yylogs");
    log_line(&format!("Launch mode: uploader={is_uploader}"));

    let _single_instance = if !is_uploader {
        match SingleInstanceGuard::try_acquire("Local\\YyslsLogsRustCollectorV1") {
            Some(g) => Some(g),
            None => {
                log_line("Another collector instance is already running; exiting.");
                return;
            }
        }
    } else {
        None
    };

    let resources_dir = resolve_resources_dir().ok();
    let digest_summary = match resources_dir.as_deref().map(verify_core_digests) {
        Some(Ok(rep)) if rep.all_verified => {
            log_line(&format!(
                "Config SHA-256 verified ({} files), policySha256={}",
                rep.checked_files,
                &rep.policy_sha256[..12]
            ));
            format!(
                "配置验签 OK · {} ({})",
                rep.policy_id,
                &rep.policy_sha256[..8]
            )
        }
        Some(Ok(rep)) => {
            log_line(&format!("Config SHA-256 mismatch: {:?}", rep.error));
            format!("配置摘要异常: {}", rep.error.unwrap_or_default())
        }
        Some(Err(e)) => {
            log_line(&format!("Config check error: {e}"));
            format!("配置读取失败: {e}")
        }
        None => {
            log_line("resources/ directory not found");
            "未找到 resources/ 目录".to_string()
        }
    };

    // Uploader mode NEVER starts capture, memory reading, or overlays!
    if is_uploader {
        run_uploader_only(resources_dir, default_data_dir(), digest_summary);
        return;
    }

    let data_dir = default_data_dir();
    let buff_catalog = Arc::new(
        resources_dir
            .as_deref()
            .and_then(|d| MonitorBuffCatalog::load(d).ok())
            .unwrap_or_default(),
    );
    log_line(&format!(
        "Loaded MonitorBuffCatalog: {} raw entries -> {} folded groups",
        buff_catalog.raw_count,
        buff_catalog.entries.len()
    ));

    let npcap_report = yysls_capture::probe_npcap();
    let npcap_summary = npcap_report.summary_line();
    log_line(&format!(
        "Npcap probe: found={} dll={:?} version={:?} admin_only={:?} elevated={} adapters={} err={:?}",
        npcap_report.dll_found,
        npcap_report.dll_path,
        npcap_report.lib_version,
        npcap_report.admin_only,
        npcap_report.is_elevated,
        npcap_report.adapters.len(),
        npcap_report.error
    ));

    let mut live_engine_opt = resources_dir
        .as_deref()
        .and_then(|d| LiveOverlayEngine::new(d, data_dir.clone(), Arc::clone(&buff_catalog)).ok());
    let now_ms = Utc::now().timestamp_millis();
    let initial_buff_snap = live_engine_opt
        .as_mut()
        .map(|e| e.snapshot_buffs(now_ms))
        .unwrap_or_else(|| crate::live_engine::BuffUiSnapshot {
            cards: Vec::new(),
            selection: Vec::new(),
            active_self_actor: None,
            identity_candidates: Vec::new(),
            identity_conflict: false,
        });
    let initial_boss_snap = live_engine_opt
        .as_ref()
        .map(|e| e.snapshot_boss_hp(now_ms))
        .unwrap_or_else(|| crate::live_engine::BossHpUiSnapshot {
            boss_name: "等待首领目标".to_string(),
            has_live_boss: false,
            split_mode: false,
            real_hp: None,
            real_hp_max: None,
            real_pct: 100.0,
            fake_hp: None,
            fake_hp_max: None,
            fake_pct: 100.0,
            qi_current: None,
            qi_weak: false,
            qi_remaining_secs: 0.0,
            qi_extra_secs: 0.0,
            markers: Vec::new(),
        });

    let theme_path = resolve_theme_path();
    let theme = OverlayTheme::load_from_path(&theme_path);

    let (cmd_tx, cmd_rx) = async_channel::unbounded::<AppCommand>();
    let (ui_tx, ui_rx) = async_channel::unbounded::<UiLoopMsg>();
    let countdown_active = Arc::new(AtomicBool::new(false));
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    // Forward AppCommands into unified UI loop
    {
        let ui_tx = ui_tx.clone();
        std::thread::Builder::new()
            .name("yysls-cmd-bridge".into())
            .spawn(move || {
                while let Ok(cmd) = cmd_rx.recv_blocking() {
                    if ui_tx.send_blocking(UiLoopMsg::Command(cmd)).is_err() {
                        break;
                    }
                }
            })
            .ok();
    }

    // Conditional 10 Hz countdown ticker (0 CPU when no active buffs or Boss Qi exhaustion)
    {
        let ui_tx = ui_tx.clone();
        let active = Arc::clone(&countdown_active);
        let stop = Arc::clone(&shutdown_flag);
        std::thread::Builder::new()
            .name("yysls-countdown-tick".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if active.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(100));
                        if ui_tx.send_blocking(UiLoopMsg::CountdownTick).is_err() {
                            break;
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            })
            .ok();
    }

    // Start background automatic capture service (yysls-memory + live Npcap handoff)
    let capture_service = resources_dir.as_ref().and_then(|res| {
        match CaptureServiceHandle::start(res.clone(), data_dir.clone()) {
            Ok(handle) => {
                let cap_rx = handle.receiver().clone();
                let ui_tx = ui_tx.clone();
                std::thread::Builder::new()
                    .name("yysls-capture-bridge".into())
                    .spawn(move || {
                        while let Ok(ev) = cap_rx.recv_blocking() {
                            if ui_tx.send_blocking(UiLoopMsg::Capture(ev)).is_err() {
                                break;
                            }
                        }
                    })
                    .ok();
                log_line("Background live capture service started.");
                Some(handle)
            }
            Err(e) => {
                log_line(&format!("Failed to start capture service: {e}"));
                None
            }
        }
    });

    gpui_platform::application()
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);

            let initial_mode = ClickThroughMode::HitTestTransparent;
            let main_handle: Rc<RefCell<Option<Win32OverlayHandle>>> = Rc::new(RefCell::new(None));
            let buff_handle: Rc<RefCell<Option<Win32OverlayHandle>>> = Rc::new(RefCell::new(None));
            let boss_handle: Rc<RefCell<Option<Win32OverlayHandle>>> = Rc::new(RefCell::new(None));
            let buff_view_cell: Rc<RefCell<Option<Entity<BuffOverlayView>>>> =
                Rc::new(RefCell::new(None));

            // 1. Create DPS & Boss HP view entities
            let dps_view = cx.new(|_| {
                DpsOverlayView::new(
                    theme.clone(),
                    initial_mode,
                    npcap_summary.clone(),
                    digest_summary.clone(),
                    cmd_tx.clone(),
                )
            });
            let boss_view = cx.new(|_| {
                BossHpOverlayView::new(initial_boss_snap, theme.clone(), cmd_tx.clone())
            });

            // 2. Open all 3 transparent overlay windows
            let dps_view_win = dps_view.clone();
            let main_handle_win = Rc::clone(&main_handle);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        point(px(80.0), px(100.0)),
                        size(px(740.0), px(340.0)),
                    ))),
                    titlebar: None,
                    focus: true,
                    show: true,
                    kind: WindowKind::Normal,
                    is_movable: true,
                    is_resizable: true,
                    is_minimizable: false,
                    window_background: WindowBackgroundAppearance::Transparent,
                    window_decorations: Some(WindowDecorations::Client),
                    window_min_size: Some(size(px(460.0), px(180.0))),
                    ..Default::default()
                },
                move |window, cx| {
                    if let Some(h) = attach_overlay(window, OverlayRole::MainDps, initial_mode) {
                        dps_view_win.update(cx, |v, _| v.set_overlay_handle(h.clone()));
                        *main_handle_win.borrow_mut() = Some(h);
                    }
                    cx.new(|cx| Root::new(dps_view_win, window, cx))
                },
            )
            .detach();

            let buff_catalog_win = Arc::clone(&buff_catalog);
            let theme_buff = theme.clone();
            let buff_handle_win = Rc::clone(&buff_handle);
            let buff_view_win = Rc::clone(&buff_view_cell);
            let cmd_tx_buff = cmd_tx.clone();
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        point(px(840.0), px(100.0)),
                        size(px(360.0), px(280.0)),
                    ))),
                    titlebar: None,
                    focus: false,
                    show: true,
                    kind: WindowKind::Normal,
                    is_movable: true,
                    is_resizable: false,
                    is_minimizable: false,
                    window_background: WindowBackgroundAppearance::Transparent,
                    window_decorations: Some(WindowDecorations::Client),
                    window_min_size: Some(size(px(220.0), px(100.0))),
                    ..Default::default()
                },
                move |window, cx| {
                    let view = cx.new(|cx| {
                        BuffOverlayView::new(
                            window,
                            cx,
                            buff_catalog_win,
                            initial_buff_snap,
                            theme_buff,
                            cmd_tx_buff,
                        )
                    });
                    if let Some(h) = attach_overlay(window, OverlayRole::BuffMonitor, initial_mode)
                    {
                        view.update(cx, |v, _| v.set_overlay_handle(h.clone()));
                        h.show_no_activate();
                        *buff_handle_win.borrow_mut() = Some(h);
                    }
                    *buff_view_win.borrow_mut() = Some(view.clone());
                    cx.new(|cx| Root::new(view, window, cx))
                },
            )
            .detach();

            let boss_view_win = boss_view.clone();
            let boss_handle_win = Rc::clone(&boss_handle);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        point(px(320.0), px(28.0)),
                        size(px(640.0), px(54.0)),
                    ))),
                    titlebar: None,
                    focus: false,
                    show: true,
                    kind: WindowKind::Normal,
                    is_movable: true,
                    is_resizable: true,
                    is_minimizable: false,
                    window_background: WindowBackgroundAppearance::Transparent,
                    window_decorations: Some(WindowDecorations::Client),
                    window_min_size: Some(size(px(240.0), px(54.0))),
                    ..Default::default()
                },
                move |window, cx| {
                    if let Some(h) = attach_overlay(window, OverlayRole::BossHp, initial_mode) {
                        boss_view_win.update(cx, |v, _| v.set_overlay_handle(h.clone()));
                        h.show_no_activate();
                        *boss_handle_win.borrow_mut() = Some(h);
                    }
                    cx.new(|cx| Root::new(boss_view_win, window, cx))
                },
            )
            .detach();

            // 3. System Tray & Global Hotkeys
            let tray = TrayAndHotkeys::init(resources_dir.as_deref(), cmd_tx.clone());

            // 4. Unified event-driven UI loop (zero idle polling)
            let digest_for_uploader = digest_summary.clone();
            let res_for_uploader = resources_dir.clone();
            let data_for_uploader = data_dir.clone();
            cx.spawn(async move |cx| {
                let _keep_tray_alive = tray;
                let mut capture_service = capture_service;
                let mut main_locked = false;
                let mut buff_locked = false;
                let mut boss_locked = false;
                let mut click_mode = initial_mode;
                let mut last_logged_status = String::new();

                while let Ok(msg) = ui_rx.recv().await {
                    match msg {
                        UiLoopMsg::Capture(ev) => {
                            match &ev {
                                CaptureServiceEvent::Status(st) => {
                                    let line = format!("Capture status: {} | {}", st.message, st.detail);
                                    if line != last_logged_status {
                                        log_line(&line);
                                        last_logged_status = line;
                                    }
                                }
                                CaptureServiceEvent::SessionStarted(meta) => {
                                    log_line(&format!(
                                        "Capture session started: id={} pid={} build={} transport={:?} iface={} preset={}",
                                        meta.session_id,
                                        meta.pid,
                                        &meta.client_build_sha256[..meta.client_build_sha256.len().min(12)],
                                        meta.transport,
                                        meta.capture_interface,
                                        meta.schema_preset,
                                    ));
                                }
                                CaptureServiceEvent::SessionEnded { reason } => {
                                    log_line(&format!("Capture session ended: {reason}"));
                                }
                                _ => {}
                            }
                            if let Some(ref mut engine) = live_engine_opt {
                                engine.handle_capture_event(ev);
                                countdown_active
                                    .store(engine.has_active_countdowns(), Ordering::Relaxed);
                                let now = Utc::now().timestamp_millis();
                                let dps_snap = engine.snapshot_dps(now);
                                let buff_snap = engine.snapshot_buffs(now);
                                let boss_snap = engine.snapshot_boss_hp(now);
                                let bv_opt = buff_view_cell.borrow().clone();
                                cx.update(|cx| {
                                    dps_view.update(cx, |v, cx| v.update_live(dps_snap, cx));
                                    if let Some(bv) = bv_opt {
                                        bv.update(cx, |v, cx| v.update_live(buff_snap, cx));
                                    }
                                    boss_view.update(cx, |v, cx| v.update_live(boss_snap, cx));
                                });
                            }
                        }
                        UiLoopMsg::CountdownTick => {
                            if let Some(ref mut engine) = live_engine_opt {
                                let now = Utc::now().timestamp_millis();
                                let buff_snap = engine.snapshot_buffs(now);
                                let boss_snap = engine.snapshot_boss_hp(now);
                                countdown_active
                                    .store(engine.has_active_countdowns(), Ordering::Relaxed);
                                let bv_opt = buff_view_cell.borrow().clone();
                                cx.update(|cx| {
                                    if let Some(bv) = bv_opt {
                                        bv.update(cx, |v, cx| v.update_live(buff_snap, cx));
                                    }
                                    boss_view.update(cx, |v, cx| v.update_live(boss_snap, cx));
                                });
                            }
                        }
                        UiLoopMsg::Command(cmd) => {
                            log_line(&format!("Command received: {cmd:?}"));
                            match cmd {
                                AppCommand::ToggleMainVisible => {
                                    if let Some(h) = main_handle.borrow().as_ref() {
                                        if h.is_visible() {
                                            h.hide();
                                        } else {
                                            h.show_normal();
                                        }
                                    }
                                }
                                AppCommand::ToggleMainLock => {
                                    main_locked = !main_locked;
                                    if let Some(h) = main_handle.borrow().as_ref() {
                                        h.set_click_through(main_locked, click_mode);
                                    }
                                    if let Some(item) = &_keep_tray_alive.lock_main_item {
                                        item.set_checked(main_locked);
                                    }
                                    cx.update(|cx| {
                                        dps_view.update(cx, |v, cx| v.set_locked(main_locked, cx));
                                    });
                                }
                                AppCommand::ToggleBuffVisible => {
                                    if let Some(h) = buff_handle.borrow().as_ref() {
                                        if h.is_visible() {
                                            h.hide();
                                        } else {
                                            h.show_no_activate();
                                        }
                                    }
                                }
                                AppCommand::ToggleBuffLock => {
                                    buff_locked = !buff_locked;
                                    if let Some(h) = buff_handle.borrow().as_ref() {
                                        h.set_click_through(buff_locked, click_mode);
                                    }
                                    if let Some(item) = &_keep_tray_alive.lock_buff_item {
                                        item.set_checked(buff_locked);
                                    }
                                    let buff_view_opt = buff_view_cell.borrow().clone();
                                    if let Some(bv) = buff_view_opt {
                                        cx.update(|cx| {
                                            bv.update(cx, |v, cx| v.set_locked(buff_locked, cx));
                                        });
                                    }
                                }
                                AppCommand::ToggleBossHpVisible => {
                                    if let Some(h) = boss_handle.borrow().as_ref() {
                                        if h.is_visible() {
                                            h.hide();
                                        } else {
                                            h.show_no_activate();
                                        }
                                    }
                                }
                                AppCommand::ToggleBossHpLock => {
                                    boss_locked = !boss_locked;
                                    if let Some(h) = boss_handle.borrow().as_ref() {
                                        h.set_click_through(boss_locked, click_mode);
                                    }
                                    if let Some(item) = &_keep_tray_alive.lock_boss_item {
                                        item.set_checked(boss_locked);
                                    }
                                    cx.update(|cx| {
                                        boss_view.update(cx, |v, cx| v.set_locked(boss_locked, cx));
                                    });
                                }
                                AppCommand::ToggleClickThroughMode => {
                                    click_mode = click_mode.toggle();
                                    if let Some(h) = main_handle.borrow().as_ref() {
                                        h.set_click_through(main_locked, click_mode);
                                    }
                                    if let Some(h) = buff_handle.borrow().as_ref() {
                                        h.set_click_through(buff_locked, click_mode);
                                    }
                                    if let Some(h) = boss_handle.borrow().as_ref() {
                                        h.set_click_through(boss_locked, click_mode);
                                    }
                                    cx.update(|cx| {
                                        dps_view
                                            .update(cx, |v, cx| v.set_click_mode(click_mode, cx));
                                    });
                                }
                                AppCommand::ReloadTheme => {
                                    let reloaded = OverlayTheme::load_from_path(&theme_path);
                                    let buff_view_opt = buff_view_cell.borrow().clone();
                                    cx.update(|cx| {
                                        dps_view
                                            .update(cx, |v, cx| v.set_theme(reloaded.clone(), cx));
                                        if let Some(bv) = buff_view_opt {
                                            bv.update(cx, |v, cx| {
                                                v.set_theme(reloaded.clone(), cx)
                                            });
                                        }
                                        boss_view.update(cx, |v, cx| v.set_theme(reloaded, cx));
                                    });
                                }
                                AppCommand::OpenUploaderWindow => {
                                    let summary = digest_for_uploader.clone();
                                    let res = res_for_uploader.clone();
                                    let data = data_for_uploader.clone();
                                    cx.update(|cx| {
                                        open_uploader_window(cx, res, data, summary);
                                    });
                                }
                                AppCommand::PinSelfActor(aid) => {
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.pin_self_actor(aid);
                                        let snap = engine.snapshot_buffs(Utc::now().timestamp_millis());
                                        let bv_opt = buff_view_cell.borrow().clone();
                                        if let Some(bv) = bv_opt {
                                            cx.update(|cx| {
                                                bv.update(cx, |v, cx| v.update_live(snap, cx));
                                            });
                                        }
                                    }
                                }
                                AppCommand::AddMonitorTarget { key, target } => {
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.add_monitor_target(key, &target);
                                        let snap = engine.snapshot_buffs(Utc::now().timestamp_millis());
                                        let bv_opt = buff_view_cell.borrow().clone();
                                        if let Some(bv) = bv_opt {
                                            cx.update(|cx| {
                                                bv.update(cx, |v, cx| v.update_live(snap, cx));
                                            });
                                        }
                                    }
                                }
                                AppCommand::RemoveMonitorTarget { key, target } => {
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.remove_monitor_target(&key, &target);
                                        let snap = engine.snapshot_buffs(Utc::now().timestamp_millis());
                                        let bv_opt = buff_view_cell.borrow().clone();
                                        if let Some(bv) = bv_opt {
                                            cx.update(|cx| {
                                                bv.update(cx, |v, cx| v.update_live(snap, cx));
                                            });
                                        }
                                    }
                                }
                                AppCommand::AddBossMarker(pct) => {
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.add_boss_marker(pct);
                                        let snap = engine.snapshot_boss_hp(Utc::now().timestamp_millis());
                                        cx.update(|cx| {
                                            boss_view.update(cx, |v, cx| v.update_live(snap, cx));
                                        });
                                    }
                                }
                                AppCommand::UpdateBossMarker { id, percent } => {
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.update_boss_marker(&id, percent);
                                        let snap = engine.snapshot_boss_hp(Utc::now().timestamp_millis());
                                        cx.update(|cx| {
                                            boss_view.update(cx, |v, cx| v.update_live(snap, cx));
                                        });
                                    }
                                }
                                AppCommand::RemoveBossMarker(id) => {
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.remove_boss_marker(&id);
                                        let snap = engine.snapshot_boss_hp(Utc::now().timestamp_millis());
                                        cx.update(|cx| {
                                            boss_view.update(cx, |v, cx| v.update_live(snap, cx));
                                        });
                                    }
                                }
                                AppCommand::Quit => {
                                    shutdown_flag.store(true, Ordering::SeqCst);
                                    if let Some(ref mut svc) = capture_service {
                                        svc.stop();
                                    }
                                    if let Some(ref mut engine) = live_engine_opt {
                                        engine.flush_and_close();
                                    }
                                    if let Some(h) = buff_handle.borrow().as_ref() {
                                        h.set_quitting();
                                    }
                                    if let Some(h) = boss_handle.borrow().as_ref() {
                                        h.set_quitting();
                                    }
                                    cx.update(|cx| cx.quit());
                                    break;
                                }
                            }
                        }
                    }
                }
            })
            .detach();
        });
}

fn run_uploader_only(
    resources_dir: Option<PathBuf>,
    data_dir: PathBuf,
    digest_summary: String,
) {
    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            gpui_component::init(cx);
            open_uploader_window(cx, resources_dir, data_dir, digest_summary);
        });
}

fn open_uploader_window(
    cx: &mut App,
    resources_dir: Option<PathBuf>,
    data_dir: PathBuf,
    digest_summary: String,
) {
    let bounds = Bounds::centered(None, size(px(1060.0), px(680.0)), cx);
    cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            focus: true,
            show: true,
            ..Default::default()
        },
        move |window, cx| {
            let view = cx.new(|cx| {
                UploaderWindowView::new(window, cx, resources_dir, data_dir, digest_summary)
            });
            cx.new(|cx| Root::new(view, window, cx))
        },
    )
    .detach();
}

fn resolve_theme_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("theme.json")))
        .unwrap_or_else(|| PathBuf::from("theme.json"))
}
