#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod live_engine;
mod logging;
mod tray_hotkeys;
mod updater;
mod views;
mod win32_overlay;

use crate::live_engine::LiveOverlayEngine;
use crate::logging::{init_logging, log_line};
use crate::tray_hotkeys::{AppCommand, TrayAndHotkeys, WidgetKind};
use crate::updater::{
    CURRENT_VERSION, ReleaseUpdateInfo, UpdateUiState, check_latest_release,
    download_and_stage_update, maybe_handle_updater_cli, prompt_update_available_async,
    show_update_notice_async, spawn_self_replace_and_relaunch,
};
use crate::views::overlay_canvas::{OverlayCanvasView, OverlayLayout};
use crate::views::uploader_window::UploaderWindowView;
use crate::win32_overlay::{
    CombatHotZone, ForegroundGameCache, NPCAP_DOWNLOAD_URL, SharedCombatHotZone,
    SingleInstanceGuard, Win32OverlayHandle, attach_fullscreen_overlay, open_url_in_browser,
    prompt_install_npcap_async,
};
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
use std::time::{Duration, Instant};
use yysls_capture::session::{CaptureServiceEvent, CaptureServiceHandle};
use yysls_config::{
    MonitorBuffCatalog, OverlaySchoolsCatalog, RdpsDisplayOverlay, resolve_resources_dir,
    verify_core_digests,
};
use yysls_storage::session_store::default_data_dir;
use yysls_types::{ClickThroughMode, OverlayTheme};

struct UiSnapshotBundle {
    dps: Option<crate::live_engine::DpsUiSnapshot>,
    buff: crate::live_engine::BuffUiSnapshot,
    boss: crate::live_engine::BossHpUiSnapshot,
}

enum EngineMsg {
    Capture(CaptureServiceEvent),
    CountdownTick,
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
    FlushAndShutdown,
}

enum UiLoopMsg {
    Command(AppCommand),
    SnapshotReady,
    UpdateState(UpdateUiState),
}

fn main() {
    if maybe_handle_updater_cli() {
        return;
    }

    let is_uploader = std::env::args().any(|a| a == "--uploader" || a == "--generate-yylogs");

    // Acquire the single-instance mutex BEFORE initializing/rotating the shared log file so a
    // second collector launch never hijacks the running collector's open log handle on Windows.
    let _single_instance = if !is_uploader {
        match SingleInstanceGuard::try_acquire("Local\\YyslsLogsRustCollectorV1") {
            Some(g) => Some(g),
            None => {
                init_logging(false);
                log_line("Another collector instance is already running; exiting.");
                return;
            }
        }
    } else {
        None
    };

    // Only the sole collector instance may rotate yysls-logs.log; --uploader never rotates.
    init_logging(!is_uploader);
    log_line(&format!(
        "Version: v{CURRENT_VERSION} | Launch mode: uploader={is_uploader}"
    ));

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
            .and_then(|d| {
                MonitorBuffCatalog::load_with_20261225_overlay(d)
                    .or_else(|_| MonitorBuffCatalog::load(d))
                    .ok()
            })
            .unwrap_or_default(),
    );
    let schools_catalog = resources_dir
        .as_deref()
        .and_then(|d| {
            OverlaySchoolsCatalog::load_with_20261225_overlay(d)
                .or_else(|_| OverlaySchoolsCatalog::load(d))
                .ok()
        })
        .unwrap_or_default();
    let display_overlay = resources_dir
        .as_deref()
        .and_then(|d| RdpsDisplayOverlay::load(d).ok());
    log_line(&format!(
        "Loaded MonitorBuffCatalog: {} raw entries -> {} folded groups (20261225 overlay={})",
        buff_catalog.raw_count,
        buff_catalog.entries.len(),
        display_overlay.is_some(),
    ));

    let npcap_report = yysls_capture::probe_npcap();
    let npcap_missing = !npcap_report.dll_found;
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
    if npcap_missing {
        prompt_install_npcap_async();
    }

    let mut live_engine_opt = resources_dir.as_deref().and_then(|d| {
        LiveOverlayEngine::new(
            d,
            data_dir.clone(),
            Arc::clone(&buff_catalog),
            schools_catalog,
            display_overlay.as_ref(),
        )
        .ok()
    });
    let now_ms = Utc::now().timestamp_millis();
    let initial_buff_snap = live_engine_opt
        .as_mut()
        .map(|e| e.snapshot_buffs(now_ms))
        .unwrap_or_else(|| crate::live_engine::BuffUiSnapshot {
            cards: Vec::new(),
            selection: Vec::new(),
            selection_own_only: Vec::new(),
            active_self_actor: None,
            pinned_self_actor: None,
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
            real_shield: None,
            real_shield_max: None,
            fake_hp: None,
            fake_hp_max: None,
            fake_pct: 100.0,
            fake_shield: None,
            fake_shield_max: None,
            qi_current: None,
            qi_weak: false,
            qi_remaining_secs: 0.0,
            qi_extra_secs: 0.0,
            markers: Vec::new(),
            secondary_bars: Vec::new(),
        });

    let theme_path = resolve_theme_path();
    let theme = OverlayTheme::load_from_path(&theme_path);

    let (cmd_tx, cmd_rx) = async_channel::unbounded::<AppCommand>();
    let (ui_tx, ui_rx) = async_channel::unbounded::<UiLoopMsg>();
    let (engine_tx, engine_rx) = std::sync::mpsc::channel::<EngineMsg>();
    let (flush_done_tx, flush_done_rx) = async_channel::bounded::<()>(1);
    let latest_ui_snap: Arc<std::sync::Mutex<Option<UiSnapshotBundle>>> =
        Arc::new(std::sync::Mutex::new(None));
    let snap_pending = Arc::new(AtomicBool::new(false));
    let countdown_active = Arc::new(AtomicBool::new(false));
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    // Dedicated background thread owning `LiveOverlayEngine` so disk ledger writes, rDPS
    // recomputation, and high-frequency packet bursts NEVER block or starve the GPUI UI thread!
    {
        let ui_tx_eng = ui_tx.clone();
        let latest_slot = Arc::clone(&latest_ui_snap);
        let pending_flag = Arc::clone(&snap_pending);
        let cd_active = Arc::clone(&countdown_active);
        let flush_tx = flush_done_tx.clone();
        std::thread::Builder::new()
            .name("yysls-live-engine".into())
            .spawn(move || {
                const UI_PUSH_MIN_INTERVAL: Duration = Duration::from_millis(33);
                const MAX_BATCH_EVENTS: usize = 128;

                let mut engine_opt = live_engine_opt;
                let mut last_logged_status = String::new();
                let mut last_publish = Instant::now() - UI_PUSH_MIN_INTERVAL;
                let mut dirty_any = false;
                let mut dirty_dps = false;
                let mut force_publish = false;

                let mut apply_one = |msg: EngineMsg,
                                     engine_opt: &mut Option<LiveOverlayEngine>,
                                     dirty_any: &mut bool,
                                     dirty_dps: &mut bool,
                                     force_publish: &mut bool|
                 -> bool {
                    match msg {
                        EngineMsg::Capture(ev) => {
                            if let CaptureServiceEvent::Diagnostic { level, message } = ev {
                                log_line(&format!("Capture [{level}]: {message}"));
                            } else {
                                let is_important = match &ev {
                                    CaptureServiceEvent::Status(st) => {
                                        let line =
                                            format!("Capture status: {} | {}", st.message, st.detail);
                                        if line != last_logged_status {
                                            log_line(&line);
                                            last_logged_status = line;
                                        }
                                        true
                                    }
                                    CaptureServiceEvent::SessionStarted(meta) => {
                                        log_line(&format!(
                                            "Capture session started: id={} pid={} build={} transport={:?} iface={} preset={} source={} proof={}",
                                            meta.session_id,
                                            meta.pid,
                                            &meta.client_build_sha256
                                                [..meta.client_build_sha256.len().min(12)],
                                            meta.transport,
                                            meta.capture_interface,
                                            meta.schema_preset,
                                            meta.schema_source.as_str(),
                                            meta.decoder_proof.is_some(),
                                        ));
                                        true
                                    }
                                    CaptureServiceEvent::SessionEnded { reason } => {
                                        log_line(&format!("Capture session ended: {reason}"));
                                        true
                                    }
                                    CaptureServiceEvent::TransportGap { .. } => true,
                                    CaptureServiceEvent::Decoded { .. } => false,
                                    CaptureServiceEvent::Diagnostic { .. } => false,
                                };
                                let (has_hp_or_buff, has_dps) = match &ev {
                                    CaptureServiceEvent::Decoded { output, .. } => {
                                        let in_battle = engine_opt
                                            .as_ref()
                                            .is_some_and(LiveOverlayEngine::is_battle_active);
                                        let hp_or_buff = !output.dynamic_npc_spawns.is_empty()
                                            || !output.attribute_events.is_empty()
                                            || !output.encounter_events.is_empty()
                                            || !output.buff_events.is_empty()
                                            || !output.monitor_events.is_empty()
                                            || (in_battle && !output.damage_events.is_empty());
                                        let dps = !output.statistics.is_empty()
                                            || !output.damage_events.is_empty()
                                            || !output.identities.is_empty()
                                            || !output.encounter_events.is_empty()
                                            || !output.buff_events.is_empty()
                                            || !output.monitor_events.is_empty();
                                        (hp_or_buff, dps)
                                    }
                                    CaptureServiceEvent::Diagnostic { .. } => (false, false),
                                    _ => (true, true),
                                };
                                if let Some(engine) = engine_opt.as_mut() {
                                    engine.handle_capture_event(ev);
                                    if has_hp_or_buff || has_dps {
                                        *dirty_any = true;
                                    }
                                    if has_dps {
                                        *dirty_dps = true;
                                    }
                                    if is_important {
                                        *force_publish = true;
                                    }
                                }
                            }
                            false
                        }
                        EngineMsg::CountdownTick => {
                            if engine_opt.is_some() {
                                *dirty_any = true;
                            }
                            false
                        }
                        EngineMsg::PinSelfActor(aid) => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.set_pinned_self_actor(aid);
                                *dirty_any = true;
                                *dirty_dps = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::AddMonitorTarget {
                            key,
                            target,
                            own_only,
                        } => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.add_monitor_target(key, &target, own_only);
                                *dirty_any = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::ToggleMonitorTargetOwnOnly { key, target } => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.toggle_monitor_target_own_only(&key, &target);
                                *dirty_any = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::RemoveMonitorTarget { key, target } => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.remove_monitor_target(&key, &target);
                                *dirty_any = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::AddBossMarker(pct) => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.add_boss_marker(pct);
                                *dirty_any = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::UpdateBossMarker { id, percent } => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.update_boss_marker(&id, percent);
                                *dirty_any = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::RemoveBossMarker(id) => {
                            if let Some(engine) = engine_opt.as_mut() {
                                engine.remove_boss_marker(&id);
                                *dirty_any = true;
                                *force_publish = true;
                            }
                            false
                        }
                        EngineMsg::FlushAndShutdown => true,
                    }
                };

                loop {
                    let mut should_exit = false;
                    let recv_res = if dirty_any {
                        let wait = UI_PUSH_MIN_INTERVAL.saturating_sub(last_publish.elapsed());
                        if wait.is_zero() {
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                        } else {
                            engine_rx.recv_timeout(wait)
                        }
                    } else {
                        engine_rx
                            .recv()
                            .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected)
                    };

                    match recv_res {
                        Ok(first) => {
                            if apply_one(
                                first,
                                &mut engine_opt,
                                &mut dirty_any,
                                &mut dirty_dps,
                                &mut force_publish,
                            ) {
                                should_exit = true;
                            } else {
                                // Drain burst in batches so high packet rates coalesce cleanly.
                                let batch_start = Instant::now();
                                for _ in 0..MAX_BATCH_EVENTS {
                                    if batch_start.elapsed() >= Duration::from_millis(16) {
                                        break;
                                    }
                                    match engine_rx.try_recv() {
                                        Ok(next) => {
                                            if apply_one(
                                                next,
                                                &mut engine_opt,
                                                &mut dirty_any,
                                                &mut dirty_dps,
                                                &mut force_publish,
                                            ) {
                                                should_exit = true;
                                                break;
                                            }
                                        }
                                        Err(std::sync::mpsc::TryRecvError::Empty) => break,
                                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                                            should_exit = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            should_exit = true;
                        }
                    }

                    if should_exit {
                        if let Some(engine) = engine_opt.as_mut() {
                            engine.flush_and_close();
                        }
                        let _ = flush_tx.try_send(());
                        break;
                    }

                    if dirty_any
                        && (force_publish || last_publish.elapsed() >= UI_PUSH_MIN_INTERVAL)
                    {
                        if let Some(engine) = engine_opt.as_mut() {
                            let now = Utc::now().timestamp_millis();
                            let bundle = UiSnapshotBundle {
                                dps: if dirty_dps {
                                    Some(engine.snapshot_dps(now))
                                } else {
                                    None
                                },
                                buff: engine.snapshot_buffs(now),
                                boss: engine.snapshot_boss_hp(now),
                            };
                            cd_active.store(
                                bundle.boss.qi_weak
                                    || bundle.buff.cards.iter().any(|c| c.remaining_known),
                                Ordering::Relaxed,
                            );
                            if let Ok(mut slot) = latest_slot.lock() {
                                // Preserve any unconsumed DPS snapshot when coalescing a Buff-only tick
                                let merged_dps = bundle
                                    .dps
                                    .or_else(|| slot.as_mut().and_then(|old| old.dps.take()));
                                *slot = Some(UiSnapshotBundle {
                                    dps: merged_dps,
                                    buff: bundle.buff,
                                    boss: bundle.boss,
                                });
                            }
                            if !pending_flag.swap(true, Ordering::SeqCst) {
                                let _ = ui_tx_eng.send_blocking(UiLoopMsg::SnapshotReady);
                            }
                        }
                        dirty_any = false;
                        dirty_dps = false;
                        force_publish = false;
                        last_publish = Instant::now();
                    }
                }
            })
            .ok();
    }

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
        let engine_tx_cd = engine_tx.clone();
        let active = Arc::clone(&countdown_active);
        let stop = Arc::clone(&shutdown_flag);
        std::thread::Builder::new()
            .name("yysls-countdown-tick".into())
            .spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    if active.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(100));
                        if engine_tx_cd.send(EngineMsg::CountdownTick).is_err() {
                            break;
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            })
            .ok();
    }

    // Silent background update check 3 seconds after startup (non-blocking)
    {
        let cmd_tx_upd = cmd_tx.clone();
        std::thread::Builder::new()
            .name("yysls-startup-update-check".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(3));
                let _ = cmd_tx_upd.send_blocking(AppCommand::CheckForUpdates { manual: false });
            })
            .ok();
    }

    // Start background automatic capture service (yysls-memory + live Npcap handoff)
    let capture_service = resources_dir.as_ref().and_then(|res| {
        match CaptureServiceHandle::start(res.clone(), data_dir.clone()) {
            Ok(handle) => {
                let cap_rx = handle.receiver().clone();
                let engine_tx_cap = engine_tx.clone();
                std::thread::Builder::new()
                    .name("yysls-capture-bridge".into())
                    .spawn(move || {
                        while let Ok(ev) = cap_rx.recv_blocking() {
                            if engine_tx_cap.send(EngineMsg::Capture(ev)).is_err() {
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

            let screen_bounds = cx
                .primary_display()
                .map(|d| d.bounds())
                .unwrap_or_else(|| Bounds::new(point(px(0.0), px(0.0)), size(px(1920.0), px(1080.0))));
            let screen_w = f32::from(screen_bounds.size.width);
            let screen_h = f32::from(screen_bounds.size.height);

            // Always start in Combat Mode (full-screen transparent & click-through) so launching
            // NEVER blocks the game. Users press `Alt + L` anytime to enter Config Mode.
            let (initial_layout, _) =
                OverlayLayout::load_or_default(&data_dir, screen_w, screen_h);
            let initial_locked = true;
            let initial_mode = ClickThroughMode::LayeredTransparent;

            let canvas_handle: Rc<RefCell<Option<Win32OverlayHandle>>> = Rc::new(RefCell::new(None));
            let canvas_window_cell: Rc<RefCell<Option<gpui::AnyWindowHandle>>> =
                Rc::new(RefCell::new(None));
            let canvas_view_cell: Rc<RefCell<Option<Entity<OverlayCanvasView>>>> =
                Rc::new(RefCell::new(None));
            let shared_hotzone: SharedCombatHotZone =
                Arc::new(std::sync::Mutex::new(CombatHotZone::default()));
            let shared_handle_for_watch: Arc<std::sync::Mutex<Option<Win32OverlayHandle>>> =
                Arc::new(std::sync::Mutex::new(None));
            let locked_flag = Arc::new(AtomicBool::new(initial_locked));

            // 1. Open SINGLE full-screen transparent overlay canvas window
            let canvas_handle_win = Rc::clone(&canvas_handle);
            let canvas_window_win = Rc::clone(&canvas_window_cell);
            let shared_handle_win = Arc::clone(&shared_handle_for_watch);
            let canvas_view_win = Rc::clone(&canvas_view_cell);
            let hotzone_win = Arc::clone(&shared_hotzone);
            let data_dir_win = data_dir.clone();
            let layout_win = initial_layout.clone();
            let theme_win = theme.clone();
            let npcap_win = npcap_summary.clone();
            let digest_win = digest_summary.clone();
            let buff_cat_win = Arc::clone(&buff_catalog);
            let cmd_tx_win = cmd_tx.clone();

            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(screen_bounds)),
                    titlebar: None,
                    focus: !initial_locked,
                    show: true,
                    kind: WindowKind::PopUp,
                    is_movable: false,
                    is_resizable: false,
                    is_minimizable: false,
                    window_background: WindowBackgroundAppearance::Transparent,
                    window_decorations: Some(WindowDecorations::Server),
                    ..Default::default()
                },
                move |window, cx| {
                    let view = cx.new(|cx| {
                        OverlayCanvasView::new(
                            window,
                            cx,
                            data_dir_win,
                            screen_w,
                            screen_h,
                            layout_win,
                            initial_locked,
                            npcap_missing,
                            theme_win,
                            npcap_win,
                            digest_win,
                            buff_cat_win,
                            initial_buff_snap,
                            initial_boss_snap,
                            hotzone_win,
                            cmd_tx_win,
                        )
                    });
                    if let Some(h) =
                        attach_fullscreen_overlay(window, initial_locked, initial_mode)
                    {
                        if initial_locked {
                            h.show_no_activate();
                        }
                        if let Ok(mut slot) = shared_handle_win.lock() {
                            *slot = Some(h.clone());
                        }
                        *canvas_handle_win.borrow_mut() = Some(h);
                    }
                    *canvas_window_win.borrow_mut() = Some(window.window_handle());
                    *canvas_view_win.borrow_mut() = Some(view.clone());
                    // Override `gpui-component`'s default opaque theme background on `Root`
                    // so the full-screen DirectComposition canvas stays 100% per-pixel transparent!
                    cx.new(|cx| Root::new(view, window, cx).bg(gpui::transparent_black()))
                },
            )
            .detach();

            // Lightweight Combat Mode hot-zone watcher (ONLY unlocks clicks on the small Boss
            // Title switcher pill & its open dropdown when cursor is visible over yysls.exe).
            {
                let hz_watch = Arc::clone(&shared_hotzone);
                let handle_watch = Arc::clone(&shared_handle_for_watch);
                let locked_watch = Arc::clone(&locked_flag);
                let stop_watch = Arc::clone(&shutdown_flag);
                let cmd_tx_watch = cmd_tx.clone();
                std::thread::Builder::new()
                    .name("yysls-hotzone-watch".into())
                    .spawn(move || {
                        let mut fg_cache = ForegroundGameCache::default();
                        let mut last_interactive = false;
                        let mut close_sent = false;
                        while !stop_watch.load(Ordering::Relaxed) {
                            if !locked_watch.load(Ordering::Relaxed) {
                                last_interactive = false;
                                close_sent = false;
                                std::thread::sleep(Duration::from_millis(200));
                                continue;
                            }
                            let hz = hz_watch.lock().map(|g| *g).unwrap_or_default();
                            if hz.title_rect.is_none() && hz.dropdown_rect.is_none() {
                                if last_interactive {
                                    last_interactive = false;
                                    let _ = cmd_tx_watch
                                        .send_blocking(AppCommand::SetCombatHotZoneInteractive(false));
                                }
                                close_sent = false;
                                std::thread::sleep(Duration::from_millis(200));
                                continue;
                            }
                            let handle_opt = handle_watch.lock().ok().and_then(|g| g.clone());
                            if let Some(handle) = handle_opt {
                                let res = handle.poll_combat_hotzone(&hz, &mut fg_cache);
                                if res.want_interactive != last_interactive {
                                    last_interactive = res.want_interactive;
                                    let _ = cmd_tx_watch.send_blocking(
                                        AppCommand::SetCombatHotZoneInteractive(last_interactive),
                                    );
                                }
                                if res.close_dropdown && !close_sent {
                                    close_sent = true;
                                    let _ = cmd_tx_watch.send_blocking(AppCommand::CloseFightMenu);
                                } else if hz.dropdown_rect.is_none() {
                                    close_sent = false;
                                }
                            }
                            std::thread::sleep(Duration::from_millis(30));
                        }
                    })
                    .ok();
            }

            // 2. System Tray & Global Hotkeys (`Alt+L`, `Ctrl+Shift+F8/F9/F10`)
            let tray = TrayAndHotkeys::init(
                resources_dir.as_deref(),
                initial_locked,
                initial_layout.show_dps,
                initial_layout.show_buff,
                initial_layout.show_boss_hp,
                cmd_tx.clone(),
            );

            // 3. Lightweight non-blocking UI loop (zero disk I/O or rDPS compute on UI thread!)
            let digest_for_uploader = digest_summary.clone();
            let res_for_uploader = resources_dir.clone();
            let data_for_uploader = data_dir.clone();
            let cmd_tx_loop = cmd_tx.clone();
            let ui_tx_loop = ui_tx.clone();
            let engine_tx_loop = engine_tx.clone();
            let latest_ui_loop = Arc::clone(&latest_ui_snap);
            let snap_pending_loop = Arc::clone(&snap_pending);
            let flush_tx_timeout = flush_done_tx.clone();
            cx.spawn(async move |cx| {
                let _keep_tray_alive = tray;
                let mut capture_service = capture_service;
                let mut locked = initial_locked;
                let mut show_dps = initial_layout.show_dps;
                let mut show_buff = initial_layout.show_buff;
                let mut show_boss = initial_layout.show_boss_hp;
                let click_mode = initial_mode;
                let mut available_update: Option<ReleaseUpdateInfo> = None;
                let mut update_busy = false;

                while let Ok(msg) = ui_rx.recv().await {
                    match msg {
                        UiLoopMsg::SnapshotReady => {
                            snap_pending_loop.store(false, Ordering::SeqCst);
                            let snap_opt = latest_ui_loop.lock().ok().and_then(|mut g| g.take());
                            if let (Some(snap), Some(cv)) =
                                (snap_opt, canvas_view_cell.borrow().clone())
                            {
                                cx.update(|cx| {
                                    cv.update(cx, |v, cx| {
                                        v.update_all_live(snap.dps, snap.buff, snap.boss, cx);
                                    });
                                });
                            }
                        }
                        UiLoopMsg::UpdateState(st) => {
                            match &st {
                                UpdateUiState::Available(info) => {
                                    available_update = Some(info.clone());
                                    update_busy = false;
                                    if let Some(it) = &_keep_tray_alive.update_item {
                                        it.set_text(format!(
                                            "发现新版 v{} · 点此热更新",
                                            info.version
                                        ));
                                    }
                                }
                                UpdateUiState::UpToDate | UpdateUiState::Failed(_) => {
                                    update_busy = false;
                                }
                                _ => {}
                            }
                            if let Some(cv) = canvas_view_cell.borrow().clone() {
                                cx.update(|cx| {
                                    cv.update(cx, |v, cx| v.set_update_state(st, cx));
                                });
                            }
                        }
                        UiLoopMsg::Command(cmd) => {
                            if !matches!(cmd, AppCommand::SetCombatHotZoneInteractive(_)) {
                                log_line(&format!("Command received: {cmd:?}"));
                            }
                            match cmd {
                                AppCommand::ToggleCanvasVisible => {
                                    if let Some(h) = canvas_handle.borrow().as_ref() {
                                        if h.is_visible() {
                                            h.hide();
                                        } else {
                                            h.show_no_activate();
                                        }
                                    }
                                }
                                AppCommand::ToggleLock => {
                                    locked = !locked;
                                    locked_flag.store(locked, Ordering::Relaxed);
                                    if let Some(cv) = canvas_view_cell.borrow().clone() {
                                        cx.update(|cx| {
                                            cv.update(cx, |v, cx| v.set_locked(locked, cx));
                                        });
                                    }
                                    if locked {
                                        if let Some(wh) = *canvas_window_cell.borrow() {
                                            cx.update(|cx| {
                                                let _ = cx.update_window(wh, |_, window, cx| {
                                                    window.blur(cx);
                                                });
                                            });
                                        }
                                    }
                                    if let Some(h) = canvas_handle.borrow().as_ref() {
                                        h.set_click_through(locked, click_mode);
                                    }
                                    if let Some(item) = &_keep_tray_alive.lock_item {
                                        item.set_checked(locked);
                                    }
                                }
                                AppCommand::SetCombatHotZoneInteractive(interactive) => {
                                    if locked {
                                        if let Some(h) = canvas_handle.borrow().as_ref() {
                                            h.set_combat_hotzone_interactive(interactive);
                                        }
                                    }
                                }
                                AppCommand::CloseFightMenu => {
                                    if let Some(cv) = canvas_view_cell.borrow().clone() {
                                        cx.update(|cx| {
                                            cv.update(cx, |v, cx| v.close_fight_menu(cx));
                                        });
                                    }
                                }
                                AppCommand::ToggleWidgetVisible(kind) => {
                                    let (now_visible, item) = match kind {
                                        WidgetKind::Dps => {
                                            show_dps = !show_dps;
                                            (show_dps, &_keep_tray_alive.show_dps_item)
                                        }
                                        WidgetKind::Buff => {
                                            show_buff = !show_buff;
                                            (show_buff, &_keep_tray_alive.show_buff_item)
                                        }
                                        WidgetKind::BossHp => {
                                            show_boss = !show_boss;
                                            (show_boss, &_keep_tray_alive.show_boss_item)
                                        }
                                    };
                                    if let Some(it) = item {
                                        it.set_checked(now_visible);
                                    }
                                    if let Some(cv) = canvas_view_cell.borrow().clone() {
                                        cx.update(|cx| {
                                            cv.update(cx, |v, cx| {
                                                v.set_widget_visible(kind, now_visible, cx);
                                            });
                                        });
                                    }
                                }
                                AppCommand::ResetLayout => {
                                    show_dps = true;
                                    show_buff = true;
                                    show_boss = true;
                                    if let Some(it) = &_keep_tray_alive.show_dps_item {
                                        it.set_checked(true);
                                    }
                                    if let Some(it) = &_keep_tray_alive.show_buff_item {
                                        it.set_checked(true);
                                    }
                                    if let Some(it) = &_keep_tray_alive.show_boss_item {
                                        it.set_checked(true);
                                    }
                                    if let Some(cv) = canvas_view_cell.borrow().clone() {
                                        cx.update(|cx| {
                                            cv.update(cx, |v, cx| v.reset_layout(cx));
                                        });
                                    }
                                }
                                AppCommand::ReloadTheme => {
                                    let reloaded = OverlayTheme::load_from_path(&theme_path);
                                    if let Some(cv) = canvas_view_cell.borrow().clone() {
                                        cx.update(|cx| {
                                            cv.update(cx, |v, cx| v.set_theme(reloaded, cx));
                                        });
                                    }
                                }
                                AppCommand::OpenNpcapDownload => {
                                    open_url_in_browser(NPCAP_DOWNLOAD_URL);
                                }
                                AppCommand::CheckForUpdates { manual } => {
                                    if update_busy {
                                        continue;
                                    }
                                    if manual {
                                        if let Some(info) = available_update.clone() {
                                            let tx_confirm = cmd_tx_loop.clone();
                                            prompt_update_available_async(info, move || {
                                                let _ = tx_confirm
                                                    .send_blocking(AppCommand::ApplyAvailableUpdate);
                                            });
                                            continue;
                                        }
                                    }
                                    update_busy = true;
                                    let _ = ui_tx_loop
                                        .send_blocking(UiLoopMsg::UpdateState(UpdateUiState::Checking));
                                    let ui_tx_bg = ui_tx_loop.clone();
                                    let cmd_tx_bg = cmd_tx_loop.clone();
                                    std::thread::Builder::new()
                                        .name("yysls-update-check".into())
                                        .spawn(move || match check_latest_release() {
                                            Ok(Some(info)) => {
                                                log_line(&format!(
                                                    "Updater: new version available v{} (current v{CURRENT_VERSION})",
                                                    info.version
                                                ));
                                                let _ = ui_tx_bg.send_blocking(
                                                    UiLoopMsg::UpdateState(
                                                        UpdateUiState::Available(info.clone()),
                                                    ),
                                                );
                                                prompt_update_available_async(info, move || {
                                                    let _ = cmd_tx_bg.send_blocking(
                                                        AppCommand::ApplyAvailableUpdate,
                                                    );
                                                });
                                            }
                                            Ok(None) => {
                                                log_line(&format!(
                                                    "Updater: up to date (v{CURRENT_VERSION})"
                                                ));
                                                let _ = ui_tx_bg.send_blocking(
                                                    UiLoopMsg::UpdateState(UpdateUiState::UpToDate),
                                                );
                                                if manual {
                                                    show_update_notice_async(
                                                        "燕云 Logs · 检查热更新".to_string(),
                                                        format!(
                                                            "当前已是最新版本 v{CURRENT_VERSION}，无需更新。"
                                                        ),
                                                        false,
                                                    );
                                                }
                                            }
                                            Err(e) => {
                                                log_line(&format!("Updater check error: {e:#}"));
                                                let _ = ui_tx_bg.send_blocking(
                                                    UiLoopMsg::UpdateState(UpdateUiState::Failed(
                                                        e.to_string(),
                                                    )),
                                                );
                                                if manual {
                                                    show_update_notice_async(
                                                        "燕云 Logs · 检查更新失败".to_string(),
                                                        format!(
                                                            "{e}\n\n是否打开 GitHub Releases 页面手动检查？"
                                                        ),
                                                        true,
                                                    );
                                                }
                                            }
                                        })
                                        .ok();
                                }
                                AppCommand::ApplyAvailableUpdate => {
                                    if update_busy {
                                        continue;
                                    }
                                    let Some(info) = available_update.clone() else {
                                        let _ = cmd_tx_loop.send_blocking(
                                            AppCommand::CheckForUpdates { manual: true },
                                        );
                                        continue;
                                    };
                                    update_busy = true;
                                    let ui_tx_bg = ui_tx_loop.clone();
                                    let cmd_tx_bg = cmd_tx_loop.clone();
                                    std::thread::Builder::new()
                                        .name("yysls-update-apply".into())
                                        .spawn(move || {
                                            let ver = info.version.clone();
                                            let ui_tx_prog = ui_tx_bg.clone();
                                            let ver_prog = ver.clone();
                                            let res = download_and_stage_update(&info, move |pct| {
                                                let _ = ui_tx_prog.send_blocking(
                                                    UiLoopMsg::UpdateState(
                                                        UpdateUiState::Downloading {
                                                            version: ver_prog.clone(),
                                                            progress_pct: pct,
                                                        },
                                                    ),
                                                );
                                            })
                                            .and_then(|stage_root| {
                                                let _ = ui_tx_bg.send_blocking(
                                                    UiLoopMsg::UpdateState(UpdateUiState::Applying {
                                                        version: ver.clone(),
                                                    }),
                                                );
                                                spawn_self_replace_and_relaunch(&stage_root)
                                            });
                                            match res {
                                                Ok(()) => {
                                                    log_line(&format!(
                                                        "Updater: staged v{ver}, exiting for atomic replace..."
                                                    ));
                                                    let _ = cmd_tx_bg.send_blocking(AppCommand::Quit);
                                                }
                                                Err(e) => {
                                                    log_line(&format!("Updater apply error: {e:#}"));
                                                    let _ = ui_tx_bg.send_blocking(
                                                        UiLoopMsg::UpdateState(
                                                            UpdateUiState::Failed(e.to_string()),
                                                        ),
                                                    );
                                                    show_update_notice_async(
                                                        "燕云 Logs · 自动热更新失败".to_string(),
                                                        format!(
                                                            "{e}\n\n是否打开 GitHub Releases 页面手动下载新版？"
                                                        ),
                                                        true,
                                                    );
                                                }
                                            }
                                        })
                                        .ok();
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
                                    let _ = engine_tx_loop.send(EngineMsg::PinSelfActor(aid));
                                }
                                AppCommand::AddMonitorTarget {
                                    key,
                                    target,
                                    own_only,
                                } => {
                                    let _ = engine_tx_loop.send(EngineMsg::AddMonitorTarget {
                                        key,
                                        target,
                                        own_only,
                                    });
                                }
                                AppCommand::ToggleMonitorTargetOwnOnly { key, target } => {
                                    let _ = engine_tx_loop.send(
                                        EngineMsg::ToggleMonitorTargetOwnOnly { key, target },
                                    );
                                }
                                AppCommand::RemoveMonitorTarget { key, target } => {
                                    let _ = engine_tx_loop
                                        .send(EngineMsg::RemoveMonitorTarget { key, target });
                                }
                                AppCommand::AddBossMarker(pct) => {
                                    let _ = engine_tx_loop.send(EngineMsg::AddBossMarker(pct));
                                }
                                AppCommand::UpdateBossMarker { id, percent } => {
                                    let _ = engine_tx_loop
                                        .send(EngineMsg::UpdateBossMarker { id, percent });
                                }
                                AppCommand::RemoveBossMarker(id) => {
                                    let _ = engine_tx_loop.send(EngineMsg::RemoveBossMarker(id));
                                }
                                AppCommand::Quit => {
                                    shutdown_flag.store(true, Ordering::SeqCst);
                                    let _ = engine_tx_loop.send(EngineMsg::FlushAndShutdown);
                                    if let Some(h) = canvas_handle.borrow().as_ref() {
                                        h.set_quitting();
                                    }
                                    if let Some(mut svc) = capture_service.take() {
                                        std::thread::Builder::new()
                                            .name("yysls-capture-stop".into())
                                            .spawn(move || svc.stop())
                                            .ok();
                                    }
                                    // Bounded non-blocking wait (max 400ms) for engine flush before exit
                                    let timeout_tx = flush_tx_timeout.clone();
                                    std::thread::Builder::new()
                                        .name("yysls-quit-timeout".into())
                                        .spawn(move || {
                                            std::thread::sleep(Duration::from_millis(400));
                                            let _ = timeout_tx.try_send(());
                                        })
                                        .ok();
                                    let _ = flush_done_rx.recv().await;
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
