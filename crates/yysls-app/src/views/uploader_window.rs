//! Full 3-Step Native GPUI Uploader Workbench (`yylogs上传器.exe` / `--uploader`).
//!
//! Covers:
//! - Official `https://yylogs.dreemurr.net` login/logout & remote task cancellation
//! - Local session scanner (`%APPDATA%\YyslsLogs\sessions` + custom roots)
//! - Fight-level selection (`全选` / `仅击杀` / `清空`)
//! - Background `.yylogs` & `.parsed.yylogs` local preparsing with live progress
//! - 3-worker resumable chunked batch upload + clickable report links
//! - Active-session-safe automatic cache cleanup
//! - Native Win32 `WinVerifyTrust` Npcap downloader & UAC installer.

use async_channel::Sender;
use chrono::Utc;
use gpui::prelude::*;
use gpui::{Context, Entity, MouseButton, Window, div, px, rgb, rgba};
use gpui_component::input::{Input, InputState};
use gpui_component::scroll::ScrollableElement;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use yysls_domain::policy::DomainContext;
use yysls_storage::battle_selection::{
    BattleSummary, export_filtered_reader_to_package, inspect_reader_battles,
    inspect_recovered_statistics_battles,
};
use yysls_storage::preparser::{ActivityLeadInsConfig, build_parsed_package_from_reader};
use yysls_storage::session_store::{
    DiscoveredSession, portable_logs_dir, resolve_session_roots, scan_sessions,
};
use yysls_storage::yylogs_pack::{SourceReader, UploadFormatLimits, create_upload_package};
use yysls_uploader::cache_cleanup::{
    UploaderSettings, cleanup_after_completed_upload, read_uploader_settings,
    record_package_lineage, save_uploader_settings,
};
use yysls_uploader::client::{RemoteUploadTask, UploadClient, UploadUser};
use yysls_uploader::npcap_setup::{
    NPCAP_OFFICIAL_PAGE, download_and_verify_npcap_installer, shell_execute_open,
};

#[derive(Debug, Clone)]
struct QueueEntry {
    id: u64,
    file: PathBuf,
    label: String,
    mode: String,
    size_bytes: u64,
    status: String, // "waiting" | "uploading" | "committing" | "complete" | "failed"
    progress_pct: f32,
    speed_bps: f64,
    report_url: Option<String>,
    note: Option<String>,
}

enum UploaderEvent {
    LoginOk(UploadUser, Vec<RemoteUploadTask>),
    LoginErr(String),
    LoggedOut,
    LogoutErr(String),
    TasksUpdated(Vec<RemoteUploadTask>),
    TaskCancelErr(String),
    Notice(String),
    BattlesLoaded {
        session_dir: PathBuf,
        battles: Vec<BattleSummary>,
    },
    BattlesLoadErr {
        session_dir: PathBuf,
        err: String,
    },
    PackProgress {
        done: usize,
        total: usize,
        label: String,
    },
    PackFinished(QueueEntry),
    PackErr(String),
    UploadProgress {
        id: u64,
        stage: String,
        pct: f32,
        speed_bps: f64,
    },
    UploadFinished {
        id: u64,
        report_url: Option<String>,
        note: Option<String>,
        error: Option<String>,
    },
    BatchDone,
    NpcapStatus(String),
}

pub struct UploaderWindowView {
    resources_dir: Option<PathBuf>,
    data_dir: PathBuf,
    digest_summary: String,
    npcap_summary: String,
    notice: String,

    // Auth & client
    client: Option<Arc<UploadClient>>,
    user: Option<UploadUser>,
    remote_tasks: Vec<RemoteUploadTask>,
    username_input: Entity<InputState>,
    password_input: Entity<InputState>,
    auth_busy: bool,

    // Settings
    settings: UploaderSettings,

    // Step 1 & 2: Sessions & fights
    roots: Vec<PathBuf>,
    sessions: Vec<DiscoveredSession>,
    selected_session: Option<usize>,
    battles: Vec<BattleSummary>,
    selected_fight_paths: BTreeSet<String>,
    loading_battles: bool,
    pack_busy: bool,
    pack_progress_text: String,

    // Step 3: Upload queue
    queue: Vec<QueueEntry>,
    next_queue_id: u64,
    upload_busy: bool,
    npcap_busy: bool,

    ev_tx: Sender<UploaderEvent>,
}

impl UploaderWindowView {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        resources_dir: Option<PathBuf>,
        data_dir: PathBuf,
        digest_summary: String,
    ) -> Self {
        let username_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("官网账号 / 邮箱"));
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("密码（仅内存保存）")
                .masked(true)
        });

        let limits = resources_dir
            .as_deref()
            .and_then(|d| UploadFormatLimits::load(d).ok())
            .unwrap_or_default();
        let client = UploadClient::new(data_dir.join("upload-state.json"), limits)
            .ok()
            .map(Arc::new);
        let settings = read_uploader_settings(&data_dir);
        let roots = resolve_session_roots(&data_dir);
        let sessions = scan_sessions(&roots);
        let npcap_summary = yysls_capture::probe_npcap().summary_line();

        let (ev_tx, ev_rx) = async_channel::unbounded::<UploaderEvent>();

        cx.spawn(async move |this, cx| {
            while let Ok(ev) = ev_rx.recv().await {
                let _ = this.update(cx, |view, cx| {
                    view.apply_event(ev);
                    cx.notify();
                });
            }
        })
        .detach();

        let default_notice = if settings.local_preparse {
            "选择左侧战斗会话 → 勾选场次 → 本地预解析并上传至 yylogs.dreemurr.net"
        } else {
            "选择左侧战斗会话 → 勾选场次 → 生成原始包并上传至 yylogs.dreemurr.net"
        };

        Self {
            resources_dir,
            data_dir,
            digest_summary,
            npcap_summary,
            notice: default_notice.to_string(),
            client,
            user: None,
            remote_tasks: Vec::new(),
            username_input,
            password_input,
            auth_busy: false,
            settings,
            roots,
            sessions,
            selected_session: None,
            battles: Vec::new(),
            selected_fight_paths: BTreeSet::new(),
            loading_battles: false,
            pack_busy: false,
            pack_progress_text: String::new(),
            queue: Vec::new(),
            next_queue_id: 1,
            upload_busy: false,
            npcap_busy: false,
            ev_tx,
        }
    }

    fn apply_event(&mut self, ev: UploaderEvent) {
        match ev {
            UploaderEvent::LoginOk(u, tasks) => {
                self.auth_busy = false;
                self.notice = format!("已登录：{}", u.display_name());
                self.user = Some(u);
                self.remote_tasks = tasks;
            }
            UploaderEvent::LoginErr(err) => {
                self.auth_busy = false;
                self.notice = format!("登录失败：{err}");
            }
            UploaderEvent::LoggedOut => {
                self.auth_busy = false;
                self.user = None;
                self.remote_tasks.clear();
                self.notice = "已退出登录".to_string();
            }
            UploaderEvent::LogoutErr(err) => {
                self.auth_busy = false;
                self.notice = format!("退出登录失败：{err}");
            }
            UploaderEvent::TasksUpdated(tasks) => {
                self.remote_tasks = tasks;
            }
            UploaderEvent::TaskCancelErr(err) => {
                self.notice = format!("取消云端任务失败：{err}");
            }
            UploaderEvent::Notice(msg) => {
                self.notice = msg;
            }
            UploaderEvent::BattlesLoaded {
                session_dir,
                battles,
            } => {
                let still_selected = self
                    .selected_session
                    .and_then(|idx| self.sessions.get(idx))
                    .is_some_and(|s| s.session_dir == session_dir);
                if still_selected {
                    self.loading_battles = false;
                    self.selected_fight_paths =
                        battles.iter().map(|b| b.path.clone()).collect();
                    self.notice = format!("已加载 {} 场战斗记录", battles.len());
                    self.battles = battles;
                }
            }
            UploaderEvent::BattlesLoadErr { session_dir, err } => {
                let still_selected = self
                    .selected_session
                    .and_then(|idx| self.sessions.get(idx))
                    .is_some_and(|s| s.session_dir == session_dir);
                if still_selected {
                    self.loading_battles = false;
                    self.notice = format!("读取场次失败：{err}");
                }
            }
            UploaderEvent::PackProgress { done, total, label } => {
                self.pack_progress_text = format!("[{done}/{total}] {label}");
            }
            UploaderEvent::PackFinished(mut entry) => {
                self.pack_busy = false;
                self.pack_progress_text.clear();
                self.notice = format!("打包完成：{}", entry.label);
                entry.id = self.next_queue_id;
                self.next_queue_id = self.next_queue_id.saturating_add(1);
                self.queue.push(entry);
            }
            UploaderEvent::PackErr(err) => {
                self.pack_busy = false;
                self.pack_progress_text.clear();
                self.notice = format!("打包失败：{err}");
            }
            UploaderEvent::UploadProgress {
                id,
                stage,
                pct,
                speed_bps,
            } => {
                if let Some(item) = self.queue.iter_mut().find(|q| q.id == id) {
                    item.status = stage;
                    item.progress_pct = pct;
                    item.speed_bps = speed_bps;
                }
            }
            UploaderEvent::UploadFinished {
                id,
                report_url,
                note,
                error,
            } => {
                if let Some(item) = self.queue.iter_mut().find(|q| q.id == id) {
                    if let Some(err) = error {
                        item.status = "failed".to_string();
                        item.note = Some(err);
                    } else {
                        item.status = "complete".to_string();
                        item.progress_pct = 100.0;
                        item.report_url = report_url;
                        item.note = note;
                    }
                }
            }
            UploaderEvent::BatchDone => {
                self.upload_busy = false;
                self.refresh_sessions();
            }
            UploaderEvent::NpcapStatus(msg) => {
                self.npcap_busy = false;
                self.npcap_summary = yysls_capture::probe_npcap().summary_line();
                self.notice = msg;
            }
        }
    }

    fn refresh_sessions(&mut self) {
        let prev_dir = self
            .selected_session
            .and_then(|idx| self.sessions.get(idx))
            .map(|s| s.session_dir.clone());
        self.roots = resolve_session_roots(&self.data_dir);
        self.sessions = scan_sessions(&self.roots);
        self.selected_session = prev_dir.and_then(|dir| {
            self.sessions.iter().position(|s| s.session_dir == dir)
        });
        if self.selected_session.is_none() {
            self.battles.clear();
            self.selected_fight_paths.clear();
            self.loading_battles = false;
        }
        self.npcap_summary = yysls_capture::probe_npcap().summary_line();
    }

    fn start_login(&mut self, cx: &mut Context<Self>) {
        if self.auth_busy || self.upload_busy {
            return;
        }
        let Some(client) = self.client.clone() else {
            return;
        };
        let username = self.username_input.read(cx).value().trim().to_string();
        let password = self.password_input.read(cx).value().to_string();
        if username.is_empty() || password.is_empty() {
            self.notice = "请输入官网账号和密码".to_string();
            cx.notify();
            return;
        }
        self.auth_busy = true;
        self.notice = "正在登录 yylogs.dreemurr.net…".to_string();
        let tx = self.ev_tx.clone();
        std::thread::spawn(move || match client.login(&username, &password) {
            Ok(user) => {
                let tasks = client.list_active_tasks().unwrap_or_default();
                let _ = tx.send_blocking(UploaderEvent::LoginOk(user, tasks));
            }
            Err(e) => {
                let _ = tx.send_blocking(UploaderEvent::LoginErr(e.to_string()));
            }
        });
        cx.notify();
    }

    fn start_logout(&mut self, cx: &mut Context<Self>) {
        if self.auth_busy {
            return;
        }
        if self.upload_busy {
            self.notice = "当前正在上传，请先停止上传后再退出登录".to_string();
            cx.notify();
            return;
        }
        let Some(client) = self.client.clone() else {
            return;
        };
        self.auth_busy = true;
        let tx = self.ev_tx.clone();
        std::thread::spawn(move || match client.logout() {
            Ok(()) => {
                let _ = tx.send_blocking(UploaderEvent::LoggedOut);
            }
            Err(e) => {
                let _ = tx.send_blocking(UploaderEvent::LogoutErr(e.to_string()));
            }
        });
        cx.notify();
    }

    fn cancel_remote_task(&mut self, id: String, cx: &mut Context<Self>) {
        if self.upload_busy {
            self.notice = "当前正在上传，请先停止上传后再取消云端任务".to_string();
            cx.notify();
            return;
        }
        let Some(client) = self.client.clone() else {
            return;
        };
        let tx = self.ev_tx.clone();
        std::thread::spawn(move || match client.cancel_task(&id) {
            Ok(()) => {
                let tasks = client.list_active_tasks().unwrap_or_default();
                let _ = tx.send_blocking(UploaderEvent::TasksUpdated(tasks));
                let _ = tx.send_blocking(UploaderEvent::Notice("已取消云端上传任务".to_string()));
            }
            Err(e) => {
                let _ = tx.send_blocking(UploaderEvent::TaskCancelErr(e.to_string()));
            }
        });
        cx.notify();
    }

    fn select_session(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(sess) = self.sessions.get(idx).cloned() else {
            return;
        };
        let Some(res_dir) = self.resources_dir.clone() else {
            self.notice = "缺少 resources/ 配置目录".to_string();
            cx.notify();
            return;
        };
        self.selected_session = Some(idx);
        self.battles.clear();
        self.selected_fight_paths.clear();
        self.loading_battles = true;
        self.notice = format!("正在扫描会话 {} 的战斗场次…", sess.name);

        let session_dir = sess.session_dir.clone();
        let tx = self.ev_tx.clone();
        std::thread::spawn(move || {
            let res: anyhow::Result<Vec<BattleSummary>> = (|| {
                let domain = DomainContext::load(&res_dir)?;
                let limits = UploadFormatLimits::load(&res_dir)?;
                if sess.statistics_only {
                    domain.set_local_runtime_preset(None);
                    Ok(inspect_recovered_statistics_battles(&sess.capture_dir, &domain, &limits)?.battles)
                } else {
                    let reader = SourceReader::open(&sess.capture_dir, true, limits)?;
                    for verified in
                        yysls_memory::collect_verified_presets_from_reader(&reader, &res_dir)
                    {
                        domain.admit_verified_remote_preset(
                            verified.schema_preset,
                            verified.game_data_sha256.as_deref(),
                        );
                    }
                    if sess.local_only_schema {
                        let local_preset = reader
                            .read_json("manifest.json")
                            .ok()
                            .flatten()
                            .and_then(|m| {
                                m.get("schemaPreset")
                                    .and_then(|v| v.as_u64())
                                    .or_else(|| {
                                        m.pointer("/propertySchemaProfile/count")
                                            .and_then(|v| v.as_u64())
                                    })
                            })
                            .map(|n| n as usize);
                        domain.set_local_runtime_preset(local_preset);
                    } else {
                        domain.set_local_runtime_preset(None);
                    }
                    let mut warnings = Vec::new();
                    Ok(inspect_reader_battles(&reader, &domain, &mut warnings)?.battles)
                }
            })();
            match res {
                Ok(battles) => {
                    let _ = tx.send_blocking(UploaderEvent::BattlesLoaded {
                        session_dir,
                        battles,
                    });
                }
                Err(e) => {
                    let _ = tx.send_blocking(UploaderEvent::BattlesLoadErr {
                        session_dir,
                        err: e.to_string(),
                    });
                }
            }
        });
        cx.notify();
    }

    fn start_pack(&mut self, preparse: bool, cx: &mut Context<Self>) {
        if self.pack_busy {
            return;
        }
        let Some(sess_idx) = self.selected_session else {
            self.notice = "请先在步骤 1 选择一个战斗会话".to_string();
            cx.notify();
            return;
        };
        let Some(sess) = self.sessions.get(sess_idx).cloned() else {
            return;
        };
        if sess.statistics_only {
            self.notice =
                "该会话仅包含恢复统计文件（缺少 battles/index.jsonl 完整录制），无法打包上传"
                    .to_string();
            cx.notify();
            return;
        }
        if sess.local_only_schema {
            self.notice =
                "该会话使用本地运行期协议字典（仅本地浮窗），未获官网签名校验，禁止打包上传至官网"
                    .to_string();
            cx.notify();
            return;
        }
        let Some(res_dir) = self.resources_dir.clone() else {
            return;
        };
        if self.selected_fight_paths.is_empty() {
            self.notice = "请至少勾选一场战斗".to_string();
            cx.notify();
            return;
        }

        let selected: Vec<String> = self.selected_fight_paths.iter().cloned().collect();
        let out_dir = portable_logs_dir().join("packages");
        let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
        let ext = if preparse { "parsed.yylogs" } else { "yylogs" };
        let out_file = out_dir.join(format!("{}-{stamp}.{ext}", sess.name));
        let data_dir = self.data_dir.clone();
        let tx = self.ev_tx.clone();

        self.pack_busy = true;
        self.pack_progress_text = "准备中…".to_string();
        self.notice = if preparse {
            "正在本地预解析并生成 .parsed.yylogs…".to_string()
        } else {
            "正在打包原始 .yylogs…".to_string()
        };

        std::thread::spawn(move || {
            let res: anyhow::Result<QueueEntry> = (|| {
                let domain = Arc::new(DomainContext::load(&res_dir)?);
                let limits = UploadFormatLimits::load(&res_dir)?;
                let tx_p = tx.clone();

                let session_completed = sess.capture_dir.join("completion.json").is_file();
                let reader = SourceReader::open(&sess.capture_dir, true, limits.clone())?;
                for verified in
                    yysls_memory::collect_verified_presets_from_reader(&reader, &res_dir)
                {
                    domain.admit_verified_remote_preset(
                        verified.schema_preset,
                        verified.game_data_sha256.as_deref(),
                    );
                }
                let mut inspect_warnings = Vec::new();
                let inspected = inspect_reader_battles(&reader, &domain, &mut inspect_warnings)?;
                let disk_paths: BTreeSet<&str> =
                    inspected.battles.iter().map(|b| b.path.as_str()).collect();
                let total_fights = inspected.battles.len();
                let all_disk_fights_selected = total_fights > 0
                    && selected.len() == total_fights
                    && selected.iter().all(|p| disk_paths.contains(p.as_str()));
                let pre_full_session = session_completed && all_disk_fights_selected;
                let selected_arg = if pre_full_session {
                    None
                } else {
                    Some(selected.as_slice())
                };

                let (built, actual_selected_fights, actual_total_fights) = if preparse {
                    let act = ActivityLeadInsConfig::load(&res_dir)?;
                    let out = build_parsed_package_from_reader(
                        &reader,
                        &out_file,
                        &domain,
                        &act,
                        selected_arg,
                        |done, total, label| {
                            let _ = tx_p.send_blocking(UploaderEvent::PackProgress {
                                done,
                                total,
                                label: label.to_string(),
                            });
                        },
                    )?;
                    (out.package, out.selected_fights, out.total_fights)
                } else if pre_full_session {
                    drop(reader);
                    let pkg = create_upload_package(
                        &sess.capture_dir,
                        &out_file,
                        true,
                        limits,
                        |d, t, f| {
                            let _ = tx_p.send_blocking(UploaderEvent::PackProgress {
                                done: d,
                                total: t,
                                label: f.to_string(),
                            });
                        },
                    )?;
                    (pkg, total_fights, total_fights)
                } else {
                    let out = export_filtered_reader_to_package(
                        &reader,
                        &out_file,
                        &domain,
                        selected_arg,
                        |d, t, f| {
                            let _ = tx_p.send_blocking(UploaderEvent::PackProgress {
                                done: d,
                                total: t,
                                label: f.to_string(),
                            });
                        },
                    )?;
                    (out.package, out.selected_fights, out.total_fights)
                };

                let actual_full_session = session_completed
                    && actual_total_fights > 0
                    && actual_selected_fights == actual_total_fights
                    && selected.len() == actual_total_fights;

                record_package_lineage(
                    &data_dir,
                    &built.path,
                    &sess.name,
                    &sess.session_dir,
                    &sess.capture_dir,
                    actual_full_session,
                );

                Ok(QueueEntry {
                    id: 0,
                    label: built
                        .path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string(),
                    file: built.path,
                    mode: built.mode,
                    size_bytes: built.bytes,
                    status: "waiting".to_string(),
                    progress_pct: 0.0,
                    speed_bps: 0.0,
                    report_url: None,
                    note: Some(format!("{} 场战斗", actual_selected_fights)),
                })
            })();
            match res {
                Ok(entry) => {
                    let _ = tx.send_blocking(UploaderEvent::PackFinished(entry));
                }
                Err(e) => {
                    let _ = tx.send_blocking(UploaderEvent::PackErr(e.to_string()));
                }
            }
        });
        cx.notify();
    }

    fn start_upload_queue(&mut self, cx: &mut Context<Self>) {
        if self.upload_busy || self.auth_busy {
            return;
        }
        let Some(client) = self.client.clone() else {
            return;
        };
        if self.user.is_none() {
            self.notice = "请先在左侧登录 yylogs.dreemurr.net 账号".to_string();
            cx.notify();
            return;
        }
        let jobs: Vec<(u64, PathBuf)> = self
            .queue
            .iter()
            .filter(|q| q.status == "waiting" || q.status == "failed")
            .map(|q| (q.id, q.file.clone()))
            .collect();
        if jobs.is_empty() {
            self.notice = "上传队列中没有待上传的文件".to_string();
            cx.notify();
            return;
        }

        self.upload_busy = true;
        self.notice = format!("正在上传 {} 个文件…", jobs.len());
        let tx = self.ev_tx.clone();
        let data_dir = self.data_dir.clone();
        let roots = self.roots.clone();
        let settings = self.settings.clone();

        std::thread::spawn(move || {
            for (id, file) in jobs {
                let tx_p = tx.clone();
                match client.upload_file(&file, move |p| {
                    let pct = if p.total_bytes > 0 {
                        ((p.done_bytes as f64 / p.total_bytes as f64) * 100.0) as f32
                    } else {
                        0.0
                    };
                    let _ = tx_p.send_blocking(UploaderEvent::UploadProgress {
                        id,
                        stage: p.stage,
                        pct,
                        speed_bps: p.speed_bps,
                    });
                }) {
                    Ok(receipt) => {
                        let cleanup = cleanup_after_completed_upload(
                            &file, false, &data_dir, &roots, &settings,
                        );
                        let _ = tx.send_blocking(UploaderEvent::UploadFinished {
                            id,
                            report_url: Some(receipt.url),
                            note: cleanup.note.or(Some(format!("报告 ID: {}", receipt.id))),
                            error: None,
                        });
                    }
                    Err(e) => {
                        let _ = tx.send_blocking(UploaderEvent::UploadFinished {
                            id,
                            report_url: None,
                            note: None,
                            error: Some(e.to_string()),
                        });
                        break;
                    }
                }
            }
            let _ = tx.send_blocking(UploaderEvent::BatchDone);
        });
        cx.notify();
    }

    fn stop_upload(&mut self, cx: &mut Context<Self>) {
        if let Some(ref client) = self.client {
            client.stop();
        }
        self.notice = "正在停止当前上传…".to_string();
        cx.notify();
    }

    fn start_npcap_install(&mut self, cx: &mut Context<Self>) {
        if self.npcap_busy {
            return;
        }
        self.npcap_busy = true;
        self.notice = "正在从 npcap.com 下载驱动并进行 Windows 数字签名验签…".to_string();
        let data_dir = self.data_dir.clone();
        let tx = self.ev_tx.clone();
        std::thread::spawn(move || match download_and_verify_npcap_installer(&data_dir) {
            Ok(exe_path) => {
                match shell_execute_open(&exe_path.to_string_lossy(), true) {
                    Ok(()) => {
                        let _ = tx.send_blocking(UploaderEvent::NpcapStatus(
                            "Npcap 官方签名验签通过，已拉起安装程序".to_string(),
                        ));
                    }
                    Err(e) => {
                        let _ = tx.send_blocking(UploaderEvent::NpcapStatus(format!(
                            "验签通过但启动安装程序失败：{e}"
                        )));
                    }
                }
            }
            Err(e) => {
                let _ = tx.send_blocking(UploaderEvent::NpcapStatus(format!("Npcap 下载/验签失败：{e}")));
            }
        });
        cx.notify();
    }

    fn toggle_setting(&mut self, which: &str, cx: &mut Context<Self>) {
        match which {
            "preparse" => {
                self.settings.local_preparse = !self.settings.local_preparse;
                self.settings.upload_preparse = self.settings.local_preparse;
                self.notice = if self.settings.local_preparse {
                    "已切换默认打包策略：生成轻量预解析包 (.parsed.yylogs)".to_string()
                } else {
                    "已切换默认打包策略：生成原始包 (.yylogs)".to_string()
                };
            }
            "clean_pkg" => {
                self.settings.auto_clean_packages = !self.settings.auto_clean_packages;
                if !self.settings.auto_clean_packages {
                    self.settings.auto_clean_sessions = false;
                }
            }
            "clean_sess" => {
                if self.settings.auto_clean_packages {
                    self.settings.auto_clean_sessions = !self.settings.auto_clean_sessions;
                }
            }
            _ => {}
        }
        if let Ok(saved) = save_uploader_settings(&self.data_dir, self.settings.clone()) {
            self.settings = saved;
        }
        cx.notify();
    }
}

impl Render for UploaderWindowView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let logged_in = self.user.is_some();
        let selected_sess = self.selected_session;
        let logs_dir_open = portable_logs_dir().to_string_lossy().to_string();

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(0x11151d))
            .text_color(rgb(0xf0f4f8))
            // Top Header
            .child(
                div()
                    .h(px(46.0))
                    .px(px(16.0))
                    .bg(rgb(0x171d28))
                    .border_b_1()
                    .border_color(rgba(0xffffff16))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .text_size(px(15.0))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(rgb(0xf5cf83))
                                    .child("燕云 Logs · 原生 Rust 上传工作台"),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(rgb(0x8fa1b5))
                                    .child("yylogs.dreemurr.net"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(rgb(0x70dece))
                                    .child(self.digest_summary.clone()),
                            )
                            .child(action_btn("刷新会话", false).on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.refresh_sessions();
                                    this.notice = format!("已扫描到 {} 个本地会话", this.sessions.len());
                                    cx.notify();
                                }),
                            ))
                            .child(action_btn("打开 logs 目录", false).on_mouse_down(
                                MouseButton::Left,
                                move |_, _, _| {
                                    let _ = shell_execute_open(&logs_dir_open, false);
                                },
                            )),
                    ),
            )
            // Main 2-Column Body
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .overflow_hidden()
                    // Left Sidebar: Account, Tasks, Settings, Npcap
                    .child(
                        div()
                            .w(px(280.0))
                            .h_full()
                            .min_h_0()
                            .p(px(12.0))
                            .bg(rgb(0x151a24))
                            .border_r_1()
                            .border_color(rgba(0xffffff14))
                            .flex()
                            .flex_col()
                            .gap(px(12.0))
                            .overflow_y_scrollbar()
                            .id("uploader-sidebar-scroll")
                            // Account Card
                            .child(
                                card_box("官网账号登录")
                                    .when(!logged_in, |el| {
                                        el.child(Input::new(&self.username_input))
                                            .child(Input::new(&self.password_input))
                                            .child(if self.auth_busy || self.upload_busy {
                                                action_btn_disabled(if self.auth_busy {
                                                    "登录中…"
                                                } else {
                                                    "登录官网"
                                                })
                                            } else {
                                                action_btn("登录官网", true).on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.start_login(cx);
                                                    }),
                                                )
                                            })
                                    })
                                    .when(logged_in, |el| {
                                        let name = self
                                            .user
                                            .as_ref()
                                            .map(|u| u.display_name())
                                            .unwrap_or_default();
                                        el.child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .text_size(px(12.5))
                                                        .text_color(rgb(0x70dece))
                                                        .child(format!("已登录：{name}")),
                                                )
                                                .child(if self.upload_busy || self.auth_busy {
                                                    action_btn_disabled(if self.auth_busy {
                                                        "处理中…"
                                                    } else {
                                                        "退出"
                                                    })
                                                } else {
                                                    action_btn("退出", false).on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.start_logout(cx);
                                                        }),
                                                    )
                                                }),
                                        )
                                        .when(!self.remote_tasks.is_empty(), |t| {
                                            let upload_busy = self.upload_busy;
                                            t.child(
                                                div()
                                                    .pt(px(4.0))
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(4.0))
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(rgb(0xf5cf83))
                                                            .child(format!(
                                                                "云端未完成任务 ({})",
                                                                self.remote_tasks.len()
                                                            )),
                                                    )
                                                    .children(self.remote_tasks.iter().map(|task| {
                                                        let tid = task.id.clone();
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .justify_between()
                                                            .text_size(px(10.5))
                                                            .child(format!(
                                                                "{} ({})",
                                                                task.id
                                                                    .chars()
                                                                    .take(10)
                                                                    .collect::<String>(),
                                                                task.status
                                                            ))
                                                            .child(if upload_busy {
                                                                action_btn_disabled("取消")
                                                            } else {
                                                                action_btn("取消", false)
                                                                    .on_mouse_down(
                                                                        MouseButton::Left,
                                                                        cx.listener(move |this, _, _, cx| {
                                                                            this.cancel_remote_task(
                                                                                tid.clone(),
                                                                                cx,
                                                                            );
                                                                        }),
                                                                    )
                                                            })
                                                    })),
                                            )
                                        })
                                    }),
                            )
                            // Settings Card
                            .child(
                                card_box("打包与清理策略")
                                    .child(toggle_row(
                                        "默认生成轻量预解析包 (.parsed.yylogs)",
                                        self.settings.local_preparse,
                                    ).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.toggle_setting("preparse", cx);
                                        }),
                                    ))
                                    .child(toggle_row(
                                        "上传完成后自动清理压缩包",
                                        self.settings.auto_clean_packages,
                                    ).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.toggle_setting("clean_pkg", cx);
                                        }),
                                    ))
                                    .child(toggle_row(
                                        "同时清理已完成且非活跃的原始会话",
                                        self.settings.auto_clean_sessions,
                                    ).on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.toggle_setting("clean_sess", cx);
                                        }),
                                    )),
                            )
                            // Npcap Card
                            .child(
                                card_box("Npcap 抓包驱动")
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(rgb(0xb8c5d4))
                                            .child(self.npcap_summary.clone()),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap(px(6.0))
                                            .child(
                                                action_btn(
                                                    if self.npcap_busy {
                                                        "下载验签中…"
                                                    } else {
                                                        "下载并验签安装"
                                                    },
                                                    false,
                                                )
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _, _, cx| {
                                                        this.start_npcap_install(cx);
                                                    }),
                                                ),
                                            )
                                            .child(action_btn("官网", false).on_mouse_down(
                                                MouseButton::Left,
                                                |_, _, _| {
                                                    let _ = shell_execute_open(
                                                        NPCAP_OFFICIAL_PAGE,
                                                        false,
                                                    );
                                                },
                                            )),
                                    ),
                            ),
                    )
                    // Right 3-Step Workbench
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .h_full()
                            .p(px(12.0))
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            // Top row: Step 1 (Sessions) + Step 2 (Fight Selector)
                            .child(
                                div()
                                    .flex_1()
                                    .min_h_0()
                                    .flex()
                                    .gap(px(10.0))
                                    .overflow_hidden()
                                    // Step 1: Sessions List
                                    .child(
                                        div()
                                            .w(px(260.0))
                                            .h_full()
                                            .min_h_0()
                                            .p(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(rgb(0x181f2c))
                                            .border_1()
                                            .border_color(rgba(0xffffff14))
                                            .flex()
                                            .flex_col()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(rgb(0xf5cf83))
                                                    .child(format!(
                                                        "步骤 1 · 本地会话 ({})",
                                                        self.sessions.len()
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_h_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(4.0))
                                                    .pr(px(8.0))
                                                    .overflow_y_scrollbar()
                                                    .id("uploader-sessions-scroll")
                                                    .when(self.sessions.is_empty(), |e| {
                                                        e.child(
                                                            div()
                                                                .text_size(px(11.5))
                                                                .text_color(rgb(0x7c8ea2))
                                                                .child("尚未在程序目录 logs 文件夹发现战斗记录"),
                                                        )
                                                    })
                                                    .children(
                                                        self.sessions
                                                            .iter()
                                                            .enumerate()
                                                            .map(|(idx, s)| {
                                                                let active =
                                                                    selected_sess == Some(idx);
                                                                let label = if s.local_only_schema {
                                                                    format!("{} [仅本地]", s.name)
                                                                } else {
                                                                    s.name.clone()
                                                                };
                                                                div()
                                                                    .flex_shrink_0()
                                                                    .px(px(8.0))
                                                                    .py(px(5.0))
                                                                    .rounded(px(4.0))
                                                                    .cursor_pointer()
                                                                    .bg(if active {
                                                                        rgba(0x70dece33)
                                                                    } else {
                                                                        rgba(0xffffff0a)
                                                                    })
                                                                    .border_1()
                                                                    .border_color(if active {
                                                                        rgba(0x70dece88)
                                                                    } else {
                                                                        rgba(0xffffff0f)
                                                                    })
                                                                    .text_size(px(11.0))
                                                                    .on_mouse_down(
                                                                        MouseButton::Left,
                                                                        cx.listener(move |this, _, _, cx| {
                                                                            this.select_session(idx, cx);
                                                                        }),
                                                                    )
                                                                    .child(label)
                                                            }),
                                                    ),
                                            ),
                                    )
                                    // Step 2: Battles & Packing
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_h_0()
                                            .h_full()
                                            .p(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(rgb(0x181f2c))
                                            .border_1()
                                            .border_color(rgba(0xffffff14))
                                            .flex()
                                            .flex_col()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .child(
                                                        div()
                                                            .text_size(px(12.5))
                                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                                            .text_color(rgb(0xf5cf83))
                                                            .child(format!(
                                                                "步骤 2 · 勾选场次 ({}/{})",
                                                                self.selected_fight_paths.len(),
                                                                self.battles.len()
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .gap(px(4.0))
                                                            .child(action_btn("全选", false).on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    this.selected_fight_paths = this
                                                                        .battles
                                                                        .iter()
                                                                        .map(|b| b.path.clone())
                                                                        .collect();
                                                                    cx.notify();
                                                                }),
                                                            ))
                                                            .child(action_btn("仅击杀", false).on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    this.selected_fight_paths = this
                                                                        .battles
                                                                        .iter()
                                                                        .filter(|b| b.outcome == "kill")
                                                                        .map(|b| b.path.clone())
                                                                        .collect();
                                                                    cx.notify();
                                                                }),
                                                            ))
                                                            .child(action_btn("清空", false).on_mouse_down(
                                                                MouseButton::Left,
                                                                cx.listener(|this, _, _, cx| {
                                                                    this.selected_fight_paths.clear();
                                                                    cx.notify();
                                                                }),
                                                            )),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_h_0()
                                                    .flex()
                                                    .flex_col()
                                                    .gap(px(3.0))
                                                    .pr(px(10.0))
                                                    .overflow_y_scrollbar()
                                                    .id(format!(
                                                        "uploader-battles-scroll-{}",
                                                        selected_sess.unwrap_or(usize::MAX)
                                                    ))
                                                    .when(self.loading_battles, |e| {
                                                        e.child(
                                                            div()
                                                                .text_size(px(11.5))
                                                                .text_color(rgb(0x8fa1b5))
                                                                .child("正在读取场次索引…"),
                                                        )
                                                    })
                                                    .children(
                                                        self.battles.iter().map(|b| {
                                                            let checked = self
                                                                .selected_fight_paths
                                                                .contains(&b.path);
                                                            let path_key = b.path.clone();
                                                            let is_kill = b.outcome == "kill";
                                                            div()
                                                                .flex_shrink_0()
                                                                .px(px(8.0))
                                                                .py(px(4.0))
                                                                .rounded(px(4.0))
                                                                .cursor_pointer()
                                                                .bg(if checked {
                                                                    rgba(0x4fbf9a26)
                                                                } else {
                                                                    rgba(0xffffff08)
                                                                })
                                                                .flex()
                                                                .items_center()
                                                                .justify_between()
                                                                .text_size(px(11.5))
                                                                .on_mouse_down(
                                                                    MouseButton::Left,
                                                                    cx.listener(move |this, _, _, cx| {
                                                                        if !this
                                                                            .selected_fight_paths
                                                                            .remove(&path_key)
                                                                        {
                                                                            this.selected_fight_paths
                                                                                .insert(path_key.clone());
                                                                        }
                                                                        cx.notify();
                                                                    }),
                                                                )
                                                                .child(format!(
                                                                    "{} #{} {}",
                                                                    if checked { "☑" } else { "☐" },
                                                                    b.index,
                                                                    b.name
                                                                ))
                                                                .child(
                                                                    div()
                                                                        .flex()
                                                                        .gap(px(8.0))
                                                                        .text_size(px(10.5))
                                                                        .child(
                                                                            div()
                                                                                .text_color(if is_kill {
                                                                                    rgb(0x70dece)
                                                                                } else {
                                                                                    rgb(0xf5a97f)
                                                                                })
                                                                                .child(if is_kill {
                                                                                    "击杀"
                                                                                } else {
                                                                                    "团灭"
                                                                                }),
                                                                        )
                                                                        .child(
                                                                            div()
                                                                                .text_color(rgb(
                                                                                    0x9fb0c2,
                                                                                ))
                                                                                .child(format!(
                                                                                    "{}s · {}人 · {}",
                                                                                    b.duration_sec,
                                                                                    b.players,
                                                                                    b.start_time_text
                                                                                )),
                                                                        ),
                                                                )
                                                        }),
                                                    ),
                                            )
                                            // Pack buttons
                                            .child(
                                                div()
                                                    .pt(px(4.0))
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .child(
                                                        div()
                                                            .text_size(px(10.5))
                                                            .text_color(rgb(0x8fa1b5))
                                                            .child(self.pack_progress_text.clone()),
                                                    )
                                                    .child({
                                                        let default_preparse =
                                                            self.settings.local_preparse;
                                                        let (sec_label, sec_preparse, pri_label, pri_preparse) =
                                                            if default_preparse {
                                                                (
                                                                    "生成原始包",
                                                                    false,
                                                                    "本地预解析并加入队列",
                                                                    true,
                                                                )
                                                            } else {
                                                                (
                                                                    "生成预解析包",
                                                                    true,
                                                                    "生成原始包并加入队列",
                                                                    false,
                                                                )
                                                            };
                                                        div()
                                                            .flex()
                                                            .gap(px(6.0))
                                                            .child(if self.pack_busy {
                                                                action_btn_disabled(sec_label)
                                                            } else {
                                                                action_btn(sec_label, false)
                                                                    .on_mouse_down(
                                                                        MouseButton::Left,
                                                                        cx.listener(
                                                                            move |this, _, _, cx| {
                                                                                this.start_pack(
                                                                                    sec_preparse,
                                                                                    cx,
                                                                                );
                                                                            },
                                                                        ),
                                                                    )
                                                            })
                                                            .child(if self.pack_busy {
                                                                action_btn_disabled("打包中…")
                                                            } else {
                                                                action_btn(pri_label, true)
                                                                    .on_mouse_down(
                                                                        MouseButton::Left,
                                                                        cx.listener(
                                                                            move |this, _, _, cx| {
                                                                                this.start_pack(
                                                                                    pri_preparse,
                                                                                    cx,
                                                                                );
                                                                            },
                                                                        ),
                                                                    )
                                                            })
                                                    }),
                                            ),
                                    ),
                            )
                            // Bottom Row: Step 3 (Upload Queue)
                            .child(
                                div()
                                    .h(px(210.0))
                                    .flex_shrink_0()
                                    .p(px(10.0))
                                    .rounded(px(6.0))
                                    .bg(rgb(0x181f2c))
                                    .border_1()
                                    .border_color(rgba(0xffffff14))
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(12.5))
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(rgb(0xf5cf83))
                                                    .child(format!(
                                                        "步骤 3 · 上传队列 ({})",
                                                        self.queue.len()
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .gap(px(6.0))
                                                    .child(action_btn("清理已完成", false).on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _, _, cx| {
                                                            this.queue
                                                                .retain(|q| q.status != "complete");
                                                            cx.notify();
                                                        }),
                                                    ))
                                                    .when(self.upload_busy, |el| {
                                                        el.child(action_btn("停止上传", false).on_mouse_down(
                                                            MouseButton::Left,
                                                            cx.listener(|this, _, _, cx| {
                                                                this.stop_upload(cx);
                                                            }),
                                                        ))
                                                    })
                                                    .when(!self.upload_busy, |el| {
                                                        el.child(if self.auth_busy {
                                                            action_btn_disabled("开始上传")
                                                        } else {
                                                            action_btn("开始上传", true)
                                                                .on_mouse_down(
                                                                    MouseButton::Left,
                                                                    cx.listener(|this, _, _, cx| {
                                                                        this.start_upload_queue(cx);
                                                                    }),
                                                                )
                                                        })
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_h_0()
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .pr(px(10.0))
                                            .overflow_y_scrollbar()
                                            .id("uploader-queue-scroll")
                                            .children(self.queue.iter().map(|q| {
                                                let url_opt = q.report_url.clone();
                                                let status_text = match q.status.as_str() {
                                                    "waiting" => "待上传".to_string(),
                                                    "uploading" => format!(
                                                        "上传中 {:.0}% ({:.2} MB/s)",
                                                        q.progress_pct,
                                                        q.speed_bps / (1024.0 * 1024.0)
                                                    ),
                                                    "committing" => "服务器分析中…".to_string(),
                                                    "complete" => "已完成".to_string(),
                                                    "failed" => "失败".to_string(),
                                                    other => other.to_string(),
                                                };
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(rgba(0xffffff0a))
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .text_size(px(11.0))
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(8.0))
                                                            .child(q.label.clone())
                                                            .child(
                                                                div()
                                                                    .text_size(px(10.0))
                                                                    .text_color(rgb(0x8fa1b5))
                                                                    .child(format!(
                                                                        "{} · {:.2} MB",
                                                                        q.mode,
                                                                        q.size_bytes as f64
                                                                            / (1024.0 * 1024.0)
                                                                    )),
                                                            )
                                                            .when_some(q.note.clone(), |el, note| {
                                                                el.child(
                                                                    div()
                                                                        .text_size(px(10.0))
                                                                        .text_color(rgb(0xb8c5d4))
                                                                        .child(note),
                                                                )
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(8.0))
                                                            .child(
                                                                div()
                                                                    .text_color(
                                                                        if q.status == "complete" {
                                                                            rgb(0x70dece)
                                                                        } else if q.status
                                                                            == "failed"
                                                                        {
                                                                            rgb(0xff907e)
                                                                        } else {
                                                                            rgb(0xf5cf83)
                                                                        },
                                                                    )
                                                                    .child(status_text),
                                                            )
                                                            .when_some(url_opt, |el, url| {
                                                                el.child(
                                                                    action_btn("打开报告", true)
                                                                        .on_mouse_down(
                                                                            MouseButton::Left,
                                                                            move |_, _, _| {
                                                                                let _ =
                                                                                    shell_execute_open(
                                                                                        &url, false,
                                                                                    );
                                                                            },
                                                                        ),
                                                                )
                                                            }),
                                                    )
                                            })),
                                    ),
                            ),
                    ),
            )
            // Bottom Status Notice Bar
            .child(
                div()
                    .h(px(28.0))
                    .px(px(16.0))
                    .bg(rgb(0x0d1017))
                    .border_t_1()
                    .border_color(rgba(0xffffff14))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(11.0))
                    .text_color(rgb(0x9fb0c2))
                    .child(self.notice.clone())
                    .child("独立上传器模式不启动抓包与游戏内存读取"),
            )
    }
}

fn card_box(title: &'static str) -> gpui::Div {
    div()
        .p(px(10.0))
        .rounded(px(6.0))
        .bg(rgb(0x1b2230))
        .border_1()
        .border_color(rgba(0xffffff14))
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .text_size(px(12.0))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(rgb(0xf5cf83))
                .child(title),
        )
}

fn action_btn(label: impl Into<String>, primary: bool) -> gpui::Div {
    div()
        .px(px(9.0))
        .py(px(4.0))
        .rounded(px(4.0))
        .cursor_pointer()
        .text_size(px(11.0))
        .bg(if primary {
            rgba(0x4fbf9a55)
        } else {
            rgba(0xffffff16)
        })
        .border_1()
        .border_color(if primary {
            rgba(0x70dece99)
        } else {
            rgba(0xffffff1c)
        })
        .text_color(rgb(0xffffff))
        .child(label.into())
}

fn action_btn_disabled(label: impl Into<String>) -> gpui::Div {
    div()
        .px(px(9.0))
        .py(px(4.0))
        .rounded(px(4.0))
        .text_size(px(11.0))
        .bg(rgba(0xffffff0a))
        .border_1()
        .border_color(rgba(0xffffff10))
        .text_color(rgb(0x6c7a8c))
        .child(label.into())
}

fn toggle_row(label: &'static str, checked: bool) -> gpui::Div {
    div()
        .cursor_pointer()
        .py(px(2.0))
        .flex()
        .items_center()
        .gap(px(6.0))
        .text_size(px(11.0))
        .text_color(if checked {
            rgb(0xe2e8f0)
        } else {
            rgb(0x8fa1b5)
        })
        .child(if checked { "☑" } else { "☐" })
        .child(label)
}
