//! Official `https://yylogs.dreemurr.net` 7-route chunked upload client & batch runner.
//!
//! 1:1 Rust port of `resources/package-generator/upload-client.cjs` & `batch-upload.cjs`:
//! - Memory-only Cookie + `x-csrf-token` (never persisted to disk)
//! - Resumable `chunks-v1` import protocol (`upload-state.json` keyed by `userId:manifestSha256`)
//! - 3 concurrent chunk worker threads + 3s ACK poller + 4 retries + cancellation cleanup.

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, ORIGIN, SET_COOKIE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use yysls_storage::session_store::atomic_write_json;
use yysls_storage::yylogs_pack::{
    PARSED_META_FILE, PARSED_MODE, PackageFileEntry, UploadFormatLimits, open_package_index,
};

pub const DEFAULT_ORIGIN: &str = "https://yylogs.dreemurr.net";
pub const DEFAULT_CONCURRENCY: usize = 3;
pub const DEFAULT_ATTEMPTS: usize = 4;
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;
pub const DEFAULT_POLL_MS: u64 = 3_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadUser {
    pub id: Value,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub nickname: Option<String>,
}

impl UploadUser {
    pub fn id_string(&self) -> String {
        match &self.id {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            other => other.to_string(),
        }
    }

    pub fn display_name(&self) -> String {
        self.nickname
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.username)
            .to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteUploadTask {
    pub id: String,
    #[serde(default)]
    pub status: String,
    #[serde(rename = "chunkBytes", default)]
    pub chunk_bytes: Option<u64>,
    #[serde(default)]
    pub chunks: Vec<usize>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UploadProgress {
    pub file: PathBuf,
    pub stage: String, // "uploading" | "committing" | "complete"
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub speed_bps: f64,
    pub report_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UploadReceipt {
    pub id: String,
    pub url: String,
    pub mode: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BatchFileResult {
    pub file: PathBuf,
    pub status: String, // "complete" | "failed" | "waiting"
    pub report_id: Option<String>,
    pub report_url: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InspectedUploadPackage {
    pub mode: Option<String>,
    pub files: Vec<PackageFileEntry>,
    pub payload_offset: u64,
    pub payload_bytes: u64,
    pub file_size: u64,
    pub mtime: Option<std::time::SystemTime>,
    pub fingerprint: String,
}

/// Validate a `.yylogs` or `.parsed.yylogs` package before upload (exact parity with `inspectPackage`).
pub fn inspect_upload_package(
    file: &Path,
    limits: &UploadFormatLimits,
) -> Result<InspectedUploadPackage> {
    let idx = open_package_index(file, limits)?;
    let is_parsed = idx.mode == PARSED_MODE;
    if is_parsed && !idx.by_path.contains_key(PARSED_META_FILE) {
        bail!("压缩包不完整（缺少 parsed/report-meta.json）");
    }
    // Re-read raw manifest JSON bytes to compute identical SHA-256 fingerprint for resume state
    let mut f = File::open(file)?;
    let manifest_len = (idx.payload_offset - 12) as usize;
    f.seek(SeekFrom::Start(12))?;
    let mut header = vec![0u8; manifest_len];
    f.read_exact(&mut header)?;
    let fingerprint = hex::encode(Sha256::digest(&header));
    let payload_bytes = idx.file_size - idx.payload_offset;

    Ok(InspectedUploadPackage {
        mode: if is_parsed {
            Some(PARSED_MODE.to_string())
        } else {
            None
        },
        files: idx.manifest.files,
        payload_offset: idx.payload_offset,
        payload_bytes,
        file_size: idx.file_size,
        mtime: idx.mtime,
        fingerprint,
    })
}

#[derive(Debug, Clone)]
struct SessionAuth {
    cookie: String,
    csrf: String,
    user: Option<UploadUser>,
}

#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for HttpError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadPhase {
    Idle,
    Uploading,
    Committing,
}

struct UploadControl {
    phase: UploadPhase,
    poll_done: bool,
}

struct UploadPhaseGuard<'a> {
    client: &'a UploadClient,
}

impl<'a> UploadPhaseGuard<'a> {
    fn acquire(client: &'a UploadClient) -> Result<Self> {
        let mut ctrl = client.control.lock().unwrap();
        if ctrl.phase != UploadPhase::Idle {
            bail!("已有上传任务");
        }
        ctrl.phase = UploadPhase::Uploading;
        ctrl.poll_done = false;
        client.stop_flag.store(false, Ordering::SeqCst);
        Ok(Self { client })
    }
}

impl Drop for UploadPhaseGuard<'_> {
    fn drop(&mut self) {
        let mut ctrl = self
            .client
            .control
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        ctrl.phase = UploadPhase::Idle;
        ctrl.poll_done = true;
        self.client.control_cvar.notify_all();
    }
}

pub(crate) fn percent_encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Thread-safe resumable uploader client targeting `https://yylogs.dreemurr.net`.
pub struct UploadClient {
    origin: String,
    state_file: PathBuf,
    http: Client,
    auth: Mutex<SessionAuth>,
    stop_flag: Arc<AtomicBool>,
    control: Mutex<UploadControl>,
    control_cvar: Condvar,
    limits: UploadFormatLimits,
}

impl UploadClient {
    pub fn new(state_file: PathBuf, limits: UploadFormatLimits) -> Result<Self> {
        Self::with_origin(DEFAULT_ORIGIN.to_string(), state_file, limits)
    }

    pub fn with_origin(
        origin: String,
        state_file: PathBuf,
        limits: UploadFormatLimits,
    ) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_millis(DEFAULT_TIMEOUT_MS))
            .pool_max_idle_per_host(6)
            .build()
            .context("failed to initialize reqwest blocking client")?;
        Ok(Self {
            origin: origin.trim_end_matches('/').to_string(),
            state_file,
            http,
            auth: Mutex::new(SessionAuth {
                cookie: String::new(),
                csrf: String::new(),
                user: None,
            }),
            stop_flag: Arc::new(AtomicBool::new(false)),
            control: Mutex::new(UploadControl {
                phase: UploadPhase::Idle,
                poll_done: true,
            }),
            control_cvar: Condvar::new(),
            limits,
        })
    }

    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop_flag)
    }

    pub fn stop(&self) {
        let ctrl = self.control.lock().unwrap();
        if ctrl.phase != UploadPhase::Committing {
            self.stop_flag.store(true, Ordering::SeqCst);
            self.control_cvar.notify_all();
        }
    }

    pub fn current_user(&self) -> Option<UploadUser> {
        self.auth.lock().unwrap().user.clone()
    }

    fn request_json(
        &self,
        route: &str,
        method: reqwest::Method,
        json_body: Option<&Value>,
        raw_body: Option<&[u8]>,
    ) -> std::result::Result<Value, HttpError> {
        let url = format!("{}{route}", self.origin);
        let mut headers = HeaderMap::new();
        if let Ok(ov) = HeaderValue::from_str(&self.origin) {
            headers.insert(ORIGIN, ov);
        }
        {
            let guard = self.auth.lock().unwrap();
            if !guard.cookie.is_empty() {
                if let Ok(cv) = HeaderValue::from_str(&guard.cookie) {
                    headers.insert(COOKIE, cv);
                }
                if let Ok(csrf) = HeaderValue::from_str(&guard.csrf) {
                    headers.insert("x-csrf-token", csrf);
                }
            }
        }

        let mut req = self.http.request(method, &url).headers(headers);
        if let Some(bytes) = raw_body {
            req = req
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(bytes.to_vec());
        } else if let Some(val) = json_body {
            req = req
                .header(CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(val).unwrap_or_default());
        }

        let resp = req.send().map_err(|e| HttpError {
            status: 0,
            message: format!("网络请求失败：{e}"),
        })?;

        let status = resp.status().as_u16();
        let set_cookie = resp
            .headers()
            .get(SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(|s| s.to_string());

        let mut body_bytes = Vec::new();
        resp.take((2 * 1024 * 1024 + 1) as u64)
            .read_to_end(&mut body_bytes)
            .map_err(|e| HttpError {
                status,
                message: format!("响应读取失败：{e}"),
            })?;
        if body_bytes.len() > 2 * 1024 * 1024 {
            return Err(HttpError {
                status,
                message: "响应过大".to_string(),
            });
        }

        let parsed: Value = serde_json::from_slice(&body_bytes).map_err(|_| HttpError {
            status,
            message: format!("服务器返回非 JSON 响应 (HTTP {status})"),
        })?;

        if !(200..300).contains(&status) {
            let msg = parsed
                .get("error")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("HTTP {status}"));
            return Err(HttpError {
                status,
                message: msg,
            });
        }

        if let Some(cookie_kv) = set_cookie {
            let mut guard = self.auth.lock().unwrap();
            guard.cookie = cookie_kv;
        }
        Ok(parsed)
    }

    pub fn login(&self, username: &str, password: &str) -> Result<UploadUser> {
        {
            let ctrl = self.control.lock().unwrap();
            if ctrl.phase != UploadPhase::Idle {
                bail!("请先停止上传");
            }
        }
        if self.current_user().is_some() {
            self.logout()?;
        }
        let val = self.request_json(
            "/api/auth/login",
            reqwest::Method::POST,
            Some(&json!({ "username": username, "password": password })),
            None,
        )?;
        let csrf = val
            .get("csrf")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let user: UploadUser =
            serde_json::from_value(val.get("user").cloned().unwrap_or(Value::Null))
                .context("登录响应缺少用户信息")?;
        {
            let mut guard = self.auth.lock().unwrap();
            guard.csrf = csrf;
            guard.user = Some(user.clone());
        }
        Ok(user)
    }

    pub fn logout(&self) -> Result<()> {
        {
            let ctrl = self.control.lock().unwrap();
            if ctrl.phase != UploadPhase::Idle {
                bail!("请先停止上传");
            }
        }
        let had_user = self.current_user().is_some();
        if had_user {
            let _ = self.request_json("/api/auth/logout", reqwest::Method::POST, Some(&json!({})), None);
        }
        let mut guard = self.auth.lock().unwrap();
        guard.cookie.clear();
        guard.csrf.clear();
        guard.user = None;
        Ok(())
    }

    pub fn list_active_tasks(&self) -> Result<Vec<RemoteUploadTask>> {
        if self.current_user().is_none() {
            bail!("请先登录");
        }
        let val = self.request_json("/api/imports", reqwest::Method::GET, None, None)?;
        let uploads: Vec<RemoteUploadTask> = serde_json::from_value(
            val.get("uploads").cloned().unwrap_or_else(|| json!([])),
        )
        .unwrap_or_default();
        Ok(uploads
            .into_iter()
            .filter(|t| matches!(t.status.as_str(), "uploading" | "committing"))
            .collect())
    }

    pub fn cancel_task(&self, id: &str) -> Result<()> {
        {
            let ctrl = self.control.lock().unwrap();
            if ctrl.phase != UploadPhase::Idle {
                bail!("请先停止当前上传");
            }
        }
        let Some(user) = self.current_user() else {
            bail!("请先登录");
        };
        let tasks = self.list_active_tasks()?;
        let Some(task) = tasks.iter().find(|t| t.id == id) else {
            bail!("任务已结束，请刷新");
        };
        if task.status == "committing" {
            bail!("服务器正在分析，请等待完成");
        }
        self.request_json(
            &format!("/api/imports/{}", percent_encode_uri_component(id)),
            reqwest::Method::DELETE,
            None,
            None,
        )?;
        let mut state = self.load_state();
        let prefix = format!("{}:", user.id_string());
        state.retain(|k, v| !(k.starts_with(&prefix) && v == id));
        self.save_state(&state);
        Ok(())
    }

    fn load_state(&self) -> HashMap<String, String> {
        fs::read(&self.state_file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save_state(&self, state: &HashMap<String, String>) {
        let _ = atomic_write_json(&self.state_file, state);
    }

    /// Upload a single `.yylogs` or `.parsed.yylogs` package with 3 concurrent workers + 3s ACK poller.
    pub fn upload_file<F>(&self, file: &Path, on_progress: F) -> Result<UploadReceipt>
    where
        F: Fn(UploadProgress) + Send + Sync,
    {
        let Some(user) = self.current_user() else {
            let ctrl = self.control.lock().unwrap();
            if ctrl.phase != UploadPhase::Idle {
                bail!("已有上传任务");
            }
            bail!("请先登录");
        };
        let _phase_guard = UploadPhaseGuard::acquire(self)?;

        let pack = inspect_upload_package(file, &self.limits)?;
        let mut state = self.load_state();
        let state_key = format!("{}:{}", user.id_string(), pack.fingerprint);

        // Try resuming an existing job
        let mut job: Option<RemoteUploadTask> = None;
        if let Some(prev_id) = state.get(&state_key) {
            match self.request_json(
                &format!("/api/imports/{}", percent_encode_uri_component(prev_id)),
                reqwest::Method::GET,
                None,
                None,
            ) {
                Ok(v) => {
                    if let Ok(t) = serde_json::from_value::<RemoteUploadTask>(v) {
                        if matches!(t.status.as_str(), "uploading" | "committing" | "complete") {
                            job = Some(t);
                        }
                    }
                }
                Err(e) if e.status == 404 || e.status == 403 => {}
                Err(e) => return Err(anyhow::anyhow!(e)),
            }
        }

        // Create a new import job if none resumable
        let mut job = match job {
            Some(j) => j,
            None => {
                let mut body = json!({
                    "transport": "chunks-v1",
                    "files": pack.files,
                });
                if let Some(ref mode) = pack.mode {
                    body["mode"] = Value::String(mode.clone());
                }
                let v = match self.request_json(
                    "/api/imports",
                    reqwest::Method::POST,
                    Some(&body),
                    None,
                ) {
                    Ok(v) => v,
                    Err(e) if e.status == 409 && e.message.contains("现有上传") => {
                        bail!("账号有未完成的上传任务。请在左侧“账号上传任务”中取消不再需要的任务后重试。");
                    }
                    Err(e) => return Err(anyhow::anyhow!(e)),
                };
                let mut created: RemoteUploadTask = serde_json::from_value(v)?;
                if created.status.is_empty() {
                    created.status = "uploading".to_string();
                }
                state.insert(state_key.clone(), created.id.clone());
                self.save_state(&state);
                created
            }
        };

        let chunk_bytes = job.chunk_bytes.unwrap_or(1024 * 1024);
        let received = Arc::new(Mutex::new(
            job.chunks.iter().copied().collect::<HashSet<usize>>(),
        ));
        let started_at = Instant::now();
        let initial_done = calc_done_bytes(&received.lock().unwrap(), chunk_bytes, pack.payload_bytes);

        let emit = |stage: &str, rid: Option<String>| {
            let done = calc_done_bytes(&received.lock().unwrap(), chunk_bytes, pack.payload_bytes);
            let elapsed = started_at.elapsed().as_secs_f64().max(1.0);
            let speed = (done.saturating_sub(initial_done)) as f64 / elapsed;
            on_progress(UploadProgress {
                file: file.to_path_buf(),
                stage: stage.to_string(),
                done_bytes: done,
                total_bytes: pack.payload_bytes,
                speed_bps: speed,
                report_id: rid,
            });
        };

        let cleanup_job_id = job.id.clone();
        let mut committed = false;
        let result: Result<UploadReceipt> = (|| {
            let job_id_enc = percent_encode_uri_component(&job.id);
            if job.status == "uploading" {
                if chunk_bytes == 0 || chunk_bytes > 8 * 1024 * 1024 {
                    bail!("服务器分块设置无效");
                }
                let total_chunks = pack.payload_bytes.div_ceil(chunk_bytes) as usize;
                let cursor = AtomicUsize::new(0);
                let failure: Mutex<Option<anyhow::Error>> = Mutex::new(None);
                {
                    let mut ctrl = self.control.lock().unwrap();
                    ctrl.poll_done = false;
                }

                emit("uploading", None);

                std::thread::scope(|s| {
                    // Background 3s ACK poller woken immediately via Condvar when workers finish or stop triggers
                    let job_id_poll = job_id_enc.clone();
                    let recv_poll = Arc::clone(&received);
                    let emit_ref = &emit;
                    let poller = s.spawn(move || {
                        loop {
                            {
                                let guard = self.control.lock().unwrap();
                                if guard.poll_done || self.stop_flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                let (guard, _) = self
                                    .control_cvar
                                    .wait_timeout_while(
                                        guard,
                                        Duration::from_millis(DEFAULT_POLL_MS),
                                        |c| !c.poll_done && !self.stop_flag.load(Ordering::SeqCst),
                                    )
                                    .unwrap();
                                if guard.poll_done || self.stop_flag.load(Ordering::SeqCst) {
                                    break;
                                }
                            }
                            if let Ok(v) = self.request_json(
                                &format!("/api/imports/{job_id_poll}"),
                                reqwest::Method::GET,
                                None,
                                None,
                            ) {
                                if let Some(arr) = v.get("chunks").and_then(|c| c.as_array()) {
                                    let mut guard = recv_poll.lock().unwrap();
                                    let mut added = false;
                                    for x in arr {
                                        if let Some(i) = x.as_u64() {
                                            if guard.insert(i as usize) {
                                                added = true;
                                            }
                                        }
                                    }
                                    drop(guard);
                                    if added {
                                        emit_ref("uploading", None);
                                    }
                                }
                            }
                        }
                    });

                    // 3 concurrent chunk uploader workers
                    let mut workers = Vec::with_capacity(DEFAULT_CONCURRENCY);
                    for _ in 0..DEFAULT_CONCURRENCY {
                        let job_id = job_id_enc.clone();
                        let recv_w = Arc::clone(&received);
                        let cursor_ref = &cursor;
                        let failure_ref = &failure;
                        let emit_ref = &emit;
                        workers.push(s.spawn(move || {
                            let Ok(mut fh) = File::open(file) else {
                                *failure_ref.lock().unwrap() =
                                    Some(anyhow::anyhow!("无法打开上传包文件"));
                                return;
                            };
                            loop {
                                if self.stop_flag.load(Ordering::Relaxed)
                                    || failure_ref.lock().unwrap().is_some()
                                {
                                    return;
                                }
                                let i = cursor_ref.fetch_add(1, Ordering::SeqCst);
                                if i >= total_chunks {
                                    return;
                                }
                                if recv_w.lock().unwrap().contains(&i) {
                                    continue;
                                }
                                let offset = pack.payload_offset + (i as u64) * chunk_bytes;
                                let len = chunk_bytes
                                    .min(pack.payload_bytes - (i as u64) * chunk_bytes)
                                    as usize;
                                let mut buf = vec![0u8; len];
                                if fh.seek(SeekFrom::Start(offset)).is_err()
                                    || fh.read_exact(&mut buf).is_err()
                                {
                                    *failure_ref.lock().unwrap() =
                                        Some(anyhow::anyhow!("压缩包读取不完整"));
                                    return;
                                }

                                let mut chunk_ok = false;
                                for attempt in 0..DEFAULT_ATTEMPTS {
                                    if self.stop_flag.load(Ordering::Relaxed) {
                                        *failure_ref.lock().unwrap() =
                                            Some(anyhow::anyhow!("已停止上传"));
                                        return;
                                    }
                                    match self.request_json(
                                        &format!("/api/imports/{job_id}/chunks/{i}"),
                                        reqwest::Method::PUT,
                                        None,
                                        Some(&buf),
                                    ) {
                                        Ok(_) => {
                                            recv_w.lock().unwrap().insert(i);
                                            emit_ref("uploading", None);
                                            chunk_ok = true;
                                            break;
                                        }
                                        Err(e) => {
                                            if attempt == DEFAULT_ATTEMPTS - 1
                                                || matches!(e.status, 400 | 401 | 403 | 413)
                                            {
                                                *failure_ref.lock().unwrap() =
                                                    Some(anyhow::anyhow!(e));
                                                return;
                                            }
                                            // Check whether server actually already received chunk i
                                            if let Ok(v) = self.request_json(
                                                &format!("/api/imports/{job_id}"),
                                                reqwest::Method::GET,
                                                None,
                                                None,
                                            ) {
                                                if v.get("chunks")
                                                    .and_then(|c| c.as_array())
                                                    .is_some_and(|arr| {
                                                        arr.iter()
                                                            .any(|x| x.as_u64() == Some(i as u64))
                                                    })
                                                {
                                                    recv_w.lock().unwrap().insert(i);
                                                    emit_ref("uploading", None);
                                                    chunk_ok = true;
                                                    break;
                                                }
                                            }
                                            std::thread::sleep(Duration::from_millis(500));
                                        }
                                    }
                                }
                                if !chunk_ok {
                                    return;
                                }
                            }
                        }));
                    }

                    // Join all workers INSIDE scope, then signal Condvar so poller exits immediately
                    let mut worker_panicked = false;
                    for w in workers {
                        if w.join().is_err() {
                            worker_panicked = true;
                        }
                    }
                    {
                        let mut ctrl = self.control.lock().unwrap();
                        ctrl.poll_done = true;
                        self.control_cvar.notify_all();
                    }
                    let _ = poller.join();
                    if worker_panicked {
                        let mut f = failure.lock().unwrap();
                        if f.is_none() {
                            *f = Some(anyhow::anyhow!("上传工作线程异常退出"));
                        }
                    }
                });

                if let Some(err) = failure.into_inner().unwrap() {
                    return Err(err);
                }
                if self.stop_flag.load(Ordering::SeqCst) {
                    bail!("已停止上传");
                }

                // Verify source package didn't mutate during upload
                let after = fs::metadata(file)?;
                if after.len() != pack.file_size || after.modified().ok() != pack.mtime {
                    bail!("压缩包发生变化");
                }

                {
                    let mut ctrl = self.control.lock().unwrap();
                    if self.stop_flag.load(Ordering::SeqCst) {
                        bail!("已停止上传");
                    }
                    ctrl.phase = UploadPhase::Committing;
                }
                committed = true;
                self.request_json(
                    &format!("/api/imports/{job_id_enc}/commit"),
                    reqwest::Method::POST,
                    Some(&json!({})),
                    None,
                )?;
                job.status = "committing".to_string();
            }

            if job.status == "committing" {
                {
                    let mut ctrl = self.control.lock().unwrap();
                    ctrl.phase = UploadPhase::Committing;
                }
                committed = true;
                emit("committing", None);

                while job.status == "committing" {
                    std::thread::sleep(Duration::from_secs(1));
                    let v = self.request_json(
                        &format!("/api/imports/{}", percent_encode_uri_component(&job.id)),
                        reqwest::Method::GET,
                        None,
                        None,
                    )?;
                    job = serde_json::from_value(v)?;
                }
            }

            if job.status != "complete" {
                bail!(
                    "{}",
                    job.error
                        .unwrap_or_else(|| "服务器解析失败".to_string())
                );
            }
            committed = true;

            state.remove(&state_key);
            self.save_state(&state);
            on_progress(UploadProgress {
                file: file.to_path_buf(),
                stage: "complete".to_string(),
                done_bytes: pack.payload_bytes,
                total_bytes: pack.payload_bytes,
                speed_bps: 0.0,
                report_id: Some(job.id.clone()),
            });

            let report_id = job.code.unwrap_or_else(|| job.id.clone());
            let url = format!(
                "{}/?report={}",
                self.origin,
                percent_encode_uri_component(&job.id)
            );
            Ok(UploadReceipt {
                id: report_id,
                url,
                mode: pack.mode,
            })
        })();

        if result.is_err() && !committed && self.stop_flag.load(Ordering::SeqCst) {
            if self
                .request_json(
                    &format!(
                        "/api/imports/{}",
                        percent_encode_uri_component(&cleanup_job_id)
                    ),
                    reqwest::Method::DELETE,
                    None,
                    None,
                )
                .is_ok()
            {
                state.remove(&state_key);
                self.save_state(&state);
            }
        }
        result
    }
}

fn calc_done_bytes(received: &HashSet<usize>, chunk_bytes: u64, total_bytes: u64) -> u64 {
    received
        .iter()
        .map(|&i| {
            let start = (i as u64).saturating_mul(chunk_bytes);
            if start >= total_bytes {
                0
            } else {
                chunk_bytes.min(total_bytes - start)
            }
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn dummy_client(tag: &str) -> UploadClient {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let state_file = std::env::temp_dir().join(format!(
            "yysls_upload_client_{tag}_{}_{nanos}.json",
            std::process::id()
        ));
        let client = UploadClient::with_origin(
            "http://127.0.0.1:1".to_string(),
            state_file,
            UploadFormatLimits::default(),
        )
        .unwrap();
        {
            let mut auth = client.auth.lock().unwrap();
            auth.cookie = "sid=test".to_string();
            auth.csrf = "csrf-test".to_string();
            auth.user = Some(UploadUser {
                id: json!("user-1"),
                username: "tester".to_string(),
                nickname: Some("测试账号".to_string()),
            });
        }
        client
    }

    #[test]
    fn concurrency_guard_rejects_operations_during_active_upload() {
        let client = dummy_client("guard");
        for active_phase in [UploadPhase::Uploading, UploadPhase::Committing] {
            {
                let mut ctrl = client.control.lock().unwrap();
                ctrl.phase = active_phase;
                ctrl.poll_done = false;
            }

            let login_err = client.login("u", "p").unwrap_err().to_string();
            assert!(login_err.contains("请先停止上传"), "got {login_err}");

            let logout_err = client.logout().unwrap_err().to_string();
            assert!(logout_err.contains("请先停止上传"), "got {logout_err}");
            assert!(
                client.current_user().is_some(),
                "rejected logout must not clear active auth state"
            );

            let cancel_err = client.cancel_task("job-1").unwrap_err().to_string();
            assert!(cancel_err.contains("请先停止当前上传"), "got {cancel_err}");

            let upload_err = client
                .upload_file(Path::new("nonexistent.yylogs"), |_| {})
                .unwrap_err()
                .to_string();
            assert!(upload_err.contains("已有上传任务"), "got {upload_err}");

            let ctrl = client.control.lock().unwrap();
            assert_eq!(ctrl.phase, active_phase);
            assert!(!ctrl.poll_done);
        }
    }

    #[test]
    fn upload_file_early_return_resets_phase_and_guard_drop_notifies_cvar() {
        let client = Arc::new(dummy_client("early_reset"));
        let missing = std::env::temp_dir().join(format!(
            "yysls_definitely_missing_{}.yylogs",
            std::process::id()
        ));

        // 1. Early `?` return inside inspect_upload_package must reset phase & poll_done
        let err = client.upload_file(&missing, |_| {}).unwrap_err();
        assert!(
            !err.to_string().contains("已有上传任务"),
            "first upload should fail on missing file, not concurrency guard: {err}"
        );
        {
            let ctrl = client.control.lock().unwrap();
            assert_eq!(ctrl.phase, UploadPhase::Idle);
            assert!(ctrl.poll_done);
        }

        // Subsequent upload_file is NOT stuck behind stale Uploading phase
        let err2 = client.upload_file(&missing, |_| {}).unwrap_err();
        assert!(
            !err2.to_string().contains("已有上传任务"),
            "phase leaked after early return: {err2}"
        );

        // 2. UploadPhaseGuard Drop resets phase, poll_done, and wakes control_cvar even on unwind
        let waiter_client = Arc::clone(&client);
        let ready = Arc::new(AtomicBool::new(false));
        let ready_bg = Arc::clone(&ready);
        let guard = UploadPhaseGuard::acquire(&client).unwrap();
        {
            let ctrl = client.control.lock().unwrap();
            assert_eq!(ctrl.phase, UploadPhase::Uploading);
            assert!(!ctrl.poll_done);
        }
        let waiter = std::thread::spawn(move || {
            let ctrl = waiter_client.control.lock().unwrap();
            ready_bg.store(true, Ordering::SeqCst);
            let (ctrl, timeout) = waiter_client
                .control_cvar
                .wait_timeout_while(ctrl, Duration::from_secs(5), |c| {
                    c.phase != UploadPhase::Idle || !c.poll_done
                })
                .unwrap();
            (!timeout.timed_out(), ctrl.phase, ctrl.poll_done)
        });
        while !ready.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let unwind_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || -> () {
            let _held = guard;
            panic!("simulated early unwind");
        }));
        assert!(unwind_res.is_err());

        let (woke, phase, poll_done) = waiter.join().unwrap();
        assert!(woke, "control_cvar waiter timed out");
        assert_eq!(phase, UploadPhase::Idle);
        assert!(poll_done);
    }
}
