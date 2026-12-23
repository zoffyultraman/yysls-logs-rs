use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

static LOG_FILE: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

pub fn init_logging() {
    let path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("yysls-logs-spike.log")))
        .unwrap_or_else(|| std::env::temp_dir().join("yysls-logs-spike.log"));

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .or_else(|_| {
            let fallback = std::env::temp_dir().join("yysls-logs-spike.log");
            OpenOptions::new().create(true).append(true).open(&fallback)
        })
        .ok();

    let _ = LOG_PATH.set(path);
    let _ = LOG_FILE.set(Mutex::new(file));
    log_line("=== yysls-logs Phase 0 GPUI Spike started ===");
}

pub fn log_line(msg: &str) {
    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
    let line = format!("[{ts}] {msg}\n");
    if let Some(lock) = LOG_FILE.get() {
        if let Ok(mut guard) = lock.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = f.write_all(line.as_bytes());
                let _ = f.flush();
            }
        }
    }
}
