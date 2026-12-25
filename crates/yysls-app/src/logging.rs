use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

static LOG_FILE: OnceLock<Mutex<Option<std::fs::File>>> = OnceLock::new();
static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();

fn rotate_log_if_oversized(path: &Path, max_bytes: u64) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return;
    }
    let mut rotated_os = path.as_os_str().to_os_string();
    rotated_os.push(".1");
    let rotated = PathBuf::from(rotated_os);
    if std::fs::rename(path, &rotated).is_err() {
        let _ = std::fs::remove_file(&rotated);
        let _ = std::fs::rename(path, &rotated);
    }
}

pub fn init_logging() {
    let path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("yysls-logs.log")))
        .unwrap_or_else(|| std::env::temp_dir().join("yysls-logs.log"));

    rotate_log_if_oversized(&path, MAX_LOG_BYTES);

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .or_else(|_| {
            let fallback = std::env::temp_dir().join("yysls-logs.log");
            rotate_log_if_oversized(&fallback, MAX_LOG_BYTES);
            OpenOptions::new().create(true).append(true).open(&fallback)
        })
        .ok();

    let _ = LOG_PATH.set(path);
    let _ = LOG_FILE.set(Mutex::new(file));

    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(|s| s.as_str()))
            .unwrap_or("<non-string panic>");
        log_line(&format!("!!! PANIC at {loc}: {msg}"));
    }));

    log_line("=== yysls-logs (Rust + GPUI) started ===");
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn rotate_log_if_oversized_rotates_only_when_over_limit() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yysls_log_rotate_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("yysls-logs.log");
        let rotated_path = dir.join("yysls-logs.log.1");

        // Under or equal to threshold -> untouched
        std::fs::write(&log_path, vec![b'a'; 64]).unwrap();
        rotate_log_if_oversized(&log_path, 64);
        assert!(log_path.is_file());
        assert!(!rotated_path.exists());

        // Over threshold -> rotated to .1
        std::fs::write(&log_path, vec![b'b'; 128]).unwrap();
        rotate_log_if_oversized(&log_path, 64);
        assert!(!log_path.exists());
        assert_eq!(std::fs::read(&rotated_path).unwrap().len(), 128);

        // Second rotation overwrites stale .1 cleanly
        std::fs::write(&log_path, vec![b'c'; 200]).unwrap();
        rotate_log_if_oversized(&log_path, 64);
        assert!(!log_path.exists());
        assert_eq!(std::fs::read(&rotated_path).unwrap(), vec![b'c'; 200]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
