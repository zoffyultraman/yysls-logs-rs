#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::process::Command;

/// Lightweight launcher shim (`yylogs上传器.exe`) that forwards to the main unified
/// `yysls-logs.exe --uploader` binary without spawning a second heavy runtime or
/// starting live packet capture.
fn main() {
    let Ok(exe) = env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };

    let candidates = ["yysls-logs.exe", "燕云 Logs.exe"];
    let Some(target) = candidates
        .iter()
        .map(|name| dir.join(name))
        .find(|p| p.is_file())
    else {
        return;
    };

    let mut cmd = Command::new(target);
    cmd.arg("--uploader");
    for arg in env::args_os().skip(1) {
        cmd.arg(arg);
    }
    let _ = cmd.spawn();
}
