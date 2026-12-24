#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::ffi::OsString;
#[cfg(windows)]
use std::path::Path;
use std::process::Command;

#[cfg(windows)]
#[link(name = "shell32")]
unsafe extern "system" {
    fn ShellExecuteW(
        hwnd: *mut std::ffi::c_void,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> *mut std::ffi::c_void;
}

#[cfg(windows)]
fn append_quoted_wide_arg(out: &mut Vec<u16>, arg: &[u16]) {
    const SPACE: u16 = b' ' as u16;
    const TAB: u16 = b'\t' as u16;
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;

    let needs_quotes =
        arg.is_empty() || arg.iter().any(|&c| c == SPACE || c == TAB || c == QUOTE);
    if !needs_quotes {
        out.extend_from_slice(arg);
        return;
    }

    out.push(QUOTE);
    let mut backslashes = 0usize;
    for &c in arg {
        if c == BACKSLASH {
            backslashes += 1;
        } else if c == QUOTE {
            for _ in 0..(backslashes * 2 + 1) {
                out.push(BACKSLASH);
            }
            out.push(QUOTE);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(BACKSLASH);
            }
            backslashes = 0;
            out.push(c);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push(BACKSLASH);
    }
    out.push(QUOTE);
}

#[cfg(windows)]
fn launch_via_shell_execute(target: &Path, dir: &Path, extra_args: &[OsString]) {
    use std::os::windows::ffi::OsStrExt;

    const SW_SHOWNORMAL: i32 = 1;

    let verb: Vec<u16> = "open\0".encode_utf16().collect();
    let file: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let work_dir: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut params: Vec<u16> = "--uploader".encode_utf16().collect();
    for arg in extra_args {
        params.push(b' ' as u16);
        let wide: Vec<u16> = arg.encode_wide().collect();
        append_quoted_wide_arg(&mut params, &wide);
    }
    params.push(0);

    unsafe {
        let _ = ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            work_dir.as_ptr(),
            SW_SHOWNORMAL,
        );
    }
}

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

    let extra_args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut cmd = Command::new(&target);
    cmd.arg("--uploader");
    for arg in &extra_args {
        cmd.arg(arg);
    }

    if let Err(err) = cmd.spawn() {
        // ERROR_ELEVATION_REQUIRED (740): e.g. user marked `yysls-logs.exe` as
        // "Run as Administrator" — fall back to ShellExecuteW("open") so UAC triggers cleanly.
        #[cfg(windows)]
        if err.raw_os_error() == Some(740) {
            launch_via_shell_execute(&target, dir, &extra_args);
        }
        #[cfg(not(windows))]
        let _ = err;
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::append_quoted_wide_arg;

    fn quote(s: &str) -> String {
        let wide: Vec<u16> = s.encode_utf16().collect();
        let mut out = Vec::new();
        append_quoted_wide_arg(&mut out, &wide);
        String::from_utf16(&out).unwrap()
    }

    #[test]
    fn quotes_windows_shell_execute_parameters_safely() {
        assert_eq!(quote("--uploader"), "--uploader");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(
            quote(r"C:\Program Files\Logs\"),
            r#""C:\Program Files\Logs\\""#
        );
        assert_eq!(quote(r#"a\"b"#), r#""a\\\"b""#);
    }
}
