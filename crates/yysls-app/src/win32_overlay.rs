//! Win32 DirectComposition full-screen transparent overlay adapter for GPUI.
//!
//! Manages a single full-screen borderless topmost transparent canvas:
//! - Combat mode (`locked = true`): `WS_EX_TRANSPARENT | WS_EX_NOACTIVATE` (+ `WM_NCHITTEST -> HTTRANSPARENT`
//!   in Mode A, or `WS_EX_LAYERED | WS_EX_TRANSPARENT` in Mode B) — 100% click-through & zero focus theft.
//! - Config mode (`locked = false`): interactive across all 3 positioned widgets with pure-GPUI drag/resize
//!   and full Chinese IME input support (zero synchronous Win32 drag re-entrancy!).

use gpui::Window;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use yysls_types::ClickThroughMode;

struct SubclassState {
    click_through: AtomicBool,
    quitting: AtomicBool,
}

#[derive(Clone)]
pub struct Win32OverlayHandle {
    hwnd_raw: isize,
    state: Arc<SubclassState>,
}

impl Win32OverlayHandle {
    pub fn set_click_through(&self, locked: bool, _mode: ClickThroughMode) {
        self.state.click_through.store(locked, Ordering::Relaxed);
        #[cfg(windows)]
        unsafe {
            apply_click_through_style(self.hwnd(), locked);
        }
    }

    pub fn set_quitting(&self) {
        self.state.quitting.store(true, Ordering::Relaxed);
    }

    pub fn show_no_activate(&self) {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                HWND_TOPMOST, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
                SetWindowPos, ShowWindow,
            };
            ShowWindow(self.hwnd(), SW_SHOWNOACTIVATE);
            SetWindowPos(
                self.hwnd(),
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }

    pub fn hide(&self) {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, ShowWindow};
            ShowWindow(self.hwnd(), SW_HIDE);
        }
    }

    pub fn is_visible(&self) -> bool {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible;
            IsWindowVisible(self.hwnd()) != 0
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    #[cfg(windows)]
    fn hwnd(&self) -> windows_sys::Win32::Foundation::HWND {
        self.hwnd_raw as windows_sys::Win32::Foundation::HWND
    }
}

/// Attach Win32 full-screen transparent overlay styles and click-through subclass to the canvas window.
pub fn attach_fullscreen_overlay(
    window: &Window,
    initial_locked: bool,
    initial_mode: ClickThroughMode,
) -> Option<Win32OverlayHandle> {
    #[cfg(windows)]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use windows_sys::Win32::Graphics::Dwm::{
            DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND, DwmSetWindowAttribute,
        };
        use windows_sys::Win32::UI::Shell::SetWindowSubclass;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GWL_EXSTYLE, GetWindowLongPtrW, SetWindowLongPtrW, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW,
        };

        let raw_handle = HasWindowHandle::window_handle(window).ok()?;
        let hwnd_raw = match raw_handle.as_raw() {
            RawWindowHandle::Win32(win32) => win32.hwnd.get(),
            _ => return None,
        };
        let hwnd = hwnd_raw as windows_sys::Win32::Foundation::HWND;

        let state = Arc::new(SubclassState {
            click_through: AtomicBool::new(initial_locked),
            quitting: AtomicBool::new(false),
        });

        unsafe {
            // Skip taskbar and disable Windows 11 DWM shadow / rounded border artifacts.
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            crate::logging::log_line(&format!(
                "attach_fullscreen_overlay: initial GWL_EXSTYLE=0x{:x}, locked={initial_locked}, mode={initial_mode:?}",
                ex
            ));
            let new_ex = (ex | (WS_EX_TOOLWINDOW as isize)) & !(WS_EX_APPWINDOW as isize);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);

            let corner_pref = DWMWCP_DONOTROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                std::ptr::from_ref(&corner_pref).cast(),
                std::mem::size_of_val(&corner_pref) as u32,
            );

            apply_click_through_style(hwnd, initial_locked);

            let ref_ptr = Arc::into_raw(Arc::clone(&state)) as usize;
            let ok = SetWindowSubclass(hwnd, Some(overlay_subclass_proc), SUBCLASS_ID, ref_ptr);
            if ok == 0 {
                let _ = Arc::from_raw(ref_ptr as *const SubclassState);
            }
        }

        Some(Win32OverlayHandle { hwnd_raw, state })
    }

    #[cfg(not(windows))]
    {
        let _ = (window, initial_locked, initial_mode);
        None
    }
}

#[cfg(windows)]
const SUBCLASS_ID: usize = 0x5959_4C53; // "YYLS"

#[cfg(windows)]
unsafe fn apply_click_through_style(
    hwnd: windows_sys::Win32::Foundation::HWND,
    locked: bool,
) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, HWND_TOPMOST, LWA_ALPHA, SWP_FRAMECHANGED, SWP_NOACTIVATE,
        SWP_NOMOVE, SWP_NOSIZE, SetLayeredWindowAttributes, SetWindowLongPtrW, SetWindowPos,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_NOREDIRECTIONBITMAP, WS_EX_TRANSPARENT,
    };

    unsafe {
        if locked {
            // Release any active GPUI mouse capture from clicking Config controls or dragging!
            ReleaseCapture();
        }
        let orig_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let no_redir = (orig_ex & (WS_EX_NOREDIRECTIONBITMAP as isize)) != 0;
        let mut ex = orig_ex;
        let clear_mask = (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE) as isize;
        ex &= !clear_mask;

        if locked {
            // On Windows 10/11, cross-process click-through REQUIRES BOTH WS_EX_LAYERED and
            // WS_EX_TRANSPARENT; WS_EX_TRANSPARENT alone still blocks clicks to other apps!
            ex |= (WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE) as isize;
        }

        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
        // Guard against invisible non-DirectComposition windows when WS_EX_LAYERED is enabled.
        if locked && !no_redir {
            SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
        }
        let flags = if locked {
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED
        } else {
            SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED
        };
        SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);

        let final_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        crate::logging::log_line(&format!(
            "apply_click_through_style: locked={locked}, exstyle=0x{final_ex:x}"
        ));
    }
}

#[cfg(windows)]
unsafe extern "system" fn overlay_subclass_proc(
    hwnd: windows_sys::Win32::Foundation::HWND,
    u_msg: u32,
    w_param: windows_sys::Win32::Foundation::WPARAM,
    l_param: windows_sys::Win32::Foundation::LPARAM,
    u_id_subclass: usize,
    dw_ref_data: usize,
) -> windows_sys::Win32::Foundation::LRESULT {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HTTRANSPARENT, MA_NOACTIVATE, SW_HIDE, ShowWindow, WM_CLOSE, WM_LBUTTONDOWN,
        WM_MBUTTONDOWN, WM_MOUSEACTIVATE, WM_NCDESTROY, WM_NCHITTEST, WM_RBUTTONDOWN,
    };

    unsafe {
        if dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const SubclassState);
            match u_msg {
                WM_NCHITTEST => {
                    if state.click_through.load(Ordering::Relaxed) {
                        return HTTRANSPARENT as isize;
                    }
                }
                WM_MOUSEACTIVATE => {
                    if state.click_through.load(Ordering::Relaxed) {
                        return MA_NOACTIVATE as isize;
                    }
                }
                WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
                    // Never allow queued mouse-down messages to re-trigger GPUI's SetCapture
                    // once Combat click-through mode is active.
                    if state.click_through.load(Ordering::Relaxed) {
                        ReleaseCapture();
                        return 0;
                    }
                }
                WM_CLOSE => {
                    if !state.quitting.load(Ordering::Relaxed) {
                        ShowWindow(hwnd, SW_HIDE);
                        return 0;
                    }
                }
                WM_NCDESTROY => {
                    RemoveWindowSubclass(hwnd, Some(overlay_subclass_proc), u_id_subclass);
                    let _ = Arc::from_raw(dw_ref_data as *const SubclassState);
                    return DefSubclassProc(hwnd, u_msg, w_param, l_param);
                }
                _ => {}
            }
        }
        DefSubclassProc(hwnd, u_msg, w_param, l_param)
    }
}

pub const NPCAP_DOWNLOAD_URL: &str = "https://npcap.com/#download";

/// Open a URL in the user's default Windows browser without flashing a console window.
pub fn open_url_in_browser(url: &str) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}

/// Show a friendly non-blocking prompt when Npcap is not installed, offering a 1-click jump
/// to the official Npcap download page.
pub fn prompt_install_npcap_async() {
    #[cfg(windows)]
    {
        std::thread::Builder::new()
            .name("yysls-npcap-prompt".into())
            .spawn(|| unsafe {
                use windows_sys::Win32::UI::WindowsAndMessaging::{
                    IDYES, MB_ICONINFORMATION, MB_TOPMOST, MB_YESNO, MessageBoxW,
                };
                let title: Vec<u16> = "燕云 Logs · 未检测到 Npcap 抓包驱动\0"
                    .encode_utf16()
                    .collect();
                let body: Vec<u16> = concat!(
                    "实时战斗数据采集需要安装官方免费版 Npcap 抓包驱动。\n\n",
                    "是否立即打开 Npcap 官方下载页（https://npcap.com/#download）？\n\n",
                    "提示：安装时保持默认选项即可，装完重启本程序；离线上传器无需安装 Npcap。\0"
                )
                .encode_utf16()
                .collect();
                let ret = MessageBoxW(
                    std::ptr::null_mut(),
                    body.as_ptr(),
                    title.as_ptr(),
                    MB_YESNO | MB_ICONINFORMATION | MB_TOPMOST,
                );
                if ret == IDYES {
                    open_url_in_browser(NPCAP_DOWNLOAD_URL);
                }
            })
            .ok();
    }
}

/// Process-wide single-instance guard for Collector mode.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl SingleInstanceGuard {
    pub fn try_acquire(name: &str) -> Option<Self> {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::{
                CloseHandle, ERROR_ALREADY_EXISTS, GetLastError,
            };
            use windows_sys::Win32::System::Threading::CreateMutexW;

            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
            if handle.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return None;
            }
            Some(Self { handle })
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            Some(Self {})
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::CloseHandle;
            if !self.handle.is_null() {
                CloseHandle(self.handle);
            }
        }
    }
}
