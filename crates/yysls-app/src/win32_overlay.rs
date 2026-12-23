//! Win32 DirectComposition overlay adapter for GPUI windows.
//!
//! Handles topmost Z-order, taskbar exclusion (`WS_EX_TOOLWINDOW`), Windows 11 DWM
//! shadow/rounded-corner suppression, `SetWindowSubclass`-based dynamic click-through
//! (`Mode A: WM_NCHITTEST + WS_EX_TRANSPARENT` vs `Mode B: WS_EX_LAYERED | WS_EX_TRANSPARENT`),
//! fixed-height horizontal resizing for the Boss HP bar, and native drag/resize triggers.

use gpui::Window;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use yysls_types::ClickThroughMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayRole {
    MainDps,
    BuffMonitor,
    BossHp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HorizontalResizeEdge {
    Left,
    Right,
}

struct SubclassState {
    click_through: AtomicBool,
    mode: AtomicU8,
    hide_on_close: AtomicBool,
    quitting: AtomicBool,
    fixed_height_dip: AtomicI32,
}

#[derive(Clone)]
pub struct Win32OverlayHandle {
    hwnd_raw: isize,
    state: Arc<SubclassState>,
}

impl Win32OverlayHandle {
    pub fn set_click_through(&self, locked: bool, mode: ClickThroughMode) {
        self.state.click_through.store(locked, Ordering::Relaxed);
        self.state.mode.store(mode as u8, Ordering::Relaxed);
        #[cfg(windows)]
        unsafe {
            apply_click_through_style(self.hwnd(), locked, mode);
        }
    }

    pub fn set_quitting(&self) {
        self.state.quitting.store(true, Ordering::Relaxed);
    }

    pub fn begin_drag(&self) {
        if self.state.click_through.load(Ordering::Relaxed) {
            return;
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, SC_MOVE};
            // Defer drag start onto the Windows message queue so GPUI completely finishes
            // WM_LBUTTONDOWN and drops all RefCell borrows before the modal move loop starts.
            let _ = PostMessageW(self.hwnd(), WM_APP_BEGIN_DRAG, (SC_MOVE + 2) as usize, 0);
        }
    }

    pub fn begin_horizontal_resize(&self, edge: HorizontalResizeEdge) {
        if self.state.click_through.load(Ordering::Relaxed) {
            return;
        }
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, SC_SIZE};
            // WMSZ_LEFT = 1, WMSZ_RIGHT = 2
            let sys_cmd = match edge {
                HorizontalResizeEdge::Left => (SC_SIZE + 1) as usize,
                HorizontalResizeEdge::Right => (SC_SIZE + 2) as usize,
            };
            let _ = PostMessageW(self.hwnd(), WM_APP_BEGIN_DRAG, sys_cmd, 0);
        }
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

    pub fn show_normal(&self) {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                HWND_TOPMOST, SW_SHOW, SWP_NOMOVE, SWP_NOSIZE, SetWindowPos, ShowWindow,
            };
            ShowWindow(self.hwnd(), SW_SHOW);
            SetWindowPos(self.hwnd(), HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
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

pub fn attach_overlay(
    window: &Window,
    role: OverlayRole,
    initial_mode: ClickThroughMode,
) -> Option<Win32OverlayHandle> {
    #[cfg(windows)]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use windows_sys::Win32::Graphics::Dwm::{
            DWMNCRP_DISABLED, DWMWA_NCRENDERING_POLICY, DWMWA_WINDOW_CORNER_PREFERENCE,
            DWMWCP_DONOTROUND, DwmSetWindowAttribute,
        };
        use windows_sys::Win32::UI::Shell::SetWindowSubclass;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GWL_EXSTYLE, GetWindowLongPtrW, HWND_TOPMOST, SWP_FRAMECHANGED, SWP_NOACTIVATE,
            SWP_NOMOVE, SWP_NOSIZE, SetWindowLongPtrW, SetWindowPos, WS_EX_APPWINDOW,
            WS_EX_TOOLWINDOW,
        };

        let raw_handle = HasWindowHandle::window_handle(window).ok()?;
        let hwnd_raw = match raw_handle.as_raw() {
            RawWindowHandle::Win32(win32) => win32.hwnd.get(),
            _ => return None,
        };
        let hwnd = hwnd_raw as windows_sys::Win32::Foundation::HWND;

        let hide_on_close = matches!(role, OverlayRole::BuffMonitor | OverlayRole::BossHp);
        let fixed_height_dip = match role {
            OverlayRole::BossHp => 54,
            _ => 0,
        };

        let state = Arc::new(SubclassState {
            click_through: AtomicBool::new(false),
            mode: AtomicU8::new(initial_mode as u8),
            hide_on_close: AtomicBool::new(hide_on_close),
            quitting: AtomicBool::new(false),
            fixed_height_dip: AtomicI32::new(fixed_height_dip),
        });

        unsafe {
            // Companion overlays skip taskbar and disable Win11 DWM drop shadows & rounded corners.
            if matches!(role, OverlayRole::BuffMonitor | OverlayRole::BossHp) {
                let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
                let new_ex =
                    (ex | (WS_EX_TOOLWINDOW as isize)) & !(WS_EX_APPWINDOW as isize);
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);

                let corner_pref = DWMWCP_DONOTROUND;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                    std::ptr::from_ref(&corner_pref).cast(),
                    std::mem::size_of_val(&corner_pref) as u32,
                );

                let nc_policy = DWMNCRP_DISABLED;
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_NCRENDERING_POLICY as u32,
                    std::ptr::from_ref(&nc_policy).cast(),
                    std::mem::size_of_val(&nc_policy) as u32,
                );
            }

            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );

            let ref_ptr = Arc::into_raw(Arc::clone(&state)) as usize;
            let ok = SetWindowSubclass(hwnd, Some(overlay_subclass_proc), SUBCLASS_ID, ref_ptr);
            if ok == 0 {
                // Avoid leaking the Arc if subclass installation failed.
                let _ = Arc::from_raw(ref_ptr as *const SubclassState);
            }
        }

        Some(Win32OverlayHandle { hwnd_raw, state })
    }

    #[cfg(not(windows))]
    {
        let _ = (window, role, initial_mode);
        None
    }
}

#[cfg(windows)]
const SUBCLASS_ID: usize = 0x5959_4C53; // "YYLS"

#[cfg(windows)]
const WM_APP_BEGIN_DRAG: u32 = 0x8042; // WM_APP + 0x42

#[cfg(windows)]
unsafe fn apply_click_through_style(
    hwnd: windows_sys::Win32::Foundation::HWND,
    locked: bool,
    mode: ClickThroughMode,
) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, HWND_TOPMOST, SWP_FRAMECHANGED, SWP_NOACTIVATE,
        SWP_NOMOVE, SWP_NOSIZE, SetWindowLongPtrW, SetWindowPos, WS_EX_LAYERED,
        WS_EX_TRANSPARENT,
    };

    unsafe {
        let mut ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let clear_mask = (WS_EX_TRANSPARENT | WS_EX_LAYERED) as isize;
        ex &= !clear_mask;

        if locked {
            match mode {
                ClickThroughMode::HitTestTransparent => {
                    ex |= WS_EX_TRANSPARENT as isize;
                }
                ClickThroughMode::LayeredTransparent => {
                    ex |= (WS_EX_LAYERED | WS_EX_TRANSPARENT) as isize;
                }
            }
        }

        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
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
    use windows_sys::Win32::Foundation::POINT;
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, ReleaseCapture, VK_LBUTTON,
    };
    use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, GetCursorPos, HTTRANSPARENT, MINMAXINFO, SW_HIDE, ShowWindow, WM_CLOSE,
        WM_GETMINMAXINFO, WM_NCDESTROY, WM_NCHITTEST, WM_SYSCOMMAND,
    };

    unsafe {
        if dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const SubclassState);
            match u_msg {
                WM_APP_BEGIN_DRAG => {
                    if !state.click_through.load(Ordering::Relaxed)
                        && (GetAsyncKeyState(VK_LBUTTON as i32) as u16 & 0x8000) != 0
                    {
                        let _ = ReleaseCapture();
                        let mut pt = POINT { x: 0, y: 0 };
                        let _ = GetCursorPos(&mut pt);
                        let lp = (((pt.y as i16) as u16 as usize) << 16
                            | ((pt.x as i16) as u16 as usize)) as isize;
                        return DefWindowProcW(hwnd, WM_SYSCOMMAND, w_param, lp);
                    }
                    return 0;
                }
                WM_NCHITTEST => {
                    if state.click_through.load(Ordering::Relaxed)
                        && ClickThroughMode::from_u8(state.mode.load(Ordering::Relaxed))
                            == ClickThroughMode::HitTestTransparent
                    {
                        return HTTRANSPARENT as isize;
                    }
                }
                WM_GETMINMAXINFO => {
                    let fixed_h = state.fixed_height_dip.load(Ordering::Relaxed);
                    if fixed_h > 0 && l_param != 0 {
                        let dpi = GetDpiForWindow(hwnd).max(96) as f32;
                        let scale = dpi / 96.0;
                        let px_h = (fixed_h as f32 * scale).round() as i32;
                        let min_w = (240.0 * scale).round() as i32;
                        let max_w = (2400.0 * scale).round() as i32;
                        let info = &mut *(l_param as *mut MINMAXINFO);
                        info.ptMinTrackSize.x = min_w;
                        info.ptMinTrackSize.y = px_h;
                        info.ptMaxTrackSize.x = max_w;
                        info.ptMaxTrackSize.y = px_h;
                        return 0;
                    }
                }
                WM_CLOSE => {
                    if state.hide_on_close.load(Ordering::Relaxed)
                        && !state.quitting.load(Ordering::Relaxed)
                    {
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
