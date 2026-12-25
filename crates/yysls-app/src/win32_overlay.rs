//! Win32 DirectComposition full-screen transparent overlay adapter for GPUI.
//!
//! Manages a single full-screen borderless topmost transparent canvas:
//! - Combat mode (`locked = true`): `WS_EX_TRANSPARENT | WS_EX_NOACTIVATE` (+ `WM_NCHITTEST -> HTTRANSPARENT`
//!   in Mode A, or `WS_EX_LAYERED | WS_EX_TRANSPARENT` in Mode B) — 100% click-through & zero focus theft.
//! - Config mode (`locked = false`): interactive across all 3 positioned widgets with pure-GPUI drag/resize
//!   and full Chinese IME input support (zero synchronous Win32 drag re-entrancy!).

use gpui::Window;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use yysls_types::ClickThroughMode;

#[derive(Debug, Clone, Copy, Default)]
pub struct LogicalRect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl LogicalRect {
    pub fn contains(self, x: f32, y: f32) -> bool {
        x >= self.left && x <= self.right && y >= self.top && y <= self.bottom
    }
}

/// Interactive sub-regions in Combat Mode (specifically the DPS boss title pill & its open
/// fight-switcher dropdown). Everything outside remains 100% click-through!
#[derive(Debug, Clone, Copy, Default)]
pub struct CombatHotZone {
    pub title_rect: Option<LogicalRect>,
    pub dropdown_rect: Option<LogicalRect>,
}

pub type SharedCombatHotZone = Arc<Mutex<CombatHotZone>>;

#[derive(Debug, Clone, Copy, Default)]
pub struct HotZonePollResult {
    pub want_interactive: bool,
    pub close_dropdown: bool,
}

#[derive(Debug, Default)]
pub struct ForegroundGameCache {
    last_hwnd: isize,
    last_is_game: bool,
}

struct SubclassState {
    click_through: AtomicBool,
    no_activate: AtomicBool,
    quitting: AtomicBool,
    prev_foreground_hwnd: AtomicIsize,
}

#[derive(Clone)]
pub struct Win32OverlayHandle {
    hwnd_raw: isize,
    state: Arc<SubclassState>,
}

impl Win32OverlayHandle {
    pub fn set_click_through(&self, locked: bool, _mode: ClickThroughMode) {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                GetForegroundWindow, IsWindow, IsWindowVisible, SetForegroundWindow,
            };

            let overlay_hwnd = self.hwnd();
            if !locked {
                let fg = GetForegroundWindow();
                let snap = if !fg.is_null()
                    && fg != overlay_hwnd
                    && IsWindow(fg) != 0
                    && IsWindowVisible(fg) != 0
                {
                    fg
                } else {
                    find_visible_game_window(overlay_hwnd)
                };
                self.state
                    .prev_foreground_hwnd
                    .store(snap as isize, Ordering::Relaxed);
            }

            self.state.click_through.store(locked, Ordering::Relaxed);
            self.state.no_activate.store(locked, Ordering::Relaxed);
            apply_window_ex_style(overlay_hwnd, locked, locked, true);

            if locked && GetForegroundWindow() == overlay_hwnd {
                let saved = self.state.prev_foreground_hwnd.swap(0, Ordering::Relaxed)
                    as windows_sys::Win32::Foundation::HWND;
                let target_hwnd = if !saved.is_null()
                    && saved != overlay_hwnd
                    && IsWindow(saved) != 0
                    && IsWindowVisible(saved) != 0
                {
                    saved
                } else {
                    find_visible_game_window(overlay_hwnd)
                };
                if !target_hwnd.is_null()
                    && target_hwnd != overlay_hwnd
                    && IsWindow(target_hwnd) != 0
                    && IsWindowVisible(target_hwnd) != 0
                {
                    let _ = SetForegroundWindow(target_hwnd);
                }
            }
        }
        #[cfg(not(windows))]
        {
            self.state.click_through.store(locked, Ordering::Relaxed);
            self.state.no_activate.store(locked, Ordering::Relaxed);
        }
    }

    /// Temporarily allow clicking ONLY inside the Combat Mode fight-switcher hot-zone while
    /// preserving `WS_EX_NOACTIVATE` so the game never loses focus or minimizes.
    pub fn set_combat_hotzone_interactive(&self, interactive: bool) {
        let click_through = !interactive;
        self.state
            .click_through
            .store(click_through, Ordering::Relaxed);
        self.state.no_activate.store(true, Ordering::Relaxed);
        #[cfg(windows)]
        unsafe {
            apply_window_ex_style(self.hwnd(), click_through, true, false);
        }
    }

    /// Read-only poll from a lightweight background monitor thread:
    /// Only requests temporary interactivity when:
    /// 1. Overlay is visible
    /// 2. Windows mouse cursor is visible (`CURSOR_SHOWING != 0`, never during camera-lock combat)
    /// 3. Foreground window is `yysls.exe` or this overlay (never intercepts clicks in Chrome/Discord/etc.)
    /// 4. Logical cursor lies strictly inside `title_rect` or open `dropdown_rect`.
    pub fn poll_combat_hotzone(
        &self,
        hotzone: &CombatHotZone,
        fg_cache: &mut ForegroundGameCache,
    ) -> HotZonePollResult {
        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::Foundation::RECT;
            use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
            use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
                GetAsyncKeyState, VK_LBUTTON, VK_RBUTTON,
            };
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                CURSOR_SHOWING, CURSORINFO, GetCursorInfo, GetWindowRect, IsWindowVisible,
            };

            let hwnd = self.hwnd();
            if IsWindowVisible(hwnd) == 0 {
                return HotZonePollResult {
                    want_interactive: false,
                    close_dropdown: hotzone.dropdown_rect.is_some(),
                };
            }

            let mut ci: CURSORINFO = std::mem::zeroed();
            ci.cbSize = std::mem::size_of::<CURSORINFO>() as u32;
            if GetCursorInfo(&mut ci) == 0 || (ci.flags & CURSOR_SHOWING) == 0 {
                return HotZonePollResult {
                    want_interactive: false,
                    close_dropdown: hotzone.dropdown_rect.is_some(),
                };
            }

            if !is_game_or_overlay_foreground(hwnd, fg_cache) {
                return HotZonePollResult {
                    want_interactive: false,
                    close_dropdown: hotzone.dropdown_rect.is_some(),
                };
            }

            let mut rc: RECT = std::mem::zeroed();
            if GetWindowRect(hwnd, &mut rc) == 0 {
                return HotZonePollResult::default();
            }
            let dpi = GetDpiForWindow(hwnd);
            let scale = if dpi > 0 { dpi as f32 / 96.0 } else { 1.0 };
            let lx = (ci.ptScreenPos.x - rc.left) as f32 / scale;
            let ly = (ci.ptScreenPos.y - rc.top) as f32 / scale;

            let in_title = hotzone.title_rect.is_some_and(|r| r.contains(lx, ly));
            let in_drop = hotzone.dropdown_rect.is_some_and(|r| r.contains(lx, ly));
            if in_title || in_drop {
                return HotZonePollResult {
                    want_interactive: true,
                    close_dropdown: false,
                };
            }

            let clicked_outside = hotzone.dropdown_rect.is_some()
                && (((GetAsyncKeyState(VK_LBUTTON as i32) as u16) & 0x8000) != 0
                    || ((GetAsyncKeyState(VK_RBUTTON as i32) as u16) & 0x8000) != 0);
            HotZonePollResult {
                want_interactive: false,
                close_dropdown: clicked_outside,
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (hotzone, fg_cache);
            HotZonePollResult::default()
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
            no_activate: AtomicBool::new(initial_locked),
            quitting: AtomicBool::new(false),
            prev_foreground_hwnd: AtomicIsize::new(0),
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

            apply_window_ex_style(hwnd, initial_locked, initial_locked, true);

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
unsafe fn is_yysls_game_window(hwnd: windows_sys::Win32::Foundation::HWND) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    unsafe {
        if hwnd.is_null() {
            return false;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let mut is_game = false;
        if pid != 0 {
            let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if !proc.is_null() {
                let mut buf = [0u16; 512];
                let mut len = buf.len() as u32;
                if QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0 {
                    let full = String::from_utf16_lossy(&buf[..len as usize]);
                    let file_name = full.rsplit(['\\', '/']).next().unwrap_or("");
                    is_game = file_name.eq_ignore_ascii_case("yysls.exe")
                        || file_name.eq_ignore_ascii_case("yysls_be.exe");
                }
                CloseHandle(proc);
            }
        }
        is_game
    }
}

#[cfg(windows)]
unsafe fn find_visible_game_window(
    overlay_hwnd: windows_sys::Win32::Foundation::HWND,
) -> windows_sys::Win32::Foundation::HWND {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowExW, IsIconic, IsWindow, IsWindowVisible,
    };

    unsafe {
        let mut cur: windows_sys::Win32::Foundation::HWND = std::ptr::null_mut();
        let mut fallback_iconic: windows_sys::Win32::Foundation::HWND = std::ptr::null_mut();
        for _ in 0..4096 {
            cur = FindWindowExW(
                std::ptr::null_mut(),
                cur,
                std::ptr::null(),
                std::ptr::null(),
            );
            if cur.is_null() {
                break;
            }
            if cur == overlay_hwnd || IsWindow(cur) == 0 || IsWindowVisible(cur) == 0 {
                continue;
            }
            if is_yysls_game_window(cur) {
                if IsIconic(cur) == 0 {
                    return cur;
                }
                if fallback_iconic.is_null() {
                    fallback_iconic = cur;
                }
            }
        }
        fallback_iconic
    }
}

#[cfg(windows)]
unsafe fn is_game_or_overlay_foreground(
    overlay_hwnd: windows_sys::Win32::Foundation::HWND,
    cache: &mut ForegroundGameCache,
) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    unsafe {
        let fg = GetForegroundWindow();
        if fg.is_null() {
            return false;
        }
        if fg == overlay_hwnd {
            return true;
        }
        let fg_raw = fg as isize;
        if fg_raw == cache.last_hwnd {
            return cache.last_is_game;
        }

        let is_game = is_yysls_game_window(fg);
        cache.last_hwnd = fg_raw;
        cache.last_is_game = is_game;
        is_game
    }
}

#[cfg(windows)]
unsafe fn apply_window_ex_style(
    hwnd: windows_sys::Win32::Foundation::HWND,
    click_through: bool,
    no_activate: bool,
    log_change: bool,
) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, HWND_TOPMOST, LWA_ALPHA, SWP_FRAMECHANGED, SWP_NOACTIVATE,
        SWP_NOMOVE, SWP_NOSIZE, SetLayeredWindowAttributes, SetWindowLongPtrW, SetWindowPos,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_NOREDIRECTIONBITMAP, WS_EX_TRANSPARENT,
    };

    unsafe {
        if click_through {
            // Release any active GPUI mouse capture before re-entering full click-through!
            ReleaseCapture();
        }
        let orig_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let no_redir = (orig_ex & (WS_EX_NOREDIRECTIONBITMAP as isize)) != 0;
        let mut ex = orig_ex;
        let clear_mask = (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_NOACTIVATE) as isize;
        ex &= !clear_mask;

        if click_through {
            // On Windows 10/11, cross-process click-through REQUIRES BOTH WS_EX_LAYERED and
            // WS_EX_TRANSPARENT; WS_EX_TRANSPARENT alone still blocks clicks to other apps!
            ex |= (WS_EX_LAYERED | WS_EX_TRANSPARENT) as isize;
        }
        if no_activate {
            ex |= WS_EX_NOACTIVATE as isize;
        }

        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex);
        // Guard against invisible non-DirectComposition windows when WS_EX_LAYERED is enabled.
        if click_through && !no_redir {
            SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
        }
        let flags = if no_activate {
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED
        } else {
            SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED
        };
        SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);

        if log_change {
            let final_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            crate::logging::log_line(&format!(
                "apply_click_through_style: click_through={click_through}, no_activate={no_activate}, exstyle=0x{final_ex:x}"
            ));
        }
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
        HTTRANSPARENT, IsWindow, IsWindowVisible, MA_NOACTIVATE, SW_HIDE, ShowWindow, WM_ACTIVATE,
        WM_CLOSE, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEACTIVATE, WM_NCDESTROY, WM_NCHITTEST,
        WM_RBUTTONDOWN,
    };

    unsafe {
        if dw_ref_data != 0 {
            let state = &*(dw_ref_data as *const SubclassState);
            match u_msg {
                WM_ACTIVATE => {
                    if (w_param & 0xffff) != 0 {
                        let prev = l_param as windows_sys::Win32::Foundation::HWND;
                        if !prev.is_null()
                            && prev != hwnd
                            && IsWindow(prev) != 0
                            && IsWindowVisible(prev) != 0
                        {
                            state
                                .prev_foreground_hwnd
                                .store(prev as isize, Ordering::Relaxed);
                        }
                    }
                }
                WM_NCHITTEST => {
                    if state.click_through.load(Ordering::Relaxed) {
                        return HTTRANSPARENT as isize;
                    }
                }
                WM_MOUSEACTIVATE => {
                    if state.click_through.load(Ordering::Relaxed)
                        || state.no_activate.load(Ordering::Relaxed)
                    {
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
