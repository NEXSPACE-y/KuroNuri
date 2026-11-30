use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(windows)]
use windows::core::{PCWSTR, w};
#[cfg(windows)]
use windows::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT,
        RECT, WPARAM,
    },
    Graphics::Gdi::ClientToScreen,
    Security::{
        ACL, CreateWellKnownSid, GetLengthSid, GetTokenInformation,
        InitializeSecurityDescriptor, IsValidSid, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl, TOKEN_QUERY,
        TOKEN_USER, TokenUser, WinCreatorOwnerRightsSid, WinLocalSystemSid,
    },
    Security::Authorization::{
        EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_KERNEL_OBJECT, SET_ACCESS, SetEntriesInAclW,
        SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    },
    System::Threading::{
        CreateMutexW, GetCurrentProcess, GetCurrentThreadId, GetProcessAffinityMask,
        OpenProcessToken, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
        ProcessImageLoadPolicy, ProcessSignaturePolicy, SetProcessAffinityMask,
        SetProcessMitigationPolicy,
    },
    UI::HiDpi::GetDpiForWindow,
    UI::WindowsAndMessaging::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        FindWindowExW, GA_ROOT, GetAncestor, GetClientRect, GetForegroundWindow, GetMessageW,
        GetWindowDisplayAffinity, HHOOK, HWND_MESSAGE, KBDLLHOOKSTRUCT, LLKHF_INJECTED,
        LLKHF_LOWER_IL_INJECTED, LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT,
        PM_NOREMOVE, PeekMessageW, PostMessageW, PostThreadMessageW, RegisterClassW,
        SetWindowDisplayAffinity, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx,
        WDA_EXCLUDEFROMCAPTURE, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_APP, WM_LBUTTONDOWN,
        WM_LBUTTONUP, WM_MOUSEMOVE, WM_QUIT, WNDCLASSW, WindowFromPoint,
    },
};

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MitigationPolicyFlags {
    flags: u32,
}

#[cfg(not(windows))]
const LLKHF_INJECTED_FLAG: u32 = 0x10;
#[cfg(not(windows))]
const LLKHF_LOWER_IL_INJECTED_FLAG: u32 = 0x02;
#[cfg(windows)]
const LLKHF_INJECTED_FLAG: u32 = LLKHF_INJECTED.0;
#[cfg(windows)]
const LLKHF_LOWER_IL_INJECTED_FLAG: u32 = LLKHF_LOWER_IL_INJECTED.0;

#[cfg(not(windows))]
const LLMHF_INJECTED_FLAG: u32 = 0x01;
#[cfg(not(windows))]
const LLMHF_LOWER_IL_INJECTED_FLAG: u32 = 0x02;
#[cfg(windows)]
const LLMHF_INJECTED_FLAG: u32 = LLMHF_INJECTED;
#[cfg(windows)]
const LLMHF_LOWER_IL_INJECTED_FLAG: u32 = LLMHF_LOWER_IL_INJECTED;

#[cfg(not(windows))]
pub const MOUSE_MSG_MOUSEMOVE: u32 = 0x0200;
#[cfg(not(windows))]
pub const MOUSE_MSG_LBUTTONDOWN: u32 = 0x0201;
#[cfg(not(windows))]
pub const MOUSE_MSG_LBUTTONUP: u32 = 0x0202;
#[cfg(windows)]
pub const MOUSE_MSG_MOUSEMOVE: u32 = WM_MOUSEMOVE;
#[cfg(windows)]
pub const MOUSE_MSG_LBUTTONDOWN: u32 = WM_LBUTTONDOWN;
#[cfg(windows)]
pub const MOUSE_MSG_LBUTTONUP: u32 = WM_LBUTTONUP;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HardeningReport {
    pub cpu_affinity_applied: bool,
    pub cpu_allowed_cores: usize,
    pub cpu_total_cores: usize,
    pub dynamic_code_acg: bool,
    pub signature_policy: bool,
    pub extension_point_disable: bool,
    pub image_load_policy: bool,
    pub process_dacl_hardened: bool,
    pub window_capture_excluded: bool,
    pub physical_hooks_active: bool,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputValidation {
    PhysicalAllowed,
    IgnoredNonClickMove,
    RejectedInjected,
}

const MIN_BUTTON_CSS_EXTENT: f64 = 4.0;
const MAX_BUTTON_CSS_WIDTH: f64 = 1000.0;
const MAX_BUTTON_CSS_HEIGHT: f64 = 200.0;

#[derive(Clone, Copy, Debug, PartialEq, Deserialize)]
pub struct ClientButtonRect {
    pub left: f64,
    pub top: f64,
    pub right: f64,
    pub bottom: f64,
    pub device_pixel_ratio: f64,
}

/// WebView クライアント領域のボタン矩形（CSS ピクセル × DPR）内に物理クリックがあるか検証する
pub fn is_point_in_client_rect(client_x: i32, client_y: i32, rect: ClientButtonRect) -> bool {
    let dpr = rect.device_pixel_ratio;
    if !dpr.is_finite()
        || !(0.25..=16.0).contains(&dpr)
        || !rect.left.is_finite()
        || !rect.top.is_finite()
        || !rect.right.is_finite()
        || !rect.bottom.is_finite()
        || rect.left < 0.0
        || rect.top < 0.0
        || rect.right <= rect.left
        || rect.bottom <= rect.top
    {
        return false;
    }
    let css_w = rect.right - rect.left;
    let css_h = rect.bottom - rect.top;
    if !css_w.is_finite()
        || !css_h.is_finite()
        || !(MIN_BUTTON_CSS_EXTENT..=MAX_BUTTON_CSS_WIDTH).contains(&css_w)
        || !(MIN_BUTTON_CSS_EXTENT..=MAX_BUTTON_CSS_HEIGHT).contains(&css_h)
    {
        return false;
    }
    let left_px = rect.left * dpr;
    let right_px = rect.right * dpr;
    let top_px = rect.top * dpr;
    let bottom_px = rect.bottom * dpr;
    if !left_px.is_finite()
        || !right_px.is_finite()
        || !top_px.is_finite()
        || !bottom_px.is_finite()
        || right_px <= left_px
        || bottom_px <= top_px
    {
        return false;
    }
    let cx = client_x as f64;
    let cy = client_y as f64;
    cx >= left_px - 2.0 && cx <= right_px + 2.0 && cy >= top_px - 2.0 && cy <= bottom_px + 2.0
}

/// ボタン矩形が実クライアント領域内に収まっているかも含めて物理クリックを検証する
pub fn is_point_in_client_rect_bounded(
    client_x: i32,
    client_y: i32,
    rect: ClientButtonRect,
    client_width: i32,
    client_height: i32,
) -> bool {
    if client_width <= 0 || client_height <= 0 {
        return false;
    }
    if !is_point_in_client_rect(client_x, client_y, rect) {
        return false;
    }
    let right_px = rect.right * rect.device_pixel_ratio;
    let bottom_px = rect.bottom * rect.device_pixel_ratio;
    right_px <= (client_width as f64) + 4.0 && bottom_px <= (client_height as f64) + 4.0
}

pub fn verify_dpr_against_dpi(dpr: f64, window_dpi: u32) -> bool {
    if !dpr.is_finite() || window_dpi == 0 {
        return false;
    }
    let expected_dpr = (window_dpi as f64) / 96.0;
    (dpr - expected_dpr).abs() <= 0.15
}

/// 低レベルキーボードフックのフラグ検証（SendInput / keybd_event 等の注入入力を完全拒否）
pub fn validate_keyboard_input_flags(flags: u32) -> InputValidation {
    if (flags & (LLKHF_INJECTED_FLAG | LLKHF_LOWER_IL_INJECTED_FLAG)) != 0 {
        InputValidation::RejectedInjected
    } else {
        InputValidation::PhysicalAllowed
    }
}

/// 低レベルマウスフックのフラグ検証（SendInput / mouse_event 等の注入入力を完全拒否）
pub fn validate_mouse_input_flags(flags: u32) -> InputValidation {
    if (flags & (LLMHF_INJECTED_FLAG | LLMHF_LOWER_IL_INJECTED_FLAG)) != 0 {
        InputValidation::RejectedInjected
    } else {
        InputValidation::PhysicalAllowed
    }
}

static MONOTONIC_EPOCH: OnceLock<std::time::Instant> = OnceLock::new();

fn now_millis() -> u64 {
    let origin = MONOTONIC_EPOCH.get_or_init(std::time::Instant::now);
    // 0 は「未記録・消費済み」の番兵値専用とし、単調時刻を 1ms 以上で返す
    (origin.elapsed().as_millis() as u64).saturating_add(1)
}

fn pack_xy(x: i32, y: i32) -> u64 {
    ((x as u32 as u64) << 32) | (y as u32 as u64)
}

fn unpack_xy(packed: u64) -> (i32, i32) {
    ((packed >> 32) as u32 as i32, (packed & 0xFFFF_FFFF) as u32 as i32)
}

/// 物理入力検証ガード（WM_LBUTTONUP のみ1クリック1トークン発行、LLKHF_INJECTED / LLMHF_INJECTED 検知時は即時失効）
pub struct PhysicalInputGuard {
    last_physical_click_ms: AtomicU64,
    last_click_xy: AtomicU64,
    last_click_fg_hwnd: AtomicIsize,
    last_click_hit_hwnd: AtomicIsize,
    last_click_has_fg: AtomicBool,
    last_click_has_hit: AtomicBool,
    click_seqlock: AtomicU64,
    physical_seq: AtomicU64,
    rejected_injected_count: AtomicU64,
    hooks_active: AtomicBool,
}

impl Default for PhysicalInputGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PhysicalInputGuard {
    pub fn new() -> Self {
        Self {
            last_physical_click_ms: AtomicU64::new(0),
            last_click_xy: AtomicU64::new(0),
            last_click_fg_hwnd: AtomicIsize::new(0),
            last_click_hit_hwnd: AtomicIsize::new(0),
            last_click_has_fg: AtomicBool::new(false),
            last_click_has_hit: AtomicBool::new(false),
            click_seqlock: AtomicU64::new(0),
            physical_seq: AtomicU64::new(0),
            rejected_injected_count: AtomicU64::new(0),
            hooks_active: AtomicBool::new(false),
        }
    }

    /// テスト・フック双方から呼び出されるキーボードイベント処理
    /// 通常の物理キー入力では物理クリック確認を更新せず（バイパス防止）、偽装フラグ検知時のみ即失効させる
    pub fn record_keyboard_event(&self, flags: u32) -> InputValidation {
        match validate_keyboard_input_flags(flags) {
            InputValidation::PhysicalAllowed => {
                self.physical_seq.fetch_add(1, Ordering::SeqCst);
                InputValidation::PhysicalAllowed
            }
            InputValidation::RejectedInjected => {
                // 偽装入力を検知したら直前の物理クリック許可を即時失効（ハイジャック遮断）
                self.last_physical_click_ms.store(0, Ordering::SeqCst);
                self.rejected_injected_count.fetch_add(1, Ordering::SeqCst);
                InputValidation::RejectedInjected
            }
            InputValidation::IgnoredNonClickMove => InputValidation::IgnoredNonClickMove,
        }
    }

    /// 座標およびクリック時点のフォアグラウンド/ヒット HWND 付きマウスイベント処理
    pub fn record_mouse_event_with_targets(
        &self,
        msg: u32,
        flags: u32,
        x: i32,
        y: i32,
        fg_hwnd: Option<isize>,
        hit_hwnd: Option<isize>,
    ) -> InputValidation {
        if validate_mouse_input_flags(flags) == InputValidation::RejectedInjected {
            self.last_physical_click_ms.store(0, Ordering::SeqCst);
            self.rejected_injected_count.fetch_add(1, Ordering::SeqCst);
            return InputValidation::RejectedInjected;
        }
        if msg == MOUSE_MSG_LBUTTONUP {
            // Seqlock でタイムスタンプ・(x, y)・対象 HWND のティアリングを防止 (AcqRel / Release)
            self.click_seqlock.fetch_add(1, Ordering::AcqRel);
            std::sync::atomic::fence(Ordering::Release);
            self.last_click_xy.store(pack_xy(x, y), Ordering::Relaxed);
            if let Some(fg) = fg_hwnd {
                self.last_click_fg_hwnd.store(fg, Ordering::Relaxed);
                self.last_click_has_fg.store(true, Ordering::Relaxed);
            } else {
                self.last_click_fg_hwnd.store(0, Ordering::Relaxed);
                self.last_click_has_fg.store(false, Ordering::Relaxed);
            }
            if let Some(hit) = hit_hwnd {
                self.last_click_hit_hwnd.store(hit, Ordering::Relaxed);
                self.last_click_has_hit.store(true, Ordering::Relaxed);
            } else {
                self.last_click_hit_hwnd.store(0, Ordering::Relaxed);
                self.last_click_has_hit.store(false, Ordering::Relaxed);
            }
            self.last_physical_click_ms
                .store(now_millis(), Ordering::Relaxed);
            self.click_seqlock.fetch_add(1, Ordering::Release);
            self.physical_seq.fetch_add(1, Ordering::SeqCst);
            InputValidation::PhysicalAllowed
        } else if msg == MOUSE_MSG_LBUTTONDOWN {
            // DOWN 単体ではトークンを発行せず、注入検査と物理シーケンス進行のみ行う
            self.physical_seq.fetch_add(1, Ordering::SeqCst);
            InputValidation::PhysicalAllowed
        } else {
            InputValidation::IgnoredNonClickMove
        }
    }

    /// 座標付きマウスイベント処理（1クリック1トークン厳守：WM_LBUTTONUP のみトークン発行）
    pub fn record_mouse_event_at(&self, msg: u32, flags: u32, x: i32, y: i32) -> InputValidation {
        self.record_mouse_event_with_targets(msg, flags, x, y, None, None)
    }

    /// 座標指定省略版（単体テスト互換用）
    pub fn record_mouse_event(&self, msg: u32, flags: u32) -> InputValidation {
        self.record_mouse_event_at(msg, flags, 0, 0)
    }

    /// 直近 max_age_ms 以内に物理クリック確認がある場合のみワンタイム許可し、消費する（座標確認なし）
    pub fn consume_physical_confirmation(
        &self,
        max_age_ms: u64,
        require_hooks_active: bool,
    ) -> Result<(), String> {
        self.consume_physical_inner(max_age_ms, require_hooks_active, None)
    }

    /// 対象ウィンドウクライアント領域・最前面Zオーダー内への直近物理クリックであることを検証してワンタイム消費する
    pub fn consume_physical_click_in_window(
        &self,
        max_age_ms: u64,
        require_hooks_active: bool,
        hwnd_raw: isize,
    ) -> Result<(), String> {
        self.consume_physical_click_in_window_rect(max_age_ms, require_hooks_active, hwnd_raw, None)
    }

    /// 対象ウィンドウクライアント領域・最前面Zオーダー・ボタン矩形内への直近物理クリックであることを検証してワンタイム消費する
    pub fn consume_physical_click_in_window_rect(
        &self,
        max_age_ms: u64,
        require_hooks_active: bool,
        hwnd_raw: isize,
        button_rect: Option<ClientButtonRect>,
    ) -> Result<(), String> {
        self.consume_physical_inner(
            max_age_ms,
            require_hooks_active,
            Some((hwnd_raw, button_rect)),
        )
    }

    fn consume_physical_inner(
        &self,
        max_age_ms: u64,
        require_hooks_active: bool,
        hwnd_check: Option<(isize, Option<ClientButtonRect>)>,
    ) -> Result<(), String> {
        if require_hooks_active && !self.hooks_active.load(Ordering::SeqCst) {
            self.last_physical_click_ms.store(0, Ordering::SeqCst);
            return Err(
                "物理入力監視フックが非アクティブなため、安全側(フェイルクローズ)としてアンマスクを拒否しました"
                    .to_string(),
            );
        }

        let mut recorded = 0u64;
        let mut click_xy = 0u64;
        let mut click_fg = 0isize;
        let mut click_hit = 0isize;
        let mut click_has_fg = false;
        let mut click_has_hit = false;
        let mut consistent = false;
        for spin_iter in 0..64 {
            let seq1 = self.click_seqlock.load(Ordering::Acquire);
            if (seq1 & 1) != 0 {
                if (spin_iter + 1) % 16 == 0 {
                    std::thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
                continue;
            }
            click_xy = self.last_click_xy.load(Ordering::Relaxed);
            click_fg = self.last_click_fg_hwnd.load(Ordering::Relaxed);
            click_hit = self.last_click_hit_hwnd.load(Ordering::Relaxed);
            click_has_fg = self.last_click_has_fg.load(Ordering::Relaxed);
            click_has_hit = self.last_click_has_hit.load(Ordering::Relaxed);
            recorded = self.last_physical_click_ms.load(Ordering::Relaxed);
            std::sync::atomic::fence(Ordering::Acquire);
            let seq2 = self.click_seqlock.load(Ordering::Acquire);
            if seq1 == seq2 {
                consistent = true;
                break;
            }
            if (spin_iter + 1) % 16 == 0 {
                std::thread::yield_now();
            }
        }

        if !consistent
            || recorded == 0
            || self
                .last_physical_click_ms
                .compare_exchange(recorded, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
        {
            return Err(
                "物理マウスクリックの直接操作が確認できないため拒否しました（移動・キー打鍵・偽装入力ブロック）"
                    .to_string(),
            );
        }
        let elapsed = now_millis().saturating_sub(recorded);
        if elapsed > max_age_ms {
            return Err("物理クリックの確認有効期限が切れました。再度クリックしてください".to_string());
        }

        if let Some((hwnd_raw, button_rect)) = hwnd_check {
            #[cfg(windows)]
            {
                if click_has_fg && !hwnd_matches_target(click_fg, hwnd_raw) {
                    return Err(
                        "クリック時点のフォアグラウンドウィンドウが KuroNuri と一致しないため拒否しました"
                            .to_string(),
                    );
                }
                if click_has_hit && !hwnd_matches_target(click_hit, hwnd_raw) {
                    return Err(
                        "クリック時点のヒットウィンドウが KuroNuri と一致しないため拒否しました"
                            .to_string(),
                    );
                }
                let (x, y) = unpack_xy(click_xy);
                if !is_point_in_window_rect(hwnd_raw, x, y, button_rect) {
                    return Err(
                        "KuroNuri 対象ボタン・クライアント領域外のクリックまたはオーバーレイ越しクリックであったため安全側で拒否しました"
                            .to_string(),
                    );
                }
            }
            #[cfg(not(windows))]
            let _ = (
                hwnd_raw,
                button_rect,
                click_xy,
                click_fg,
                click_hit,
                click_has_fg,
                click_has_hit,
            );
        }
        Ok(())
    }

    pub fn rejected_count(&self) -> u64 {
        self.rejected_injected_count.load(Ordering::SeqCst)
    }

    pub fn set_hooks_active(&self, active: bool) {
        self.hooks_active.store(active, Ordering::SeqCst);
    }

    pub fn hooks_active(&self) -> bool {
        self.hooks_active.load(Ordering::SeqCst)
    }
}

static GLOBAL_PHYSICAL_GUARD: OnceLock<Arc<PhysicalInputGuard>> = OnceLock::new();

pub fn global_physical_guard() -> Arc<PhysicalInputGuard> {
    GLOBAL_PHYSICAL_GUARD
        .get_or_init(|| Arc::new(PhysicalInputGuard::new()))
        .clone()
}

#[cfg(windows)]
unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if code >= 0 && lparam.0 != 0 {
            let info = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
            let _ = global_physical_guard().record_keyboard_event(info.flags.0);
        }
    }));
    CallNextHookEx(HHOOK::default(), code, wparam, lparam)
}

#[cfg(windows)]
unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if code >= 0 && lparam.0 != 0 {
            let info = &*(lparam.0 as *const MSLLHOOKSTRUCT);
            let msg = wparam.0 as u32;
            // LowLevelHooksTimeout 回避のため WH_MOUSE_LL 内では WindowFromPoint を呼ばず、
            // ノンブロッキングの GetForegroundWindow のみを記録（Zオーダー検証は IPC 側 is_point_in_window_rect で維持）
            let fg = if msg == MOUSE_MSG_LBUTTONUP {
                Some(GetForegroundWindow().0 as isize)
            } else {
                None
            };
            let _ = global_physical_guard().record_mouse_event_with_targets(
                msg,
                info.flags,
                info.pt.x,
                info.pt.y,
                fg,
                None,
            );
        }
    }));
    CallNextHookEx(HHOOK::default(), code, wparam, lparam)
}

#[cfg(windows)]
fn hwnd_matches_target(candidate_raw: isize, target_raw: isize) -> bool {
    if candidate_raw == 0 || target_raw == 0 {
        return false;
    }
    if candidate_raw == target_raw {
        return true;
    }
    unsafe {
        let cand = HWND(candidate_raw as *mut core::ffi::c_void);
        let target = HWND(target_raw as *mut core::ffi::c_void);
        GetAncestor(cand, GA_ROOT) == target
    }
}

/// 対象ウィンドウ（またはその子ウィンドウ）が現在フォアグラウンドであるか検証する（#6是正）
pub fn is_window_foreground(hwnd_raw: isize) -> bool {
    #[cfg(windows)]
    unsafe {
        if hwnd_raw == 0 {
            return false;
        }
        let target = HWND(hwnd_raw as *mut core::ffi::c_void);
        let fg = GetForegroundWindow();
        if fg.0.is_null() {
            return false;
        }
        fg == target || GetAncestor(fg, GA_ROOT) == target
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        true
    }
}

#[cfg(windows)]
fn is_point_in_window_rect(
    hwnd_raw: isize,
    x: i32,
    y: i32,
    button_rect: Option<ClientButtonRect>,
) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    unsafe {
        let target = HWND(hwnd_raw as *mut core::ffi::c_void);
        let mut client = RECT::default();
        if GetClientRect(target, &mut client).is_err() {
            return false;
        }
        let mut tl = POINT {
            x: client.left,
            y: client.top,
        };
        let mut br = POINT {
            x: client.right,
            y: client.bottom,
        };
        if !ClientToScreen(target, &mut tl).as_bool() || !ClientToScreen(target, &mut br).as_bool()
        {
            return false;
        }
        if x < tl.x || x >= br.x || y < tl.y || y >= br.y {
            return false;
        }
        if let Some(rect) = button_rect {
            let win_dpi = GetDpiForWindow(target);
            if win_dpi == 0 || !verify_dpr_against_dpi(rect.device_pixel_ratio, win_dpi) {
                return false;
            }
            if !is_point_in_client_rect_bounded(
                x - tl.x,
                y - tl.y,
                rect,
                br.x - tl.x,
                br.y - tl.y,
            ) {
                return false;
            }
        }
        // 最前面オーバーレイウィンドウ越しのクリック遮断（Zオーダー検査）
        let hit = WindowFromPoint(POINT { x, y });
        !hit.0.is_null() && (hit == target || GetAncestor(hit, GA_ROOT) == target)
    }
}

#[cfg(windows)]
struct ThreadIdClearGuard(Arc<std::sync::atomic::AtomicU32>);

#[cfg(windows)]
impl Drop for ThreadIdClearGuard {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

pub struct PhysicalInputMonitorHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    thread_id: Arc<std::sync::atomic::AtomicU32>,
    #[cfg(windows)]
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for PhysicalInputMonitorHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl PhysicalInputMonitorHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let tid = self.thread_id.swap(0, Ordering::SeqCst);
            if tid != 0 {
                for _ in 0..10 {
                    let posted = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
                    if posted.is_ok() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            if let Ok(mut slot) = self.join_handle.lock() {
                if let Some(jh) = slot.take() {
                    let _ = jh.join();
                }
            }
        }
    }
}

/// 低レベル物理入力監視フックを起動（常駐バックグラウンドスレッド）
pub fn start_physical_input_monitor() -> PhysicalInputMonitorHandle {
    let stop_flag = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    let thread_id = Arc::new(std::sync::atomic::AtomicU32::new(0));

    #[cfg(windows)]
    let join_handle = {
        let guard = global_physical_guard();
        if !guard.hooks_active() {
            let stop = stop_flag.clone();
            let tid_slot = thread_id.clone();
            let (tx, rx) = std::sync::mpsc::sync_channel::<bool>(1);
            let jh = std::thread::Builder::new()
                .name("kuronuri-ll-input".to_string())
                .spawn(move || unsafe {
                    let mut msg = MSG::default();
                    let _ = PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE);
                    tid_slot.store(GetCurrentThreadId(), Ordering::SeqCst);
                    let _tid_guard = ThreadIdClearGuard(tid_slot);
                    let kb_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0);
                    let ms_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), None, 0);
                    let active = kb_hook.is_ok() && ms_hook.is_ok();
                    if !active {
                        if let Ok(h) = kb_hook {
                            let _ = UnhookWindowsHookEx(h);
                        }
                        if let Ok(h) = ms_hook {
                            let _ = UnhookWindowsHookEx(h);
                        }
                        guard.set_hooks_active(false);
                        let _ = tx.send(false);
                        return;
                    }
                    guard.set_hooks_active(true);
                    let _ = tx.send(true);
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let ret = GetMessageW(&mut msg, HWND::default(), 0, 0).0;
                        if ret <= 0 {
                            break;
                        }
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    if let Ok(h) = kb_hook {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    if let Ok(h) = ms_hook {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    guard.set_hooks_active(false);
                })
                .ok();
            if jh.is_some() {
                let _ = rx.recv_timeout(std::time::Duration::from_millis(500));
            }
            Mutex::new(jh)
        } else {
            Mutex::new(None)
        }
    };

    PhysicalInputMonitorHandle {
        stop_flag,
        #[cfg(windows)]
        thread_id,
        #[cfg(windows)]
        join_handle,
    }
}

/// 論理コア数の 80% 上限を計算（6コア機では 4コア = 66.7%）
pub fn compute_80_percent_core_cap(total_cores: usize) -> usize {
    let total = total_cores.max(1);
    ((total * 80) / 100).max(1)
}

/// CPU アフィニティ 80% 上限のみを適用する（重複適用を避けるための初期呼び出し用）
pub fn apply_cpu_affinity_only() -> (bool, usize, usize) {
    let total_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let allowed_cores = compute_80_percent_core_cap(total_cores);
    let mut applied = false;

    #[cfg(windows)]
    unsafe {
        let proc_handle = GetCurrentProcess();
        let mut proc_mask = 0usize;
        let mut sys_mask = 0usize;
        if GetProcessAffinityMask(proc_handle, &mut proc_mask, &mut sys_mask).is_ok() {
            let usable_mask = if (proc_mask & sys_mask) != 0 {
                proc_mask & sys_mask
            } else {
                sys_mask
            };
            let mut target_mask = 0usize;
            let mut count = 0usize;
            for bit in 0..(usize::BITS as usize) {
                let candidate = 1usize << bit;
                if (usable_mask & candidate) != 0 {
                    target_mask |= candidate;
                    count += 1;
                    if count >= allowed_cores {
                        break;
                    }
                }
            }
            if target_mask != 0 && SetProcessAffinityMask(proc_handle, target_mask).is_ok() {
                applied = true;
            }
        }
    }
    (applied, allowed_cores, total_cores)
}

/// プロセス要塞化を1回だけ適用する（MitigationPolicy + DACL強化）
pub fn apply_process_hardening_once(
    cpu_applied: bool,
    allowed_cores: usize,
    total_cores: usize,
    window_capture_excluded: bool,
    physical_hooks_active: bool,
) -> HardeningReport {
    let mut report = HardeningReport {
        cpu_affinity_applied: cpu_applied,
        cpu_allowed_cores: allowed_cores,
        cpu_total_cores: total_cores,
        dynamic_code_acg: false,
        signature_policy: false,
        extension_point_disable: false,
        image_load_policy: false,
        process_dacl_hardened: false,
        window_capture_excluded,
        physical_hooks_active,
        notes: Vec::new(),
    };
    if !cpu_applied {
        report
            .notes
            .push("CPU アフィニティ制限の適用に失敗しました".to_string());
    }

    #[cfg(windows)]
    unsafe {
        let proc_handle = GetCurrentProcess();

        // 1. 拡張ポイント無効化 (DLLフック系インジェクション緩和)
        let ext_policy = MitigationPolicyFlags { flags: 1 };
        match SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            &ext_policy as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<MitigationPolicyFlags>(),
        ) {
            Ok(_) => report.extension_point_disable = true,
            Err(e) => report
                .notes
                .push(format!("ExtensionPointDisable 未適用(環境互換): {e}")),
        }

        // 2. イメージロードポリシー（リモート共有・低整合性イメージの読み込み拒否）
        let img_policy = MitigationPolicyFlags { flags: 0b111 };
        match SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            &img_policy as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<MitigationPolicyFlags>(),
        ) {
            Ok(_) => report.image_load_policy = true,
            Err(e) => report
                .notes
                .push(format!("ImageLoadPolicy 未適用(環境互換): {e}")),
        }

        // 3. 未署名DLL拒否（MicrosoftSignedOnly・環境依存で一部サードパーティDLLロード失敗時は診断ノートへ記録）
        let sig_policy = MitigationPolicyFlags { flags: 1 };
        match SetProcessMitigationPolicy(
            ProcessSignaturePolicy,
            &sig_policy as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<MitigationPolicyFlags>(),
        ) {
            Ok(_) => report.signature_policy = true,
            Err(e) => report.notes.push(format!(
                "SignaturePolicy(MicrosoftSignedOnly) 未適用（サードパーティ署名/ドライバ環境互換）: {e}"
            )),
        }

        // 4. 動的コード生成禁止 (ACG)
        let acg_policy = MitigationPolicyFlags { flags: 1 };
        match SetProcessMitigationPolicy(
            ProcessDynamicCodePolicy,
            &acg_policy as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<MitigationPolicyFlags>(),
        ) {
            Ok(_) => report.dynamic_code_acg = true,
            Err(e) => report
                .notes
                .push(format!("DynamicCodePolicy(ACG) 未適用(WebView2互換): {e}")),
        }

        // 5. プロセス DACL 強化（現在ユーザーと SYSTEM に最小保護権限のみ許可）
        match harden_current_process_dacl(proc_handle) {
            Ok(_) => report.process_dacl_hardened = true,
            Err(e) => report.notes.push(format!("DACL強化記録: {e}")),
        }
    }

    report
}

#[cfg(windows)]
unsafe fn query_current_user_sid_bytes() -> Result<Vec<u8>, String> {
    let proc_handle = GetCurrentProcess();
    let mut token = HANDLE::default();
    OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token)
        .map_err(|e| format!("OpenProcessToken 失敗: {e}"))?;

    let mut needed = 0u32;
    let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
    if needed == 0 {
        let _ = CloseHandle(token);
        return Err("TokenUser サイズ取得失敗".to_string());
    }
    let word_len = (needed as usize).div_ceil(std::mem::size_of::<u64>()).max(1);
    let mut buf = vec![0u64; word_len];
    let info_res = GetTokenInformation(
        token,
        TokenUser,
        Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
        needed,
        &mut needed,
    );
    let _ = CloseHandle(token);
    info_res.map_err(|e| format!("GetTokenInformation 失敗: {e}"))?;

    let token_user = std::ptr::read_unaligned(buf.as_ptr() as *const TOKEN_USER);
    let user_sid: PSID = token_user.User.Sid;
    if user_sid.0.is_null() || !IsValidSid(user_sid).as_bool() {
        return Err("TokenUser SID が無効です".to_string());
    }
    let sid_len = GetLengthSid(user_sid) as usize;
    if sid_len == 0 {
        return Err("GetLengthSid が 0 を返しました".to_string());
    }
    Ok(std::slice::from_raw_parts(user_sid.0 as *const u8, sid_len).to_vec())
}

#[cfg(windows)]
unsafe fn build_user_and_system_dacl(access_rights: u32) -> Result<*mut ACL, String> {
    let mut user_sid_bytes = query_current_user_sid_bytes()?;
    let mut sys_sid_buf = [0u8; 128];
    let mut sys_sid_len = sys_sid_buf.len() as u32;
    CreateWellKnownSid(
        WinLocalSystemSid,
        None,
        PSID(sys_sid_buf.as_mut_ptr() as *mut core::ffi::c_void),
        &mut sys_sid_len,
    )
    .map_err(|e| format!("SYSTEM SID 生成に失敗しました: {e}"))?;

    let mut owner_rights_buf = [0u8; 128];
    let mut owner_rights_len = owner_rights_buf.len() as u32;
    CreateWellKnownSid(
        WinCreatorOwnerRightsSid,
        None,
        PSID(owner_rights_buf.as_mut_ptr() as *mut core::ffi::c_void),
        &mut owner_rights_len,
    )
    .map_err(|e| format!("OWNER RIGHTS SID 生成に失敗しました: {e}"))?;

    let entries = vec![
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: access_rights,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation:
                    windows::Win32::Security::Authorization::NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: windows::core::PWSTR(user_sid_bytes.as_mut_ptr() as *mut u16),
            },
        },
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: access_rights,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation:
                    windows::Win32::Security::Authorization::NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: windows::core::PWSTR(sys_sid_buf.as_mut_ptr() as *mut u16),
            },
        },
        // OWNER RIGHTS (S-1-3-4) を明示制限して所有者の暗黙 WRITE_DAC / WRITE_OWNER バイパスを遮断
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: access_rights,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation:
                    windows::Win32::Security::Authorization::NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: windows::core::PWSTR(owner_rights_buf.as_mut_ptr() as *mut u16),
            },
        },
    ];
    let _ = SET_ACCESS;

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let acl_err = SetEntriesInAclW(Some(&entries), None, &mut new_dacl);
    if acl_err.0 != 0 {
        return Err(format!("SetEntriesInAclW エラー: {}", acl_err.0));
    }
    Ok(new_dacl)
}

const PROTECTED_PROCESS_DACL_RIGHTS: u32 = 0x1000 | 0x0010_0000 | 0x0001; // PROCESS_QUERY_LIMITED_INFO | SYNCHRONIZE | PROCESS_TERMINATE

#[cfg(windows)]
unsafe fn harden_current_process_dacl(proc_handle: HANDLE) -> Result<(), String> {
    // 現在ユーザー・SYSTEM・OWNER RIGHTS に最小権利（QUERY_LIMITED_INFO | SYNCHRONIZE | PROCESS_TERMINATE）を付与し、
    // WRITE_DAC / WRITE_OWNER / PROCESS_VM_READ / PROCESS_VM_WRITE / PROCESS_CREATE_THREAD / DUP_HANDLE は拒否維持
    let restricted_rights = PROTECTED_PROCESS_DACL_RIGHTS;

    let new_dacl = build_user_and_system_dacl(restricted_rights)?;

    const DACL_SEC_INFO: u32 = 0x0000_0004;
    const PROTECTED_DACL_SEC_INFO: u32 = 0x8000_0000;
    let sec_err = SetSecurityInfo(
        proc_handle,
        SE_KERNEL_OBJECT,
        windows::Win32::Security::OBJECT_SECURITY_INFORMATION(DACL_SEC_INFO | PROTECTED_DACL_SEC_INFO),
        None,
        None,
        Some(new_dacl),
        None,
    );
    if !new_dacl.is_null() {
        let _ = windows::Win32::Foundation::LocalFree(windows::Win32::Foundation::HLOCAL(
            new_dacl as *mut core::ffi::c_void,
        ));
    }
    if sec_err.0 != 0 {
        return Err(format!("SetSecurityInfo エラー: {}", sec_err.0));
    }
    Ok(())
}

/// 対象ウィンドウへ WDA_EXCLUDEFROMCAPTURE を適用（画面録画・画面共有から完全不可視化）
pub fn apply_exclude_from_capture(hwnd_raw: isize) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
            .map_err(|e| format!("SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) 失敗: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        Ok(())
    }
}

/// 対象ウィンドウの現在の OS DisplayAffinity をライブ照会し、WDA_EXCLUDEFROMCAPTURE が維持されているか検証する
pub fn is_window_capture_excluded_live(hwnd_raw: isize) -> bool {
    #[cfg(windows)]
    unsafe {
        if hwnd_raw == 0 {
            return false;
        }
        let hwnd = HWND(hwnd_raw as *mut core::ffi::c_void);
        let mut affinity: u32 = 0;
        if GetWindowDisplayAffinity(hwnd, &mut affinity).is_ok() {
            affinity == WDA_EXCLUDEFROMCAPTURE.0
        } else {
            false
        }
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SingleInstanceError {
    AlreadyRunning,
    OsError(String),
}

#[cfg(windows)]
const WM_KURONURI_ACTIVATE: u32 = WM_APP + 0x4B4E;
#[cfg(windows)]
static ACTIVATION_CALLBACK: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);
#[cfg(windows)]
static USER_SID_HASH_HEX: OnceLock<String> = OnceLock::new();
#[cfg(windows)]
static ACTIVATION_CLASS_WIDE: OnceLock<Vec<u16>> = OnceLock::new();

#[cfg(windows)]
fn current_user_sid_hash_hex() -> &'static str {
    USER_SID_HASH_HEX
        .get_or_init(|| {
            use sha2::{Digest, Sha256};
            let Ok(sid_bytes) = (unsafe { query_current_user_sid_bytes() }) else {
                return "fallback".to_string();
            };
            let mut hasher = Sha256::new();
            hasher.update(b"KuroNuri-SingleInstance-v2:");
            hasher.update(&sid_bytes);
            let digest = hasher.finalize();
            let mut hex = String::with_capacity(16);
            for &b in &digest[..8] {
                hex.push_str(&format!("{b:02x}"));
            }
            hex
        })
        .as_str()
}

#[cfg(windows)]
fn activation_window_class_wide() -> &'static [u16] {
    ACTIVATION_CLASS_WIDE
        .get_or_init(|| {
            use std::os::windows::ffi::OsStrExt;
            let name = format!("KuroNuriActivationHost_{}", current_user_sid_hash_hex());
            let mut wide: Vec<u16> = std::ffi::OsStr::new(&name).encode_wide().collect();
            wide.push(0);
            wide
        })
        .as_slice()
}

#[cfg(windows)]
unsafe extern "system" fn activation_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if msg == WM_KURONURI_ACTIVATE {
            let cb_opt = ACTIVATION_CALLBACK
                .lock()
                .ok()
                .and_then(|g| g.as_ref().cloned());
            if let Some(cb) = cb_opt {
                cb();
            }
            true
        } else {
            false
        }
    }));
    if matches!(handled, Ok(true)) {
        return LRESULT(0);
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

pub struct ActivationListenerHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    thread_id: Arc<std::sync::atomic::AtomicU32>,
    #[cfg(windows)]
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for ActivationListenerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl ActivationListenerHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let tid = self.thread_id.swap(0, Ordering::SeqCst);
            if tid != 0 {
                for _ in 0..10 {
                    let posted = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
                    if posted.is_ok() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
            if let Ok(mut slot) = self.join_handle.lock() {
                if let Some(jh) = slot.take() {
                    let _ = jh.join();
                }
            }
            if let Ok(mut cb_slot) = ACTIVATION_CALLBACK.lock() {
                *cb_slot = None;
            }
        }
    }
}

/// 2重起動インスタンスからの活性化通知を受信し、既存プロセス自身の show_main_window_protected 経由で表示させる専用メッセージウィンドウ
pub fn start_activation_listener<F>(on_activate: F) -> ActivationListenerHandle
where
    F: Fn() + Send + Sync + 'static,
{
    let stop_flag = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    let thread_id = Arc::new(std::sync::atomic::AtomicU32::new(0));

    #[cfg(windows)]
    let join_handle = {
        if let Ok(mut cb_slot) = ACTIVATION_CALLBACK.lock() {
            *cb_slot = Some(Arc::new(on_activate));
        }
        let stop = stop_flag.clone();
        let tid_slot = thread_id.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let jh = std::thread::Builder::new()
            .name("kuronuri-activate-host".to_string())
            .spawn(move || unsafe {
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE);
                tid_slot.store(GetCurrentThreadId(), Ordering::SeqCst);
                let _tid_guard = ThreadIdClearGuard(tid_slot);

                let class_pcwstr = PCWSTR(activation_window_class_wide().as_ptr());
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(activation_wnd_proc),
                    lpszClassName: class_pcwstr,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);
                let Ok(hwnd) = CreateWindowExW(
                    Default::default(),
                    class_pcwstr,
                    w!("KuroNuriActivate"),
                    Default::default(),
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    None,
                    None,
                    None,
                ) else {
                    if let Ok(mut cb_slot) = ACTIVATION_CALLBACK.lock() {
                        *cb_slot = None;
                    }
                    let _ = ready_tx.send(());
                    return;
                };
                let _ = ready_tx.send(());

                loop {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let ret = GetMessageW(&mut msg, HWND::default(), 0, 0).0;
                    if ret <= 0 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = DestroyWindow(hwnd);
            })
            .ok();
        if jh.is_some() {
            let _ = ready_rx.recv_timeout(std::time::Duration::from_millis(500));
        } else if let Ok(mut cb_slot) = ACTIVATION_CALLBACK.lock() {
            *cb_slot = None;
        }
        Mutex::new(jh)
    };

    #[cfg(not(windows))]
    let _ = on_activate;

    ActivationListenerHandle {
        stop_flag,
        #[cfg(windows)]
        thread_id,
        #[cfg(windows)]
        join_handle,
    }
}

/// 排他ファイルロック＋ユーザーSID派生DACL付きミューテックスによるシングルインスタンス排他ガード（スクワッティング耐性あり）
pub struct SingleInstanceGuard {
    _lock_file: std::fs::File,
    #[cfg(windows)]
    handle: Option<HANDLE>,
}

#[cfg(windows)]
unsafe impl Send for SingleInstanceGuard {}
#[cfg(windows)]
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if let Some(h) = self.handle.take() {
                if !h.is_invalid() {
                    let _ = CloseHandle(h);
                }
            }
        }
    }
}

#[cfg(windows)]
fn single_instance_mutex_name_wide() -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let name = format!("Local\\KuroNuri_SI_{}", current_user_sid_hash_hex());
    let mut wide: Vec<u16> = std::ffi::OsStr::new(&name).encode_wide().collect();
    wide.push(0);
    wide
}

impl SingleInstanceGuard {
    pub fn acquire() -> Result<Self, SingleInstanceError> {
        Self::acquire_in_dir(&crate::config::default_config_dir())
    }

    pub fn acquire_in_dir(dir: &std::path::Path) -> Result<Self, SingleInstanceError> {
        std::fs::create_dir_all(dir).map_err(|e| {
            SingleInstanceError::OsError(format!("起動ロックディレクトリの作成に失敗しました: {e}"))
        })?;
        let lock_path = dir.join("instance.lock");
        match std::fs::symlink_metadata(&lock_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SingleInstanceError::OsError(
                    "instance.lock がシンボリックリンクであるため起動排他を拒否しました"
                        .to_string(),
                ));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(SingleInstanceError::OsError(
                    "instance.lock パスが通常ファイルではないため起動排他を拒否しました"
                        .to_string(),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(SingleInstanceError::OsError(format!(
                    "instance.lock の状態確認に失敗しました: {e}"
                )));
            }
        }

        #[cfg(windows)]
        let lock_file = {
            use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
            use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            const FILE_FLAG_OPEN_REPARSE_POINT_FLAG: u32 = 0x0020_0000;
            let mut acquired = None;
            for attempt in 0..4 {
                match std::fs::OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT_FLAG)
                    .open(&lock_path)
                {
                    Ok(f) => match f.metadata() {
                        Ok(m) if (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 => {
                            return Err(SingleInstanceError::OsError(
                                "instance.lock がリパースポイントのため起動排他を拒否しました"
                                    .to_string(),
                            ));
                        }
                        Ok(m) if m.is_file() => {
                            acquired = Some(f);
                            break;
                        }
                        Ok(_) => {
                            return Err(SingleInstanceError::OsError(
                                "instance.lock が通常ファイルではないため起動排他を拒否しました"
                                    .to_string(),
                            ));
                        }
                        Err(e) => {
                            return Err(SingleInstanceError::OsError(format!(
                                "instance.lock のメタデータ確認に失敗しました: {e}"
                            )));
                        }
                    },
                    Err(e) if matches!(e.raw_os_error(), Some(32) | Some(33)) => {
                        if attempt < 3 {
                            std::thread::sleep(std::time::Duration::from_millis(35));
                            continue;
                        }
                        unsafe {
                            let class_pcwstr = PCWSTR(activation_window_class_wide().as_ptr());
                            for act_try in 0..20 {
                                if let Ok(existing_host) = FindWindowExW(
                                    HWND_MESSAGE,
                                    HWND::default(),
                                    class_pcwstr,
                                    PCWSTR::null(),
                                ) {
                                    if !existing_host.0.is_null() {
                                        let _ = PostMessageW(
                                            existing_host,
                                            WM_KURONURI_ACTIVATE,
                                            WPARAM(0),
                                            LPARAM(0),
                                        );
                                        break;
                                    }
                                }
                                if act_try < 19 {
                                    std::thread::sleep(std::time::Duration::from_millis(100));
                                }
                            }
                        }
                        return Err(SingleInstanceError::AlreadyRunning);
                    }
                    Err(e) => {
                        return Err(SingleInstanceError::OsError(format!(
                            "instance.lock の排他取得に失敗しました: {e}"
                        )));
                    }
                }
            }
            match acquired {
                Some(f) => f,
                None => return Err(SingleInstanceError::AlreadyRunning),
            }
        };

        #[cfg(not(windows))]
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| {
                SingleInstanceError::OsError(format!("instance.lock 作成失敗: {e}"))
            })?;

        // 排他ファイルロック取得後、防御深化としてユーザーSID派生＋DACL保護ミューテックスを生成
        // （既存ミューテックスがスクワッティングされていても instance.lock 保持により起動阻害されない）
        #[cfg(windows)]
        let handle = unsafe {
            let mutex_wide = single_instance_mutex_name_wide();
            const MUTEX_ALL_ACCESS_RIGHT: u32 = 0x001F_0001;
            let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
            let mut sd = SECURITY_DESCRIPTOR::default();
            let sa;
            let sa_opt = if let Ok(dacl) = build_user_and_system_dacl(MUTEX_ALL_ACCESS_RIGHT) {
                let p_sd = PSECURITY_DESCRIPTOR(&mut sd as *mut _ as *mut core::ffi::c_void);
                if InitializeSecurityDescriptor(p_sd, 1).is_ok()
                    && SetSecurityDescriptorDacl(p_sd, true, Some(dacl), false).is_ok()
                {
                    dacl_ptr = dacl;
                    sa = SECURITY_ATTRIBUTES {
                        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                        lpSecurityDescriptor: p_sd.0,
                        bInheritHandle: false.into(),
                    };
                    Some(&sa as *const SECURITY_ATTRIBUTES)
                } else {
                    if !dacl.is_null() {
                        let _ = windows::Win32::Foundation::LocalFree(
                            windows::Win32::Foundation::HLOCAL(dacl as *mut core::ffi::c_void),
                        );
                    }
                    None
                }
            } else {
                None
            };

            let mutex_res = CreateMutexW(sa_opt, false, PCWSTR(mutex_wide.as_ptr()));
            let create_err = GetLastError();
            if !dacl_ptr.is_null() {
                let _ = windows::Win32::Foundation::LocalFree(
                    windows::Win32::Foundation::HLOCAL(dacl_ptr as *mut core::ffi::c_void),
                );
            }
            match mutex_res {
                Ok(h) => {
                    if create_err == ERROR_ALREADY_EXISTS {
                        let _ = CloseHandle(h);
                        None
                    } else {
                        Some(h)
                    }
                }
                Err(_) => None,
            }
        };

        Ok(Self {
            _lock_file: lock_file,
            #[cfg(windows)]
            handle,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t07_part1_rejects_injected_input_and_allows_only_physical_input() {
        let guard = PhysicalInputGuard::new();

        // フック未アクティブ時に require_hooks_active=true ならフェイルクローズすること
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONUP, 0),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        guard.set_hooks_active(true);

        // 物理クリック前は確認拒否
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        // 単なるマウス移動 (WM_MOUSEMOVE) では物理クリック確認が通らないこと (C-01是正確認)
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_MOUSEMOVE, 0),
            InputValidation::IgnoredNonClickMove
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        // 物理キーボード打鍵だけでは物理クリック必須確認を通過できないこと (#17是正)
        assert_eq!(
            guard.record_keyboard_event(0),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        // 偽装入力 (LLKHF_INJECTED / LLMHF_INJECTED) は拒否されること
        assert_eq!(
            guard.record_keyboard_event(LLKHF_INJECTED_FLAG),
            InputValidation::RejectedInjected
        );
        assert_eq!(
            guard.record_keyboard_event(LLKHF_LOWER_IL_INJECTED_FLAG),
            InputValidation::RejectedInjected
        );
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONUP, LLMHF_INJECTED_FLAG),
            InputValidation::RejectedInjected
        );
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONDOWN, LLMHF_LOWER_IL_INJECTED_FLAG),
            InputValidation::RejectedInjected
        );
        assert_eq!(guard.rejected_count(), 4);
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        // 物理クリック後に偽装入力が割り込んだ場合も即時失効すること
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONUP, 0),
            InputValidation::PhysicalAllowed
        );
        assert_eq!(
            guard.record_keyboard_event(LLKHF_INJECTED_FLAG),
            InputValidation::RejectedInjected
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        // 純粋な物理クリック(WM_LBUTTONUP)後はワンタイム許可され、2回目は消費済みで拒否されること
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONUP, 0),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_ok());
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());

        // R11: 1クリック1トークン厳守（WM_LBUTTONDOWN 単体ではトークン発行されないこと）
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONDOWN, 0),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());
    }

    #[test]
    fn cpu_80_percent_cap_calculation() {
        assert_eq!(compute_80_percent_core_cap(6), 4);
        assert_eq!(compute_80_percent_core_cap(8), 6);
        assert_eq!(compute_80_percent_core_cap(1), 1);
    }

    #[test]
    fn r15_single_instance_blocks_second_acquire_and_survives_mutex_squatting() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_si_test_{}_{}",
            std::process::id(),
            nanos
        ));

        let g1 = SingleInstanceGuard::acquire_in_dir(&dir).expect("first instance succeeds");
        assert!(matches!(
            SingleInstanceGuard::acquire_in_dir(&dir),
            Err(SingleInstanceError::AlreadyRunning)
        ));
        drop(g1);

        // 先行プロセスがミューテックス名だけを先取り（スクワッティング）していても
        // instance.lock を排他取得できれば正当インスタンスが DoS されないこと
        #[cfg(windows)]
        {
            let mutex_wide = single_instance_mutex_name_wide();
            let squatter = unsafe {
                CreateMutexW(None, false, PCWSTR(mutex_wide.as_ptr())).expect("squatter mutex")
            };
            let g2 = SingleInstanceGuard::acquire_in_dir(&dir)
                .expect("legitimate instance must survive mutex squatting");
            assert!(g2.handle.is_none());
            drop(g2);
            unsafe {
                let _ = CloseHandle(squatter);
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r17_25_single_instance_returns_os_error_for_directory_and_readonly_lock() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        // 1. instance.lock がディレクトリの場合は AlreadyRunning ではなく OsError を返すこと
        let dir1 = std::env::temp_dir().join(format!(
            "kuronuri_si_r17_25_dir_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::create_dir_all(dir1.join("instance.lock"));
        assert!(
            matches!(
                SingleInstanceGuard::acquire_in_dir(&dir1),
                Err(SingleInstanceError::OsError(_))
            ),
            "directory instance.lock must return OsError"
        );
        let _ = std::fs::remove_dir_all(&dir1);

        // 2. instance.lock が読み取り専用ファイルの場合は PermissionDenied で OsError を返すこと
        let dir2 = std::env::temp_dir().join(format!(
            "kuronuri_si_r17_25_ro_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::create_dir_all(&dir2);
        let lock_file = dir2.join("instance.lock");
        std::fs::write(&lock_file, b"lock").expect("write ro lock");
        let mut perms = std::fs::metadata(&lock_file).expect("meta").permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&lock_file, perms).expect("set readonly");

        let res_ro = SingleInstanceGuard::acquire_in_dir(&dir2);

        let mut reset_perms = std::fs::metadata(&lock_file).expect("meta").permissions();
        reset_perms.set_readonly(false);
        let _ = std::fs::set_permissions(&lock_file, reset_perms);
        let _ = std::fs::remove_dir_all(&dir2);

        assert!(
            matches!(res_ro, Err(SingleInstanceError::OsError(_))),
            "readonly instance.lock must return OsError, got {:?}",
            res_ro.err()
        );
    }

    #[test]
    fn r17_34_physical_click_enforces_800ms_window_and_button_rect() {
        let rect = ClientButtonRect {
            left: 100.0,
            top: 200.0,
            right: 220.0,
            bottom: 240.0,
            device_pixel_ratio: 1.5,
        };
        // HiDPI 1.5倍時の論理範囲: x in [150..=330], y in [300..=360] (±2px許容)
        assert!(is_point_in_client_rect(240, 330, rect));
        assert!(is_point_in_client_rect(149, 299, rect));
        assert!(!is_point_in_client_rect(100, 330, rect));
        assert!(!is_point_in_client_rect(240, 400, rect));

        // 異常矩形・NaN・不正DPRは必ず拒否
        assert!(!is_point_in_client_rect(
            240,
            330,
            ClientButtonRect {
                left: 220.0,
                right: 100.0,
                ..rect
            }
        ));
        assert!(!is_point_in_client_rect(
            240,
            330,
            ClientButtonRect {
                device_pixel_ratio: f64::NAN,
                ..rect
            }
        ));

        // 経過時間が 800ms 等の期限を超過したクリックは拒否されること
        let guard = PhysicalInputGuard::new();
        guard.set_hooks_active(true);
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONUP, 0),
            InputValidation::PhysicalAllowed
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        let err = guard
            .consume_physical_confirmation(5, true)
            .expect_err("expired click outside time window must fail");
        assert!(err.contains("有効期限"), "err={err}");
    }

    #[test]
    fn r17_34_rejects_overflowing_oversized_and_out_of_bounds_button_rects() {
        // 1. f64 乗算オーバーフロー (±inf) バイパスを拒否すること
        let overflow_rect = ClientButtonRect {
            left: -1e308,
            top: -1e308,
            right: 1e308,
            bottom: 1e308,
            device_pixel_ratio: 2.0,
        };
        assert!(!is_point_in_client_rect(100, 100, overflow_rect));

        // 2. 全画面覆い巨大矩形を拒否すること
        let huge_rect = ClientButtonRect {
            left: 0.0,
            top: 0.0,
            right: 100000.0,
            bottom: 100000.0,
            device_pixel_ratio: 1.0,
        };
        assert!(!is_point_in_client_rect(100, 100, huge_rect));

        // 3. 負の始点を拒否すること
        let negative_origin = ClientButtonRect {
            left: -10.0,
            top: 10.0,
            right: 100.0,
            bottom: 50.0,
            device_pixel_ratio: 1.0,
        };
        assert!(!is_point_in_client_rect(50, 30, negative_origin));

        // 4. クライアント領域内に収まる正常なボタン矩形は許可すること
        let valid_rect = ClientButtonRect {
            left: 20.0,
            top: 40.0,
            right: 220.0,
            bottom: 80.0,
            device_pixel_ratio: 1.5,
        };
        assert!(is_point_in_client_rect_bounded(150, 90, valid_rect, 1080, 760));

        // 5. クライアント実サイズをはみ出す矩形を拒否すること
        let out_of_bounds = ClientButtonRect {
            left: 500.0,
            top: 500.0,
            right: 700.0,
            bottom: 540.0,
            device_pixel_ratio: 1.0,
        };
        assert!(!is_point_in_client_rect_bounded(550, 520, out_of_bounds, 600, 600));
    }

    #[test]
    fn r26_aud_hardening_dpi_target_hwnd_and_dacl_checks() {
        // DPR と実 DPI の整合検証
        assert!(verify_dpr_against_dpi(1.0, 96));
        assert!(verify_dpr_against_dpi(1.5, 144));
        assert!(!verify_dpr_against_dpi(16.0, 96));
        assert!(!verify_dpr_against_dpi(1.0, 0));

        // ターゲット HWND を伴う Seqlock 記録（異なるウィンドウからの偽装消費を拒否）
        let guard = PhysicalInputGuard::new();
        guard.set_hooks_active(true);
        assert_eq!(
            guard.record_mouse_event_with_targets(
                MOUSE_MSG_LBUTTONUP,
                0,
                100,
                100,
                Some(12345),
                Some(67890)
            ),
            InputValidation::PhysicalAllowed
        );
        #[cfg(windows)]
        {
            let err = guard
                .consume_physical_click_in_window(800, true, 99999)
                .expect_err("mismatched foreground/hit HWND must fail");
            assert!(
                err.contains("一致しない") || err.contains("拒否"),
                "err={err}"
            );
        }
    }

    #[test]
    fn r31_aud2_dacl_includes_terminate_and_fg_only_validation() {
        // [C-HIGH-1]: PROCESS_TERMINATE(0x0001) 許可・メモリ読取/書込/権限改変は依然禁止
        assert_ne!(PROTECTED_PROCESS_DACL_RIGHTS & 0x0001, 0);
        assert_ne!(PROTECTED_PROCESS_DACL_RIGHTS & 0x1000, 0);
        assert_ne!(PROTECTED_PROCESS_DACL_RIGHTS & 0x0010_0000, 0);
        assert_eq!(PROTECTED_PROCESS_DACL_RIGHTS & 0x0004_0000, 0); // WRITE_DAC
        assert_eq!(PROTECTED_PROCESS_DACL_RIGHTS & 0x0008_0000, 0); // WRITE_OWNER
        assert_eq!(PROTECTED_PROCESS_DACL_RIGHTS & 0x0010, 0); // PROCESS_VM_READ
        assert_eq!(PROTECTED_PROCESS_DACL_RIGHTS & 0x0020, 0); // PROCESS_VM_WRITE

        // [C-HIGH-3]: hit_hwnd=None (ll_mouse_proc 経路) でも fg_hwnd のみで検証されること
        let guard = PhysicalInputGuard::new();
        guard.set_hooks_active(true);
        assert_eq!(
            guard.record_mouse_event_with_targets(
                MOUSE_MSG_LBUTTONUP,
                0,
                100,
                100,
                Some(12345),
                None,
            ),
            InputValidation::PhysicalAllowed
        );
        #[cfg(windows)]
        {
            let err = guard
                .consume_physical_click_in_window(800, true, 99999)
                .expect_err("fg_hwnd mismatch without hit_hwnd must still fail");
            assert!(err.contains("一致しない"), "err={err}");
        }
    }

    #[test]
    fn r37_aud3_dacl_aligned_sid_and_seqlock_resilience() {
        #[cfg(windows)]
        unsafe {
            let sid = query_current_user_sid_bytes().expect("aligned TokenUser SID query");
            assert!(!sid.is_empty());
            assert!(IsValidSid(PSID(sid.as_ptr() as *mut core::ffi::c_void)).as_bool());

            let acl = build_user_and_system_dacl(PROTECTED_PROCESS_DACL_RIGHTS)
                .expect("DACL build with USER + SYSTEM + OWNER RIGHTS");
            assert!(!acl.is_null());
            let _ = windows::Win32::Foundation::LocalFree(
                windows::Win32::Foundation::HLOCAL(acl as *mut core::ffi::c_void),
            );
        }

        // Seqlock スピン上限緩和（64回）下での連続記録・消費検証
        let guard = PhysicalInputGuard::new();
        guard.set_hooks_active(true);
        assert_eq!(
            guard.record_mouse_event_with_targets(MOUSE_MSG_LBUTTONUP, 0, 50, 50, Some(10), None),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(800, true).is_ok());
        assert_eq!(
            guard.record_mouse_event_with_targets(MOUSE_MSG_LBUTTONUP, 0, 60, 60, Some(10), Some(10)),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(800, true).is_ok());
    }
}
