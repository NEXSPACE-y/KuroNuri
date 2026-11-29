use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use windows::core::w;
#[cfg(windows)]
use windows::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, RECT,
        WPARAM,
    },
    Security::{
        ACL, CreateWellKnownSid, GetTokenInformation, NO_INHERITANCE, PSID, TOKEN_QUERY,
        TOKEN_USER, TokenUser, WinLocalSystemSid,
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
    UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, FindWindowW, GA_ROOT, GetAncestor, GetForegroundWindow,
        GetMessageW, GetWindowRect, HHOOK, KBDLLHOOKSTRUCT, LLKHF_INJECTED,
        LLKHF_LOWER_IL_INJECTED, LLMHF_INJECTED, LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT,
        PM_NOREMOVE, PeekMessageW, PostThreadMessageW, SW_RESTORE, SetForegroundWindow,
        SetWindowDisplayAffinity, SetWindowsHookExW, ShowWindow, TranslateMessage,
        UnhookWindowsHookEx, WDA_EXCLUDEFROMCAPTURE, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_LBUTTONDOWN,
        WM_LBUTTONUP, WM_MOUSEMOVE, WM_QUIT,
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

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 物理入力検証ガード（物理クリック必須、LLKHF_INJECTED / LLMHF_INJECTED 検知時は即時許可失効）
pub struct PhysicalInputGuard {
    last_physical_click_ms: AtomicU64,
    last_click_x: AtomicI32,
    last_click_y: AtomicI32,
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
            last_click_x: AtomicI32::new(0),
            last_click_y: AtomicI32::new(0),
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

    /// 座標付きマウスイベント処理（WM_LBUTTONDOWN / WM_LBUTTONUP の物理クリックのみ許可）
    pub fn record_mouse_event_at(&self, msg: u32, flags: u32, x: i32, y: i32) -> InputValidation {
        if validate_mouse_input_flags(flags) == InputValidation::RejectedInjected {
            self.last_physical_click_ms.store(0, Ordering::SeqCst);
            self.rejected_injected_count.fetch_add(1, Ordering::SeqCst);
            return InputValidation::RejectedInjected;
        }
        if msg == MOUSE_MSG_LBUTTONDOWN || msg == MOUSE_MSG_LBUTTONUP {
            self.last_click_x.store(x, Ordering::SeqCst);
            self.last_click_y.store(y, Ordering::SeqCst);
            self.last_physical_click_ms
                .store(now_millis(), Ordering::SeqCst);
            self.physical_seq.fetch_add(1, Ordering::SeqCst);
            InputValidation::PhysicalAllowed
        } else {
            InputValidation::IgnoredNonClickMove
        }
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

    /// 対象ウィンドウ矩形内への直近物理クリックであることを検証してワンタイム消費する（#17是正）
    pub fn consume_physical_click_in_window(
        &self,
        max_age_ms: u64,
        require_hooks_active: bool,
        hwnd_raw: isize,
    ) -> Result<(), String> {
        self.consume_physical_inner(max_age_ms, require_hooks_active, Some(hwnd_raw))
    }

    fn consume_physical_inner(
        &self,
        max_age_ms: u64,
        require_hooks_active: bool,
        hwnd_check: Option<isize>,
    ) -> Result<(), String> {
        if require_hooks_active && !self.hooks_active.load(Ordering::SeqCst) {
            self.last_physical_click_ms.store(0, Ordering::SeqCst);
            return Err(
                "物理入力監視フックが非アクティブなため、安全側(フェイルクローズ)としてアンマスクを拒否しました"
                    .to_string(),
            );
        }
        let recorded = self.last_physical_click_ms.swap(0, Ordering::SeqCst);
        if recorded == 0 {
            return Err(
                "物理マウスクリックの直接操作が確認できないため拒否しました（移動・キー打鍵・偽装入力ブロック）"
                    .to_string(),
            );
        }
        let elapsed = now_millis().saturating_sub(recorded);
        if elapsed > max_age_ms {
            return Err("物理クリックの確認有効期限が切れました。再度クリックしてください".to_string());
        }

        if let Some(hwnd_raw) = hwnd_check {
            #[cfg(windows)]
            {
                let x = self.last_click_x.load(Ordering::SeqCst);
                let y = self.last_click_y.load(Ordering::SeqCst);
                if !is_point_in_window(hwnd_raw, x, y) {
                    return Err(
                        "KuroNuri ウィンドウ領域外のクリックであったため安全側で拒否しました"
                            .to_string(),
                    );
                }
            }
            #[cfg(not(windows))]
            let _ = hwnd_raw;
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
    if code >= 0 && lparam.0 != 0 {
        let info = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
        let _ = global_physical_guard().record_keyboard_event(info.flags.0);
    }
    CallNextHookEx(HHOOK::default(), code, wparam, lparam)
}

#[cfg(windows)]
unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && lparam.0 != 0 {
        let info = &*(lparam.0 as *const MSLLHOOKSTRUCT);
        let msg = wparam.0 as u32;
        let _ = global_physical_guard().record_mouse_event_at(msg, info.flags, info.pt.x, info.pt.y);
    }
    CallNextHookEx(HHOOK::default(), code, wparam, lparam)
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
fn is_point_in_window(hwnd_raw: isize, x: i32, y: i32) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    unsafe {
        let mut rect = RECT::default();
        if GetWindowRect(HWND(hwnd_raw as *mut core::ffi::c_void), &mut rect).is_err() {
            return false;
        }
        x >= rect.left && x <= rect.right && y >= rect.top && y <= rect.bottom
    }
}

pub struct PhysicalInputMonitorHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    thread_id: Arc<std::sync::atomic::AtomicU32>,
    #[cfg(windows)]
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl PhysicalInputMonitorHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let tid = self.thread_id.load(Ordering::SeqCst);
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
                    let kb_hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), None, 0);
                    let ms_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), None, 0);
                    let active = kb_hook.is_ok() && ms_hook.is_ok();
                    if active {
                        guard.set_hooks_active(true);
                    }
                    let _ = tx.send(active);
                    while !stop.load(Ordering::SeqCst)
                        && GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool()
                    {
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
            let mut target_mask = 0usize;
            let mut count = 0usize;
            for bit in 0..(usize::BITS as usize) {
                let candidate = 1usize << bit;
                if (sys_mask & candidate) != 0 {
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

        // 3. 未署名DLL拒否（MicrosoftSignedOnly）
        let sig_policy = MitigationPolicyFlags { flags: 1 };
        match SetProcessMitigationPolicy(
            ProcessSignaturePolicy,
            &sig_policy as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<MitigationPolicyFlags>(),
        ) {
            Ok(_) => report.signature_policy = true,
            Err(e) => report
                .notes
                .push(format!("SignaturePolicy 未適用(環境互換): {e}")),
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
unsafe fn harden_current_process_dacl(proc_handle: HANDLE) -> Result<(), String> {
    let mut token = HANDLE::default();
    OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token)
        .map_err(|e| format!("OpenProcessToken 失敗: {e}"))?;

    let mut needed = 0u32;
    let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
    if needed == 0 {
        let _ = CloseHandle(token);
        return Err("TokenUser サイズ取得失敗".to_string());
    }
    let mut buf = vec![0u8; needed as usize];
    if let Err(e) = GetTokenInformation(
        token,
        TokenUser,
        Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
        needed,
        &mut needed,
    ) {
        let _ = CloseHandle(token);
        return Err(format!("GetTokenInformation 失敗: {e}"));
    }
    let _ = CloseHandle(token);

    let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
    let user_sid: PSID = token_user.User.Sid;

    // 現在ユーザーおよび SYSTEM にのみ限定権限を付与（他プロセスからのデバッグ/メモリダンプを遮断）
    const PROCESS_QUERY_LIMITED_INFO: u32 = 0x1000;
    const SYNCHRONIZE_RIGHT: u32 = 0x0010_0000;
    const PROCESS_TERMINATE_RIGHT: u32 = 0x0001;
    let restricted_rights =
        PROCESS_QUERY_LIMITED_INFO | SYNCHRONIZE_RIGHT | PROCESS_TERMINATE_RIGHT;

    let mut sys_sid_buf = [0u8; 64];
    let mut sys_sid_len = sys_sid_buf.len() as u32;
    let has_sys_sid = CreateWellKnownSid(
        WinLocalSystemSid,
        None,
        PSID(sys_sid_buf.as_mut_ptr() as *mut core::ffi::c_void),
        &mut sys_sid_len,
    )
    .is_ok();

    let mut entries = vec![EXPLICIT_ACCESS_W {
        grfAccessPermissions: restricted_rights,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: windows::Win32::Security::Authorization::NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: windows::core::PWSTR(user_sid.0 as *mut u16),
        },
    }];
    if has_sys_sid {
        entries.push(EXPLICIT_ACCESS_W {
            grfAccessPermissions: restricted_rights,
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
        });
    }
    let _ = SET_ACCESS;

    let mut new_dacl: *mut ACL = std::ptr::null_mut();
    let acl_err = SetEntriesInAclW(Some(&entries), None, &mut new_dacl);
    if acl_err.0 != 0 {
        return Err(format!("SetEntriesInAclW エラー: {}", acl_err.0));
    }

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

/// Win32 名前付きミューテックスによるシングルインスタンス排他ガード（#27 多重起動によるVault分裂・競合防止）
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: HANDLE,
}

#[cfg(windows)]
unsafe impl Send for SingleInstanceGuard {}
#[cfg(windows)]
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        unsafe {
            if !self.handle.is_invalid() {
                let _ = CloseHandle(self.handle);
                self.handle = HANDLE::default();
            }
        }
    }
}

impl SingleInstanceGuard {
    pub fn acquire() -> Result<Self, String> {
        #[cfg(windows)]
        unsafe {
            let handle = CreateMutexW(None, false, w!("Local\\KuroNuri_SingleInstance_Mutex"))
                .map_err(|e| format!("CreateMutexW 失敗: {e}"))?;
            if GetLastError() == ERROR_ALREADY_EXISTS {
                if let Ok(existing_hwnd) = FindWindowW(None, w!("KuroNuri")) {
                    if !existing_hwnd.0.is_null() {
                        let _ = ShowWindow(existing_hwnd, SW_RESTORE);
                        let _ = SetForegroundWindow(existing_hwnd);
                    }
                }
                let _ = CloseHandle(handle);
                return Err("KuroNuri は既に起動しています".to_string());
            }
            Ok(Self { handle })
        }
        #[cfg(not(windows))]
        {
            Ok(Self {})
        }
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

        // 純粋な物理クリック後はワンタイム許可され、2回目は消費済みで拒否されること
        assert_eq!(
            guard.record_mouse_event(MOUSE_MSG_LBUTTONUP, 0),
            InputValidation::PhysicalAllowed
        );
        assert!(guard.consume_physical_confirmation(2_000, true).is_ok());
        assert!(guard.consume_physical_confirmation(2_000, true).is_err());
    }

    #[test]
    fn cpu_80_percent_cap_calculation() {
        assert_eq!(compute_80_percent_core_cap(6), 4);
        assert_eq!(compute_80_percent_core_cap(8), 6);
        assert_eq!(compute_80_percent_core_cap(1), 1);
    }
}
