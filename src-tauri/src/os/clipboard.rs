use crate::core::image_redactor::RawRgbaImage;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(windows)]
use windows::core::{PCWSTR, w};
#[cfg(windows)]
use windows::Win32::{
    Foundation::{
        ERROR_CLASS_ALREADY_EXISTS, GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM,
        LRESULT, WPARAM,
    },
    System::DataExchange::{
        AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
        GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
        RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
    },
    System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock},
    System::Threading::GetCurrentThreadId,
    UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        HWND_MESSAGE, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, RegisterClassW,
        TranslateMessage, WM_CLIPBOARDUPDATE, WM_QUIT, WNDCLASSW,
    },
};

const CF_DIB_FMT: u32 = 8;
const CF_UNICODETEXT_FMT: u32 = 13;
const MAX_CLIPBOARD_TEXT_BYTES: usize = 40 * 1024 * 1024;
const MAX_CLIPBOARD_IMAGE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Copy)]
struct PendingAutoClear {
    expected_seq: u32,
    deadline: Instant,
    generation: u64,
}

#[derive(Default)]
struct AutoClearState {
    generation: u64,
    pending: Option<PendingAutoClear>,
    shutdown: bool,
    last_error: Option<String>,
}

struct AutoClearInner {
    state: Mutex<AutoClearState>,
    cv: Condvar,
    failure_notifier: Mutex<Option<Arc<dyn Fn(String) + Send + Sync>>>,
}

/// 自アプリ書き込み時の WM_CLIPBOARDUPDATE 無限ループを完全に遮断するガード
pub struct ClipboardLoopGuard {
    active_writes: AtomicUsize,
    last_self_sequence: AtomicU32,
    pending_auto_clear_seq: AtomicU32,
    write_mutex: Mutex<()>,
    auto_clear: Arc<AutoClearInner>,
    auto_clear_worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for ClipboardLoopGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ClipboardLoopGuard {
    fn drop(&mut self) {
        self.stop_auto_clear_worker();
    }
}

impl ClipboardLoopGuard {
    pub fn new() -> Self {
        Self {
            active_writes: AtomicUsize::new(0),
            last_self_sequence: AtomicU32::new(0),
            pending_auto_clear_seq: AtomicU32::new(0),
            write_mutex: Mutex::new(()),
            auto_clear: Arc::new(AutoClearInner {
                state: Mutex::new(AutoClearState::default()),
                cv: Condvar::new(),
                failure_notifier: Mutex::new(None),
            }),
            auto_clear_worker: Mutex::new(None),
        }
    }

    pub fn set_auto_clear_failure_handler<F>(&self, handler: F)
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        if let Ok(mut slot) = self.auto_clear.failure_notifier.lock() {
            *slot = Some(Arc::new(handler));
        }
    }

    pub fn is_shutdown(&self) -> bool {
        self.auto_clear
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shutdown
    }

    pub fn stop_auto_clear_worker(&self) {
        {
            let mut st = self
                .auto_clear
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.shutdown = true;
            st.pending = None;
        }
        self.auto_clear.cv.notify_all();
        if let Ok(mut slot) = self.auto_clear_worker.lock() {
            if let Some(jh) = slot.take() {
                if jh.thread().id() != std::thread::current().id() {
                    let _ = jh.join();
                }
            }
        }
        if let Ok(mut cb_slot) = self.auto_clear.failure_notifier.lock() {
            *cb_slot = None;
        }
    }

    pub fn begin_self_write(&self) {
        self.active_writes.fetch_add(1, Ordering::SeqCst);
    }

    pub fn end_self_write(&self, post_write_sequence: u32) {
        self.last_self_sequence
            .store(post_write_sequence, Ordering::SeqCst);
        self.cancel_self_write_without_seq_update();
    }

    /// クリップボード未開錠等で変更を行わずに中断した場合、外部シーケンス番号を汚染せず書き込み中フラグのみ解除する
    pub fn cancel_self_write_without_seq_update(&self) {
        let _ = self
            .active_writes
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_sub(1))
            });
    }

    /// true: 外部アプリのコピーイベントとして処理する / false: 自アプリ由来のためスキップ
    pub fn should_process_update(&self, current_sequence: u32) -> bool {
        if self.active_writes.load(Ordering::SeqCst) > 0 {
            return false;
        }
        let self_seq = self.last_self_sequence.load(Ordering::SeqCst);
        if self_seq != 0 && current_sequence == self_seq {
            return false;
        }
        true
    }

    pub fn set_pending_auto_clear_seq(&self, seq: u32) {
        self.pending_auto_clear_seq.store(seq, Ordering::SeqCst);
    }

    pub fn clear_pending_seq_if_matches(&self, expected_seq: u32) {
        let _ = self.pending_auto_clear_seq.compare_exchange(
            expected_seq,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    /// リーフ Mutex (`auto_clear.state`) のみを取り、自動消去予約と pending_auto_clear_seq をアトミック登録する（write_mutex 保持中呼び出し安全）
    fn register_pending_auto_clear_locked(&self, expected_seq: u32, secs: u64) -> bool {
        let deadline = Instant::now() + Duration::from_secs(secs.max(1));
        {
            let mut st = self
                .auto_clear
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if st.shutdown {
                return false;
            }
            st.generation = st.generation.saturating_add(1);
            let generation = st.generation;
            st.pending = Some(PendingAutoClear {
                expected_seq,
                deadline,
                generation,
            });
            st.last_error = None;
            self.set_pending_auto_clear_seq(expected_seq);
        }
        self.auto_clear.cv.notify_all();
        true
    }

    fn ensure_auto_clear_worker_started(self: &Arc<Self>) -> Result<(), String> {
        #[cfg(windows)]
        {
            let mut slot = self
                .auto_clear_worker
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.is_shutdown() {
                return Err("終了処理中のためクリップボード自動消去ワーカーを起動できません".to_string());
            }
            if slot.is_none() {
                let inner = self.auto_clear.clone();
                let guard_weak = Arc::downgrade(self);
                match std::thread::Builder::new()
                    .name("kuronuri-clip-clear".to_string())
                    .spawn(move || run_auto_clear_worker(inner, guard_weak))
                {
                    Ok(jh) => {
                        *slot = Some(jh);
                    }
                    Err(e) => {
                        let msg = format!("クリップボード自動消去ワーカーの起動に失敗しました: {e}");
                        let mut st = self
                            .auto_clear
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        st.last_error = Some(msg.clone());
                        return Err(msg);
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = self;
            if self.is_shutdown() {
                Err("終了処理中のためクリップボード自動消去ワーカーを起動できません".to_string())
            } else {
                Ok(())
            }
        }
    }

    /// 終了時のレースを遮断するため write_mutex 保持下で新規書込を止め、残存平文をリトライ消去してからワーカーを停止する
    pub fn shutdown_and_clear_pending(&self) {
        let write_lock = self.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut st = self
                .auto_clear
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.shutdown = true;
        }
        if self.pending_auto_clear_seq.load(Ordering::SeqCst) != 0 {
            for attempt in 0..10 {
                match self.clear_pending_with(|target_seq| {
                    #[cfg(windows)]
                    {
                        unsafe { try_clear_clipboard_seq_locked(self, target_seq, &write_lock) }
                    }
                    #[cfg(not(windows))]
                    {
                        let _ = target_seq;
                        Ok(false)
                    }
                }) {
                    Ok(_) => break,
                    Err(_) if attempt < 9 => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        }
        {
            let mut st = self
                .auto_clear
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.pending = None;
        }
        drop(write_lock);
        self.stop_auto_clear_worker();
    }

    /// 単一の自動消去ワーカーへ新世代の消去予約を通知する（旧世代の予約は即キャンセル）
    pub fn schedule_auto_clear(self: &Arc<Self>, expected_seq: u32, secs: u64) {
        if self.register_pending_auto_clear_locked(expected_seq, secs) {
            let _ = self.ensure_auto_clear_worker_started();
        }
    }

    fn clear_pending_with<F>(&self, mut try_clear: F) -> Result<bool, String>
    where
        F: FnMut(u32) -> Result<bool, String>,
    {
        let target_seq = self.pending_auto_clear_seq.load(Ordering::SeqCst);
        if target_seq == 0 {
            return Ok(false);
        }
        match try_clear(target_seq) {
            Ok(cleared) => {
                self.clear_pending_seq_if_matches(target_seq);
                let mut st = self
                    .auto_clear
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if st.pending.is_some_and(|p| p.expected_seq == target_seq) {
                    st.pending = None;
                }
                st.last_error = None;
                Ok(cleared)
            }
            Err(err) => {
                let mut st = self
                    .auto_clear
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.last_error = Some(err.clone());
                Err(err)
            }
        }
    }

    pub fn clear_pending_if_still_active(&self) {
        if let Err(_recorded) = self.clear_pending_with(|target_seq| {
            #[cfg(windows)]
            {
                unsafe { try_clear_clipboard_seq(self, target_seq) }
            }
            #[cfg(not(windows))]
            {
                let _ = target_seq;
                Ok(false)
            }
        }) {
            // 失敗理由を auto_clear.state.last_error に記録し、pending_auto_clear_seq は保持する
        }
    }
}

#[cfg(windows)]
static CLIP_OWNER_CLASS_READY: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
struct ClipboardOwnerWindow(HWND);

#[cfg(windows)]
unsafe extern "system" fn clip_owner_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

#[cfg(windows)]
impl ClipboardOwnerWindow {
    unsafe fn create() -> Result<Self, String> {
        let class_name: PCWSTR = w!("KuroNuriClipOwnerWindow");
        if !CLIP_OWNER_CLASS_READY.load(Ordering::Acquire) {
            let wc = WNDCLASSW {
                lpfnWndProc: Some(clip_owner_wnd_proc),
                lpszClassName: class_name,
                ..Default::default()
            };
            let atom = RegisterClassW(&wc);
            if atom != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS {
                CLIP_OWNER_CLASS_READY.store(true, Ordering::Release);
            } else {
                return Err("クリップボード所有者ウィンドウクラス登録に失敗しました".to_string());
            }
        }
        let hwnd = CreateWindowExW(
            Default::default(),
            class_name,
            w!("KuroNuriClipOwner"),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            None,
            None,
        )
        .map_err(|e| format!("クリップボード所有者ウィンドウ生成に失敗しました: {e}"))?;
        if hwnd.0.is_null() {
            return Err("クリップボード所有者ウィンドウハンドルが空です".to_string());
        }
        Ok(Self(hwnd))
    }

    fn hwnd(&self) -> HWND {
        self.0
    }
}

#[cfg(windows)]
impl Drop for ClipboardOwnerWindow {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = DestroyWindow(self.0);
            }
            self.0 = HWND::default();
        }
    }
}

#[cfg(windows)]
unsafe fn open_clipboard_with_retry(owner: HWND) -> Result<(), String> {
    for _ in 0..10 {
        if OpenClipboard(owner).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    Err("クリップボードのオープン(OpenClipboard)に失敗しました".to_string())
}

#[cfg(windows)]
unsafe fn alloc_and_set_clipboard(format: u32, bytes: &[u8]) -> Result<(), String> {
    let alloc_len = bytes.len().max(1);
    let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, alloc_len)
        .map_err(|e| format!("GlobalAlloc 失敗: {e}"))?;
    let ptr = GlobalLock(hmem);
    if ptr.is_null() {
        let _ = GlobalFree(hmem);
        return Err("GlobalLock 失敗".to_string());
    }
    if !bytes.is_empty() {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
    } else {
        std::ptr::write_bytes(ptr as *mut u8, 0, 1);
    }
    let _ = GlobalUnlock(hmem);
    if let Err(e) = SetClipboardData(format, HANDLE(hmem.0)) {
        let wipe_ptr = GlobalLock(hmem);
        if !wipe_ptr.is_null() {
            let base = wipe_ptr as *mut u8;
            for idx in 0..alloc_len {
                std::ptr::write_volatile(base.add(idx), 0);
            }
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
            let _ = GlobalUnlock(hmem);
        }
        let _ = GlobalFree(hmem);
        return Err(format!("SetClipboardData({format}) 失敗: {e}"));
    }
    Ok(())
}

/// クリップボード履歴・クラウド同期・監視プロセス汚染を遮断する3フラグを付与
#[cfg(windows)]
unsafe fn set_clipboard_privacy_flags() -> Result<(), String> {
    let exclude_fmt = RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing"));
    if exclude_fmt == 0 {
        return Err("ExcludeClipboardContentFromMonitorProcessing フォーマット登録に失敗しました".to_string());
    }
    alloc_and_set_clipboard(exclude_fmt, &[0u8; 4])?;

    let history_fmt = RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory"));
    if history_fmt == 0 {
        return Err("CanIncludeInClipboardHistory フォーマット登録に失敗しました".to_string());
    }
    alloc_and_set_clipboard(history_fmt, &0u32.to_le_bytes())?;

    let cloud_fmt = RegisterClipboardFormatW(w!("CanUploadToCloudClipboard"));
    if cloud_fmt == 0 {
        return Err("CanUploadToCloudClipboard フォーマット登録に失敗しました".to_string());
    }
    alloc_and_set_clipboard(cloud_fmt, &0u32.to_le_bytes())?;
    Ok(())
}

fn encode_utf16_nul_exact(text: &str) -> Zeroizing<Vec<u16>> {
    let count = text.encode_utf16().count().saturating_add(1);
    let mut utf16 = Zeroizing::new(Vec::with_capacity(count));
    utf16.extend(text.encode_utf16());
    utf16.push(0);
    utf16
}

/// UTF-16 テキストを履歴除外フラグ付きでクリップボードへ書き込む（任意で自動消去タイマー起動）
pub fn write_protected_text(
    text: &str,
    guard: &Arc<ClipboardLoopGuard>,
    auto_clear_secs: Option<u64>,
) -> Result<(), String> {
    if guard.is_shutdown() {
        return Err("終了処理中のためクリップボード書き込みを拒否しました".to_string());
    }
    if auto_clear_secs.is_some() {
        guard.ensure_auto_clear_worker_started()?;
    }
    #[cfg(windows)]
    unsafe {
        let lock = guard.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_shutdown() {
            return Err("終了処理中のためクリップボード書き込みを拒否しました".to_string());
        }
        guard.begin_self_write();
        let res: Result<u32, (Option<u32>, String)> = (|| {
            let owner = ClipboardOwnerWindow::create().map_err(|e| (None, e))?;
            open_clipboard_with_retry(owner.hwnd()).map_err(|e| (None, e))?;
            let inner = (|| -> Result<u32, String> {
                EmptyClipboard().map_err(|e| format!("EmptyClipboard 失敗: {e}"))?;
                // 平文設定より先にプライバシー除外フラグを登録（部分失敗時露出防止）
                set_clipboard_privacy_flags()?;
                let utf16 = encode_utf16_nul_exact(text);
                let bytes = std::slice::from_raw_parts(
                    utf16.as_ptr() as *const u8,
                    utf16.len() * std::mem::size_of::<u16>(),
                );
                alloc_and_set_clipboard(CF_UNICODETEXT_FMT, bytes)?;
                Ok(GetClipboardSequenceNumber())
            })();
            let rollback_seq = if inner.is_err() {
                if EmptyClipboard().is_ok() {
                    Some(GetClipboardSequenceNumber())
                } else {
                    None
                }
            } else {
                None
            };
            let _ = CloseClipboard();
            inner.map_err(|e| (rollback_seq, e))
        })();

        let ret = match res {
            Ok(seq) => {
                if let Some(secs) = auto_clear_secs {
                    // write_mutex 保持中にシャットダウン確認＋自動消去予約をアトミック完了させる（平文残留レース防止）
                    if !guard.register_pending_auto_clear_locked(seq, secs) {
                        let wipe_seq = if let Ok(wipe_owner) = ClipboardOwnerWindow::create() {
                            if open_clipboard_with_retry(wipe_owner.hwnd()).is_ok() {
                                let s = if EmptyClipboard().is_ok() {
                                    Some(GetClipboardSequenceNumber())
                                } else {
                                    None
                                };
                                let _ = CloseClipboard();
                                s
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(ws) = wipe_seq {
                            guard.end_self_write(ws);
                        } else {
                            guard.end_self_write(seq);
                        }
                        Err("終了処理中のため保護クリップボード書き込みを中断・消去しました".to_string())
                    } else {
                        guard.end_self_write(seq);
                        Ok(())
                    }
                } else {
                    guard.end_self_write(seq);
                    Ok(())
                }
            }
            Err((Some(rollback_seq), e)) => {
                guard.end_self_write(rollback_seq);
                Err(e)
            }
            Err((None, e)) => {
                guard.cancel_self_write_without_seq_update();
                Err(e)
            }
        };
        drop(lock);
        ret
    }
    #[cfg(not(windows))]
    {
        let _ = (text, guard, auto_clear_secs, encode_utf16_nul_exact(""));
        Ok(())
    }
}

/// クリーン画像（メタデータ剥離済み PNG + CF_DIB）を履歴除外フラグ付きで書き込む
pub fn write_clean_image(
    image: &RawRgbaImage,
    guard: &Arc<ClipboardLoopGuard>,
) -> Result<(), String> {
    if guard.is_shutdown() {
        return Err("終了処理中のためクリップボード画像書き込みを拒否しました".to_string());
    }
    let clean_png = Zeroizing::new(image.encode_clean_png()?);
    let clean_dib = Zeroizing::new(image.encode_clean_dib()?);

    #[cfg(windows)]
    unsafe {
        let _lock = guard.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_shutdown() {
            return Err("終了処理中のためクリップボード画像書き込みを拒否しました".to_string());
        }
        guard.begin_self_write();
        let res: Result<u32, (Option<u32>, String)> = (|| {
            let owner = ClipboardOwnerWindow::create().map_err(|e| (None, e))?;
            open_clipboard_with_retry(owner.hwnd()).map_err(|e| (None, e))?;
            let inner = (|| -> Result<u32, String> {
                EmptyClipboard().map_err(|e| format!("EmptyClipboard 失敗: {e}"))?;
                set_clipboard_privacy_flags()?;
                let png_fmt = RegisterClipboardFormatW(w!("PNG"));
                if png_fmt == 0 {
                    return Err("PNG クリップボードフォーマットの登録に失敗しました".to_string());
                }
                alloc_and_set_clipboard(png_fmt, &clean_png)?;
                alloc_and_set_clipboard(CF_DIB_FMT, &clean_dib)?;
                Ok(GetClipboardSequenceNumber())
            })();
            let rollback_seq = if inner.is_err() {
                if EmptyClipboard().is_ok() {
                    Some(GetClipboardSequenceNumber())
                } else {
                    None
                }
            } else {
                None
            };
            let _ = CloseClipboard();
            inner.map_err(|e| (rollback_seq, e))
        })();

        match res {
            Ok(seq) => {
                guard.end_self_write(seq);
                Ok(())
            }
            Err((Some(rollback_seq), e)) => {
                guard.end_self_write(rollback_seq);
                Err(e)
            }
            Err((None, e)) => {
                guard.cancel_self_write_without_seq_update();
                Err(e)
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (clean_png, clean_dib, guard);
        Ok(())
    }
}

#[cfg(windows)]
unsafe fn try_clear_clipboard_seq_locked(
    guard: &ClipboardLoopGuard,
    expected_seq: u32,
    _write_lock: &std::sync::MutexGuard<'_, ()>,
) -> Result<bool, String> {
    if GetClipboardSequenceNumber() != expected_seq {
        return Ok(false);
    }
    let owner = ClipboardOwnerWindow::create()?;
    open_clipboard_with_retry(owner.hwnd())?;
    if GetClipboardSequenceNumber() == expected_seq {
        guard.begin_self_write();
        let empty_res = EmptyClipboard();
        let post_seq = GetClipboardSequenceNumber();
        let _ = CloseClipboard();
        if empty_res.is_ok() {
            guard.end_self_write(post_seq);
            Ok(true)
        } else {
            guard.cancel_self_write_without_seq_update();
            empty_res.map_err(|e| format!("クリップボード自動消去(EmptyClipboard) 失敗: {e}"))?;
            Ok(false)
        }
    } else {
        let _ = CloseClipboard();
        Ok(false)
    }
}

#[cfg(windows)]
unsafe fn try_clear_clipboard_seq(
    guard: &ClipboardLoopGuard,
    expected_seq: u32,
) -> Result<bool, String> {
    if GetClipboardSequenceNumber() != expected_seq {
        return Ok(false);
    }
    let lock = guard.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
    try_clear_clipboard_seq_locked(guard, expected_seq, &lock)
}

#[cfg(windows)]
fn run_auto_clear_worker(inner: Arc<AutoClearInner>, guard_weak: Weak<ClipboardLoopGuard>) {
    loop {
        let target = {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if st.shutdown {
                    return;
                }
                match st.pending {
                    None => {
                        st = inner.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                    Some(p) => {
                        let now = Instant::now();
                        if now >= p.deadline {
                            break p;
                        }
                        let wait_dur = p.deadline.saturating_duration_since(now);
                        let (next_st, _) = inner
                            .cv
                            .wait_timeout(st, wait_dur)
                            .unwrap_or_else(|e| e.into_inner());
                        st = next_st;
                    }
                }
            }
        };

        const MAX_CLEAR_RETRIES: usize = 20;
        for attempt in 0..MAX_CLEAR_RETRIES {
            {
                let st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.shutdown || st.generation != target.generation {
                    break;
                }
            }

            let attempt_res = {
                let Some(guard) = guard_weak.upgrade() else {
                    return;
                };
                let res = unsafe { try_clear_clipboard_seq(&guard, target.expected_seq) };
                if res.is_ok() {
                    guard.clear_pending_seq_if_matches(target.expected_seq);
                }
                res
            };

            match attempt_res {
                Ok(_) => {
                    let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.generation == target.generation {
                        st.pending = None;
                        st.last_error = None;
                    }
                    break;
                }
                Err(err) => {
                    let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    if st.shutdown || st.generation != target.generation {
                        break;
                    }
                    if attempt + 1 >= MAX_CLEAR_RETRIES {
                        st.last_error = Some(err.clone());
                        st.pending = None;
                        drop(st);
                        let cb_opt = inner
                            .failure_notifier
                            .lock()
                            .ok()
                            .and_then(|g| g.as_ref().cloned());
                        if let Some(cb) = cb_opt {
                            cb(err);
                        }
                        break;
                    }
                    let _ = inner
                        .cv
                        .wait_timeout(st, Duration::from_millis(250))
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }
}

fn decode_utf16_zeroizing(raw_u16: &[u16]) -> Zeroizing<String> {
    let nul_pos = raw_u16.iter().position(|&c| c == 0).unwrap_or(raw_u16.len());
    let used = &raw_u16[..nul_pos];
    let mut exact_utf8_len = 0usize;
    for r in std::char::decode_utf16(used.iter().copied()) {
        exact_utf8_len =
            exact_utf8_len.saturating_add(r.unwrap_or(char::REPLACEMENT_CHARACTER).len_utf8());
    }
    let mut out = Zeroizing::new(String::with_capacity(exact_utf8_len));
    for r in std::char::decode_utf16(used.iter().copied()) {
        out.push(r.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    out
}

fn validate_clipboard_text_size(size: usize) -> Result<(), String> {
    if size < 2 || size % 2 != 0 {
        return Err(format!(
            "クリップボードテキスト(UTF-16)のサイズが不正です({size} bytes)"
        ));
    }
    if size > MAX_CLIPBOARD_TEXT_BYTES {
        return Err(format!(
            "クリップボードテキストがサイズ上限({MAX_CLIPBOARD_TEXT_BYTES} bytes)を超過しています: {size} bytes"
        ));
    }
    Ok(())
}

/// クリップボードから生テキストを読み取る（オープン後にフォーマット確認して TOCTOU を排除、ロック即時解放）
pub fn read_clipboard_text() -> Result<Zeroizing<String>, String> {
    #[cfg(windows)]
    unsafe {
        let owner = ClipboardOwnerWindow::create()?;
        open_clipboard_with_retry(owner.hwnd())?;
        let raw_copy = (|| -> Result<Zeroizing<Vec<u16>>, String> {
            if IsClipboardFormatAvailable(CF_UNICODETEXT_FMT).is_err() {
                return Err("クリップボードにテキストデータがありません".to_string());
            }
            let handle = GetClipboardData(CF_UNICODETEXT_FMT)
                .map_err(|e| format!("GetClipboardData 失敗: {e}"))?;
            let hmem = HGLOBAL(handle.0);
            let size = GlobalSize(hmem);
            validate_clipboard_text_size(size)?;
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                return Err("クリップボードデータのロックに失敗しました".to_string());
            }
            let u16_len = size / 2;
            let utf16_copy = Zeroizing::new(
                std::slice::from_raw_parts(ptr as *const u16, u16_len).to_vec(),
            );
            let _ = GlobalUnlock(hmem);
            Ok(utf16_copy)
        })();
        let _ = CloseClipboard();
        let utf16_copy = raw_copy?;
        Ok(decode_utf16_zeroizing(&utf16_copy))
    }
    #[cfg(not(windows))]
    {
        Err("Windows 環境でのみ利用可能です".to_string())
    }
}

/// クリップボードから画像（PNG 優先、無ければ CF_DIB）を読み取る（バッファコピー直後にロック解放）
pub fn read_clipboard_image() -> Result<RawRgbaImage, String> {
    read_clipboard_image_inner(None)?
        .ok_or_else(|| "クリップボード画像データがありません".to_string())
}

/// 監視リスナー向け：OpenClipboard 内でも自アプリ書き込みシーケンスを再検証し、外部由来の画像のみデコードする
pub fn read_clipboard_image_if_external(
    guard: &ClipboardLoopGuard,
) -> Result<Option<RawRgbaImage>, String> {
    read_clipboard_image_inner(Some(guard))
}

fn decode_clipboard_image_bytes(
    png_bytes: Option<&[u8]>,
    dib_bytes: Option<&[u8]>,
) -> Result<RawRgbaImage, String> {
    match (png_bytes, dib_bytes) {
        (Some(png), Some(dib)) => {
            RawRgbaImage::decode_from_encoded(png).or_else(|_| RawRgbaImage::decode_from_dib(dib))
        }
        (Some(png), None) => RawRgbaImage::decode_from_encoded(png),
        (None, Some(dib)) => RawRgbaImage::decode_from_dib(dib),
        (None, None) => Err("クリップボードに画像データがありません".to_string()),
    }
}

#[cfg(windows)]
unsafe fn copy_clipboard_format_bytes(fmt: u32) -> Result<Zeroizing<Vec<u8>>, String> {
    let handle = GetClipboardData(fmt).map_err(|e| format!("GetClipboardData(画像) 失敗: {e}"))?;
    let hmem = HGLOBAL(handle.0);
    let size = GlobalSize(hmem);
    if size == 0 {
        return Err("クリップボード画像が空(0 bytes)です".to_string());
    }
    if size > MAX_CLIPBOARD_IMAGE_BYTES {
        return Err(format!(
            "クリップボード画像がサイズ上限({MAX_CLIPBOARD_IMAGE_BYTES} bytes)を超過しています: {size} bytes"
        ));
    }
    let ptr = GlobalLock(hmem);
    if ptr.is_null() {
        return Err("クリップボード画像のロックに失敗しました".to_string());
    }
    let bytes = Zeroizing::new(std::slice::from_raw_parts(ptr as *const u8, size).to_vec());
    let _ = GlobalUnlock(hmem);
    Ok(bytes)
}

type RawClipboardImageBuffers = (Option<Zeroizing<Vec<u8>>>, Option<Zeroizing<Vec<u8>>>);

fn read_clipboard_image_inner(
    guard: Option<&ClipboardLoopGuard>,
) -> Result<Option<RawRgbaImage>, String> {
    #[cfg(windows)]
    unsafe {
        let owner = ClipboardOwnerWindow::create()?;
        open_clipboard_with_retry(owner.hwnd())?;
        let raw_copy = (|| -> Result<Option<RawClipboardImageBuffers>, String> {
            if let Some(g) = guard {
                let locked_seq = GetClipboardSequenceNumber();
                if !g.should_process_update(locked_seq) {
                    return Ok(None);
                }
            }
            let png_fmt = RegisterClipboardFormatW(w!("PNG"));
            let has_png = png_fmt != 0 && IsClipboardFormatAvailable(png_fmt).is_ok();
            let has_dib = IsClipboardFormatAvailable(CF_DIB_FMT).is_ok();
            if !has_png && !has_dib {
                return Err("クリップボードに画像データがありません".to_string());
            }
            let mut png_bytes = None;
            let mut png_err = None;
            if has_png {
                match copy_clipboard_format_bytes(png_fmt) {
                    Ok(b) => png_bytes = Some(b),
                    Err(e) => png_err = Some(e),
                }
            }
            let mut dib_bytes = None;
            let mut dib_err = None;
            if has_dib {
                match copy_clipboard_format_bytes(CF_DIB_FMT) {
                    Ok(b) => dib_bytes = Some(b),
                    Err(e) => dib_err = Some(e),
                }
            }
            if png_bytes.is_none() && dib_bytes.is_none() {
                return Err(png_err
                    .or(dib_err)
                    .unwrap_or_else(|| "クリップボード画像取得に失敗しました".to_string()));
            }
            Ok(Some((png_bytes, dib_bytes)))
        })();
        let _ = CloseClipboard();
        let Some((png_bytes, dib_bytes)) = raw_copy? else {
            return Ok(None);
        };
        let img = decode_clipboard_image_bytes(
            png_bytes.as_deref().map(|v| v.as_slice()),
            dib_bytes.as_deref().map(|v| v.as_slice()),
        )?;
        Ok(Some(img))
    }
    #[cfg(not(windows))]
    {
        let _ = guard;
        Err("Windows 環境でのみ利用可能です".to_string())
    }
}

#[cfg(windows)]
struct ThreadIdClearGuard(Arc<AtomicU32>);

#[cfg(windows)]
impl Drop for ThreadIdClearGuard {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

/// Snipping Tool 連携用クリップボード画像監視リスナー
pub struct ClipboardWatchHandle {
    watch_enabled: Arc<AtomicBool>,
    stop_requested: Arc<AtomicBool>,
    listener_active: Arc<AtomicBool>,
    #[cfg(windows)]
    thread_id: Arc<AtomicU32>,
    #[cfg(windows)]
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for ClipboardWatchHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl ClipboardWatchHandle {
    pub fn set_enabled(&self, enabled: bool) {
        self.watch_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_enabled(&self) -> bool {
        self.watch_enabled.load(Ordering::SeqCst)
    }

    pub fn is_listener_active(&self) -> bool {
        self.listener_active.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let tid = self.thread_id.swap(0, Ordering::SeqCst);
            if tid != 0 {
                for _ in 0..10 {
                    let posted = unsafe { PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0)) };
                    if posted.is_ok() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            if let Ok(mut slot) = self.join_handle.lock() {
                if let Some(jh) = slot.take() {
                    let _ = jh.join();
                }
            }
            if let Ok(mut ctx_slot) = WATCH_CONTEXT.lock() {
                *ctx_slot = None;
            }
        }
    }
}

#[cfg(windows)]
struct WatchContext {
    watch_enabled: Arc<AtomicBool>,
    loop_guard: Arc<ClipboardLoopGuard>,
    on_external_image: Arc<dyn Fn(RawRgbaImage) + Send + Sync>,
}

#[cfg(windows)]
static WATCH_CONTEXT: std::sync::Mutex<Option<WatchContext>> = std::sync::Mutex::new(None);

#[cfg(windows)]
unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if msg == WM_CLIPBOARDUPDATE {
            let seq = GetClipboardSequenceNumber();
            // M-03是正: Mutexロックを解放した上で OpenClipboard 内再検証・画像デコード・コールバック通知を実行する
            let target_opt = {
                if let Ok(guard_opt) = WATCH_CONTEXT.lock() {
                    if let Some(ctx) = guard_opt.as_ref() {
                        if ctx.watch_enabled.load(Ordering::SeqCst)
                            && ctx.loop_guard.should_process_update(seq)
                        {
                            Some((ctx.loop_guard.clone(), ctx.on_external_image.clone()))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some((loop_guard, callback)) = target_opt {
                if let Ok(Some(img)) = read_clipboard_image_if_external(&loop_guard) {
                    callback(img);
                }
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

pub fn start_clipboard_watcher<F>(
    initial_enabled: bool,
    loop_guard: Arc<ClipboardLoopGuard>,
    on_external_image: F,
) -> ClipboardWatchHandle
where
    F: Fn(RawRgbaImage) + Send + Sync + 'static,
{
    let watch_enabled = Arc::new(AtomicBool::new(initial_enabled));
    let stop_requested = Arc::new(AtomicBool::new(false));
    let listener_active = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    let thread_id = Arc::new(AtomicU32::new(0));

    #[cfg(windows)]
    let join_handle = {
        if let Ok(mut slot) = WATCH_CONTEXT.lock() {
            *slot = Some(WatchContext {
                watch_enabled: watch_enabled.clone(),
                loop_guard,
                on_external_image: Arc::new(on_external_image),
            });
        }
        let tid_slot = thread_id.clone();
        let stop_flag = stop_requested.clone();
        let listener_slot = listener_active.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let jh = std::thread::Builder::new()
            .name("kuronuri-clip-watch".to_string())
            .spawn(move || unsafe {
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE);
                let tid = GetCurrentThreadId();
                tid_slot.store(tid, Ordering::SeqCst);
                let _tid_guard = ThreadIdClearGuard(tid_slot);

                let class_name: PCWSTR = w!("KuroNuriClipboardWatcher");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(clipboard_wnd_proc),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);
                let Ok(hwnd) = CreateWindowExW(
                    Default::default(),
                    class_name,
                    w!("KuroNuriClipWatch"),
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
                    if let Ok(mut ctx_slot) = WATCH_CONTEXT.lock() {
                        *ctx_slot = None;
                    }
                    let _ = ready_tx.send(());
                    return;
                };
                if AddClipboardFormatListener(hwnd).is_err() {
                    let _ = DestroyWindow(hwnd);
                    if let Ok(mut ctx_slot) = WATCH_CONTEXT.lock() {
                        *ctx_slot = None;
                    }
                    let _ = ready_tx.send(());
                    return;
                }
                listener_slot.store(true, Ordering::SeqCst);
                let _ = ready_tx.send(());

                loop {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let ret = GetMessageW(&mut msg, HWND::default(), 0, 0).0;
                    if ret <= 0 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                listener_slot.store(false, Ordering::SeqCst);
                let _ = RemoveClipboardFormatListener(hwnd);
                let _ = DestroyWindow(hwnd);
            })
            .ok();
        if jh.is_some() {
            let _ = ready_rx.recv_timeout(Duration::from_millis(500));
        } else if let Ok(mut ctx_slot) = WATCH_CONTEXT.lock() {
            *ctx_slot = None;
        }
        Mutex::new(jh)
    };

    ClipboardWatchHandle {
        watch_enabled,
        stop_requested,
        listener_active,
        #[cfg(windows)]
        thread_id,
        #[cfg(windows)]
        join_handle,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t07_part2_clipboard_loop_guard_prevents_self_write_loops() {
        let guard = ClipboardLoopGuard::new();

        // 初期状態: 外部更新は処理される
        assert!(guard.should_process_update(100));

        // 自アプリ書き込み中はすべての更新イベントを無視
        guard.begin_self_write();
        assert!(!guard.should_process_update(100));
        assert!(!guard.should_process_update(101));

        // 書き込み終了時のシーケンス番号(101)と一致する遅延WM_CLIPBOARDUPDATEは無視
        guard.end_self_write(101);
        assert!(!guard.should_process_update(101));

        // その後、外部アプリが更新してシーケンス番号が変わった場合のみ再処理
        assert!(guard.should_process_update(102));

        // R11: 多重書き込み保護（2重開始で片方だけ完了しても書き込み中状態を維持すること）
        guard.begin_self_write();
        guard.begin_self_write();
        guard.end_self_write(103);
        assert!(!guard.should_process_update(104));
        guard.end_self_write(105);
        assert!(!guard.should_process_update(105));
        assert!(guard.should_process_update(106));

        // CAS 自動消去シーケンス消去の整合
        guard.set_pending_auto_clear_seq(200);
        guard.clear_pending_seq_if_matches(199);
        guard.set_pending_auto_clear_seq(201);
        guard.clear_pending_seq_if_matches(201);

        // R13: 未変更失敗パスでの外部シーケンス番号非汚染検証
        guard.begin_self_write();
        guard.cancel_self_write_without_seq_update();
        assert!(!guard.should_process_update(105));
        assert!(guard.should_process_update(300));
    }

    #[test]
    fn r15_decode_utf16_zeroizing_handles_nul_surrogates_and_exact_capacity() {
        let mut raw: Vec<u16> = "秘密🔐abc".encode_utf16().collect();
        raw.push(0xD800); // 不正孤立サロゲート
        raw.push(b'X' as u16);
        raw.push(0); // NUL終端
        raw.extend("TAIL_SECRET".encode_utf16());

        let decoded = decode_utf16_zeroizing(&raw);
        let expected = "秘密🔐abc\u{FFFD}X";
        assert_eq!(decoded.as_str(), expected);
        assert_eq!(decoded.capacity(), expected.len());
    }

    #[test]
    fn r17_28_auto_clear_cancels_stale_generation_and_preserves_pending_on_failure() {
        let guard = Arc::new(ClipboardLoopGuard::new());

        guard.schedule_auto_clear(100, 60);
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), 100);
        {
            let st = guard.auto_clear.state.lock().expect("state lock");
            assert_eq!(st.generation, 1);
            assert_eq!(st.pending.map(|p| p.expected_seq), Some(100));
        }

        // 2回目の予約で第1世代が即キャンセルされ第2世代へ置換されること
        guard.schedule_auto_clear(200, 60);
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), 200);
        {
            let st = guard.auto_clear.state.lock().expect("state lock");
            assert_eq!(st.generation, 2);
            assert_eq!(st.pending.map(|p| (p.expected_seq, p.generation)), Some((200, 2)));
        }

        // 消去失敗時は pending_auto_clear_seq を早期破棄せず、エラーを記録すること
        assert!(guard.clear_pending_with(|_| Err("busy".to_string())).is_err());
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), 200);
        {
            let st = guard.auto_clear.state.lock().expect("state lock");
            assert!(st.last_error.as_deref() == Some("busy"));
        }

        // 再試行が成功したときのみ pending_auto_clear_seq とエラーを消去すること
        assert_eq!(
            guard.clear_pending_with(|seq| {
                assert_eq!(seq, 200);
                Ok(true)
            }),
            Ok(true)
        );
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), 0);
        {
            let st = guard.auto_clear.state.lock().expect("state lock");
            assert!(st.pending.is_none());
            assert!(st.last_error.is_none());
        }
    }

    #[test]
    fn r17_29_clipboard_text_rejects_zero_global_size() {
        assert!(validate_clipboard_text_size(0).is_err());
        assert!(validate_clipboard_text_size(MAX_CLIPBOARD_TEXT_BYTES + 1).is_err());
        assert!(validate_clipboard_text_size(2).is_ok());
    }

    #[test]
    fn r17_31_locked_sequence_recheck_blocks_self_write_toctou() {
        let guard = ClipboardLoopGuard::new();
        // OpenClipboard 前の事前チェック (seq=10) は外部更新として通過する
        assert!(guard.should_process_update(10));

        // 別の書き込みスレッドが先に自アプリ書き込み (seq=11) を完了させた場合、
        // OpenClipboard 内での再検証 (locked_seq=11) で自アプリ由来として遮断されること
        guard.begin_self_write();
        guard.end_self_write(11);
        assert!(!guard.should_process_update(11));
        assert!(guard.should_process_update(12));
    }

    #[test]
    fn r17_39_decode_clipboard_image_falls_back_from_corrupt_png_to_valid_dib() {
        let mut dib = vec![0u8; 40 + 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        // BGRA = [15, 40, 210, 255] -> RGBA = [210, 40, 15, 255]
        dib[40..44].copy_from_slice(&[15, 40, 210, 255]);

        let corrupt_png = b"\x89PNG\r\n\x1a\nCORRUPT";
        let img = decode_clipboard_image_bytes(Some(corrupt_png), Some(&dib))
            .expect("must fall back from corrupt PNG to valid CF_DIB");
        assert_eq!((img.width, img.height), (1, 1));
        assert_eq!(&*img.pixels, &[210, 40, 15, 255]);

        assert!(decode_clipboard_image_bytes(Some(corrupt_png), None).is_err());
        assert!(decode_clipboard_image_bytes(None, None).is_err());
    }

    #[test]
    fn r17_28_drop_on_worker_thread_does_not_deadlock() {
        let guard = Arc::new(ClipboardLoopGuard::new());
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

        let guard_in_worker = Arc::clone(&guard);
        let jh = std::thread::spawn(move || {
            let _ = started_rx.recv();
            drop(guard_in_worker);
            let _ = done_tx.send(());
        });

        {
            let mut slot = guard.auto_clear_worker.lock().expect("worker lock");
            *slot = Some(jh);
        }
        drop(guard);
        started_tx.send(()).expect("start worker drop");

        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ClipboardLoopGuard::drop on worker thread must not deadlock");
    }

    #[test]
    fn r26_aud_clipboard_shutdown_rejects_write_and_two_pass_utf16_exact_cap() {
        let utf16 = encode_utf16_nul_exact("A🎉B");
        assert_eq!(utf16.capacity(), utf16.len());
        assert_eq!(*utf16.last().unwrap(), 0);

        let guard = Arc::new(ClipboardLoopGuard::new());
        guard.stop_auto_clear_worker();
        assert!(guard.is_shutdown());
        let err = write_protected_text("hello", &guard, None)
            .expect_err("write after shutdown must fail closed");
        assert!(err.contains("終了処理"), "err={err}");
    }

    #[test]
    fn r31_aud2_clipboard_rejects_odd_size_and_clears_notifier_on_stop() {
        assert!(validate_clipboard_text_size(1).is_err());
        assert!(validate_clipboard_text_size(3).is_err());
        assert!(validate_clipboard_text_size(2).is_ok());

        let guard = Arc::new(ClipboardLoopGuard::new());
        guard.set_auto_clear_failure_handler(|_| {});
        assert!(guard.register_pending_auto_clear_locked(55, 10));
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), 55);

        guard.stop_auto_clear_worker();
        assert!(guard
            .auto_clear
            .failure_notifier
            .lock()
            .expect("notifier lock")
            .is_none());
        assert!(!guard.register_pending_auto_clear_locked(56, 10));
    }

    #[test]
    fn r37_aud3_shutdown_and_clear_pending_clears_state_and_blocks_worker() {
        let guard = Arc::new(ClipboardLoopGuard::new());
        assert!(guard.register_pending_auto_clear_locked(0, 10));
        guard.shutdown_and_clear_pending();
        assert!(guard.is_shutdown());
        assert!(guard
            .ensure_auto_clear_worker_started()
            .expect_err("worker start after shutdown must fail")
            .contains("終了処理"));
        assert!(guard
            .auto_clear
            .state
            .lock()
            .expect("state")
            .pending
            .is_none());
    }

    #[test]
    fn r40_diff_audit_shutdown_and_clear_pending_no_self_deadlock() {
        let guard = Arc::new(ClipboardLoopGuard::new());
        // 非ゼロシーケンス登録状態でも shutdown_and_clear_pending() が write_mutex を二重取得せず完了すること
        let cur_seq = unsafe {
            #[cfg(windows)]
            {
                GetClipboardSequenceNumber()
            }
            #[cfg(not(windows))]
            {
                0u32
            }
        };
        let non_matching_seq = cur_seq.wrapping_add(1).max(1);
        assert!(guard.register_pending_auto_clear_locked(non_matching_seq, 10));
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), non_matching_seq);

        let guard_clone = Arc::clone(&guard);
        let (tx, rx) = std::sync::mpsc::channel();
        let jh = std::thread::spawn(move || {
            guard_clone.shutdown_and_clear_pending();
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(2))
            .expect("shutdown_and_clear_pending must not self-deadlock on non-zero seq");
        jh.join().expect("shutdown thread join");
        assert!(guard.is_shutdown());
        assert_eq!(guard.pending_auto_clear_seq.load(Ordering::SeqCst), 0);
        assert!(guard
            .auto_clear
            .state
            .lock()
            .expect("state")
            .pending
            .is_none());
    }
}
