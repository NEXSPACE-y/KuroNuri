use crate::core::image_redactor::RawRgbaImage;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

#[cfg(windows)]
use windows::core::{PCWSTR, w};
#[cfg(windows)]
use windows::Win32::{
    Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM},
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

/// 自アプリ書き込み時の WM_CLIPBOARDUPDATE 無限ループを完全に遮断するガード
pub struct ClipboardLoopGuard {
    active_writes: AtomicUsize,
    last_self_sequence: AtomicU32,
    pending_auto_clear_seq: AtomicU32,
    write_mutex: Mutex<()>,
}

impl Default for ClipboardLoopGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardLoopGuard {
    pub fn new() -> Self {
        Self {
            active_writes: AtomicUsize::new(0),
            last_self_sequence: AtomicU32::new(0),
            pending_auto_clear_seq: AtomicU32::new(0),
            write_mutex: Mutex::new(()),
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

    pub fn clear_pending_if_still_active(&self) {
        let target_seq = self.pending_auto_clear_seq.swap(0, Ordering::SeqCst);
        if target_seq != 0 {
            #[cfg(windows)]
            unsafe {
                let _lock = self.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if GetClipboardSequenceNumber() == target_seq && open_clipboard_with_retry().is_ok()
                {
                    if GetClipboardSequenceNumber() == target_seq {
                        self.begin_self_write();
                        let _ = EmptyClipboard();
                        let seq = GetClipboardSequenceNumber();
                        let _ = CloseClipboard();
                        self.end_self_write(seq);
                    } else {
                        let _ = CloseClipboard();
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
unsafe fn open_clipboard_with_retry() -> Result<(), String> {
    for _ in 0..10 {
        if OpenClipboard(HWND::default()).is_ok() {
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
    if exclude_fmt != 0 {
        alloc_and_set_clipboard(exclude_fmt, &[0u8; 4])?;
    }
    let history_fmt = RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory"));
    if history_fmt != 0 {
        alloc_and_set_clipboard(history_fmt, &0u32.to_le_bytes())?;
    }
    let cloud_fmt = RegisterClipboardFormatW(w!("CanUploadToCloudClipboard"));
    if cloud_fmt != 0 {
        alloc_and_set_clipboard(cloud_fmt, &0u32.to_le_bytes())?;
    }
    Ok(())
}

/// UTF-16 テキストを履歴除外フラグ付きでクリップボードへ書き込む（任意で自動消去タイマー起動）
pub fn write_protected_text(
    text: &str,
    guard: &Arc<ClipboardLoopGuard>,
    auto_clear_secs: Option<u64>,
) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let _lock = guard.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
        guard.begin_self_write();
        let res: Result<u32, (Option<u32>, String)> = (|| {
            open_clipboard_with_retry().map_err(|e| (None, e))?;
            let inner = (|| -> Result<u32, String> {
                EmptyClipboard().map_err(|e| format!("EmptyClipboard 失敗: {e}"))?;
                // 平文設定より先にプライバシー除外フラグを登録（部分失敗時露出防止）
                set_clipboard_privacy_flags()?;
                let mut utf16 = Zeroizing::new(text.encode_utf16().collect::<Vec<u16>>());
                utf16.push(0);
                let bytes = std::slice::from_raw_parts(
                    utf16.as_ptr() as *const u8,
                    utf16.len() * std::mem::size_of::<u16>(),
                );
                alloc_and_set_clipboard(CF_UNICODETEXT_FMT, bytes)?;
                Ok(GetClipboardSequenceNumber())
            })();
            let rollback_seq = if inner.is_err() {
                let _ = EmptyClipboard();
                Some(GetClipboardSequenceNumber())
            } else {
                None
            };
            let _ = CloseClipboard();
            inner.map_err(|e| (rollback_seq, e))
        })();

        match res {
            Ok(seq) => {
                guard.end_self_write(seq);
                if let Some(secs) = auto_clear_secs {
                    guard.set_pending_auto_clear_seq(seq);
                    schedule_clipboard_auto_clear(guard.clone(), seq, secs);
                }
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
        let _ = (text, guard, auto_clear_secs);
        Ok(())
    }
}

/// クリーン画像（メタデータ剥離済み PNG + CF_DIB）を履歴除外フラグ付きで書き込む
pub fn write_clean_image(
    image: &RawRgbaImage,
    guard: &Arc<ClipboardLoopGuard>,
) -> Result<(), String> {
    let clean_png = Zeroizing::new(image.encode_clean_png()?);
    let clean_dib = Zeroizing::new(image.encode_clean_dib()?);

    #[cfg(windows)]
    unsafe {
        let _lock = guard.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
        guard.begin_self_write();
        let res: Result<u32, (Option<u32>, String)> = (|| {
            open_clipboard_with_retry().map_err(|e| (None, e))?;
            let inner = (|| -> Result<u32, String> {
                EmptyClipboard().map_err(|e| format!("EmptyClipboard 失敗: {e}"))?;
                set_clipboard_privacy_flags()?;
                let png_fmt = RegisterClipboardFormatW(w!("PNG"));
                if png_fmt != 0 {
                    alloc_and_set_clipboard(png_fmt, &clean_png)?;
                }
                alloc_and_set_clipboard(CF_DIB_FMT, &clean_dib)?;
                Ok(GetClipboardSequenceNumber())
            })();
            let rollback_seq = if inner.is_err() {
                let _ = EmptyClipboard();
                Some(GetClipboardSequenceNumber())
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
fn schedule_clipboard_auto_clear(guard: Arc<ClipboardLoopGuard>, expected_seq: u32, secs: u64) {
    std::thread::Builder::new()
        .name("kuronuri-clip-clear".to_string())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs(secs.max(1)));
            unsafe {
                let _lock = guard.write_mutex.lock().unwrap_or_else(|e| e.into_inner());
                if GetClipboardSequenceNumber() == expected_seq && open_clipboard_with_retry().is_ok()
                {
                    if GetClipboardSequenceNumber() == expected_seq {
                        guard.begin_self_write();
                        let _ = EmptyClipboard();
                        let seq = GetClipboardSequenceNumber();
                        let _ = CloseClipboard();
                        guard.end_self_write(seq);
                    } else {
                        let _ = CloseClipboard();
                    }
                    guard.clear_pending_seq_if_matches(expected_seq);
                }
            }
        })
        .ok();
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

/// クリップボードから生テキストを読み取る（オープン後にフォーマット確認して TOCTOU を排除）
pub fn read_clipboard_text() -> Result<Zeroizing<String>, String> {
    #[cfg(windows)]
    unsafe {
        open_clipboard_with_retry()?;
        let res = (|| -> Result<Zeroizing<String>, String> {
            if IsClipboardFormatAvailable(CF_UNICODETEXT_FMT).is_err() {
                return Err("クリップボードにテキストデータがありません".to_string());
            }
            let handle = GetClipboardData(CF_UNICODETEXT_FMT)
                .map_err(|e| format!("GetClipboardData 失敗: {e}"))?;
            let hmem = HGLOBAL(handle.0);
            let size = GlobalSize(hmem);
            if size == 0 {
                return Ok(Zeroizing::new(String::new()));
            }
            if size > MAX_CLIPBOARD_TEXT_BYTES {
                return Err(format!(
                    "クリップボードテキストがサイズ上限({MAX_CLIPBOARD_TEXT_BYTES} bytes)を超過しています: {size} bytes"
                ));
            }
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                return Err("クリップボードデータのロックに失敗しました".to_string());
            }
            let u16_len = size / 2;
            let utf16_copy = Zeroizing::new(
                std::slice::from_raw_parts(ptr as *const u16, u16_len).to_vec(),
            );
            let _ = GlobalUnlock(hmem);
            Ok(decode_utf16_zeroizing(&utf16_copy))
        })();
        let _ = CloseClipboard();
        res
    }
    #[cfg(not(windows))]
    {
        Err("Windows 環境でのみ利用可能です".to_string())
    }
}

/// クリップボードから画像（PNG 優先、無ければ CF_DIB）を読み取る
pub fn read_clipboard_image() -> Result<RawRgbaImage, String> {
    #[cfg(windows)]
    unsafe {
        open_clipboard_with_retry()?;
        let res = (|| -> Result<RawRgbaImage, String> {
            let png_fmt = RegisterClipboardFormatW(w!("PNG"));
            let has_png = png_fmt != 0 && IsClipboardFormatAvailable(png_fmt).is_ok();
            let has_dib = IsClipboardFormatAvailable(CF_DIB_FMT).is_ok();
            if !has_png && !has_dib {
                return Err("クリップボードに画像データがありません".to_string());
            }
            let (fmt, is_png) = if has_png {
                (png_fmt, true)
            } else {
                (CF_DIB_FMT, false)
            };
            let handle =
                GetClipboardData(fmt).map_err(|e| format!("GetClipboardData(画像) 失敗: {e}"))?;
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

            if is_png {
                RawRgbaImage::decode_from_encoded(&bytes)
            } else {
                RawRgbaImage::decode_from_dib(&bytes)
            }
        })();
        let _ = CloseClipboard();
        res
    }
    #[cfg(not(windows))]
    {
        Err("Windows 環境でのみ利用可能です".to_string())
    }
}

/// Snipping Tool 連携用クリップボード画像監視リスナー
pub struct ClipboardWatchHandle {
    watch_enabled: Arc<AtomicBool>,
    stop_requested: Arc<AtomicBool>,
    #[cfg(windows)]
    thread_id: Arc<AtomicU32>,
    #[cfg(windows)]
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl ClipboardWatchHandle {
    pub fn set_enabled(&self, enabled: bool) {
        self.watch_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn is_enabled(&self) -> bool {
        self.watch_enabled.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let tid = self.thread_id.load(Ordering::SeqCst);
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
    if msg == WM_CLIPBOARDUPDATE {
        let seq = GetClipboardSequenceNumber();
        // M-03是正: Mutexロックを解放した上で画像デコードとコールバック通知を実行する（デッドロック防止）
        let callback_opt = {
            if let Ok(guard_opt) = WATCH_CONTEXT.lock() {
                if let Some(ctx) = guard_opt.as_ref() {
                    if ctx.watch_enabled.load(Ordering::SeqCst)
                        && ctx.loop_guard.should_process_update(seq)
                    {
                        Some(ctx.on_external_image.clone())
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

        if let Some(callback) = callback_opt {
            if let Ok(img) = read_clipboard_image() {
                callback(img);
            }
        }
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
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let jh = std::thread::Builder::new()
            .name("kuronuri-clip-watch".to_string())
            .spawn(move || unsafe {
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE);
                let tid = GetCurrentThreadId();
                tid_slot.store(tid, Ordering::SeqCst);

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
                    let _ = ready_tx.send(());
                    return;
                };
                let _ = AddClipboardFormatListener(hwnd);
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

                let _ = RemoveClipboardFormatListener(hwnd);
                let _ = DestroyWindow(hwnd);
            })
            .ok();
        if jh.is_some() {
            let _ = ready_rx.recv_timeout(Duration::from_millis(500));
        }
        Mutex::new(jh)
    };

    ClipboardWatchHandle {
        watch_enabled,
        stop_requested,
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
}
