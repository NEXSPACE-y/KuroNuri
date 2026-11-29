use crate::core::image_redactor::RawRgbaImage;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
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
    UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        HWND_MESSAGE, MSG, PostMessageW, RegisterClassW, TranslateMessage, WM_CLIPBOARDUPDATE,
        WM_QUIT, WNDCLASSW,
    },
};

const CF_DIB_FMT: u32 = 8;
const CF_UNICODETEXT_FMT: u32 = 13;
const MAX_CLIPBOARD_TEXT_BYTES: usize = 40 * 1024 * 1024;
const MAX_CLIPBOARD_IMAGE_BYTES: usize = 128 * 1024 * 1024;

/// 自アプリ書き込み時の WM_CLIPBOARDUPDATE 無限ループを完全に遮断するガード
pub struct ClipboardLoopGuard {
    writing: AtomicBool,
    last_self_sequence: AtomicU32,
    pending_auto_clear_seq: AtomicU32,
}

impl Default for ClipboardLoopGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardLoopGuard {
    pub fn new() -> Self {
        Self {
            writing: AtomicBool::new(false),
            last_self_sequence: AtomicU32::new(0),
            pending_auto_clear_seq: AtomicU32::new(0),
        }
    }

    pub fn begin_self_write(&self) {
        self.writing.store(true, Ordering::SeqCst);
    }

    pub fn end_self_write(&self, post_write_sequence: u32) {
        self.last_self_sequence
            .store(post_write_sequence, Ordering::SeqCst);
        self.writing.store(false, Ordering::SeqCst);
    }

    /// true: 外部アプリのコピーイベントとして処理する / false: 自アプリ由来のためスキップ
    pub fn should_process_update(&self, current_sequence: u32) -> bool {
        if self.writing.load(Ordering::SeqCst) {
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
                if GetClipboardSequenceNumber() == target_seq && open_clipboard_with_retry().is_ok() {
                    self.begin_self_write();
                    let _ = EmptyClipboard();
                    let _ = CloseClipboard();
                    self.end_self_write(GetClipboardSequenceNumber());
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
        guard.begin_self_write();
        let res = (|| -> Result<u32, String> {
            open_clipboard_with_retry()?;
            let inner = (|| -> Result<(), String> {
                EmptyClipboard().map_err(|e| format!("EmptyClipboard 失敗: {e}"))?;
                let mut utf16 = Zeroizing::new(text.encode_utf16().collect::<Vec<u16>>());
                utf16.push(0);
                let bytes = std::slice::from_raw_parts(
                    utf16.as_ptr() as *const u8,
                    utf16.len() * std::mem::size_of::<u16>(),
                );
                alloc_and_set_clipboard(CF_UNICODETEXT_FMT, bytes)?;
                set_clipboard_privacy_flags()?;
                Ok(())
            })();
            let _ = CloseClipboard();
            inner?;
            Ok(GetClipboardSequenceNumber())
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
            Err(e) => {
                guard.end_self_write(GetClipboardSequenceNumber());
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
    let clean_png = image.encode_clean_png()?;
    let clean_dib = image.encode_clean_dib()?;

    #[cfg(windows)]
    unsafe {
        guard.begin_self_write();
        let res = (|| -> Result<u32, String> {
            open_clipboard_with_retry()?;
            let inner = (|| -> Result<(), String> {
                EmptyClipboard().map_err(|e| format!("EmptyClipboard 失敗: {e}"))?;
                let png_fmt = RegisterClipboardFormatW(w!("PNG"));
                if png_fmt != 0 {
                    alloc_and_set_clipboard(png_fmt, &clean_png)?;
                }
                alloc_and_set_clipboard(CF_DIB_FMT, &clean_dib)?;
                set_clipboard_privacy_flags()?;
                Ok(())
            })();
            let _ = CloseClipboard();
            inner?;
            Ok(GetClipboardSequenceNumber())
        })();

        match res {
            Ok(seq) => {
                guard.end_self_write(seq);
                Ok(())
            }
            Err(e) => {
                guard.end_self_write(GetClipboardSequenceNumber());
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
                if GetClipboardSequenceNumber() == expected_seq && open_clipboard_with_retry().is_ok() {
                    guard.begin_self_write();
                    let _ = EmptyClipboard();
                    let _ = CloseClipboard();
                    guard.end_self_write(GetClipboardSequenceNumber());
                    guard.clear_pending_seq_if_matches(expected_seq);
                }
            }
        })
        .ok();
}

/// クリップボードから生テキストを読み取る
pub fn read_clipboard_text() -> Result<Zeroizing<String>, String> {
    #[cfg(windows)]
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT_FMT).is_err() {
            return Err("クリップボードにテキストデータがありません".to_string());
        }
        open_clipboard_with_retry()?;
        let res = (|| -> Result<Zeroizing<String>, String> {
            let handle = GetClipboardData(CF_UNICODETEXT_FMT)
                .map_err(|e| format!("GetClipboardData 失敗: {e}"))?;
            let hmem = HGLOBAL(handle.0);
            let size = GlobalSize(hmem);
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
            let slice = std::slice::from_raw_parts(ptr as *const u16, u16_len);
            let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let text = String::from_utf16_lossy(&slice[..nul_pos]);
            let _ = GlobalUnlock(hmem);
            Ok(Zeroizing::new(text))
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
        let png_fmt = RegisterClipboardFormatW(w!("PNG"));
        let has_png = png_fmt != 0 && IsClipboardFormatAvailable(png_fmt).is_ok();
        let has_dib = IsClipboardFormatAvailable(CF_DIB_FMT).is_ok();
        if !has_png && !has_dib {
            return Err("クリップボードに画像データがありません".to_string());
        }

        open_clipboard_with_retry()?;
        let res = (|| -> Result<RawRgbaImage, String> {
            let (fmt, is_png) = if has_png {
                (png_fmt, true)
            } else {
                (CF_DIB_FMT, false)
            };
            let handle =
                GetClipboardData(fmt).map_err(|e| format!("GetClipboardData(画像) 失敗: {e}"))?;
            let hmem = HGLOBAL(handle.0);
            let size = GlobalSize(hmem);
            if size > MAX_CLIPBOARD_IMAGE_BYTES {
                return Err(format!(
                    "クリップボード画像がサイズ上限({MAX_CLIPBOARD_IMAGE_BYTES} bytes)を超過しています: {size} bytes"
                ));
            }
            let ptr = GlobalLock(hmem);
            if ptr.is_null() || size == 0 {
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
    hwnd_raw: Arc<std::sync::atomic::AtomicIsize>,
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
            let h = self.hwnd_raw.load(Ordering::SeqCst);
            if h != 0 {
                unsafe {
                    let _ = PostMessageW(
                        HWND(h as *mut core::ffi::c_void),
                        WM_QUIT,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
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
    let hwnd_raw = Arc::new(std::sync::atomic::AtomicIsize::new(0));

    #[cfg(windows)]
    {
        if let Ok(mut slot) = WATCH_CONTEXT.lock() {
            *slot = Some(WatchContext {
                watch_enabled: watch_enabled.clone(),
                loop_guard,
                on_external_image: Arc::new(on_external_image),
            });
        }
        let hwnd_slot = hwnd_raw.clone();
        let stop_flag = stop_requested.clone();
        std::thread::Builder::new()
            .name("kuronuri-clip-watch".to_string())
            .spawn(move || unsafe {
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
                    return;
                };
                hwnd_slot.store(hwnd.0 as isize, Ordering::SeqCst);
                let _ = AddClipboardFormatListener(hwnd);

                let mut msg = MSG::default();
                while !stop_flag.load(Ordering::SeqCst)
                    && GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool()
                {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = RemoveClipboardFormatListener(hwnd);
                let _ = DestroyWindow(hwnd);
            })
            .ok();
    }

    ClipboardWatchHandle {
        watch_enabled,
        stop_requested,
        #[cfg(windows)]
        hwnd_raw,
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
    }
}
