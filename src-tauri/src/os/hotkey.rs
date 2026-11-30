use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use windows::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    UI::Input::KeyboardAndMouse::{
        HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN,
        RegisterHotKey, UnregisterHotKey,
    },
    UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW,
        TranslateMessage, WM_HOTKEY, WM_QUIT,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotkeyAction {
    NativeCapture = 1,
    MaskClipboardText = 2,
    OpenUnmaskViewer = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedHotkey {
    pub modifiers: u32,
    pub vk: u32,
}

/// `"Ctrl+Shift+S"` 等の文字列を Win32 RegisterHotKey 用修飾キー＋仮想キーコードへ変換する
pub fn parse_hotkey_spec(spec: &str) -> Result<ParsedHotkey, String> {
    let mut mods: u32 = 0;
    let mut vk: Option<u32> = None;

    for raw_part in spec.split('+') {
        let part = raw_part.trim().to_ascii_uppercase();
        if part.is_empty() {
            continue;
        }
        match part.as_str() {
            "CTRL" | "CONTROL" => mods |= 0x0002,
            "ALT" => mods |= 0x0001,
            "SHIFT" => mods |= 0x0004,
            "WIN" | "SUPER" => mods |= 0x0008,
            key => {
                if vk.is_some() {
                    return Err(format!("ホットキー指定 '{spec}' に複数の主キーが含まれています"));
                }
                vk = Some(parse_vk(&key)?);
            }
        }
    }

    let key_code = vk.ok_or_else(|| format!("ホットキー指定 '{spec}' に主キーがありません"))?;
    let is_fn_or_prtsc = (0x70..=0x87).contains(&key_code) || key_code == 0x2C;
    if mods == 0 && !is_fn_or_prtsc {
        return Err(format!(
            "通常キー '{spec}' には Ctrl / Alt / Shift / Win のいずれかの修飾キーが必要です"
        ));
    }
    Ok(ParsedHotkey {
        modifiers: mods | 0x4000, // MOD_NOREPEAT
        vk: key_code,
    })
}

fn parse_vk(key: &str) -> Result<u32, String> {
    if key.len() == 1 {
        let ch = key.as_bytes()[0];
        if ch.is_ascii_alphanumeric() {
            return Ok(ch as u32);
        }
    }
    if let Some(rest) = key.strip_prefix('F') {
        if let Ok(n) = rest.parse::<u32>() {
            if (1..=24).contains(&n) {
                return Ok(0x70 + (n - 1));
            }
        }
    }
    match key {
        "SPACE" => Ok(0x20),
        "ENTER" | "RETURN" => Ok(0x0D),
        "ESC" | "ESCAPE" => Ok(0x1B),
        "TAB" => Ok(0x09),
        "PRINTSCREEN" | "PRTSC" => Ok(0x2C),
        _ => Err(format!("未対応のホットキー '{key}' です")),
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

pub struct HotkeyHandle {
    stop_flag: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    registered_count: Arc<AtomicUsize>,
    failed_specs: Arc<Mutex<Vec<String>>>,
    #[cfg(windows)]
    thread_id: Arc<std::sync::atomic::AtomicU32>,
    #[cfg(windows)]
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for HotkeyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl HotkeyHandle {
    pub fn registered_count(&self) -> usize {
        self.registered_count.load(Ordering::SeqCst)
    }

    pub fn is_all_registered(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
            && self.registered_count() == 3
            && self.failed_specs().is_empty()
    }

    pub fn failed_specs(&self) -> Vec<String> {
        self.failed_specs
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default()
    }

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

pub fn start_global_hotkeys<F>(
    capture_spec: &str,
    mask_spec: &str,
    unmask_spec: &str,
    on_action: F,
) -> HotkeyHandle
where
    F: Fn(HotkeyAction) + Send + Sync + 'static,
{
    let stop_flag = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let registered_count = Arc::new(AtomicUsize::new(0));
    let failed_specs = Arc::new(Mutex::new(Vec::new()));
    #[cfg(windows)]
    let thread_id = Arc::new(std::sync::atomic::AtomicU32::new(0));

    let parsed_capture = parse_hotkey_spec(capture_spec).ok();
    let parsed_mask = parse_hotkey_spec(mask_spec).ok();
    let parsed_unmask = parse_hotkey_spec(unmask_spec).ok();
    let capture_spec_owned = capture_spec.to_string();
    let mask_spec_owned = mask_spec.to_string();
    let unmask_spec_owned = unmask_spec.to_string();

    #[cfg(windows)]
    let join_handle = {
        let stop = stop_flag.clone();
        let ready_slot = ready.clone();
        let tid_slot = thread_id.clone();
        let reg_count_slot = registered_count.clone();
        let failed_slot = failed_specs.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let jh = std::thread::Builder::new()
            .name("kuronuri-hotkeys".to_string())
            .spawn(move || unsafe {
                let tid = windows::Win32::System::Threading::GetCurrentThreadId();
                // メッセージキューを事前に生成してから tid を公開し、WM_QUIT 取りこぼしを防止
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_NOREMOVE);
                tid_slot.store(tid, Ordering::SeqCst);
                let _tid_guard = ThreadIdClearGuard(tid_slot);

                let register = |id: i32, p: Option<ParsedHotkey>| -> bool {
                    if let Some(hk) = p {
                        let _ = (MOD_ALT, MOD_CONTROL, MOD_SHIFT, MOD_WIN, MOD_NOREPEAT);
                        RegisterHotKey(
                            HWND::default(),
                            id,
                            HOT_KEY_MODIFIERS(hk.modifiers),
                            hk.vk,
                        )
                        .is_ok()
                    } else {
                        false
                    }
                };

                let r1 = register(HotkeyAction::NativeCapture as i32, parsed_capture);
                let r2 = register(HotkeyAction::MaskClipboardText as i32, parsed_mask);
                let r3 = register(HotkeyAction::OpenUnmaskViewer as i32, parsed_unmask);
                let count = (r1 as usize) + (r2 as usize) + (r3 as usize);
                reg_count_slot.store(count, Ordering::SeqCst);

                let mut failed = Vec::new();
                if !r1 {
                    failed.push(capture_spec_owned);
                }
                if !r2 {
                    failed.push(mask_spec_owned);
                }
                if !r3 {
                    failed.push(unmask_spec_owned);
                }
                if let Ok(mut fslot) = failed_slot.lock() {
                    *fslot = failed;
                }
                ready_slot.store(true, Ordering::SeqCst);
                let _ = ready_tx.send(());

                loop {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let ret = GetMessageW(&mut msg, HWND::default(), 0, 0).0;
                    if ret <= 0 {
                        break;
                    }
                    if msg.message == WM_HOTKEY {
                        match msg.wParam.0 as i32 {
                            1 => on_action(HotkeyAction::NativeCapture),
                            2 => on_action(HotkeyAction::MaskClipboardText),
                            3 => on_action(HotkeyAction::OpenUnmaskViewer),
                            _ => {}
                        }
                    } else {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                if r1 {
                    let _ = UnregisterHotKey(HWND::default(), HotkeyAction::NativeCapture as i32);
                }
                if r2 {
                    let _ =
                        UnregisterHotKey(HWND::default(), HotkeyAction::MaskClipboardText as i32);
                }
                if r3 {
                    let _ =
                        UnregisterHotKey(HWND::default(), HotkeyAction::OpenUnmaskViewer as i32);
                }
            })
            .ok();
        if jh.is_some() {
            let _ = ready_rx.recv_timeout(std::time::Duration::from_millis(500));
        }
        Mutex::new(jh)
    };

    #[cfg(not(windows))]
    {
        let _ = (parsed_capture, parsed_mask, parsed_unmask, on_action);
        ready.store(true, Ordering::SeqCst);
    }

    HotkeyHandle {
        stop_flag,
        ready,
        registered_count,
        failed_specs,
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
    fn parses_standard_hotkey_strings() {
        let hk = parse_hotkey_spec("Ctrl+Shift+S").expect("parse hotkey");
        assert_eq!(hk.vk, b'S' as u32);
        assert_eq!(hk.modifiers, 0x0002 | 0x0004 | 0x4000);
        assert!(parse_hotkey_spec("Ctrl+").is_err());

        // R11: 修飾キーなしの通常キーを拒否し、ファンクション/PrintScreenのみ単独許可
        assert!(parse_hotkey_spec("A").is_err());
        assert!(parse_hotkey_spec("Space").is_err());
        assert!(parse_hotkey_spec("Enter").is_err());
        assert!(parse_hotkey_spec("F8").is_ok());
        assert!(parse_hotkey_spec("PrintScreen").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn hotkey_stop_waits_for_unregister_and_allows_immediate_reregister() {
        let h1 = start_global_hotkeys(
            "Ctrl+Alt+Shift+F19",
            "Ctrl+Alt+Shift+F20",
            "Ctrl+Alt+Shift+F21",
            |_| {},
        );
        assert!(h1.is_all_registered());
        assert_eq!(h1.registered_count(), 3);
        h1.stop();

        // stop() の完了後に同一キーで即座に再登録しても UnregisterHotKey 済みで全件成功すること
        let h2 = start_global_hotkeys(
            "Ctrl+Alt+Shift+F19",
            "Ctrl+Alt+Shift+F20",
            "Ctrl+Alt+Shift+F21",
            |_| {},
        );
        assert!(h2.is_all_registered());
        assert_eq!(h2.registered_count(), 3);
        h2.stop();
    }

    #[cfg(windows)]
    #[test]
    fn r17_36_hotkey_stop_clears_thread_id_and_allows_idempotent_stop() {
        let h = start_global_hotkeys(
            "Ctrl+Alt+Shift+F22",
            "Ctrl+Alt+Shift+F23",
            "Ctrl+Alt+Shift+F24",
            |_| {},
        );
        assert!(h.is_all_registered());
        assert_ne!(h.thread_id.load(Ordering::SeqCst), 0);
        h.stop();
        assert_eq!(h.thread_id.load(Ordering::SeqCst), 0);
        h.stop();
        assert_eq!(h.thread_id.load(Ordering::SeqCst), 0);
    }
}
