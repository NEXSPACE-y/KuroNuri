use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(windows)]
use windows::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    UI::Input::KeyboardAndMouse::{
        HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN,
        RegisterHotKey, UnregisterHotKey,
    },
    UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, MSG, PostThreadMessageW, TranslateMessage, WM_HOTKEY,
        WM_QUIT,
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

pub struct HotkeyHandle {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    thread_id: Arc<std::sync::atomic::AtomicU32>,
}

impl HotkeyHandle {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let tid = self.thread_id.load(Ordering::SeqCst);
            if tid != 0 {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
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
    #[cfg(windows)]
    let thread_id = Arc::new(std::sync::atomic::AtomicU32::new(0));

    let parsed_capture = parse_hotkey_spec(capture_spec).ok();
    let parsed_mask = parse_hotkey_spec(mask_spec).ok();
    let parsed_unmask = parse_hotkey_spec(unmask_spec).ok();

    #[cfg(windows)]
    {
        let stop = stop_flag.clone();
        let tid_slot = thread_id.clone();
        std::thread::Builder::new()
            .name("kuronuri-hotkeys".to_string())
            .spawn(move || unsafe {
                let tid = windows::Win32::System::Threading::GetCurrentThreadId();
                tid_slot.store(tid, Ordering::SeqCst);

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

                let mut msg = MSG::default();
                while !stop.load(Ordering::SeqCst)
                    && GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool()
                {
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
    }

    #[cfg(not(windows))]
    {
        let _ = (parsed_capture, parsed_mask, parsed_unmask, on_action);
    }

    HotkeyHandle {
        stop_flag,
        #[cfg(windows)]
        thread_id,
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
    }
}
