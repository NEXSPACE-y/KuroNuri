use crate::config::Language;
use tauri::menu::{CheckMenuItemBuilder, Menu, MenuItemBuilder, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime};

pub const TRAY_ID: &str = "kuronuri-tray";
pub const MENU_TOGGLE_SNIPPING: &str = "toggle_snipping_watch";
pub const MENU_NATIVE_CAPTURE: &str = "native_capture";
pub const MENU_MASK_TEXT_NOW: &str = "mask_text_now";
pub const MENU_OPEN_UNMASK: &str = "open_unmask_viewer";
pub const MENU_OPEN_SECURE_INPUT: &str = "open_secure_input";
pub const MENU_OPEN_SETTINGS: &str = "open_settings";
pub const MENU_QUIT: &str = "quit_app";

pub struct TrayLabels {
    pub snipping_watch: &'static str,
    pub native_capture: &'static str,
    pub mask_text_now: &'static str,
    pub unmask_viewer: &'static str,
    pub secure_input: &'static str,
    pub settings: &'static str,
    pub quit: &'static str,
}

pub fn labels_for_language(lang: Language) -> TrayLabels {
    match lang {
        Language::Jp => TrayLabels {
            snipping_watch: "クリップボード画像監視 (Snipping連携)",
            native_capture: "自前画面キャプチャ起動",
            mask_text_now: "クリップボードテキスト即時マスク",
            unmask_viewer: "要塞化アンマスクビューアを開く",
            secure_input: "セキュア入力欄を開く",
            settings: "設定・暗号化辞書管理",
            quit: "終了 (Vault強制ゼロクリア)",
        },
        Language::En => TrayLabels {
            snipping_watch: "Watch Clipboard Images (Snipping Tool)",
            native_capture: "Start Native Screen Capture",
            mask_text_now: "Mask Clipboard Text Now",
            unmask_viewer: "Open Fortified Unmask Viewer",
            secure_input: "Open Secure Input Box",
            settings: "Settings & Encrypted Dictionary",
            quit: "Quit (Wipe RAM Vault)",
        },
    }
}

pub fn build_tray_menu<R: Runtime>(
    app: &AppHandle<R>,
    lang: Language,
    snipping_checked: bool,
) -> tauri::Result<Menu<R>> {
    let labels = labels_for_language(lang);
    let snipping_item = CheckMenuItemBuilder::with_id(MENU_TOGGLE_SNIPPING, labels.snipping_watch)
        .checked(snipping_checked)
        .build(app)?;
    let capture_item = MenuItemBuilder::with_id(MENU_NATIVE_CAPTURE, labels.native_capture).build(app)?;
    let mask_item = MenuItemBuilder::with_id(MENU_MASK_TEXT_NOW, labels.mask_text_now).build(app)?;
    let unmask_item = MenuItemBuilder::with_id(MENU_OPEN_UNMASK, labels.unmask_viewer).build(app)?;
    let secure_item = MenuItemBuilder::with_id(MENU_OPEN_SECURE_INPUT, labels.secure_input).build(app)?;
    let settings_item = MenuItemBuilder::with_id(MENU_OPEN_SETTINGS, labels.settings).build(app)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItemBuilder::with_id(MENU_QUIT, labels.quit).build(app)?;

    Menu::with_items(
        app,
        &[
            &snipping_item,
            &sep1,
            &capture_item,
            &mask_item,
            &unmask_item,
            &secure_item,
            &settings_item,
            &sep2,
            &quit_item,
        ],
    )
}

pub fn setup_tray<R: Runtime, F>(
    app: &AppHandle<R>,
    lang: Language,
    snipping_checked: bool,
    on_menu_action: F,
) -> tauri::Result<TrayIcon<R>>
where
    F: Fn(&AppHandle<R>, &str) + Send + Sync + 'static,
{
    let menu = build_tray_menu(app, lang, snipping_checked)?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("KuroNuri")
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            on_menu_action(app_handle, event.id.as_ref());
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if let Some(win) = tray.app_handle().get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder.build(app)
}
