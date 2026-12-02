pub mod config;
pub mod core;
pub mod os;
pub mod storage;

use config::{AppConfig, ImageMaskMode, Language, default_config_dir};
use core::detector_ai::DetectorConfig;
use core::image_redactor::{RawRgbaImage, RedactMethod, RedactRect};
use core::ocr_detector::{OcrSuggestion, detect_ocr_suggestions};
use core::text_masker::{MaskResult, mask_text};
use core::unmask_vault::{UnmaskVault, VaultStats};
use os::capture::capture_virtual_desktop;
use os::clipboard::{
    ClipboardLoopGuard, ClipboardWatchHandle, read_clipboard_text, start_clipboard_watcher,
    write_clean_image, write_protected_text,
};
use os::hardening::{
    ActivationListenerHandle, ClientButtonRect, HardeningReport, PhysicalInputGuard,
    PhysicalInputMonitorHandle, apply_cpu_affinity_only, apply_exclude_from_capture,
    apply_process_hardening_once, global_physical_guard, is_window_capture_excluded_live,
    start_activation_listener, start_physical_input_monitor,
};
use os::hotkey::{HotkeyAction, HotkeyHandle, start_global_hotkeys};
use os::tray::{
    MENU_MASK_TEXT_NOW, MENU_NATIVE_CAPTURE, MENU_OPEN_SECURE_INPUT, MENU_OPEN_SETTINGS,
    MENU_OPEN_UNMASK, MENU_QUIT, MENU_TOGGLE_SNIPPING, TRAY_ID, build_tray_menu, setup_tray,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use storage::encrypted_dict::EncryptedDictionary;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use zeroize::Zeroizing;

pub struct ActiveImageSession {
    pub image: RawRgbaImage,
    pub source: String,
    pub generation: u64,
}

pub struct AppState {
    pub config: Mutex<AppConfig>,
    pub config_notify_mutex: Mutex<()>,
    pub config_path: PathBuf,
    pub config_corrupted: Mutex<bool>,
    pub dict: Mutex<EncryptedDictionary>,
    pub dict_path: PathBuf,
    pub dict_corrupted: Mutex<Option<String>>,
    pub startup_warnings: Mutex<Vec<String>>,
    pub vault: Mutex<UnmaskVault>,
    pub hardening_report: Mutex<HardeningReport>,
    pub active_image: Mutex<Option<ActiveImageSession>>,
    pub image_generation: std::sync::atomic::AtomicU64,
    pub capture_in_progress: std::sync::atomic::AtomicBool,
    pub window_was_hidden: std::sync::atomic::AtomicBool,
    pub loop_guard: Arc<ClipboardLoopGuard>,
    pub watch_handle: Mutex<Option<ClipboardWatchHandle>>,
    pub hotkey_handle: Mutex<Option<HotkeyHandle>>,
    pub physical_monitor_handle: Mutex<Option<PhysicalInputMonitorHandle>>,
    pub activation_handle: Mutex<Option<ActivationListenerHandle>>,
    pub physical_guard: Arc<PhysicalInputGuard>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TextMaskResponse {
    pub masked_text: String,
    pub masked_count: usize,
    pub categories: Vec<String>,
    pub copied_to_clipboard: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImagePreviewResponse {
    pub width: u32,
    pub height: u32,
    pub source: String,
    pub generation: u64,
    pub png_data_url: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CommitRedactionPayload {
    pub crop_rect: Option<RedactRect>,
    pub rects: Vec<RedactRect>,
    pub mode: ImageMaskMode,
    pub solid_rgba: Option<[u8; 4]>,
    pub block_size: Option<u32>,
    pub expected_generation: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ToggleSnippingResponse {
    pub enabled: bool,
    pub show_autosave_warning: bool,
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[n & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn detector_cfg_from(cfg: &AppConfig) -> DetectorConfig {
    DetectorConfig {
        timeout_ms: cfg.ai_timeout_ms,
        caution_threshold: cfg.ai_caution_threshold,
        max_input_bytes: cfg.max_ai_input_bytes,
    }
}

fn should_emit_window_shown_on_resize(
    is_visible: bool,
    is_minimized: bool,
    was_hidden: &std::sync::atomic::AtomicBool,
) -> bool {
    if is_minimized {
        was_hidden.store(true, std::sync::atomic::Ordering::SeqCst);
        return false;
    }
    is_visible && was_hidden.swap(false, std::sync::atomic::Ordering::SeqCst)
}

fn show_main_window_protected(app: &AppHandle, route: Option<&str>) {
    if let Some(win) = app.get_webview_window("main") {
        #[cfg(windows)]
        match win.hwnd() {
            Ok(hwnd) => {
                let res = apply_exclude_from_capture(hwnd.0 as isize);
                if let Ok(mut rep) = app.state::<AppState>().hardening_report.lock() {
                    match res {
                        Ok(()) => {
                            rep.window_capture_excluded = true;
                        }
                        Err(err) => {
                            rep.window_capture_excluded = false;
                            let note = format!("WDA_EXCLUDEFROMCAPTURE 適用失敗: {err}");
                            if !rep.notes.contains(&note) {
                                rep.notes.push(note);
                            }
                        }
                    }
                }
            }
            Err(err) => {
                if let Ok(mut rep) = app.state::<AppState>().hardening_report.lock() {
                    rep.window_capture_excluded = false;
                    let note = format!("ウィンドウHWND取得失敗(WDA未確認): {err}");
                    if !rep.notes.contains(&note) {
                        rep.notes.push(note);
                    }
                }
            }
        }
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        app.state::<AppState>()
            .window_was_hidden
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let _ = app.emit("kuronuri://window-shown", true);
        if let Some(r) = route {
            let _ = app.emit("kuronuri://navigate", r);
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct OperationAlertPayload {
    pub is_error: bool,
    pub message: String,
}

fn emit_operation_alert(
    app: &AppHandle,
    is_error: bool,
    message: String,
    bring_front_on_error: bool,
) {
    if is_error && bring_front_on_error {
        show_main_window_protected(app, None);
    }
    let _ = app.emit(
        "kuronuri://operation-alert",
        OperationAlertPayload { is_error, message },
    );
}

fn register_app_hotkeys(app_handle: &AppHandle, cfg: &AppConfig) -> HotkeyHandle {
    let handle_hk = app_handle.clone();
    start_global_hotkeys(
        &cfg.capture_hotkey,
        &cfg.text_mask_hotkey,
        &cfg.unmask_hotkey,
        move |action| {
            // AB-BA デッドロック防止のため kuronuri-hotkeys スレッド上では一切同期UI/重量処理を行わず即オフロード
            let app = handle_hk.clone();
            match action {
                HotkeyAction::NativeCapture => {
                    tauri::async_runtime::spawn(async move {
                        let app_bg = app.clone();
                        let res = tauri::async_runtime::spawn_blocking(move || {
                            capture_virtual_desktop_hiding_main(&app_bg)
                        })
                        .await;
                        match res {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => {
                                let app_alert = app.clone();
                                let _ = tauri::async_runtime::spawn_blocking(move || {
                                    emit_operation_alert(
                                        &app_alert,
                                        true,
                                        format!("画面キャプチャに失敗しました: {err}"),
                                        true,
                                    );
                                })
                                .await;
                            }
                            Err(e) => {
                                let app_alert = app.clone();
                                let _ = tauri::async_runtime::spawn_blocking(move || {
                                    emit_operation_alert(
                                        &app_alert,
                                        true,
                                        format!("画面キャプチャタスク実行に失敗しました: {e}"),
                                        true,
                                    );
                                })
                                .await;
                            }
                        }
                    });
                }
                HotkeyAction::MaskClipboardText => {
                    spawn_mask_clipboard_text(app);
                }
                HotkeyAction::OpenUnmaskViewer => {
                    tauri::async_runtime::spawn(async move {
                        let _ = tauri::async_runtime::spawn_blocking(move || {
                            bring_main_window_to_front(&app, "unmask");
                        })
                        .await;
                    });
                }
            }
        },
    )
}

struct CaptureLockGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for CaptureLockGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn ensure_dict_not_corrupted(state: &AppState) -> Result<(), String> {
    if let Some(err) = state
        .dict_corrupted
        .lock()
        .map_err(|_| "辞書状態ロック失敗".to_string())?
        .as_ref()
    {
        return Err(format!(
            "暗号化辞書が破損状態のためマスク処理を安全側で停止しました（先に初期化リセットを実行してください）: {err}"
        ));
    }
    Ok(())
}

fn prune_config_corrupt_warning(warnings: &mut Vec<String>) {
    warnings.retain(|w| !w.contains("config.toml"));
}

fn quarantine_oversized_corrupted_file(
    path: &std::path::Path,
    label: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!("{label} がシンボリックリンクのため隔離を拒否しました"));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!("{label} パスが通常ファイルではありません"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{label} のメタデータ確認に失敗しました: {e}")),
    }

    let mut opts = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        const GENERIC_READ_AND_DELETE: u32 = 0x8000_0000 | 0x0001_0000;
        opts.read(true)
            .access_mode(GENERIC_READ_AND_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    #[cfg(not(windows))]
    {
        opts.read(true);
    }
    let handle = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{label} のオープンに失敗しました: {e}")),
    };
    let meta = handle
        .metadata()
        .map_err(|e| format!("{label} の属性確認に失敗しました: {e}"))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(format!("{label} がリパースポイントのため隔離を拒否しました"));
        }
    }
    if !meta.is_file() {
        return Err(format!("{label} が通常ファイルではありません"));
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = DICT_BACKUP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(label);
    let quarantine_path = path.with_file_name(format!(
        "{file_name}.corrupt.{nanos}.{}.{seq}.oversized.bak",
        std::process::id()
    ));
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::Storage::FileSystem::{
            FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle,
        };
        let wide: Vec<u16> = quarantine_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let wide_bytes = wide
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .ok_or_else(|| "隔離パス長がオーバーフローしました".to_string())?;
        let fn_offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let total_bytes = fn_offset
            .checked_add(wide_bytes)
            .ok_or_else(|| "FILE_RENAME_INFO サイズがオーバーフローしました".to_string())?;
        let words = total_bytes.div_ceil(std::mem::size_of::<u64>()).max(1);
        let mut buf = vec![0u64; words];
        unsafe {
            let info_ptr = buf.as_mut_ptr() as *mut FILE_RENAME_INFO;
            (*info_ptr).FileNameLength = u32::try_from(wide_bytes.saturating_sub(2))
                .map_err(|_| "隔離パス長が u32 を超過しました".to_string())?;
            let dst_ptr = (buf.as_mut_ptr() as *mut u8).add(fn_offset) as *mut u16;
            std::ptr::copy_nonoverlapping(wide.as_ptr(), dst_ptr, wide.len());
            SetFileInformationByHandle(
                HANDLE(handle.as_raw_handle()),
                FileRenameInfo,
                buf.as_ptr() as *const std::ffi::c_void,
                u32::try_from(total_bytes)
                    .map_err(|_| "FILE_RENAME_INFO サイズが u32 を超過しました".to_string())?,
            )
            .map_err(|e| format!("過大破損 {label} のハンドルリネーム隔離に失敗しました: {e}"))?;
        }
        drop(handle);
    }
    #[cfg(not(windows))]
    {
        drop(handle);
        std::fs::rename(path, &quarantine_path)
            .map_err(|e| format!("過大破損 {label} のリネーム隔離に失敗しました: {e}"))?;
    }
    Ok(Some(quarantine_path))
}

fn save_config_with_corrupt_backup(state: &AppState, cfg: &AppConfig) -> Result<(), String> {
    let mut corrupted = state
        .config_corrupted
        .lock()
        .map_err(|_| "設定破損状態ロック失敗".to_string())?;
    if *corrupted {
        if let Err(err) = config::backup_corrupted_config(&state.config_path) {
            if err.contains("上限") {
                quarantine_oversized_corrupted_file(&state.config_path, "config.toml")?;
            } else {
                return Err(err);
            }
        }
    }
    cfg.save_to(&state.config_path)?;
    *corrupted = false;
    if let Ok(mut warnings) = state.startup_warnings.lock() {
        prune_config_corrupt_warning(&mut warnings);
    }
    Ok(())
}

fn spawn_mask_clipboard_text(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let app_bg = app.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            match mask_clipboard_text_internal(&app_bg) {
                Ok(masked) => {
                    emit_operation_alert(
                        &app_bg,
                        false,
                        format!(
                            "クリップボードのテキストを不可逆マスクしました（置換 {} 件）",
                            masked.masked_count
                        ),
                        false,
                    );
                }
                Err(err) => {
                    emit_operation_alert(
                        &app_bg,
                        true,
                        format!(
                            "クリップボードテキストのマスクに失敗しました（生データが残留している可能性があります）: {err}"
                        ),
                        true,
                    );
                }
            }
        })
        .await
        .map_err(|e| {
            let app_err = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = tauri::async_runtime::spawn_blocking(move || {
                    emit_operation_alert(
                        &app_err,
                        true,
                        format!("テキストマスクタスク実行に失敗しました: {e}"),
                        true,
                    );
                })
                .await;
            });
        });
    });
}

fn capture_virtual_desktop_hiding_main(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    if state
        .capture_in_progress
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return Err("画面キャプチャが既に実行中です".to_string());
    }
    let _capture_guard = CaptureLockGuard(&state.capture_in_progress);

    let was_visible = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    if was_visible {
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.hide();
            std::thread::sleep(std::time::Duration::from_millis(160));
        }
    }
    match capture_virtual_desktop() {
        Ok(captured) => {
            store_new_image_session(app, captured.image, "capture");
            Ok(())
        }
        Err(err) => {
            if was_visible {
                show_main_window_protected(app, None);
            }
            Err(err)
        }
    }
}

fn bring_main_window_to_front(app: &AppHandle, route: &str) {
    show_main_window_protected(app, Some(route));
}

fn store_new_image_session(app: &AppHandle, image: RawRgbaImage, source: &str) {
    let state = app.state::<AppState>();
    let mut slot = match state.active_image.lock() {
        Ok(guard) => guard,
        Err(_) => {
            emit_operation_alert(
                app,
                true,
                "画像セッションロックの取得に失敗したため取得画像を破棄しました".to_string(),
                true,
            );
            return;
        }
    };
    let gen = state
        .image_generation
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    *slot = Some(ActiveImageSession {
        image,
        source: source.to_string(),
        generation: gen,
    });
    drop(slot);
    bring_main_window_to_front(app, "editor");
    let _ = app.emit("kuronuri://image-session-ready", gen);
}

fn mask_clipboard_text_internal(app: &AppHandle) -> Result<TextMaskResponse, String> {
    let state = app.state::<AppState>();
    ensure_dict_not_corrupted(&state)?;
    let raw = read_clipboard_text()?;
    let cfg = state
        .config
        .lock()
        .map_err(|_| "設定ロック失敗".to_string())?
        .clone();
    let d_cfg = detector_cfg_from(&cfg);
    let result: MaskResult = {
        let dict = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;
        let mut vault = state.vault.lock().map_err(|_| "Vaultロック失敗".to_string())?;
        mask_text(&raw, &dict, &d_cfg, &mut vault).map_err(|e| e.to_string())?
    };

    write_protected_text(&result.masked_text, &state.loop_guard, None)?;
    Ok(TextMaskResponse {
        masked_text: result.masked_text,
        masked_count: result.masked_count,
        categories: result.categories,
        copied_to_clipboard: true,
    })
}

fn refresh_tray_menu(app: &AppHandle, lang: Language, snipping_enabled: bool) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, lang, snipping_enabled) {
            let _ = tray.set_menu(Some(menu));
        }
    }
}

fn cleanup_on_exit(app_handle: &AppHandle) {
    let st = app_handle.state::<AppState>();
    // 先にすべての監視スレッド・ワーカー・フックを停止完了させてから Vault・画像バッファを消去する
    let act = {
        st.activation_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    };
    if let Some(act) = act {
        act.stop();
    }
    let wh = {
        st.watch_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    };
    if let Some(wh) = wh {
        wh.stop();
    }
    let hk = {
        st.hotkey_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    };
    if let Some(hk) = hk {
        hk.stop();
    }
    let mon = {
        st.physical_monitor_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    };
    if let Some(mon) = mon {
        mon.stop();
    }
    st.loop_guard.shutdown_and_clear_pending();
    {
        let mut v = st.vault.lock().unwrap_or_else(|e| e.into_inner());
        v.clear();
    }
    {
        let mut img = st.active_image.lock().unwrap_or_else(|e| e.into_inner());
        *img = None;
    }
    {
        let mut dict = st.dict.lock().unwrap_or_else(|e| e.into_inner());
        dict.clear();
    }
}

#[tauri::command]
async fn get_config(app: AppHandle) -> Result<AppConfig, String> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<AppState>()
            .config
            .lock()
            .map(|g| g.clone())
            .map_err(|_| "設定ロック取得に失敗しました".to_string())
    })
    .await
    .map_err(|e| format!("設定取得タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn update_config(
    app: AppHandle,
    new_config: AppConfig,
) -> Result<AppConfig, String> {
    tauri::async_runtime::spawn_blocking(move || update_config_inner(&app, new_config))
        .await
        .map_err(|e| format!("設定更新タスク実行に失敗しました: {e}"))?
}

fn update_config_inner(
    app: &AppHandle,
    new_config: AppConfig,
) -> Result<AppConfig, String> {
    new_config.validate()?;
    let state = app.state::<AppState>();
    let _notify_guard = state
        .config_notify_mutex
        .lock()
        .map_err(|_| "設定通知ロック失敗".to_string())?;

    let (hotkeys_changed, vault_purged) = {
        let mut cfg = state.config.lock().map_err(|_| "設定ロック失敗".to_string())?;
        let prev_cfg = cfg.clone();
        if new_config.snipping_watch_enabled && !prev_cfg.snipping_watch_enabled {
            let listener_active = match state.watch_handle.lock() {
                Ok(g) => g.as_ref().is_some_and(|w| w.is_listener_active()),
                Err(_) => return Err("クリップボード監視ロック失敗".to_string()),
            };
            validate_snipping_watch_enable(true, listener_active)?;
        }
        let hotkeys_changed = cfg.capture_hotkey != new_config.capture_hotkey
            || cfg.text_mask_hotkey != new_config.text_mask_hotkey
            || cfg.unmask_hotkey != new_config.unmask_hotkey;

        if hotkeys_changed {
            let mut hk_slot = state
                .hotkey_handle
                .lock()
                .map_err(|_| "ホットキーロック失敗".to_string())?;
            if let Some(old_hk) = hk_slot.take() {
                old_hk.stop();
            }
            let new_hk = register_app_hotkeys(app, &new_config);
            if !new_hk.is_all_registered() {
                let failed = new_hk.failed_specs();
                new_hk.stop();
                let restored_hk = register_app_hotkeys(app, &prev_cfg);
                *hk_slot = Some(restored_hk);
                let detail = if failed.is_empty() {
                    "ホットキースレッド初期化タイムアウトまたは登録未完了".to_string()
                } else {
                    failed.join(", ")
                };
                return Err(format!(
                    "グローバルホットキー登録が他アプリ等と競合したため変更を中止しました: {detail}"
                ));
            }
            *hk_slot = Some(new_hk);
        }

        if let Err(err) = save_config_with_corrupt_backup(&state, &new_config) {
            if hotkeys_changed {
                if let Ok(mut hk_slot) = state.hotkey_handle.lock() {
                    if let Some(cur_hk) = hk_slot.take() {
                        cur_hk.stop();
                    }
                    *hk_slot = Some(register_app_hotkeys(app, &prev_cfg));
                }
            }
            return Err(err);
        }

        *cfg = new_config.clone();
        let vault_purged = if let Ok(mut vault) = state.vault.lock() {
            vault.set_ttl_secs(new_config.vault_ttl_secs)
        } else {
            false
        };
        if let Ok(watch_opt) = state.watch_handle.lock() {
            if let Some(w) = watch_opt.as_ref() {
                w.set_enabled(new_config.snipping_watch_enabled);
            }
        }
        if let Ok(mut warnings) = state.startup_warnings.lock() {
            prune_startup_warnings_on_config_update(&mut warnings, hotkeys_changed);
        }
        (hotkeys_changed, vault_purged)
    };
    let _ = hotkeys_changed;

    // state.config ロック解放後にメインスレッド待機のトレイ更新・イベント通知を行う（AB-BA デッドロック回避）
    if vault_purged {
        let _ = app.emit("kuronuri://vault-cleared", true);
    }
    refresh_tray_menu(app, new_config.language, new_config.snipping_watch_enabled);
    let _ = app.emit("kuronuri://config-updated", &new_config);

    Ok(new_config)
}

fn prune_startup_warnings_on_config_update(warnings: &mut Vec<String>, hotkeys_changed: bool) {
    warnings.retain(|w| !w.contains("config.toml") && (!hotkeys_changed || !w.contains("ホットキー")));
}

#[tauri::command]
fn get_startup_warnings(state: tauri::State<'_, AppState>) -> Result<Vec<String>, String> {
    state
        .startup_warnings
        .lock()
        .map(|w| w.clone())
        .map_err(|_| "起動時警告ロック取得に失敗しました".to_string())
}

#[tauri::command]
fn get_hardening_report(state: tauri::State<'_, AppState>) -> Result<HardeningReport, String> {
    let mut report = state
        .hardening_report
        .lock()
        .map(|r| r.clone())
        .map_err(|_| "要塞化ステータス取得失敗".to_string())?;
    report.physical_hooks_active = state.physical_guard.hooks_active();
    Ok(report)
}

#[tauri::command]
fn get_vault_stats(state: tauri::State<'_, AppState>) -> Result<VaultStatsInfo, String> {
    let mut vault = state.vault.lock().map_err(|_| "Vaultロック失敗".to_string())?;
    vault.purge_if_expired();
    let s: VaultStats = vault.stats();
    Ok(VaultStatsInfo {
        entry_count: s.entry_count,
        virtual_locked_count: s.virtual_locked_count,
        ttl_secs: s.ttl_secs,
        remaining_ttl_secs: s.remaining_ttl_secs,
        wiped_generation: s.wiped_generation,
        rejected_injected_count: state.physical_guard.rejected_count(),
    })
}

#[derive(Clone, Debug, Serialize)]
pub struct VaultStatsInfo {
    pub entry_count: usize,
    pub virtual_locked_count: usize,
    pub ttl_secs: u64,
    pub remaining_ttl_secs: u64,
    pub wiped_generation: u64,
    pub rejected_injected_count: u64,
}

#[tauri::command]
fn clear_vault_now(app: AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    {
        let mut vault = state.vault.lock().map_err(|_| "Vaultロック失敗".to_string())?;
        vault.clear();
    }
    let _ = app.emit("kuronuri://vault-cleared", true);
    Ok(())
}

#[derive(Clone, Debug, Serialize)]
pub struct DictStatusInfo {
    pub corrupted: bool,
    pub error: Option<String>,
    pub entry_count: usize,
}

#[tauri::command]
fn get_dict_status(state: tauri::State<'_, AppState>) -> Result<DictStatusInfo, String> {
    let err_opt = state
        .dict_corrupted
        .lock()
        .map_err(|_| "辞書状態ロック失敗".to_string())?
        .clone();
    let entry_count = state
        .dict
        .lock()
        .map_err(|_| "辞書ロック失敗".to_string())?
        .list_terms()
        .len();
    Ok(DictStatusInfo {
        corrupted: err_opt.is_some(),
        error: err_opt,
        entry_count,
    })
}

const MAX_CORRUPT_DICT_BACKUP_BYTES: u64 = 4 * 1024 * 1024;
static DICT_BACKUP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn backup_corrupted_dict_safely(dict_path: &std::path::Path) -> Result<Option<std::path::PathBuf>, String> {
    use std::io::Read;

    match std::fs::symlink_metadata(dict_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("dictionary.enc がシンボリックリンクのため退避を拒否しました".to_string());
        }
        Ok(meta) if !meta.is_file() => {
            return Err("dictionary.enc パスが通常ファイルではありません".to_string());
        }
        Ok(meta) if meta.len() > MAX_CORRUPT_DICT_BACKUP_BYTES => {
            return Err(format!(
                "破損 dictionary.enc がサイズ上限 ({MAX_CORRUPT_DICT_BACKUP_BYTES} バイト) を超えています"
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("dictionary.enc のメタデータ確認に失敗しました: {e}")),
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    let src = match opts.open(dict_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("破損 dictionary.enc のオープンに失敗しました: {e}")),
    };
    let meta = src
        .metadata()
        .map_err(|e| format!("破損 dictionary.enc の属性確認に失敗しました: {e}"))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err("dictionary.enc がリパースポイントのため退避を拒否しました".to_string());
        }
    }
    if !meta.is_file() {
        return Err("dictionary.enc が通常ファイルではありません".to_string());
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = DICT_BACKUP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let backup_name = format!(
        "dictionary.enc.corrupt.{}.{}.{}.bak",
        nanos,
        std::process::id(),
        seq
    );
    let backup_path = dict_path.with_file_name(backup_name);
    let mut dst = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&backup_path)
        .map_err(|e| format!("破損辞書退避ファイル作成に失敗しました: {e}"))?;

    let copied = match std::io::copy(&mut src.take(MAX_CORRUPT_DICT_BACKUP_BYTES + 1), &mut dst) {
        Ok(n) => n,
        Err(e) => {
            drop(dst);
            let _ = std::fs::remove_file(&backup_path);
            return Err(format!("破損辞書の退避コピーに失敗しました: {e}"));
        }
    };
    if copied > MAX_CORRUPT_DICT_BACKUP_BYTES {
        drop(dst);
        let _ = std::fs::remove_file(&backup_path);
        return Err(format!(
            "破損辞書の退避コピーサイズが上限 ({MAX_CORRUPT_DICT_BACKUP_BYTES} バイト) を超えました"
        ));
    }
    if let Err(e) = dst.sync_all() {
        drop(dst);
        let _ = std::fs::remove_file(&backup_path);
        return Err(format!("破損辞書バックアップの sync_all に失敗しました: {e}"));
    }
    Ok(Some(backup_path))
}

#[tauri::command]
async fn reset_corrupted_dict(app: AppHandle) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let mut corrupt_guard = state
            .dict_corrupted
            .lock()
            .map_err(|_| "辞書状態ロック失敗".to_string())?;
        if corrupt_guard.is_none() {
            return Err("暗号化辞書は破損状態ではないため初期化を拒否しました".to_string());
        }
        let mut dict_guard = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;

        if let Err(err) = backup_corrupted_dict_safely(&state.dict_path) {
            if err.contains("上限") {
                quarantine_oversized_corrupted_file(&state.dict_path, "dictionary.enc")?;
            } else {
                return Err(err);
            }
        }

        let fresh = EncryptedDictionary::new();
        fresh.save_encrypted(&state.dict_path)?;

        *dict_guard = fresh;
        *corrupt_guard = None;
        if let Ok(mut warnings) = state.startup_warnings.lock() {
            warnings.retain(|w| !w.contains("dictionary.enc"));
        }

        Ok(Vec::new())
    })
    .await
    .map_err(|e| format!("辞書初期化タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
fn list_dict_entries(state: tauri::State<'_, AppState>) -> Result<Vec<String>, String> {
    let dict = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;
    Ok(dict.list_terms())
}

#[tauri::command]
async fn add_dict_entry(
    app: AppHandle,
    term: String,
) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let term = Zeroizing::new(term);
        if let Some(err) = state
            .dict_corrupted
            .lock()
            .map_err(|_| "辞書状態ロック失敗".to_string())?
            .as_ref()
        {
            return Err(format!(
                "暗号化辞書が破損状態のため追加を拒否しました（先に初期化リセットを実行してください）: {err}"
            ));
        }
        let mut dict = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;
        let snapshot = dict.clone_protected();
        let added = dict.try_add_term(&term)?;
        if added {
            if let Err(err) = dict.save_encrypted(&state.dict_path) {
                *dict = snapshot;
                return Err(err);
            }
        }
        Ok(dict.list_terms())
    })
    .await
    .map_err(|e| format!("辞書追加タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn remove_dict_entry(
    app: AppHandle,
    term: String,
) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let term = Zeroizing::new(term);
        if let Some(err) = state
            .dict_corrupted
            .lock()
            .map_err(|_| "辞書状態ロック失敗".to_string())?
            .as_ref()
        {
            return Err(format!(
                "暗号化辞書が破損状態のため削除を拒否しました（先に初期化リセットを実行してください）: {err}"
            ));
        }
        let mut dict = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;
        let snapshot = dict.clone_protected();
        let removed = dict.remove_term(&term);
        if removed {
            if let Err(err) = dict.save_encrypted(&state.dict_path) {
                *dict = snapshot;
                return Err(err);
            }
        }
        Ok(dict.list_terms())
    })
    .await
    .map_err(|e| format!("辞書削除タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn mask_text_direct(
    app: AppHandle,
    raw_text: String,
    copy_to_clipboard: bool,
) -> Result<TextMaskResponse, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let raw_wrapped = Zeroizing::new(raw_text);
        ensure_dict_not_corrupted(&state)?;
        let cfg = state
            .config
            .lock()
            .map_err(|_| "設定ロック失敗".to_string())?
            .clone();
        let d_cfg = detector_cfg_from(&cfg);
        let result = {
            let dict = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;
            let mut vault = state.vault.lock().map_err(|_| "Vaultロック失敗".to_string())?;
            mask_text(&raw_wrapped, &dict, &d_cfg, &mut vault).map_err(|e| e.to_string())?
        };

        if copy_to_clipboard {
            write_protected_text(&result.masked_text, &state.loop_guard, None)?;
        }

        Ok(TextMaskResponse {
            masked_text: result.masked_text,
            masked_count: result.masked_count,
            categories: result.categories,
            copied_to_clipboard: copy_to_clipboard,
        })
    })
    .await
    .map_err(|e| format!("テキストマスクタスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn mask_clipboard_text_now(app: AppHandle) -> Result<TextMaskResponse, String> {
    tauri::async_runtime::spawn_blocking(move || mask_clipboard_text_internal(&app))
        .await
        .map_err(|e| format!("クリップボードマスクタスク実行に失敗しました: {e}"))?
}

fn verify_protected_unmask_request(
    app: &AppHandle,
    state: &AppState,
    one_time_confirmed: bool,
    button_rect: ClientButtonRect,
    action_label: &str,
) -> Result<(), String> {
    if !one_time_confirmed {
        return Err("ワンタイム確認が選択されていません".to_string());
    }
    let excluded = state
        .hardening_report
        .lock()
        .map_err(|_| "要塞化状態ロック取得に失敗しました".to_string())?
        .window_capture_excluded;
    if !excluded {
        return Err(format!(
            "画面盗撮防止(WDA_EXCLUDEFROMCAPTURE)が適用されていないため{action_label}を安全側で拒否しました"
        ));
    }

    let win = app
        .get_webview_window("main")
        .ok_or_else(|| format!("KuroNuri ウィンドウが取得できないため{action_label}を拒否しました"))?;
    #[cfg(windows)]
    let hwnd_raw: isize = win
        .hwnd()
        .map(|h| h.0 as isize)
        .map_err(|e| format!("ウィンドウハンドル取得失敗のため{action_label}を拒否しました: {e}"))?;
    #[cfg(not(windows))]
    let hwnd_raw: isize = 0;

    #[cfg(windows)]
    if !is_window_capture_excluded_live(hwnd_raw) {
        if let Ok(mut rep) = state.hardening_report.lock() {
            rep.window_capture_excluded = false;
        }
        return Err(format!(
            "画面盗撮防止(WDA_EXCLUDEFROMCAPTURE)が現在ウィンドウで無効なため、{action_label}を安全側で拒否しました"
        ));
    }

    #[cfg(windows)]
    if !os::hardening::is_window_foreground(hwnd_raw) {
        return Err(format!(
            "KuroNuri ウィンドウがアクティブではないため{action_label}を拒否しました"
        ));
    }
    // ウィンドウ＋対象ボタン矩形内の直近 800ms 以内物理クリック確認（移動・キー打鍵・領域外・偽装入力・矩形外クリックを拒否）
    state
        .physical_guard
        .consume_physical_click_in_window_rect(800, true, hwnd_raw, Some(button_rect))?;
    Ok(())
}

#[tauri::command]
async fn unmask_text_in_viewer(
    app: AppHandle,
    masked_text: String,
    one_time_confirmed: bool,
    button_rect: ClientButtonRect,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let st = app.state::<AppState>();
        verify_protected_unmask_request(&app, &st, one_time_confirmed, button_rect, "表示")?;
        let mut vault = st.vault.lock().map_err(|_| "Vaultロック失敗".to_string())?;
        let restored = vault.unmask_text(&masked_text)?;
        Ok(restored.as_str().to_string())
    })
    .await
    .map_err(|e| format!("アンマスク表示タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn copy_unmasked_with_auto_clear(
    app: AppHandle,
    masked_text: String,
    one_time_confirmed: bool,
    button_rect: ClientButtonRect,
) -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let st = app.state::<AppState>();
        verify_protected_unmask_request(&app, &st, one_time_confirmed, button_rect, "コピー")?;
        let auto_clear_secs = st
            .config
            .lock()
            .map_err(|_| "設定ロック失敗".to_string())?
            .clipboard_auto_clear_secs;

        let restored = {
            let mut vault = st.vault.lock().map_err(|_| "Vaultロック失敗".to_string())?;
            vault.unmask_text(&masked_text)?
        };

        write_protected_text(&restored, &st.loop_guard, Some(auto_clear_secs))?;
        Ok(auto_clear_secs)
    })
    .await
    .map_err(|e| format!("アンマスクコピータスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn start_native_capture(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || capture_virtual_desktop_hiding_main(&app))
        .await
        .map_err(|e| format!("画面キャプチャタスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn import_clipboard_image_now(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let image = os::clipboard::read_clipboard_image()?;
        store_new_image_session(&app, image, "clipboard");
        Ok(())
    })
    .await
    .map_err(|e| format!("クリップボード画像取込タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn get_active_image_preview(app: AppHandle) -> Result<Option<ImagePreviewResponse>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let snap = {
            let slot = state
                .active_image
                .lock()
                .map_err(|_| "画像セッションロック失敗".to_string())?;
            slot.as_ref().map(|session| {
                (
                    session.image.width,
                    session.image.height,
                    session.source.clone(),
                    session.generation,
                    Zeroizing::new(session.image.pixels.as_slice().to_vec()),
                )
            })
        };
        let Some((width, height, source, generation, pixels)) = snap else {
            return Ok(None);
        };
        let img = RawRgbaImage::from_rgba_zeroizing(width, height, pixels)?;
        let clean_png = Zeroizing::new(img.encode_clean_png()?);
        let b64 = Zeroizing::new(encode_base64(&clean_png));
        let mut data_url = Zeroizing::new(String::with_capacity(22 + b64.len()));
        data_url.push_str("data:image/png;base64,");
        data_url.push_str(&b64);
        Ok(Some(ImagePreviewResponse {
            width,
            height,
            source,
            generation,
            png_data_url: std::mem::take(&mut *data_url),
        }))
    })
    .await
    .map_err(|e| format!("画像プレビュー生成タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn run_local_ocr_suggestions(
    app: AppHandle,
    crop_rect: Option<RedactRect>,
    expected_generation: u64,
) -> Result<Vec<OcrSuggestion>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        ensure_dict_not_corrupted(&state)?;
        let cfg = state
            .config
            .lock()
            .map_err(|_| "設定ロック失敗".to_string())?
            .clone();
        let d_cfg = detector_cfg_from(&cfg);
        let dict_snap = {
            let dict = state.dict.lock().map_err(|_| "辞書ロック失敗".to_string())?;
            dict.clone_protected()
        };
        let (session_gen, target_image) = {
            let slot = state
                .active_image
                .lock()
                .map_err(|_| "画像セッションロック失敗".to_string())?;
            let Some(session) = slot.as_ref() else {
                return Err("編集中の画像セッションがありません".to_string());
            };
            if session.generation != expected_generation {
                return Err(format!(
                    "画像セッションの世代が不一致のため OCR を中止しました (expected={expected_generation}, current={})",
                    session.generation
                ));
            }
            let img = if let Some(crop) = crop_rect {
                session.image.crop(crop)?
            } else {
                RawRgbaImage::from_rgba_zeroizing(
                    session.image.width,
                    session.image.height,
                    Zeroizing::new(session.image.pixels.as_slice().to_vec()),
                )?
            };
            (session.generation, img)
        };

        let suggestions = detect_ocr_suggestions(&target_image, &dict_snap, &d_cfg)?;

        // OCR 完了後にセッション世代が維持されているか再確認（別画像への誤重畳防止）
        let current_gen = state
            .active_image
            .lock()
            .map_err(|_| "画像セッションロック失敗".to_string())?
            .as_ref()
            .map(|s| s.generation);
        if current_gen != Some(session_gen) {
            return Err("OCR 実行中に画像セッションが変更または破棄されたため結果を破棄しました".to_string());
        }
        Ok(suggestions)
    })
    .await
    .map_err(|e| format!("ローカル OCR タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
async fn commit_image_redaction(
    app: AppHandle,
    payload: CommitRedactionPayload,
) -> Result<(), String> {
    if let Some(bs) = payload.block_size {
        if !(4..=128).contains(&bs) {
            return Err(format!(
                "モザイクブロックサイズ({bs})が許容範囲(4〜128)外です"
            ));
        }
    }

    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let cfg = state
            .config
            .lock()
            .map_err(|_| "設定ロック失敗".to_string())?
            .clone();

        let mut target_img = {
            let slot = state
                .active_image
                .lock()
                .map_err(|_| "画像セッションロック失敗".to_string())?;
            let Some(session) = slot.as_ref() else {
                return Err("編集中の画像セッションがありません".to_string());
            };
            if session.generation != payload.expected_generation {
                return Err(format!(
                    "対象画像の世代が更新されているため確定を拒否しました (expected={}, current={})",
                    payload.expected_generation, session.generation
                ));
            }
            if let Some(crop) = payload.crop_rect {
                session.image.crop(crop)?
            } else {
                RawRgbaImage::from_rgba_zeroizing(
                    session.image.width,
                    session.image.height,
                    Zeroizing::new(session.image.pixels.as_slice().to_vec()),
                )?
            }
        };

        let method = match payload.mode {
            ImageMaskMode::Solid => {
                let rgba = payload.solid_rgba.unwrap_or(cfg.solid_fill_rgba);
                if rgba[3] != 255 {
                    return Err(
                        "塗りつぶし色のアルファ値は 255（完全不透明）である必要があります".to_string(),
                    );
                }
                RedactMethod::SolidFill { rgba }
            }
            ImageMaskMode::DummyMosaic => RedactMethod::DestructiveDummyMosaic {
                block_size: payload.block_size.unwrap_or(cfg.dummy_mosaic_block_size),
                seed: None,
            },
        };

        target_img.apply_redactions(&payload.rects, method)?;

        // クリップボード書き込み前にセッション世代を再検証し、処理中の破棄/新規キャプチャによる旧画像コピーを遮断する
        let mut slot = state
            .active_image
            .lock()
            .map_err(|_| "画像セッションロック失敗".to_string())?;
        let current_gen = slot.as_ref().map(|s| s.generation);
        if current_gen != Some(payload.expected_generation) {
            return Err(format!(
                "編集中に画像セッションが破棄または更新されたためクリップボード書き込みを中止しました (expected={}, current={:?})",
                payload.expected_generation, current_gen
            ));
        }
        write_clean_image(&target_img, &state.loop_guard)?;
        *slot = None;
        Ok(())
    })
    .await
    .map_err(|e| format!("画像編集確定タスク実行に失敗しました: {e}"))?
}

#[tauri::command]
fn discard_image_session(
    state: tauri::State<'_, AppState>,
    expected_generation: u64,
) -> Result<(), String> {
    let mut slot = state
        .active_image
        .lock()
        .map_err(|_| "画像セッションロック失敗".to_string())?;
    if slot.as_ref().is_some_and(|s| s.generation == expected_generation) {
        *slot = None;
    }
    Ok(())
}

fn validate_snipping_watch_enable(enabled: bool, listener_active: bool) -> Result<(), String> {
    if enabled && !listener_active {
        return Err(
            "クリップボード監視リスナーの登録に失敗しているため Snipping 連携を有効化できません"
                .to_string(),
        );
    }
    Ok(())
}

#[tauri::command]
async fn toggle_snipping_watch(
    app: AppHandle,
    enabled: bool,
) -> Result<ToggleSnippingResponse, String> {
    tauri::async_runtime::spawn_blocking(move || toggle_snipping_watch_inner(&app, enabled))
        .await
        .map_err(|e| format!("Snipping 監視切替タスク実行に失敗しました: {e}"))?
}

fn toggle_snipping_watch_apply(
    app: &AppHandle,
    requested: Option<bool>,
) -> Result<ToggleSnippingResponse, String> {
    let state = app.state::<AppState>();
    let _notify_guard = state
        .config_notify_mutex
        .lock()
        .map_err(|_| "設定通知ロック失敗".to_string())?;
    let (next_cfg, next_enabled, show_warning) = {
        let mut cfg = state.config.lock().map_err(|_| "設定ロック失敗".to_string())?;
        let next_enabled = requested.unwrap_or(!cfg.snipping_watch_enabled);
        {
            let watch_opt = state
                .watch_handle
                .lock()
                .map_err(|_| "クリップボード監視ロック失敗".to_string())?;
            let listener_active = watch_opt.as_ref().is_some_and(|w| w.is_listener_active());
            validate_snipping_watch_enable(next_enabled, listener_active)?;
        }

        let mut next_cfg = cfg.clone();
        next_cfg.snipping_watch_enabled = next_enabled;
        save_config_with_corrupt_backup(&state, &next_cfg)?;
        *cfg = next_cfg.clone();
        let show_warning = next_enabled && !cfg.snipping_autosave_warned;
        if let Ok(watch_opt) = state.watch_handle.lock() {
            if let Some(w) = watch_opt.as_ref() {
                w.set_enabled(next_enabled);
            }
        }
        (next_cfg, next_enabled, show_warning)
    };
    refresh_tray_menu(app, next_cfg.language, next_enabled);
    let _ = app.emit("kuronuri://config-updated", &next_cfg);
    Ok(ToggleSnippingResponse {
        enabled: next_enabled,
        show_autosave_warning: show_warning,
    })
}

fn toggle_snipping_watch_inner(
    app: &AppHandle,
    enabled: bool,
) -> Result<ToggleSnippingResponse, String> {
    toggle_snipping_watch_apply(app, Some(enabled))
}

fn toggle_snipping_watch_atomic_flip(app: &AppHandle) -> Result<ToggleSnippingResponse, String> {
    toggle_snipping_watch_apply(app, None)
}

#[tauri::command]
async fn acknowledge_snipping_warning(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let _notify_guard = state
            .config_notify_mutex
            .lock()
            .map_err(|_| "設定通知ロック失敗".to_string())?;
        let next_cfg = {
            let mut cfg = state.config.lock().map_err(|_| "設定ロック失敗".to_string())?;
            let mut next_cfg = cfg.clone();
            next_cfg.snipping_autosave_warned = true;
            save_config_with_corrupt_backup(&state, &next_cfg)?;
            *cfg = next_cfg.clone();
            next_cfg
        };
        let _ = app.emit("kuronuri://config-updated", &next_cfg);
        Ok(())
    })
    .await
    .map_err(|e| format!("Snipping 警告確認タスク実行に失敗しました: {e}"))?
}

pub fn attach_parent_console_if_needed() {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::System::Console::{
            ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE,
            STD_OUTPUT_HANDLE, SetStdHandle,
        };
        let prev_stdout = GetStdHandle(STD_OUTPUT_HANDLE)
            .ok()
            .filter(|h| !h.is_invalid() && !h.0.is_null());
        let prev_stderr = GetStdHandle(STD_ERROR_HANDLE)
            .ok()
            .filter(|h| !h.is_invalid() && !h.0.is_null());
        if prev_stdout.is_none() || prev_stderr.is_none() {
            if AttachConsole(ATTACH_PARENT_PROCESS).is_ok() {
                // リダイレクト済みだった既存ハンドルを復元し、`> report.json` 等の出力破壊を防止する
                if let Some(h_out) = prev_stdout {
                    let _ = SetStdHandle(STD_OUTPUT_HANDLE, h_out);
                }
                if let Some(h_err) = prev_stderr {
                    let _ = SetStdHandle(STD_ERROR_HANDLE, h_err);
                }
            }
        }
    }
}

pub fn show_fatal_error_dialog(title: &str, message: &str) {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        use windows::core::PCWSTR;
        let title_w: Vec<u16> = std::ffi::OsStr::new(title)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let msg_w: Vec<u16> = std::ffi::OsStr::new(message)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let _ = MessageBoxW(
            HWND::default(),
            PCWSTR(msg_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
    #[cfg(not(windows))]
    let _ = (title, message);
}

fn validate_self_check_report(report: &SelfCheckReport) -> Result<(), String> {
    let mut failed_items = Vec::new();
    if !report.hardening.cpu_affinity_applied {
        failed_items.push("cpu_affinity_applied");
    }
    if !report.hardening.process_dacl_hardened {
        failed_items.push("process_dacl_hardened");
    }
    if !report.capture_after_hardening_ok {
        failed_items.push("capture_after_hardening_ok");
    }
    if !report.ocr_after_hardening_ok {
        failed_items.push("ocr_after_hardening_ok");
    }
    if !report.vault_lock_after_hardening_ok {
        failed_items.push("vault_lock_after_hardening_ok");
    }
    if failed_items.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "自己診断チェックで不合格項目があります: {}",
            failed_items.join(", ")
        ))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SelfCheckReport {
    pub hardening: HardeningReport,
    pub d3d11_after_hardening_ok: bool,
    pub d3d11_adapters_ok: usize,
    pub d3d11_error: Option<String>,
    pub capture_after_hardening_ok: bool,
    pub capture_backend: Option<String>,
    pub capture_error: Option<String>,
    pub ocr_after_hardening_ok: bool,
    pub ocr_error: Option<String>,
    pub vault_lock_after_hardening_ok: bool,
    pub vault_error: Option<String>,
}

/// GUI/常駐ループを起動せず、要塞化適用後の同一プロセス内でキャプチャ・ローカルOCR・Vault保護がすべて実動作するかを自己診断する
pub fn run_self_check_hardening() -> Result<(), String> {
    os::capture::enable_high_dpi_awareness();
    let (cpu_applied, allowed_cores, total_cores) = apply_cpu_affinity_only();
    let hardening =
        apply_process_hardening_once(cpu_applied, allowed_cores, total_cores, false, false);

    let (d3d11_after_hardening_ok, d3d11_adapters_ok, d3d11_error) =
        match os::capture::probe_d3d11_device_creation() {
            Ok(count) => (true, count, None),
            Err(e) => (false, 0, Some(e)),
        };

    let (capture_after_hardening_ok, capture_backend, capture_error) =
        match capture_virtual_desktop() {
            Ok(cap) => (true, Some(format!("{:?}", cap.backend)), None),
            Err(e) => (false, None, Some(e)),
        };

    let (ocr_after_hardening_ok, ocr_error) =
        match RawRgbaImage::filled(64, 32, [255, 255, 255, 255]) {
            Ok(dummy) => {
                let dict = EncryptedDictionary::new();
                let cfg = DetectorConfig::default();
                match detect_ocr_suggestions(&dummy, &dict, &cfg) {
                    Ok(_) => (true, None),
                    Err(e) => (false, Some(e)),
                }
            }
            Err(e) => (false, Some(e)),
        };

    let (vault_lock_after_hardening_ok, vault_error) = {
        let mut vault = UnmaskVault::new(60);
        match vault.store_or_get_token("self-check-secret") {
            Ok(tok) => match vault.unmask_text(&tok) {
                Ok(restored) if restored.as_str() == "self-check-secret" => {
                    vault.clear();
                    (vault.stats().entry_count == 0, None)
                }
                Ok(_) => (false, Some("復元一致検証に失敗".to_string())),
                Err(e) => (false, Some(e)),
            },
            Err(e) => (false, Some(e)),
        }
    };

    let report = SelfCheckReport {
        hardening,
        d3d11_after_hardening_ok,
        d3d11_adapters_ok,
        d3d11_error,
        capture_after_hardening_ok,
        capture_backend,
        capture_error,
        ocr_after_hardening_ok,
        ocr_error,
        vault_lock_after_hardening_ok,
        vault_error,
    };
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("SelfCheckReport の JSON シリアライズに失敗しました: {e}"))?;
    println!("{json}");
    validate_self_check_report(&report)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    os::capture::enable_high_dpi_awareness();
    let config_dir = default_config_dir();
    let config_path = config_dir.join("config.toml");
    let dict_path = config_dir.join("dictionary.enc");

    let mut startup_warnings = Vec::new();
    let (config, config_corrupted) = match AppConfig::load_or_default(&config_path) {
        Ok(c) => (c, false),
        Err(e) => {
            startup_warnings.push(format!(
                "config.toml 読み込み失敗のため既定値で起動しました: {e}"
            ));
            (AppConfig::default(), true)
        }
    };
    let (dict, dict_corrupted) = match EncryptedDictionary::load_encrypted(&dict_path) {
        Ok(d) => (d, None),
        Err(e) => {
            startup_warnings.push(format!(
                "dictionary.enc 復号/検証失敗のため変更を保護ロックしています: {e}"
            ));
            (EncryptedDictionary::new(), Some(e))
        }
    };
    let vault = UnmaskVault::new(config.vault_ttl_secs);
    let loop_guard = Arc::new(ClipboardLoopGuard::new());
    let physical_guard = global_physical_guard();

    // 初期段階では CPU アフィニティ 80% 上限のみを1回適用
    let (cpu_applied, allowed_cores, total_cores) = apply_cpu_affinity_only();
    let initial_hardening = HardeningReport {
        cpu_affinity_applied: cpu_applied,
        cpu_allowed_cores: allowed_cores,
        cpu_total_cores: total_cores,
        dynamic_code_acg: false,
        signature_policy: false,
        extension_point_disable: false,
        image_load_policy: false,
        process_dacl_hardened: false,
        window_capture_excluded: false,
        physical_hooks_active: false,
        notes: Vec::new(),
    };

    let app_state = AppState {
        config: Mutex::new(config.clone()),
        config_notify_mutex: Mutex::new(()),
        config_path,
        config_corrupted: Mutex::new(config_corrupted),
        dict: Mutex::new(dict),
        dict_path,
        dict_corrupted: Mutex::new(dict_corrupted),
        startup_warnings: Mutex::new(startup_warnings),
        vault: Mutex::new(vault),
        hardening_report: Mutex::new(initial_hardening),
        active_image: Mutex::new(None),
        image_generation: std::sync::atomic::AtomicU64::new(0),
        capture_in_progress: std::sync::atomic::AtomicBool::new(false),
        window_was_hidden: std::sync::atomic::AtomicBool::new(true),
        loop_guard: loop_guard.clone(),
        watch_handle: Mutex::new(None),
        hotkey_handle: Mutex::new(None),
        physical_monitor_handle: Mutex::new(None),
        activation_handle: Mutex::new(None),
        physical_guard,
    };

    let app = tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            let handle = app.handle().clone();

            let mut window_capture_excluded = false;
            let main_win = match app.get_webview_window("main") {
                Some(w) => Some(w),
                None => match app.config().app.windows.first() {
                    Some(win_cfg) => Some(
                        tauri::WebviewWindowBuilder::from_config(app.handle(), win_cfg)?
                            .browser_accelerator_keys(false)
                            .build()?,
                    ),
                    None => None,
                },
            };
            if let Some(win) = main_win {
                #[cfg(windows)]
                if let Ok(hwnd) = win.hwnd() {
                    window_capture_excluded = apply_exclude_from_capture(hwnd.0 as isize).is_ok();
                }
            }

            // 物理入力検証低レベルフック起動
            let phys_handle = start_physical_input_monitor();
            if let Ok(mut slot) = handle.state::<AppState>().physical_monitor_handle.lock() {
                *slot = Some(phys_handle);
            }
            let physical_hooks_active = handle.state::<AppState>().physical_guard.hooks_active();

            // WebView2 生成後に厳格緩和ポリシーと DACL 強化を1回だけ適用＆レポート更新
            let full_report = apply_process_hardening_once(
                cpu_applied,
                allowed_cores,
                total_cores,
                window_capture_excluded,
                physical_hooks_active,
            );
            if let Ok(mut rep) = handle.state::<AppState>().hardening_report.lock() {
                *rep = full_report;
            }

            // クリップボード自動消去失敗時アラート通知を接続（AB-BA デッドロック回避および UI 操作オフロードのため spawn_blocking へ退避）
            let handle_clear_alert = handle.clone();
            loop_guard.set_auto_clear_failure_handler(move |err| {
                let app = handle_clear_alert.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = tauri::async_runtime::spawn_blocking(move || {
                        emit_operation_alert(
                            &app,
                            true,
                            format!("保護クリップボードの自動消去に失敗しました: {err}"),
                            true,
                        );
                    })
                    .await;
                });
            });

            // Snipping Tool 連携クリップボード監視起動（AB-BA デッドロック防止のため非同期・ブロッキング退避）
            let handle_clip = handle.clone();
            let watch = start_clipboard_watcher(
                config.snipping_watch_enabled,
                loop_guard.clone(),
                move |img| {
                    let app = handle_clip.clone();
                    tauri::async_runtime::spawn(async move {
                        let _ = tauri::async_runtime::spawn_blocking(move || {
                            store_new_image_session(&app, img, "clipboard");
                        })
                        .await;
                    });
                },
            );
            let mut effective_snipping_enabled = config.snipping_watch_enabled;
            if !watch.is_listener_active() {
                effective_snipping_enabled = false;
                if config.snipping_watch_enabled {
                    watch.set_enabled(false);
                    if let Ok(mut cfg_guard) = handle.state::<AppState>().config.lock() {
                        cfg_guard.snipping_watch_enabled = false;
                    }
                }
                if let Ok(mut warnings) = handle.state::<AppState>().startup_warnings.lock() {
                    warnings.push(
                        "クリップボード監視リスナー(AddClipboardFormatListener)の登録に失敗しました（Snipping Tool 連携を停止状態で起動しました）"
                            .to_string(),
                    );
                }
            }
            if let Ok(mut slot) = handle.state::<AppState>().watch_handle.lock() {
                *slot = Some(watch);
            }

            // 2重起動インスタンスからの安全前面化メッセージ専用ウィンドウ起動
            let handle_act = handle.clone();
            let act_handle = start_activation_listener(move || {
                let app = handle_act.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = tauri::async_runtime::spawn_blocking(move || {
                        show_main_window_protected(&app, None);
                    })
                    .await;
                });
            });
            if let Ok(mut slot) = handle.state::<AppState>().activation_handle.lock() {
                *slot = Some(act_handle);
            }

            // グローバルホットキー起動
            let hk = register_app_hotkeys(&handle, &config);
            if !hk.is_all_registered() {
                let failed_hotkeys = hk.failed_specs();
                let detail = if failed_hotkeys.is_empty() {
                    "初期化タイムアウトまたは登録未完了".to_string()
                } else {
                    failed_hotkeys.join(", ")
                };
                if let Ok(mut warnings) = handle.state::<AppState>().startup_warnings.lock() {
                    warnings.push(format!(
                        "一部のグローバルホットキー登録に失敗しました（他アプリと競合）: {detail}"
                    ));
                }
            }
            if let Ok(mut slot) = handle.state::<AppState>().hotkey_handle.lock() {
                *slot = Some(hk);
            }

            // タスクトレイ起動
            let _tray = setup_tray(
                &handle,
                config.language,
                effective_snipping_enabled,
                move |app_h, menu_id| match menu_id {
                    MENU_TOGGLE_SNIPPING => {
                        let app_toggle = app_h.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            match toggle_snipping_watch_atomic_flip(&app_toggle) {
                                Ok(res) => {
                                    if res.show_autosave_warning {
                                        bring_main_window_to_front(&app_toggle, "settings");
                                        let _ = app_toggle.emit("kuronuri://snipping-warning", true);
                                    }
                                }
                                Err(err) => {
                                    let tray_sync = app_toggle
                                        .state::<AppState>()
                                        .config
                                        .lock()
                                        .ok()
                                        .map(|c| (c.language, c.snipping_watch_enabled));
                                    if let Some((lang, enabled)) = tray_sync {
                                        refresh_tray_menu(&app_toggle, lang, enabled);
                                    }
                                    emit_operation_alert(
                                        &app_toggle,
                                        true,
                                        format!("Snipping 監視設定の切替に失敗しました: {err}"),
                                        true,
                                    );
                                }
                            }
                        });
                    }
                    MENU_NATIVE_CAPTURE => {
                        let app_cap = app_h.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            if let Err(err) = capture_virtual_desktop_hiding_main(&app_cap) {
                                emit_operation_alert(
                                    &app_cap,
                                    true,
                                    format!("画面キャプチャに失敗しました: {err}"),
                                    true,
                                );
                            }
                        });
                    }
                    MENU_MASK_TEXT_NOW => {
                        spawn_mask_clipboard_text(app_h.clone());
                    }
                    MENU_OPEN_UNMASK => {
                        bring_main_window_to_front(app_h, "unmask");
                    }
                    MENU_OPEN_SECURE_INPUT => {
                        bring_main_window_to_front(app_h, "secure_input");
                    }
                    MENU_OPEN_SETTINGS => {
                        bring_main_window_to_front(app_h, "settings");
                    }
                    MENU_QUIT => {
                        cleanup_on_exit(app_h);
                        app_h.exit(0);
                    }
                    _ => {}
                },
                move |app_h| {
                    show_main_window_protected(app_h, None);
                },
            )?;

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                // ×ボタン押下時は常駐を維持してトレイへ格納し、画面上の一時機密表示を消去通知
                api.prevent_close();
                window
                    .app_handle()
                    .state::<AppState>()
                    .window_was_hidden
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = window.app_handle().emit("kuronuri://window-hidden", true);
                let _ = window.hide();
            }
            WindowEvent::Resized(_) => {
                let is_minimized = matches!(window.is_minimized(), Ok(true));
                let is_visible = matches!(window.is_visible(), Ok(true));
                let state = window.app_handle().state::<AppState>();
                if is_minimized {
                    let _ = should_emit_window_shown_on_resize(
                        is_visible,
                        true,
                        &state.window_was_hidden,
                    );
                    let _ = window.app_handle().emit("kuronuri://window-hidden", true);
                } else if matches!(window.is_minimized(), Ok(false))
                    && should_emit_window_shown_on_resize(
                        is_visible,
                        false,
                        &state.window_was_hidden,
                    )
                {
                    let _ = window.app_handle().emit("kuronuri://window-shown", true);
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_config,
            update_config,
            get_startup_warnings,
            get_hardening_report,
            get_vault_stats,
            clear_vault_now,
            get_dict_status,
            reset_corrupted_dict,
            list_dict_entries,
            add_dict_entry,
            remove_dict_entry,
            mask_text_direct,
            mask_clipboard_text_now,
            unmask_text_in_viewer,
            copy_unmasked_with_auto_clear,
            start_native_capture,
            import_clipboard_image_now,
            get_active_image_preview,
            run_local_ocr_suggestions,
            commit_image_redaction,
            discard_image_session,
            toggle_snipping_watch,
            acknowledge_snipping_warning,
        ])
        .build(tauri::generate_context!())
        .expect("KuroNuri のビルド初期化に失敗しました");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            cleanup_on_exit(app_handle);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn r15_capture_lock_guard_releases_on_drop_and_early_error() {
        let in_progress = AtomicBool::new(false);
        let res: Result<(), &str> = (|| {
            assert!(in_progress
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok());
            let _guard = CaptureLockGuard(&in_progress);
            assert!(in_progress
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err());
            Err("simulated capture error")
        })();
        assert!(res.is_err());
        assert!(!in_progress.load(Ordering::SeqCst));
    }

    #[test]
    fn r17_32_update_config_preserves_hotkey_warning_when_hotkeys_unchanged() {
        let mut warnings = vec![
            "config.toml が破損していたため既定値で起動しました".to_string(),
            "一部のグローバルホットキー登録に失敗しました".to_string(),
        ];
        prune_startup_warnings_on_config_update(&mut warnings, false);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("ホットキー"));

        prune_startup_warnings_on_config_update(&mut warnings, true);
        assert!(warnings.is_empty());
    }

    #[test]
    fn r17_39_snipping_watch_enable_rejects_inactive_listener() {
        assert!(validate_snipping_watch_enable(true, false).is_err());
        assert!(validate_snipping_watch_enable(false, false).is_ok());
        assert!(validate_snipping_watch_enable(true, true).is_ok());
    }

    #[test]
    fn r18_49_corrupt_config_recovery_clears_only_config_warning() {
        let mut warnings = vec![
            "config.toml 読み込み失敗のため既定値で起動しました: parse err".to_string(),
            "dictionary.enc 復号/検証失敗のため変更を保護ロックしています: mac err".to_string(),
            "一部のグローバルホットキー登録に失敗しました: Ctrl+Shift+S".to_string(),
        ];
        prune_config_corrupt_warning(&mut warnings);
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("dictionary.enc")));
        assert!(warnings.iter().any(|w| w.contains("ホットキー")));
    }

    #[test]
    fn r18_44_hidden_window_resize_does_not_emit_window_shown() {
        let was_hidden = AtomicBool::new(true);

        // 非表示のままリサイズされても window-shown を発火せず、was_hidden=true を維持すること
        assert!(!should_emit_window_shown_on_resize(false, false, &was_hidden));
        assert!(was_hidden.load(Ordering::SeqCst));

        // 実際に可視化された後の復帰時のみ 1 回だけ true を返し、以降のリサイズでは重複発火しないこと
        assert!(should_emit_window_shown_on_resize(true, false, &was_hidden));
        assert!(!was_hidden.load(Ordering::SeqCst));
        assert!(!should_emit_window_shown_on_resize(true, false, &was_hidden));
    }

    #[test]
    fn r26_aud_backup_corrupted_dict_safely_and_validate_self_check_report() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_lib_r26_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::create_dir_all(&dir);
        let dict_path = dir.join("dictionary.enc");

        // 存在しない場合は None
        assert_eq!(backup_corrupted_dict_safely(&dict_path).expect("missing"), None);

        // 過大サイズは拒否
        let oversized = vec![0x55u8; (MAX_CORRUPT_DICT_BACKUP_BYTES as usize) + 1];
        std::fs::write(&dict_path, &oversized).expect("write oversized");
        assert!(backup_corrupted_dict_safely(&dict_path).is_err());

        // 正常サイズは原子的 .bak コピーが作成されること
        let sample = b"corrupted-dict-bytes";
        std::fs::write(&dict_path, sample).expect("write sample");
        let bak = backup_corrupted_dict_safely(&dict_path)
            .expect("backup succeeds")
            .expect("backup path returned");
        assert_eq!(std::fs::read(&bak).expect("read bak"), sample);
        let _ = std::fs::remove_dir_all(&dir);

        // validate_self_check_report 不合格時のエラー検証
        let rep = SelfCheckReport {
            hardening: HardeningReport {
                cpu_affinity_applied: true,
                cpu_allowed_cores: 4,
                cpu_total_cores: 6,
                dynamic_code_acg: false,
                signature_policy: false,
                extension_point_disable: false,
                image_load_policy: false,
                process_dacl_hardened: false,
                window_capture_excluded: false,
                physical_hooks_active: false,
                notes: Vec::new(),
            },
            d3d11_after_hardening_ok: true,
            d3d11_adapters_ok: 1,
            d3d11_error: None,
            capture_after_hardening_ok: true,
            capture_backend: Some("DXGI".to_string()),
            capture_error: None,
            ocr_after_hardening_ok: true,
            ocr_error: None,
            vault_lock_after_hardening_ok: true,
            vault_error: None,
        };
        assert!(validate_self_check_report(&rep).is_err());
    }

    #[test]
    fn r31_aud2_quarantine_oversized_corrupted_file_unblocks_recovery() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_lib_r31_oversized_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::create_dir_all(&dir);
        let dict_path = dir.join("dictionary.enc");
        let oversized = vec![0xAAu8; (MAX_CORRUPT_DICT_BACKUP_BYTES as usize) + 128];
        std::fs::write(&dict_path, &oversized).expect("write oversized corrupt file");

        assert!(backup_corrupted_dict_safely(&dict_path).is_err());
        let quarantined = quarantine_oversized_corrupted_file(&dict_path, "dictionary.enc")
            .expect("quarantine rename succeeds")
            .expect("quarantine path returned");
        assert!(!dict_path.exists());
        assert!(quarantined.exists());
        assert!(quarantined
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".oversized.bak")));

        let fresh = EncryptedDictionary::new();
        fresh.save_encrypted(&dict_path).expect("save fresh dict after quarantine");
        assert!(dict_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
