pub mod config;
pub mod core;
pub mod os;
pub mod storage;

use config::{default_config_dir, AppConfig};
use std::sync::Mutex;

pub struct AppState {
    pub config: Mutex<AppConfig>,
    pub config_path: std::path::PathBuf,
}

#[tauri::command]
fn get_config(state: tauri::State<'_, AppState>) -> Result<AppConfig, String> {
    state
        .config
        .lock()
        .map(|g| g.clone())
        .map_err(|_| "設定ロック取得に失敗しました".to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let config_dir = default_config_dir();
    let config_path = config_dir.join("config.toml");
    let config = AppConfig::load_or_default(&config_path).unwrap_or_default();

    tauri::Builder::default()
        .manage(AppState {
            config: Mutex::new(config),
            config_path,
        })
        .invoke_handler(tauri::generate_handler![get_config])
        .run(tauri::generate_context!())
        .expect("KuroNuri の起動中にエラーが発生しました");
}
