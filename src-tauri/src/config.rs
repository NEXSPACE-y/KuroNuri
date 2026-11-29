use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Jp,
    En,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageMaskMode {
    Solid,
    DummyMosaic,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub language: Language,
    pub capture_hotkey: String,
    pub text_mask_hotkey: String,
    pub unmask_hotkey: String,
    pub vault_ttl_secs: u64,
    pub clipboard_auto_clear_secs: u64,
    pub default_image_mask_mode: ImageMaskMode,
    pub solid_fill_rgba: [u8; 4],
    pub dummy_mosaic_block_size: u32,
    pub snipping_watch_enabled: bool,
    pub snipping_autosave_warned: bool,
    pub ai_timeout_ms: u64,
    pub ai_caution_threshold: f64,
    pub max_ai_input_bytes: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: Language::Jp,
            capture_hotkey: "Ctrl+Shift+S".to_string(),
            text_mask_hotkey: "Ctrl+Shift+M".to_string(),
            unmask_hotkey: "Ctrl+Shift+U".to_string(),
            vault_ttl_secs: 600,
            clipboard_auto_clear_secs: 30,
            default_image_mask_mode: ImageMaskMode::Solid,
            solid_fill_rgba: [0, 0, 0, 255],
            dummy_mosaic_block_size: 16,
            snipping_watch_enabled: false,
            snipping_autosave_warned: false,
            ai_timeout_ms: 500,
            ai_caution_threshold: 0.65,
            max_ai_input_bytes: 2_000_000,
        }
    }
}

impl AppConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.vault_ttl_secs == 0 || self.vault_ttl_secs > 86_400 {
            return Err("vault_ttl_secs は 1〜86400 秒の範囲で指定してください".into());
        }
        if self.clipboard_auto_clear_secs == 0 || self.clipboard_auto_clear_secs > 3600 {
            return Err("clipboard_auto_clear_secs は 1〜3600 秒の範囲で指定してください".into());
        }
        if self.dummy_mosaic_block_size < 4 || self.dummy_mosaic_block_size > 128 {
            return Err("dummy_mosaic_block_size は 4〜128 の範囲で指定してください".into());
        }
        if self.ai_timeout_ms < 10 || self.ai_timeout_ms > 10_000 {
            return Err("ai_timeout_ms は 10〜10000 ミリ秒の範囲で指定してください".into());
        }
        if !self.ai_caution_threshold.is_finite()
            || self.ai_caution_threshold <= 0.0
            || self.ai_caution_threshold > 1.0
        {
            return Err("ai_caution_threshold は 0.0 より大きく 1.0 以下で指定してください".into());
        }
        if self.max_ai_input_bytes < 1024 || self.max_ai_input_bytes > 20_000_000 {
            return Err("max_ai_input_bytes は 1024〜20000000 の範囲で指定してください".into());
        }
        Ok(())
    }

    pub fn load_or_default(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("config.toml の読み込みに失敗しました: {e}"))?;
        let parsed: Self = toml::from_str(&raw)
            .map_err(|e| format!("config.toml のパースに失敗しました: {e}"))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("設定ディレクトリ作成に失敗しました: {e}"))?;
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| format!("config.toml のシリアライズに失敗しました: {e}"))?;
        fs::write(path, serialized)
            .map_err(|e| format!("config.toml の書き込みに失敗しました: {e}"))?;
        Ok(())
    }
}

pub fn default_config_dir() -> PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        PathBuf::from(appdata).join("KuroNuri")
    } else {
        std::env::temp_dir().join("KuroNuri")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_test_{}",
            std::process::id()
        ));
        let path = dir.join("config.toml");
        let cfg = AppConfig::default();
        cfg.save_to(&path).expect("save config");
        let loaded = AppConfig::load_or_default(&path).expect("load config");
        assert_eq!(cfg, loaded);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_config_is_rejected() {
        let mut cfg = AppConfig::default();
        cfg.vault_ttl_secs = 0;
        assert!(cfg.validate().is_err());

        cfg = AppConfig::default();
        cfg.ai_caution_threshold = f64::NAN;
        assert!(cfg.validate().is_err());
    }
}
