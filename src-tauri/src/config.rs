use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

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
#[serde(default, deny_unknown_fields)]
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

static CONFIG_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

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
            || self.ai_caution_threshold < 0.01
            || self.ai_caution_threshold > 1.0
        {
            return Err("ai_caution_threshold は 0.01 以上 1.0 以下で指定してください".into());
        }
        if self.max_ai_input_bytes < 1024 || self.max_ai_input_bytes > 20_000_000 {
            return Err("max_ai_input_bytes は 1024〜20000000 の範囲で指定してください".into());
        }
        if self.solid_fill_rgba[3] != 255 {
            return Err(
                "solid_fill_rgba のアルファ値は 255（完全不透明）である必要があります".into(),
            );
        }
        let cap_hk = crate::os::hotkey::parse_hotkey_spec(&self.capture_hotkey)?;
        let txt_hk = crate::os::hotkey::parse_hotkey_spec(&self.text_mask_hotkey)?;
        let unm_hk = crate::os::hotkey::parse_hotkey_spec(&self.unmask_hotkey)?;
        if cap_hk == txt_hk || cap_hk == unm_hk || txt_hk == unm_hk {
            return Err(
                "ホットキー（capture / text_mask / unmask）は互いに異なる組み合わせを指定してください"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn load_or_default(path: &Path) -> Result<Self, String> {
        let Some(file) = open_regular_file_for_read_or_missing(path, "config.toml")? else {
            return Ok(Self::default());
        };
        let meta = file
            .metadata()
            .map_err(|e| format!("config.toml のハンドル属性確認に失敗しました: {e}"))?;
        if meta.len() > MAX_CONFIG_FILE_BYTES {
            return Err(format!(
                "config.toml のファイルサイズが上限 ({MAX_CONFIG_FILE_BYTES} バイト) を超えています: {} バイト",
                meta.len()
            ));
        }
        let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_CONFIG_FILE_BYTES as usize));
        file.take(MAX_CONFIG_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("config.toml の読み込みに失敗しました: {e}"))?;
        if (buf.len() as u64) > MAX_CONFIG_FILE_BYTES {
            return Err(format!(
                "config.toml の読み込みサイズが上限 ({MAX_CONFIG_FILE_BYTES} バイト) を超えています"
            ));
        }
        let raw = String::from_utf8(buf)
            .map_err(|e| format!("config.toml の UTF-8 デコードに失敗しました: {e}"))?;
        let body = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        let parsed: Self = toml::from_str(body)
            .map_err(|e| format!("config.toml のパースに失敗しました: {e}"))?;
        parsed.validate()?;
        Ok(parsed)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("設定ディレクトリ作成に失敗しました: {e}"))?;
        }
        let serialized = toml::to_string_pretty(self)
            .map_err(|e| format!("config.toml のシリアライズに失敗しました: {e}"))?;
        let seq = CONFIG_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp_name = format!(
            "config.toml.tmp.{}.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        write_new_file_atomically(&tmp_path, serialized.as_bytes(), "config.toml 一時")?;
        if let Err(err) = atomic_replace_file(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(windows)]
fn atomic_replace_file(tmp_path: &Path, dst_path: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    use windows::core::PCWSTR;

    let mut src_w: Vec<u16> = tmp_path.as_os_str().encode_wide().collect();
    src_w.push(0);
    let mut dst_w: Vec<u16> = dst_path.as_os_str().encode_wide().collect();
    dst_w.push(0);

    unsafe {
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|e| format!("config.toml のアトミック置換に失敗しました: {e}"))?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace_file(tmp_path: &Path, dst_path: &Path) -> Result<(), String> {
    fs::rename(tmp_path, dst_path)
        .map_err(|e| format!("config.toml のリネーム置換に失敗しました: {e}"))
}

fn check_regular_file_or_missing(path: &Path, label: &str) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{label} がシンボリックリンクのため処理を拒否しました"
        )),
        Ok(meta) if !meta.is_file() => {
            Err(format!("{label} パスが通常ファイルではありません"))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{label} のメタデータ確認に失敗しました: {e}")),
    }
}

fn open_regular_file_for_read_or_missing(
    path: &Path,
    label: &str,
) -> Result<Option<fs::File>, String> {
    let Some(pre_meta) = check_regular_file_or_missing(path, label)? else {
        return Ok(None);
    };
    if pre_meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "{label} のファイルサイズが上限 ({MAX_CONFIG_FILE_BYTES} バイト) を超えています: {} バイト",
            pre_meta.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))]
        const LINUX_O_NOFOLLOW: i32 = 0o100000;
        #[cfg(any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        ))]
        const LINUX_O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )))]
        compile_error!("Unsupported Linux/Android architecture for O_NOFOLLOW");
        opts.custom_flags(LINUX_O_NOFOLLOW);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{label} のオープンに失敗しました: {e}")),
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("{label} のハンドル属性確認に失敗しました: {e}"))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(format!(
                "{label} がリパースポイント（シンボリックリンク）のため処理を拒否しました"
            ));
        }
    }
    if !meta.is_file() {
        return Err(format!("{label} パスが通常ファイルではありません"));
    }
    Ok(Some(file))
}

fn write_new_file_atomically(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("{label}ファイル作成に失敗しました: {e}"))?;
    if let Err(e) = f.write_all(bytes) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(format!("{label}書き込みに失敗しました: {e}"));
    }
    if let Err(e) = f.sync_all() {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(format!("{label} の sync_all に失敗しました: {e}"));
    }
    Ok(())
}

/// 破損した `config.toml` を上書き前に一意な退避ファイルへ原子的 (`create_new`) に書き出して保全する
pub fn backup_corrupted_config(path: &Path) -> Result<Option<PathBuf>, String> {
    let Some(src) = open_regular_file_for_read_or_missing(path, "破損した config.toml")? else {
        return Ok(None);
    };
    let meta = src
        .metadata()
        .map_err(|e| format!("破損した config.toml のハンドル属性確認に失敗しました: {e}"))?;
    if meta.len() > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "破損した config.toml のファイルサイズが上限 ({MAX_CONFIG_FILE_BYTES} バイト) を超えているためバックアップを拒否しました: {} バイト",
            meta.len()
        ));
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = CONFIG_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let backup_name = format!(
        "config.toml.corrupt.{}.{}.{}.bak",
        nanos,
        std::process::id(),
        seq
    );
    let backup_path = path.with_file_name(backup_name);
    let mut dst = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&backup_path)
        .map_err(|e| format!("破損 config.toml バックアップファイル作成に失敗しました: {e}"))?;
    let copied = match std::io::copy(&mut src.take(MAX_CONFIG_FILE_BYTES + 1), &mut dst) {
        Ok(n) => n,
        Err(e) => {
            drop(dst);
            let _ = fs::remove_file(&backup_path);
            return Err(format!("破損 config.toml バックアップ書き込みに失敗しました: {e}"));
        }
    };
    if copied > MAX_CONFIG_FILE_BYTES {
        drop(dst);
        let _ = fs::remove_file(&backup_path);
        return Err(format!(
            "破損した config.toml のコピーサイズが上限 ({MAX_CONFIG_FILE_BYTES} バイト) を超えました"
        ));
    }
    if let Err(e) = dst.sync_all() {
        drop(dst);
        let _ = fs::remove_file(&backup_path);
        return Err(format!("破損 config.toml バックアップの sync_all に失敗しました: {e}"));
    }
    Ok(Some(backup_path))
}

fn join_homedrive_homepath(hd: &std::ffi::OsStr, hp: &std::ffi::OsStr) -> Option<PathBuf> {
    let hd_s = hd.to_string_lossy();
    let hp_s = hp.to_string_lossy();
    let trimmed_hd = hd_s.trim().trim_end_matches(['\\', '/']);
    let hd_bytes = trimmed_hd.as_bytes();
    if hd_bytes.len() != 2 || !hd_bytes[0].is_ascii_alphabetic() || hd_bytes[1] != b':' {
        return None;
    }
    let trimmed_hp = hp_s.trim_start_matches(['\\', '/']);
    if trimmed_hp.is_empty() {
        Some(PathBuf::from(format!("{trimmed_hd}\\")))
    } else {
        Some(PathBuf::from(format!("{trimmed_hd}\\{trimmed_hp}")))
    }
}

fn trim_non_root_trailing_seps(dir: &Path) -> PathBuf {
    let s = dir.to_string_lossy();
    let mut trimmed = s.as_ref();
    while trimmed.len() > 1 && trimmed.ends_with(['\\', '/']) {
        if trimmed.len() == 3 && trimmed.as_bytes()[1] == b':' {
            break;
        }
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    PathBuf::from(trimmed)
}

fn fail_closed_fallback_dir() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(r"\\.\NUL\kuronuri-unsafe-fallback")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/dev/null/kuronuri-unsafe-fallback")
    }
}

fn is_safe_fallback_config_dir(dir: &Path) -> bool {
    let target = trim_non_root_trailing_seps(dir);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return false;
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                    return false;
                }
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

pub fn default_config_dir() -> PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(appdata).join("KuroNuri");
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(profile)
            .join("AppData")
            .join("Roaming")
            .join("KuroNuri");
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("KuroNuri");
    }
    if let (Some(hd), Some(hp)) = (
        std::env::var_os("HOMEDRIVE").filter(|v| !v.is_empty()),
        std::env::var_os("HOMEPATH").filter(|v| !v.is_empty()),
    ) {
        if let Some(base) = join_homedrive_homepath(&hd, &hp) {
            return base.join("AppData").join("Roaming").join("KuroNuri");
        }
    }
    let safe_user: String = std::env::var("USERNAME")
        .unwrap_or_else(|_| "localuser".to_string())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    let suffix = if safe_user.is_empty() {
        format!("pid-{}", std::process::id())
    } else {
        safe_user
    };
    // 共有フォルダ(%ProgramData%)や任意カレントディレクトリへのフォールバックを禁止し、リパースポイント検証を通過した一時配下のみを使う
    let base_tmp = trim_non_root_trailing_seps(&std::env::temp_dir());
    if !is_safe_fallback_config_dir(&base_tmp) {
        return fail_closed_fallback_dir();
    }
    let candidate = base_tmp.join(format!("kuronuri-cfg-{suffix}"));
    if is_safe_fallback_config_dir(&candidate) {
        return candidate;
    }
    let pid_candidate = base_tmp.join(format!("kuronuri-cfg-pid-{}", std::process::id()));
    if is_safe_fallback_config_dir(&pid_candidate) {
        pid_candidate
    } else {
        fail_closed_fallback_dir()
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

        // 不正ホットキー構文の拒否
        cfg = AppConfig::default();
        cfg.capture_hotkey = "InvalidKeyNameXYZ".to_string();
        assert!(cfg.validate().is_err());

        // 重複ホットキーの拒否（正規化後に同一となる指定）
        cfg = AppConfig::default();
        cfg.text_mask_hotkey = "shift+ctrl+s".to_string();
        assert!(cfg.validate().is_err());

        // 半透明塗りつぶし色の拒否（R14 #11）
        cfg = AppConfig::default();
        cfg.solid_fill_rgba = [0, 0, 0, 128];
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn corrupted_toml_returns_err_without_overwriting() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_corrupt_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        let broken = "vault_ttl_secs = \"not_a_number\"\n[broken";
        fs::write(&path, broken).expect("write broken toml");

        let res = AppConfig::load_or_default(&path);
        assert!(res.is_err());
        let after = fs::read_to_string(&path).expect("read broken toml after");
        assert_eq!(after, broken);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r15_backup_corrupted_config_preserves_original_before_save() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_backup_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        let broken = "vault_ttl_secs = \"broken\"\n[invalid";
        fs::write(&path, broken).expect("write broken toml");

        assert!(AppConfig::load_or_default(&path).is_err());
        let backup = backup_corrupted_config(&path)
            .expect("backup succeeds")
            .expect("backup path returned");
        assert!(backup.exists());
        assert_eq!(
            fs::read_to_string(&backup).expect("read backup"),
            broken
        );

        AppConfig::default().save_to(&path).expect("save clean default");
        assert_eq!(
            AppConfig::load_or_default(&path).expect("load clean"),
            AppConfig::default()
        );
        assert_eq!(
            fs::read_to_string(&backup).expect("backup preserved"),
            broken
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_05_config_rejects_non_file_and_allows_missing_only() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_r16_05_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);

        let missing = dir.join("missing_config.toml");
        assert_eq!(
            AppConfig::load_or_default(&missing).expect("missing uses default"),
            AppConfig::default()
        );
        assert_eq!(
            backup_corrupted_config(&missing).expect("missing backup is None"),
            None
        );

        let err_load = AppConfig::load_or_default(&dir).expect_err("dir must fail closed");
        assert!(err_load.contains("通常ファイル"), "err={err_load}");
        let err_bak = backup_corrupted_config(&dir).expect_err("dir backup must fail");
        assert!(err_bak.contains("通常ファイル"), "err={err_bak}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_17_backup_corrupted_config_writes_atomically_with_create_new() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_r16_17_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        let broken = b"broken = [";
        fs::write(&path, broken).expect("write broken");

        let bak = backup_corrupted_config(&path)
            .expect("atomic backup succeeds")
            .expect("backup path returned");
        assert_eq!(fs::read(&bak).expect("read bak"), broken);

        // 既存ファイルへの create_new 上書きが拒否され内容が保護されること
        assert!(write_new_file_atomically(&bak, b"OVERWRITE", "test").is_err());
        assert_eq!(fs::read(&bak).expect("bak untouched"), broken);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_23_load_or_default_rejects_oversized_config_file() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_r16_23_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        let oversized = vec![b'#'; 1024 * 1024 + 1];
        fs::write(&path, &oversized).expect("write oversized config");

        let err = AppConfig::load_or_default(&path)
            .err()
            .expect("oversized config.toml must be rejected");
        assert!(err.contains("上限"), "err={err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_17_backup_corrupted_config_rejects_oversized_file() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_r16_17_oversized_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        let oversized = vec![b'#'; 1024 * 1024 + 1];
        fs::write(&path, &oversized).expect("write oversized config");

        let err = backup_corrupted_config(&path)
            .err()
            .expect("oversized config.toml backup must be rejected");
        assert!(err.contains("上限"), "err={err}");

        let has_bak = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".bak"));
        assert!(!has_bak, "No .bak file should remain after rejection");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r25_aud_config_deny_unknown_fields_and_threshold_min() {
        let mut cfg = AppConfig::default();
        cfg.ai_caution_threshold = 0.005;
        assert!(cfg.validate().is_err());

        cfg.ai_caution_threshold = 0.01;
        assert!(cfg.validate().is_ok());

        let unknown_toml = "vault_ttl_secs = 600\nunknown_aud_field = 123\n";
        assert!(
            toml::from_str::<AppConfig>(unknown_toml).is_err(),
            "unknown field must be rejected by deny_unknown_fields"
        );
    }

    #[test]
    fn r30_aud2_config_bom_and_non_shared_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_r30_bom_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        fs::write(&path, "\u{FEFF}vault_ttl_secs = 420\n").expect("write BOM config");

        let loaded = AppConfig::load_or_default(&path).expect("load UTF-8 BOM config.toml");
        assert_eq!(loaded.vault_ttl_secs, 420);

        let dir_resolved = default_config_dir();
        assert!(
            !dir_resolved.to_string_lossy().to_ascii_lowercase().contains("programdata"),
            "default_config_dir must not use shared ProgramData: {:?}",
            dir_resolved
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r36_aud3_homedrive_homepath_normalization_and_fallback_check() {
        use std::ffi::OsStr;
        assert_eq!(
            join_homedrive_homepath(OsStr::new("C:"), OsStr::new("Users\\tester")),
            Some(PathBuf::from("C:\\Users\\tester"))
        );
        assert_eq!(
            join_homedrive_homepath(OsStr::new("C:\\"), OsStr::new("\\Users\\tester")),
            Some(PathBuf::from("C:\\Users\\tester"))
        );
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_cfg_r36_fb_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        assert!(is_safe_fallback_config_dir(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r41_diff_audit_homedrive_validation_and_trailing_slash_fallback() {
        use std::ffi::OsStr;
        assert_eq!(
            join_homedrive_homepath(OsStr::new("\\"), OsStr::new("Users\\tester")),
            None
        );
        assert_eq!(
            join_homedrive_homepath(OsStr::new("relative"), OsStr::new("dir")),
            None
        );
        assert_eq!(
            join_homedrive_homepath(OsStr::new("\\\\server\\share"), OsStr::new("\\home")),
            None
        );
        assert_eq!(
            trim_non_root_trailing_seps(Path::new("C:\\Users\\user\\AppData\\Local\\Temp\\")),
            PathBuf::from("C:\\Users\\user\\AppData\\Local\\Temp")
        );
        assert_eq!(trim_non_root_trailing_seps(Path::new("C:\\")), PathBuf::from("C:\\"));
    }
}
