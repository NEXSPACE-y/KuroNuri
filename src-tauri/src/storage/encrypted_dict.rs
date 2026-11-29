use crate::core::detector_ai::DetectedSpan;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
use windows::core::PCWSTR;
#[cfg(windows)]
use windows::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::Cryptography::{
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData,
    },
    Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    },
};

#[derive(Serialize, Deserialize)]
struct DictPayloadV1 {
    version: u32,
    terms: Vec<String>,
}

fn is_invisible_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// 辞書語登録・検索共通の正規化（不可視制御文字除去＋ダッシュ統一＋NFKC＋トリム）
pub fn normalize_dict_term(term: &str) -> String {
    let chars: Vec<char> = term.chars().collect();
    let mut out = String::with_capacity(term.len());
    for (idx, &ch) in chars.iter().enumerate() {
        if is_invisible_control(ch) {
            continue;
        }
        let mapped = if matches!(
            ch,
            '\u{2212}' | '\u{2010}'..='\u{2015}' | '\u{FF0D}' | '\u{FE63}'
        ) {
            '-'
        } else if matches!(ch, '\u{30FC}' | '\u{FF70}') {
            let prev_digit =
                idx > 0 && (chars[idx - 1].is_ascii_digit() || ('０'..='９').contains(&chars[idx - 1]));
            let next_digit = idx + 1 < chars.len()
                && (chars[idx + 1].is_ascii_digit() || ('０'..='９').contains(&chars[idx + 1]));
            if prev_digit && next_digit { '-' } else { ch }
        } else {
            ch
        };
        for n in std::iter::once(mapped).nfkc() {
            if is_invisible_control(n) {
                continue;
            }
            if matches!(
                n,
                '\u{2212}' | '\u{2010}'..='\u{2015}' | '\u{FF0D}' | '\u{FE63}'
            ) {
                out.push('-');
            } else {
                out.push(n);
            }
        }
    }
    out.trim().to_string()
}

/// DPAPI で暗号化保存されるカスタム辞書（平文でのディスク保存は行わない）
#[derive(Default)]
pub struct EncryptedDictionary {
    /// 正規化済み単語（長い順に保持し最長一致を優先）
    terms: Vec<Zeroizing<String>>,
}

impl Drop for EncryptedDictionary {
    fn drop(&mut self) {
        self.clear();
    }
}

impl EncryptedDictionary {
    pub fn new() -> Self {
        Self { terms: Vec::new() }
    }

    pub fn clear(&mut self) {
        for term in &mut self.terms {
            term.zeroize();
        }
        self.terms.clear();
    }

    pub fn add_term(&mut self, term: &str) -> bool {
        let trimmed = normalize_dict_term(term);
        if trimmed.is_empty() {
            return false;
        }
        if self
            .terms
            .iter()
            .any(|t| t.as_str().eq_ignore_ascii_case(&trimmed))
        {
            return false;
        }
        self.terms.push(Zeroizing::new(trimmed));
        // 最長一致優先（バイト長降順）
        self.terms
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        true
    }

    pub fn remove_term(&mut self, term: &str) -> bool {
        let trimmed = normalize_dict_term(term);
        if let Some(pos) = self
            .terms
            .iter()
            .position(|t| t.as_str() == trimmed || t.as_str().eq_ignore_ascii_case(&trimmed))
        {
            let mut removed = self.terms.remove(pos);
            removed.zeroize();
            return true;
        }
        false
    }

    pub fn list_terms(&self) -> Vec<String> {
        self.terms.iter().map(|t| t.as_str().to_string()).collect()
    }

    pub fn len(&self) -> usize {
        self.terms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// 正規化済みテキストから辞書エントリを大文字小文字非区別・最長一致優先で検知する
    pub fn find_matches(&self, normalized_text: &str) -> Vec<DetectedSpan> {
        if self.terms.is_empty() || normalized_text.is_empty() {
            return Vec::new();
        }

        // ASCII小文字化した文字列と元バイト位置の対応を保持（Zeroizing で自動ゼロクリア）
        let lower_text = Zeroizing::new(normalized_text.to_ascii_lowercase());
        if lower_text.len() != normalized_text.len() {
            // to_ascii_lowercase は常にバイト長不変だが念のため整合チェック
            return Vec::new();
        }

        let mut spans = Vec::new();
        let mut occupied = vec![false; normalized_text.len()];

        for term in &self.terms {
            let pat = Zeroizing::new(term.as_str().to_ascii_lowercase());
            if pat.is_empty() {
                continue;
            }
            let mut search_from = 0usize;
            while search_from < lower_text.len() {
                let Some(rel_idx) = lower_text[search_from..].find(pat.as_str()) else {
                    break;
                };
                let start = search_from + rel_idx;
                let end = start + pat.len();
                if normalized_text.is_char_boundary(start) && normalized_text.is_char_boundary(end) {
                    let overlaps = occupied[start..end].iter().any(|&used| used);
                    if !overlaps {
                        for slot in &mut occupied[start..end] {
                            *slot = true;
                        }
                        spans.push(DetectedSpan {
                            start,
                            end,
                            category: "encrypted_dict",
                        });
                    }
                }
                search_from = end;
            }
        }
        spans
    }

    /// DPAPI (`CryptProtectData`) を用いて `dictionary.enc` へ原子的に暗号化保存する
    pub fn save_encrypted(&self, path: &Path) -> Result<(), String> {
        let mut payload = DictPayloadV1 {
            version: 1,
            terms: self.terms.iter().map(|t| t.as_str().to_string()).collect(),
        };
        let serialized = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| format!("暗号化辞書のシリアライズに失敗しました: {e}"))?,
        );
        for t in &mut payload.terms {
            t.zeroize();
        }
        let cipher = dpapi_protect(&serialized)?;

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("暗号化辞書ディレクトリの作成に失敗しました: {e}"))?;
        }

        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dictionary.enc"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| format!("一時辞書ファイルの作成に失敗しました: {e}"))?;
            if let Err(e) = f.write_all(&cipher) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("一時辞書ファイルの書き込みに失敗しました: {e}"));
            }
            if let Err(e) = f.sync_all() {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("一時辞書ファイルの同期に失敗しました: {e}"));
            }
        }

        if let Err(err) = atomic_replace_file(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        Ok(())
    }

    /// DPAPI (`CryptUnprotectData`) で `dictionary.enc` を復号ロードする
    pub fn load_encrypted(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let cipher = fs::read(path)
            .map_err(|e| format!("暗号化辞書ファイルの読み込みに失敗しました: {e}"))?;
        if cipher.is_empty() {
            return Err("暗号化辞書ファイルが 0 バイトに破損しています（フェイルクローズ）".to_string());
        }
        let plain = dpapi_unprotect(&cipher)?;
        let text = Zeroizing::new(
            String::from_utf8(plain.to_vec())
                .map_err(|_| "暗号化辞書のUTF-8デコードに失敗しました".to_string())?,
        );

        let mut dict = Self::new();
        if let Ok(mut payload) = serde_json::from_str::<DictPayloadV1>(&text) {
            if payload.version != 1 {
                for t in &mut payload.terms {
                    t.zeroize();
                }
                return Err(format!("未対応の辞書フォーマットバージョン: {}", payload.version));
            }
            for mut term in payload.terms {
                dict.add_term(&term);
                term.zeroize();
            }
        } else {
            // 旧改行フォーマットへの後方互換フォールバック
            for line in text.lines() {
                dict.add_term(line);
            }
        }
        Ok(dict)
    }
}

fn atomic_replace_file(src: &Path, dst: &Path) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        let mut src_w: Vec<u16> = src.as_os_str().encode_wide().collect();
        src_w.push(0);
        let mut dst_w: Vec<u16> = dst.as_os_str().encode_wide().collect();
        dst_w.push(0);
        MoveFileExW(
            PCWSTR(src_w.as_ptr()),
            PCWSTR(dst_w.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|e| format!("暗号化辞書の原子的置換に失敗しました: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst).map_err(|e| format!("暗号化辞書の原子的置換に失敗しました: {e}"))
    }
}

#[cfg(windows)]
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.is_empty() {
        return Ok(Vec::new());
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| "辞書データが大きすぎます".to_string())?,
        pbData: plain.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("DPAPI暗号化(CryptProtectData)に失敗しました: {e}"))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = slice.to_vec();
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
        Ok(result)
    }
}

#[cfg(windows)]
fn dpapi_unprotect(cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if cipher.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).map_err(|_| "暗号化データが大きすぎます".to_string())?,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("DPAPI復号(CryptUnprotectData)に失敗しました: {e}"))?;

        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let mut result = Zeroizing::new(slice.to_vec());
        // OS側の一時復号領域もゼロクリアしてから解放
        std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
        let _ = &mut result;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_dictionary_encrypts_on_disk_and_matches_longest_first() {
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_dict_test_{}",
            std::process::id()
        ));
        let path = dir.join("dictionary.enc");

        let mut dict = EncryptedDictionary::new();
        dict.add_term("黒塗株式会社");
        dict.add_term("黒塗");
        dict.add_term("極秘\u{200B}プロジェクトApollo");
        dict.add_term("Line1\nLine2Secret");
        dict.add_term("社内\u{2212}シークレット");
        dict.save_encrypted(&path).expect("dpapi save");

        let raw_on_disk = fs::read(&path).expect("read encrypted file");
        assert!(
            !raw_on_disk.windows("黒塗株式会社".len()).any(|w| w == "黒塗株式会社".as_bytes()),
            "暗号化ファイル内に平文が含まれてはいけません"
        );
        assert!(
            !raw_on_disk.windows("Apollo".len()).any(|w| w == b"Apollo"),
            "暗号化ファイル内に平文が含まれてはいけません"
        );

        let loaded = EncryptedDictionary::load_encrypted(&path).expect("dpapi load");
        // 改行入り・ダッシュ入り登録語が分裂せず5エントリで復元されること (C-03/#19是正)
        assert_eq!(loaded.len(), 5);

        // ゼロ幅文字除去正規化＋大文字小文字非区別マッチ＋ダッシュ表記揺れ統一マッチ
        let text = "取引先の黒塗株式会社が極秘プロジェクトapolloを担当し Line1\nLine2Secret と 社内-シークレット を保有。";
        let matches = loaded.find_matches(text);
        assert!(matches.iter().any(|m| &text[m.start..m.end] == "黒塗株式会社"));
        assert!(matches.iter().any(|m| &text[m.start..m.end] == "極秘プロジェクトapollo"));
        assert!(matches.iter().any(|m| &text[m.start..m.end] == "Line1\nLine2Secret"));
        assert!(matches.iter().any(|m| &text[m.start..m.end] == "社内-シークレット"));

        // 0バイト破損ファイルおよび不正暗号バイト読み込み時はフェイルクローズ（エラー返却）すること (#7 / M-05)
        fs::write(&path, b"").expect("write empty corrupt");
        assert!(EncryptedDictionary::load_encrypted(&path).is_err());

        fs::write(&path, b"CORRUPTED_CIPHER_BYTES").expect("write corrupt");
        assert!(EncryptedDictionary::load_encrypted(&path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
