use crate::core::detector_ai::DetectedSpan;
use std::fs;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
use windows::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::Cryptography::{
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData,
    },
};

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
        let normalized: String = term.nfkc().collect();
        let trimmed = normalized.trim().to_string();
        if trimmed.is_empty() {
            return false;
        }
        if self.terms.iter().any(|t| t.as_str() == trimmed) {
            return false;
        }
        self.terms.push(Zeroizing::new(trimmed));
        // 最長一致優先（バイト長降順）
        self.terms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        true
    }

    pub fn remove_term(&mut self, term: &str) -> bool {
        let normalized: String = term.nfkc().collect();
        let trimmed = normalized.trim();
        if let Some(pos) = self.terms.iter().position(|t| t.as_str() == trimmed) {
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

    /// 正規化済みテキストから辞書エントリを最長一致優先で検知する
    pub fn find_matches(&self, normalized_text: &str) -> Vec<DetectedSpan> {
        if self.terms.is_empty() || normalized_text.is_empty() {
            return Vec::new();
        }
        let mut spans = Vec::new();
        let mut occupied = vec![false; normalized_text.len()];

        for term in &self.terms {
            let pat = term.as_str();
            let mut search_from = 0usize;
            while search_from < normalized_text.len() {
                let Some(rel_idx) = normalized_text[search_from..].find(pat) else {
                    break;
                };
                let start = search_from + rel_idx;
                let end = start + pat.len();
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
                search_from = end;
            }
        }
        spans
    }

    /// DPAPI (`CryptProtectData`) を用いて `dictionary.enc` へ暗号化保存する
    pub fn save_encrypted(&self, path: &Path) -> Result<(), String> {
        let joined = self
            .terms
            .iter()
            .map(|t| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let mut plain = Zeroizing::new(joined.into_bytes());
        let cipher = dpapi_protect(&plain)?;
        plain.zeroize();

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("暗号化辞書ディレクトリの作成に失敗しました: {e}"))?;
        }
        fs::write(path, cipher)
            .map_err(|e| format!("暗号化辞書ファイルの保存に失敗しました: {e}"))?;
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
            return Ok(Self::new());
        }
        let plain = dpapi_unprotect(&cipher)?;
        let text = Zeroizing::new(
            String::from_utf8(plain.to_vec())
                .map_err(|_| "暗号化辞書のUTF-8デコードに失敗しました".to_string())?,
        );
        let mut dict = Self::new();
        for line in text.lines() {
            dict.add_term(line);
        }
        Ok(dict)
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
        dict.add_term("極秘プロジェクトApollo");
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
        let text = "取引先の黒塗株式会社が極秘プロジェクトApolloを担当します。";
        let matches = loaded.find_matches(text);
        assert!(matches.iter().any(|m| &text[m.start..m.end] == "黒塗株式会社"));
        assert!(matches.iter().any(|m| &text[m.start..m.end] == "極秘プロジェクトApollo"));

        let _ = fs::remove_dir_all(&dir);
    }
}
