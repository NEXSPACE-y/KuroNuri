use crate::core::detector_ai::{DetectedSpan, DetectorError};
use crate::core::text_masker::{is_combining_cluster_continuation, is_invisible_or_zero_width};
use serde::de::{Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

const MAX_DICT_MATCH_SPANS: usize = 100_000;
#[cfg(windows)]
const KURONURI_DICT_DPAPI_ENTROPY: &[u8] = b"KuroNuri-Dict-DPAPI-v2-Local-Entropy";

static DICT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
use windows::core::PCWSTR;
#[cfg(windows)]
use windows::Win32::{
    Foundation::{HLOCAL, LocalFree},
    Security::Cryptography::{
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData,
    },
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, MoveFileExW,
    },
};

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct SecretTerm(String);

impl SecretTerm {
    fn zeroize_inner(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretTerm {
    fn drop(&mut self) {
        self.zeroize_inner();
    }
}

struct ZeroizingBufWriter(Zeroizing<Vec<u8>>);

impl ZeroizingBufWriter {
    fn with_capacity(cap: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(cap)))
    }
}

impl Write for ZeroizingBufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + buf.len() > self.0.capacity() {
            let new_cap = (self.0.len() + buf.len()).max(self.0.capacity().saturating_mul(2)).max(256);
            let mut next = Vec::with_capacity(new_cap);
            next.extend_from_slice(&self.0);
            self.0.zeroize();
            *self.0 = next;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn deserialize_bounded_terms<'de, D>(deserializer: D) -> Result<Vec<SecretTerm>, D::Error>
where
    D: Deserializer<'de>,
{
    struct BoundedTermsVisitor;

    impl<'de> Visitor<'de> for BoundedTermsVisitor {
        type Value = Vec<SecretTerm>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(formatter, "最大 {MAX_DICT_ENTRIES} 件までの辞書エントリ配列")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let cap = seq.size_hint().unwrap_or(0).min(MAX_DICT_ENTRIES);
            let mut terms = Vec::with_capacity(cap);
            while let Some(item) = seq.next_element::<SecretTerm>()? {
                if item.0.len() > MAX_RAW_DICT_TERM_BYTES {
                    return Err(serde::de::Error::custom(format!(
                        "辞書語句が上限 ({MAX_RAW_DICT_TERM_BYTES} バイト) を超えているため拒否しました"
                    )));
                }
                if terms.len() >= MAX_DICT_ENTRIES {
                    return Err(serde::de::Error::custom(format!(
                        "辞書登録数が上限 ({MAX_DICT_ENTRIES} 件) を超えているため拒否しました"
                    )));
                }
                terms.push(item);
            }
            Ok(terms)
        }
    }

    deserializer.deserialize_seq(BoundedTermsVisitor)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DictPayloadV1 {
    version: u32,
    #[serde(deserialize_with = "deserialize_bounded_terms")]
    terms: Vec<SecretTerm>,
}

impl Drop for DictPayloadV1 {
    fn drop(&mut self) {
        self.terms.clear();
    }
}

fn is_dash_or_minus(ch: char) -> bool {
    matches!(
        ch,
        '\u{2212}' | '\u{2010}'..='\u{2015}' | '\u{FF0D}' | '\u{FE63}'
    )
}

fn push_str_zeroizing(buf: &mut Zeroizing<String>, s: &str) {
    if s.is_empty() {
        return;
    }
    if buf.len() + s.len() > buf.capacity() {
        let needed = buf.len() + s.len();
        let new_cap = (buf.capacity().saturating_mul(2)).max(needed).max(32);
        let mut next = Zeroizing::new(String::with_capacity(new_cap));
        next.push_str(buf);
        next.push_str(s);
        *buf = next;
    } else {
        buf.push_str(s);
    }
}

/// 辞書語登録・検索共通の正規化（不可視制御文字先行除去＋ダッシュ統一＋結合クラスタNFKC＋トリム）
pub fn normalize_dict_term(term: &str) -> Zeroizing<String> {
    let mut codes: Zeroizing<Vec<u32>> = Zeroizing::new(Vec::with_capacity(term.len()));
    for ch in term.chars() {
        if is_invisible_or_zero_width(ch) {
            continue;
        }
        codes.push(ch as u32);
    }

    for idx in 0..codes.len() {
        let Some(ch) = char::from_u32(codes[idx]) else {
            continue;
        };
        if is_dash_or_minus(ch) {
            codes[idx] = '-' as u32;
        } else if matches!(ch, '\u{30FC}' | '\u{FF70}') {
            let prev_digit = idx > 0
                && char::from_u32(codes[idx - 1])
                    .is_some_and(|c| c.is_ascii_digit() || ('０'..='９').contains(&c));
            let next_digit = idx + 1 < codes.len()
                && char::from_u32(codes[idx + 1])
                    .is_some_and(|c| c.is_ascii_digit() || ('０'..='９').contains(&c));
            if prev_digit && next_digit {
                codes[idx] = '-' as u32;
            }
        }
    }

    let mut out = Zeroizing::new(String::with_capacity(term.len()));
    let mut cluster = Zeroizing::new(String::with_capacity(16));
    let mut i = 0usize;
    while i < codes.len() {
        let start_i = i;
        i += 1;
        while i < codes.len()
            && char::from_u32(codes[i]).is_some_and(is_combining_cluster_continuation)
        {
            i += 1;
        }
        cluster.clear();
        for &code in &codes[start_i..i] {
            if let Some(c) = char::from_u32(code) {
                push_str_zeroizing(&mut cluster, c.encode_utf8(&mut [0u8; 4]));
            }
        }
        for n in cluster.nfkc() {
            if is_invisible_or_zero_width(n) {
                continue;
            }
            let mapped = if is_dash_or_minus(n) { '-' } else { n };
            let mut buf = [0u8; 4];
            let encoded = mapped.encode_utf8(&mut buf);
            push_str_zeroizing(&mut out, encoded);
        }
    }

    while out.ends_with(char::is_whitespace) {
        out.pop();
    }
    let lead = out.len().saturating_sub(out.trim_start().len());
    if lead > 0 {
        let mut trimmed = Zeroizing::new(String::with_capacity(out.len() - lead));
        trimmed.push_str(&out[lead..]);
        trimmed
    } else {
        out
    }
}

pub const MAX_DICT_ENTRIES: usize = 2_000;
pub const MAX_DICT_TERM_BYTES: usize = 256;
const MAX_RAW_DICT_TERM_BYTES: usize = 4 * 1024;
const MAX_DICT_FILE_BYTES: u64 = 4 * 1024 * 1024;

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

    pub fn clone_protected(&self) -> Self {
        Self {
            terms: self.terms.clone(),
        }
    }

    fn try_insert_unsorted(&mut self, term: &str) -> Result<bool, String> {
        if term.len() > MAX_RAW_DICT_TERM_BYTES {
            return Err(format!(
                "辞書単語の入力サイズが上限 ({MAX_RAW_DICT_TERM_BYTES} バイト) を超えています"
            ));
        }
        let trimmed = normalize_dict_term(term);
        if trimmed.is_empty() {
            return Ok(false);
        }
        if trimmed.len() > MAX_DICT_TERM_BYTES {
            return Err(format!(
                "辞書単語の長さが上限 ({MAX_DICT_TERM_BYTES} バイト) を超えています"
            ));
        }
        if self
            .terms
            .iter()
            .any(|t| t.as_str().eq_ignore_ascii_case(trimmed.as_str()))
        {
            return Ok(false);
        }
        if self.terms.len() >= MAX_DICT_ENTRIES {
            return Err(format!(
                "辞書登録数が上限 ({MAX_DICT_ENTRIES} 件) に達しています"
            ));
        }
        self.terms.push(trimmed);
        Ok(true)
    }

    fn sort_terms(&mut self) {
        // 最長一致優先（バイト長降順）
        self.terms
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    }

    pub fn try_add_term(&mut self, term: &str) -> Result<bool, String> {
        let added = self.try_insert_unsorted(term)?;
        if added {
            self.sort_terms();
        }
        Ok(added)
    }

    pub fn add_term(&mut self, term: &str) -> bool {
        self.try_add_term(term).unwrap_or(false)
    }

    pub fn remove_term(&mut self, term: &str) -> bool {
        if term.len() > MAX_RAW_DICT_TERM_BYTES {
            return false;
        }
        let trimmed = normalize_dict_term(term);
        if let Some(pos) = self.terms.iter().position(|t| {
            t.as_str() == trimmed.as_str() || t.as_str().eq_ignore_ascii_case(trimmed.as_str())
        }) {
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

    /// テスト用: 正規化済みテキストから辞書エントリを大文字小文字非区別・網羅的に検知する
    #[cfg(test)]
    pub fn find_matches(&self, normalized_text: &str) -> Vec<DetectedSpan> {
        match self.find_matches_impl(normalized_text, None) {
            Ok(spans) => spans,
            Err(_) => Vec::new(),
        }
    }

    /// タイムアウト監視およびメモリ上限付きで辞書エントリを検知する（フェイルクローズ対応）
    pub fn find_matches_checked(
        &self,
        normalized_text: &str,
        timeout: Duration,
    ) -> Result<Vec<DetectedSpan>, DetectorError> {
        self.find_matches_impl(normalized_text, Some(timeout))
    }

    fn find_matches_impl(
        &self,
        normalized_text: &str,
        timeout: Option<Duration>,
    ) -> Result<Vec<DetectedSpan>, DetectorError> {
        if let Some(limit) = timeout {
            if limit.is_zero() {
                return Err(DetectorError::TimeoutFailClosed {
                    elapsed_ms: 0,
                    limit_ms: 0,
                });
            }
        }
        if self.terms.is_empty() || normalized_text.is_empty() {
            return Ok(Vec::new());
        }

        let started = Instant::now();
        // ASCII小文字化した文字列と元バイト位置の対応を保持（Zeroizing で自動ゼロクリア）
        let lower_text = Zeroizing::new(normalized_text.to_ascii_lowercase());
        if lower_text.len() != normalized_text.len() {
            // to_ascii_lowercase は常にバイト長不変だが念のため整合チェック
            return Ok(Vec::new());
        }

        let mut spans: Vec<DetectedSpan> = Vec::new();
        let mut covered: Vec<(usize, usize)> = Vec::new();
        let mut iter_count = 0usize;

        for term in &self.terms {
            if let Some(limit) = timeout {
                let elapsed = started.elapsed();
                if elapsed > limit {
                    return Err(DetectorError::TimeoutFailClosed {
                        elapsed_ms: elapsed.as_millis(),
                        limit_ms: limit.as_millis() as u64,
                    });
                }
            }
            let pat = Zeroizing::new(term.as_str().to_ascii_lowercase());
            if pat.is_empty() {
                continue;
            }
            let pat_len = pat.len();
            let mut term_ranges: Vec<(usize, usize)> = Vec::new();
            let mut search_from = 0usize;

            while search_from < lower_text.len() {
                iter_count += 1;
                if iter_count & 1023 == 0 {
                    if let Some(limit) = timeout {
                        let elapsed = started.elapsed();
                        if elapsed > limit {
                            return Err(DetectorError::TimeoutFailClosed {
                                elapsed_ms: elapsed.as_millis(),
                                limit_ms: limit.as_millis() as u64,
                            });
                        }
                    }
                }

                // 既存のより長い一致区間に完全に包含される範囲は O(log C) でスキップ
                let idx_cov = covered.partition_point(|&(cs, _)| cs <= search_from);
                if idx_cov > 0 {
                    let (_, ce) = covered[idx_cov - 1];
                    if ce > search_from && ce.saturating_sub(search_from) >= pat_len {
                        let mut skip_to = ce - pat_len + 1;
                        while skip_to < lower_text.len() && !lower_text.is_char_boundary(skip_to) {
                            skip_to += 1;
                        }
                        if skip_to > search_from {
                            search_from = skip_to;
                            continue;
                        }
                    }
                }

                let Some(rel_idx) = lower_text[search_from..].find(pat.as_str()) else {
                    break;
                };
                let start = search_from + rel_idx;
                let end = start + pat_len;
                let contained = covered
                    .partition_point(|&(cs, _)| cs <= start)
                    .checked_sub(1)
                    .is_some_and(|pos| covered[pos].1 >= end);
                if !contained
                    && normalized_text.is_char_boundary(start)
                    && normalized_text.is_char_boundary(end)
                {
                    spans.push(DetectedSpan {
                        start,
                        end,
                        category: "encrypted_dict",
                    });
                    if let Some(last) = term_ranges.last_mut() {
                        if start < last.1 {
                            last.1 = last.1.max(end);
                        } else {
                            term_ranges.push((start, end));
                        }
                    } else {
                        term_ranges.push((start, end));
                    }
                    if spans.len() >= MAX_DICT_MATCH_SPANS * 2 {
                        compact_dict_spans(&mut spans);
                        if spans.len() > MAX_DICT_MATCH_SPANS {
                            return Err(DetectorError::NumericalFailClosed(
                                "暗号化辞書の一致スパン数が上限を超過したためフェイルクローズしました",
                            ));
                        }
                    }
                }
                let step = lower_text[start..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                search_from = start + step;
            }

            if !term_ranges.is_empty() {
                covered.extend(term_ranges);
                merge_covered_intervals(&mut covered);
            }
        }
        if spans.len() > MAX_DICT_MATCH_SPANS {
            compact_dict_spans(&mut spans);
            if spans.len() > MAX_DICT_MATCH_SPANS {
                return Err(DetectorError::NumericalFailClosed(
                    "暗号化辞書の一致スパン数が上限を超過したためフェイルクローズしました",
                ));
            }
        }
        Ok(spans)
    }

    /// DPAPI (`CryptProtectData`) を用いて `dictionary.enc` へ原子的に暗号化保存する
    pub fn save_encrypted(&self, path: &Path) -> Result<(), String> {
        let payload = DictPayloadV1 {
            version: 1,
            terms: self
                .terms
                .iter()
                .map(|t| SecretTerm(t.as_str().to_string()))
                .collect(),
        };
        let mut writer = ZeroizingBufWriter::with_capacity(
            self.terms.len().saturating_mul(32).max(256),
        );
        serde_json::to_writer(&mut writer, &payload)
            .map_err(|e| format!("暗号化辞書のシリアライズに失敗しました: {e}"))?;
        drop(payload);
        let cipher = dpapi_protect(&writer.0)?;
        drop(writer);

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .map_err(|e| format!("暗号化辞書ディレクトリの作成に失敗しました: {e}"))?;
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = DICT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.tmp.{}.{}.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dictionary.enc"),
            nanos,
            std::process::id(),
            seq
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| format!("一時辞書ファイルの作成に失敗しました: {e}"))?;
            if let Err(e) = f.write_all(&cipher) {
                drop(f);
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("一時辞書ファイルの書き込みに失敗しました: {e}"));
            }
            if let Err(e) = f.sync_all() {
                drop(f);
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

    /// DPAPI (`CryptUnprotectData`) で `dictionary.enc` を復号ロードする（TOCTOU 対策・厳格 JSON のみ許容）
    pub fn load_encrypted(path: &Path) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(
                    "暗号化辞書ファイルがシンボリックリンクのため読み込みを拒否しました（フェイルクローズ）"
                        .to_string(),
                );
            }
            Ok(meta) if !meta.is_file() => {
                return Err(
                    "暗号化辞書パスが通常ファイルではありません（フェイルクローズ）".to_string(),
                );
            }
            Ok(meta) if meta.len() > MAX_DICT_FILE_BYTES => {
                return Err(format!(
                    "暗号化辞書ファイルがサイズ上限 ({} MB) を超えています（フェイルクローズ）",
                    MAX_DICT_FILE_BYTES / (1024 * 1024)
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => {
                return Err(format!(
                    "暗号化辞書のメタデータ確認に失敗しました（フェイルクローズ）: {e}"
                ));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => {
                return Err(format!(
                    "暗号化辞書ファイルのオープンに失敗しました（フェイルクローズ）: {e}"
                ));
            }
        };

        let meta = file.metadata().map_err(|e| {
            format!("暗号化辞書のハンドル属性確認に失敗しました（フェイルクローズ）: {e}")
        })?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Err(
                    "暗号化辞書ファイルがリパースポイント（シンボリックリンク）のため読み込みを拒否しました（フェイルクローズ）"
                        .to_string(),
                );
            }
        }
        if !meta.is_file() {
            return Err(
                "暗号化辞書パスが通常ファイルではありません（フェイルクローズ）".to_string(),
            );
        }
        if meta.len() > MAX_DICT_FILE_BYTES {
            return Err(format!(
                "暗号化辞書ファイルがサイズ上限 ({} MB) を超えています（フェイルクローズ）",
                MAX_DICT_FILE_BYTES / (1024 * 1024)
            ));
        }

        let mut cipher = Vec::with_capacity((meta.len() as usize).min(MAX_DICT_FILE_BYTES as usize));
        file.take(MAX_DICT_FILE_BYTES + 1)
            .read_to_end(&mut cipher)
            .map_err(|e| format!("暗号化辞書ファイルの読み込みに失敗しました: {e}"))?;
        if (cipher.len() as u64) > MAX_DICT_FILE_BYTES {
            return Err(format!(
                "暗号化辞書ファイルの読み込みサイズが上限 ({} MB) を超えました（フェイルクローズ）",
                MAX_DICT_FILE_BYTES / (1024 * 1024)
            ));
        }
        if cipher.is_empty() {
            return Err("暗号化辞書ファイルが 0 バイトに破損しています（フェイルクローズ）".to_string());
        }
        let (mut plain, was_legacy) = dpapi_unprotect_with_mode(&cipher)?;
        let plain_vec = std::mem::take(&mut *plain);
        let text = Zeroizing::new(String::from_utf8(plain_vec).map_err(|e| {
            let mut bad = e.into_bytes();
            bad.zeroize();
            "暗号化辞書のUTF-8デコードに失敗しました".to_string()
        })?);

        let body = text.strip_prefix('\u{FEFF}').unwrap_or(text.as_str()).trim_start();
        if !body.starts_with('{') {
            return Err(
                "暗号化辞書のフォーマットが不正です（厳格 JSON 以外のレガシー形式は拒否されます）"
                    .to_string(),
            );
        }

        let mut payload = serde_json::from_str::<DictPayloadV1>(body)
            .map_err(|e| format!("暗号化辞書 JSON が破損しています（フェイルクローズ）: {e}"))?;
        if payload.version != 1 {
            return Err(format!("未対応の辞書フォーマットバージョン: {}", payload.version));
        }
        if was_legacy && payload.terms.is_empty() {
            return Err(
                "レガシー（エントロピー未保護）形式の空辞書はダウングレード消去防止のため拒否されました"
                    .to_string(),
            );
        }
        let mut dict = Self::new();
        let mut load_err: Option<String> = None;
        for term in payload.terms.drain(..) {
            if load_err.is_none() {
                if let Err(err) = dict.try_insert_unsorted(&term.0) {
                    load_err = Some(err);
                }
            }
        }
        if let Some(err) = load_err {
            return Err(err);
        }
        dict.sort_terms();
        if was_legacy && dict.terms.is_empty() {
            return Err(
                "レガシー（エントロピー未保護）形式の実質空辞書はダウングレード消去防止のため拒否されました"
                    .to_string(),
            );
        }
        if was_legacy {
            dict.save_encrypted(path)?;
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
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: KURONURI_DICT_DPAPI_ENTROPY.len() as u32,
        pbData: KURONURI_DICT_DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &in_blob,
            None,
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("DPAPI暗号化(CryptProtectData)に失敗しました: {e}"))?;

        if out_blob.pbData.is_null() {
            if out_blob.cbData == 0 {
                return Ok(Vec::new());
            }
            return Err("DPAPI暗号化出力ポインタが空です".to_string());
        }
        let len = out_blob.cbData as usize;
        let result = if len > 0 {
            std::slice::from_raw_parts(out_blob.pbData, len).to_vec()
        } else {
            Vec::new()
        };
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
        Ok(result)
    }
}

#[cfg(windows)]
fn dpapi_unprotect_with_entropy(
    cipher: &[u8],
    entropy: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if cipher.is_empty() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher.len()).map_err(|_| "暗号化データが大きすぎます".to_string())?,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let entropy_blob = entropy.map(|e| CRYPT_INTEGER_BLOB {
        cbData: e.len() as u32,
        pbData: e.as_ptr() as *mut u8,
    });
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            entropy_blob.as_ref().map(|b| b as *const CRYPT_INTEGER_BLOB),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
        .map_err(|e| format!("DPAPI復号(CryptUnprotectData)に失敗しました: {e}"))?;

        if out_blob.pbData.is_null() {
            if out_blob.cbData == 0 {
                return Ok(Zeroizing::new(Vec::new()));
            }
            return Err("DPAPI復号出力ポインタが空です".to_string());
        }
        let len = out_blob.cbData as usize;
        let mut result = Zeroizing::new(if len > 0 {
            std::slice::from_raw_parts(out_blob.pbData, len).to_vec()
        } else {
            Vec::new()
        });
        // OS側の一時復号領域を volatile ゼロクリア（DSE防止）してから解放
        for idx in 0..len {
            std::ptr::write_volatile(out_blob.pbData.add(idx), 0);
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
        let _ = &mut result;
        Ok(result)
    }
}

#[cfg(windows)]
fn dpapi_unprotect_with_mode(cipher: &[u8]) -> Result<(Zeroizing<Vec<u8>>, bool), String> {
    match dpapi_unprotect_with_entropy(cipher, Some(KURONURI_DICT_DPAPI_ENTROPY)) {
        Ok(plain) => Ok((plain, false)),
        Err(primary_err) => {
            // レガシー（エントロピー未設定）DPAPI へのフォールバック（非空・厳格 JSON のみ許容し自動アップグレード）
            dpapi_unprotect_with_entropy(cipher, None)
                .map(|plain| (plain, true))
                .map_err(|legacy_err| {
                    format!("{primary_err} / レガシー互換復号も失敗: {legacy_err}")
                })
        }
    }
}

#[cfg(not(windows))]
fn dpapi_protect(_plain: &[u8]) -> Result<Vec<u8>, String> {
    Err("暗号化辞書の DPAPI 保護は Windows 専用です".to_string())
}

#[cfg(not(windows))]
fn dpapi_unprotect_with_mode(_cipher: &[u8]) -> Result<(Zeroizing<Vec<u8>>, bool), String> {
    Err("暗号化辞書の DPAPI 復号は Windows 専用です".to_string())
}

fn merge_covered_intervals(intervals: &mut Vec<(usize, usize)>) {
    if intervals.len() <= 1 {
        return;
    }
    intervals.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut write_idx = 0usize;
    for read_idx in 1..intervals.len() {
        let (ns, ne) = intervals[read_idx];
        if ns < intervals[write_idx].1 {
            if ne > intervals[write_idx].1 {
                intervals[write_idx].1 = ne;
            }
        } else {
            write_idx += 1;
            intervals[write_idx] = (ns, ne);
        }
    }
    intervals.truncate(write_idx + 1);
}

fn compact_dict_spans(spans: &mut Vec<DetectedSpan>) {
    if spans.len() <= 1 {
        return;
    }
    spans.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));
    let mut write_idx = 0usize;
    for read_idx in 1..spans.len() {
        let s = spans[read_idx].start;
        let e = spans[read_idx].end;
        if s < spans[write_idx].end {
            if e > spans[write_idx].end {
                spans[write_idx].end = e;
            }
        } else {
            write_idx += 1;
            spans[write_idx] = spans[read_idx].clone();
        }
    }
    spans.truncate(write_idx + 1);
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

        // R10: 破損 JSON が旧改行フォーマットへフォールバックせずフェイルクローズすること
        #[cfg(windows)]
        {
            let broken_json = br#"{"version": 1, "terms": ["secret""#;
            let encrypted_broken = dpapi_protect(broken_json).expect("dpapi protect broken json");
            fs::write(&path, &encrypted_broken).expect("write broken json");
            assert!(EncryptedDictionary::load_encrypted(&path).is_err());
        }

        // R10: 部分重複語と連続オーバーラップ語がドロップされないこと
        let mut overlap_dict = EncryptedDictionary::new();
        overlap_dict.add_term("プロジェクトAlpha");
        overlap_dict.add_term("Alpha極秘");
        overlap_dict.add_term("XXXX_AB");
        overlap_dict.add_term("ABAB");

        let sample_overlap = "プロジェクトAlpha極秘 と XXXX_ABABAB";
        let ov_matches = overlap_dict.find_matches(sample_overlap);
        assert!(ov_matches.iter().any(|m| &sample_overlap[m.start..m.end] == "プロジェクトAlpha"));
        assert!(ov_matches.iter().any(|m| &sample_overlap[m.start..m.end] == "Alpha極秘"));
        assert!(ov_matches.iter().any(|m| &sample_overlap[m.start..m.end] == "XXXX_AB"));
        assert!(ov_matches.iter().any(|m| &sample_overlap[m.start..m.end] == "ABAB"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r14_dict_enforces_max_entries_and_max_term_bytes() {
        let mut dict = EncryptedDictionary::new();
        let too_long = "a".repeat(MAX_DICT_TERM_BYTES + 1);
        assert!(dict.try_add_term(&too_long).is_err());
        assert!(!dict.add_term(&too_long));

        let exact_max = "b".repeat(MAX_DICT_TERM_BYTES);
        assert_eq!(dict.try_add_term(&exact_max), Ok(true));
        dict.clear();

        for i in 0..MAX_DICT_ENTRIES {
            assert_eq!(dict.try_add_term(&format!("term-{i:04}")), Ok(true));
        }
        assert!(dict.try_add_term("term-overflow").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn r16_04_load_encrypted_fails_closed_on_oversized_or_excess_entries() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_dict_r16_04_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("dictionary.enc");

        // 1. 256B超の単語を含む既存辞書はサイレント欠落させずフェイルクローズ
        let oversized_term = "A".repeat(MAX_DICT_TERM_BYTES + 1);
        let payload_over = DictPayloadV1 {
            version: 1,
            terms: vec![SecretTerm(oversized_term)],
        };
        let cipher_over =
            dpapi_protect(&serde_json::to_vec(&payload_over).unwrap()).expect("dpapi over");
        fs::write(&path, cipher_over).expect("write over");
        assert!(EncryptedDictionary::load_encrypted(&path).is_err());

        // 2. 2000件超の単語を含む既存辞書もフェイルクローズ
        let excess_terms: Vec<SecretTerm> = (0..=MAX_DICT_ENTRIES)
            .map(|i| SecretTerm(format!("excess-{i:04}")))
            .collect();
        let payload_excess = DictPayloadV1 {
            version: 1,
            terms: excess_terms,
        };
        let cipher_excess =
            dpapi_protect(&serde_json::to_vec(&payload_excess).unwrap()).expect("dpapi excess");
        fs::write(&path, cipher_excess).expect("write excess");
        assert!(EncryptedDictionary::load_encrypted(&path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_05_load_encrypted_rejects_non_file_and_allows_missing_only() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_dict_r16_05_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = fs::create_dir_all(&dir);

        let missing = dir.join("missing_dictionary.enc");
        assert!(EncryptedDictionary::load_encrypted(&missing).is_ok());

        let err = EncryptedDictionary::load_encrypted(&dir)
            .err()
            .expect("directory path must fail closed");
        assert!(err.contains("通常ファイル"), "err={err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_08_dict_find_matches_bounds_overlapping_memory_and_enforces_timeout() {
        let mut dict = EncryptedDictionary::new();
        for len in 1..=50 {
            dict.try_add_term(&"a".repeat(len)).expect("add repeat");
        }
        let text = "a".repeat(1_000_000);
        let spans = dict
            .find_matches_checked(&text, Duration::from_secs(5))
            .expect("bounded overlapping match");
        assert!(!spans.is_empty());
        assert!(spans.len() <= MAX_DICT_MATCH_SPANS);

        let timeout_res = dict.find_matches_checked(&text, Duration::from_millis(0));
        assert!(matches!(
            timeout_res,
            Err(DetectorError::TimeoutFailClosed { .. })
        ));
    }

    #[test]
    fn r16_16_rejects_oversized_raw_term_and_oversized_dict_file() {
        let mut dict = EncryptedDictionary::new();
        // 不可視文字だらけで NFKC/除去後に 3B へ縮むが、生入力が 15KB (>4096B) の語は事前拒否
        let raw_bomb = format!("{}abc", "\u{200B}".repeat(5_000));
        assert!(
            dict.try_add_term(&raw_bomb).is_err(),
            "Oversized raw term before normalization must be rejected"
        );

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "kuronuri_dict_r16_16_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("dictionary.enc");
        fs::write(&path, vec![0xAAu8; 4 * 1024 * 1024 + 1]).expect("write large file");
        let err = EncryptedDictionary::load_encrypted(&path)
            .err()
            .expect("oversized dict file must fail closed before fs::read");
        assert!(err.contains("上限"), "err={err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r16_22_secret_term_zeroizes_on_drop_and_partial_json_parse_fails_closed() {
        let payload = DictPayloadV1 {
            version: 1,
            terms: vec![SecretTerm("SecretAlpha".to_string()), SecretTerm("SecretBeta".to_string())],
        };
        let json = serde_json::to_string(&payload).expect("serialize SecretTerm payload");
        let parsed: DictPayloadV1 = serde_json::from_str(&json).expect("round-trip SecretTerm");
        assert_eq!(parsed.terms.len(), 2);
        assert_eq!(parsed.terms[0].0, "SecretAlpha");

        // パース途中で不正要素に遭遇した場合も部分構築された要素が SecretTerm::drop で解放消去され、フェイルクローズする
        let partial_corrupt = r#"{"version":1,"terms":["SecretAlpha","SecretBeta",123]}"#;
        assert!(serde_json::from_str::<DictPayloadV1>(partial_corrupt).is_err());

        let mut st = SecretTerm("TopSecretDictTerm".to_string());
        st.zeroize_inner();
        assert!(st.0.is_empty());
    }

    #[test]
    fn r16_08_non_overlapping_and_adjacent_dict_matches_fail_closed_fast() {
        let mut dict = EncryptedDictionary::new();
        dict.try_add_term("a").expect("add single char");

        for input in ["a ".repeat(120_000), "a".repeat(120_000)] {
            let started = std::time::Instant::now();
            let res = dict.find_matches_checked(&input, Duration::from_secs(2));
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(2),
                "re-sort blowup elapsed={elapsed:?}"
            );
            assert!(
                matches!(res, Err(DetectorError::NumericalFailClosed(_))),
                "expected fail-closed span limit error, got {res:?}"
            );
        }
    }

    #[test]
    fn r16_08_mixed_non_overlapping_and_overlapping_matches_stay_fast() {
        let mut dict = EncryptedDictionary::new();
        dict.try_add_term("bbb").expect("add bbb");
        dict.try_add_term("aa").expect("add aa");

        let input = format!("{}{}", "bbb ".repeat(99_998), "a".repeat(10_000));
        let started = std::time::Instant::now();
        let res = dict.find_matches_checked(&input, Duration::from_secs(2));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "mixed compaction blowup elapsed={elapsed:?}"
        );
        let spans = res.expect("compacted mixed spans fit within limit");
        assert!(
            spans.len() <= MAX_DICT_MATCH_SPANS,
            "spans exceeded MAX_DICT_MATCH_SPANS: {}",
            spans.len()
        );
    }

    #[test]
    fn r25_aud_dict_strict_json_legacy_entropy_adj_merge_and_remove_guard() {
        // merge_covered_intervals は隣接 [0..3], [3..6] を結合せず、重複のみ結合すること
        let mut intervals = vec![(0usize, 3usize), (3, 6), (5, 9)];
        merge_covered_intervals(&mut intervals);
        assert_eq!(intervals, vec![(0, 3), (3, 9)]);

        // remove_term の過大入力拒否
        let mut dict = EncryptedDictionary::new();
        dict.try_add_term("AlphaSecret").expect("add");
        let huge = "X".repeat(MAX_RAW_DICT_TERM_BYTES + 1);
        assert!(!dict.remove_term(&huge));

        // レガシー非エントロピー DPAPI の厳格 JSON（BOMあり）は許容し、非 JSON 行テキストは拒否すること
        #[cfg(windows)]
        {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "kuronuri_dict_r25_{}_{}",
                std::process::id(),
                nanos
            ));
            let _ = fs::create_dir_all(&dir);
            let path = dir.join("dictionary.enc");

            // 無エントロピーで平文行テキスト -> 拒否
            let in_bytes = b"plain-line-secret\nsecond-line";
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: in_bytes.len() as u32,
                pbData: in_bytes.as_ptr() as *mut u8,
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
                .expect("legacy protect");
                let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
                fs::write(&path, slice).expect("write legacy non-json");
                let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
            }
            assert!(
                EncryptedDictionary::load_encrypted(&path).is_err(),
                "plaintext line format fallback must be rejected"
            );

            // 無エントロピー + UTF-8 BOM JSON -> 許容
            let json_bom = "\u{FEFF}{\"version\":1,\"terms\":[\"LegacyBomSecret\"]}".as_bytes();
            let in_blob2 = CRYPT_INTEGER_BLOB {
                cbData: json_bom.len() as u32,
                pbData: json_bom.as_ptr() as *mut u8,
            };
            let mut out_blob2 = CRYPT_INTEGER_BLOB::default();
            unsafe {
                CryptProtectData(
                    &in_blob2,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_blob2,
                )
                .expect("legacy json protect");
                let slice = std::slice::from_raw_parts(out_blob2.pbData, out_blob2.cbData as usize);
                fs::write(&path, slice).expect("write legacy json");
                let _ = LocalFree(HLOCAL(out_blob2.pbData as *mut core::ffi::c_void));
            }
            let loaded = EncryptedDictionary::load_encrypted(&path).expect("load legacy bom json");
            assert_eq!(loaded.list_terms(), vec!["LegacyBomSecret".to_string()]);

            // [B-H01]: ロード後に専用エントロピー形式へ自動移行済みであること
            let disk_after = fs::read(&path).expect("read migrated dict");
            let (_, was_legacy_after) =
                dpapi_unprotect_with_mode(&disk_after).expect("unprotect migrated");
            assert!(!was_legacy_after, "legacy dict must auto-migrate to entropy-protected DPAPI");

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn r30_aud2_dict_adjacent_range_and_legacy_downgrade_guard() {
        // [B-M01]: 隣接一致 "ABC" + "ABC" が誤融合せず、重複跨ぎの "CA" を隠さないこと
        let mut dict = EncryptedDictionary::new();
        dict.try_add_term("ABC").expect("add ABC");
        dict.try_add_term("CA").expect("add CA");
        let spans = dict
            .find_matches_checked("ABCABC", Duration::from_secs(2))
            .expect("find adjacent + overlap");
        assert!(
            spans.iter().any(|s| s.start == 2 && s.end == 4),
            "Overlapping 'CA' after adjacent 'ABC' was suppressed: {spans:?}"
        );

        // [B-H01]: レガシー無エントロピー DPAPI の空辞書消去攻撃を拒否すること
        #[cfg(windows)]
        {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "kuronuri_dict_r30_{}_{}",
                std::process::id(),
                nanos
            ));
            let _ = fs::create_dir_all(&dir);
            let path = dir.join("dictionary.enc");

            let empty_json = b"{\"version\":1,\"terms\":[]}";
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: empty_json.len() as u32,
                pbData: empty_json.as_ptr() as *mut u8,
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
                .expect("legacy empty protect");
                let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
                fs::write(&path, slice).expect("write legacy empty");
                let _ = LocalFree(HLOCAL(out_blob.pbData as *mut core::ffi::c_void));
            }
            let err = EncryptedDictionary::load_encrypted(&path)
                .err()
                .expect("legacy empty downgrade must be rejected");
            assert!(err.contains("ダウングレード"), "err={err}");

            // [B-H1 (Audit 3)]: 空白・不可視文字のみの要素を含むレガシー辞書も拒否し上書きしないこと
            let whitespace_json = "{\"version\":1,\"terms\":[\"   \",\"\\u200B\"]}".as_bytes();
            let in_ws = CRYPT_INTEGER_BLOB {
                cbData: whitespace_json.len() as u32,
                pbData: whitespace_json.as_ptr() as *mut u8,
            };
            let mut out_ws = CRYPT_INTEGER_BLOB::default();
            let raw_before = unsafe {
                CryptProtectData(
                    &in_ws,
                    None,
                    None,
                    None,
                    None,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out_ws,
                )
                .expect("legacy whitespace protect");
                let slice = std::slice::from_raw_parts(out_ws.pbData, out_ws.cbData as usize);
                let vec_copy = slice.to_vec();
                fs::write(&path, &vec_copy).expect("write legacy whitespace");
                let _ = LocalFree(HLOCAL(out_ws.pbData as *mut core::ffi::c_void));
                vec_copy
            };
            let err_ws = EncryptedDictionary::load_encrypted(&path)
                .err()
                .expect("legacy whitespace-only dict must be rejected");
            assert!(err_ws.contains("ダウングレード"), "err={err_ws}");
            let raw_after = fs::read(&path).expect("read after rejected legacy whitespace");
            assert_eq!(raw_after, raw_before, "rejected legacy dict must not overwrite file");

            let _ = fs::remove_dir_all(&dir);
        }
    }
}
