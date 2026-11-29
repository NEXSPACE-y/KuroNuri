use crate::core::detector_ai::{
    AdditiveSpanDetector, BuiltinAiDetector, DetectedSpan, DetectorConfig, DetectorError,
};
use crate::core::unmask_vault::UnmaskVault;
use crate::storage::encrypted_dict::EncryptedDictionary;
use regex::Regex;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaskError {
    AiFailClosed(DetectorError),
    VaultError(String),
}

impl std::fmt::Display for MaskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AiFailClosed(e) => write!(f, "セキュリティ安全装置(フェイルクローズ): {e}"),
            Self::VaultError(e) => write!(f, "Vault エラー: {e}"),
        }
    }
}

impl std::error::Error for MaskError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskResult {
    pub masked_text: String,
    pub masked_count: usize,
    pub categories: Vec<String>,
}

/// NFKC正規化＋不可視制御文字除去後の文字列と、元文字列への正確なUTF-8バイト写像
pub struct NormalizedMapping {
    pub normalized: String,
    /// normalized の各バイト位置に対応する元テキスト開始バイト位置（長さ = normalized.len() + 1）
    byte_start_map: Vec<usize>,
    /// normalized の各バイト位置に対応する元テキスト終了バイト位置（長さ = normalized.len() + 1）
    byte_end_map: Vec<usize>,
}

impl NormalizedMapping {
    pub fn build(original: &str) -> Self {
        let mut normalized = String::with_capacity(original.len());
        let mut byte_start_map = Vec::with_capacity(original.len() + 1);
        let mut byte_end_map = Vec::with_capacity(original.len() + 1);

        for (orig_start, ch) in original.char_indices() {
            let orig_end = orig_start + ch.len_utf8();
            if is_invisible_or_zero_width(ch) {
                continue;
            }
            for norm_ch in std::iter::once(ch).nfkc() {
                if is_invisible_or_zero_width(norm_ch) {
                    continue;
                }
                let mut buf = [0u8; 4];
                let encoded = norm_ch.encode_utf8(&mut buf);
                for _ in encoded.as_bytes() {
                    byte_start_map.push(orig_start);
                    byte_end_map.push(orig_end);
                }
                normalized.push(norm_ch);
            }
        }
        byte_start_map.push(original.len());
        byte_end_map.push(original.len());

        Self {
            normalized,
            byte_start_map,
            byte_end_map,
        }
    }

    /// 正規化後バイト範囲 [norm_start, norm_end) を元文字列の有効な UTF-8 境界範囲へ変換する
    pub fn to_original_span(&self, original: &str, norm_start: usize, norm_end: usize) -> Option<(usize, usize)> {
        if norm_start >= norm_end || norm_end > self.normalized.len() {
            return None;
        }
        let orig_start = *self.byte_start_map.get(norm_start)?;
        let orig_end = *self.byte_end_map.get(norm_end - 1)?;
        if orig_start < orig_end
            && orig_end <= original.len()
            && original.is_char_boundary(orig_start)
            && original.is_char_boundary(orig_end)
        {
            Some((orig_start, orig_end))
        } else {
            None
        }
    }
}

fn is_invisible_or_zero_width(ch: char) -> bool {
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

struct RegexBank {
    pem_key: Regex,
    jwt: Regex,
    api_secret: Regex,
    email: Regex,
    ipv6: Regex,
    ipv4: Regex,
    phone: Regex,
    card_candidate: Regex,
    mynumber_candidate: Regex,
}

static REGEX_BANK: OnceLock<RegexBank> = OnceLock::new();

fn regex_bank() -> &'static RegexBank {
    REGEX_BANK.get_or_init(|| RegexBank {
        pem_key: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("pem regex"),
        jwt: Regex::new(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
            .expect("jwt regex"),
        api_secret: Regex::new(
            r"(?x)
            (?:Bearer\s+[A-Za-z0-9._~+/=-]{16,})
            | (?:\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b)
            | (?:\bgh[pousr]_[A-Za-z0-9]{20,}\b)
            | (?:\bgithub_pat_[A-Za-z0-9_]{20,}\b)
            | (?:\bAKIA[0-9A-Z]{16}\b)
            | (?:\bAIza[0-9A-Za-z_-]{30,}\b)
            ",
        )
        .expect("api_secret regex"),
        email: Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
            .expect("email regex"),
        ipv6: Regex::new(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b").expect("ipv6 regex"),
        ipv4: Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("ipv4 regex"),
        phone: Regex::new(
            r"(?:\+\d{1,3}[-\s]?\d{1,4}[-\s]?\d{1,4}[-\s]?\d{3,4})|(?:\b0\d{1,4}-\d{1,4}-\d{3,4}\b)|(?:\b0[5789]0\d{8}\b)|(?:\b0\d{9}\b)",
        )
        .expect("phone regex"),
        card_candidate: Regex::new(r"\b(?:\d[ -]?){13,19}\b").expect("card regex"),
        mynumber_candidate: Regex::new(r"\b(?:\d{12}|\d{4}-\d{4}-\d{4})\b")
            .expect("mynumber regex"),
    })
}

fn luhn_valid(digits: &str) -> bool {
    let nums: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if nums.len() < 13 || nums.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &d in nums.iter().rev() {
        let mut val = d;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

fn valid_ipv4(candidate: &str) -> bool {
    let parts: Vec<&str> = candidate.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// 1. 正規表現層（NFKC正規化済みテキストに対して実行）
pub fn detect_regex_spans(normalized_text: &str) -> Vec<DetectedSpan> {
    let bank = regex_bank();
    let mut spans = Vec::new();

    for m in bank.pem_key.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_pem_key",
        });
    }
    for m in bank.jwt.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_jwt",
        });
    }
    for m in bank.api_secret.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_api_secret",
        });
    }
    for m in bank.email.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_email",
        });
    }
    for m in bank.ipv6.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_ipv6",
        });
    }
    for m in bank.ipv4.find_iter(normalized_text) {
        if valid_ipv4(m.as_str()) {
            spans.push(DetectedSpan {
                start: m.start(),
                end: m.end(),
                category: "regex_ipv4",
            });
        }
    }
    for m in bank.phone.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_phone",
        });
    }
    for m in bank.card_candidate.find_iter(normalized_text) {
        let trimmed = m.as_str().trim();
        let offset = trimmed.as_ptr() as usize - normalized_text.as_ptr() as usize;
        if luhn_valid(trimmed) {
            spans.push(DetectedSpan {
                start: offset,
                end: offset + trimmed.len(),
                category: "regex_credit_card",
            });
        }
    }
    for m in bank.mynumber_candidate.find_iter(normalized_text) {
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_mynumber",
        });
    }

    spans
}

/// 3層 OR 統合マスキングを実行（判定AIは加点専用、フェイルクローズ時はエラー返却）
pub fn mask_text_with_detector<D: AdditiveSpanDetector>(
    raw_text: &str,
    dict: &EncryptedDictionary,
    detector: &D,
    detector_cfg: &DetectorConfig,
    vault: &mut UnmaskVault,
) -> Result<MaskResult, MaskError> {
    if raw_text.is_empty() {
        return Ok(MaskResult {
            masked_text: String::new(),
            masked_count: 0,
            categories: Vec::new(),
        });
    }

    let mapping = NormalizedMapping::build(raw_text);
    let norm = &mapping.normalized;

    // 3層を独立実行し、和集合（OR）で統合する（AIに解除権限は存在しない）
    let regex_spans = detect_regex_spans(norm);
    let dict_spans = dict.find_matches(norm);
    let ai_spans = detector
        .detect_spans(norm, detector_cfg)
        .map_err(MaskError::AiFailClosed)?;

    let mut orig_spans: Vec<(usize, usize, &'static str)> = Vec::new();
    for s in regex_spans
        .into_iter()
        .chain(dict_spans.into_iter())
        .chain(ai_spans.into_iter())
    {
        if let Some((os, oe)) = mapping.to_original_span(raw_text, s.start, s.end) {
            orig_spans.push((os, oe, s.category));
        }
    }

    if orig_spans.is_empty() {
        return Ok(MaskResult {
            masked_text: raw_text.to_string(),
            masked_count: 0,
            categories: Vec::new(),
        });
    }

    // 開始位置昇順、同じ開始位置なら長いスパンを優先して非重複マージ
    orig_spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut merged: Vec<(usize, usize, &'static str)> = Vec::with_capacity(orig_spans.len());
    for (s, e, cat) in orig_spans {
        if let Some(last) = merged.last_mut() {
            if s < last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e, cat));
    }

    let mut out = String::with_capacity(raw_text.len());
    let mut cursor = 0usize;
    let mut categories = Vec::new();

    for (s, e, cat) in &merged {
        out.push_str(&raw_text[cursor..*s]);
        let secret_slice = &raw_text[*s..*e];
        let token = vault
            .store_or_get_token(secret_slice)
            .map_err(MaskError::VaultError)?;
        out.push_str(&token);
        if !categories.iter().any(|c| c == cat) {
            categories.push((*cat).to_string());
        }
        cursor = *e;
    }
    out.push_str(&raw_text[cursor..]);

    Ok(MaskResult {
        masked_text: out,
        masked_count: merged.len(),
        categories,
    })
}

/// 標準内蔵 AI を用いた本番用マスキングエントリ
pub fn mask_text(
    raw_text: &str,
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
    vault: &mut UnmaskVault,
) -> Result<MaskResult, MaskError> {
    let ai = BuiltinAiDetector::new();
    mask_text_with_detector(raw_text, dict, &ai, detector_cfg, vault)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ZeroDetector;
    impl AdditiveSpanDetector for ZeroDetector {
        fn detect_spans(
            &self,
            _normalized_text: &str,
            _config: &DetectorConfig,
        ) -> Result<Vec<DetectedSpan>, DetectorError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn t04_full_pipeline_masks_nfkc_zero_width_keys_dict_and_context() {
        let mut dict = EncryptedDictionary::new();
        dict.add_term("極秘案件ゼウス");
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let fullwidth_phone = "０９０－１２３４－５６７８";
        let zero_width_email = "taro\u{200B}@example.co.jp";
        let normal_email = "taro@example.co.jp";
        let api_key = "sk-proj-abcDEF1234567890xyz";
        let dict_term = "極秘案件ゼウス";
        let ctx_secret = "Q9!vK7#mP2xL8@wR";

        let input = format!(
            "連絡先: {fullwidth_phone} / 宛先: {zero_width_email} / 再掲: {normal_email} / Key: {api_key} / 案件: {dict_term} / パスワード: {ctx_secret}"
        );

        let res = mask_text(&input, &dict, &cfg, &mut vault).expect("mask_text");
        assert!(!res.masked_text.contains(fullwidth_phone));
        assert!(!res.masked_text.contains("090-1234-5678"));
        assert!(!res.masked_text.contains(zero_width_email));
        assert!(!res.masked_text.contains("taro"));
        assert!(!res.masked_text.contains(api_key));
        assert!(!res.masked_text.contains(dict_term));
        assert!(!res.masked_text.contains(ctx_secret));
        assert!(res.masked_count >= 6);

        // [KN:xxxxxx] トークン抽出と同一語(taro@example.co.jp)のトークン一致検証
        let tok_re = Regex::new(r"\[KN:[0-9a-f]{6}\]").unwrap();
        let tokens: Vec<&str> = tok_re.find_iter(&res.masked_text).map(|m| m.as_str()).collect();
        assert_eq!(
            tokens.len(),
            6,
            "masked_text={}, categories={:?}, tokens={tokens:?}",
            res.masked_text,
            res.categories
        );
        // 同一内容(taro@example.co.jp)を再入力した際も同じトークンが割り当てられること
        let res2 = mask_text(normal_email, &dict, &cfg, &mut vault).expect("re-mask email");
        assert_eq!(res2.masked_text, tokens[2]);
    }

    #[test]
    fn t05_zero_ai_cannot_cancel_regex_or_dict_and_fail_closed_blocks() {
        let mut dict = EncryptedDictionary::new();
        dict.add_term("秘密プロジェクトK");
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let input = "社員のalice@corp.localが秘密プロジェクトKを担当。";
        let res = mask_text_with_detector(input, &dict, &ZeroDetector, &cfg, &mut vault)
            .expect("zero ai must not suppress regex or dict");
        assert!(!res.masked_text.contains("alice@corp.local"));
        assert!(!res.masked_text.contains("秘密プロジェクトK"));
        assert_eq!(res.masked_count, 2);

        // 異常入力で BuiltinAiDetector が FailClosed を返したときは安全側へブロックされること
        let huge = "x".repeat(4096);
        let strict_cfg = DetectorConfig {
            timeout_ms: 500,
            caution_threshold: 0.65,
            max_input_bytes: 1024,
        };
        assert!(matches!(
            mask_text(&huge, &dict, &strict_cfg, &mut vault),
            Err(MaskError::AiFailClosed(DetectorError::InputTooLarge { .. }))
        ));
    }
}
