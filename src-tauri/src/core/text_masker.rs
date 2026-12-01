use crate::core::detector_ai::{
    AdditiveSpanDetector, BuiltinAiDetector, DetectedSpan, DetectorConfig, DetectorError,
};
use crate::core::unmask_vault::UnmaskVault;
use crate::storage::encrypted_dict::EncryptedDictionary;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

fn is_dash_or_minus(ch: char) -> bool {
    matches!(
        ch,
        '\u{2212}' | '\u{2010}'..='\u{2015}' | '\u{FF0D}' | '\u{FE63}'
    )
}

pub(crate) fn is_combining_cluster_continuation(ch: char) -> bool {
    unicode_normalization::char::canonical_combining_class(ch) != 0
        || matches!(
            ch,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{3099}'..='\u{309A}'
                | '\u{FE20}'..='\u{FE2F}'
                | '\u{FF9E}'..='\u{FF9F}'
        )
}

fn push_str_zeroizing(buf: &mut Zeroizing<String>, s: &str) {
    if s.is_empty() {
        return;
    }
    if buf.len() + s.len() > buf.capacity() {
        let needed = buf.len() + s.len();
        let new_cap = (buf.capacity().saturating_mul(2)).max(needed).max(64);
        let mut next = Zeroizing::new(String::with_capacity(new_cap));
        next.push_str(buf);
        next.push_str(s);
        // 旧 buf は Zeroizing の Drop により解放前に確実にゼロクリアされる
        *buf = next;
    } else {
        buf.push_str(s);
    }
}

fn push_u32_zeroizing(buf: &mut Zeroizing<Vec<u32>>, val: u32) {
    if buf.len() == buf.capacity() {
        let new_cap = (buf.capacity().saturating_mul(2)).max(buf.len() + 1).max(64);
        let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
        next.extend_from_slice(buf);
        next.push(val);
        // 旧 Vec<u32> は Zeroizing の Drop により解放前にゼロ化される
        *buf = next;
    } else {
        buf.push(val);
    }
}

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

/// NFKC正規化＋不可視制御文字除去＋ダッシュ正規化後の文字列と、元文字列への正確なUTF-8バイト写像
pub struct NormalizedMapping {
    pub normalized: Zeroizing<String>,
    byte_start_map: Vec<usize>,
    byte_end_map: Vec<usize>,
}

impl NormalizedMapping {
    pub fn build(original: &str) -> Self {
        Self::build_limited(original, usize::MAX).expect("unbounded NormalizedMapping")
    }

    pub fn build_limited(original: &str, max_bytes: usize) -> Result<Self, DetectorError> {
        if original.len() > max_bytes {
            return Err(DetectorError::InputTooLarge {
                bytes: original.len(),
                limit: max_bytes,
            });
        }

        let mut codes: Zeroizing<Vec<u32>> = Zeroizing::new(Vec::with_capacity(original.len()));
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(original.len());

        // 先に不可視制御文字を除外してから結合クラスタ単位で NFKC 展開を行う（不可視文字挟みバイパス対策）
        for (orig_start, ch) in original.char_indices() {
            if is_invisible_or_zero_width(ch) {
                continue;
            }
            push_u32_zeroizing(&mut codes, ch as u32);
            ranges.push((orig_start, orig_start + ch.len_utf8()));
        }

        let mut expanded_chars: Zeroizing<Vec<u32>> =
            Zeroizing::new(Vec::with_capacity(codes.len()));
        let mut expanded_ranges: Vec<(usize, usize)> = Vec::with_capacity(codes.len());
        let mut cluster = Zeroizing::new(String::with_capacity(16));
        let mut expanded_utf8_bytes = 0usize;

        let mut i = 0usize;
        while i < codes.len() {
            let start_i = i;
            i += 1;
            while i < codes.len()
                && char::from_u32(codes[i]).is_some_and(is_combining_cluster_continuation)
            {
                i += 1;
            }
            let cluster_orig_start = ranges[start_i].0;
            let cluster_orig_end = ranges[i - 1].1;

            cluster.clear();
            for &code in &codes[start_i..i] {
                if let Some(c) = char::from_u32(code) {
                    push_str_zeroizing(&mut cluster, c.encode_utf8(&mut [0u8; 4]));
                }
            }

            for norm_ch in cluster.nfkc() {
                if is_invisible_or_zero_width(norm_ch) {
                    continue;
                }
                let norm_mapped = if is_dash_or_minus(norm_ch) {
                    '-'
                } else {
                    norm_ch
                };
                expanded_utf8_bytes = expanded_utf8_bytes.saturating_add(norm_mapped.len_utf8());
                if expanded_utf8_bytes > max_bytes {
                    return Err(DetectorError::InputTooLarge {
                        bytes: expanded_utf8_bytes,
                        limit: max_bytes,
                    });
                }
                push_u32_zeroizing(&mut expanded_chars, norm_mapped as u32);
                expanded_ranges.push((cluster_orig_start, cluster_orig_end));
            }
        }

        // NFKC 展開後に数字へ挟まれた長音 'ー' / 'ｰ' を ASCII '-' へ統一（数学用太字数字等も対象）
        for idx in 0..expanded_chars.len() {
            let Some(ch) = char::from_u32(expanded_chars[idx]) else {
                continue;
            };
            if matches!(ch, '\u{30FC}' | '\u{FF70}') {
                let prev_is_digit = idx > 0
                    && char::from_u32(expanded_chars[idx - 1])
                        .is_some_and(is_ascii_or_fullwidth_digit);
                let next_is_digit = idx + 1 < expanded_chars.len()
                    && char::from_u32(expanded_chars[idx + 1])
                        .is_some_and(is_ascii_or_fullwidth_digit);
                if prev_is_digit && next_is_digit {
                    expanded_chars[idx] = '-' as u32;
                }
            }
        }

        let mut normalized = Zeroizing::new(String::with_capacity(original.len()));
        let mut byte_start_map = Vec::with_capacity(original.len() + 1);
        let mut byte_end_map = Vec::with_capacity(original.len() + 1);
        for (idx, &code) in expanded_chars.iter().enumerate() {
            let Some(norm_ch) = char::from_u32(code) else {
                continue;
            };
            let (cluster_orig_start, cluster_orig_end) = expanded_ranges[idx];
            let mut buf = [0u8; 4];
            let encoded = norm_ch.encode_utf8(&mut buf);
            let next_len = normalized.len().saturating_add(encoded.len());
            if next_len > max_bytes {
                return Err(DetectorError::InputTooLarge {
                    bytes: next_len,
                    limit: max_bytes,
                });
            }
            for _ in encoded.as_bytes() {
                byte_start_map.push(cluster_orig_start);
                byte_end_map.push(cluster_orig_end);
            }
            push_str_zeroizing(&mut normalized, encoded);
        }
        byte_start_map.push(original.len());
        byte_end_map.push(original.len());

        Ok(Self {
            normalized,
            byte_start_map,
            byte_end_map,
        })
    }

    /// 正規化後バイト範囲 [norm_start, norm_end) を元文字列の有効な UTF-8 境界範囲へ変換する
    pub fn to_original_span(
        &self,
        original: &str,
        norm_start: usize,
        norm_end: usize,
    ) -> Option<(usize, usize)> {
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

fn is_ascii_or_fullwidth_digit(ch: char) -> bool {
    ch.is_ascii_digit() || ('０'..='９').contains(&ch)
}

pub fn is_invisible_or_zero_width(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
            | '\u{007F}'
            | '\u{0080}'..='\u{009F}'
    ) || (ch <= '\u{001F}' && !matches!(ch, '\t' | '\n' | '\r'))
}

fn has_prev_ascii_alnum(text: &str, start: usize) -> bool {
    start > 0
        && text[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

fn has_next_ascii_alnum(text: &str, end: usize) -> bool {
    end < text.len()
        && text[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
}

/// 日本語文字と密着した場合でも検出できるよう、ASCII 英数字のみを単語境界とみなす
fn is_ascii_alnum_boundary(text: &str, start: usize, end: usize) -> bool {
    !has_prev_ascii_alnum(text, start) && !has_next_ascii_alnum(text, end)
}

fn check_regex_timeout(
    start_time: std::time::Instant,
    timeout: std::time::Duration,
) -> Result<(), DetectorError> {
    let elapsed = start_time.elapsed();
    if timeout.is_zero() || elapsed > timeout {
        Err(DetectorError::TimeoutFailClosed {
            elapsed_ms: elapsed.as_millis(),
            limit_ms: timeout.as_millis() as u64,
        })
    } else {
        Ok(())
    }
}

fn collect_find_at_matches<F>(
    text: &str,
    regex: &Regex,
    category: &'static str,
    allow_symbol_prev: bool,
    max_valid_match_bytes: Option<usize>,
    predicate: F,
    spans: &mut Vec<DetectedSpan>,
    start_time: std::time::Instant,
    timeout: std::time::Duration,
) -> Result<(), DetectorError>
where
    F: Fn(&str, usize, usize) -> bool,
{
    let mut pos = 0usize;
    let mut steps = 0usize;
    let mut scanned_bytes = 0usize;
    while pos < text.len() {
        steps += 1;
        if steps & 255 == 0 || scanned_bytes >= 1_000_000 {
            scanned_bytes = 0;
            check_regex_timeout(start_time, timeout)?;
        }
        let Some(m) = regex.find_at(text, pos) else {
            break;
        };
        scanned_bytes = scanned_bytes.saturating_add(m.end().saturating_sub(pos));
        let boundary_ok = if allow_symbol_prev && m.as_str().starts_with(['(', '+']) {
            !has_next_ascii_alnum(text, m.end())
        } else {
            is_ascii_alnum_boundary(text, m.start(), m.end())
        };
        if boundary_ok && predicate(m.as_str(), m.start(), m.end()) {
            spans.push(DetectedSpan {
                start: m.start(),
                end: m.end(),
                category,
            });
            pos = m.end();
        } else {
            let step = text[m.start()..].chars().next().map_or(1, char::len_utf8);
            let mut next_pos = m.start() + step;
            if !boundary_ok
                && !(allow_symbol_prev && m.as_str().starts_with(['(', '+']))
                && has_prev_ascii_alnum(text, m.start())
            {
                let mut skip_end = m.start();
                while skip_end < text.len() && text.as_bytes()[skip_end].is_ascii_alphanumeric() {
                    skip_end += 1;
                }
                if skip_end > next_pos {
                    next_pos = skip_end;
                }
            }
            if let Some(max_len) = max_valid_match_bytes {
                if m.len() > max_len {
                    let mut jump = m.end().saturating_sub(max_len);
                    while jump < text.len() && !text.is_char_boundary(jump) {
                        jump += 1;
                    }
                    if jump > next_pos {
                        next_pos = jump;
                    }
                }
            }
            pos = next_pos;
        }
    }
    Ok(())
}

fn is_uniform_or_plain_card(s: &str) -> bool {
    let mut sep_dash = false;
    let mut sep_space = false;
    let mut groups: Vec<usize> = Vec::new();
    let mut cur_digits = 0usize;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            cur_digits += 1;
        } else if b == b'-' {
            if cur_digits == 0 {
                return false;
            }
            groups.push(cur_digits);
            cur_digits = 0;
            sep_dash = true;
        } else if b == b' ' {
            if cur_digits == 0 {
                return false;
            }
            groups.push(cur_digits);
            cur_digits = 0;
            sep_space = true;
        } else {
            return false;
        }
    }
    if cur_digits > 0 {
        groups.push(cur_digits);
    }
    if sep_dash && sep_space {
        return false;
    }
    let total_digits: usize = groups.iter().sum();
    if groups.len() == 1 {
        return (15..=16).contains(&total_digits);
    }
    if groups.len() == 4 && groups.iter().all(|&g| g == 4) {
        return true;
    }
    if groups.as_slice() == [4, 6, 5] {
        return true;
    }
    false
}

fn has_later_luhn_card(
    text: &str,
    card_regex: &Regex,
    m_start: usize,
    cand_end: usize,
) -> bool {
    let cand_str = &text[m_start..cand_end];
    let cand_digits = cand_str.bytes().filter(|b| b.is_ascii_digit()).count();
    let cand_is_canonical = is_uniform_or_plain_card(cand_str);

    let search_limit = cand_end.min(text.len());
    for (rel, ch) in text[m_start..search_limit].char_indices() {
        let d_start = m_start + rel;
        if d_start <= m_start || !ch.is_ascii_digit() || has_prev_ascii_alnum(text, d_start) {
            continue;
        }
        let Some(sub_m) = card_regex.find_at(text, d_start) else {
            continue;
        };
        if sub_m.start() != d_start {
            continue;
        }
        let sub_ends: Vec<usize> = sub_m
            .as_str()
            .char_indices()
            .filter_map(|(srel, sch)| {
                if sch.is_ascii_digit() {
                    Some(sub_m.start() + srel + sch.len_utf8())
                } else {
                    None
                }
            })
            .collect();
        if sub_ends.len() >= 13 {
            for &later_end in sub_ends[12..].iter().rev() {
                if later_end > cand_end
                    && is_ascii_alnum_boundary(text, d_start, later_end)
                    && luhn_valid(&text[d_start..later_end])
                {
                    let later_str = &text[d_start..later_end];
                    let later_digits = later_str.bytes().filter(|b| b.is_ascii_digit()).count();
                    let later_is_canonical = is_uniform_or_plain_card(later_str);
                    if cand_is_canonical && (!later_is_canonical || later_digits <= cand_digits) {
                        continue;
                    }
                    return true;
                }
            }
        }
    }
    false
}

struct RegexBank {
    pem_key: Regex,
    jwt: Regex,
    api_secret: Regex,
    basic_auth: Regex,
    email: Regex,
    ipv6_candidate: Regex,
    ipv4: Regex,
    phone: Regex,
    card_candidate: Regex,
    mynumber_candidate: Regex,
}

static REGEX_BANK: OnceLock<RegexBank> = OnceLock::new();

fn regex_bank() -> &'static RegexBank {
    REGEX_BANK.get_or_init(|| RegexBank {
        pem_key: Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
        )
        .expect("pem regex"),
        jwt: Regex::new(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")
            .expect("jwt regex"),
        api_secret: Regex::new(
            r"(?x)
            (?:(?i:Bearer)\s+[A-Za-z0-9._~+/=-]{16,})
            | (?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,})
            | (?:gh[pousr]_[A-Za-z0-9]{20,})
            | (?:github_pat_[A-Za-z0-9_]{20,})
            | (?:xox[bpoa]-[A-Za-z0-9-]{12,})
            | (?:xapp-[A-Za-z0-9-]{12,})
            | (?:glpat-[A-Za-z0-9_-]{20,})
            | (?:hf_[A-Za-z0-9]{20,})
            | (?:(?:AKIA|ASIA)[0-9A-Z]{16})
            | (?:AIza[0-9A-Za-z_-]{30,})
            ",
        )
        .expect("api_secret regex"),
        basic_auth: Regex::new(r"(?i:Basic)\s+([A-Za-z0-9+/_-]{6,}={0,2})")
            .expect("basic_auth regex"),
        email: Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
            .expect("email regex"),
        ipv6_candidate: Regex::new(
            r"::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?|(?:[0-9A-Fa-f]{1,4}:)+:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}",
        )
        .expect("ipv6 regex"),
        ipv4: Regex::new(r"(?:\d{1,3}\.){3}\d{1,3}").expect("ipv4 regex"),
        phone: Regex::new(
            r"(?:\+\d{1,3}[-\t ]?(?:\(\d{1,4}\)[-\t ]?)?\d{1,4}[-\t ]?\d{1,4}[-\t ]?\d{3,4})|(?:0\d{1,4}[-\t ]\d{1,4}[-\t ]\d{3,4})|(?:\(0\d{1,4}\)[-\t ]?\d{1,4}[-\t ]?\d{3,4})|(?:0\d{1,4}[ \t]?\(\d{1,4}\)[-\t ]?\d{3,4})|(?:0[5789]0[-\t ]?\d{4}[-\t ]?\d{4})|(?:0\d{1,3}[-\t ]\d{6,8})|(?:0\d{5,6}[-\t ]\d{4})|(?:0[256789]0\d{8})|(?:0\d{9})",
        )
        .expect("phone regex"),
        card_candidate: Regex::new(r"(?:\d[ -]?){13,19}").expect("card regex"),
        mynumber_candidate: Regex::new(r"(?:\d{12}|\d{4}[ -]\d{4}[ -]\d{4})").expect("mynumber regex"),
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

fn valid_basic_auth_b64(token: &str) -> bool {
    let bytes = token.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    let data_bytes = if bytes.contains(&b'=') {
        if bytes.len() % 4 != 0 {
            return false;
        }
        let eq_count = if bytes.ends_with(b"==") {
            2usize
        } else if bytes.ends_with(b"=") {
            1usize
        } else {
            return false;
        };
        let body = &bytes[..bytes.len() - eq_count];
        if body.contains(&b'=') {
            return false;
        }
        body
    } else {
        if bytes.len() % 4 == 1 {
            return false;
        }
        bytes
    };
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut decoded = Zeroizing::new(Vec::with_capacity(data_bytes.len().div_ceil(4) * 3));
    let full_chunks = data_bytes.len() / 4;
    for chunk in data_bytes[..full_chunks * 4].chunks_exact(4) {
        let (Some(a), Some(b), Some(c), Some(d)) =
            (val(chunk[0]), val(chunk[1]), val(chunk[2]), val(chunk[3]))
        else {
            return false;
        };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        decoded.push((n >> 16) as u8);
        decoded.push(((n >> 8) & 0xFF) as u8);
        decoded.push((n & 0xFF) as u8);
    }
    let rem = &data_bytes[full_chunks * 4..];
    match rem.len() {
        0 => {}
        2 => {
            let (Some(a), Some(b)) = (val(rem[0]), val(rem[1])) else {
                return false;
            };
            let n = (a << 18) | (b << 12);
            decoded.push((n >> 16) as u8);
        }
        3 => {
            let (Some(a), Some(b), Some(c)) = (val(rem[0]), val(rem[1]), val(rem[2])) else {
                return false;
            };
            let n = (a << 18) | (b << 12) | (c << 6);
            decoded.push((n >> 16) as u8);
            decoded.push(((n >> 8) & 0xFF) as u8);
        }
        _ => return false,
    }
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    if text.chars().any(|c| c.is_control()) {
        return false;
    }
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    !user.is_empty() || !pass.is_empty()
}

fn valid_phone_basic(candidate: &str, full_text: &str, end: usize) -> bool {
    // 電話番号マッチ直後が `-\d` で分断されている場合は別番号やID誤結合の途中一致として棄却
    let followed_by_dash_digit = full_text[end..]
        .strip_prefix('-')
        .and_then(|r| r.as_bytes().first())
        .is_some_and(|b| b.is_ascii_digit());
    if followed_by_dash_digit {
        return false;
    }
    // 括弧・国際番号なしの国内形式ではハイフンと空白/タブの混在を拒否
    if !candidate.starts_with('+') && !candidate.contains('(') {
        let has_dash = candidate.contains('-');
        let has_space_or_tab = candidate.contains(' ') || candidate.contains('\t');
        if has_dash && has_space_or_tab {
            return false;
        }
    }
    let digits = candidate.bytes().filter(|b| b.is_ascii_digit()).count();
    if candidate.starts_with('+') {
        (10..=15).contains(&digits)
    } else {
        digits == 10 || digits == 11
    }
}

fn valid_phone(
    candidate: &str,
    full_text: &str,
    start: usize,
    end: usize,
    phone_regex: &Regex,
) -> bool {
    if !valid_phone_basic(candidate, full_text, end) {
        return false;
    }
    // 空白/タブ区切り番号の前に別番号・IDが吸着した場合は、後続位置から開始し end を超えて伸びる有効番号へ譲る
    if !candidate.starts_with('+')
        && !candidate.contains('(')
        && (candidate.contains(' ') || candidate.contains('\t'))
    {
        for (rel, ch) in candidate.char_indices() {
            if !matches!(ch, ' ' | '\t') {
                continue;
            }
            let d_start = start + rel + ch.len_utf8();
            if d_start >= end
                || !full_text
                    .as_bytes()
                    .get(d_start)
                    .is_some_and(|b| b.is_ascii_digit())
            {
                continue;
            }
            if let Some(sub_m) = phone_regex.find_at(full_text, d_start) {
                if sub_m.start() == d_start
                    && sub_m.end() > end
                    && !(ch == ' ' && sub_m.as_str().contains('\t'))
                    && is_ascii_alnum_boundary(full_text, sub_m.start(), sub_m.end())
                    && valid_phone_basic(sub_m.as_str(), full_text, sub_m.end())
                {
                    return false;
                }
            }
        }
    }
    true
}

fn valid_ipv4(candidate: &str) -> bool {
    let parts: Vec<&str> = candidate.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok())
}

/// std::net に依存せず純文字列構文で IPv6（フル表記および `::` 圧縮表記）を厳密検証する
fn valid_ipv6(candidate: &str) -> bool {
    if candidate.len() < 3 || candidate.matches(':').count() < 2 {
        return false;
    }
    let double_colon_count = candidate.matches("::").count();
    if double_colon_count > 1 {
        return false;
    }
    // `::` を含まない場合は厳密に 8 グループ必須（時刻 `12:34:56` の誤爆防止）
    if double_colon_count == 0 {
        let groups: Vec<&str> = candidate.split(':').collect();
        return groups.len() == 8
            && groups
                .iter()
                .all(|g| !g.is_empty() && g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // `::` を 1 つ含む場合：左右合計が 7 グループ以下（`::1` 等も有効）
    let Some((left, right)) = candidate.split_once("::") else {
        return false;
    };
    let left_groups: Vec<&str> = if left.is_empty() {
        Vec::new()
    } else {
        left.split(':').collect()
    };
    let right_groups: Vec<&str> = if right.is_empty() {
        Vec::new()
    } else {
        right.split(':').collect()
    };
    if left_groups.len() + right_groups.len() > 7 {
        return false;
    }
    if left_groups.is_empty()
        && right_groups.len() == 1
        && !right_groups[0].chars().any(|c| c.is_ascii_digit())
    {
        return false;
    }
    left_groups
        .iter()
        .chain(right_groups.iter())
        .all(|g| !g.is_empty() && g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

/// 1. 正規表現層（NFKC正規化済みテキストに対して実行・日本語密着境界・期限監視対応）
pub fn detect_regex_spans_checked(
    normalized_text: &str,
    timeout_ms: u64,
) -> Result<Vec<DetectedSpan>, DetectorError> {
    let start_time = std::time::Instant::now();
    let timeout = std::time::Duration::from_millis(timeout_ms);
    check_regex_timeout(start_time, timeout)?;

    let bank = regex_bank();
    let mut spans = Vec::new();

    for (idx, m) in bank.pem_key.find_iter(normalized_text).enumerate() {
        if idx & 255 == 0 {
            check_regex_timeout(start_time, timeout)?;
        }
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_pem_key",
        });
    }
    collect_find_at_matches(
        normalized_text,
        &bank.jwt,
        "regex_jwt",
        false,
        Some(4096),
        |_, _, _| true,
        &mut spans,
        start_time,
        timeout,
    )?;
    collect_find_at_matches(
        normalized_text,
        &bank.api_secret,
        "regex_api_secret",
        false,
        None,
        |_, _, _| true,
        &mut spans,
        start_time,
        timeout,
    )?;
    let mut basic_pos = 0usize;
    let mut basic_steps = 0usize;
    while basic_pos < normalized_text.len() {
        basic_steps += 1;
        if basic_steps & 255 == 0 {
            check_regex_timeout(start_time, timeout)?;
        }
        let Some(caps) = bank.basic_auth.captures_at(normalized_text, basic_pos) else {
            break;
        };
        let Some(full) = caps.get(0) else {
            break;
        };
        if let Some(b64) = caps.get(1) {
            if is_ascii_alnum_boundary(normalized_text, full.start(), full.end())
                && valid_basic_auth_b64(b64.as_str())
            {
                spans.push(DetectedSpan {
                    start: full.start(),
                    end: full.end(),
                    category: "regex_api_secret",
                });
                basic_pos = full.end();
                continue;
            }
        }
        let step = normalized_text[full.start()..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        basic_pos = full.start() + step;
    }
    for (idx, m) in bank.email.find_iter(normalized_text).enumerate() {
        if idx & 255 == 0 {
            check_regex_timeout(start_time, timeout)?;
        }
        spans.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: "regex_email",
        });
    }
    collect_find_at_matches(
        normalized_text,
        &bank.ipv6_candidate,
        "regex_ipv6",
        false,
        Some(45),
        |cand, _, end| {
            let followed_by_hex_group = normalized_text[end..]
                .strip_prefix(':')
                .and_then(|r| r.chars().next())
                .is_some_and(|c| c.is_ascii_hexdigit());
            !followed_by_hex_group && valid_ipv6(cand)
        },
        &mut spans,
        start_time,
        timeout,
    )?;
    collect_find_at_matches(
        normalized_text,
        &bank.ipv4,
        "regex_ipv4",
        false,
        None,
        |cand, _, _| valid_ipv4(cand),
        &mut spans,
        start_time,
        timeout,
    )?;
    collect_find_at_matches(
        normalized_text,
        &bank.phone,
        "regex_phone",
        true,
        Some(32),
        |cand, start, end| valid_phone(cand, normalized_text, start, end, &bank.phone),
        &mut spans,
        start_time,
        timeout,
    )?;
    let mut card_pos = 0usize;
    let mut card_steps = 0usize;
    while card_pos < normalized_text.len() {
        card_steps += 1;
        if card_steps & 255 == 0 {
            check_regex_timeout(start_time, timeout)?;
        }
        let Some(m) = bank.card_candidate.find_at(normalized_text, card_pos) else {
            break;
        };
        let digit_ends: Vec<usize> = m
            .as_str()
            .char_indices()
            .filter_map(|(rel, ch)| {
                if ch.is_ascii_digit() {
                    Some(m.start() + rel + ch.len_utf8())
                } else {
                    None
                }
            })
            .collect();

        let mut matched_valid = false;
        if digit_ends.len() >= 13 {
            // 貪欲一致の直後に有効期限数字（"08/29" 等）が続く場合でも13〜19桁プレフィックスを順に検証
            for &cand_end in digit_ends[12..].iter().rev() {
                let candidate = &normalized_text[m.start()..cand_end];
                let followed_by_sep_digits = normalized_text[cand_end..]
                    .strip_prefix(['-', ' '])
                    .and_then(|r| r.as_bytes().first())
                    .is_some_and(|b| b.is_ascii_digit());
                if is_ascii_alnum_boundary(normalized_text, m.start(), cand_end)
                    && luhn_valid(candidate)
                {
                    if followed_by_sep_digits
                        && has_later_luhn_card(normalized_text, &bank.card_candidate, m.start(), cand_end)
                    {
                        break;
                    }
                    spans.push(DetectedSpan {
                        start: m.start(),
                        end: cand_end,
                        category: "regex_credit_card",
                    });
                    card_pos = cand_end;
                    matched_valid = true;
                    break;
                }
            }
        }
        if !matched_valid {
            let step = normalized_text[m.start()..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
            card_pos = m.start() + step;
        }
    }
    let mut my_pos = 0usize;
    let mut my_steps = 0usize;
    while my_pos < normalized_text.len() {
        my_steps += 1;
        if my_steps & 255 == 0 {
            check_regex_timeout(start_time, timeout)?;
        }
        let Some(m) = bank.mynumber_candidate.find_at(normalized_text, my_pos) else {
            break;
        };
        if is_ascii_alnum_boundary(normalized_text, m.start(), m.end()) {
            spans.push(DetectedSpan {
                start: m.start(),
                end: m.end(),
                category: "regex_mynumber",
            });
            let followed_by_group = normalized_text[m.end()..]
                .strip_prefix(['-', ' '])
                .is_some_and(|r| r.chars().take(4).filter(|c| c.is_ascii_digit()).count() == 4);
            if followed_by_group {
                if let Some(sep_rel) = m.as_str().find(['-', ' ']) {
                    my_pos = m.start() + sep_rel + 1;
                    continue;
                }
            }
            my_pos = m.end();
        } else {
            let step = normalized_text[m.start()..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
            my_pos = m.start() + step;
        }
    }

    Ok(spans)
}

/// 1. 正規表現層（テスト・既定タイムアウト向け互換ラッパー）
#[cfg(test)]
pub fn detect_regex_spans(normalized_text: &str) -> Vec<DetectedSpan> {
    detect_regex_spans_checked(normalized_text, 5_000).unwrap_or_default()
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

    // H-02是正: 前処理(NFKC/Regex/辞書)の前にサイズ上限を検証してリソース枯渇を遮断
    if raw_text.len() > detector_cfg.max_input_bytes {
        return Err(MaskError::AiFailClosed(DetectorError::InputTooLarge {
            bytes: raw_text.len(),
            limit: detector_cfg.max_input_bytes,
        }));
    }

    let mapping = NormalizedMapping::build_limited(raw_text, detector_cfg.max_input_bytes)
        .map_err(MaskError::AiFailClosed)?;
    let norm = mapping.normalized.as_str();

    // 3層を独立実行し、和集合（OR）で統合する（AIに解除権限は存在しない / 共有タイムアウト予算）
    let start_time = std::time::Instant::now();
    let total_timeout = std::time::Duration::from_millis(detector_cfg.timeout_ms);
    let remaining_budget = || -> Result<std::time::Duration, MaskError> {
        let rem = total_timeout.saturating_sub(start_time.elapsed());
        if total_timeout.is_zero() || rem.is_zero() {
            return Err(MaskError::AiFailClosed(DetectorError::TimeoutFailClosed {
                elapsed_ms: start_time.elapsed().as_millis(),
                limit_ms: detector_cfg.timeout_ms,
            }));
        }
        Ok(rem)
    };
    let rem_regex = remaining_budget()?;
    let regex_spans = detect_regex_spans_checked(
        norm,
        rem_regex.as_millis().max(1).min(u128::from(u64::MAX)) as u64,
    )
    .map_err(MaskError::AiFailClosed)?;
    let rem_dict = remaining_budget()?;
    let dict_spans = dict
        .find_matches_checked(norm, rem_dict)
        .map_err(MaskError::AiFailClosed)?;
    let rem_ai = remaining_budget()?;
    let mut rem_cfg = detector_cfg.clone();
    rem_cfg.timeout_ms = rem_ai.as_millis().max(1).min(u128::from(u64::MAX)) as u64;
    let ai_spans = detector
        .detect_spans(norm, &rem_cfg)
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
    let mut token_cache: HashMap<&str, String> = HashMap::new();

    for (s, e, cat) in &merged {
        out.push_str(&raw_text[cursor..*s]);
        let secret_slice = &raw_text[*s..*e];
        let token = if let Some(cached) = token_cache.get(secret_slice) {
            cached.clone()
        } else {
            let t = vault
                .store_or_get_token(secret_slice)
                .map_err(MaskError::VaultError)?;
            token_cache.insert(secret_slice, t.clone());
            t
        };
        out.push_str(&token);
        if !categories.iter().any(|c| c == cat) {
            categories.push((*cat).to_string());
        }
        cursor = *e;
    }
    out.push_str(&raw_text[cursor..]);
    let _ = Zeroizing::new(token_cache.drain().map(|(_, v)| v).collect::<Vec<_>>());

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

        let tok_re = Regex::new(r"\[KN:[0-9a-f]{6}\]").unwrap();
        let tokens: Vec<&str> = tok_re.find_iter(&res.masked_text).map(|m| m.as_str()).collect();
        assert_eq!(
            tokens.len(),
            6,
            "masked_text={}, categories={:?}, tokens={tokens:?}",
            res.masked_text,
            res.categories
        );
        let res2 = mask_text(normal_email, &dict, &cfg, &mut vault).expect("re-mask email");
        assert_eq!(res2.masked_text, tokens[2]);
    }

    #[test]
    fn t04_ext_catches_japanese_adjacent_secrets_unicode_minus_and_compressed_ipv6() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        // 日本語密着・全角マイナス(U+2212)・圧縮IPv6・スペース区切り電話/個人番号・手前数字付カード・各種トークン
        let raw = "電話０９０\u{2212}９８７６\u{30FC}５４３２です。携帯080 1234 5678、番号 1234 5678 9012、カードは99 4111-1111-1111-1111、キーsk-proj-Z9y8X7w6V5u4T3s2R1とbearer AbCdEf1234567890xyとxoxb-123456789012-abcdefとASIA1234567890ABCDEFとglpat-AbCdEfGhIjKlMnOpQrStとhf_AbCdEfGhIjKlMnOpQrSt、接続2001:db8::1とIP192.168.10.25、時刻は12:34:56です。";
        let res = mask_text(raw, &dict, &cfg, &mut vault).expect("mask adjacent");
        assert!(!res.masked_text.contains("９８７６"));
        assert!(!res.masked_text.contains("080 1234 5678"));
        assert!(!res.masked_text.contains("1234 5678 9012"));
        assert!(!res.masked_text.contains("4111-1111-1111-1111"));
        assert!(!res.masked_text.contains("sk-proj-Z9y8X7w6V5u4T3s2R1"));
        assert!(!res.masked_text.contains("AbCdEf1234567890xy"));
        assert!(!res.masked_text.contains("xoxb-123456789012-abcdef"));
        assert!(!res.masked_text.contains("ASIA1234567890ABCDEF"));
        assert!(!res.masked_text.contains("glpat-AbCdEfGhIjKlMnOpQrSt"));
        assert!(!res.masked_text.contains("hf_AbCdEfGhIjKlMnOpQrSt"));
        assert!(!res.masked_text.contains("2001:db8::1"));
        assert!(!res.masked_text.contains("192.168.10.25"));
        // 時刻 12:34:56 は誤マスクされないこと
        assert!(res.masked_text.contains("12:34:56"));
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

    #[test]
    fn r10_nfd_invisible_dash_greedy_card_and_nfkc_expansion_are_handled_safely() {
        let mut dict = EncryptedDictionary::new();
        dict.add_term("極秘案件ゼウス");
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        // 1. macOS由来 NFD 結合濁点・半濁点 / 半角カナ / 不可視文字挟み長音 / 有効期限付きカード / 末尾数字付きカード
        let nfd_input = "ハ\u{309A}スワート\u{3099}: MySecret1234 / 案件: 極秘案件セ\u{3099}ウス / 電話 090\u{200B}ー1234ー5678 / カード 4532015112830366 08/29 と 4111-1111-1111-1111 123";
        let res = mask_text(nfd_input, &dict, &cfg, &mut vault).expect("r10 nfd & card");
        assert!(!res.masked_text.contains("MySecret1234"), "NFDラベル経由マスク漏れ: {}", res.masked_text);
        assert!(!res.masked_text.contains("極秘案件セ\u{3099}ウス"), "NFD辞書マスク漏れ: {}", res.masked_text);
        assert!(!res.masked_text.contains("1234"), "不可視文字挟み長音電話マスク漏れ: {}", res.masked_text);
        assert!(!res.masked_text.contains("4532015112830366"), "有効期限付きカードマスク漏れ: {}", res.masked_text);
        assert!(!res.masked_text.contains("4111-1111-1111-1111"), "ハイフン付きカードマスク漏れ: {}", res.masked_text);

        // 2. NFKC増幅(U+FDFA: 3B -> 33B)が展開中に max_input_bytes 上限で即フェイルクローズすること
        let amp = "\u{FDFA}".repeat(40); // 元バイト 120B (max=512 未満), NFKC後 > 1300B
        let small_cfg = DetectorConfig {
            timeout_ms: 500,
            caution_threshold: 0.65,
            max_input_bytes: 512,
        };
        assert!(matches!(
            mask_text(&amp, &dict, &small_cfg, &mut vault),
            Err(MaskError::AiFailClosed(DetectorError::InputTooLarge { .. }))
        ));
    }

    #[test]
    fn r14_catches_colon_adjacent_ipv6_bracket_and_single_hyphen_phones_basic_auth_and_pgp_key() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let input = "接続先:2001:db8::1 時刻は12:34:56 / 電話03(1234)5678 / (03) 1234-5678 / 090-12345678 / 031234-5678 / Authorization: Basic dXNlcjpzZWNyZXRwYXNz / -----BEGIN PGP PRIVATE KEY BLOCK-----\nabcdef123456\n-----END PGP PRIVATE KEY BLOCK-----";
        let res = mask_text(input, &dict, &cfg, &mut vault).expect("r14 regex");
        assert!(!res.masked_text.contains("2001:db8::1"), "{}", res.masked_text);
        assert!(res.masked_text.contains("12:34:56"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("03(1234)5678"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("(03) 1234-5678"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("090-12345678"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("031234-5678"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("dXNlcjpzZWNyZXRwYXNz"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("PGP PRIVATE KEY BLOCK"), "{}", res.masked_text);
    }

    #[test]
    fn r16_02_catches_prefixed_ipv6_ipv4_and_symbol_prefixed_phones() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let input = "id:fe80::1 / ipv6:2001:db8::1 / v4.192.168.10.25 / 999.192.168.10.25 / TEL(03)1234-5678 / TEL+81-90-1234-5678";
        let regex_spans = detect_regex_spans(input);
        for target in ["fe80::1", "2001:db8::1", "192.168.10.25", "(03)1234-5678", "+81-90-1234-5678"] {
            assert!(
                regex_spans.iter().any(|s| &input[s.start..s.end] == target),
                "Regex missed {target}: {regex_spans:?}"
            );
        }
        let res = mask_text(input, &dict, &cfg, &mut vault).expect("r16_02");
        assert!(!res.masked_text.contains("fe80::1"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("2001:db8::1"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("192.168.10.25"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("1234-5678"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("+81-90-1234-5678"), "{}", res.masked_text);
    }

    #[test]
    fn r16_10_credit_card_does_not_leak_trailing_group_on_prefix_luhn_collision() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let input = "No.97 4111-1111-1111-1111";
        let res = mask_text(input, &dict, &cfg, &mut vault).expect("r16_10");
        assert!(
            !res.masked_text.contains("1111"),
            "Trailing card group leaked: {}",
            res.masked_text
        );
    }

    #[test]
    fn r16_11_strips_variation_selectors_tag_chars_and_c0_controls() {
        let mut dict = EncryptedDictionary::new();
        dict.try_add_term("極秘\u{FE0F}案件ゼウス").expect("add dict with VS");
        dict.try_add_term("プロジェクトX").expect("add clean dict");
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let input = "極秘\u{FE0F}案件ゼウス / プロジェクト\u{FE0F}X / 090\u{FE0F}-1234-5678 / taro\u{FE0F}@example.co.jp / sk-proj-\u{0000}abcDEF1234567890xyz / mail2\u{E0020}@example.net";
        let res = mask_text(input, &dict, &cfg, &mut vault).expect("r16_11");
        assert!(!res.masked_text.contains("案件ゼウス"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("プロジェクト"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("1234-5678"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("taro"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("abcDEF1234567890xyz"), "{}", res.masked_text);
        assert!(!res.masked_text.contains("mail2"), "{}", res.masked_text);
    }

    #[test]
    fn r16_14_prevents_false_positives_on_dates_signed_numbers_cpp_scope_and_spin() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let safe_input = "01-01-2026 と 05-12-2025 / +100000円 / return ::add(x, y); ::cafe / spin: 3600 Chopin: Nocturne";
        let res_safe = mask_text(safe_input, &dict, &cfg, &mut vault).expect("r16_14 safe");
        assert_eq!(res_safe.masked_count, 0, "False positive: {}", res_safe.masked_text);

        let real_input = "::1 / 090-1234-5678 / +81-90-1234-5678 / pin: 1234 / db_pin: 5678";
        let res_real = mask_text(real_input, &dict, &cfg, &mut vault).expect("r16_14 real");
        assert!(!res_real.masked_text.contains("::1"), "{}", res_real.masked_text);
        assert!(!res_real.masked_text.contains("090-1234-5678"), "{}", res_real.masked_text);
        assert!(!res_real.masked_text.contains("+81-90-1234-5678"), "{}", res_real.masked_text);
        assert!(!res_real.masked_text.contains("1234"), "{}", res_real.masked_text);
        assert!(!res_real.masked_text.contains("5678"), "{}", res_real.masked_text);
    }

    #[test]
    fn r16_18_catches_short_basic_auth_without_english_false_positives() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        let creds = "Authorization: Basic dXNlcjpwYXNz / Basic cm9vdDoxMjM0";
        let res_creds = mask_text(creds, &dict, &cfg, &mut vault).expect("r16_18 creds");
        assert!(!res_creds.masked_text.contains("dXNlcjpwYXNz"), "{}", res_creds.masked_text);
        assert!(!res_creds.masked_text.contains("cm9vdDoxMjM0"), "{}", res_creds.masked_text);

        let prose = "Basic authentication and Basic configuration";
        let res_prose = mask_text(prose, &dict, &cfg, &mut vault).expect("r16_18 prose");
        assert_eq!(res_prose.masked_count, 0, "False positive: {}", res_prose.masked_text);
    }

    #[test]
    fn r16_18_handles_8char_padded_single_sided_and_unpadded_basic_auth() {
        let cases = [
            ("Authorization: Basic dTpwdw==", "dTpwdw=="),
            ("Authorization: Basic YTpiY2Q=", "YTpiY2Q="),
            (
                "Authorization: Basic c2tfbGl2ZV8xMjM0NTY3ODkwOg==",
                "c2tfbGl2ZV8xMjM0NTY3ODkwOg==",
            ),
            (
                "Authorization: Basic OnBlcnNvbmFsX2FjY2Vzc190b2tlbg==",
                "OnBlcnNvbmFsX2FjY2Vzc190b2tlbg==",
            ),
            (
                "Authorization: Basic c2tfbGl2ZV8xMjM0NTY3ODkwOg",
                "c2tfbGl2ZV8xMjM0NTY3ODkwOg",
            ),
            (
                "Authorization: Basic YWJjPj8_Ol9f",
                "YWJjPj8_Ol9f",
            ),
        ];
        for (input, token) in cases {
            let spans = detect_regex_spans(input);
            assert!(
                spans
                    .iter()
                    .any(|s| s.category == "regex_api_secret" && input[s.start..s.end].contains(token)),
                "Basic auth missed for {input}: {spans:?}"
            );
        }

        let safe_words = "Basic authentication Basic configuration Basic authorization Basic credentials Basic information";
        let safe_spans = detect_regex_spans(safe_words);
        assert!(
            safe_spans.is_empty(),
            "Basic English phrase false positive: {safe_spans:?}"
        );
    }

    #[test]
    fn r16_02_ipv6_pathological_colons_complete_in_linear_time() {
        let input = format!("{}::1 / 2001:db8::1", "a:".repeat(30_000));
        let started = std::time::Instant::now();
        let spans = detect_regex_spans(&input);
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "ipv6_candidate O(N^2) regression: elapsed={elapsed:?}"
        );
        assert!(
            spans
                .iter()
                .any(|s| s.category == "regex_ipv6" && &input[s.start..s.end] == "2001:db8::1"),
            "Valid IPv6 tail missed: {spans:?}"
        );
    }

    #[test]
    fn r24_aud_text_masker_fixes_card_mynumber_basic_jwt_invisible_and_phone() {
        let mut dict = EncryptedDictionary::new();
        dict.try_add_term("極秘案件ゼウス").expect("add dict");
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        // AUD-03 / AUD-04: スペース区切りプレフィックス・ハイフン後続有効期限カード番号
        for (input, secret) in [
            ("No.97 4111 1111 1111 1111", "1111"),
            ("4532015112830366-0829", "4532015112830366"),
            ("4532015112830366-123", "4532015112830366"),
            ("4111-1111-1111-1111-08-29", "4111-1111-1111-1111"),
        ] {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("card case");
            assert!(
                !res.masked_text.contains(secret),
                "Card leaked ({input}): {}",
                res.masked_text
            );
        }

        // AUD-05: mynumber skip-over
        for (input, secret) in [
            ("12345 1234 5678 9012", "1234 5678 9012"),
            ("FY2026 1234 5678 9012", "1234 5678 9012"),
            ("2026 1234 5678 9012", "9012"),
        ] {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("mynumber case");
            assert!(
                !res.masked_text.contains(secret),
                "MyNumber leaked ({input}): {}",
                res.masked_text
            );
        }

        // AUD-14 / AUD-15: 日本語密着 Basic・6文字Basic・OAuthBearer後続AKIA・偽JWT後続正規JWT
        let sec_cases = [
            ("認証はBasic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization: Basic dTpwdw", "dTpwdw"),
            ("OAuthBearer AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
            (
                "keyJ123456.123456.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ),
        ];
        for (input, secret) in sec_cases {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("secret case");
            assert!(
                !res.masked_text.contains(secret),
                "Secret leaked ({input}): {}",
                res.masked_text
            );
        }

        // AUD-16 / AUD-17 / AUD-81: C1制御文字等除去・巨大不可視入力の事前拒否・太字数字長音電話
        let inv = "taro\u{0080}@example.co.jp / 極秘\u{180B}案件ゼウス / 𝟎𝟗𝟎ー𝟏𝟐𝟑𝟒ー𝟓𝟔𝟕𝟖";
        let res_inv = mask_text(inv, &dict, &cfg, &mut vault).expect("invisible + bold phone");
        assert!(!res_inv.masked_text.contains("taro"), "{}", res_inv.masked_text);
        assert!(!res_inv.masked_text.contains("案件ゼウス"), "{}", res_inv.masked_text);
        assert!(!res_inv.masked_text.contains("1234"), "{}", res_inv.masked_text);

        let oversized_zw = "\u{200B}".repeat(2_000);
        assert!(matches!(
            NormalizedMapping::build_limited(&oversized_zw, 1024),
            Err(DetectorError::InputTooLarge { .. })
        ));

        // AUD-54 / AUD-55: 電話形式拡張・改行跨ぎ誤検知なし・IPv6前置きhex語
        for (input, secret) in [
            ("03 12345678", "12345678"),
            ("03 (1234) 5678", "5678"),
            ("+81(0)90-1234-5678", "1234-5678"),
            ("02012345678", "02012345678"),
            ("add:2001:0db8:85a3:0000:0000:8a2e:0370:7334", "7334"),
        ] {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("phone/ipv6");
            assert!(
                !res.masked_text.contains(secret),
                "Phone/IPv6 leaked ({input}): {}",
                res.masked_text
            );
        }
        let multiline_safe = "0012\n345\n678";
        let res_ml = mask_text(multiline_safe, &dict, &cfg, &mut vault).expect("multiline safe");
        assert_eq!(res_ml.masked_count, 0, "Multiline false positive: {}", res_ml.masked_text);
    }

    #[test]
    fn r29_aud2_text_masker_fixes_jwt_luhn_nfkc_and_phone() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        // [A-C1]: JWT / API シークレットの連結攻撃で線形時間完了 & timeout_ms=0 フェイルクローズ
        let mut huge_jwt = String::from("x");
        huge_jwt.push_str(&"eyJ123456.abcdef.".repeat(4_000));
        huge_jwt.push_str("123456");
        let t0 = std::time::Instant::now();
        let _ = detect_regex_spans_checked(&huge_jwt, 5_000).expect("linear jwt scan");
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(1),
            "JWT O(N^2) regression: {:?}",
            t0.elapsed()
        );
        let zero_cfg = DetectorConfig {
            timeout_ms: 0,
            ..DetectorConfig::default()
        };
        assert!(matches!(
            mask_text("4111-1111-1111-1111", &dict, &zero_cfg, &mut vault),
            Err(MaskError::AiFailClosed(DetectorError::TimeoutFailClosed { .. }))
        ));

        // [A-H2]: 有効カード + 有効期限 / CVV で先頭 BIN ("4111") が漏れないこと
        for input in [
            "4111-1111-1111-1111 0929",
            "4111-1111-1111-1111-09-29",
            "4111-1111-1111-1111 150",
        ] {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("card with exp/cvv");
            assert!(
                !res.masked_text.contains("4111"),
                "Card BIN leaked ({input}): {}",
                res.masked_text
            );
            assert!(
                !res.masked_text.contains("1111"),
                "Card body leaked ({input}): {}",
                res.masked_text
            );
        }

        // [A-H3]: 巨大な NFKC 膨張が事前出力上限前に展開中で即遮断されること
        let massive_nfkc = "\u{FDFA}".repeat(20_000);
        let small_cfg = DetectorConfig {
            timeout_ms: 500,
            caution_threshold: 0.65,
            max_input_bytes: 100_000,
        };
        assert!(matches!(
            mask_text(&massive_nfkc, &dict, &small_cfg, &mut vault),
            Err(MaskError::AiFailClosed(DetectorError::InputTooLarge { .. }))
        ));

        // [A-H4]: 0 始まり ID 直後の電話番号で末尾 "-5678" が漏れないこと
        for input in ["001 090-1234-5678", "0001\t090-1234-5678"] {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("id + phone");
            assert!(
                !res.masked_text.contains("5678") && !res.masked_text.contains("1234"),
                "Phone suffix leaked ({input}): {}",
                res.masked_text
            );
        }
    }

    #[test]
    fn r35_aud3_text_masker_long_bearer_and_spaced_phone_fixes() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        // [A-H1]: 境界不一致の長大 Bearer マッチを跨いで内部の sk-proj- / AKIA が読み飛ばされないこと
        let long_bearer_inner = format!(
            "xBearer {}/sk-proj-RealSecretKey1234567890/{}",
            "a".repeat(20),
            "a".repeat(600)
        );
        let res_b = mask_text(&long_bearer_inner, &dict, &cfg, &mut vault).expect("long bearer scan");
        assert!(
            !res_b.masked_text.contains("sk-proj-RealSecretKey1234567890"),
            "Secret inside long unmatched Bearer skipped: {}",
            res_b.masked_text
        );

        // [A-H2]: 空白区切り ID 直後の空白区切り電話番号で末尾4桁が漏れないこと
        for input in ["001 090 1234 5678", "0012 03 1234 5678"] {
            let res_p = mask_text(input, &dict, &cfg, &mut vault).expect("spaced id + spaced phone");
            assert!(
                !res_p.masked_text.contains("5678") && !res_p.masked_text.contains("1234"),
                "Spaced phone tail leaked ({input}): {}",
                res_p.masked_text
            );
        }
    }

    #[test]
    fn r40_diff_audit_phone_and_api_secret_linear_time() {
        let dict = EncryptedDictionary::new();
        let mut vault = UnmaskVault::new(600);
        let cfg = DetectorConfig::default();

        // [A-1]: 空白区切り電話番号の直後に別電話番号・日付・金額・郵便番号が続いても漏洩しないこと
        for (input, leaked_part) in [
            ("090 1234 5678 080 9876 5432", "090"),
            ("090 1234 5678\t2026/11/30", "5678"),
            ("03 1234 5678 5000円", "1234"),
            ("090 1234 5678 100-0001", "5678"),
            ("001 090 1234 5678 2026-11-30", "5678"),
        ] {
            let res = mask_text(input, &dict, &cfg, &mut vault).expect("spaced phone with trailing digits");
            assert!(
                !res.masked_text.contains(leaked_part),
                "Phone leaked ({input}): {}",
                res.masked_text
            );
        }

        // [A-2]: x + "AIza".repeat(50_000) が O(N^2) 劣化せず短時間でタイムアウトせず完了すること
        let repeated_aiza = format!("x{}", "AIza".repeat(50_000));
        let fast_cfg = DetectorConfig {
            timeout_ms: 2000,
            ..DetectorConfig::default()
        };
        let started = std::time::Instant::now();
        let res = mask_text(&repeated_aiza, &dict, &fast_cfg, &mut vault)
            .expect("repeated AIza with prefix must not quadratic-timeout");
        assert_eq!(res.masked_count, 0);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(1500),
            "took {:?}",
            started.elapsed()
        );
    }
}
