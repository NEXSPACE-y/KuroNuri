use crate::core::detector_ai::{AdditiveSpanDetector, BuiltinAiDetector, DetectedSpan, DetectorConfig};
use crate::core::image_redactor::RawRgbaImage;
use crate::core::text_masker::{detect_regex_spans_checked, NormalizedMapping};
use crate::storage::encrypted_dict::EncryptedDictionary;
use serde::Serialize;
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

#[cfg(windows)]
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
#[cfg(windows)]
use windows::core::HSTRING;
#[cfg(windows)]
use windows::Globalization::Language as WinRtLanguage;
#[cfg(windows)]
use windows::Graphics::Imaging::{BitmapAlphaMode, BitmapPixelFormat, SoftwareBitmap};
#[cfg(windows)]
use windows::Media::Ocr::OcrEngine;
#[cfg(windows)]
use windows::Storage::Streams::DataWriter;

/// ローカルOCRによる候補枠（提案専用：自動確定は禁止し、必ず人間が確認・適用する）
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OcrSuggestion {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub category: String,
    /// 候補層（1: 高確度機密 / 2: 番号・金額系 / 3: 表セル文脈・日付系）
    pub tier: u8,
}

#[derive(Clone, Debug)]
struct WordBox {
    byte_start: usize,
    byte_end: usize,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

fn is_ascii_word_char(c: char) -> bool {
    c.is_ascii_graphic()
}

fn is_contact_or_id_separator(c: char) -> bool {
    matches!(c, '-' | '@' | '.' | '_' | ':' | '/' | '+' | ',' | '(' | ')')
}

/// M-02是正: 日本語文字(CJK)間、近接する記号区切り断片、および超近接数字断片は無空白連結し、分離した語彙間のみスペース挿入する
fn should_insert_space(
    prev_word: &str,
    prev_x: u32,
    prev_w: u32,
    prev_h: u32,
    next_word: &str,
    next_x: u32,
    next_h: u32,
) -> bool {
    let Some(last) = prev_word.chars().next_back() else {
        return false;
    };
    let Some(first) = next_word.chars().next() else {
        return false;
    };
    let prev_right = prev_x.saturating_add(prev_w);
    let gap = next_x.saturating_sub(prev_right);
    let char_h = prev_h.max(next_h).max(1);
    if !(is_ascii_word_char(last) && is_ascii_word_char(first)) {
        return gap > (char_h * 45 / 100).max(6);
    }
    if is_contact_or_id_separator(last) || is_contact_or_id_separator(first) {
        let prev_single_num_comma = last == ','
            && prev_word.len() >= 2
            && !prev_word[..prev_word.len() - 1].contains(',')
            && prev_word[..prev_word.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_digit());
        let next_3digits_after_comma = next_word.len() >= 4
            && first == ','
            && next_word.as_bytes()[1..4].iter().all(|b| b.is_ascii_digit())
            && !next_word.as_bytes().get(4).is_some_and(|b| b.is_ascii_digit());
        let sep_limit = if (prev_single_num_comma && count_ascii_digits(next_word.as_bytes(), 0) == 3)
            || (prev_word.bytes().all(|b| b.is_ascii_digit())
                && (1..=3).contains(&prev_word.len())
                && next_3digits_after_comma)
        {
            (char_h / 2).max(5)
        } else if last == ',' || first == ',' {
            (char_h / 4).max(3)
        } else {
            (char_h / 2).max(4)
        };
        if gap <= sep_limit {
            return false;
        }
    }
    if gap <= (char_h / 6).max(2) && last.is_ascii_digit() && first.is_ascii_digit() {
        return false;
    }
    true
}

fn join_ocr_words(
    raw_words: Vec<(Zeroizing<String>, u32, u32, u32, u32)>,
) -> (Zeroizing<String>, Vec<WordBox>) {
    let total_cap: usize = raw_words.iter().map(|(s, ..)| s.len() + 1).sum();
    let mut joined = Zeroizing::new(String::with_capacity(total_cap));
    let mut boxes = Vec::with_capacity(raw_words.len());
    let mut prev: Option<(Zeroizing<String>, u32, u32, u32)> = None;

    for (w_text, x, y, width, height) in raw_words {
        if let Some((ref prev_text, prev_x, prev_w, prev_h)) = prev {
            if should_insert_space(prev_text, prev_x, prev_w, prev_h, &w_text, x, height) {
                joined.push(' ');
            }
        }
        let byte_start = joined.len();
        joined.push_str(&w_text);
        let byte_end = joined.len();
        boxes.push(WordBox {
            byte_start,
            byte_end,
            x,
            y,
            width,
            height,
        });
        prev = Some((w_text, x, width, height));
    }

    (joined, boxes)
}

fn deduplicate_suggestions_checked(
    mut list: Vec<OcrSuggestion>,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<OcrSuggestion>, String> {
    check_ocr_timeout(start_time, timeout)?;
    list.sort_by(|a, b| {
        let area_a = u64::from(a.width).saturating_mul(u64::from(a.height));
        let area_b = u64::from(b.width).saturating_mul(u64::from(b.height));
        a.tier
            .cmp(&b.tier)
            .then_with(|| area_b.cmp(&area_a))
            .then_with(|| a.y.cmp(&b.y))
            .then_with(|| a.x.cmp(&b.x))
    });
    let mut out: Vec<OcrSuggestion> = Vec::with_capacity(list.len());
    let mut cmp_steps = 0usize;
    for (idx, item) in list.into_iter().enumerate() {
        if idx & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        let ix0 = item.x;
        let iy0 = item.y;
        let ix1 = item.x.saturating_add(item.width);
        let iy1 = item.y.saturating_add(item.height);
        let item_area = u64::from(item.width).saturating_mul(u64::from(item.height));
        let mut covered = false;
        for existing in &out {
            cmp_steps += 1;
            if cmp_steps & 4095 == 0 {
                check_ocr_timeout(start_time, timeout)?;
            }
            let ex0 = existing.x;
            let ey0 = existing.y;
            let ex1 = existing.x.saturating_add(existing.width);
            let ey1 = existing.y.saturating_add(existing.height);
            if ix0 >= ex0 && iy0 >= ey0 && ix1 <= ex1 && iy1 <= ey1 {
                covered = true;
                break;
            }
            let ox0 = ix0.max(ex0);
            let oy0 = iy0.max(ey0);
            let ox1 = ix1.min(ex1);
            let oy1 = iy1.min(ey1);
            if ox1 > ox0 && oy1 > oy0 {
                let inter_area = u64::from(ox1 - ox0).saturating_mul(u64::from(oy1 - oy0));
                if item_area > 0 && inter_area.saturating_mul(5) >= item_area.saturating_mul(4) {
                    covered = true;
                    break;
                }
            }
        }
        if !covered {
            out.push(item);
        }
    }
    out.sort_by(|a, b| {
        a.y.cmp(&b.y)
            .then_with(|| a.x.cmp(&b.x))
            .then_with(|| a.tier.cmp(&b.tier))
    });
    Ok(out)
}

#[cfg(test)]
fn deduplicate_suggestions(list: Vec<OcrSuggestion>) -> Vec<OcrSuggestion> {
    deduplicate_suggestions_checked(list, Instant::now(), Duration::from_secs(60))
        .expect("test dedup")
}

const OCR_PADDING_PX: u32 = 3;

fn check_ocr_timeout(start: Instant, timeout: Duration) -> Result<(), String> {
    if timeout.is_zero() || start.elapsed() > timeout {
        Err(format!(
            "OCR 候補抽出処理がタイムアウト上限({}ms)を超過したためフェイルクローズしました",
            timeout.as_millis()
        ))
    } else {
        Ok(())
    }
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
        *buf = next;
    } else {
        buf.push_str(s);
    }
}

fn push_char_zeroizing(buf: &mut Zeroizing<String>, ch: char) {
    let mut tmp = [0u8; 4];
    push_str_zeroizing(buf, ch.encode_utf8(&mut tmp));
}

fn prev_char_before(text: &str, byte_pos: usize) -> Option<char> {
    text[..byte_pos].chars().next_back()
}

fn next_char_after(text: &str, byte_pos: usize) -> Option<char> {
    text[byte_pos..].chars().next()
}

fn count_ascii_digits(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i - start
}

fn count_ascii_alphas(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    i - start
}

fn skip_single_ascii_space(bytes: &[u8], pos: usize) -> usize {
    if pos < bytes.len() && bytes[pos] == b' ' {
        pos + 1
    } else {
        pos
    }
}

fn parse_ascii_u32(slice: &str) -> Option<u32> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<u32>().ok()
}

fn is_date_separator_or_alnum(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '.')
}

fn is_date_trailing_ok(text: &str, end: usize) -> bool {
    let Some(ch) = next_char_after(text, end) else {
        return true;
    };
    if ch == '.' {
        return !next_char_after(text, end + 1).is_some_and(|c| c.is_ascii_digit());
    }
    if ch == 'T' {
        // ISO-8601 の `YYYY-MM-DDThh:mm...` の 'T' のみ日付終端として許容
        let after_t = &text[end + 1..];
        let b = after_t.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_digit() && b[1].is_ascii_digit() && b[2] == b':' {
            return true;
        }
    }
    !is_date_separator_or_alnum(ch)
}

fn try_era_date_at(text: &str, pos: usize) -> Option<usize> {
    let rest = &text[pos..];
    let prefix_len = if let Some(p) = ["令和", "平成", "昭和", "大正"]
        .into_iter()
        .find(|p| rest.starts_with(p))
    {
        p.len()
    } else if matches!(rest.as_bytes().first(), Some(b'R' | b'H' | b'S' | b'r' | b'h' | b's')) {
        if prev_char_before(text, pos).is_some_and(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        1
    } else {
        return None;
    };

    let y_start = pos + prefix_len;
    let bytes = text.as_bytes();
    let y_end = if text[y_start..].starts_with("元") {
        y_start + "元".len()
    } else {
        let y_len = count_ascii_digits(bytes, y_start);
        if !(1..=2).contains(&y_len) {
            return None;
        }
        y_start + y_len
    };
    if !text[y_end..].starts_with('年') {
        return None;
    }
    let m_start = skip_single_ascii_space(bytes, y_end + '年'.len_utf8());
    let m_len = count_ascii_digits(bytes, m_start);
    if !(1..=2).contains(&m_len) || !text[m_start + m_len..].starts_with('月') {
        return None;
    }
    let d_start = skip_single_ascii_space(bytes, m_start + m_len + '月'.len_utf8());
    let day_len = count_ascii_digits(bytes, d_start);
    if !(1..=2).contains(&day_len) || !text[d_start + day_len..].starts_with('日') {
        return None;
    }
    let end = d_start + day_len + '日'.len_utf8();
    let month = parse_ascii_u32(&text[m_start..m_start + m_len])?;
    let day = parse_ascii_u32(&text[d_start..d_start + day_len])?;
    if (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && !next_char_after(text, end).is_some_and(|c| c.is_ascii_digit())
    {
        Some(end)
    } else {
        None
    }
}

/// 第3層日付候補および第2層誤分断除外用の線形日付検出 (`O(n)`)
fn detect_date_spans(
    normalized_text: &str,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<(usize, usize)>, String> {
    let mut spans = Vec::new();
    let bytes = normalized_text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut steps = 0usize;

    while pos < len {
        steps += 1;
        if steps & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        let Some(ch) = next_char_after(normalized_text, pos) else {
            break;
        };

        if let Some(end) = try_era_date_at(normalized_text, pos) {
            spans.push((pos, end));
            pos = end;
            continue;
        }

        if !ch.is_ascii_digit() {
            pos += ch.len_utf8();
            continue;
        }

        let prev_ch = prev_char_before(normalized_text, pos);
        let d_len = count_ascii_digits(bytes, pos);

        // 1) YYYY/MM/DD, YYYY-MM-DD, YYYY.MM.DD（`/`・`-` 前後の単一空白揺れ許容）
        if d_len == 4 && !prev_ch.is_some_and(is_date_separator_or_alnum) {
            if let Some(year) = parse_ascii_u32(&normalized_text[pos..pos + 4]) {
                if (1900..=2199).contains(&year) {
                    let sep_info = if pos + 4 < len && matches!(bytes[pos + 4], b'/' | b'-' | b'.')
                    {
                        Some((pos + 4, bytes[pos + 4]))
                    } else if pos + 5 < len
                        && bytes[pos + 4] == b' '
                        && matches!(bytes[pos + 5], b'/' | b'-')
                    {
                        Some((pos + 5, bytes[pos + 5]))
                    } else {
                        None
                    };
                    if let Some((sep_pos, sep)) = sep_info {
                        let allow_sp = sep != b'.';
                        let m_start = if allow_sp {
                            skip_single_ascii_space(bytes, sep_pos + 1)
                        } else {
                            sep_pos + 1
                        };
                        let m_len = count_ascii_digits(bytes, m_start);
                        if (1..=2).contains(&m_len) {
                            let sep2_pos = if allow_sp {
                                skip_single_ascii_space(bytes, m_start + m_len)
                            } else {
                                m_start + m_len
                            };
                            if sep2_pos < len && bytes[sep2_pos] == sep {
                                let d_start = if allow_sp {
                                    skip_single_ascii_space(bytes, sep2_pos + 1)
                                } else {
                                    sep2_pos + 1
                                };
                                let day_len = count_ascii_digits(bytes, d_start);
                                if (1..=2).contains(&day_len) {
                                    let end = d_start + day_len;
                                    let month =
                                        parse_ascii_u32(&normalized_text[m_start..m_start + m_len]);
                                    let day = parse_ascii_u32(&normalized_text[d_start..end]);
                                    if month.is_some_and(|m| (1..=12).contains(&m))
                                        && day.is_some_and(|d| (1..=31).contains(&d))
                                        && is_date_trailing_ok(normalized_text, end)
                                    {
                                        spans.push((pos, end));
                                        pos = end;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2) YYYY年M月D日 / YY年M月D日（`年`/`月` 直後の単一空白許容）
        if (d_len == 4 || d_len == 2) && !prev_ch.is_some_and(|c| c.is_ascii_digit()) {
            let year_ok = if d_len == 4 {
                parse_ascii_u32(&normalized_text[pos..pos + 4])
                    .is_some_and(|y| (1800..=2199).contains(&y))
            } else {
                true
            };
            if year_ok && normalized_text[pos + d_len..].starts_with('年') {
                let m_start = skip_single_ascii_space(bytes, pos + d_len + '年'.len_utf8());
                let m_len = count_ascii_digits(bytes, m_start);
                if (1..=2).contains(&m_len)
                    && normalized_text[m_start + m_len..].starts_with('月')
                {
                    let d_start = skip_single_ascii_space(bytes, m_start + m_len + '月'.len_utf8());
                    let day_len = count_ascii_digits(bytes, d_start);
                    if (1..=2).contains(&day_len)
                        && normalized_text[d_start + day_len..].starts_with('日')
                    {
                        let end = d_start + day_len + '日'.len_utf8();
                        let month = parse_ascii_u32(&normalized_text[m_start..m_start + m_len]);
                        let day = parse_ascii_u32(&normalized_text[d_start..d_start + day_len]);
                        if month.is_some_and(|m| (1..=12).contains(&m))
                            && day.is_some_and(|d| (1..=31).contains(&d))
                            && !next_char_after(normalized_text, end)
                                .is_some_and(|c| c.is_ascii_digit())
                        {
                            spans.push((pos, end));
                            pos = end;
                            continue;
                        }
                    }
                }
            }
        }

        // 3) M月D日（`月` 直後の単一空白許容）
        if (1..=2).contains(&d_len) && !prev_ch.is_some_and(|c| c.is_ascii_digit()) {
            if normalized_text[pos + d_len..].starts_with('月') {
                let d_start = skip_single_ascii_space(bytes, pos + d_len + '月'.len_utf8());
                let day_len = count_ascii_digits(bytes, d_start);
                if (1..=2).contains(&day_len)
                    && normalized_text[d_start + day_len..].starts_with('日')
                {
                    let end = d_start + day_len + '日'.len_utf8();
                    let month = parse_ascii_u32(&normalized_text[pos..pos + d_len]);
                    let day = parse_ascii_u32(&normalized_text[d_start..d_start + day_len]);
                    if month.is_some_and(|m| (1..=12).contains(&m))
                        && day.is_some_and(|d| (1..=31).contains(&d))
                    {
                        spans.push((pos, end));
                        pos = end;
                        continue;
                    }
                }
            }
        }

        // 4) M/D/YYYY または MM/DD/YYYY (米国式日付)、および M/D または MM/DD
        if (1..=2).contains(&d_len)
            && !prev_ch.is_some_and(|c| is_date_separator_or_alnum(c) || c == ':')
        {
            if pos + d_len < len && bytes[pos + d_len] == b'/' {
                let d_start = pos + d_len + 1;
                let day_len = count_ascii_digits(bytes, d_start);
                if (1..=2).contains(&day_len) {
                    let mid_end = d_start + day_len;
                    let month = parse_ascii_u32(&normalized_text[pos..pos + d_len]);
                    let day = parse_ascii_u32(&normalized_text[d_start..mid_end]);
                    if month.is_some_and(|m| (1..=12).contains(&m))
                        && day.is_some_and(|d| (1..=31).contains(&d))
                    {
                        if mid_end < len && bytes[mid_end] == b'/' {
                            let y_start = mid_end + 1;
                            let y_len = count_ascii_digits(bytes, y_start);
                            if y_len == 4 {
                                let end = y_start + 4;
                                if parse_ascii_u32(&normalized_text[y_start..end])
                                    .is_some_and(|y| (1900..=2199).contains(&y))
                                    && is_date_trailing_ok(normalized_text, end)
                                    && !next_char_after(normalized_text, end).is_some_and(|c| c == ':')
                                {
                                    spans.push((pos, end));
                                    pos = end;
                                    continue;
                                }
                            }
                        } else if is_date_trailing_ok(normalized_text, mid_end)
                            && !next_char_after(normalized_text, mid_end).is_some_and(|c| c == ':')
                        {
                            spans.push((pos, mid_end));
                            pos = mid_end;
                            continue;
                        }
                    }
                }
            }
        }

        pos += d_len.max(1);
    }

    Ok(spans)
}

/// 第2層誤検出除外用の線形時刻検出 (`HH:MM` / `HH:MM:SS` / `H時M分` / `H時M分S秒`)
fn detect_time_spans(
    normalized_text: &str,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<(usize, usize)>, String> {
    let mut spans = Vec::new();
    let bytes = normalized_text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut steps = 0usize;

    while pos < len {
        steps += 1;
        if steps & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        let Some(ch) = next_char_after(normalized_text, pos) else {
            break;
        };
        if !ch.is_ascii_digit() {
            pos += ch.len_utf8();
            continue;
        }

        let prev_ch = prev_char_before(normalized_text, pos);
        let h_len = count_ascii_digits(bytes, pos);
        if (1..=2).contains(&h_len)
            && !prev_ch.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '/'))
        {
            if pos + h_len < len && bytes[pos + h_len] == b':' {
                let m_start = pos + h_len + 1;
                let m_len = count_ascii_digits(bytes, m_start);
                if m_len == 2 {
                    let mut end = m_start + 2;
                    let hour_ok = parse_ascii_u32(&normalized_text[pos..pos + h_len])
                        .is_some_and(|h| h <= 23);
                    let min_ok = parse_ascii_u32(&normalized_text[m_start..end])
                        .is_some_and(|m| m <= 59);
                    if hour_ok && min_ok {
                        if end + 3 <= len
                            && bytes[end] == b':'
                            && count_ascii_digits(bytes, end + 1) == 2
                        {
                            let s_ok = parse_ascii_u32(&normalized_text[end + 1..end + 3])
                                .is_some_and(|s| s <= 59);
                            if s_ok {
                                end += 3;
                            }
                        }
                        if !next_char_after(normalized_text, end)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.'))
                        {
                            spans.push((pos, end));
                            pos = end;
                            continue;
                        }
                    }
                }
            } else if normalized_text[pos + h_len..].starts_with('時') {
                let hour_ok = parse_ascii_u32(&normalized_text[pos..pos + h_len])
                    .is_some_and(|h| h <= 23);
                if hour_ok {
                    let m_start = skip_single_ascii_space(bytes, pos + h_len + '時'.len_utf8());
                    let m_len = count_ascii_digits(bytes, m_start);
                    if (1..=2).contains(&m_len)
                        && normalized_text[m_start + m_len..].starts_with('分')
                        && parse_ascii_u32(&normalized_text[m_start..m_start + m_len])
                            .is_some_and(|m| m <= 59)
                    {
                        let mut end = m_start + m_len + '分'.len_utf8();
                        let s_start = skip_single_ascii_space(bytes, end);
                        let s_len = count_ascii_digits(bytes, s_start);
                        if (1..=2).contains(&s_len)
                            && normalized_text[s_start + s_len..].starts_with('秒')
                            && parse_ascii_u32(&normalized_text[s_start..s_start + s_len])
                                .is_some_and(|s| s <= 59)
                        {
                            end = s_start + s_len + '秒'.len_utf8();
                        }
                        if !next_char_after(normalized_text, end)
                            .is_some_and(|c| c.is_ascii_alphanumeric())
                        {
                            spans.push((pos, end));
                            pos = end;
                            continue;
                        }
                    }
                }
            }
        }
        pos += h_len.max(1);
    }

    Ok(spans)
}

fn advance_containing_range_end(
    pos: usize,
    ranges: &[(usize, usize)],
    cursor: &mut usize,
) -> Option<usize> {
    while *cursor < ranges.len() && ranges[*cursor].1 <= pos {
        *cursor += 1;
    }
    if *cursor < ranges.len() && ranges[*cursor].0 <= pos && pos < ranges[*cursor].1 {
        Some(ranges[*cursor].1)
    } else {
        None
    }
}

fn overlaps_sorted_from_cursor(
    start: usize,
    end: usize,
    ranges: &[(usize, usize)],
    cursor: usize,
) -> bool {
    let mut idx = cursor;
    while idx < ranges.len() && ranges[idx].0 < end {
        if ranges[idx].1 > start {
            return true;
        }
        idx += 1;
    }
    false
}

fn is_sign_char(ch: char) -> bool {
    matches!(ch, '-' | '+' | '△' | '▲')
}

fn is_currency_prefix_char(ch: char) -> bool {
    matches!(ch, '¥' | '￥' | '$' | '€' | '£')
}

/// 数値本体（カンマ区切りまたは通常桁列＋任意小数部）を消費し、(終端バイト位置, カンマを含むか) を返す
fn consume_numeric_body(text: &str, start: usize) -> Option<(usize, bool)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if start >= len || !bytes[start].is_ascii_digit() {
        return None;
    }

    let first_digits = count_ascii_digits(bytes, start);
    let mut end = start + first_digits;
    let mut has_comma = false;

    if first_digits <= 3 {
        let mut cursor = end;
        let mut comma_valid = true;
        while cursor < len {
            let comma_pos = if bytes[cursor] == b',' {
                cursor
            } else if !has_comma
                && bytes[cursor] == b' '
                && cursor + 1 < len
                && bytes[cursor + 1] == b','
            {
                cursor + 1
            } else {
                break;
            };
            let has_space = comma_pos + 1 < len && bytes[comma_pos + 1] == b' ';
            let d_start = skip_single_ascii_space(bytes, comma_pos + 1);
            let next_digits = count_ascii_digits(bytes, d_start);
            if next_digits == 0 {
                // 行末・文区切り・次金額前のカンマは直前で数値本体を正常確定
                break;
            }
            if has_comma && has_space {
                // 既にカンマ付き数値が完成している場合、カンマ+空白後の数値は別金額・別項目の列挙境界として分離する
                break;
            }
            if next_digits == 3 {
                let after = d_start + 3;
                if after < len && bytes[after].is_ascii_digit() {
                    comma_valid = false;
                    break;
                }
                has_comma = true;
                cursor = after;
            } else {
                comma_valid = false;
                break;
            }
        }
        if comma_valid && has_comma {
            end = cursor;
        } else {
            has_comma = false;
        }
    }

    if end < len && bytes[end] == b'.' {
        let frac_len = count_ascii_digits(bytes, end + 1);
        if (1..=4).contains(&frac_len) {
            let after_frac = end + 1 + frac_len;
            if !next_char_after(text, after_frac).is_some_and(|c| c == '.') {
                end = after_frac;
            }
        }
    }

    Some((end, has_comma))
}

/// 通貨単位直前専用の 3 桁区切り数値本体（OCR がカンマをピリオドに誤読した `123.456円` 等も許容）
fn consume_currency_dot_comma_body(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    if start >= len || !bytes[start].is_ascii_digit() {
        return None;
    }
    let first_digits = count_ascii_digits(bytes, start);
    if !(1..=3).contains(&first_digits) {
        return None;
    }
    let mut cursor = start + first_digits;
    let mut has_sep = false;
    while cursor < len {
        let sep_pos = if matches!(bytes[cursor], b',' | b'.') {
            cursor
        } else if !has_sep
            && bytes[cursor] == b' '
            && cursor + 1 < len
            && matches!(bytes[cursor + 1], b',' | b'.')
        {
            cursor + 1
        } else {
            break;
        };
        let d_start = skip_single_ascii_space(bytes, sep_pos + 1);
        if count_ascii_digits(bytes, d_start) == 3 {
            let after = d_start + 3;
            if after < len && bytes[after].is_ascii_digit() {
                return None;
            }
            has_sep = true;
            cursor = after;
        } else {
            return None;
        }
    }
    if has_sep {
        Some(cursor)
    } else {
        None
    }
}

fn is_numeric_trailing_ok(text: &str, end: usize) -> bool {
    let Some(ch) = next_char_after(text, end) else {
        return true;
    };
    if matches!(ch, '.' | ',') {
        return !next_char_after(text, end + 1).is_some_and(|c| c.is_ascii_digit());
    }
    !ch.is_ascii_alphanumeric()
}

fn consume_currency_unit_suffix(text: &str, pos: usize) -> Option<usize> {
    for unit in ["万円", "千円", "億円", "円"] {
        if text[pos..].starts_with(unit) {
            let end = pos + unit.len();
            if !next_char_after(text, end).is_some_and(|c| c.is_ascii_alphanumeric()) {
                return Some(end);
            }
        }
    }
    None
}

fn try_currency_prefix_amount(text: &str, pos: usize) -> Option<usize> {
    let first = next_char_after(text, pos)?;
    let has_leading_sign = is_sign_char(first);
    let prev_ch = prev_char_before(text, pos);
    if prev_ch.is_some_and(|c| c.is_ascii_alphanumeric() || (has_leading_sign && is_sign_char(c))) {
        return None;
    }
    let mut cur = pos;
    if has_leading_sign {
        cur += first.len_utf8();
    }
    let curr_ch = next_char_after(text, cur)?;
    if !is_currency_prefix_char(curr_ch) {
        return None;
    }
    cur += curr_ch.len_utf8();
    if cur < text.len() && text.as_bytes()[cur] == b' ' {
        cur += 1;
    }
    if let Some(after_curr) = next_char_after(text, cur) {
        if is_sign_char(after_curr) {
            cur += after_curr.len_utf8();
        }
    }
    let (num_end, _) = consume_numeric_body(text, cur)?;
    if !is_numeric_trailing_ok(text, num_end) {
        return None;
    }
    let after_num = skip_single_ascii_space(text.as_bytes(), num_end);
    if let Some(unit_end) = consume_currency_unit_suffix(text, after_num) {
        return Some(unit_end);
    }
    Some(num_end)
}

fn try_currency_unit_amount(text: &str, pos: usize) -> Option<usize> {
    let first = next_char_after(text, pos)?;
    let has_leading_sign = is_sign_char(first);
    let prev_ch = prev_char_before(text, pos);
    if prev_ch.is_some_and(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, ',' | '.')
            || (has_leading_sign && is_sign_char(c))
    }) {
        return None;
    }
    let mut cur = pos;
    if has_leading_sign {
        cur += first.len_utf8();
    }
    if let Some((num_end, _)) = consume_numeric_body(text, cur) {
        let after_num = skip_single_ascii_space(text.as_bytes(), num_end);
        if let Some(unit_end) = consume_currency_unit_suffix(text, after_num) {
            return Some(unit_end);
        }
    }
    if let Some(num_end) = consume_currency_dot_comma_body(text, cur) {
        let after_num = skip_single_ascii_space(text.as_bytes(), num_end);
        return consume_currency_unit_suffix(text, after_num);
    }
    None
}

fn try_comma_number(text: &str, pos: usize) -> Option<usize> {
    let first = next_char_after(text, pos)?;
    let has_leading_sign = is_sign_char(first);
    let prev_ch = prev_char_before(text, pos);
    if prev_ch.is_some_and(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, ',' | '.')
            || (has_leading_sign && is_sign_char(c))
    }) {
        return None;
    }
    let mut cur = pos;
    if has_leading_sign {
        cur += first.len_utf8();
    }
    let (num_end, has_comma) = consume_numeric_body(text, cur)?;
    if !has_comma || !is_numeric_trailing_ok(text, num_end) {
        return None;
    }
    Some(num_end)
}

fn try_hyphen_number(text: &str, pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes[pos].is_ascii_digit() {
        return None;
    }
    if prev_char_before(text, pos).is_some_and(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '.')
    }) {
        return None;
    }
    let first_len = count_ascii_digits(bytes, pos);
    if !(1..=8).contains(&first_len) {
        return None;
    }
    let mut cur = pos + first_len;
    let mut groups = 1usize;
    let mut total_digits = first_len;

    while cur < bytes.len() && bytes[cur] == b'-' {
        let g_len = count_ascii_digits(bytes, cur + 1);
        if !(1..=8).contains(&g_len) {
            return None;
        }
        groups += 1;
        total_digits += g_len;
        cur += 1 + g_len;
    }

    if groups < 2 || total_digits < 5 {
        return None;
    }
    if let Some(after) = next_char_after(text, cur) {
        if after == '.' {
            if next_char_after(text, cur + 1).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
        } else if after.is_ascii_alphanumeric() || matches!(after, '-' | ':' | '/') {
            return None;
        }
    }
    Some(cur)
}

fn is_url_or_host_port_prefix(text: &str, colon_end: usize) -> bool {
    let prefix = &text[..colon_end.saturating_sub(1)];
    let token_start = prefix
        .rfind(|c: char| c.is_whitespace())
        .map_or(0, |idx| idx + text[idx..].chars().next().map_or(1, char::len_utf8));
    let host_part = &prefix[token_start..];
    if host_part.ends_with('.') {
        return false;
    }
    let port_digits = count_ascii_digits(text.as_bytes(), colon_end);
    if !(1..=5).contains(&port_digits) {
        return false;
    }
    let Some(port_num) = parse_ascii_u32(&text[colon_end..colon_end + port_digits]) else {
        return false;
    };
    if !(1..=65535).contains(&port_num) {
        return false;
    }
    if host_part.contains("://") || host_part.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if !host_part.contains('.')
        || host_part.starts_with('.')
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']'))
    {
        return false;
    }
    let labels: Vec<&str> = host_part.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    if labels.len() == 4 && labels.iter().all(|l| l.parse::<u8>().is_ok()) {
        return true;
    }
    let last_label = labels.last().copied().unwrap_or("");
    if last_label.len() < 2 || !last_label.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let lower_last = last_label.to_ascii_lowercase();
    !matches!(
        lower_last.as_str(),
        "no" | "id" | "tel" | "acc" | "acct" | "ref" | "num" | "ext" | "pin" | "otp" | "ver" | "code"
    )
}

fn try_plain_digits(text: &str, pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes[pos].is_ascii_digit() {
        return None;
    }
    let prev = prev_char_before(text, pos);
    if prev.is_some_and(|c| c.is_ascii_alphanumeric() || c == '.') {
        return None;
    }
    if prev == Some(':') && is_url_or_host_port_prefix(text, pos) {
        return None;
    }
    let d_len = count_ascii_digits(bytes, pos);
    if d_len < 4 {
        return None;
    }
    let end = pos + d_len;
    if let Some(after) = next_char_after(text, end) {
        if after == '.' {
            if next_char_after(text, end + 1).is_some_and(|c| c.is_ascii_digit()) {
                return None;
            }
        } else if after.is_ascii_alphanumeric() || matches!(after, '-' | ':' | '/') {
            return None;
        }
    }
    Some(end)
}

fn is_code_trailing_ok(text: &str, end: usize) -> bool {
    let Some(after) = next_char_after(text, end) else {
        return true;
    };
    if after == '.' {
        return !next_char_after(text, end + 1).is_some_and(|c| c.is_ascii_digit());
    }
    !(after.is_ascii_alphanumeric() || matches!(after, '@' | '/' | ':' | '-'))
}

fn is_url_scheme_prefix(text: &str, colon_end: usize) -> bool {
    let prefix = &text[..colon_end.saturating_sub(1)];
    let token_start = prefix
        .rfind(|c: char| c.is_whitespace())
        .map_or(0, |idx| idx + text[idx..].chars().next().map_or(1, char::len_utf8));
    prefix[token_start..].contains("://")
}

fn try_alnum_prefixed_code(text: &str, pos: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    if !bytes[pos].is_ascii_alphabetic() {
        return None;
    }
    let prev = prev_char_before(text, pos);
    if prev.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '/' | '@' | '-' | '_')) {
        return None;
    }
    if prev == Some(':') && is_url_scheme_prefix(text, pos) {
        return None;
    }
    let alpha_len = count_ascii_alphas(bytes, pos);
    if !(1..=4).contains(&alpha_len) {
        return None;
    }
    let mut cur = pos + alpha_len;
    let has_sep = cur < bytes.len() && matches!(bytes[cur], b'-' | b'_');
    if has_sep {
        cur += 1;
    }
    let d1 = count_ascii_digits(bytes, cur);
    if d1 == 0 {
        return None;
    }
    let mut seg_cur = cur + d1;
    let mut total_digits = d1;
    let mut hyphen_groups = 0usize;
    while seg_cur < bytes.len() && bytes[seg_cur] == b'-' {
        let g_len = count_ascii_digits(bytes, seg_cur + 1);
        if !(1..=8).contains(&g_len) {
            return None;
        }
        hyphen_groups += 1;
        total_digits += g_len;
        seg_cur += 1 + g_len;
    }
    let valid_shape = if hyphen_groups > 0 {
        total_digits >= 4
    } else {
        d1 >= 5
    };
    if valid_shape && is_code_trailing_ok(text, seg_cur) {
        Some(seg_cur)
    } else {
        None
    }
}

/// 第2層（番号・金額系）の線形時間 `O(n + m)` 検出（タイムアウト時フェイルクローズ）
fn detect_tier2_numeric_spans(
    normalized_text: &str,
    excluded_date_spans: &[(usize, usize)],
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<DetectedSpan>, String> {
    let time_spans = detect_time_spans(normalized_text, start_time, timeout)?;
    let mut spans = Vec::new();
    let len = normalized_text.len();
    let mut pos = 0usize;
    let mut steps = 0usize;
    let mut date_cursor = 0usize;
    let mut time_cursor = 0usize;

    while pos < len {
        steps += 1;
        if steps & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }

        let skip_d = advance_containing_range_end(pos, excluded_date_spans, &mut date_cursor);
        let skip_t = advance_containing_range_end(pos, &time_spans, &mut time_cursor);
        if let Some(skip_end) = skip_d.into_iter().chain(skip_t).max() {
            if skip_end > pos {
                pos = skip_end;
                continue;
            }
        }

        let candidate = try_currency_prefix_amount(normalized_text, pos)
            .map(|end| (end, "ocr_amount"))
            .or_else(|| try_currency_unit_amount(normalized_text, pos).map(|end| (end, "ocr_amount")))
            .or_else(|| try_comma_number(normalized_text, pos).map(|end| (end, "ocr_amount")))
            .or_else(|| try_hyphen_number(normalized_text, pos).map(|end| (end, "ocr_number_code")))
            .or_else(|| try_plain_digits(normalized_text, pos).map(|end| (end, "ocr_number_code")))
            .or_else(|| try_alnum_prefixed_code(normalized_text, pos).map(|end| (end, "ocr_number_code")));

        if let Some((end, category)) = candidate {
            if !overlaps_sorted_from_cursor(pos, end, excluded_date_spans, date_cursor)
                && !overlaps_sorted_from_cursor(pos, end, &time_spans, time_cursor)
            {
                spans.push(DetectedSpan {
                    start: pos,
                    end,
                    category,
                });
                pos = end;
                continue;
            }
        }

        let step = next_char_after(normalized_text, pos).map_or(1, char::len_utf8);
        pos += step;
    }

    Ok(spans)
}

fn clamp_padded_box(
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
    image_width: u32,
    image_height: u32,
) -> Option<(u32, u32, u32, u32)> {
    if max_x <= min_x || max_y <= min_y || min_x >= image_width || min_y >= image_height {
        return None;
    }
    let pad_x0 = min_x.saturating_sub(OCR_PADDING_PX);
    let pad_y0 = min_y.saturating_sub(OCR_PADDING_PX);
    let pad_x1 = max_x.saturating_add(OCR_PADDING_PX).min(image_width.max(1));
    let pad_y1 = max_y.saturating_add(OCR_PADDING_PX).min(image_height.max(1));
    let w = pad_x1.saturating_sub(pad_x0);
    let h = pad_y1.saturating_sub(pad_y0);
    if w == 0 || h == 0 {
        None
    } else {
        Some((pad_x0, pad_y0, w, h))
    }
}

fn span_to_suggestion(
    line_text: &str,
    mapping: &NormalizedMapping,
    words: &[WordBox],
    start: usize,
    end: usize,
    category: &str,
    tier: u8,
    image_width: u32,
    image_height: u32,
) -> Option<OcrSuggestion> {
    let (orig_start, orig_end) = mapping.to_original_span(line_text, start, end)?;
    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    let mut hit = false;

    for w in words {
        if w.byte_end > orig_start && w.byte_start < orig_end {
            hit = true;
            min_x = min_x.min(w.x);
            min_y = min_y.min(w.y);
            max_x = max_x.max(w.x.saturating_add(w.width));
            max_y = max_y.max(w.y.saturating_add(w.height));
        }
    }

    if !hit {
        return None;
    }
    let (x, y, width, height) =
        clamp_padded_box(min_x, min_y, max_x, max_y, image_width, image_height)?;

    Some(OcrSuggestion {
        x,
        y,
        width,
        height,
        category: category.to_string(),
        tier,
    })
}

const HONORIFIC_BLACKLIST_EXACT: &[&str] = &[
    "姫",
    "神",
    "奥",
    "王",
    "仏",
    "殿",
    "皆",
    "みな",
    "お父",
    "お母",
    "お兄",
    "お姉",
];

const HONORIFIC_BLACKLIST_SUFFIX: &[&str] = &[
    "お客",
    "御客",
    "おきゃく",
    "お客様",
    "御客様",
    "皆様",
    "御中",
    "貴社",
    "御社",
    "ご担当",
    "利用",
    "登録",
    "購入",
    "契約",
    "申込",
    "お申込",
    "本人",
    "家族",
    "担当",
    "代理",
    "個人",
    "法人",
    "関係",
    "会員",
    "ご会員",
    "ご利用",
    "ご契約",
    "ご購入",
    "ご本人",
    "ご家族",
    "取引先",
    "お取引先",
    "代表",
    "社長",
    "部長",
    "課長",
    "店長",
    "先生",
    "旦那",
    "主人",
    "ご主人",
    "女王",
    "お嬢",
    "お坊",
    "おじい",
    "おばあ",
    "お日",
    "お月",
    "お星",
    "お天道",
    "お互い",
    "皆々",
    "関係各位",
    "事業主",
    "代理人",
    "受取人",
    "振込人",
    "送金人",
    "名義人",
    "契約者",
    "申込者",
    "所有者",
    "利用者",
    "保護者",
    "従業員",
    "社員",
    "職員",
    "スタッフ",
    "ユーザー",
    "ユーザ",
    "ゲスト",
    "メンバー",
    "カスタマー",
    "オーナー",
    "クライアント",
    "同様",
    "模様",
    "苦労",
    "御苦労",
    "疲れ",
    "お疲れ",
];

fn is_cjk_kanji(c: char) -> bool {
    matches!(c, '\u{4E00}'..='\u{9FFF}' | '\u{3400}'..='\u{4DBF}' | '\u{F900}'..='\u{FAFF}' | '々')
}

fn is_hiragana_char(c: char) -> bool {
    matches!(c, '\u{3041}'..='\u{3096}' | 'ー')
}

fn is_katakana_char(c: char) -> bool {
    matches!(c, '\u{30A1}'..='\u{30FA}' | 'ー')
}

fn is_name_script_char(c: char) -> bool {
    is_cjk_kanji(c) || is_hiragana_char(c) || is_katakana_char(c)
}

fn is_single_particle_token(part: &str) -> bool {
    matches!(
        part,
        "は" | "が" | "を" | "に" | "へ" | "と" | "で" | "の" | "や" | "も" | "か" | "お" | "ご"
    )
}

fn is_honorific_generic_blacklisted(
    raw_span: &str,
    honorific_char: char,
    has_space_before_honorific: bool,
) -> bool {
    let mut compact = Zeroizing::new(String::with_capacity(raw_span.len()));
    for ch in raw_span.chars() {
        if !matches!(ch, ' ' | '\u{3000}') {
            push_char_zeroizing(&mut compact, ch);
        }
    }
    if compact.is_empty() {
        return true;
    }
    let s = compact.as_str();
    if s.ends_with("者") || s.ends_with("各位") || s.ends_with("各位様") || s.ends_with("各位殿") {
        return true;
    }
    if !has_space_before_honorific
        && honorific_char == '様'
        && (s.ends_with("同")
            || s.ends_with("模")
            || s.ends_with("仕")
            || s == "馳走"
            || s == "ご馳走")
    {
        return true;
    }
    if !has_space_before_honorific && honorific_char == '殿' && s.ends_with("宮") {
        return true;
    }
    if HONORIFIC_BLACKLIST_EXACT.iter().any(|kw| s == *kw) {
        return true;
    }
    HONORIFIC_BLACKLIST_SUFFIX
        .iter()
        .any(|kw| s == *kw || s.ends_with(kw))
}

fn is_honorific_left_boundary(text: &str, byte_pos: usize, starts_with_kanji: bool) -> bool {
    match prev_char_before(text, byte_pos) {
        None => true,
        Some(prev) => {
            !is_name_script_char(prev)
                || (starts_with_kanji && matches!(prev, '\u{3041}'..='\u{3096}'))
        }
    }
}

/// 第1層補助: 敬称（「〇〇 〇〇 様」「〇〇〇〇 様」・殿）直前の日本語氏名スパンを線形抽出する
fn detect_ocr_honorific_name_spans(
    normalized_text: &str,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<DetectedSpan>, String> {
    let mut spans = Vec::new();
    let mut pos = 0usize;
    let mut steps = 0usize;

    while pos < normalized_text.len() {
        steps += 1;
        if steps & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        let Some(ch) = next_char_after(normalized_text, pos) else {
            break;
        };
        let ch_len = ch.len_utf8();
        if !matches!(ch, '様' | '殿') {
            pos += ch_len;
            continue;
        }

        // 後続ガード（様子 / 様々 / 様式 / 殿堂 / 殿下 等を除外）
        let after_honorific = pos + ch_len;
        let blocked_suffix = match ch {
            '様' => next_char_after(normalized_text, after_honorific)
                .is_some_and(|nx| matches!(nx, '子' | '々' | '式' | '態' | '相' | '部')),
            '殿' => next_char_after(normalized_text, after_honorific)
                .is_some_and(|nx| matches!(nx, '堂' | '下' | '中' | '様')),
            _ => false,
        };
        if blocked_suffix {
            pos = after_honorific;
            continue;
        }

        // 直前空白（半角/全角）を最大 2 文字スキップ
        let mut name_end = pos;
        for _ in 0..2 {
            if let Some(sp @ (' ' | '\u{3000}')) = prev_char_before(normalized_text, name_end) {
                name_end = name_end.saturating_sub(sp.len_utf8());
            } else {
                break;
            }
        }

        // パターン A: [境界] + [姓: 漢字/かな/カナ 1..=5] + [半角/全角空白 1 個] + [名: 漢字/かな/カナ 1..=5]
        let mut matched_start: Option<usize> = None;
        let mut cur = name_end;
        let mut part2_chars = 0usize;
        while part2_chars < 5 {
            let Some(pc) = prev_char_before(normalized_text, cur) else {
                break;
            };
            if !is_name_script_char(pc) {
                break;
            }
            cur -= pc.len_utf8();
            part2_chars += 1;
        }
        let part2_start = cur;
        if (1..=5).contains(&part2_chars) {
            if let Some(mid_sp @ (' ' | '\u{3000}')) = prev_char_before(normalized_text, part2_start) {
                let mut cur1 = part2_start - mid_sp.len_utf8();
                let part1_end = cur1;
                let mut part1_chars = 0usize;
                while part1_chars < 5 {
                    let Some(pc) = prev_char_before(normalized_text, cur1) else {
                        break;
                    };
                    if !is_name_script_char(pc) {
                        break;
                    }
                    cur1 -= pc.len_utf8();
                    part1_chars += 1;
                }
                let part1_start = cur1;
                let total_chars = part1_chars + part2_chars;
                let p1 = &normalized_text[part1_start..part1_end];
                let starts_kanji = p1.chars().next().is_some_and(is_cjk_kanji);
                if (1..=5).contains(&part1_chars)
                    && (2..=10).contains(&total_chars)
                    && is_honorific_left_boundary(normalized_text, part1_start, starts_kanji)
                {
                    let p2 = &normalized_text[part2_start..name_end];
                    let p1_is_honorific_or_generic = p1.contains('様')
                        || p1.contains('殿')
                        || p1.ends_with("者")
                        || (!matches!(p1, "王" | "奥" | "神" | "姫" | "仏")
                            && HONORIFIC_BLACKLIST_EXACT.iter().any(|kw| p1 == *kw))
                        || HONORIFIC_BLACKLIST_SUFFIX
                            .iter()
                            .any(|kw| p1 == *kw || p1.ends_with(kw));
                    if !p1_is_honorific_or_generic
                        && !is_single_particle_token(p1)
                        && !is_single_particle_token(p2)
                    {
                        matched_start = Some(part1_start);
                    }
                }
            }
        }

        // パターン B: [境界] + ([漢字 2..=5] / [漢字 1..=3 + ひらがな 1..=4 (計3..=6)] / [カタカナ 3..=8])
        if matched_start.is_none() {
            // B-1: 漢字 2..=5
            let mut k_cur = name_end;
            let mut k_chars = 0usize;
            while k_chars < 5 {
                let Some(pc) = prev_char_before(normalized_text, k_cur) else {
                    break;
                };
                if !is_cjk_kanji(pc) {
                    break;
                }
                k_cur -= pc.len_utf8();
                k_chars += 1;
            }
            if (2..=5).contains(&k_chars) && is_honorific_left_boundary(normalized_text, k_cur, true) {
                matched_start = Some(k_cur);
            } else {
                // B-2: 漢字 1..=3 + ひらがな 1..=4 (合計 3..=6 文字、例: 山田はなこ様)
                let mut kh_cur = name_end;
                let mut hira_chars = 0usize;
                while hira_chars < 4 {
                    let Some(pc) = prev_char_before(normalized_text, kh_cur) else {
                        break;
                    };
                    if !is_hiragana_char(pc) {
                        break;
                    }
                    kh_cur -= pc.len_utf8();
                    hira_chars += 1;
                }
                let hira_start = kh_cur;
                if (1..=4).contains(&hira_chars) {
                    let hira_part = &normalized_text[hira_start..name_end];
                    let non_name_hira = matches!(
                        hira_part,
                        "の" | "な"
                            | "に"
                            | "で"
                            | "を"
                            | "が"
                            | "は"
                            | "へ"
                            | "と"
                            | "や"
                            | "も"
                            | "への"
                            | "での"
                            | "との"
                            | "からの"
                            | "までの"
                            | "もの"
                            | "こと"
                            | "いう"
                            | "いうの"
                            | "ための"
                            | "する"
                            | "した"
                            | "して"
                            | "され"
                            | "れる"
                            | "ない"
                            | "みな"
                            | "のみな"
                    ) || hira_part.ends_with("する")
                        || hira_part.ends_with("した")
                        || hira_part.ends_with("して")
                        || hira_part.ends_with("みな");
                    let blocked_na_suffix = ch == '様'
                        && next_char_after(normalized_text, after_honorific)
                            .is_some_and(|nx| nx == 'な');
                    let mut kanji_chars = 0usize;
                    while kanji_chars < 3 {
                        let Some(pc) = prev_char_before(normalized_text, kh_cur) else {
                            break;
                        };
                        if !is_cjk_kanji(pc) {
                            break;
                        }
                        kh_cur -= pc.len_utf8();
                        kanji_chars += 1;
                    }
                    let total_kh = kanji_chars + hira_chars;
                    if !non_name_hira
                        && !blocked_na_suffix
                        && (1..=3).contains(&kanji_chars)
                        && (3..=6).contains(&total_kh)
                        && is_honorific_left_boundary(normalized_text, kh_cur, true)
                    {
                        matched_start = Some(kh_cur);
                    }
                }
                // B-3: カタカナ 3..=8
                if matched_start.is_none() {
                    let mut kata_cur = name_end;
                    let mut kata_chars = 0usize;
                    while kata_chars < 8 {
                        let Some(pc) = prev_char_before(normalized_text, kata_cur) else {
                            break;
                        };
                        if !is_katakana_char(pc) {
                            break;
                        }
                        kata_cur -= pc.len_utf8();
                        kata_chars += 1;
                    }
                    if (3..=8).contains(&kata_chars)
                        && is_honorific_left_boundary(normalized_text, kata_cur, false)
                    {
                        matched_start = Some(kata_cur);
                    }
                }
            }
        }

        if let Some(start) = matched_start {
            let candidate_str = &normalized_text[start..name_end];
            let has_space_before_honorific = name_end < pos;
            if !is_honorific_generic_blacklisted(candidate_str, ch, has_space_before_honorific) {
                spans.push(DetectedSpan {
                    start,
                    end: name_end,
                    category: "ocr_honorific_name",
                });
            }
        }

        pos = after_honorific;
    }

    Ok(spans)
}

/// 第1層補助2: アスタリスク等で一部伏字化されたメールアドレス (`**xx**@domain`) を線形抽出する
fn detect_ocr_masked_email_spans(
    normalized_text: &str,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<DetectedSpan>, String> {
    let mut spans = Vec::new();
    let bytes = normalized_text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut steps = 0usize;

    while i < len {
        steps += 1;
        if steps & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        if bytes[i] != b'@' {
            i += normalized_text[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let mut l_start = i;
        while l_start > 0 {
            let b = bytes[l_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-' | b'*') {
                l_start -= 1;
            } else {
                break;
            }
        }
        let local = &normalized_text[l_start..i];
        let local_has_star = local.contains('*');
        let local_len_ok = local.len() >= 2;
        if local_len_ok && local_has_star {
            let mut r_end = i + 1;
            while r_end < len {
                let b = bytes[r_end];
                if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-') {
                    r_end += 1;
                } else {
                    break;
                }
            }
            let domain = &normalized_text[i + 1..r_end];
            if !domain.starts_with(['.', '-']) && !domain.ends_with(['.', '-']) {
                if let Some((_, tld)) = domain.rsplit_once('.') {
                    let labels_valid = domain
                        .split('.')
                        .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'));
                    if labels_valid
                        && tld.len() >= 2
                        && tld.bytes().all(|b| b.is_ascii_alphabetic())
                        && !bytes.get(r_end).is_some_and(|b| b.is_ascii_alphanumeric())
                    {
                        spans.push(DetectedSpan {
                            start: l_start,
                            end: r_end,
                            category: "ocr_masked_email",
                        });
                        i = r_end;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    Ok(spans)
}

fn match_line_words_to_suggestions_with_deadline(
    line_text: &str,
    words: &[WordBox],
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
    image_width: u32,
    image_height: u32,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<OcrSuggestion>, String> {
    check_ocr_timeout(start_time, timeout)?;
    if line_text.trim().is_empty() || words.is_empty() {
        return Ok(Vec::new());
    }

    let remaining = timeout.saturating_sub(start_time.elapsed());
    if remaining.is_zero() {
        return Err(format!(
            "OCR 候補抽出処理がタイムアウト上限({}ms)を超過したためフェイルクローズしました",
            timeout.as_millis()
        ));
    }

    let mapping = NormalizedMapping::build_limited(line_text, detector_cfg.max_input_bytes)
        .map_err(|e| format!("OCR 入力前処理フェイルクローズ: {e}"))?;
    let norm = mapping.normalized.as_str();
    let ai = BuiltinAiDetector::new();

    let rem_regex = timeout.saturating_sub(start_time.elapsed());
    check_ocr_timeout(start_time, timeout)?;
    let regex_ms = rem_regex.as_millis().max(1).min(u128::from(u64::MAX)) as u64;
    let regex_spans = detect_regex_spans_checked(norm, regex_ms)
        .map_err(|e| format!("OCR 正規表現フェイルクローズ: {e}"))?;

    let rem_dict = timeout.saturating_sub(start_time.elapsed());
    check_ocr_timeout(start_time, timeout)?;
    let dict_spans = dict
        .find_matches_checked(norm, rem_dict)
        .map_err(|e| format!("OCR 辞書検索フェイルクローズ: {e}"))?;

    let rem_ai = timeout.saturating_sub(start_time.elapsed());
    check_ocr_timeout(start_time, timeout)?;
    let mut rem_cfg = detector_cfg.clone();
    rem_cfg.timeout_ms = rem_ai.as_millis().max(1).min(u128::from(u64::MAX)) as u64;
    let ai_spans = ai
        .detect_spans(norm, &rem_cfg)
        .map_err(|e| format!("OCR 判定AIフェイルクローズ: {e}"))?;
    let honorific_spans = detect_ocr_honorific_name_spans(norm, start_time, timeout)?;
    let masked_email_spans = detect_ocr_masked_email_spans(norm, start_time, timeout)?;

    let date_spans = detect_date_spans(norm, start_time, timeout)?;
    let tier2_spans = detect_tier2_numeric_spans(norm, &date_spans, start_time, timeout)?;

    let mut suggestions = Vec::new();
    for span in regex_spans
        .into_iter()
        .chain(dict_spans.into_iter())
        .chain(ai_spans.into_iter())
        .chain(honorific_spans.into_iter())
        .chain(masked_email_spans.into_iter())
    {
        if let Some(sug) = span_to_suggestion(
            line_text,
            &mapping,
            words,
            span.start,
            span.end,
            span.category,
            1,
            image_width,
            image_height,
        ) {
            suggestions.push(sug);
        }
    }

    for span in tier2_spans {
        if let Some(sug) = span_to_suggestion(
            line_text,
            &mapping,
            words,
            span.start,
            span.end,
            span.category,
            2,
            image_width,
            image_height,
        ) {
            suggestions.push(sug);
        }
    }

    for (d_start, d_end) in date_spans {
        if let Some(sug) = span_to_suggestion(
            line_text,
            &mapping,
            words,
            d_start,
            d_end,
            "ocr_date",
            3,
            image_width,
            image_height,
        ) {
            suggestions.push(sug);
        }
    }

    Ok(suggestions)
}

/// 1行分のOCRテキストと単語座標列から、第1層（高確度機密）・第2層（番号・金額系）・第3層（日付表記）の候補を抽出する
#[cfg(test)]
fn match_line_words_to_suggestions(
    line_text: &str,
    words: &[WordBox],
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
    image_width: u32,
    image_height: u32,
) -> Result<Vec<OcrSuggestion>, String> {
    let start_time = Instant::now();
    let timeout = Duration::from_millis(detector_cfg.timeout_ms);
    match_line_words_to_suggestions_with_deadline(
        line_text,
        words,
        dict,
        detector_cfg,
        image_width,
        image_height,
        start_time,
        timeout,
    )
}

struct OcrRecognizedLine {
    joined_line: Zeroizing<String>,
    word_boxes: Vec<WordBox>,
}

struct OcrCellCluster {
    text: Zeroizing<String>,
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
}

impl OcrCellCluster {
    fn center_x(&self) -> u32 {
        self.min_x.saturating_add(self.max_x) / 2
    }

    fn center_y_doubled(&self) -> u32 {
        self.min_y.saturating_add(self.max_y)
    }

    fn height(&self) -> u32 {
        self.max_y.saturating_sub(self.min_y).max(1)
    }
}

struct VisualRow {
    clusters: Vec<OcrCellCluster>,
    min_y: u32,
    max_y: u32,
    height: u32,
    anchor_cy2: u32,
    anchor_h: u32,
}

struct TableColumnBound {
    left_x: u32,
    right_x: u32,
    sensitive: bool,
}

const SENSITIVE_TABLE_HEADERS: &[&str] = &[
    "支店名",
    "支店",
    "店舗名",
    "店番",
    "支店番号",
    "店番号",
    "口座番号",
    "口座名義",
    "名義",
    "名義人",
    "残高",
    "支払可能残高",
    "現在残高",
    "預金残高",
    "出金金額",
    "入金金額",
    "お預入金額",
    "お引出金額",
    "お預り金額",
    "お支払金額",
    "支払金額",
    "請求金額",
    "合計金額",
    "出金",
    "入金",
    "金額",
    "借入額",
    "お借入額",
    "借入残高",
    "お借入残高",
    "借入限度額",
    "ご利用限度額",
    "利用限度額",
    "利用可能額",
    "ご利用可能額",
    "利用残高",
    "ご利用残高",
    "ご利用可能枠",
    "利用可能枠",
    "カード利用可能枠",
    "ショッピング枠",
    "キャッシング枠",
    "金融機関名",
    "銀行名",
    "評価額",
    "時価評価額",
    "評価損益",
    "買付余力",
    "出金可能額",
    "摘要",
    "お取引内容",
    "取引内容",
    "振込先",
    "お取引先",
    "取引先",
    "証券番号",
    "証券口座番号",
    "お客様番号",
    "お客さま番号",
    "契約番号",
    "カード番号",
    "ユーザーid",
    "ログインid",
    "氏名",
    "名前",
    "お名前",
    "フリガナ",
    "ふりがな",
    "カナ",
    "お名前カナ",
    "生年月日",
    "口座種別",
    "顧客名",
    "担当者",
    "住所",
    "電話番号",
    "メール",
    "メールアドレス",
    "登録メールアドレス",
    "ご登録のメールアドレス",
    "前回ログイン",
    "個人番号",
    "マイナンバー",
    "会員番号",
    "診察券番号",
    "免許証番号",
    "社員番号",
    "顧客id",
];

fn normalize_table_header_text(raw: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(raw.len().saturating_mul(2).max(16)));
    for ch in raw.nfkc() {
        if ch.is_whitespace() {
            continue;
        }
        push_char_zeroizing(&mut out, ch.to_ascii_lowercase());
    }
    out
}

fn is_sensitive_table_header(raw: &str) -> bool {
    let norm = normalize_table_header_text(raw);
    SENSITIVE_TABLE_HEADERS.contains(&norm.as_str())
}

fn count_sensitive_table_headers(row: &VisualRow) -> usize {
    row.clusters
        .iter()
        .filter(|c| is_sensitive_table_header(c.text.as_str()))
        .count()
}

const NON_MEANINGFUL_CELL_TOKENS: &[&str] = &[
    "円",
    "万円",
    "千円",
    "億円",
    "件",
    "回",
    "名",
    "個",
    "-",
    "ー",
    "―",
    "—",
    "なし",
    "無し",
    "未設定",
    "未入力",
];

fn cell_has_meaningful_content(text: &str) -> bool {
    let norm = normalize_table_header_text(text);
    let trimmed = norm.trim();
    if trimmed.is_empty() || NON_MEANINGFUL_CELL_TOKENS.contains(&trimmed) {
        return false;
    }
    text.chars()
        .any(|c| c.is_alphanumeric() || matches!(c, 'ー' | '々'))
}

fn row_has_numeric_or_amount(row: &VisualRow) -> bool {
    row.clusters.iter().any(|c| {
        c.text.bytes().any(|b| b.is_ascii_digit())
            || c.text
                .chars()
                .any(|ch| matches!(ch, '¥' | '￥' | '$' | '€' | '£' | '円'))
    })
}

fn row_looks_like_section_break(row: &VisualRow) -> bool {
    if row.clusters.is_empty() || row.clusters.len() > 2 {
        return false;
    }
    let mut joined = Zeroizing::new(String::with_capacity(64));
    for c in &row.clusters {
        push_str_zeroizing(&mut joined, c.text.as_str());
    }
    let norm = normalize_table_header_text(joined.as_str());
    let s = norm.as_str();
    if s.starts_with('■')
        || s.starts_with('◆')
        || s.starts_with('●')
        || s.starts_with('▼')
        || s.starts_with('▶')
        || s.starts_with('▪')
        || s.starts_with("::")
        || s.starts_with("：：")
    {
        return true;
    }
    const SECTION_BREAK_PHRASES: &[&str] = &[
        "入出金明細",
        "口座情報",
        "このページの先頭へ戻る",
        "先頭へ戻る",
        "戻る",
        "こちら",
        "表示しています",
        "ご確認ください",
        "詳しくは",
        "copyright",
        "現在",
    ];
    let has_phrase = SECTION_BREAK_PHRASES.iter().any(|kw| s.contains(kw));
    has_phrase && (row.clusters.len() == 1 || !row_has_numeric_or_amount(row))
}

fn extract_cell_clusters(
    lines: &[OcrRecognizedLine],
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<OcrCellCluster>, String> {
    let mut clusters = Vec::new();
    let mut steps = 0usize;
    for line in lines {
        let line_str = line.joined_line.as_str();
        let mut current: Option<(Zeroizing<String>, u32, u32, u32, u32, u32)> = None;

        for wb in &line.word_boxes {
            steps += 1;
            if steps & 1023 == 0 {
                check_ocr_timeout(start_time, timeout)?;
            }
            if wb.byte_start >= wb.byte_end || wb.byte_end > line_str.len() {
                continue;
            }
            let w_text = &line_str[wb.byte_start..wb.byte_end];
            if w_text.trim().is_empty() {
                continue;
            }
            let wx0 = wb.x;
            let wy0 = wb.y;
            let wx1 = wb.x.saturating_add(wb.width);
            let wy1 = wb.y.saturating_add(wb.height);

            if let Some((mut buf, mut min_x, mut min_y, mut max_x, mut max_y, prev_h)) =
                current.take()
            {
                let char_h = prev_h.max(wb.height).max(1);
                let merge_gap = (char_h * 8 / 10).max(8);
                let gap = wx0.saturating_sub(max_x);
                if gap <= merge_gap && wx0.saturating_add(char_h) >= min_x {
                    if let (Some(last), Some(first)) = (buf.chars().next_back(), w_text.chars().next())
                    {
                        if is_ascii_word_char(last)
                            && is_ascii_word_char(first)
                            && !is_contact_or_id_separator(last)
                            && !is_contact_or_id_separator(first)
                            && gap > 1
                        {
                            push_char_zeroizing(&mut buf, ' ');
                        }
                    }
                    push_str_zeroizing(&mut buf, w_text);
                    min_x = min_x.min(wx0);
                    min_y = min_y.min(wy0);
                    max_x = max_x.max(wx1);
                    max_y = max_y.max(wy1);
                    current = Some((buf, min_x, min_y, max_x, max_y, wb.height));
                    continue;
                }
                clusters.push(OcrCellCluster {
                    text: buf,
                    min_x,
                    min_y,
                    max_x,
                    max_y,
                });
            }

            let mut init_buf = Zeroizing::new(String::with_capacity(w_text.len().max(64)));
            push_str_zeroizing(&mut init_buf, w_text);
            current = Some((init_buf, wx0, wy0, wx1, wy1, wb.height));
        }

        if let Some((buf, min_x, min_y, max_x, max_y, _)) = current {
            clusters.push(OcrCellCluster {
                text: buf,
                min_x,
                min_y,
                max_x,
                max_y,
            });
        }
    }
    Ok(clusters)
}

fn group_clusters_into_visual_rows(
    mut clusters: Vec<OcrCellCluster>,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<VisualRow>, String> {
    if clusters.is_empty() {
        return Ok(Vec::new());
    }
    check_ocr_timeout(start_time, timeout)?;
    clusters.sort_by(|a, b| {
        a.center_y_doubled()
            .cmp(&b.center_y_doubled())
            .then_with(|| a.min_x.cmp(&b.min_x))
    });

    let mut rows: Vec<VisualRow> = Vec::new();
    for (idx, cluster) in clusters.into_iter().enumerate() {
        if idx & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        let c_cy2 = cluster.center_y_doubled();
        let c_h = cluster.height();
        let attach = rows.last().is_some_and(|row| {
            let tol2 = ((row.anchor_h.max(c_h) * 65 / 100).max(8)).saturating_mul(2);
            c_cy2.abs_diff(row.anchor_cy2) <= tol2
        });

        if attach {
            if let Some(row) = rows.last_mut() {
                row.min_y = row.min_y.min(cluster.min_y);
                row.max_y = row.max_y.max(cluster.max_y);
                row.height = row.max_y.saturating_sub(row.min_y).max(1);
                row.clusters.push(cluster);
            }
        } else {
            let min_y = cluster.min_y;
            let max_y = cluster.max_y;
            let height = max_y.saturating_sub(min_y).max(1);
            rows.push(VisualRow {
                clusters: vec![cluster],
                min_y,
                max_y,
                height,
                anchor_cy2: c_cy2,
                anchor_h: c_h,
            });
        }
    }

    for (idx, row) in rows.iter_mut().enumerate() {
        if idx & 1023 == 0 {
            check_ocr_timeout(start_time, timeout)?;
        }
        row.clusters.sort_by(|a, b| a.min_x.cmp(&b.min_x));
    }
    rows.sort_by(|a, b| a.min_y.cmp(&b.min_y));
    Ok(rows)
}

fn cell_has_date_slash(t: &str) -> bool {
    let bytes = t.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'/'
            && idx > 0
            && idx + 1 < bytes.len()
            && bytes[idx - 1].is_ascii_digit()
            && bytes[idx + 1].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

fn row_looks_like_data_instead_of_header(row: &VisualRow, check_long_non_sensitive: bool) -> bool {
    row.clusters.iter().any(|c| {
        let t = c.text.trim();
        let ascii_digits = t.bytes().filter(|b| b.is_ascii_digit()).count();
        let has_currency = t.chars().any(|ch| matches!(ch, '¥' | '￥' | '$' | '€' | '円'));
        ascii_digits >= 4
            || cell_has_date_slash(t)
            || (has_currency && ascii_digits >= 1)
            || (check_long_non_sensitive && t.chars().count() >= 12 && !is_sensitive_table_header(t))
    })
}

fn starts_new_sensitive_table(
    prev_header_row: &VisualRow,
    prev_cols: &[TableColumnBound],
    candidate_row: &VisualRow,
) -> bool {
    let next_sensitive_count = count_sensitive_table_headers(candidate_row);
    if next_sensitive_count >= 2 || (prev_header_row.clusters.len() < 2 && next_sensitive_count >= 1) {
        return true;
    }
    if next_sensitive_count != 1 || row_looks_like_data_instead_of_header(candidate_row, true) {
        return false;
    }
    // 先行テーブルが複数列で、候補行に 1 つだけ機密見出し（「出金」「入金」以外）がある場合、
    // 同じ列位置の同名見出し再掲でなければ新しい別テーブル（1列機密見出し表）の開始とみなす
    let Some(sens_cell) = candidate_row
        .clusters
        .iter()
        .find(|c| is_sensitive_table_header(c.text.as_str()))
    else {
        return false;
    };
    let norm = normalize_table_header_text(sens_cell.text.as_str());
    if matches!(norm.as_str(), "出金" | "入金") {
        return false;
    }
    let cx = sens_cell.center_x();
    let same_prev_sensitive_header = prev_header_row
        .clusters
        .iter()
        .zip(prev_cols.iter())
        .any(|(ph, pcol)| {
            pcol.sensitive
                && cx >= pcol.left_x
                && cx <= pcol.right_x
                && normalize_table_header_text(ph.text.as_str()).as_str() == norm.as_str()
        });
    !same_prev_sensitive_header
}

fn build_table_columns(row: &VisualRow, image_width: u32) -> Vec<TableColumnBound> {
    let n = row.clusters.len();
    let mut cols = Vec::with_capacity(n);
    let img_max_x = image_width.max(1);
    let row_h = row.height.max(12);

    for i in 0..n {
        let c = &row.clusters[i];
        let c_w = c.max_x.saturating_sub(c.min_x).max(row_h);
        let left_x = if i == 0 {
            let left_margin = c_w.saturating_mul(2).max(row_h.saturating_mul(10));
            c.min_x.saturating_sub(left_margin)
        } else {
            let mid = row.clusters[i - 1].max_x.saturating_add(c.min_x) / 2;
            mid.min(c.max_x)
        };
        let right_x = if i + 1 == n {
            let prev_gap = if i > 0 {
                c.min_x.saturating_sub(row.clusters[i - 1].min_x)
            } else {
                0
            };
            let right_margin = c_w
                .saturating_mul(4)
                .max(row_h.saturating_mul(12))
                .max(prev_gap);
            c.max_x.saturating_add(right_margin).min(img_max_x).max(left_x)
        } else {
            let mid = c.max_x.saturating_add(row.clusters[i + 1].min_x) / 2;
            mid.max(left_x)
        };
        cols.push(TableColumnBound {
            left_x,
            right_x,
            sensitive: is_sensitive_table_header(c.text.as_str()),
        });
    }
    cols
}

fn is_kv_sensitive_header(raw: &str) -> bool {
    let norm = normalize_table_header_text(raw);
    let trimmed = norm.trim_end_matches([':', '：']);
    !matches!(trimmed, "出金" | "入金") && SENSITIVE_TABLE_HEADERS.contains(&trimmed)
}

fn is_kv_ui_button_token(raw: &str) -> bool {
    let norm = normalize_table_header_text(raw);
    let s = norm.as_str();
    matches!(
        s,
        "変更"
            | "変更する"
            | "編集"
            | "編集する"
            | "確認"
            | "確認する"
            | "詳細"
            | "開く"
            | "開く+"
            | "閉じる"
            | "ヘルプ"
            | "戻る"
            | "詳しくはこちら"
            | "設定"
            | "おまとめ設定"
            | "my安心設定"
            | "表示する"
            | "ログイン"
            | "ログアウト"
            | "再設定"
            | "解約"
            | "削除"
    )
}

/// 第3層（表見出し直下のセル文脈＋横並び2列KV項目）を 2 次元配置から抽出する
fn detect_tier3_table_cell_suggestions(
    lines: &[OcrRecognizedLine],
    image_width: u32,
    image_height: u32,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<OcrSuggestion>, String> {
    check_ocr_timeout(start_time, timeout)?;
    let clusters = extract_cell_clusters(lines, start_time, timeout)?;
    let rows = group_clusters_into_visual_rows(clusters, start_time, timeout)?;
    let mut consumed_as_data = vec![false; rows.len()];
    let mut consumed_as_header = vec![false; rows.len()];
    let mut out = Vec::new();

    for h_idx in 0..rows.len() {
        check_ocr_timeout(start_time, timeout)?;
        if consumed_as_data[h_idx] {
            continue;
        }
        let header_row = &rows[h_idx];
        let header_sensitive_count = count_sensitive_table_headers(header_row);
        if header_sensitive_count == 0
            || row_looks_like_data_instead_of_header(header_row, header_sensitive_count == 1)
        {
            continue;
        }
        if header_row.clusters.len() == 1
            && matches!(
                normalize_table_header_text(header_row.clusters[0].text.as_str()).as_str(),
                "出金" | "入金"
            )
        {
            continue;
        }

        let cols = build_table_columns(header_row, image_width);
        let max_row_gap = (header_row.height * 9 / 2).max(48);
        let base_multi_col_gap = (header_row.height * 7 / 2)
            .min(max_row_gap.saturating_sub(4))
            .max(24);
        let mut observed_pitch_limit = base_multi_col_gap;
        let mut prev_max_y = header_row.max_y;
        let mut data_row_count = 0usize;

        for d_idx in (h_idx + 1)..rows.len() {
            check_ocr_timeout(start_time, timeout)?;
            let data_row = &rows[d_idx];
            let vertical_gap = data_row.min_y.saturating_sub(prev_max_y);
            if vertical_gap > max_row_gap {
                break;
            }
            let cur_multi_limit = observed_pitch_limit.min(max_row_gap);
            if data_row_count >= 1
                && header_row.clusters.len() >= 3
                && vertical_gap > cur_multi_limit
            {
                break;
            }
            if starts_new_sensitive_table(header_row, &cols, data_row) {
                break;
            }
            if row_looks_like_section_break(data_row) {
                break;
            }
            consumed_as_data[d_idx] = true;
            consumed_as_header[h_idx] = true;
            data_row_count += 1;
            if data_row_count == 1 {
                observed_pitch_limit = vertical_gap
                    .saturating_mul(2)
                    .saturating_add(header_row.height)
                    .max(header_row.height.saturating_mul(2))
                    .min(max_row_gap);
            } else {
                observed_pitch_limit = observed_pitch_limit
                    .max(vertical_gap.saturating_add(header_row.height))
                    .min(max_row_gap);
            }

            for (c_idx, cell) in data_row.clusters.iter().enumerate() {
                if c_idx & 1023 == 0 {
                    check_ocr_timeout(start_time, timeout)?;
                }
                if !cell_has_meaningful_content(cell.text.as_str()) {
                    continue;
                }
                let cx = cell.center_x();
                let in_sensitive_col = cols
                    .iter()
                    .any(|col| col.sensitive && cx >= col.left_x && cx <= col.right_x);
                if !in_sensitive_col {
                    continue;
                }
                if let Some((x, y, width, height)) = clamp_padded_box(
                    cell.min_x,
                    cell.min_y,
                    cell.max_x,
                    cell.max_y,
                    image_width,
                    image_height,
                ) {
                    out.push(OcrSuggestion {
                        x,
                        y,
                        width,
                        height,
                        category: "ocr_table_cell".to_string(),
                        tier: 3,
                    });
                }
            }
            prev_max_y = prev_max_y.max(data_row.max_y);
        }
    }

    // 縦型表ヘッダ・データ行として消費されなかった行のうち、左に見出し・右に値が並ぶ横型 KV 項目を抽出する
    for r_idx in 0..rows.len() {
        check_ocr_timeout(start_time, timeout)?;
        if consumed_as_data[r_idx] || consumed_as_header[r_idx] {
            continue;
        }
        let row = &rows[r_idx];
        if row.clusters.len() < 2 {
            continue;
        }
        let mut idx = 0usize;
        while idx + 1 < row.clusters.len() {
            if !is_kv_sensitive_header(row.clusters[idx].text.as_str()) {
                idx += 1;
                continue;
            }
            let hdr_x = row.clusters[idx].max_x;
            let mut val_idx = idx + 1;
            while val_idx < row.clusters.len() {
                let cell = &row.clusters[val_idx];
                if is_kv_sensitive_header(cell.text.as_str()) {
                    break;
                }
                let dist = cell.min_x.saturating_sub(hdr_x);
                let max_kv_dist = (image_width / 2).max(row.height.saturating_mul(24)).max(320);
                if dist <= max_kv_dist
                    && cell_has_meaningful_content(cell.text.as_str())
                    && !is_kv_ui_button_token(cell.text.as_str())
                {
                    if let Some((x, y, width, height)) = clamp_padded_box(
                        cell.min_x,
                        cell.min_y,
                        cell.max_x,
                        cell.max_y,
                        image_width,
                        image_height,
                    ) {
                        out.push(OcrSuggestion {
                            x,
                            y,
                            width,
                            height,
                            category: "ocr_table_cell".to_string(),
                            tier: 3,
                        });
                    }
                }
                val_idx += 1;
            }
            idx = val_idx;
        }
    }

    Ok(out)
}

fn line_has_cjk_or_jp_punct(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c,
            '\u{3040}'..='\u{30FF}'
                | '\u{3400}'..='\u{9FFF}'
                | '\u{F900}'..='\u{FAFF}'
                | '\u{3001}'..='\u{303F}'
                | '\u{FF01}'..='\u{FF60}'
        )
    })
}

fn starts_wrapped_secret_prefix(line_str: &str, wb_idx: usize, boxes: &[WordBox]) -> bool {
    let wb = &boxes[wb_idx];
    if wb.byte_start >= wb.byte_end || wb.byte_end > line_str.len() {
        return false;
    }
    let w = &line_str[wb.byte_start..wb.byte_end];
    const PREFIXES: &[&str] = &[
        "sk-proj-",
        "sk-ant-",
        "sk-live-",
        "sk-test-",
        "sk-svcacct-",
        "github_pat_",
        "ghp_",
        "gho_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xapp-",
        "hf_",
        "AKIA",
        "ASIA",
        "AIza",
    ];
    if PREFIXES.iter().any(|p| w.starts_with(p)) {
        return true;
    }
    if w.starts_with("sk-") && w.len() >= 18 {
        return true;
    }
    // OCR が `sk-proj-...` の先頭ハイフンを空白に誤読したケース（`sk` + `proj-...`）
    if w == "sk" && wb_idx + 1 < boxes.len() {
        let nb = &boxes[wb_idx + 1];
        if nb.byte_start < nb.byte_end && nb.byte_end <= line_str.len() {
            let nw = &line_str[nb.byte_start..nb.byte_end];
            let gap = nb.x.saturating_sub(wb.x.saturating_add(wb.width));
            let h = wb.height.max(nb.height).max(1);
            if gap <= (h * 2).max(16)
                && ["proj-", "ant-", "live-", "test-", "svcacct-"]
                    .iter()
                    .any(|p| nw.starts_with(p))
            {
                return true;
            }
        }
    }
    false
}

fn line_looks_like_wrapped_secret_continuation(
    line: &OcrRecognizedLine,
    prev_word_count: usize,
) -> Option<(u32, u32, u32, u32, usize)> {
    let text = line.joined_line.as_str().trim();
    if text.is_empty() || line_has_cjk_or_jp_punct(text) {
        return None;
    }
    if line.word_boxes.is_empty() || line.word_boxes.len() > 4 {
        return None;
    }
    for (idx, _) in line.word_boxes.iter().enumerate() {
        if starts_wrapped_secret_prefix(line.joined_line.as_str(), idx, &line.word_boxes) {
            return None;
        }
    }
    let alnum_count = text.bytes().filter(|b| b.is_ascii_alphanumeric()).count();
    if alnum_count < 4 {
        return None;
    }
    let has_upper = text.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = text.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = text.bytes().any(|b| b.is_ascii_digit());
    let has_sym = text.bytes().any(|b| matches!(b, b'_' | b'-'));
    let class_count =
        usize::from(has_upper) + usize::from(has_lower) + usize::from(has_digit) + usize::from(has_sym);
    // 通常の英文と区別するため、大文字・小文字・数字・_/- の2種以上混在かつ空白トークンが少数の断片のみ継続とみなす
    if class_count < 2 || (line.word_boxes.len() >= 3 && !has_digit && !has_sym) {
        return None;
    }
    if prev_word_count == 0 {
        return None;
    }
    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    let mut valid_words = 0usize;
    for wb in &line.word_boxes {
        if wb.byte_start >= wb.byte_end || wb.byte_end > line.joined_line.len() {
            continue;
        }
        let w = &line.joined_line[wb.byte_start..wb.byte_end];
        if !w
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'='))
        {
            return None;
        }
        min_x = min_x.min(wb.x);
        min_y = min_y.min(wb.y);
        max_x = max_x.max(wb.x.saturating_add(wb.width));
        max_y = max_y.max(wb.y.saturating_add(wb.height));
        valid_words += 1;
    }
    if valid_words == 0 || min_x >= max_x || min_y >= max_y {
        return None;
    }
    Some((min_x, min_y, max_x, max_y, alnum_count))
}

/// 第1層補助3: 画面幅で複数行に折り返された長大 API キー・トークン断片を連続行から追跡して候補化する
fn detect_ocr_wrapped_secret_suggestions(
    lines: &[OcrRecognizedLine],
    image_width: u32,
    image_height: u32,
    start_time: Instant,
    timeout: Duration,
) -> Result<Vec<OcrSuggestion>, String> {
    check_ocr_timeout(start_time, timeout)?;
    let mut ordered: Vec<(usize, u32, u32, u32, u32, u32)> = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        let mut min_x = u32::MAX;
        let mut min_y = u32::MAX;
        let mut max_x = 0u32;
        let mut max_y = 0u32;
        let mut max_h = 0u32;
        for wb in &line.word_boxes {
            if wb.width == 0 || wb.height == 0 {
                continue;
            }
            min_x = min_x.min(wb.x);
            min_y = min_y.min(wb.y);
            max_x = max_x.max(wb.x.saturating_add(wb.width));
            max_y = max_y.max(wb.y.saturating_add(wb.height));
            max_h = max_h.max(wb.height);
        }
        if min_x < max_x && min_y < max_y {
            ordered.push((idx, min_x, min_y, max_x, max_y, max_h.max(1)));
        }
    }
    ordered.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::new();
    let mut consumed_cont = vec![false; ordered.len()];

    for ord_idx in 0..ordered.len() {
        check_ocr_timeout(start_time, timeout)?;
        if consumed_cont[ord_idx] {
            continue;
        }
        let (line_idx, _, _, _, _, line_h) = ordered[ord_idx];
        let line = &lines[line_idx];
        let line_str = line.joined_line.as_str();
        let Some(start_wb_idx) = (0..line.word_boxes.len())
            .find(|&wi| starts_wrapped_secret_prefix(line_str, wi, &line.word_boxes))
        else {
            continue;
        };

        let first_wb = &line.word_boxes[start_wb_idx];
        let start_x = first_wb.x;
        let mut s_min_x = first_wb.x;
        let mut s_min_y = first_wb.y;
        let mut s_max_x = first_wb.x.saturating_add(first_wb.width);
        let mut s_max_y = first_wb.y.saturating_add(first_wb.height);
        let mut total_secret_chars = first_wb.byte_end.saturating_sub(first_wb.byte_start);
        let mut prev_wx1 = s_max_x;

        for wi in (start_wb_idx + 1)..line.word_boxes.len() {
            let wb = &line.word_boxes[wi];
            if wb.byte_start >= wb.byte_end || wb.byte_end > line_str.len() {
                continue;
            }
            let w = &line_str[wb.byte_start..wb.byte_end];
            if line_has_cjk_or_jp_punct(w) {
                break;
            }
            let gap = wb.x.saturating_sub(prev_wx1);
            if gap > line_h.saturating_mul(3).max(24) {
                break;
            }
            if !w
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=' | b'/' | b'+'))
            {
                break;
            }
            s_min_x = s_min_x.min(wb.x);
            s_min_y = s_min_y.min(wb.y);
            s_max_x = s_max_x.max(wb.x.saturating_add(wb.width));
            s_max_y = s_max_y.max(wb.y.saturating_add(wb.height));
            prev_wx1 = wb.x.saturating_add(wb.width);
            total_secret_chars =
                total_secret_chars.saturating_add(wb.byte_end.saturating_sub(wb.byte_start));
        }

        if let Some((x, y, width, height)) =
            clamp_padded_box(s_min_x, s_min_y, s_max_x, s_max_y, image_width, image_height)
        {
            out.push(OcrSuggestion {
                x,
                y,
                width,
                height,
                category: "ocr_wrapped_secret".to_string(),
                tier: 1,
            });
        }

        let mut prev_max_y = s_max_y;
        let mut prev_chars = total_secret_chars;
        for next_ord in (ord_idx + 1)..ordered.len().min(ord_idx + 9) {
            check_ocr_timeout(start_time, timeout)?;
            if consumed_cont[next_ord] {
                break;
            }
            let (n_line_idx, _, n_min_y, _, _, _) = ordered[next_ord];
            let v_gap = n_min_y.saturating_sub(prev_max_y);
            if v_gap > (line_h * 9 / 5).max(18) {
                break;
            }
            let Some((cx0, cy0, cx1, cy1, cont_alnum)) =
                line_looks_like_wrapped_secret_continuation(&lines[n_line_idx], prev_chars)
            else {
                break;
            };
            if cx0 > start_x.saturating_add(line_h.saturating_mul(6).max(60))
                || cx1 < start_x.saturating_sub(line_h.saturating_mul(2))
            {
                break;
            }
            consumed_cont[next_ord] = true;
            if let Some((x, y, width, height)) =
                clamp_padded_box(cx0, cy0, cx1, cy1, image_width, image_height)
            {
                out.push(OcrSuggestion {
                    x,
                    y,
                    width,
                    height,
                    category: "ocr_wrapped_secret".to_string(),
                    tier: 1,
                });
            }
            prev_max_y = cy1;
            prev_chars = cont_alnum;
        }
    }

    Ok(out)
}

fn filter_desktop_taskbar_noise(
    suggestions: Vec<OcrSuggestion>,
    image_width: u32,
    image_height: u32,
) -> Vec<OcrSuggestion> {
    if image_width < 1024 || image_height < 700 || image_width <= image_height {
        return suggestions;
    }
    let taskbar_h = (image_height * 7 / 100).clamp(52, 96);
    let taskbar_top = image_height.saturating_sub(taskbar_h);
    suggestions
        .into_iter()
        .filter(|s| !(s.y >= taskbar_top && s.tier >= 2))
        .collect()
}

/// 収集済み全OCR行から第1層・第2層・第3層の候補を統合抽出し、上位層優先で重複排除する
fn extract_tiered_suggestions_from_lines(
    lines: &[OcrRecognizedLine],
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
    image_width: u32,
    image_height: u32,
) -> Result<Vec<OcrSuggestion>, String> {
    let start_time = Instant::now();
    let timeout = Duration::from_millis(detector_cfg.timeout_ms);
    check_ocr_timeout(start_time, timeout)?;
    let mut all_suggestions = Vec::new();

    for line in lines {
        let matched = match_line_words_to_suggestions_with_deadline(
            line.joined_line.as_str(),
            &line.word_boxes,
            dict,
            detector_cfg,
            image_width,
            image_height,
            start_time,
            timeout,
        )?;
        all_suggestions.extend(matched);
    }

    let wrapped_secrets = detect_ocr_wrapped_secret_suggestions(
        lines,
        image_width,
        image_height,
        start_time,
        timeout,
    )?;
    all_suggestions.extend(wrapped_secrets);

    let table_cells = detect_tier3_table_cell_suggestions(
        lines,
        image_width,
        image_height,
        start_time,
        timeout,
    )?;
    all_suggestions.extend(table_cells);

    let deduped = deduplicate_suggestions_checked(all_suggestions, start_time, timeout)?;
    Ok(filter_desktop_taskbar_noise(deduped, image_width, image_height))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn downscale_rgba_bilinear(
    width: u32,
    height: u32,
    pixels: &[u8],
    max_dim: u32,
) -> Result<(u32, u32, Zeroizing<Vec<u8>>, f64, f64), String> {
    if width == 0 || height == 0 || max_dim == 0 {
        return Err("OCR 入力画像サイズが不正です".to_string());
    }
    let expected_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "OCR 入力画像サイズの計算がオーバーフローしました".to_string())?;
    if pixels.len() < expected_bytes {
        return Err("OCR 入力ピクセルバッファが不足しています".to_string());
    }
    if width <= max_dim && height <= max_dim {
        return Ok((width, height, Zeroizing::new(pixels[..expected_bytes].to_vec()), 1.0, 1.0));
    }

    let scale = (max_dim as f64 / width as f64).min(max_dim as f64 / height as f64);
    let dst_w = ((width as f64 * scale).floor() as u32).clamp(1, max_dim);
    let dst_h = ((height as f64 * scale).floor() as u32).clamp(1, max_dim);
    let dst_bytes = (dst_w as usize)
        .checked_mul(dst_h as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "OCR 縮小後画像サイズの計算がオーバーフローしました".to_string())?;

    let mut out = Zeroizing::new(vec![0u8; dst_bytes]);
    let w_usize = width as usize;
    let dst_w_usize = dst_w as usize;

    for dy in 0..dst_h {
        let src_y = ((dy as f64 + 0.5) * height as f64 / dst_h as f64 - 0.5)
            .clamp(0.0, (height - 1) as f64);
        let y0 = src_y.floor() as usize;
        let y1 = (y0 + 1).min((height - 1) as usize);
        let fy = src_y - y0 as f64;

        for dx in 0..dst_w {
            let src_x = ((dx as f64 + 0.5) * width as f64 / dst_w as f64 - 0.5)
                .clamp(0.0, (width - 1) as f64);
            let x0 = src_x.floor() as usize;
            let x1 = (x0 + 1).min((width - 1) as usize);
            let fx = src_x - x0 as f64;

            let i00 = (y0 * w_usize + x0) * 4;
            let i10 = (y0 * w_usize + x1) * 4;
            let i01 = (y1 * w_usize + x0) * 4;
            let i11 = (y1 * w_usize + x1) * 4;
            let dst_idx = (dy as usize * dst_w_usize + dx as usize) * 4;

            for c in 0..4 {
                let p00 = pixels[i00 + c] as f64;
                let p10 = pixels[i10 + c] as f64;
                let p01 = pixels[i01 + c] as f64;
                let p11 = pixels[i11 + c] as f64;
                let top = p00 + (p10 - p00) * fx;
                let bot = p01 + (p11 - p01) * fx;
                out[dst_idx + c] = (top + (bot - top) * fy).round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    let scale_x = width as f64 / dst_w as f64;
    let scale_y = height as f64 / dst_h as f64;
    Ok((dst_w, dst_h, out, scale_x, scale_y))
}

#[cfg(windows)]
fn detect_ocr_suggestions_winrt(
    width: u32,
    height: u32,
    pixels: &[u8],
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
) -> Result<Vec<OcrSuggestion>, String> {
    let com_initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() };

    let result = (|| -> Result<Vec<OcrSuggestion>, String> {
        let max_dim = OcrEngine::MaxImageDimension().unwrap_or(2600).max(1);
        let scaled_storage: Option<Zeroizing<Vec<u8>>>;
        let (ocr_w, ocr_h, ocr_pixels, scale_x, scale_y) =
            if width > max_dim || height > max_dim {
                let (dw, dh, buf, sx, sy) =
                    downscale_rgba_bilinear(width, height, pixels, max_dim)?;
                scaled_storage = Some(buf);
                (
                    dw,
                    dh,
                    scaled_storage.as_deref().map_or(&[][..], |v| v.as_slice()),
                    sx,
                    sy,
                )
            } else {
                scaled_storage = None;
                let _ = &scaled_storage;
                (width, height, pixels, 1.0_f64, 1.0_f64)
            };

        let engine = OcrEngine::TryCreateFromUserProfileLanguages()
            .or_else(|_| {
                let ja = WinRtLanguage::CreateLanguage(&HSTRING::from("ja-JP"))?;
                OcrEngine::TryCreateFromLanguage(&ja)
            })
            .or_else(|_| {
                let en = WinRtLanguage::CreateLanguage(&HSTRING::from("en-US"))?;
                OcrEngine::TryCreateFromLanguage(&en)
            })
            .map_err(|e| {
                format!(
                    "Windows.Media.Ocr エンジンの初期化に失敗しました（Windows 設定の言語と地域から OCR/手書き用言語パックが導入されているか確認してください）: {e}"
                )
            })?;

        let bitmap = {
            let writer = DataWriter::new().map_err(|e| format!("DataWriter 作成失敗: {e}"))?;
            writer
                .WriteBytes(ocr_pixels)
                .map_err(|e| format!("OCR バッファ書き込み失敗: {e}"))?;
            drop(scaled_storage);
            let ibuffer = writer
                .DetachBuffer()
                .map_err(|e| format!("OCR IBuffer 生成失敗: {e}"))?;
            drop(writer);
            let bmp = SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
                &ibuffer,
                BitmapPixelFormat::Rgba8,
                ocr_w as i32,
                ocr_h as i32,
                BitmapAlphaMode::Ignore,
            )
            .map_err(|e| format!("SoftwareBitmap 生成に失敗しました: {e}"))?;
            drop(ibuffer);
            bmp
        };

        let ocr_res = (|| {
            let async_op = engine
                .RecognizeAsync(&bitmap)
                .map_err(|e| format!("OCR 認識開始に失敗しました: {e}"))?;
            async_op
                .get()
                .map_err(|e| format!("OCR 認識処理に失敗しました: {e}"))
        })();
        let _ = bitmap.Close();
        let ocr_result = ocr_res?;
        let lines = ocr_result
            .Lines()
            .map_err(|e| format!("OCR 行取得に失敗しました: {e}"))?;

        let line_count = lines.Size().unwrap_or(0);
        let mut recognized_lines = Vec::with_capacity(line_count as usize);
        for li in 0..line_count {
            let Ok(line) = lines.GetAt(li) else {
                continue;
            };
            let Ok(ocr_words) = line.Words() else {
                continue;
            };
            let word_count = ocr_words.Size().unwrap_or(0);
            let mut raw_words = Vec::with_capacity(word_count as usize);

            for wi in 0..word_count {
                let Ok(word) = ocr_words.GetAt(wi) else {
                    continue;
                };
                let Ok(w_text_h) = word.Text() else {
                    continue;
                };
                let w_text = Zeroizing::new(w_text_h.to_string_lossy());
                let Ok(rect) = word.BoundingRect() else {
                    continue;
                };
                let x = (rect.X.max(0.0) as f64 * scale_x).floor() as u32;
                let y = (rect.Y.max(0.0) as f64 * scale_y).floor() as u32;
                let w = (rect.Width.max(1.0) as f64 * scale_x).ceil() as u32;
                let h = (rect.Height.max(1.0) as f64 * scale_y).ceil() as u32;
                raw_words.push((w_text, x, y, w, h));
            }

            let (joined_line, word_boxes) = join_ocr_words(raw_words);
            recognized_lines.push(OcrRecognizedLine {
                joined_line,
                word_boxes,
            });
        }

        extract_tiered_suggestions_from_lines(
            &recognized_lines,
            dict,
            detector_cfg,
            width,
            height,
        )
    })();

    if com_initialized {
        unsafe {
            CoUninitialize();
        }
    }
    result
}

/// Windows.Media.Ocr を MTA 専用スレッド上で実行し、生 RGBA バッファからオフラインで赤枠候補を抽出する（STA デッドロック防止）
pub fn detect_ocr_suggestions(
    image: &RawRgbaImage,
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
) -> Result<Vec<OcrSuggestion>, String> {
    #[cfg(windows)]
    {
        if image.width == 0 || image.height == 0 {
            return Ok(Vec::new());
        }
        let width = image.width;
        let height = image.height;
        let pixels = image.pixels.as_slice();

        std::thread::scope(|s| {
            let join_res = std::thread::Builder::new()
                .name("kuronuri-ocr-mta".to_string())
                .spawn_scoped(s, move || {
                    detect_ocr_suggestions_winrt(width, height, pixels, dict, detector_cfg)
                })
                .map_err(|e| format!("OCR ワーカースレッド起動に失敗しました: {e}"))?
                .join();

            match join_res {
                Ok(inner) => inner,
                Err(_) => Err("OCR ワーカースレッドが異常終了しました".to_string()),
            }
        })
    }

    #[cfg(not(windows))]
    {
        let _ = (image, dict, detector_cfg);
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ocr_word_matching_joins_japanese_words_without_spaces_and_dedups() {
        let mut dict = EncryptedDictionary::new();
        dict.add_term("黒塗株式会社");
        let cfg = DetectorConfig::default();

        // Windows.Media.Ocr の日本語分割（1文字ずつ等）を再現
        let raw_words = vec![
            (Zeroizing::new("担当".to_string()), 10, 10, 30, 20),
            (Zeroizing::new("黒".to_string()), 50, 10, 16, 20),
            (Zeroizing::new("塗".to_string()), 66, 10, 16, 20),
            (Zeroizing::new("株".to_string()), 82, 10, 16, 20),
            (Zeroizing::new("式".to_string()), 98, 10, 16, 20),
            (Zeroizing::new("会".to_string()), 114, 10, 16, 20),
            (Zeroizing::new("社".to_string()), 130, 10, 16, 20),
            (Zeroizing::new("alice@example.com".to_string()), 160, 10, 150, 20),
            (Zeroizing::new("sk-proj-AbCdEfGhIjKlMnOpQr".to_string()), 320, 10, 180, 20),
        ];

        let (line, boxes) = join_ocr_words(raw_words);
        assert!(line.contains("黒塗株式会社"));
        assert!(line.contains("alice@example.com sk-proj-AbCdEfGhIjKlMnOpQr"));

        let matched = match_line_words_to_suggestions(
            line.as_str(),
            &boxes,
            &dict,
            &cfg,
            600,
            100,
        )
        .expect("match");
        let deduped = deduplicate_suggestions(matched);
        assert_eq!(deduped.len(), 3, "deduped={deduped:?}");
        assert!(deduped.iter().all(|s| s.tier == 1));
        // OCR_PADDING_PX (3px) が付与され境界内へクランプされること
        assert_eq!(deduped[0].x, 47);
        assert_eq!(deduped[0].width, 102);
        assert_eq!(deduped[1].x, 157);
        assert_eq!(deduped[2].x, 317);
    }

    #[test]
    fn r10_ocr_joins_punctuated_secret_fragments_and_skips_zero_dim_boxes() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        let split_words = vec![
            (Zeroizing::new("090".to_string()), 10, 10, 30, 20),
            (Zeroizing::new("-".to_string()), 41, 10, 8, 20),
            (Zeroizing::new("1234".to_string()), 50, 10, 40, 20),
            (Zeroizing::new("-".to_string()), 91, 10, 8, 20),
            (Zeroizing::new("5678".to_string()), 100, 10, 40, 20),
            (Zeroizing::new("taro".to_string()), 170, 10, 35, 20),
            (Zeroizing::new("@".to_string()), 206, 10, 14, 20),
            (Zeroizing::new("example.com".to_string()), 221, 10, 90, 20),
            // 画像右外(>= 400px)にある0幅境界外単語は除外されること
            (Zeroizing::new("192.168.10.25".to_string()), 500, 10, 80, 20),
        ];

        let (line, boxes) = join_ocr_words(split_words);
        assert!(line.contains("090-1234-5678"), "line={}", line.as_str());
        assert!(line.contains("taro@example.com"), "line={}", line.as_str());

        let matched =
            match_line_words_to_suggestions(line.as_str(), &boxes, &dict, &cfg, 400, 100)
                .expect("match");
        let deduped = deduplicate_suggestions(matched);
        assert_eq!(deduped.len(), 2, "expected phone + email only: {deduped:?}");
        assert!(deduped.iter().all(|s| s.tier == 1 && s.width > 0 && s.height > 0));
    }

    #[cfg(windows)]
    #[test]
    fn ocr_real_engine_completes_without_sta_deadlock() {
        let img = RawRgbaImage::filled(64, 32, [255, 255, 255, 255]).expect("dummy img");
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();
        let res = detect_ocr_suggestions(&img, &dict, &cfg)
            .expect("Windows.Media.Ocr 実機エンジンがエラー/デッドロックなく完走すること");
        assert!(res.is_empty());
    }

    #[test]
    fn r14_downscale_rgba_bilinear_preserves_aspect_and_rescales_coordinates() {
        let w = 400u32;
        let h = 200u32;
        let mut pixels = vec![0u8; (w * h * 4) as usize];
        for px in pixels.chunks_exact_mut(4) {
            px.copy_from_slice(&[12, 34, 56, 255]);
        }
        let (dw, dh, scaled, sx, sy) =
            downscale_rgba_bilinear(w, h, &pixels, 100).expect("downscale");
        assert_eq!((dw, dh), (100, 50));
        assert_eq!(scaled.len(), 100 * 50 * 4);
        assert!((sx - 4.0).abs() < 1e-9);
        assert!((sy - 4.0).abs() < 1e-9);
        assert_eq!(&scaled[0..4], &[12, 34, 56, 255]);

        // 縮小画像の (25, 10, 10, 5) が元画像 (100, 40, 40, 20) へ復元されること
        let orig_x = (25.0_f64 * sx).floor() as u32;
        let orig_y = (10.0_f64 * sy).floor() as u32;
        let orig_w = (10.0_f64 * sx).ceil() as u32;
        let orig_h = (5.0_f64 * sy).ceil() as u32;
        assert_eq!((orig_x, orig_y, orig_w, orig_h), (100, 40, 40, 20));
    }

    #[test]
    fn r16_06_ocr_inserts_space_on_wide_gap_between_japanese_label_and_value() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        let words_pw = vec![
            (Zeroizing::new("パスワード".to_string()), 10, 10, 90, 20),
            (Zeroizing::new("Secret123".to_string()), 130, 10, 90, 20),
        ];
        let (line_pw, boxes_pw) = join_ocr_words(words_pw);
        let sug_pw = match_line_words_to_suggestions(
            line_pw.as_str(),
            &boxes_pw,
            &dict,
            &cfg,
            400,
            100,
        )
        .expect("ocr pw match");
        assert!(
            sug_pw.iter().any(|s| s.x <= 130 && s.x + s.width >= 220),
            "Secret123 missed: line={:?}, sug={sug_pw:?}",
            line_pw.as_str()
        );

        let words_name = vec![
            (Zeroizing::new("氏名".to_string()), 10, 40, 40, 20),
            (Zeroizing::new("山田太郎".to_string()), 120, 40, 80, 20),
        ];
        let (line_name, boxes_name) = join_ocr_words(words_name);
        let sug_name = match_line_words_to_suggestions(
            line_name.as_str(),
            &boxes_name,
            &dict,
            &cfg,
            400,
            100,
        )
        .expect("ocr name match");
        assert!(
            sug_name.iter().any(|s| s.x <= 120 && s.x + s.width >= 200),
            "山田太郎 missed: line={:?}, sug={sug_name:?}",
            line_name.as_str()
        );
    }

    #[test]
    fn r20_tier2_detects_bank_account_amounts_and_codes_with_tier1_priority() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // 1) 口座番号(7桁)・全角数字・4桁数字・カンマ残高・通貨金額・ハイフン番号が tier == 2 で抽出されること
        let words_fin = vec![
            (Zeroizing::new("1234567".to_string()), 10, 10, 70, 20),
            (Zeroizing::new("１２３４５６７".to_string()), 100, 10, 70, 20),
            (Zeroizing::new("2026".to_string()), 190, 10, 40, 20),
            (Zeroizing::new("123,456".to_string()), 250, 10, 70, 20),
            (Zeroizing::new("¥500".to_string()), 340, 10, 40, 20),
            (Zeroizing::new("12,000円".to_string()), 400, 10, 70, 20),
            (Zeroizing::new("123-4567".to_string()), 490, 10, 80, 20),
        ];
        let (line_fin, boxes_fin) = join_ocr_words(words_fin);
        let matched_fin = match_line_words_to_suggestions(
            line_fin.as_str(),
            &boxes_fin,
            &dict,
            &cfg,
            700,
            100,
        )
        .expect("tier2 fin match");
        let deduped_fin = deduplicate_suggestions(matched_fin);
        assert_eq!(deduped_fin.len(), 7, "deduped_fin={deduped_fin:?}");
        assert!(deduped_fin.iter().all(|s| s.tier == 2));
        assert_eq!(deduped_fin[0].category, "ocr_number_code");
        assert_eq!(deduped_fin[3].category, "ocr_amount");
        assert_eq!(deduped_fin[4].category, "ocr_amount");
        assert_eq!(deduped_fin[5].category, "ocr_amount");
        assert_eq!(deduped_fin[6].category, "ocr_number_code");

        // 2) 第1層対象(電話・メール・マイナンバー)は tier == 1 のみ残り、tier == 2 の重複枠が出ないこと
        let words_t1 = vec![
            (Zeroizing::new("090-1234-5678".to_string()), 10, 40, 120, 20),
            (Zeroizing::new("user2026@example.com".to_string()), 150, 40, 180, 20),
            (Zeroizing::new("123456789012".to_string()), 350, 40, 110, 20),
        ];
        let (line_t1, boxes_t1) = join_ocr_words(words_t1);
        let matched_t1 = match_line_words_to_suggestions(
            line_t1.as_str(),
            &boxes_t1,
            &dict,
            &cfg,
            700,
            100,
        )
        .expect("tier1 priority match");
        let deduped_t1 = deduplicate_suggestions(matched_t1);
        assert_eq!(deduped_t1.len(), 3, "deduped_t1={deduped_t1:?}");
        assert!(deduped_t1.iter().all(|s| s.tier == 1), "deduped_t1={deduped_t1:?}");

        // 3) 時刻および日付は第2層へ誤検出・誤分断されず、時刻は非検出・日付は第3層(ocr_date)になること
        let words_dt = vec![
            (Zeroizing::new("10:11".to_string()), 10, 70, 50, 20),
            (Zeroizing::new("23:59:59".to_string()), 80, 70, 70, 20),
            (Zeroizing::new("2026/11/30".to_string()), 170, 70, 90, 20),
            (Zeroizing::new("2026-11-30".to_string()), 280, 70, 90, 20),
            (Zeroizing::new("2026年11月30日".to_string()), 390, 70, 120, 20),
        ];
        let (line_dt, boxes_dt) = join_ocr_words(words_dt);
        let matched_dt = match_line_words_to_suggestions(
            line_dt.as_str(),
            &boxes_dt,
            &dict,
            &cfg,
            700,
            120,
        )
        .expect("date/time exclusion match");
        let deduped_dt = deduplicate_suggestions(matched_dt);
        assert!(
            deduped_dt.iter().all(|s| s.tier == 3 && s.category == "ocr_date"),
            "expected only tier3 dates without tier2/time: {deduped_dt:?}"
        );
        assert_eq!(deduped_dt.len(), 3, "deduped_dt={deduped_dt:?}");
    }

    fn make_recognized_line(
        words: Vec<(&str, u32, u32, u32, u32)>,
    ) -> OcrRecognizedLine {
        let raw = words
            .into_iter()
            .map(|(t, x, y, w, h)| (Zeroizing::new(t.to_string()), x, y, w, h))
            .collect();
        let (joined_line, word_boxes) = join_ocr_words(raw);
        OcrRecognizedLine {
            joined_line,
            word_boxes,
        }
    }

    #[test]
    fn r21_tier3_extracts_table_cells_and_dates_with_footer_cutoff() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // 銀行画面相当の2テーブル＋遠方フッター（見出し行の列分割OCRも再現）
        let lines = vec![
            // 口座情報 見出し行 (y=100, h=20)
            make_recognized_line(vec![("支店名", 20, 100, 50, 20), ("科目", 160, 100, 35, 20)]),
            make_recognized_line(vec![
                ("口座番号", 250, 100, 70, 20),
                ("残高", 380, 100, 40, 20),
                ("支払可能残高", 480, 100, 90, 20),
            ]),
            // 口座情報 データ行 (y=135, h=20)
            make_recognized_line(vec![
                ("郡", 20, 135, 15, 20),
                ("山", 36, 135, 15, 20),
                ("支", 52, 135, 15, 20),
                ("店", 68, 135, 15, 20),
                ("普通預金", 150, 135, 70, 20),
                ("1234567", 260, 135, 70, 20),
                ("123,456", 370, 135, 65, 20),
                ("123,456", 500, 135, 65, 20),
            ]),
            // 入出金明細 見出し行 (y=260, h=20)
            make_recognized_line(vec![
                ("日付", 20, 260, 35, 20),
                ("摘要", 130, 260, 40, 20),
                ("出金金額", 260, 260, 70, 20),
                ("入金金額", 370, 260, 70, 20),
                ("残高", 480, 260, 40, 20),
                ("メモ", 570, 260, 35, 20),
            ]),
            // 入出金明細 データ行1 (y=295, h=20)
            make_recognized_line(vec![
                ("2026/11/30", 20, 295, 75, 20),
                ("カ）", 130, 295, 20, 20),
                ("テストフリコミ", 152, 295, 78, 20),
                ("50,000", 275, 295, 50, 20),
                ("200,000", 475, 295, 60, 20),
            ]),
            // 入出金明細 データ行2 (y=330, h=20): 3桁入金金額は第3層表セルで拾われること
            make_recognized_line(vec![
                ("11/30", 20, 330, 40, 20),
                ("500", 390, 330, 30, 20),
            ]),
            // 遠方フッター (y=500, h=20): テーブル追跡が遮断されること
            make_recognized_line(vec![
                ("Copyright", 20, 500, 70, 20),
                ("BANK", 130, 500, 45, 20),
            ]),
        ];

        let suggestions = extract_tiered_suggestions_from_lines(&lines, &dict, &cfg, 800, 600)
            .expect("tier3 extraction");

        let find_near = |cx: u32, cy: u32| -> Option<&OcrSuggestion> {
            suggestions.iter().find(|s| {
                cx >= s.x && cx <= s.x + s.width && cy >= s.y && cy <= s.y + s.height
            })
        };

        // 支店名("郡山支店") -> tier 3 table cell
        let branch = find_near(45, 145).expect("支店名 should be tier 3");
        assert_eq!(branch.tier, 3);
        assert_eq!(branch.category, "ocr_table_cell");

        // 科目("普通預金") -> 非機密列のため非検出
        assert!(find_near(180, 145).is_none(), "普通預金 must not be detected");

        // 口座番号("1234567")・残高("123,456")・支払可能残高("123,456") -> tier 2 優先で重複なし
        assert_eq!(find_near(280, 145).map(|s| s.tier), Some(2));
        assert_eq!(find_near(400, 145).map(|s| s.tier), Some(2));
        assert_eq!(find_near(530, 145).map(|s| s.tier), Some(2));

        // 入出金明細: 日付("2026/11/30", "11/30") -> tier 3 ocr_date
        let date1 = find_near(50, 305).expect("2026/11/30 should be tier 3");
        assert_eq!(date1.tier, 3);
        assert_eq!(date1.category, "ocr_date");
        let date2 = find_near(40, 340).expect("11/30 should be tier 3");
        assert_eq!(date2.tier, 3);
        assert_eq!(date2.category, "ocr_date");

        // 摘要("カ）テストフリコミ") & 3桁入金("500") -> tier 3 ocr_table_cell
        let memo = find_near(170, 305).expect("摘要 should be tier 3");
        assert_eq!(memo.tier, 3);
        assert_eq!(memo.category, "ocr_table_cell");
        let small_amt = find_near(405, 340).expect("500 in 入金金額 should be tier 3");
        assert_eq!(small_amt.tier, 3);
        assert_eq!(small_amt.category, "ocr_table_cell");

        // 出金金額("50,000")・残高("200,000") -> tier 2
        assert_eq!(find_near(300, 305).map(|s| s.tier), Some(2));
        assert_eq!(find_near(500, 305).map(|s| s.tier), Some(2));

        // 遠方フッター -> 非検出
        assert!(find_near(40, 510).is_none(), "footer Copyright must not be detected");
        assert!(find_near(150, 510).is_none(), "footer BANK must not be detected");
    }

    #[test]
    fn r21_tier3_fails_closed_on_timeout() {
        let lines = vec![make_recognized_line(vec![("支店名", 20, 100, 50, 20)])];
        let expired_start = Instant::now() - Duration::from_millis(50);
        let res = detect_tier3_table_cell_suggestions(
            &lines,
            800,
            600,
            expired_start,
            Duration::from_millis(10),
        );
        assert!(res.is_err(), "timeout must fail closed");
    }

    #[test]
    fn r24_aud_ocr_fixes_linear_dates_punctuation_era_table_headers_and_splitting() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // AUD-23: 大量日付 + 長文の線形時間
        let many_dates = format!("{}{}", "1/1 ".repeat(10_000), "x".repeat(50_000));
        let wb_huge = vec![WordBox {
            byte_start: 0,
            byte_end: many_dates.len(),
            x: 10,
            y: 10,
            width: 300,
            height: 20,
        }];
        let t0 = Instant::now();
        let _ = match_line_words_to_suggestions(&many_dates, &wb_huge, &dict, &cfg, 500, 100)
            .expect("linear date/tier2");
        assert!(t0.elapsed() < Duration::from_secs(1), "O(N^2) regression");

        // AUD-24 / AUD-25 / AUD-58 / AUD-59: コロン/スラッシュ後・句読点後・和暦・範囲金額
        let words_misc = vec![
            (Zeroizing::new("受付番号：1234567".to_string()), 10, 10, 120, 20),
            (Zeroizing::new("001/1234567".to_string()), 150, 10, 90, 20),
            (Zeroizing::new("12,345.".to_string()), 260, 10, 60, 20),
            (Zeroizing::new("令和8年11月30日".to_string()), 340, 10, 110, 20),
            (Zeroizing::new("¥100-¥500".to_string()), 470, 10, 80, 20),
            (Zeroizing::new("2026-11-30.".to_string()), 570, 10, 90, 20),
        ];
        let (line_misc, boxes_misc) = join_ocr_words(words_misc);
        let sug_misc = deduplicate_suggestions(
            match_line_words_to_suggestions(line_misc.as_str(), &boxes_misc, &dict, &cfg, 800, 100)
                .expect("misc match"),
        );
        assert!(sug_misc.iter().any(|s| s.tier == 2 && s.x <= 10 && s.x + s.width >= 130), "colon code missed: {sug_misc:?}");
        assert!(sug_misc.iter().any(|s| s.tier == 2 && s.x <= 150 && s.x + s.width >= 240), "slash code missed: {sug_misc:?}");
        assert!(sug_misc.iter().any(|s| s.tier == 2 && s.x <= 260 && s.x + s.width >= 320), "trailing dot amount missed: {sug_misc:?}");
        assert!(sug_misc.iter().any(|s| s.tier == 3 && s.category == "ocr_date" && s.x <= 340 && s.x + s.width >= 450), "era date missed: {sug_misc:?}");
        assert!(sug_misc.iter().any(|s| s.tier == 3 && s.category == "ocr_date" && s.x <= 570 && s.x + s.width >= 660), "dot date missed: {sug_misc:?}");

        // AUD-28: OCR 分割のカンマ金額・括弧電話
        let split_amt = vec![
            (Zeroizing::new("123".to_string()), 10, 10, 25, 20),
            (Zeroizing::new(",".to_string()), 35, 10, 5, 20),
            (Zeroizing::new("456".to_string()), 40, 10, 25, 20),
            (Zeroizing::new("03".to_string()), 100, 10, 20, 20),
            (Zeroizing::new("(1234)".to_string()), 120, 10, 50, 20),
            (Zeroizing::new("5678".to_string()), 170, 10, 40, 20),
        ];
        let (line_sp, boxes_sp) = join_ocr_words(split_amt);
        let sug_sp = deduplicate_suggestions(
            match_line_words_to_suggestions(line_sp.as_str(), &boxes_sp, &dict, &cfg, 500, 100)
                .expect("split join"),
        );
        assert!(sug_sp.iter().any(|s| s.tier == 2 && s.category == "ocr_amount"), "split comma missed: {sug_sp:?}");
        assert!(sug_sp.iter().any(|s| s.tier == 1 && s.category == "regex_phone"), "split paren phone missed: {sug_sp:?}");

        // AUD-26 / AUD-27: データ行内の「出金」による偽見出し打切り防止 + 右端長住所保護
        let table_lines = vec![
            make_recognized_line(vec![
                ("日付", 20, 100, 35, 20),
                ("区分", 100, 100, 35, 20),
                ("摘要", 200, 100, 40, 20),
                ("住所", 400, 100, 40, 20),
            ]),
            make_recognized_line(vec![
                ("2026/11/01", 20, 130, 80, 20),
                ("出金", 100, 130, 35, 20),
                ("ATMヒキダシ", 200, 130, 90, 20),
                ("東京都千代田区丸の内テストビル10F", 400, 130, 340, 20),
            ]),
            make_recognized_line(vec![
                ("2026/11/02", 20, 160, 80, 20),
                ("振込", 100, 160, 35, 20),
                ("カ）ヒミツキギョウ", 200, 160, 120, 20),
            ]),
        ];
        let table_sug = extract_tiered_suggestions_from_lines(&table_lines, &dict, &cfg, 800, 400)
            .expect("table continuity");
        assert!(
            table_sug.iter().any(|s| s.tier == 3 && s.x >= 190 && s.y >= 150),
            "Row after '出金' value was truncated: {table_sug:?}"
        );
        assert!(
            table_sug.iter().any(|s| s.tier == 3 && s.x >= 390 && s.width >= 300),
            "Rightmost wide address cell missed: {table_sug:?}"
        );
    }

    #[test]
    fn r29_aud2_ocr_detector_fixes_multi_tables_column_bounds_timeout_and_digits() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // [A-H8]: 複数列テーブル直後の 1 列機密テーブルが飲み込まれないこと
        let multi_tbl = vec![
            make_recognized_line(vec![
                ("日付", 20, 100, 40, 20),
                ("支店名", 140, 100, 60, 20),
                ("区分", 260, 100, 40, 20),
            ]),
            make_recognized_line(vec![
                ("2026/11/01", 20, 130, 80, 20),
                ("中央支店", 140, 130, 70, 20),
                ("通常", 260, 130, 40, 20),
            ]),
            make_recognized_line(vec![
                ("氏名", 20, 165, 40, 20),
                ("区分", 260, 165, 40, 20),
            ]),
            make_recognized_line(vec![
                ("山田太郎", 20, 195, 80, 20),
                ("会員", 260, 195, 40, 20),
            ]),
        ];
        let s_tbl = extract_tiered_suggestions_from_lines(&multi_tbl, &dict, &cfg, 800, 400)
            .expect("multi table split");
        assert!(
            s_tbl.iter().any(|s| s.tier == 3 && s.category == "ocr_table_cell" && s.x <= 25 && s.y >= 190 && s.y <= 210),
            "Subsequent 1-col sensitive table cell missed: {s_tbl:?}"
        );

        // [A-H9]: 単一列見出しの横範囲が画像全幅 [0..width] に広がらないこと
        let narrow_tbl = vec![
            make_recognized_line(vec![("氏名", 500, 100, 50, 20)]),
            make_recognized_line(vec![
                ("無関係ラベル", 20, 130, 90, 20),
                ("鈴木花子", 495, 130, 80, 20),
                ("欄外メモ", 1300, 130, 80, 20),
            ]),
        ];
        let s_narrow = extract_tiered_suggestions_from_lines(&narrow_tbl, &dict, &cfg, 1600, 400)
            .expect("bounded col bounds");
        assert!(
            s_narrow.iter().any(|s| s.x >= 490 && s.x <= 505),
            "Target cell missed: {s_narrow:?}"
        );
        assert!(
            !s_narrow.iter().any(|s| s.x < 100 || s.x > 1200),
            "Distant unrelated text falsely captured: {s_narrow:?}"
        );

        // [A-M12]: ISO-8601 / 米国式日付 / URLポートの Tier 2 誤検知除外と日本語ラベル維持
        let safe_words = vec![
            (Zeroizing::new("2026-11-30T12:34:56".to_string()), 10, 10, 160, 20),
            (Zeroizing::new("11/30/2026".to_string()), 190, 10, 90, 20),
            (Zeroizing::new("http://localhost:8080".to_string()), 300, 10, 150, 20),
            (Zeroizing::new("https://api.example.com:8443".to_string()), 470, 10, 180, 20),
            (Zeroizing::new("口座番号:1234567".to_string()), 670, 10, 110, 20),
        ];
        let (line_s, boxes_s) = join_ocr_words(safe_words);
        let sug_s = deduplicate_suggestions(
            match_line_words_to_suggestions(line_s.as_str(), &boxes_s, &dict, &cfg, 900, 100)
                .expect("safe digits filter"),
        );
        assert!(
            !sug_s.iter().any(|s| s.category == "ocr_number_code" && s.x < 660),
            "ISO-8601/US-date/URL-port falsely tagged as ocr_number_code: {sug_s:?}"
        );
        assert!(
            sug_s.iter().any(|s| s.x >= 665 && s.x <= 680),
            "Japanese label account number must still be detected: {sug_s:?}"
        );
    }

    #[test]
    fn r34_ocr_realworld_precision_fixes() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // 1) 敬称付き氏名の Tier 1 検出と定型敬称・複合語ブラックリスト除外
        let words_honorific = vec![
            (Zeroizing::new("山田".to_string()), 10, 10, 40, 20),
            (Zeroizing::new("太郎".to_string()), 60, 10, 40, 20),
            (Zeroizing::new("様".to_string()), 110, 10, 20, 20),
            (Zeroizing::new("ご利用ありがとうございます。".to_string()), 150, 10, 200, 20),
        ];
        let (line_h, boxes_h) = join_ocr_words(words_honorific);
        let sug_h = deduplicate_suggestions(
            match_line_words_to_suggestions(line_h.as_str(), &boxes_h, &dict, &cfg, 600, 100)
                .expect("honorific match"),
        );
        assert!(
            sug_h.iter().any(|s| s.tier == 1 && s.category == "ocr_honorific_name" && s.x <= 10 && s.x + s.width >= 100),
            "Expected honorific name '山田 太郎' as tier 1: {sug_h:?}"
        );

        let words_generic = vec![
            (Zeroizing::new("お客様".to_string()), 10, 10, 60, 20),
            (Zeroizing::new("皆様".to_string()), 90, 10, 40, 20),
            (Zeroizing::new("ご利用者様".to_string()), 150, 10, 100, 20),
            (Zeroizing::new("様子".to_string()), 270, 10, 40, 20),
        ];
        let (line_g, boxes_g) = join_ocr_words(words_generic);
        let sug_g = deduplicate_suggestions(
            match_line_words_to_suggestions(line_g.as_str(), &boxes_g, &dict, &cfg, 600, 100)
                .expect("generic honorific filter"),
        );
        assert!(sug_g.is_empty(), "Generic honorific words must be ignored: {sug_g:?}");

        // 2) 金融見出し（「借入額」「借入限度額」）＋ OCR カンマ/ピリオド/空白揺れ＋近接分割結合
        let loan_lines = vec![
            make_recognized_line(vec![
                ("商品名", 20, 100, 60, 20),
                ("借入額", 140, 100, 60, 20),
                ("借入限度額", 280, 100, 90, 20),
            ]),
            make_recognized_line(vec![
                ("カードローン", 20, 130, 90, 20),
                ("123, 456", 140, 130, 65, 20),
                ("円", 215, 130, 18, 20),
                ("987.654円", 285, 130, 80, 20),
            ]),
            make_recognized_line(vec![
                ("分割枠", 20, 160, 50, 20),
                ("123,4", 140, 160, 40, 20),
                ("56", 181, 160, 20, 20),
                ("500", 290, 160, 35, 20),
            ]),
        ];
        let sug_loan = extract_tiered_suggestions_from_lines(&loan_lines, &dict, &cfg, 600, 300)
            .expect("loan table match");
        assert!(
            sug_loan.iter().any(|s| s.tier == 2 && s.category == "ocr_amount" && s.x <= 140 && s.x + s.width >= 230 && s.y <= 135),
            "Spaced comma+yen amount missed: {sug_loan:?}"
        );
        assert!(
            sug_loan.iter().any(|s| s.tier == 2 && s.category == "ocr_amount" && s.x <= 285 && s.x + s.width >= 365 && s.y <= 135),
            "OCR dot-for-comma yen amount missed: {sug_loan:?}"
        );
        assert!(
            sug_loan.iter().any(|s| s.tier == 2 && s.category == "ocr_amount" && s.x <= 140 && s.x + s.width >= 201 && s.y >= 155),
            "Tightly split comma number missed: {sug_loan:?}"
        );
        assert!(
            sug_loan.iter().any(|s| s.tier == 3 && s.category == "ocr_table_cell" && s.x >= 285 && s.y >= 155),
            "3-digit limit under 借入限度額 missed: {sug_loan:?}"
        );

        // 3) 近接分割日付 + 空白含む和文日付 + 日本語時刻除外
        let words_dt_split = vec![
            (Zeroizing::new("2026/1".to_string()), 10, 10, 50, 20),
            (Zeroizing::new("1/30".to_string()), 61, 10, 35, 20),
            (Zeroizing::new("2026年 11月 30日".to_string()), 130, 10, 130, 20),
            (Zeroizing::new("15時19分16秒".to_string()), 280, 10, 90, 20),
            (Zeroizing::new("現在".to_string()), 380, 10, 40, 20),
        ];
        let (line_dt, boxes_dt) = join_ocr_words(words_dt_split);
        let sug_dt = deduplicate_suggestions(
            match_line_words_to_suggestions(line_dt.as_str(), &boxes_dt, &dict, &cfg, 500, 100)
                .expect("split date & time match"),
        );
        assert_eq!(sug_dt.len(), 2, "Expected only 2 tier3 dates: {sug_dt:?}");
        assert!(sug_dt.iter().all(|s| s.tier == 3 && s.category == "ocr_date"));
        assert!(sug_dt.iter().any(|s| s.x <= 10 && s.x + s.width >= 96));
        assert!(sug_dt.iter().any(|s| s.x <= 130 && s.x + s.width >= 260));

        // 4) 英字プレフィックス付きコードと非誤爆ガード
        let words_alnum = vec![
            (Zeroizing::new("D1".to_string()), 10, 10, 20, 20),
            (Zeroizing::new("23456".to_string()), 31, 10, 45, 20),
            (Zeroizing::new("ATM320-5".to_string()), 100, 10, 75, 20),
            (Zeroizing::new("1234".to_string()), 176, 10, 35, 20),
            (Zeroizing::new("http://localhost:8080".to_string()), 240, 10, 150, 20),
            (Zeroizing::new("SHA256".to_string()), 410, 10, 60, 20),
            (Zeroizing::new("Windows11".to_string()), 490, 10, 80, 20),
        ];
        let (line_al, boxes_al) = join_ocr_words(words_alnum);
        let sug_al = deduplicate_suggestions(
            match_line_words_to_suggestions(line_al.as_str(), &boxes_al, &dict, &cfg, 700, 100)
                .expect("alnum code match"),
        );
        let alnum_codes: Vec<_> = sug_al
            .iter()
            .filter(|s| s.category == "ocr_number_code")
            .collect();
        assert_eq!(alnum_codes.len(), 2, "Expected only D123456 and ATM320-51234: {sug_al:?}");
        assert!(alnum_codes.iter().all(|s| s.tier == 2));
        assert!(alnum_codes.iter().any(|s| s.x <= 10 && s.x + s.width >= 76));
        assert!(alnum_codes.iter().any(|s| s.x <= 100 && s.x + s.width >= 211));
        assert!(
            !sug_al.iter().any(|s| s.x >= 400),
            "SHA256 / Windows11 must not be flagged: {sug_al:?}"
        );

        // 5) 表のセクション区切り終端 + 空欄の単独「円」セル除外
        let sec_lines = vec![
            make_recognized_line(vec![
                ("支店名", 20, 100, 50, 20),
                ("口座番号", 150, 100, 70, 20),
                ("残高", 280, 100, 40, 20),
            ]),
            make_recognized_line(vec![
                ("中央支店", 20, 130, 70, 20),
                ("1234567", 150, 130, 70, 20),
                ("50,000", 280, 130, 55, 20),
            ]),
            // 狭いギャップ(15px)でもセクション区切り行で上の表を終端すること
            make_recognized_line(vec![("■入出金明細", 20, 165, 110, 20)]),
            make_recognized_line(vec![
                ("日付", 20, 200, 35, 20),
                ("出金金額", 140, 200, 70, 20),
                ("入金金額", 250, 200, 70, 20),
                ("残高", 360, 200, 40, 20),
            ]),
            make_recognized_line(vec![
                ("2026/11/30", 20, 230, 80, 20),
                ("5,000円", 140, 230, 60, 20),
                ("円", 295, 230, 18, 20),
                ("100,000円", 360, 230, 75, 20),
            ]),
        ];
        let sug_sec = extract_tiered_suggestions_from_lines(&sec_lines, &dict, &cfg, 600, 400)
            .expect("section break & empty yen filter");
        assert!(
            !sug_sec.iter().any(|s| s.y >= 160 && s.y <= 185),
            "Section header row must not be absorbed into previous table: {sug_sec:?}"
        );
        assert!(
            !sug_sec.iter().any(|s| s.x >= 290 && s.x <= 320 && s.y >= 225 && s.y <= 255),
            "Bare '円' placeholder cell must not be flagged: {sug_sec:?}"
        );

        // 6) タスクバー帯フィルタ（Tier 2/3 は除外、Tier 1 は残す）
        let tb_lines = vec![
            make_recognized_line(vec![
                ("987654", 100, 735, 60, 20),
                ("2026/11/30", 200, 735, 80, 20),
                ("user@example.com", 350, 735, 140, 20),
            ]),
        ];
        let sug_tb = extract_tiered_suggestions_from_lines(&tb_lines, &dict, &cfg, 1366, 768)
            .expect("taskbar filter");
        assert_eq!(sug_tb.len(), 1, "Only Tier 1 email should remain in taskbar band: {sug_tb:?}");
        assert_eq!(sug_tb[0].tier, 1);
    }

    #[test]
    fn r35_aud3_ocr_precision_and_regression_fixes() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // [A-H4]: 超近接配置の ASCII 語彙と数字系機密値が癒着せず分離抽出されること
        let close_label_num = vec![
            (Zeroizing::new("Phone".to_string()), 10, 10, 50, 20),
            (Zeroizing::new("090-1234-5678".to_string()), 61, 10, 110, 20),
            (Zeroizing::new("pin".to_string()), 200, 10, 30, 20),
            (Zeroizing::new("1234".to_string()), 231, 10, 40, 20),
            (Zeroizing::new("IP".to_string()), 300, 10, 20, 20),
            (Zeroizing::new("192.168.1.1".to_string()), 321, 10, 90, 20),
        ];
        let (line_cl, boxes_cl) = join_ocr_words(close_label_num);
        let sug_cl = deduplicate_suggestions(
            match_line_words_to_suggestions(line_cl.as_str(), &boxes_cl, &dict, &cfg, 500, 100)
                .expect("close label+num"),
        );
        assert!(sug_cl.iter().any(|s| s.tier == 1 && s.category == "regex_phone"), "{sug_cl:?}");
        assert!(sug_cl.iter().any(|s| s.tier == 1 && s.x >= 225 && s.x <= 235), "pin 1234 missed: {sug_cl:?}");
        assert!(sug_cl.iter().any(|s| s.tier == 1 && s.category == "regex_ipv4"), "{sug_cl:?}");

        // [A-H5]: 末尾カンマ・列挙カンマ付き金額が落ちないこと
        let comma_list = vec![
            (Zeroizing::new("¥12,345,".to_string()), 10, 10, 70, 20),
            (Zeroizing::new("$1,234,".to_string()), 100, 10, 65, 20),
            (Zeroizing::new("$5,678".to_string()), 175, 10, 60, 20),
            (Zeroizing::new("12,345,".to_string()), 250, 10, 65, 20),
            (Zeroizing::new("67,890".to_string()), 325, 10, 60, 20),
            (Zeroizing::new("¥12,345,".to_string()), 400, 10, 70, 20),
            (Zeroizing::new("備考".to_string()), 480, 10, 40, 20),
        ];
        let (line_cm, boxes_cm) = join_ocr_words(comma_list);
        let sug_cm = deduplicate_suggestions(
            match_line_words_to_suggestions(line_cm.as_str(), &boxes_cm, &dict, &cfg, 600, 100)
                .expect("comma enum amounts"),
        );
        let amt_count = sug_cm.iter().filter(|s| s.category == "ocr_amount").count();
        assert_eq!(amt_count, 6, "Expected all 6 comma-delimited amounts: {sug_cm:?}");

        // [A-M2] & [A-M3]: ハイフン入り英数コードおよびドット含む略語ラベル後番号の抽出
        let code_words = vec![
            (Zeroizing::new("ORD-1234-567".to_string()), 10, 10, 100, 20),
            (Zeroizing::new("AB12345-678".to_string()), 120, 10, 95, 20),
            (Zeroizing::new("ID-12345-6789".to_string()), 230, 10, 110, 20),
            (Zeroizing::new("Acct.No:1234567".to_string()), 360, 10, 120, 20),
            (Zeroizing::new("No.:123456".to_string()), 500, 10, 80, 20),
            (Zeroizing::new("Ref.ID:A12345".to_string()), 600, 10, 100, 20),
            (Zeroizing::new("127.0.0.1:8080".to_string()), 720, 10, 110, 20),
            (Zeroizing::new("api.example.com:8080".to_string()), 850, 10, 150, 20),
        ];
        let (line_cd, boxes_cd) = join_ocr_words(code_words);
        let sug_cd = deduplicate_suggestions(
            match_line_words_to_suggestions(line_cd.as_str(), &boxes_cd, &dict, &cfg, 1100, 100)
                .expect("code & abbrev label"),
        );
        for expected_x in [10u32, 120, 230, 360, 500, 600] {
            assert!(
                sug_cd.iter().any(|s| {
                    matches!(s.category.as_str(), "ocr_number_code" | "ai_caution")
                        && s.x <= expected_x
                        && s.x + s.width >= expected_x + 70
                }),
                "Code at x={expected_x} missed: {sug_cd:?}"
            );
        }
        assert!(
            !sug_cd.iter().any(|s| s.category == "ocr_number_code" && s.x >= 715),
            "Port numbers must not be tagged as ocr_number_code: {sug_cd:?}"
        );
        let t2_cd = detect_tier2_numeric_spans(
            line_cd.as_str(),
            &[],
            Instant::now(),
            Duration::from_secs(5),
        )
        .expect("tier2 direct code check");
        let t2_texts: Vec<&str> = t2_cd.iter().map(|s| &line_cd.as_str()[s.start..s.end]).collect();
        assert_eq!(
            t2_texts,
            vec![
                "ORD-1234-567",
                "AB12345-678",
                "ID-12345-6789",
                "1234567",
                "123456",
                "A12345",
            ],
            "Direct Tier 2 span extraction mismatch: {t2_texts:?}"
        );

        // [A-M4]: 実在氏名の救済・空白2個・漢字+ひらがな・左ひらがな境界、および一般語除外
        for (input, expected_start_x) in [
            ("鈴木 美姫 様", 10u32),
            ("石神 様", 10u32),
            ("西奥 様", 10u32),
            ("佐藤 みな 様", 10u32),
            ("山田はなこ様", 10u32),
            ("山田 太郎  様", 10u32),
            ("ようこそ山田太郎様", 90u32),
            ("お申込の山田太郎様", 90u32),
        ] {
            let words = if input.starts_with("ようこそ") || input.starts_with("お申込の") {
                let prefix = &input[..12];
                let suffix = &input[12..];
                vec![
                    (Zeroizing::new(prefix.to_string()), 10, 10, 80, 20),
                    (Zeroizing::new(suffix.to_string()), 90, 10, 90, 20),
                ]
            } else {
                vec![(Zeroizing::new(input.to_string()), 10, 10, 140, 20)]
            };
            let (ln, bx) = join_ocr_words(words);
            let sg = deduplicate_suggestions(
                match_line_words_to_suggestions(ln.as_str(), &bx, &dict, &cfg, 400, 100)
                    .expect("honorific save"),
            );
            assert!(
                sg.iter().any(|s| s.tier == 1 && s.category == "ocr_honorific_name" && s.x + 4 >= expected_start_x),
                "Real name missed ({input}): {sg:?}"
            );
        }

        for non_name in [
            "上記同様です",
            "前回同様",
            "空模様",
            "御客様",
            "御苦労様",
            "大宮殿",
            "奥様",
            "神様",
        ] {
            let words = vec![(Zeroizing::new(non_name.to_string()), 10, 10, 120, 20)];
            let (ln, bx) = join_ocr_words(words);
            let sg = deduplicate_suggestions(
                match_line_words_to_suggestions(ln.as_str(), &bx, &dict, &cfg, 400, 100)
                    .expect("honorific negative"),
            );
            assert!(
                !sg.iter().any(|s| s.category == "ocr_honorific_name"),
                "Generic word falsely detected as name ({non_name}): {sg:?}"
            );
        }

        // [A-M5] & [A-L1]: カードローン行継続、3列通常行ピッチ継続、見出し外行の除外
        let tbl_lines = vec![
            make_recognized_line(vec![
                ("商品名", 20, 100, 60, 14),
                ("借入額", 200, 100, 60, 14),
            ]),
            make_recognized_line(vec![
                ("カードローン", 20, 125, 90, 14),
                ("500", 200, 125, 30, 14),
            ]),
            make_recognized_line(vec![
                ("住宅ローン", 20, 150, 80, 14),
                ("300", 200, 150, 30, 14),
            ]),
            // 3列標準Webテーブル（高さ14px、行間36px）
            make_recognized_line(vec![
                ("支店名", 20, 250, 50, 14),
                ("科目", 140, 250, 35, 14),
                ("残高", 260, 250, 35, 14),
            ]),
            make_recognized_line(vec![
                ("北支店", 20, 300, 50, 14),
                ("普通", 140, 300, 35, 14),
                ("100", 260, 300, 30, 14),
            ]),
            make_recognized_line(vec![
                ("南支店", 20, 350, 50, 14),
                ("定期", 140, 350, 35, 14),
                ("200", 260, 350, 30, 14),
            ]),
        ];
        let sug_tbl = extract_tiered_suggestions_from_lines(&tbl_lines, &dict, &cfg, 600, 500)
            .expect("table continuity fixes");
        assert!(sug_tbl.iter().any(|s| s.y >= 145 && s.y <= 165 && s.x >= 195), "Row after カードローン truncated: {sug_tbl:?}");
        assert!(sug_tbl.iter().any(|s| s.y >= 345 && s.x <= 25), "Row 2 with 36px web spacing truncated: {sug_tbl:?}");

        // 外側ヘッダ偽陰性・誤認防止（データ行の「出金」から下段を取り込まないこと）
        let non_hdr_lines = vec![
            make_recognized_line(vec![
                ("2026/11/30", 20, 100, 80, 20),
                ("出金", 150, 100, 40, 20),
                ("ATM取引", 250, 100, 70, 20),
            ]),
            make_recognized_line(vec![
                ("メモ欄", 20, 130, 60, 20),
                ("非公開メモ", 150, 130, 80, 20),
            ]),
        ];
        let sug_nh = extract_tiered_suggestions_from_lines(&non_hdr_lines, &dict, &cfg, 600, 300)
            .expect("no false outer header");
        assert!(
            !sug_nh.iter().any(|s| s.category == "ocr_table_cell"),
            "Data row falsely acted as table header: {sug_nh:?}"
        );

        // [A-L2]: 縦長スキャン画像下部（維持）vs 4K デスクトップ下端（除外）
        let doc_lines = vec![make_recognized_line(vec![("987654", 100, 1715, 70, 20)])];
        let sug_doc = extract_tiered_suggestions_from_lines(&doc_lines, &dict, &cfg, 1240, 1754)
            .expect("portrait doc bottom preserved");
        assert_eq!(sug_doc.len(), 1, "Portrait scan bottom total must remain: {sug_doc:?}");

        let tb_4k_lines = vec![make_recognized_line(vec![("987654", 100, 2090, 70, 20)])];
        let sug_4k = extract_tiered_suggestions_from_lines(&tb_4k_lines, &dict, &cfg, 3840, 2160)
            .expect("4k taskbar filtered");
        assert!(sug_4k.is_empty(), "4K taskbar digit should be filtered: {sug_4k:?}");
    }

    #[test]
    fn r40_diff_audit_ocr_regressions_fixed() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // [A-4]: 複数機密見出し表の (円) / スラッシュ併記 / 12文字以上列名で欠落しないこと
        let hdr_unit_lines = vec![
            make_recognized_line(vec![
                ("支店名", 20, 100, 60, 18),
                ("口座番号", 100, 100, 70, 18),
                ("口座種別/科目", 190, 100, 110, 18),
                ("残高(円)", 320, 100, 80, 18),
                ("お申込受付時の特記事項欄", 420, 100, 170, 18),
            ]),
            make_recognized_line(vec![
                ("北支店", 20, 130, 60, 18),
                ("1234567", 100, 130, 70, 18),
                ("普通", 190, 130, 40, 18),
                ("500", 320, 130, 40, 18),
                ("特記あり", 420, 130, 70, 18),
            ]),
        ];
        let sug_hdr = extract_tiered_suggestions_from_lines(&hdr_unit_lines, &dict, &cfg, 650, 300)
            .expect("header with unit and slash");
        assert!(
            sug_hdr.iter().any(|s| s.category == "ocr_table_cell" && s.x <= 25 && s.y >= 125),
            "Multi-header table skipped: {sug_hdr:?}"
        );

        // [A-5] & [A-6]: 実在姓(王/奥/神・二宮 殿・田中さくら様)を検出し、一般語(以下の様な/製品仕様/営業担当様/ご本人様)は除外
        let name_ok_lines = vec![
            make_recognized_line(vec![("王 明 様", 20, 40, 90, 20)]),
            make_recognized_line(vec![("二宮 殿", 20, 80, 90, 20)]),
            make_recognized_line(vec![("田中さくら様", 20, 120, 120, 20)]),
        ];
        let sug_ok = extract_tiered_suggestions_from_lines(&name_ok_lines, &dict, &cfg, 500, 300)
            .expect("honorific real names");
        assert_eq!(
            sug_ok.iter().filter(|s| s.category == "ocr_honorific_name").count(),
            3,
            "Real names missed: {sug_ok:?}"
        );

        let name_fp_lines = vec![
            make_recognized_line(vec![("以下の様な説明", 20, 40, 150, 20)]),
            make_recognized_line(vec![("確認する様に通知", 20, 80, 160, 20)]),
            make_recognized_line(vec![("この製品仕様", 20, 120, 130, 20)]),
            make_recognized_line(vec![("営業担当様", 20, 160, 120, 20)]),
            make_recognized_line(vec![("会員のみな様", 20, 200, 130, 20)]),
        ];
        let sug_fp = extract_tiered_suggestions_from_lines(&name_fp_lines, &dict, &cfg, 500, 300)
            .expect("honorific false positive suppressed");
        assert!(
            !sug_fp.iter().any(|s| s.category == "ocr_honorific_name"),
            "False positive honorific name: {sug_fp:?}"
        );

        // [A-7]: URL スキーム内コロン後英数字コードの誤検知抑止
        let url_lines = vec![make_recognized_line(vec![(
            "https://api.example.com/v1/items:get12345",
            20,
            60,
            340,
            18,
        )])];
        let sug_url = extract_tiered_suggestions_from_lines(&url_lines, &dict, &cfg, 500, 200)
            .expect("url scheme colon code ignored");
        assert!(
            !sug_url.iter().any(|s| s.category == "ocr_number_code"),
            "URL method detected as code: {sug_url:?}"
        );

        // [A-8]: カンマ+空白列挙の分離・ロールバック (consume_numeric_body)
        assert_eq!(consume_numeric_body("12,345, 678,900", 0), Some((6, true)));
        assert_eq!(consume_numeric_body("12,345, 100,20", 0), Some((6, true)));

        // [A-9]: 小フォント3列テーブルで狭ピッチ後に45px下の無関係行を取り込まないこと
        let narrow_tbl_lines = vec![
            make_recognized_line(vec![
                ("支店名", 20, 100, 40, 10),
                ("口座番号", 100, 100, 45, 10),
                ("残高", 180, 100, 30, 10),
            ]),
            make_recognized_line(vec![
                ("中央支店", 20, 120, 45, 10),
                ("1234567", 100, 120, 50, 10),
                ("500", 180, 120, 25, 10),
            ]),
            make_recognized_line(vec![
                ("無関係メモ", 20, 175, 60, 10),
                ("対象外", 100, 175, 40, 10),
                ("記載なし", 180, 175, 50, 10),
            ]),
        ];
        let sug_narrow = extract_tiered_suggestions_from_lines(&narrow_tbl_lines, &dict, &cfg, 500, 300)
            .expect("small font narrow pitch table");
        assert!(
            !sug_narrow.iter().any(|s| s.y >= 170),
            "Unrelated row 45px below narrow small-font table absorbed: {sug_narrow:?}"
        );
    }

    #[test]
    fn r44_ocr_realworld_kv_wrapped_secret_and_masked_email() {
        let dict = EncryptedDictionary::new();
        let cfg = DetectorConfig::default();

        // 1. 横並び 2 列 KV 表の値セル抽出・ボタン語除外・利用可能枠表 + カンマ前後空白分断金額
        let kv_lines = vec![
            make_recognized_line(vec![
                ("金融機関名", 20, 40, 80, 16),
                ("架空中央銀行", 140, 40, 96, 16),
                ("変更する", 360, 40, 70, 16),
            ]),
            make_recognized_line(vec![
                ("支店名", 20, 70, 50, 16),
                ("テスト支店", 140, 70, 80, 16),
            ]),
            make_recognized_line(vec![
                ("項目", 20, 120, 40, 16),
                ("ご利用可能枠", 160, 120, 96, 16),
            ]),
            make_recognized_line(vec![
                ("総枠(額)", 20, 150, 70, 16),
                ("300,", 160, 150, 32, 16),
                ("000円", 196, 150, 44, 16),
            ]),
        ];
        let sug_kv = extract_tiered_suggestions_from_lines(&kv_lines, &dict, &cfg, 600, 300)
            .expect("kv and spaced comma amount");
        assert!(
            sug_kv.iter().any(|s| s.category == "ocr_table_cell" && s.x >= 135 && s.x <= 145 && s.y <= 45),
            "Horizontal KV bank name missed: {sug_kv:?}"
        );
        assert!(
            sug_kv.iter().any(|s| s.category == "ocr_table_cell" && s.x >= 135 && s.x <= 145 && s.y >= 65 && s.y <= 75),
            "Horizontal KV branch name missed: {sug_kv:?}"
        );
        assert!(
            !sug_kv.iter().any(|s| s.x >= 355 && s.y <= 45),
            "KV UI action button should not be flagged: {sug_kv:?}"
        );
        assert!(
            sug_kv.iter().any(|s| s.category == "ocr_amount" && s.x <= 165 && s.x + s.width >= 235),
            "Amount 300,000 split left digits dropped: {sug_kv:?}"
        );
        assert_eq!(consume_numeric_body("300 ,000円", 0), Some((8, true)));

        // 2. 複数行折り返しダミー API キー + 空白誤読 sk proj- + 日本語文章への非誤爆
        let wrapped_lines = vec![
            make_recognized_line(vec![("API", 40, 40, 30, 16)]),
            make_recognized_line(vec![("sk-proj-DummyPart01_AbCdEf", 40, 80, 260, 16)]),
            make_recognized_line(vec![("GhIjKlMnOpQrStUvWxYz_12345", 40, 102, 260, 16)]),
            make_recognized_line(vec![("e7EE1", 40, 124, 50, 16)]),
            make_recognized_line(vec![
                ("sk", 40, 160, 20, 16),
                ("proj-DummyPart02_9876543210", 66, 160, 240, 16),
            ]),
            make_recognized_line(vec![("これは通常の日本語メモ文章です", 40, 210, 260, 16)]),
        ];
        let sug_wrap = extract_tiered_suggestions_from_lines(&wrapped_lines, &dict, &cfg, 600, 300)
            .expect("wrapped api keys");
        assert!(
            sug_wrap.iter().any(|s| s.tier == 1 && s.y >= 75 && s.y <= 85),
            "Wrapped key line 1 missed: {sug_wrap:?}"
        );
        assert!(
            sug_wrap.iter().any(|s| s.tier == 1 && s.y >= 98 && s.y <= 106),
            "Wrapped key line 2 missed: {sug_wrap:?}"
        );
        assert!(
            sug_wrap.iter().any(|s| s.tier == 1 && s.y >= 120 && s.y <= 128),
            "Wrapped key line 3 tail missed: {sug_wrap:?}"
        );
        assert!(
            sug_wrap.iter().any(|s| s.tier == 1 && s.y >= 156 && s.y <= 165),
            "Space-misread sk proj- key missed: {sug_wrap:?}"
        );
        assert!(
            !sug_wrap.iter().any(|s| s.y >= 205),
            "Japanese note falsely matched as wrapped secret: {sug_wrap:?}"
        );

        // 3. 伏字メールアドレス検出
        let email_lines = vec![make_recognized_line(vec![(
            "連絡先: **aa**bb*@example.test",
            20,
            50,
            280,
            16,
        )])];
        let sug_em = extract_tiered_suggestions_from_lines(&email_lines, &dict, &cfg, 500, 150)
            .expect("masked email detection");
        assert!(
            sug_em.iter().any(|s| s.tier == 1 && s.category == "ocr_masked_email"),
            "Masked email missed: {sug_em:?}"
        );
    }
}
