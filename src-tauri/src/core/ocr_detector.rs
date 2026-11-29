use crate::core::detector_ai::{AdditiveSpanDetector, BuiltinAiDetector, DetectorConfig};
use crate::core::image_redactor::RawRgbaImage;
use crate::core::text_masker::{NormalizedMapping, detect_regex_spans};
use crate::storage::encrypted_dict::EncryptedDictionary;
use serde::Serialize;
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

/// ローカルOCRによる赤枠マスク候補（提案専用：自動確定は禁止し、必ず人間が確認・適用する）
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OcrSuggestion {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub category: String,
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
    matches!(c, '-' | '@' | '.' | '_' | ':' | '/' | '+')
}

/// M-02是正: 日本語文字(CJK)間および近接する記号区切り断片は無空白連結し、分離したASCII語彙間のみスペース挿入する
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
        if gap <= (char_h / 2).max(4) {
            return false;
        }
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

fn deduplicate_suggestions(mut list: Vec<OcrSuggestion>) -> Vec<OcrSuggestion> {
    list.sort_by(|a, b| {
        a.y.cmp(&b.y)
            .then_with(|| a.x.cmp(&b.x))
            .then_with(|| b.width.cmp(&a.width))
            .then_with(|| b.height.cmp(&a.height))
    });
    let mut out: Vec<OcrSuggestion> = Vec::with_capacity(list.len());
    for item in list {
        let ix1 = item.x.saturating_add(item.width);
        let iy1 = item.y.saturating_add(item.height);
        let contained = out.iter().any(|existing| {
            let ex1 = existing.x.saturating_add(existing.width);
            let ey1 = existing.y.saturating_add(existing.height);
            item.x >= existing.x && item.y >= existing.y && ix1 <= ex1 && iy1 <= ey1
        });
        if !contained {
            out.push(item);
        }
    }
    out
}

const OCR_PADDING_PX: u32 = 3;

/// 1行分のOCRテキストと単語座標列から、3層検知エンジンにヒットした領域のみを抽出する
fn match_line_words_to_suggestions(
    line_text: &str,
    words: &[WordBox],
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
    image_width: u32,
    image_height: u32,
) -> Result<Vec<OcrSuggestion>, String> {
    if line_text.trim().is_empty() || words.is_empty() {
        return Ok(Vec::new());
    }

    let mapping = NormalizedMapping::build_limited(line_text, detector_cfg.max_input_bytes)
        .map_err(|e| format!("OCR 入力前処理フェイルクローズ: {e}"))?;
    let norm = mapping.normalized.as_str();
    let ai = BuiltinAiDetector::new();

    let regex_spans = detect_regex_spans(norm);
    let dict_spans = dict
        .find_matches_checked(
            norm,
            std::time::Duration::from_millis(detector_cfg.timeout_ms),
        )
        .map_err(|e| format!("OCR 辞書検索フェイルクローズ: {e}"))?;
    let ai_spans = ai
        .detect_spans(norm, detector_cfg)
        .map_err(|e| format!("OCR 判定AIフェイルクローズ: {e}"))?;

    let mut suggestions = Vec::new();
    for span in regex_spans
        .into_iter()
        .chain(dict_spans.into_iter())
        .chain(ai_spans.into_iter())
    {
        let Some((orig_start, orig_end)) = mapping.to_original_span(line_text, span.start, span.end)
        else {
            continue;
        };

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

        if hit && max_x > min_x && max_y > min_y {
            let pad_x0 = min_x.saturating_sub(OCR_PADDING_PX);
            let pad_y0 = min_y.saturating_sub(OCR_PADDING_PX);
            let pad_x1 = max_x.saturating_add(OCR_PADDING_PX).min(image_width.max(1));
            let pad_y1 = max_y.saturating_add(OCR_PADDING_PX).min(image_height.max(1));
            let w = pad_x1.saturating_sub(pad_x0);
            let h = pad_y1.saturating_sub(pad_y0);
            if w > 0 && h > 0 {
                suggestions.push(OcrSuggestion {
                    x: pad_x0,
                    y: pad_y0,
                    width: w,
                    height: h,
                    category: span.category.to_string(),
                });
            }
        }
    }

    Ok(suggestions)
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

        let mut all_suggestions = Vec::new();
        let line_count = lines.Size().unwrap_or(0);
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
            let matched = match_line_words_to_suggestions(
                joined_line.as_str(),
                &word_boxes,
                dict,
                detector_cfg,
                width,
                height,
            )?;
            all_suggestions.extend(matched);
        }

        Ok(deduplicate_suggestions(all_suggestions))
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
        assert!(deduped.iter().all(|s| s.width > 0 && s.height > 0));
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
}
