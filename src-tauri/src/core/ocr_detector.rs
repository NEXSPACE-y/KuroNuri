use crate::core::detector_ai::{AdditiveSpanDetector, BuiltinAiDetector, DetectorConfig};
use crate::core::image_redactor::RawRgbaImage;
use crate::core::text_masker::{NormalizedMapping, detect_regex_spans};
use crate::storage::encrypted_dict::EncryptedDictionary;
use serde::Serialize;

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

/// 1行分のOCRテキストと単語座標列から、3層検知エンジンにヒットした領域のみを抽出する
fn match_line_words_to_suggestions(
    line_text: &str,
    words: &[WordBox],
    dict: &EncryptedDictionary,
    detector_cfg: &DetectorConfig,
) -> Result<Vec<OcrSuggestion>, String> {
    if line_text.trim().is_empty() || words.is_empty() {
        return Ok(Vec::new());
    }

    let mapping = NormalizedMapping::build(line_text);
    let norm = &mapping.normalized;
    let ai = BuiltinAiDetector::new();

    let regex_spans = detect_regex_spans(norm);
    let dict_spans = dict.find_matches(norm);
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
            suggestions.push(OcrSuggestion {
                x: min_x,
                y: min_y,
                width: max_x - min_x,
                height: max_y - min_y,
                category: span.category.to_string(),
            });
        }
    }

    Ok(suggestions)
}

/// Windows.Media.Ocr を用いて生 RGBA バッファからオフラインで赤枠候補を抽出する（ファイル書き出し無し）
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

        let engine = OcrEngine::TryCreateFromUserProfileLanguages()
            .or_else(|_| {
                let ja = WinRtLanguage::CreateLanguage(&HSTRING::from("ja-JP"))?;
                OcrEngine::TryCreateFromLanguage(&ja)
            })
            .or_else(|_| {
                let en = WinRtLanguage::CreateLanguage(&HSTRING::from("en-US"))?;
                OcrEngine::TryCreateFromLanguage(&en)
            })
            .map_err(|e| format!("Windows.Media.Ocr エンジンの初期化に失敗しました: {e}"))?;

        let writer = DataWriter::new().map_err(|e| format!("DataWriter 作成失敗: {e}"))?;
        writer
            .WriteBytes(&image.pixels)
            .map_err(|e| format!("OCR バッファ書き込み失敗: {e}"))?;
        let ibuffer = writer
            .DetachBuffer()
            .map_err(|e| format!("OCR IBuffer 生成失敗: {e}"))?;

        let bitmap = SoftwareBitmap::CreateCopyWithAlphaFromBuffer(
            &ibuffer,
            BitmapPixelFormat::Rgba8,
            image.width as i32,
            image.height as i32,
            BitmapAlphaMode::Premultiplied,
        )
        .map_err(|e| format!("SoftwareBitmap 生成に失敗しました: {e}"))?;

        let async_op = engine
            .RecognizeAsync(&bitmap)
            .map_err(|e| format!("OCR 認識開始に失敗しました: {e}"))?;
        let ocr_result = async_op
            .get()
            .map_err(|e| format!("OCR 認識処理に失敗しました: {e}"))?;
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
            let mut joined_line = String::new();
            let mut word_boxes = Vec::with_capacity(word_count as usize);

            for wi in 0..word_count {
                let Ok(word) = ocr_words.GetAt(wi) else {
                    continue;
                };
                let Ok(w_text_h) = word.Text() else {
                    continue;
                };
                let w_text = w_text_h.to_string_lossy();
                let Ok(rect) = word.BoundingRect() else {
                    continue;
                };
                if !joined_line.is_empty() {
                    joined_line.push(' ');
                }
                let byte_start = joined_line.len();
                joined_line.push_str(&w_text);
                let byte_end = joined_line.len();

                let x = rect.X.max(0.0).floor() as u32;
                let y = rect.Y.max(0.0).floor() as u32;
                let w = rect.Width.max(1.0).ceil() as u32;
                let h = rect.Height.max(1.0).ceil() as u32;
                word_boxes.push(WordBox {
                    byte_start,
                    byte_end,
                    x,
                    y,
                    width: w,
                    height: h,
                });
            }

            let matched = match_line_words_to_suggestions(
                &joined_line,
                &word_boxes,
                dict,
                detector_cfg,
            )?;
            all_suggestions.extend(matched);
        }

        // 重複・同一矩形の整理
        all_suggestions.dedup();
        Ok(all_suggestions)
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
    fn ocr_word_matching_maps_detected_secrets_to_bounding_boxes() {
        let mut dict = EncryptedDictionary::new();
        dict.add_term("極秘プロジェクトX");
        let cfg = DetectorConfig::default();

        let line = "連絡先 alice@example.com 案件 極秘プロジェクトX";
        // 各単語のバイト位置を作成
        let words = vec![
            WordBox {
                byte_start: 0,
                byte_end: "連絡先".len(),
                x: 10,
                y: 10,
                width: 40,
                height: 20,
            },
            WordBox {
                byte_start: "連絡先 ".len(),
                byte_end: "連絡先 alice@example.com".len(),
                x: 60,
                y: 10,
                width: 140,
                height: 20,
            },
            WordBox {
                byte_start: "連絡先 alice@example.com ".len(),
                byte_end: "連絡先 alice@example.com 案件".len(),
                x: 210,
                y: 10,
                width: 35,
                height: 20,
            },
            WordBox {
                byte_start: "連絡先 alice@example.com 案件 ".len(),
                byte_end: line.len(),
                x: 255,
                y: 10,
                width: 120,
                height: 20,
            },
        ];

        let suggestions =
            match_line_words_to_suggestions(line, &words, &dict, &cfg).expect("match words");
        assert_eq!(suggestions.len(), 2);
        assert_eq!(suggestions[0].x, 60);
        assert_eq!(suggestions[1].x, 255);
    }
}
