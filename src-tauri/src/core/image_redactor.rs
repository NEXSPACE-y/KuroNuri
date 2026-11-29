use rand::rngs::{OsRng, StdRng};
use rand::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RedactMethod {
    SolidFill {
        rgba: [u8; 4],
    },
    DestructiveDummyMosaic {
        block_size: u32,
        seed: Option<[u8; 32]>,
    },
}

/// RAM 上のみで扱う生 RGBA8 画像バッファ（Drop 時自動ゼロクリア）
pub struct RawRgbaImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Zeroizing<Vec<u8>>,
}

impl Drop for RawRgbaImage {
    fn drop(&mut self) {
        self.pixels.zeroize();
    }
}

impl RawRgbaImage {
    pub fn from_rgba(width: u32, height: u32, pixels: Vec<u8>) -> Result<Self, String> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| "画像サイズがオーバーフローしました".to_string())?;
        if pixels.len() != expected {
            return Err(format!(
                "生RGBAバッファ長が一致しません: expected={expected}, actual={}",
                pixels.len()
            ));
        }
        Ok(Self {
            width,
            height,
            pixels: Zeroizing::new(pixels),
        })
    }

    pub fn filled(width: u32, height: u32, rgba: [u8; 4]) -> Result<Self, String> {
        let total = (width as usize)
            .checked_mul(height as usize)
            .ok_or_else(|| "画像サイズがオーバーフローしました".to_string())?;
        let mut buf = Vec::with_capacity(total * 4);
        for _ in 0..total {
            buf.extend_from_slice(&rgba);
        }
        Self::from_rgba(width, height, buf)
    }

    /// 矩形範囲を新しい生 RGBA 画像として切り出す（元バッファは変更しない）
    pub fn crop(&self, rect: RedactRect) -> Result<Self, String> {
        let (x0, y0, x1, y1) = clamp_rect(rect, self.width, self.height);
        let cw = x1.saturating_sub(x0);
        let ch = y1.saturating_sub(y0);
        if cw == 0 || ch == 0 {
            return Err("選択範囲の幅または高さが 0 です".to_string());
        }
        let mut out = Vec::with_capacity((cw as usize) * (ch as usize) * 4);
        for y in y0..y1 {
            let row_start = ((y as usize) * (self.width as usize) + (x0 as usize)) * 4;
            let row_end = row_start + (cw as usize) * 4;
            out.extend_from_slice(&self.pixels[row_start..row_end]);
        }
        Self::from_rgba(cw, ch, out)
    }

    /// 不可逆な破壊的マスキング（生ピクセル直接上書きのみ。ブラー・透過オーバーレイ禁止）
    pub fn apply_redactions(
        &mut self,
        rects: &[RedactRect],
        method: RedactMethod,
    ) -> Result<(), String> {
        for &rect in rects {
            let (x0, y0, x1, y1) = clamp_rect(rect, self.width, self.height);
            if x0 >= x1 || y0 >= y1 {
                continue;
            }
            match method {
                RedactMethod::SolidFill { rgba } => {
                    for y in y0..y1 {
                        let row_base = (y as usize) * (self.width as usize);
                        for x in x0..x1 {
                            let idx = (row_base + (x as usize)) * 4;
                            self.pixels[idx..idx + 4].copy_from_slice(&rgba);
                        }
                    }
                }
                RedactMethod::DestructiveDummyMosaic { block_size, seed } => {
                    let bsize = block_size.max(2);
                    let mut seed_bytes = seed.unwrap_or_else(|| {
                        let mut s = [0u8; 32];
                        OsRng.fill_bytes(&mut s);
                        s
                    });
                    let mut rng = StdRng::from_seed(seed_bytes);
                    seed_bytes.zeroize();

                    // Step 1: 対象矩形内の元ピクセルデータを乱数で物理破壊上書き（元輝度・色情報を完全消滅）
                    for y in y0..y1 {
                        let row_base = (y as usize) * (self.width as usize);
                        let row_start = (row_base + (x0 as usize)) * 4;
                        let row_end = (row_base + (x1 as usize)) * 4;
                        rng.fill_bytes(&mut self.pixels[row_start..row_end]);
                    }

                    // Step 2: 元画像を一切参照せず、乱数のみでダミーブロック模様を描画
                    let bx_count = (x1 - x0).div_ceil(bsize);
                    let by_count = (y1 - y0).div_ceil(bsize);
                    for by in 0..by_count {
                        for bx in 0..bx_count {
                            let mut color = [0u8; 4];
                            rng.fill_bytes(&mut color[..3]);
                            color[3] = 255;

                            let py_start = y0 + by * bsize;
                            let py_end = (py_start + bsize).min(y1);
                            let px_start = x0 + bx * bsize;
                            let px_end = (px_start + bsize).min(x1);

                            for py in py_start..py_end {
                                let row_base = (py as usize) * (self.width as usize);
                                for px in px_start..px_end {
                                    let idx = (row_base + (px as usize)) * 4;
                                    self.pixels[idx..idx + 4].copy_from_slice(&color);
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// メタデータ・テキストチャンク・余剰末尾データを一切含まない新規 PNG として再エンコード（Acropalypse対策）
    pub fn encode_clean_png(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, self.width, self.height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            encoder.set_compression(png::Compression::Default);
            let mut writer = encoder
                .write_header()
                .map_err(|e| format!("PNGヘッダ書き込みに失敗しました: {e}"))?;
            writer
                .write_image_data(&self.pixels)
                .map_err(|e| format!("PNGピクセル書き込みに失敗しました: {e}"))?;
        }
        Ok(out)
    }

    /// クリップボード用 CF_DIB（BITMAPINFOHEADER + ボトムアップ BGRA）を生 RGBA のみから生成
    pub fn encode_clean_dib(&self) -> Result<Vec<u8>, String> {
        let header_size = 40usize;
        let pixel_bytes = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| "DIB サイズがオーバーフローしました".to_string())?;
        let mut dib = Vec::with_capacity(header_size + pixel_bytes);

        // BITMAPINFOHEADER (40 bytes)
        dib.extend_from_slice(&(header_size as u32).to_le_bytes()); // biSize
        dib.extend_from_slice(&(self.width as i32).to_le_bytes()); // biWidth
        dib.extend_from_slice(&(self.height as i32).to_le_bytes()); // biHeight (正値 = ボトムアップ)
        dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
        dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
        dib.extend_from_slice(&(pixel_bytes as u32).to_le_bytes()); // biSizeImage
        dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
        dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
        dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
        dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

        for y in (0..self.height).rev() {
            let row_base = (y as usize) * (self.width as usize) * 4;
            for x in 0..self.width {
                let idx = row_base + (x as usize) * 4;
                let r = self.pixels[idx];
                let g = self.pixels[idx + 1];
                let b = self.pixels[idx + 2];
                let a = self.pixels[idx + 3];
                dib.extend_from_slice(&[b, g, r, a]);
            }
        }
        Ok(dib)
    }

    /// 任意のエンコード済み画像バイト列から生 RGBA8 のみを抽出（メタデータ・余剰データ破棄）
    pub fn decode_from_encoded(bytes: &[u8]) -> Result<Self, String> {
        let dyn_img = image::load_from_memory(bytes)
            .map_err(|e| format!("画像デコードに失敗しました: {e}"))?;
        let rgba = dyn_img.to_rgba8();
        let (w, h) = rgba.dimensions();
        Self::from_rgba(w, h, rgba.into_raw())
    }

    /// クリップボードの CF_DIB バイト列から生 RGBA8 を構築
    pub fn decode_from_dib(dib: &[u8]) -> Result<Self, String> {
        if dib.len() < 40 {
            return Err("CF_DIB ヘッダが短すぎます".to_string());
        }
        let header_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
        if header_size < 40 || dib.len() < header_size {
            return Err("CF_DIB ヘッダサイズが不正です".to_string());
        }
        let width_i = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
        let height_i = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
        let bpp = u16::from_le_bytes([dib[14], dib[15]]);
        let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);

        if width_i <= 0 || height_i == 0 {
            return Err("CF_DIB 解像度が不正です".to_string());
        }
        let width = width_i as u32;
        let top_down = height_i < 0;
        let height = height_i.unsigned_abs();

        // 32bit BI_RGB(0) または BI_BITFIELDS(3) の場合と、24bit BI_RGB(0) に対応
        let mut color_table_bytes = 0usize;
        if compression == 3 && header_size == 40 {
            color_table_bytes = 12;
        }
        let data_offset = header_size + color_table_bytes;
        if dib.len() < data_offset {
            return Err("CF_DIB ピクセルオフセットが範囲外です".to_string());
        }
        let pixel_data = &dib[data_offset..];

        let mut rgba = vec![0u8; (width as usize) * (height as usize) * 4];
        match bpp {
            32 if compression == 0 || compression == 3 => {
                let stride = (width as usize) * 4;
                if pixel_data.len() < stride * (height as usize) {
                    return Err("32bit CF_DIB データ長が不足しています".to_string());
                }
                for y in 0..height {
                    let src_y = if top_down { y } else { height - 1 - y };
                    let s_row = (src_y as usize) * stride;
                    let d_row = (y as usize) * stride;
                    for x in 0..width as usize {
                        let s = s_row + x * 4;
                        let d = d_row + x * 4;
                        rgba[d] = pixel_data[s + 2];
                        rgba[d + 1] = pixel_data[s + 1];
                        rgba[d + 2] = pixel_data[s];
                        rgba[d + 3] = 255;
                    }
                }
            }
            24 if compression == 0 => {
                let stride = ((width as usize) * 3).div_ceil(4) * 4;
                if pixel_data.len() < stride * (height as usize) {
                    return Err("24bit CF_DIB データ長が不足しています".to_string());
                }
                for y in 0..height {
                    let src_y = if top_down { y } else { height - 1 - y };
                    let s_row = (src_y as usize) * stride;
                    let d_row = (y as usize) * (width as usize) * 4;
                    for x in 0..width as usize {
                        let s = s_row + x * 3;
                        let d = d_row + x * 4;
                        rgba[d] = pixel_data[s + 2];
                        rgba[d + 1] = pixel_data[s + 1];
                        rgba[d + 2] = pixel_data[s];
                        rgba[d + 3] = 255;
                    }
                }
            }
            _ => {
                // その他の形式は BMP ファイルヘッダを付けて image クレートへフォールバック
                let file_size = 14usize + dib.len();
                let mut bmp = Vec::with_capacity(file_size);
                bmp.extend_from_slice(b"BM");
                bmp.extend_from_slice(&(file_size as u32).to_le_bytes());
                bmp.extend_from_slice(&0u32.to_le_bytes());
                bmp.extend_from_slice(&((14 + data_offset) as u32).to_le_bytes());
                bmp.extend_from_slice(dib);
                return Self::decode_from_encoded(&bmp);
            }
        }
        Self::from_rgba(width, height, rgba)
    }
}

fn clamp_rect(rect: RedactRect, width: u32, height: u32) -> (u32, u32, u32, u32) {
    let x0 = rect.x.min(width);
    let y0 = rect.y.min(height);
    let x1 = rect.x.saturating_add(rect.width).min(width);
    let y1 = rect.y.saturating_add(rect.height).min(height);
    (x0, y0, x1, y1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn make_png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        let mut crc_input = Vec::with_capacity(4 + data.len());
        crc_input.extend_from_slice(chunk_type);
        crc_input.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
        out
    }

    #[test]
    fn t01_solid_redaction_destroys_target_pixels_and_preserves_outside() {
        let mut img = RawRgbaImage::filled(100, 100, [255, 0, 0, 255]).expect("create image");
        let rect = RedactRect {
            x: 10,
            y: 10,
            width: 40,
            height: 40,
        };
        img.apply_redactions(&[rect], RedactMethod::SolidFill { rgba: [0, 0, 0, 255] })
            .expect("apply solid redaction");

        let png_bytes = img.encode_clean_png().expect("encode clean png");
        let decoded = RawRgbaImage::decode_from_encoded(&png_bytes).expect("decode clean png");
        assert_eq!(decoded.width, 100);
        assert_eq!(decoded.height, 100);

        for y in 0..100 {
            for x in 0..100 {
                let idx = ((y * 100 + x) * 4) as usize;
                let px = &decoded.pixels[idx..idx + 4];
                if (10..50).contains(&x) && (10..50).contains(&y) {
                    assert_eq!(px, &[0, 0, 0, 255], "領域内 ({x},{y}) が黒ではありません");
                } else {
                    assert_eq!(px, &[255, 0, 0, 255], "領域外 ({x},{y}) が変化しました");
                }
            }
        }
    }

    #[test]
    fn t02_destructive_dummy_mosaic_is_bitwise_independent_of_source_pixels() {
        let mut red_img = RawRgbaImage::filled(80, 80, [255, 0, 0, 255]).expect("red");
        let mut blue_img = RawRgbaImage::filled(80, 80, [0, 0, 255, 255]).expect("blue");
        let rect = RedactRect {
            x: 12,
            y: 16,
            width: 48,
            height: 40,
        };
        let fixed_seed = [0xA5u8; 32];
        let method = RedactMethod::DestructiveDummyMosaic {
            block_size: 8,
            seed: Some(fixed_seed),
        };

        red_img.apply_redactions(&[rect], method).expect("red mosaic");
        blue_img.apply_redactions(&[rect], method).expect("blue mosaic");

        for y in 16..56 {
            for x in 12..60 {
                let idx = ((y * 80 + x) * 4) as usize;
                assert_eq!(
                    &red_img.pixels[idx..idx + 4],
                    &blue_img.pixels[idx..idx + 4],
                    "座標 ({x},{y}) に元画像依存の差異が残っています"
                );
            }
        }
    }

    #[test]
    fn t03_clean_reencode_strips_exif_text_chunks_and_trailing_bytes() {
        let base = RawRgbaImage::filled(32, 32, [10, 20, 30, 255]).expect("base");
        let base_png = base.encode_clean_png().expect("base png");

        // IEND の直前に tEXt("SECRET_META") とダミー eXIf チャンクを挿入し、IEND 後に余剰バイトを付加
        let iend_marker = [0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82];
        let iend_pos = base_png
            .windows(iend_marker.len())
            .position(|w| w == iend_marker)
            .expect("IEND present");

        let mut dirty_png = Vec::new();
        dirty_png.extend_from_slice(&base_png[..iend_pos]);
        dirty_png.extend_from_slice(&make_png_chunk(b"tEXt", b"Author\0SECRET_META"));
        dirty_png.extend_from_slice(&make_png_chunk(b"eXIf", b"Exif\0\0MM\0*\0SECRET_META_EXIF"));
        dirty_png.extend_from_slice(&iend_marker);
        dirty_png.extend_from_slice(b"ACROPALYPSE_TRAILING_SECRET");

        let mut decoded = RawRgbaImage::decode_from_encoded(&dirty_png).expect("decode dirty");
        decoded
            .apply_redactions(
                &[RedactRect {
                    x: 0,
                    y: 0,
                    width: 10,
                    height: 10,
                }],
                RedactMethod::SolidFill { rgba: [0, 0, 0, 255] },
            )
            .expect("redact");
        let clean_png = decoded.encode_clean_png().expect("reencode");

        assert!(
            !clean_png.windows(b"SECRET_META".len()).any(|w| w == b"SECRET_META"),
            "出力PNG内に SECRET_META が残存しています"
        );
        assert!(
            !clean_png
                .windows(b"ACROPALYPSE_TRAILING_SECRET".len())
                .any(|w| w == b"ACROPALYPSE_TRAILING_SECRET"),
            "出力PNG内に余剰末尾データが残存しています"
        );
        for forbidden_chunk in [b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"iCCP"] {
            assert!(
                !clean_png.windows(4).any(|w| w == forbidden_chunk),
                "不要チャンク {:?} が残存しています",
                std::str::from_utf8(forbidden_chunk)
            );
        }
        assert!(
            clean_png.ends_with(&iend_marker),
            "出力PNGが IEND 直後で終端していません"
        );
    }
}
