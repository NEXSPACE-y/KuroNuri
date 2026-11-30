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

pub const MAX_IMAGE_DIM: u32 = 16_384;
pub const MAX_IMAGE_PIXELS: usize = (MAX_IMAGE_DIM as usize) * (MAX_IMAGE_DIM as usize);
pub const MAX_DECODE_PIXELS: usize = 67_108_864;

impl RawRgbaImage {
    pub fn from_rgba(width: u32, height: u32, pixels: Vec<u8>) -> Result<Self, String> {
        Self::from_rgba_zeroizing(width, height, Zeroizing::new(pixels))
    }

    pub(crate) fn from_rgba_zeroizing(
        width: u32,
        height: u32,
        pixels: Zeroizing<Vec<u8>>,
    ) -> Result<Self, String> {
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(format!(
                "画像解像度が許容範囲外です: {width}x{height} (上限 {MAX_IMAGE_DIM})"
            ));
        }
        let pixel_count = (width as usize)
            .checked_mul(height as usize)
            .filter(|&n| n <= MAX_IMAGE_PIXELS)
            .ok_or_else(|| "画像総ピクセル数が上限を超過しました".to_string())?;
        let expected = pixel_count
            .checked_mul(4)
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
            pixels,
        })
    }

    pub fn filled(width: u32, height: u32, rgba: [u8; 4]) -> Result<Self, String> {
        if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(format!(
                "画像解像度が許容範囲外です: {width}x{height} (上限 {MAX_IMAGE_DIM})"
            ));
        }
        let total = (width as usize)
            .checked_mul(height as usize)
            .filter(|&n| n <= MAX_IMAGE_PIXELS)
            .ok_or_else(|| "画像総ピクセル数が上限を超過しました".to_string())?;
        let byte_len = total
            .checked_mul(4)
            .ok_or_else(|| "画像サイズがオーバーフローしました".to_string())?;
        let mut buf = Zeroizing::new(Vec::with_capacity(byte_len));
        for _ in 0..total {
            buf.extend_from_slice(&rgba);
        }
        Self::from_rgba_zeroizing(width, height, buf)
    }

    /// 矩形範囲を新しい生 RGBA 画像として切り出す（元バッファは変更しない）
    pub fn crop(&self, rect: RedactRect) -> Result<Self, String> {
        let (x0, y0, x1, y1) = clamp_rect(rect, self.width, self.height);
        let cw = x1.saturating_sub(x0);
        let ch = y1.saturating_sub(y0);
        if cw == 0 || ch == 0 {
            return Err("選択範囲の幅または高さが 0 です".to_string());
        }
        let mut out = Zeroizing::new(Vec::with_capacity((cw as usize) * (ch as usize) * 4));
        for y in y0..y1 {
            let row_start = ((y as usize) * (self.width as usize) + (x0 as usize)) * 4;
            let row_end = row_start + (cw as usize) * 4;
            out.extend_from_slice(&self.pixels[row_start..row_end]);
        }
        Self::from_rgba_zeroizing(cw, ch, out)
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
                    let bsize = block_size.clamp(2, MAX_IMAGE_DIM);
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

                            let py_start = y0.saturating_add(by.saturating_mul(bsize)).min(y1);
                            let py_end = py_start.saturating_add(bsize).min(y1);
                            let px_start = x0.saturating_add(bx.saturating_mul(bsize)).min(x1);
                            let px_end = px_start.saturating_add(bsize).min(x1);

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
        let est_cap = (self.pixels.len() / 2).max(4096);
        let mut out = ZeroizingPngBuf::with_capacity(est_cap);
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
        Ok(std::mem::take(&mut *out.0))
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
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(MAX_IMAGE_DIM);
        limits.max_image_height = Some(MAX_IMAGE_DIM);
        limits.max_alloc = Some(
            (MAX_DECODE_PIXELS as u64)
                .saturating_mul(4)
                .saturating_add(16 * 1024 * 1024),
        );

        let mut probe = image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .map_err(|e| format!("画像フォーマット判定に失敗しました: {e}"))?;
        probe.limits(limits.clone());
        let (probe_w, probe_h) = probe
            .into_dimensions()
            .map_err(|e| format!("画像デコード寸法の解析に失敗しました: {e}"))?;
        let probe_pixels = (probe_w as usize)
            .checked_mul(probe_h as usize)
            .ok_or_else(|| "画像総画素数の計算がオーバーフローしました".to_string())?;
        if probe_w == 0 || probe_h == 0 || probe_pixels > MAX_DECODE_PIXELS {
            return Err(format!(
                "画像総画素数がデコード上限 ({MAX_DECODE_PIXELS} pixels) を超えています: {probe_w}x{probe_h}"
            ));
        }

        let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .map_err(|e| format!("画像フォーマット判定に失敗しました: {e}"))?;
        reader.limits(limits);

        let mut dyn_img = reader
            .decode()
            .map_err(|e| format!("画像デコードに失敗しました: {e}"))?;
        let rgba = match dyn_img {
            image::DynamicImage::ImageRgba8(img) => img,
            _ => {
                let converted = dyn_img.to_rgba8();
                zeroize_dynamic_image(&mut dyn_img);
                converted
            }
        };
        let (w, h) = rgba.dimensions();
        Self::from_rgba(w, h, rgba.into_raw())
    }

    /// クリップボードの CF_DIB バイト列から生 RGBA8 を構築
    pub fn decode_from_dib(dib: &[u8]) -> Result<Self, String> {
        if dib.len() < 40 {
            return Err("CF_DIB ヘッダが短すぎます".to_string());
        }
        let header_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
        if !matches!(header_size, 40 | 52 | 56 | 108 | 124) || dib.len() < header_size {
            return Err("CF_DIB ヘッダサイズが不正です".to_string());
        }
        let width_i = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
        let height_i = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
        let bpp = u16::from_le_bytes([dib[14], dib[15]]);
        let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);
        let bi_clr_used = u32::from_le_bytes([dib[32], dib[33], dib[34], dib[35]]) as usize;

        if width_i <= 0 || height_i == 0 {
            return Err("CF_DIB 解像度が不正です".to_string());
        }
        let width = width_i as u32;
        let top_down = height_i < 0;
        let height = height_i.unsigned_abs();
        if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
            return Err(format!(
                "CF_DIB 解像度が上限({MAX_IMAGE_DIM})を超過しています: {width}x{height}"
            ));
        }

        let palette_entries = if bpp == 0 {
            0
        } else if bpp <= 8 {
            if bi_clr_used > 0 {
                bi_clr_used.min(1usize << bpp)
            } else {
                1usize << bpp
            }
        } else if bi_clr_used > 0 {
            bi_clr_used.min(65_536)
        } else {
            0
        };
        let mask_bytes = if header_size == 40 {
            match compression {
                3 => 12usize,
                6 => 16usize,
                _ => 0usize,
            }
        } else {
            0usize
        };
        let color_table_bytes = palette_entries
            .checked_mul(4)
            .and_then(|p| p.checked_add(mask_bytes))
            .ok_or_else(|| "CF_DIB カラーテーブルサイズがオーバーフローしました".to_string())?;
        let data_offset = header_size
            .checked_add(color_table_bytes)
            .ok_or_else(|| "CF_DIB オフセットがオーバーフローしました".to_string())?;
        if dib.len() < data_offset {
            return Err("CF_DIB ピクセルオフセットが範囲外です".to_string());
        }
        let pixel_data = &dib[data_offset..];

        let total_pixels = (width as usize)
            .checked_mul(height as usize)
            .filter(|&n| n <= MAX_DECODE_PIXELS)
            .ok_or_else(|| {
                format!("CF_DIB ピクセル数がデコード上限 ({MAX_DECODE_PIXELS} pixels) を超過しました")
            })?;
        let rgba_bytes = total_pixels
            .checked_mul(4)
            .ok_or_else(|| "CF_DIB RGBA サイズがオーバーフローしました".to_string())?;

        match bpp {
            32 if compression == 0 || compression == 3 || compression == 6 => {
                let stride = (width as usize)
                    .checked_mul(4)
                    .ok_or_else(|| "CF_DIB stride オーバーフロー".to_string())?;
                let required = stride
                    .checked_mul(height as usize)
                    .ok_or_else(|| "32bit CF_DIB サイズがオーバーフローしました".to_string())?;
                if pixel_data.len() < required {
                    return Err("32bit CF_DIB データ長が不足しています".to_string());
                }
                let bitfields = if (compression == 3 || compression == 6) && dib.len() >= 52 {
                    let r_mask = u32::from_le_bytes([dib[40], dib[41], dib[42], dib[43]]);
                    let g_mask = u32::from_le_bytes([dib[44], dib[45], dib[46], dib[47]]);
                    let b_mask = u32::from_le_bytes([dib[48], dib[49], dib[50], dib[51]]);
                    let a_mask = if ((header_size == 40 && compression == 6) || header_size >= 56)
                        && dib.len() >= 56
                    {
                        u32::from_le_bytes([dib[52], dib[53], dib[54], dib[55]])
                    } else {
                        0
                    };
                    if a_mask != 0 && !is_contiguous_mask(a_mask) {
                        return Err("CF_DIB のアルファマスクが非連続または不正です".to_string());
                    }
                    if r_mask != 0 || g_mask != 0 || b_mask != 0 {
                        if !is_contiguous_mask(r_mask)
                            || !is_contiguous_mask(g_mask)
                            || !is_contiguous_mask(b_mask)
                        {
                            return Err("CF_DIB BI_BITFIELDS のカラーマスクが非連続または不正です".to_string());
                        }
                        Some((r_mask, g_mask, b_mask, a_mask))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut rgba = Zeroizing::new(vec![0u8; rgba_bytes]);
                for y in 0..height {
                    let src_y = if top_down { y } else { height - 1 - y };
                    let s_row = (src_y as usize) * stride;
                    let d_row = (y as usize) * stride;
                    for x in 0..width as usize {
                        let s = s_row + x * 4;
                        let d = d_row + x * 4;
                        if let Some((rm, gm, bm, am)) = bitfields {
                            let px = u32::from_le_bytes([
                                pixel_data[s],
                                pixel_data[s + 1],
                                pixel_data[s + 2],
                                pixel_data[s + 3],
                            ]);
                            rgba[d] = extract_masked_channel(px, rm);
                            rgba[d + 1] = extract_masked_channel(px, gm);
                            rgba[d + 2] = extract_masked_channel(px, bm);
                            rgba[d + 3] = if am != 0 {
                                extract_masked_channel(px, am)
                            } else {
                                255
                            };
                        } else {
                            rgba[d] = pixel_data[s + 2];
                            rgba[d + 1] = pixel_data[s + 1];
                            rgba[d + 2] = pixel_data[s];
                            rgba[d + 3] = 255;
                        }
                    }
                }
                Self::from_rgba_zeroizing(width, height, rgba)
            }
            24 if compression == 0 => {
                let row_raw = (width as usize)
                    .checked_mul(3)
                    .ok_or_else(|| "24bit CF_DIB 行幅がオーバーフローしました".to_string())?;
                let stride = row_raw
                    .checked_add(3)
                    .map(|v| (v / 4) * 4)
                    .ok_or_else(|| "24bit CF_DIB stride がオーバーフローしました".to_string())?;
                let required = stride
                    .checked_mul(height as usize)
                    .ok_or_else(|| "24bit CF_DIB サイズがオーバーフローしました".to_string())?;
                if pixel_data.len() < required {
                    return Err("24bit CF_DIB データ長が不足しています".to_string());
                }
                let mut rgba = Zeroizing::new(vec![0u8; rgba_bytes]);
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
                Self::from_rgba_zeroizing(width, height, rgba)
            }
            _ => {
                // その他の形式は BMP ファイルヘッダを付けて image クレートへフォールバック（サイズ・パレット検証付き）
                let file_size = 14usize
                    .checked_add(dib.len())
                    .ok_or_else(|| "CF_DIB BMP 変換サイズがオーバーフローしました".to_string())?;
                let file_size_u32 = u32::try_from(file_size)
                    .map_err(|_| "CF_DIB サイズが 4GB 上限を超過しています".to_string())?;
                let bf_off_bits = 14usize
                    .checked_add(data_offset)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| "CF_DIB オフセットが u32 範囲外です".to_string())?;
                let mut bmp = Zeroizing::new(Vec::with_capacity(file_size));
                bmp.extend_from_slice(b"BM");
                bmp.extend_from_slice(&file_size_u32.to_le_bytes());
                bmp.extend_from_slice(&0u32.to_le_bytes());
                bmp.extend_from_slice(&bf_off_bits.to_le_bytes());
                bmp.extend_from_slice(dib);
                Self::decode_from_encoded(&bmp)
            }
        }
    }
}

struct ZeroizingPngBuf(Zeroizing<Vec<u8>>);

impl ZeroizingPngBuf {
    fn with_capacity(cap: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(cap)))
    }
}

impl std::io::Write for ZeroizingPngBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let needed = self
            .0
            .len()
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "PNG buffer size overflow"))?;
        if needed > self.0.capacity() {
            let new_cap = needed.max(self.0.capacity().saturating_mul(2));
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

fn zeroize_dynamic_image(img: &mut image::DynamicImage) {
    match img {
        image::DynamicImage::ImageLuma8(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageLumaA8(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageRgb8(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageRgba8(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageLuma16(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageLumaA16(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageRgb16(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageRgba16(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageRgb32F(b) => b.as_flat_samples_mut().samples.zeroize(),
        image::DynamicImage::ImageRgba32F(b) => b.as_flat_samples_mut().samples.zeroize(),
        _ => {}
    }
}

fn is_contiguous_mask(mask: u32) -> bool {
    if mask == 0 {
        return false;
    }
    let shifted = mask >> mask.trailing_zeros();
    (shifted & shifted.wrapping_add(1)) == 0
}

fn extract_masked_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let bits = (mask >> shift).count_ones();
    let raw = (pixel & mask) >> shift;
    if bits >= 8 {
        ((raw >> (bits - 8)) & 0xFF) as u8
    } else if bits > 0 {
        let max_val = ((1u64 << bits) - 1).max(1);
        (((raw as u64) * 255) / max_val).min(255) as u8
    } else {
        0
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

    #[test]
    fn dib_rejects_oversized_dimensions_and_decodes_bi_bitfields_masks() {
        // #5: 上限超過解像度をオーバーフロー/枯渇なしで拒否すること
        let mut oversized_dib = vec![0u8; 40];
        oversized_dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        oversized_dib[4..8].copy_from_slice(&100_000i32.to_le_bytes());
        oversized_dib[8..12].copy_from_slice(&100_000i32.to_le_bytes());
        oversized_dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        oversized_dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        assert!(RawRgbaImage::decode_from_dib(&oversized_dib).is_err());

        // #15: 32bit BI_BITFIELDS (RGBA マスク順) で赤・青が反転しないこと
        let mut bf_dib = vec![0u8; 40 + 12 + 4];
        bf_dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        bf_dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        bf_dib[8..12].copy_from_slice(&(-1i32).to_le_bytes()); // top-down 1x1
        bf_dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        bf_dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        bf_dib[16..20].copy_from_slice(&3u32.to_le_bytes()); // BI_BITFIELDS
        // R=0x000000FF, G=0x0000FF00, B=0x00FF0000
        bf_dib[40..44].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        bf_dib[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        bf_dib[48..52].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        // ピクセル値: R=210, G=40, B=15, X=255
        bf_dib[52..56].copy_from_slice(&[210, 40, 15, 255]);

        let decoded = RawRgbaImage::decode_from_dib(&bf_dib).expect("decode BI_BITFIELDS");
        assert_eq!(&*decoded.pixels, &[210, 40, 15, 255]);

        // R10: 非連続 BI_BITFIELDS マスク拒否
        let mut bad_bf = bf_dib.clone();
        bad_bf[40..44].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        assert!(RawRgbaImage::decode_from_dib(&bad_bf).is_err());
    }

    #[test]
    fn r10_mosaic_overflow_and_filled_bounds_are_safe() {
        assert!(RawRgbaImage::filled(100_000, 100_000, [0, 0, 0, 255]).is_err());

        let mut img = RawRgbaImage::filled(40, 40, [255, 0, 0, 255]).expect("filled");
        img.apply_redactions(
            &[RedactRect {
                x: 5,
                y: 5,
                width: 20,
                height: 20,
            }],
            RedactMethod::DestructiveDummyMosaic {
                block_size: u32::MAX,
                seed: Some([7u8; 32]),
            },
        )
        .expect("saturating mosaic block_size");
        // 内部領域ピクセルが元赤から変化していること
        let center_idx = (15 * 40 + 15) * 4;
        assert_ne!(&img.pixels[center_idx..center_idx + 4], &[255, 0, 0, 255]);
    }

    #[test]
    fn r14_decode_from_encoded_rejects_oversized_png_dimensions_before_alloc() {
        fn crc32_ieee(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in data {
                crc ^= b as u32;
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            !crc
        }

        // ヘッダ上で 20000x20000 (MAX_IMAGE_DIM 超過) を宣言する最小 PNG バイト列
        let mut png = Vec::new();
        png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut ihdr = Vec::with_capacity(17);
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&20_000u32.to_be_bytes());
        ihdr.extend_from_slice(&20_000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8bit RGBA
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(&ihdr);
        png.extend_from_slice(&crc32_ieee(&ihdr).to_be_bytes());
        let iend = b"IEND";
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(iend);
        png.extend_from_slice(&crc32_ieee(iend).to_be_bytes());

        let err = RawRgbaImage::decode_from_encoded(&png)
            .err()
            .expect("oversized PNG header dimensions must be rejected");
        assert!(err.contains("デコード") || err.contains("判定"), "err={err}");
    }

    #[test]
    fn r16_09_decode_from_encoded_rejects_16384x16384_rgb8_png_before_alloc() {
        fn crc32_ieee(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &b in data {
                crc ^= b as u32;
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            !crc
        }

        let mut png = Vec::new();
        png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut ihdr = Vec::with_capacity(17);
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&16_384u32.to_be_bytes());
        ihdr.extend_from_slice(&16_384u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8bit RGB8
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(&ihdr);
        png.extend_from_slice(&crc32_ieee(&ihdr).to_be_bytes());
        let idat_payload = [0x78u8, 0x9C, 0x03, 0x00];
        let mut idat = Vec::with_capacity(4 + idat_payload.len());
        idat.extend_from_slice(b"IDAT");
        idat.extend_from_slice(&idat_payload);
        png.extend_from_slice(&(idat_payload.len() as u32).to_be_bytes());
        png.extend_from_slice(&idat);
        png.extend_from_slice(&crc32_ieee(&idat).to_be_bytes());
        let iend = b"IEND";
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(iend);
        png.extend_from_slice(&crc32_ieee(iend).to_be_bytes());

        let err = RawRgbaImage::decode_from_encoded(&png)
            .err()
            .expect("16384x16384 RGB8 PNG must be rejected before decode");
        assert!(err.contains("デコード上限"), "err={err}");
    }

    #[test]
    fn r16_21_decode_from_dib_handles_bi_alphabitfields() {
        // 32bit BI_ALPHABITFIELDS (compression=6, header_size=40): 16バイトのRGBAカラーマスク後がピクセル開始位置
        let mut dib = vec![0u8; 40 + 16 + 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes()); // top-down 1x1
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&6u32.to_le_bytes()); // BI_ALPHABITFIELDS
        // R=0x000000FF, G=0x0000FF00, B=0x00FF0000, A=0xFF000000
        dib[40..44].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        dib[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        dib[48..52].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        dib[52..56].copy_from_slice(&0xFF00_0000u32.to_le_bytes());
        // 期待ピクセル値: R=210, G=40, B=15, A=255
        dib[56..60].copy_from_slice(&[210, 40, 15, 255]);

        let decoded =
            RawRgbaImage::decode_from_dib(&dib).expect("decode 32bit BI_ALPHABITFIELDS");
        assert_eq!(&*decoded.pixels, &[210, 40, 15, 255]);
    }

    #[test]
    fn r24_aud_image_redactor_fixes_dib_pixel_limit_alpha_and_invalid_header() {
        // AUD-29: 16384x16384 DIB が MAX_DECODE_PIXELS で拒否されること
        let mut huge_dib = vec![0u8; 40];
        huge_dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        huge_dib[4..8].copy_from_slice(&16_384i32.to_le_bytes());
        huge_dib[8..12].copy_from_slice(&16_384i32.to_le_bytes());
        huge_dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        huge_dib[14..16].copy_from_slice(&16u16.to_le_bytes());
        assert!(RawRgbaImage::decode_from_dib(&huge_dib).is_err());

        // AUD-30: BI_ALPHABITFIELDS の実アルファ保持および非連続アルファマスク拒否
        let mut dib = vec![0u8; 40 + 16 + 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&6u32.to_le_bytes());
        dib[40..44].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        dib[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        dib[48..52].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        dib[52..56].copy_from_slice(&0xFF00_0000u32.to_le_bytes());
        dib[56..60].copy_from_slice(&[210, 40, 15, 0]);
        let decoded = RawRgbaImage::decode_from_dib(&dib).expect("transparent alpha preserved");
        assert_eq!(&*decoded.pixels, &[210, 40, 15, 0]);

        dib[52..56].copy_from_slice(&0x8000_0001u32.to_le_bytes());
        assert!(RawRgbaImage::decode_from_dib(&dib).is_err());

        // AUD-64: 不正ヘッダサイズ 44 の拒否
        let mut bad_hdr = vec![0u8; 64];
        bad_hdr[0..4].copy_from_slice(&44u32.to_le_bytes());
        bad_hdr[4..8].copy_from_slice(&1i32.to_le_bytes());
        bad_hdr[8..12].copy_from_slice(&1i32.to_le_bytes());
        bad_hdr[12..14].copy_from_slice(&1u16.to_le_bytes());
        bad_hdr[14..16].copy_from_slice(&32u16.to_le_bytes());
        assert!(RawRgbaImage::decode_from_dib(&bad_hdr).is_err());
    }

    #[test]
    fn r29_aud2_bitmapv2infoheader_52b_does_not_read_pixel_as_alpha_mask() {
        // [A-M13]: BITMAPV2INFOHEADER (52B, compression=6) で先頭ピクセル(offset 52..56)を a_mask と誤読しないこと
        let mut dib = vec![0u8; 52 + 4];
        dib[0..4].copy_from_slice(&52u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[16..20].copy_from_slice(&6u32.to_le_bytes());
        dib[40..44].copy_from_slice(&0x0000_00FFu32.to_le_bytes());
        dib[44..48].copy_from_slice(&0x0000_FF00u32.to_le_bytes());
        dib[48..52].copy_from_slice(&0x00FF_0000u32.to_le_bytes());
        // 非連続ビットに見えるピクセルデータ（RGBA: R=0x78, G=0x56, B=0x34, A=0x12）
        dib[52..56].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        let decoded = RawRgbaImage::decode_from_dib(&dib).expect("52-byte BITMAPV2INFOHEADER decode");
        assert_eq!(&*decoded.pixels, &[0x78, 0x56, 0x34, 255]);
    }
}
