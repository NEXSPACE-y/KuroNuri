use crate::core::image_redactor::{MAX_IMAGE_DIM, RawRgbaImage};
use zeroize::Zeroizing;

#[cfg(windows)]
use windows::core::Interface;
#[cfg(windows)]
use windows::Win32::{
    Foundation::HWND,
    Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0},
    Graphics::Direct3D11::{
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
        D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
        D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext,
        ID3D11Texture2D,
    },
    Graphics::Dxgi::Common::{
        DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_B8G8R8A8_UNORM_SRGB, DXGI_MODE_ROTATION,
        DXGI_MODE_ROTATION_IDENTITY, DXGI_MODE_ROTATION_ROTATE90, DXGI_MODE_ROTATION_ROTATE180,
        DXGI_MODE_ROTATION_ROTATE270,
    },
    Graphics::Dxgi::{
        CreateDXGIFactory1, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_DESC,
        DXGI_OUTDUPL_FRAME_INFO, IDXGIFactory1, IDXGIOutput1, IDXGIResource,
    },
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleBitmap,
        CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits,
        ReleaseDC, SRCCOPY, SelectObject,
    },
    UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext},
    UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualScreenRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureBackend {
    DxgiDesktopDuplication,
    GdiFallback,
}

pub struct CapturedScreen {
    pub bounds: VirtualScreenRect,
    pub image: RawRgbaImage,
    pub backend: CaptureBackend,
}

/// 回転モニターのテクスチャ座標をデスクトップ論理座標系へ変換する（rotation: 1=0°, 2=90°, 3=180°, 4=270°）
pub fn map_rotated_pixel(
    tx: u32,
    ty: u32,
    tex_w: u32,
    tex_h: u32,
    rotation_code: u32,
) -> (u32, u32) {
    match rotation_code {
        2 => (tex_h.saturating_sub(1).saturating_sub(ty), tx), // 90 deg
        3 => (
            tex_w.saturating_sub(1).saturating_sub(tx),
            tex_h.saturating_sub(1).saturating_sub(ty),
        ), // 180 deg
        4 => (ty, tex_w.saturating_sub(1).saturating_sub(tx)), // 270 deg
        _ => (tx, ty),
    }
}

/// テクスチャ寸法と出力論理寸法を比較し、WDDM 2.x 等で OS が既に回転済みの場合は二重回転を抑制する
pub fn effective_rotation_code(
    output_rot_code: u32,
    tex_w: u32,
    tex_h: u32,
    desktop_w: u32,
    desktop_h: u32,
) -> u32 {
    if matches!(output_rot_code, 2 | 4)
        && desktop_w != desktop_h
        && tex_w == desktop_w
        && tex_h == desktop_h
    {
        1
    } else {
        output_rot_code
    }
}

/// DXGI OutputDuplication の `Rotation` を加味し、180° を含む OS 回転済みフレームの二重回転を防止する
pub fn effective_rotation_code_with_dupl(
    output_rot_code: u32,
    dupl_rot_code: u32,
    tex_w: u32,
    tex_h: u32,
    desktop_w: u32,
    desktop_h: u32,
) -> u32 {
    let candidate_rot = if matches!(dupl_rot_code, 2..=4) {
        dupl_rot_code
    } else {
        output_rot_code
    };
    if matches!(candidate_rot, 2 | 4) && desktop_w != desktop_h {
        if tex_w == desktop_w && tex_h == desktop_h {
            return 1;
        }
        if tex_w == desktop_h && tex_h == desktop_w {
            return candidate_rot;
        }
    }
    if dupl_rot_code == 1 {
        return 1;
    }
    if matches!(dupl_rot_code, 2..=4) {
        return dupl_rot_code;
    }
    if dupl_rot_code == 0 && output_rot_code == 3 {
        return 1;
    }
    effective_rotation_code(output_rot_code, tex_w, tex_h, desktop_w, desktop_h)
}

/// Per-Monitor V2 高 DPI スケーリングを有効化する
pub fn enable_high_dpi_awareness() {
    #[cfg(windows)]
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
}

/// マルチモニター仮想デスクトップ全体の生 RGBA を RAM 上へ直接取得（クリップボード・ディスク非経由）
pub fn capture_virtual_desktop() -> Result<CapturedScreen, String> {
    enable_high_dpi_awareness();

    #[cfg(windows)]
    {
        let bounds = unsafe {
            let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if w <= 0 || h <= 0 {
                return Err("仮想スクリーン解像度の取得に失敗しました".to_string());
            }
            VirtualScreenRect {
                x,
                y,
                width: w as u32,
                height: h as u32,
            }
        };

        // 1. DXGI Desktop Duplication（全アダプタ・全出力走査）を優先試行
        let dxgi_err = match capture_via_dxgi(bounds) {
            Ok(image) => {
                return Ok(CapturedScreen {
                    bounds,
                    image,
                    backend: CaptureBackend::DxgiDesktopDuplication,
                });
            }
            Err(e) => e,
        };

        // 2. フォールバック：GDI 仮想デスクトップ直接キャプチャ
        let image = capture_via_gdi(bounds)
            .map_err(|gdi_err| format!("画面キャプチャ失敗 [DXGI: {dxgi_err}] [GDI: {gdi_err}]"))?;
        Ok(CapturedScreen {
            bounds,
            image,
            backend: CaptureBackend::GdiFallback,
        })
    }

    #[cfg(not(windows))]
    {
        Err("画面キャプチャは Windows 環境でのみ利用可能です".to_string())
    }
}

#[cfg(windows)]
fn rotation_to_code(rot: DXGI_MODE_ROTATION) -> u32 {
    if rot == DXGI_MODE_ROTATION_IDENTITY {
        1
    } else if rot == DXGI_MODE_ROTATION_ROTATE90 {
        2
    } else if rot == DXGI_MODE_ROTATION_ROTATE180 {
        3
    } else if rot == DXGI_MODE_ROTATION_ROTATE270 {
        4
    } else {
        0
    }
}

#[cfg(windows)]
fn capture_via_dxgi(bounds: VirtualScreenRect) -> Result<RawRgbaImage, String> {
    if bounds.width > MAX_IMAGE_DIM || bounds.height > MAX_IMAGE_DIM {
        return Err(format!(
            "画面解像度が上限({MAX_IMAGE_DIM})を超過しています: {}x{}",
            bounds.width, bounds.height
        ));
    }
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()
            .map_err(|e| format!("CreateDXGIFactory1 失敗: {e}"))?;

        let total_bytes = (bounds.width as usize)
            .checked_mul(bounds.height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| "画面サイズがオーバーフローしました".to_string())?;
        let mut canvas = Zeroizing::new(vec![0u8; total_bytes]);
        let mut expected_outputs = 0usize;
        let mut captured_outputs = 0usize;
        let mut dxgi_errors: Vec<String> = Vec::new();

        let mut adapter_idx = 0u32;
        while let Ok(adapter) = factory.EnumAdapters1(adapter_idx) {
            let current_adapter = adapter_idx;
            adapter_idx += 1;

            // デスクトップに接続された出力を持たないヘッドレス/基本アダプタはデバイス生成前にスキップする
            let mut has_attached_output = false;
            let mut pre_idx = 0u32;
            while let Ok(out) = adapter.EnumOutputs(pre_idx) {
                pre_idx += 1;
                if let Ok(d) = out.GetDesc() {
                    if d.AttachedToDesktop.as_bool() {
                        has_attached_output = true;
                        break;
                    }
                }
            }
            if !has_attached_output {
                continue;
            }

            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            if let Err(e) = D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            ) {
                dxgi_errors.push(format!("adapter#{current_adapter} D3D11CreateDevice 失敗: {e}"));
                continue;
            }
            let (Some(device), Some(context)) = (device, context) else {
                dxgi_errors.push(format!(
                    "adapter#{current_adapter} D3D11 デバイスまたはコンテキストが空です"
                ));
                continue;
            };

            let mut output_idx = 0u32;
            while let Ok(output) = adapter.EnumOutputs(output_idx) {
                let current_output = output_idx;
                output_idx += 1;
                let desc = match output.GetDesc() {
                    Ok(d) => d,
                    Err(e) => {
                        dxgi_errors.push(format!(
                            "adapter#{current_adapter}/output#{current_output} GetDesc 失敗: {e}"
                        ));
                        continue;
                    }
                };
                if !desc.AttachedToDesktop.as_bool() {
                    continue;
                }
                expected_outputs += 1;
                let output1 = match output.cast::<IDXGIOutput1>() {
                    Ok(o) => o,
                    Err(e) => {
                        dxgi_errors.push(format!(
                            "adapter#{current_adapter}/output#{current_output} IDXGIOutput1 キャスト失敗: {e}"
                        ));
                        continue;
                    }
                };
                let dupl = match output1.DuplicateOutput(&device) {
                    Ok(d) => d,
                    Err(e) => {
                        dxgi_errors.push(format!(
                            "adapter#{current_adapter}/output#{current_output} DuplicateOutput 失敗: {e}"
                        ));
                        continue;
                    }
                };

                let mut acquired_resource: Option<IDXGIResource> = None;
                let mut frame_err: Option<String> = None;
                for _ in 0..5 {
                    let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
                    let mut resource: Option<IDXGIResource> = None;
                    match dupl.AcquireNextFrame(100, &mut frame_info, &mut resource) {
                        Ok(()) => {
                            // LastPresentTime == 0 かつ AccumulatedFrames == 0 の空黒フレームは受け入れず再試行する
                            if resource.is_some()
                                && (frame_info.LastPresentTime > 0
                                    || frame_info.AccumulatedFrames > 0)
                            {
                                acquired_resource = resource;
                                break;
                            }
                            drop(resource);
                            let _ = dupl.ReleaseFrame();
                            std::thread::sleep(std::time::Duration::from_millis(25));
                        }
                        Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                            continue;
                        }
                        Err(e) => {
                            frame_err = Some(format!(
                                "adapter#{current_adapter}/output#{current_output} AcquireNextFrame 失敗: {e}"
                            ));
                            break;
                        }
                    }
                }
                let Some(res) = acquired_resource else {
                    dxgi_errors.push(frame_err.unwrap_or_else(|| {
                        format!(
                            "adapter#{current_adapter}/output#{current_output} フレーム未取得(タイムアウト/空フレーム)"
                        )
                    }));
                    continue;
                };

                let dupl_desc: DXGI_OUTDUPL_DESC = dupl.GetDesc();
                let dupl_rot_code = rotation_to_code(dupl_desc.Rotation);
                let rot_code = rotation_to_code(desc.Rotation);
                let desktop_w = desc
                    .DesktopCoordinates
                    .right
                    .saturating_sub(desc.DesktopCoordinates.left)
                    .unsigned_abs();
                let desktop_h = desc
                    .DesktopCoordinates
                    .bottom
                    .saturating_sub(desc.DesktopCoordinates.top)
                    .unsigned_abs();
                let copy_res = {
                    let res_inner = res;
                    (|| -> Result<(), String> {
                        let tex: ID3D11Texture2D = res_inner
                            .cast()
                            .map_err(|e| format!("Texture2D キャスト失敗: {e}"))?;
                        let mut tdesc = D3D11_TEXTURE2D_DESC::default();
                        tex.GetDesc(&mut tdesc);
                        if tdesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
                            && tdesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM_SRGB
                        {
                            return Err(format!(
                                "未対応のDXGIピクセル形式(HDR等)です: {:?}",
                                tdesc.Format
                            ));
                        }
                        tdesc.Usage = D3D11_USAGE_STAGING;
                        tdesc.BindFlags = 0;
                        tdesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                        tdesc.MiscFlags = 0;

                        let mut staging: Option<ID3D11Texture2D> = None;
                        device
                            .CreateTexture2D(&tdesc, None, Some(&mut staging))
                            .map_err(|e| format!("Staging Texture 作成失敗: {e}"))?;
                        let staging =
                            staging.ok_or_else(|| "Staging Texture が空です".to_string())?;
                        context.CopyResource(&staging, &tex);

                        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                        context
                            .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                            .map_err(|e| format!("Staging Map 失敗: {e}"))?;

                        let mon_x = desc.DesktopCoordinates.left;
                        let mon_y = desc.DesktopCoordinates.top;
                        let tex_w = tdesc.Width;
                        let tex_h = tdesc.Height;
                        let effective_rot = effective_rotation_code_with_dupl(
                            rot_code,
                            dupl_rot_code,
                            tex_w,
                            tex_h,
                            desktop_w,
                            desktop_h,
                        );
                        let min_row_bytes = (tex_w as usize).checked_mul(4);
                        let map_res = if mapped.pData.is_null()
                            || min_row_bytes.is_none_or(|min_b| (mapped.RowPitch as usize) < min_b)
                        {
                            Err("Mapped Subresource のポインタまたは RowPitch が不正です".to_string())
                        } else {
                            for ty in 0..tex_h {
                                let src_row_ptr = (mapped.pData as *const u8)
                                    .add((ty as usize) * (mapped.RowPitch as usize));
                                for tx in 0..tex_w {
                                    let (rx, ry) =
                                        map_rotated_pixel(tx, ty, tex_w, tex_h, effective_rot);
                                    let dst_x = mon_x + rx as i32 - bounds.x;
                                    let dst_y = mon_y + ry as i32 - bounds.y;
                                    if dst_x < 0
                                        || dst_y < 0
                                        || dst_x >= bounds.width as i32
                                        || dst_y >= bounds.height as i32
                                    {
                                        continue;
                                    }
                                    let s = (tx as usize) * 4;
                                    let b = *src_row_ptr.add(s);
                                    let g = *src_row_ptr.add(s + 1);
                                    let r = *src_row_ptr.add(s + 2);
                                    let d = ((dst_y as usize) * (bounds.width as usize)
                                        + (dst_x as usize))
                                        * 4;
                                    canvas[d] = r;
                                    canvas[d + 1] = g;
                                    canvas[d + 2] = b;
                                    canvas[d + 3] = 255;
                                }
                            }
                            Ok(())
                        };

                        context.Unmap(&staging, 0);
                        map_res
                    })()
                };

                // ReleaseFrame 前に取得リソース COM 参照が完全にドロップ済みであることを保証
                let _ = dupl.ReleaseFrame();
                match copy_res {
                    Ok(()) => captured_outputs += 1,
                    Err(e) => dxgi_errors.push(format!(
                        "adapter#{current_adapter}/output#{current_output} テクスチャコピー失敗: {e}"
                    )),
                }
            }
        }

        validate_dxgi_capture_result(expected_outputs, captured_outputs, &dxgi_errors)?;
        RawRgbaImage::from_rgba_zeroizing(bounds.width, bounds.height, canvas)
    }
}

fn validate_dxgi_capture_result(
    expected_outputs: usize,
    captured_outputs: usize,
    dxgi_errors: &[String],
) -> Result<(), String> {
    if expected_outputs == 0 || captured_outputs < expected_outputs || !dxgi_errors.is_empty() {
        let detail = if dxgi_errors.is_empty() {
            "詳細情報なし".to_string()
        } else {
            dxgi_errors.join("; ")
        };
        return Err(format!(
            "DXGI Desktop Duplication で全モニターフレームを取得できませんでした ({captured_outputs}/{expected_outputs}): {detail}"
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn capture_via_gdi(bounds: VirtualScreenRect) -> Result<RawRgbaImage, String> {
    if bounds.width > MAX_IMAGE_DIM || bounds.height > MAX_IMAGE_DIM {
        return Err(format!(
            "画面解像度が上限({MAX_IMAGE_DIM})を超過しています: {}x{}",
            bounds.width, bounds.height
        ));
    }
    unsafe {
        let screen_dc = GetDC(HWND::default());
        if screen_dc.is_invalid() {
            return Err("GetDC(NULL) に失敗しました".to_string());
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_invalid() {
            let _ = ReleaseDC(HWND::default(), screen_dc);
            return Err("CreateCompatibleDC に失敗しました".to_string());
        }

        let bitmap = CreateCompatibleBitmap(screen_dc, bounds.width as i32, bounds.height as i32);
        if bitmap.is_invalid() {
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(HWND::default(), screen_dc);
            return Err("CreateCompatibleBitmap に失敗しました".to_string());
        }

        let old_obj = SelectObject(mem_dc, bitmap);
        if old_obj.is_invalid() || (old_obj.0 as isize) == -1 {
            let _ = DeleteObject(bitmap);
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(HWND::default(), screen_dc);
            return Err("GDI SelectObject に失敗しました".to_string());
        }
        let blt_res = BitBlt(
            mem_dc,
            0,
            0,
            bounds.width as i32,
            bounds.height as i32,
            screen_dc,
            bounds.x,
            bounds.y,
            SRCCOPY | CAPTUREBLT,
        );
        // Win32 GetDIBits 要件: 呼び出し中は対象 bitmap を mem_dc から選択解除しておく
        let _ = SelectObject(mem_dc, old_obj);

        let result = (|| -> Result<RawRgbaImage, String> {
            blt_res.map_err(|e| format!("GDI BitBlt に失敗しました: {e}"))?;

            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: bounds.width as i32,
                biHeight: -(bounds.height as i32), // トップダウン
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };

            let len = (bounds.width as usize)
                .checked_mul(bounds.height as usize)
                .and_then(|n| n.checked_mul(4))
                .ok_or_else(|| "GDI キャプチャサイズがオーバーフローしました".to_string())?;
            let mut bgra = Zeroizing::new(vec![0u8; len]);

            let lines = GetDIBits(
                mem_dc,
                bitmap,
                0,
                bounds.height,
                Some(bgra.as_mut_ptr() as *mut core::ffi::c_void),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            if lines != bounds.height as i32 {
                return Err(format!(
                    "GDI GetDIBits の取得スキャンライン数が一致しません (got={lines}, expected={})",
                    bounds.height
                ));
            }

            // BGRA -> RGBA 直接変換（インプレース）
            for chunk in bgra.chunks_exact_mut(4) {
                chunk.swap(0, 2);
                chunk[3] = 255;
            }
            RawRgbaImage::from_rgba_zeroizing(bounds.width, bounds.height, bgra)
        })();

        let _ = DeleteObject(bitmap);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(HWND::default(), screen_dc);
        result
    }
}

/// D3D11 デバイス作成のみを単独検証し、要塞化（署名ポリシー/ACG）下での GPU ドライバ読込可否を切り分ける
pub fn probe_d3d11_device_creation() -> Result<usize, String> {
    #[cfg(windows)]
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()
            .map_err(|e| format!("CreateDXGIFactory1 失敗: {e}"))?;

        let mut ok_count = 0usize;
        let mut errors: Vec<String> = Vec::new();
        let mut adapter_idx = 0u32;

        while let Ok(adapter) = factory.EnumAdapters1(adapter_idx) {
            let current_adapter = adapter_idx;
            adapter_idx += 1;

            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            match D3D11CreateDevice(
                &adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            ) {
                Ok(()) if device.is_some() && context.is_some() => {
                    ok_count += 1;
                }
                Ok(()) => {
                    errors.push(format!(
                        "adapter#{current_adapter} D3D11CreateDevice は成功しましたが device/context が空です"
                    ));
                }
                Err(e) => {
                    errors.push(format!("adapter#{current_adapter} D3D11CreateDevice 失敗: {e}"));
                }
            }
        }

        if ok_count >= 1 {
            Ok(ok_count)
        } else if errors.is_empty() {
            Err("DXGI アダプタが 1 件も列挙されませんでした".to_string())
        } else {
            Err(errors.join("; "))
        }
    }

    #[cfg(not(windows))]
    {
        Err("D3D11 は Windows 環境でのみ利用可能です".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_rotated_display_coordinates_accurately() {
        assert_eq!(map_rotated_pixel(10, 20, 100, 200, 1), (10, 20));
        assert_eq!(map_rotated_pixel(10, 20, 100, 200, 2), (179, 10));
        assert_eq!(map_rotated_pixel(10, 20, 100, 200, 3), (89, 179));
        assert_eq!(map_rotated_pixel(10, 20, 100, 200, 4), (20, 89));
    }

    #[test]
    fn r17_26_dxgi_partial_adapter_or_output_error_forces_fallback() {
        assert!(validate_dxgi_capture_result(1, 1, &[]).is_ok());
        assert!(validate_dxgi_capture_result(0, 0, &[]).is_err());
        assert!(validate_dxgi_capture_result(2, 1, &[]).is_err());
        assert!(
            validate_dxgi_capture_result(1, 1, &["adapter#0 D3D11CreateDevice 失敗".to_string()])
                .is_err(),
            "Any partial DXGI adapter/output error must force GDI fallback"
        );
    }

    #[test]
    fn r31_aud2_effective_rotation_prevents_double_rotation() {
        assert_eq!(effective_rotation_code(2, 1080, 1920, 1080, 1920), 1);
        assert_eq!(effective_rotation_code(4, 1080, 1920, 1080, 1920), 1);
        assert_eq!(effective_rotation_code(2, 1920, 1080, 1080, 1920), 2);
        assert_eq!(effective_rotation_code(4, 1920, 1080, 1080, 1920), 4);
        assert_eq!(effective_rotation_code(3, 1920, 1080, 1920, 1080), 3);
    }

    #[test]
    fn r37_aud3_effective_rotation_with_dupl_prevents_180_double_rotation() {
        // WDDM 2.x 等で OS が既に回転済みフレームを返すとき dupl.Rotation は IDENTITY(1) または UNSPECIFIED(0) になる
        assert_eq!(effective_rotation_code_with_dupl(3, 1, 1920, 1080, 1920, 1080), 1);
        assert_eq!(effective_rotation_code_with_dupl(3, 0, 1920, 1080, 1920, 1080), 1);
        // dupl.Rotation が 3 (ROTATE180) のまま未回転テクスチャなら 180° 回転を維持する
        assert_eq!(effective_rotation_code_with_dupl(3, 3, 1920, 1080, 1920, 1080), 3);
    }

    #[test]
    fn r40_diff_audit_rotation_unspecified_and_90deg_surface_dims() {
        // 90°/270° で dupl_rot_code=UNSPECIFIED(0) / IDENTITY(1) でも未回転テクスチャ寸法 (1920x1080 vs 1080x1920) なら回転を補完する
        assert_eq!(effective_rotation_code_with_dupl(2, 0, 1920, 1080, 1080, 1920), 2);
        assert_eq!(effective_rotation_code_with_dupl(4, 1, 1920, 1080, 1080, 1920), 4);
        // 90°/270° で既に縦長サーフェス (1080x1920) の場合は二重回転しない
        assert_eq!(effective_rotation_code_with_dupl(2, 0, 1080, 1920, 1080, 1920), 1);
        assert_eq!(effective_rotation_code_with_dupl(4, 4, 1080, 1920, 1080, 1920), 1);
        // output_rot が 1 でも dupl_rot が 2..=4 を報告した場合は dupl_rot を尊重する
        assert_eq!(effective_rotation_code_with_dupl(1, 3, 1920, 1080, 1920, 1080), 3);
        assert_eq!(effective_rotation_code_with_dupl(1, 2, 1920, 1080, 1080, 1920), 2);
    }
}
