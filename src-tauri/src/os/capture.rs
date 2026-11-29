use crate::core::image_redactor::RawRgbaImage;
use zeroize::Zeroizing;

#[cfg(windows)]
use windows::core::Interface;
#[cfg(windows)]
use windows::Win32::{
    Foundation::HWND,
    Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0},
    Graphics::Direct3D11::{
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
        D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
        D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext,
        ID3D11Texture2D,
    },
    Graphics::Dxgi::{
        DXGI_OUTDUPL_FRAME_INFO, IDXGIAdapter, IDXGIDevice, IDXGIOutput1, IDXGIResource,
        DXGI_ERROR_WAIT_TIMEOUT,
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

        // 1. DXGI Desktop Duplication を優先試行
        if let Ok(image) = capture_via_dxgi(bounds) {
            return Ok(CapturedScreen {
                bounds,
                image,
                backend: CaptureBackend::DxgiDesktopDuplication,
            });
        }

        // 2. フォールバック：GDI 仮想デスクトップ直接キャプチャ
        let image = capture_via_gdi(bounds)?;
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
fn capture_via_dxgi(bounds: VirtualScreenRect) -> Result<RawRgbaImage, String> {
    unsafe {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            None,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        )
        .map_err(|e| format!("D3D11CreateDevice 失敗: {e}"))?;

        let device = device.ok_or_else(|| "D3D11Device が取得できません".to_string())?;
        let context = context.ok_or_else(|| "D3D11DeviceContext が取得できません".to_string())?;
        let dxgi_device: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("IDXGIDevice キャスト失敗: {e}"))?;
        let adapter: IDXGIAdapter = dxgi_device
            .GetAdapter()
            .map_err(|e| format!("IDXGIAdapter 取得失敗: {e}"))?;

        let total_bytes = (bounds.width as usize)
            .checked_mul(bounds.height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| "画面サイズがオーバーフローしました".to_string())?;
        let mut canvas = Zeroizing::new(vec![0u8; total_bytes]);
        let mut captured_outputs = 0usize;

        let mut output_idx = 0u32;
        while let Ok(output) = adapter.EnumOutputs(output_idx) {
            output_idx += 1;
            let Ok(desc) = output.GetDesc() else {
                continue;
            };
            if !desc.AttachedToDesktop.as_bool() {
                continue;
            }
            let Ok(output1) = output.cast::<IDXGIOutput1>() else {
                continue;
            };
            let Ok(dupl) = output1.DuplicateOutput(&device) else {
                continue;
            };

            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            // 初回フレーム到着を最大2回試行
            let mut acquired = false;
            for _ in 0..2 {
                match dupl.AcquireNextFrame(120, &mut frame_info, &mut resource) {
                    Ok(()) => {
                        acquired = true;
                        break;
                    }
                    Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            if !acquired {
                continue;
            }

            let copy_res = (|| -> Result<(), String> {
                let res = resource.ok_or_else(|| "DXGIResource が空です".to_string())?;
                let tex: ID3D11Texture2D = res
                    .cast()
                    .map_err(|e| format!("Texture2D キャスト失敗: {e}"))?;
                let mut tdesc = D3D11_TEXTURE2D_DESC::default();
                tex.GetDesc(&mut tdesc);
                tdesc.Usage = D3D11_USAGE_STAGING;
                tdesc.BindFlags = 0;
                tdesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                tdesc.MiscFlags = 0;

                let mut staging: Option<ID3D11Texture2D> = None;
                device
                    .CreateTexture2D(&tdesc, None, Some(&mut staging))
                    .map_err(|e| format!("Staging Texture 作成失敗: {e}"))?;
                let staging = staging.ok_or_else(|| "Staging Texture が空です".to_string())?;
                context.CopyResource(&staging, &tex);

                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                context
                    .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                    .map_err(|e| format!("Staging Map 失敗: {e}"))?;

                let mon_x = desc.DesktopCoordinates.left;
                let mon_y = desc.DesktopCoordinates.top;
                let mon_w = tdesc.Width;
                let mon_h = tdesc.Height;

                for ry in 0..mon_h {
                    let dst_y = mon_y + ry as i32 - bounds.y;
                    if dst_y < 0 || dst_y >= bounds.height as i32 {
                        continue;
                    }
                    let src_row_ptr = (mapped.pData as *const u8)
                        .add((ry as usize) * (mapped.RowPitch as usize));
                    let dst_row_base = (dst_y as usize) * (bounds.width as usize);
                    for rx in 0..mon_w {
                        let dst_x = mon_x + rx as i32 - bounds.x;
                        if dst_x < 0 || dst_x >= bounds.width as i32 {
                            continue;
                        }
                        let s = (rx as usize) * 4;
                        let b = *src_row_ptr.add(s);
                        let g = *src_row_ptr.add(s + 1);
                        let r = *src_row_ptr.add(s + 2);
                        let d = (dst_row_base + dst_x as usize) * 4;
                        canvas[d] = r;
                        canvas[d + 1] = g;
                        canvas[d + 2] = b;
                        canvas[d + 3] = 255;
                    }
                }

                context.Unmap(&staging, 0);
                Ok(())
            })();

            let _ = dupl.ReleaseFrame();
            if copy_res.is_ok() {
                captured_outputs += 1;
            }
        }

        if captured_outputs == 0 {
            return Err("DXGI Desktop Duplication で有効なフレームを取得できませんでした".to_string());
        }
        RawRgbaImage::from_rgba(bounds.width, bounds.height, std::mem::take(&mut *canvas))
    }
}

#[cfg(windows)]
fn capture_via_gdi(bounds: VirtualScreenRect) -> Result<RawRgbaImage, String> {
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
            if lines == 0 {
                return Err("GDI GetDIBits に失敗しました".to_string());
            }

            // BGRA -> RGBA 直接変換（インプレース）
            for chunk in bgra.chunks_exact_mut(4) {
                chunk.swap(0, 2);
                chunk[3] = 255;
            }
            RawRgbaImage::from_rgba(bounds.width, bounds.height, std::mem::take(&mut *bgra))
        })();

        let _ = SelectObject(mem_dc, old_obj);
        let _ = DeleteObject(bitmap);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(HWND::default(), screen_dc);
        result
    }
}
