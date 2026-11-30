import React, { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { UiMessages } from "../i18n/messages";
import {
  AppConfig,
  ImageMaskMode,
  ImagePreviewResponse,
  OcrSuggestion,
  RedactRect,
} from "../types";

interface Props {
  t: UiMessages;
  config: AppConfig;
  onStatusMessage: (msg: string, isError?: boolean) => void;
}

function rgbaToHex(rgba: [number, number, number, number]): string {
  const toHex = (n: number) =>
    Math.max(0, Math.min(255, Math.round(n)))
      .toString(16)
      .padStart(2, "0");
  return `#${toHex(rgba[0])}${toHex(rgba[1])}${toHex(rgba[2])}`;
}

export default function ImageEditor({ t, config, onStatusMessage }: Props) {
  const configSolidHex = rgbaToHex(config.solid_fill_rgba);

  const [preview, setPreview] = useState<ImagePreviewResponse | null>(null);
  const [mode, setMode] = useState<ImageMaskMode>(config.default_image_mask_mode);
  const [solidColorHex, setSolidColorHex] = useState<string>(configSolidHex);
  const [tool, setTool] = useState<"redact" | "crop">("redact");
  const [cropRect, setCropRect] = useState<RedactRect | null>(null);
  const [rects, setRects] = useState<RedactRect[]>([]);
  const [ocrSuggestions, setOcrSuggestions] = useState<OcrSuggestion[]>([]);
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);
  const [dragCurrent, setDragCurrent] = useState<{ x: number; y: number } | null>(null);
  const [imgLoadedTick, setImgLoadedTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const [captureBusy, setCaptureBusy] = useState(false);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const loadedImgRef = useRef<HTMLImageElement | null>(null);
  const previewReqSeqRef = useRef(0);
  const activeGenerationRef = useRef<number | null>(null);
  const cropVersionRef = useRef(0);
  const mountedRef = useRef(true);
  const dragStartClientRef = useRef<{ x: number; y: number } | null>(null);
  const dragCurrentClientRef = useRef<{ x: number; y: number } | null>(null);
  const handleMouseMoveRef = useRef<(e: MouseEvent) => void>(() => {});
  const handleMouseUpRef = useRef<() => void>(() => {});

  const clearCanvasBacking = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (ctx && canvas.width > 0 && canvas.height > 0) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
    }
    canvas.width = 0;
    canvas.height = 0;
  }, []);

  const releasePreviewImage = useCallback(() => {
    previewReqSeqRef.current += 1;
    cropVersionRef.current += 1;
    activeGenerationRef.current = null;
    if (loadedImgRef.current) {
      loadedImgRef.current.onload = null;
      loadedImgRef.current.onerror = null;
      loadedImgRef.current.src = "";
      loadedImgRef.current = null;
    }
    clearCanvasBacking();
    dragStartClientRef.current = null;
    dragCurrentClientRef.current = null;
    setDragStart(null);
    setDragCurrent(null);
    setPreview(null);
    setRects([]);
    setCropRect(null);
    setOcrSuggestions([]);
  }, [clearCanvasBacking]);

  const loadActivePreview = useCallback(async () => {
    const reqId = ++previewReqSeqRef.current;
    try {
      const data = await invoke<ImagePreviewResponse | null>("get_active_image_preview");
      if (
        reqId !== previewReqSeqRef.current ||
        !mountedRef.current ||
        document.visibilityState === "hidden"
      ) {
        return;
      }
      if (data && activeGenerationRef.current === data.generation) {
        return;
      }
      activeGenerationRef.current = data?.generation ?? null;
      cropVersionRef.current += 1;
      dragStartClientRef.current = null;
      dragCurrentClientRef.current = null;
      setDragStart(null);
      setDragCurrent(null);
      if (!data) {
        clearCanvasBacking();
      }
      setPreview(data);
      setRects([]);
      setCropRect(null);
      setOcrSuggestions([]);
    } catch (e) {
      if (reqId === previewReqSeqRef.current && mountedRef.current) {
        onStatusMessage(String(e), true);
      }
    }
  }, [clearCanvasBacking, onStatusMessage]);

  useEffect(() => {
    setMode(config.default_image_mask_mode);
  }, [config.default_image_mask_mode]);

  useEffect(() => {
    setSolidColorHex(configSolidHex);
  }, [configSolidHex]);

  useEffect(() => {
    mountedRef.current = true;
    void loadActivePreview();
    const unlistenReady = listen<number>("kuronuri://image-session-ready", () => {
      void loadActivePreview();
    });
    const unlistenHidden = listen<boolean>("kuronuri://window-hidden", () => {
      releasePreviewImage();
    });
    const unlistenShown = listen<boolean>("kuronuri://window-shown", () => {
      void loadActivePreview();
    });
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        releasePreviewImage();
      } else if (document.visibilityState === "visible") {
        void loadActivePreview();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      mountedRef.current = false;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      void unlistenReady.then((fn) => fn());
      void unlistenHidden.then((fn) => fn());
      void unlistenShown.then((fn) => fn());
      releasePreviewImage();
    };
  }, [loadActivePreview, releasePreviewImage]);

  const drawCanvas = useCallback(() => {
    const canvas = canvasRef.current;
    const img = loadedImgRef.current;
    if (!canvas || !img || !preview) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const viewW = cropRect ? cropRect.width : preview.width;
    const viewH = cropRect ? cropRect.height : preview.height;
    const ox = cropRect ? cropRect.x : 0;
    const oy = cropRect ? cropRect.y : 0;

    if (canvas.width !== viewW) {
      canvas.width = viewW;
    }
    if (canvas.height !== viewH) {
      canvas.height = viewH;
    }
    ctx.clearRect(0, 0, viewW, viewH);
    ctx.drawImage(img, ox, oy, viewW, viewH, 0, 0, viewW, viewH);

    // 採用済みマスク予定領域のプレビュー表示（確定時は Rust 側が生 RGBA ピクセルを直接破壊する）
    for (const r of rects) {
      ctx.save();
      if (mode === "solid") {
        ctx.fillStyle = solidColorHex;
        ctx.fillRect(r.x, r.y, r.width, r.height);
      } else {
        ctx.fillStyle = "#1e293b";
        ctx.fillRect(r.x, r.y, r.width, r.height);
        ctx.strokeStyle = "#38bdf8";
        ctx.lineWidth = 2;
        ctx.strokeRect(r.x, r.y, r.width, r.height);
      }
      ctx.restore();
    }

    // ローカル OCR 赤枠候補（提案専用・クリックで採用）
    for (const sug of ocrSuggestions) {
      ctx.save();
      ctx.strokeStyle = "#ef4444";
      ctx.lineWidth = 2;
      ctx.setLineDash([6, 4]);
      ctx.strokeRect(sug.x, sug.y, sug.width, sug.height);
      ctx.fillStyle = "rgba(239, 68, 68, 0.16)";
      ctx.fillRect(sug.x, sug.y, sug.width, sug.height);
      ctx.restore();
    }

    // ドラッグ中の矩形
    if (dragStart && dragCurrent) {
      const rx = Math.min(dragStart.x, dragCurrent.x);
      const ry = Math.min(dragStart.y, dragCurrent.y);
      const rw = Math.abs(dragCurrent.x - dragStart.x);
      const rh = Math.abs(dragCurrent.y - dragStart.y);
      ctx.save();
      ctx.strokeStyle = tool === "crop" ? "#22c55e" : "#facc15";
      ctx.lineWidth = 2;
      ctx.strokeRect(rx, ry, rw, rh);
      ctx.restore();
    }
  }, [preview, cropRect, rects, ocrSuggestions, dragStart, dragCurrent, mode, solidColorHex, tool]);

  useEffect(() => {
    if (!preview) {
      if (loadedImgRef.current) {
        loadedImgRef.current.onload = null;
        loadedImgRef.current.onerror = null;
        loadedImgRef.current.src = "";
        loadedImgRef.current = null;
      }
      clearCanvasBacking();
      return;
    }
    let cancelled = false;
    clearCanvasBacking();
    const img = new Image();
    img.onload = () => {
      if (cancelled) {
        img.src = "";
        return;
      }
      loadedImgRef.current = img;
      setImgLoadedTick((n) => n + 1);
    };
    img.onerror = () => {
      if (cancelled) {
        img.src = "";
        return;
      }
      loadedImgRef.current = null;
      clearCanvasBacking();
      onStatusMessage(t.editorPreviewDecodeFailed, true);
    };
    img.src = preview.png_data_url;
    return () => {
      cancelled = true;
      img.onload = null;
      img.onerror = null;
      img.src = "";
      if (loadedImgRef.current === img) {
        loadedImgRef.current = null;
      }
    };
  }, [preview, clearCanvasBacking, onStatusMessage, t.editorPreviewDecodeFailed]);

  useEffect(() => {
    drawCanvas();
  }, [drawCanvas, imgLoadedTick]);

  const toCanvasCoordsFromClient = (clientX: number, clientY: number) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / Math.max(1, rect.width);
    const scaleY = canvas.height / Math.max(1, rect.height);
    return {
      x: Math.max(0, Math.min(canvas.width, Math.round((clientX - rect.left) * scaleX))),
      y: Math.max(0, Math.min(canvas.height, Math.round((clientY - rect.top) * scaleY))),
    };
  };

  const focusCanvas = () => {
    canvasRef.current?.focus({ preventScroll: true });
  };

  const handleMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!preview || busy || e.button !== 0) return;
    e.preventDefault();
    focusCanvas();
    const pt = toCanvasCoordsFromClient(e.clientX, e.clientY);
    dragStartClientRef.current = { x: e.clientX, y: e.clientY };
    dragCurrentClientRef.current = { x: e.clientX, y: e.clientY };
    setDragStart(pt);
    setDragCurrent(pt);
  };

  const handleMouseUp = () => {
    if (!dragStart || !dragCurrent) return;
    const x = Math.min(dragStart.x, dragCurrent.x);
    const y = Math.min(dragStart.y, dragCurrent.y);
    const width = Math.abs(dragCurrent.x - dragStart.x);
    const height = Math.abs(dragCurrent.y - dragStart.y);
    const sc = dragStartClientRef.current;
    const cc = dragCurrentClientRef.current;
    const distCss = sc && cc ? Math.hypot(cc.x - sc.x, cc.y - sc.y) : Math.hypot(width, height);
    dragStartClientRef.current = null;
    dragCurrentClientRef.current = null;
    setDragStart(null);
    setDragCurrent(null);

    if (busy) return;

    // CSS ピクセル距離ベースのクリック扱い：高DPI/4K環境でも OCR 赤枠候補を正確に採用
    if (distCss < 5) {
      const hitIdx = ocrSuggestions.findIndex(
        (s) => x >= s.x && x <= s.x + s.width && y >= s.y && y <= s.y + s.height
      );
      if (hitIdx >= 0) {
        const picked = ocrSuggestions[hitIdx];
        setRects((prev) => [
          ...prev,
          { x: picked.x, y: picked.y, width: picked.width, height: picked.height },
        ]);
        setOcrSuggestions((prev) => prev.filter((_, idx) => idx !== hitIdx));
      }
      return;
    }

    if (tool === "crop") {
      if (width < 16 || height < 16) return;
      const baseX = cropRect ? cropRect.x : 0;
      const baseY = cropRect ? cropRect.y : 0;
      cropVersionRef.current += 1;
      setCropRect({ x: baseX + x, y: baseY + y, width, height });
      setRects([]);
      setOcrSuggestions([]);
      setTool("redact");
    } else if (width > 0 && height > 0) {
      setRects((prev) => [...prev, { x, y, width, height }]);
    }
  };
  handleMouseMoveRef.current = (e: MouseEvent) => {
    if (!dragStart) return;
    dragCurrentClientRef.current = { x: e.clientX, y: e.clientY };
    setDragCurrent(toCanvasCoordsFromClient(e.clientX, e.clientY));
  };
  handleMouseUpRef.current = handleMouseUp;

  const isDragging = dragStart !== null;
  useEffect(() => {
    if (!isDragging) return;
    const onWindowMouseMove = (e: MouseEvent) => handleMouseMoveRef.current(e);
    const onWindowMouseUp = () => handleMouseUpRef.current();
    const onWindowBlur = () => {
      dragStartClientRef.current = null;
      dragCurrentClientRef.current = null;
      setDragStart(null);
      setDragCurrent(null);
    };
    window.addEventListener("mousemove", onWindowMouseMove);
    window.addEventListener("mouseup", onWindowMouseUp);
    window.addEventListener("blur", onWindowBlur);
    return () => {
      window.removeEventListener("mousemove", onWindowMouseMove);
      window.removeEventListener("mouseup", onWindowMouseUp);
      window.removeEventListener("blur", onWindowBlur);
    };
  }, [isDragging]);

  const handleUndo = useCallback(() => {
    if (busy) return;
    setRects((prev) => prev.slice(0, -1));
  }, [busy]);

  const handleDiscard = useCallback(async () => {
    if (!preview || busy) return;
    const targetGen = preview.generation;
    setBusy(true);
    try {
      await invoke("discard_image_session", { expectedGeneration: targetGen });
      if (mountedRef.current && activeGenerationRef.current === targetGen) {
        releasePreviewImage();
      }
    } catch (e) {
      if (mountedRef.current) {
        onStatusMessage(String(e), true);
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  }, [preview, busy, onStatusMessage, releasePreviewImage]);

  const parseHexRgba = (hex: string): [number, number, number, number] => {
    const clean = hex.replace("#", "");
    if (clean.length !== 6) return [0, 0, 0, 255];
    const r = parseInt(clean.slice(0, 2), 16) || 0;
    const g = parseInt(clean.slice(2, 4), 16) || 0;
    const b = parseInt(clean.slice(4, 6), 16) || 0;
    return [r, g, b, 255];
  };

  const handleCommit = useCallback(async () => {
    if (!preview || busy) return;
    const targetGen = preview.generation;
    setBusy(true);
    try {
      await invoke("commit_image_redaction", {
        payload: {
          crop_rect: cropRect,
          rects,
          mode,
          solid_rgba: parseHexRgba(solidColorHex),
          block_size: config.dummy_mosaic_block_size,
          expected_generation: targetGen,
        },
      });
      if (mountedRef.current && activeGenerationRef.current === targetGen) {
        releasePreviewImage();
      }
      onStatusMessage(t.editorCommittedMsg);
    } catch (e) {
      if (mountedRef.current) {
        onStatusMessage(String(e), true);
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  }, [
    preview,
    busy,
    cropRect,
    rects,
    mode,
    solidColorHex,
    config.dummy_mosaic_block_size,
    onStatusMessage,
    releasePreviewImage,
    t.editorCommittedMsg,
  ]);

  const handleRunOcr = async () => {
    if (!preview || busy) return;
    const targetGen = preview.generation;
    const targetCropVer = cropVersionRef.current;
    setBusy(true);
    try {
      const list = await invoke<OcrSuggestion[]>("run_local_ocr_suggestions", {
        cropRect,
        expectedGeneration: targetGen,
      });
      if (
        !mountedRef.current ||
        activeGenerationRef.current !== targetGen ||
        cropVersionRef.current !== targetCropVer
      ) {
        return;
      }
      setOcrSuggestions(list);
    } catch (e) {
      if (mountedRef.current && activeGenerationRef.current === targetGen) {
        onStatusMessage(String(e), true);
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  };

  const handleApplyAllOcr = () => {
    if (busy || ocrSuggestions.length === 0) return;
    setRects((prev) => [
      ...prev,
      ...ocrSuggestions.map((s) => ({ x: s.x, y: s.y, width: s.width, height: s.height })),
    ]);
    setOcrSuggestions([]);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!preview || busy) return;
      if (document.querySelector(".modal-backdrop")) return;
      const targetEl = e.target as HTMLElement | null;
      const isTextEntry = Boolean(
        targetEl?.closest(
          "input:not([type='button']):not([type='submit']):not([type='checkbox']):not([type='color']), textarea, [contenteditable='true']"
        )
      );
      const isInteractive = Boolean(
        targetEl?.closest("input, textarea, select, button, a, [contenteditable='true']")
      );
      if (e.key === "Enter" && !isInteractive) {
        e.preventDefault();
        void handleCommit();
      } else if (e.key === "Escape" && !isTextEntry && !targetEl?.closest("select")) {
        e.preventDefault();
        void handleDiscard();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z" && !isTextEntry) {
        e.preventDefault();
        handleUndo();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [preview, busy, handleCommit, handleDiscard, handleUndo]);

  const handleStartCapture = async () => {
    if (captureBusy) return;
    setCaptureBusy(true);
    try {
      await invoke("start_native_capture");
    } catch (e) {
      if (mountedRef.current) {
        onStatusMessage(String(e), true);
      }
    } finally {
      if (mountedRef.current) {
        setCaptureBusy(false);
      }
    }
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>{t.editorTitle}</h2>
        <p className="muted">{t.editorDesc}</p>
      </div>

      {!preview ? (
        <div className="empty-state">
          <p>{t.editorEmpty}</p>
          <button
            className="btn btn-primary"
            disabled={captureBusy}
            onClick={() => void handleStartCapture()}
          >
            {t.editorStartCapture}
          </button>
        </div>
      ) : (
        <div className="editor-workspace">
          <div className="toolbar">
            <select
              disabled={busy}
              value={mode}
              onChange={(e) => {
                setMode(e.target.value as ImageMaskMode);
                focusCanvas();
              }}
            >
              <option value="solid">{t.editorModeSolid}</option>
              <option value="dummy_mosaic">{t.editorModeMosaic}</option>
            </select>
            {mode === "solid" && (
              <input
                type="color"
                disabled={busy}
                value={solidColorHex}
                onChange={(e) => setSolidColorHex(e.target.value)}
                aria-label={t.editorFillColorLabel}
              />
            )}
            <button
              className={`btn ${tool === "redact" ? "btn-primary" : "btn-secondary"}`}
              disabled={busy}
              onClick={() => {
                setTool("redact");
                focusCanvas();
              }}
            >
              {t.editorToolRedact}
            </button>
            <button
              className={`btn ${tool === "crop" ? "btn-primary" : "btn-secondary"}`}
              disabled={busy}
              onClick={() => {
                setTool("crop");
                focusCanvas();
              }}
            >
              {t.editorToolCrop}
            </button>
            {cropRect && (
              <button
                className="btn btn-secondary"
                disabled={busy}
                onClick={() => {
                  cropVersionRef.current += 1;
                  setCropRect(null);
                  setRects([]);
                  setOcrSuggestions([]);
                  focusCanvas();
                }}
              >
                {t.editorResetCrop}
              </button>
            )}
            <button
              className="btn btn-secondary"
              disabled={busy}
              onClick={() => {
                focusCanvas();
                void handleRunOcr();
              }}
            >
              {t.editorRunOcr}
            </button>
            {ocrSuggestions.length > 0 && (
              <button
                className="btn btn-warning"
                disabled={busy}
                onClick={() => {
                  handleApplyAllOcr();
                  focusCanvas();
                }}
              >
                {t.editorApplyAllOcr} ({ocrSuggestions.length})
              </button>
            )}
            <button
              className="btn btn-secondary"
              disabled={busy || rects.length === 0}
              onClick={() => {
                handleUndo();
                focusCanvas();
              }}
            >
              {t.editorUndo}
            </button>
            <button className="btn btn-primary" disabled={busy} onClick={() => void handleCommit()}>
              {t.editorCommit}
            </button>
            <button className="btn btn-danger" disabled={busy} onClick={() => void handleDiscard()}>
              {t.editorDiscard}
            </button>
          </div>

          <p className="hint-line">
            {t.editorShortcuts} / {t.editorOcrHint}
          </p>

          <div className="canvas-scroll">
            <canvas
              ref={canvasRef}
              tabIndex={-1}
              className="redactor-canvas"
              onMouseDown={handleMouseDown}
            />
          </div>
        </div>
      )}
    </section>
  );
}
