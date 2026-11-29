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
  const [preview, setPreview] = useState<ImagePreviewResponse | null>(null);
  const [mode, setMode] = useState<ImageMaskMode>(config.default_image_mask_mode);
  const [solidColorHex, setSolidColorHex] = useState<string>(() =>
    rgbaToHex(config.solid_fill_rgba)
  );
  const [tool, setTool] = useState<"redact" | "crop">("redact");
  const [cropRect, setCropRect] = useState<RedactRect | null>(null);
  const [rects, setRects] = useState<RedactRect[]>([]);
  const [ocrSuggestions, setOcrSuggestions] = useState<OcrSuggestion[]>([]);
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);
  const [dragCurrent, setDragCurrent] = useState<{ x: number; y: number } | null>(null);
  const [imgLoadedTick, setImgLoadedTick] = useState(0);
  const [busy, setBusy] = useState(false);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const loadedImgRef = useRef<HTMLImageElement | null>(null);
  const handleMouseUpRef = useRef<() => void>(() => {});

  const loadActivePreview = useCallback(async () => {
    try {
      const data = await invoke<ImagePreviewResponse | null>("get_active_image_preview");
      setPreview(data);
      setRects([]);
      setCropRect(null);
      setOcrSuggestions([]);
    } catch (e) {
      onStatusMessage(String(e), true);
    }
  }, [onStatusMessage]);

  useEffect(() => {
    setMode(config.default_image_mask_mode);
  }, [config.default_image_mask_mode]);

  useEffect(() => {
    setSolidColorHex(rgbaToHex(config.solid_fill_rgba));
  }, [config.solid_fill_rgba]);

  useEffect(() => {
    void loadActivePreview();
    const unlistenPromise = listen<number>("kuronuri://image-session-ready", () => {
      void loadActivePreview();
    });
    return () => {
      void unlistenPromise.then((fn) => fn());
    };
  }, [loadActivePreview]);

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

    canvas.width = viewW;
    canvas.height = viewH;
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

  const releasePreviewImage = useCallback(() => {
    if (loadedImgRef.current) {
      loadedImgRef.current.onload = null;
      loadedImgRef.current.src = "";
      loadedImgRef.current = null;
    }
    setPreview(null);
    setRects([]);
    setCropRect(null);
    setOcrSuggestions([]);
  }, []);

  useEffect(() => {
    return () => {
      releasePreviewImage();
    };
  }, [releasePreviewImage]);

  useEffect(() => {
    if (!preview) {
      if (loadedImgRef.current) {
        loadedImgRef.current.onload = null;
        loadedImgRef.current.src = "";
        loadedImgRef.current = null;
      }
      return;
    }
    let cancelled = false;
    const img = new Image();
    img.onload = () => {
      if (cancelled) {
        img.src = "";
        return;
      }
      loadedImgRef.current = img;
      setImgLoadedTick((n) => n + 1);
    };
    img.src = preview.png_data_url;
    return () => {
      cancelled = true;
      img.onload = null;
      img.src = "";
      if (loadedImgRef.current === img) {
        loadedImgRef.current = null;
      }
    };
  }, [preview]);

  useEffect(() => {
    drawCanvas();
  }, [drawCanvas, imgLoadedTick]);

  const toCanvasCoords = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / Math.max(1, rect.width);
    const scaleY = canvas.height / Math.max(1, rect.height);
    return {
      x: Math.max(0, Math.min(canvas.width, Math.round((e.clientX - rect.left) * scaleX))),
      y: Math.max(0, Math.min(canvas.height, Math.round((e.clientY - rect.top) * scaleY))),
    };
  };

  const handleMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!preview) return;
    const pt = toCanvasCoords(e);
    setDragStart(pt);
    setDragCurrent(pt);
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (!dragStart) return;
    setDragCurrent(toCanvasCoords(e));
  };

  const handleMouseUp = () => {
    if (!dragStart || !dragCurrent) return;
    const x = Math.min(dragStart.x, dragCurrent.x);
    const y = Math.min(dragStart.y, dragCurrent.y);
    const width = Math.abs(dragCurrent.x - dragStart.x);
    const height = Math.abs(dragCurrent.y - dragStart.y);
    setDragStart(null);
    setDragCurrent(null);

    // クリック扱い：OCR 赤枠候補がクリックされたらマスク領域へ個別採用
    if (width < 4 || height < 4) {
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
      const baseX = cropRect ? cropRect.x : 0;
      const baseY = cropRect ? cropRect.y : 0;
      setCropRect({ x: baseX + x, y: baseY + y, width, height });
      setRects([]);
      setOcrSuggestions([]);
      setTool("redact");
    } else {
      setRects((prev) => [...prev, { x, y, width, height }]);
    }
  };
  handleMouseUpRef.current = handleMouseUp;

  const isDragging = dragStart !== null;
  useEffect(() => {
    if (!isDragging) return;
    const onWindowMouseUp = () => handleMouseUpRef.current();
    window.addEventListener("mouseup", onWindowMouseUp);
    return () => window.removeEventListener("mouseup", onWindowMouseUp);
  }, [isDragging]);

  const handleUndo = useCallback(() => {
    setRects((prev) => prev.slice(0, -1));
  }, []);

  const handleDiscard = useCallback(async () => {
    try {
      await invoke("discard_image_session");
      releasePreviewImage();
    } catch (e) {
      onStatusMessage(String(e), true);
    }
  }, [onStatusMessage, releasePreviewImage]);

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
    setBusy(true);
    try {
      await invoke("commit_image_redaction", {
        payload: {
          crop_rect: cropRect,
          rects,
          mode,
          solid_rgba: parseHexRgba(solidColorHex),
          block_size: config.dummy_mosaic_block_size,
        },
      });
      releasePreviewImage();
      onStatusMessage(t.editorCommittedMsg);
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      setBusy(false);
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
    setBusy(true);
    try {
      const list = await invoke<OcrSuggestion[]>("run_local_ocr_suggestions", {
        cropRect,
      });
      setOcrSuggestions(list);
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      setBusy(false);
    }
  };

  const handleApplyAllOcr = () => {
    if (ocrSuggestions.length === 0) return;
    setRects((prev) => [
      ...prev,
      ...ocrSuggestions.map((s) => ({ x: s.x, y: s.y, width: s.width, height: s.height })),
    ]);
    setOcrSuggestions([]);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!preview) return;
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA") return;
      if (e.key === "Enter") {
        e.preventDefault();
        void handleCommit();
      } else if (e.key === "Escape") {
        e.preventDefault();
        void handleDiscard();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "z") {
        e.preventDefault();
        handleUndo();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [preview, handleCommit, handleDiscard, handleUndo]);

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
            onClick={() => void invoke("start_native_capture").catch((e) => onStatusMessage(String(e), true))}
          >
            {t.editorStartCapture}
          </button>
        </div>
      ) : (
        <div className="editor-workspace">
          <div className="toolbar">
            <select value={mode} onChange={(e) => setMode(e.target.value as ImageMaskMode)}>
              <option value="solid">{t.editorModeSolid}</option>
              <option value="dummy_mosaic">{t.editorModeMosaic}</option>
            </select>
            {mode === "solid" && (
              <input
                type="color"
                value={solidColorHex}
                onChange={(e) => setSolidColorHex(e.target.value)}
                aria-label="Fill Color"
              />
            )}
            <button
              className={`btn ${tool === "redact" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setTool("redact")}
            >
              {t.editorToolRedact}
            </button>
            <button
              className={`btn ${tool === "crop" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setTool("crop")}
            >
              {t.editorToolCrop}
            </button>
            {cropRect && (
              <button
                className="btn btn-secondary"
                onClick={() => {
                  setCropRect(null);
                  setRects([]);
                  setOcrSuggestions([]);
                }}
              >
                {t.editorResetCrop}
              </button>
            )}
            <button className="btn btn-secondary" disabled={busy} onClick={() => void handleRunOcr()}>
              {t.editorRunOcr}
            </button>
            {ocrSuggestions.length > 0 && (
              <button className="btn btn-warning" onClick={handleApplyAllOcr}>
                {t.editorApplyAllOcr} ({ocrSuggestions.length})
              </button>
            )}
            <button className="btn btn-secondary" disabled={rects.length === 0} onClick={handleUndo}>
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
              className="redactor-canvas"
              onMouseDown={handleMouseDown}
              onMouseMove={handleMouseMove}
            />
          </div>
        </div>
      )}
    </section>
  );
}
