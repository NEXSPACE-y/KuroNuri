import React, { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { UiMessages } from "../i18n/messages";
import {
  AppConfig,
  ImageMaskMode,
  ImagePreviewResponse,
  OcrSuggestion,
  OcrTier,
  RedactRect,
} from "../types";

const OCR_TIERS: readonly OcrTier[] = [1, 2, 3];

const createDefaultVisibleTiers = (): Record<OcrTier, boolean> => ({
  1: true,
  2: true,
  3: true,
});

const TIER_STYLES: Record<OcrTier, { stroke: string; fill: string }> = {
  1: { stroke: "#ef4444", fill: "rgba(239, 68, 68, 0.16)" },
  2: { stroke: "#f59e0b", fill: "rgba(245, 158, 11, 0.16)" },
  3: { stroke: "#38bdf8", fill: "rgba(56, 189, 248, 0.16)" },
};

type UndoEntry =
  | { kind: "manual"; count: number }
  | { kind: "ocr"; count: number; restored: OcrSuggestion[] };

interface Props {
  t: UiMessages;
  config: AppConfig;
  captureBusy: boolean;
  onStartCapture: () => void;
  onImportClipboardImage: () => void;
  onStatusMessage: (msg: string, isError?: boolean) => void;
}

function rgbaToHex(rgba: [number, number, number, number]): string {
  const toHex = (n: number) =>
    Math.max(0, Math.min(255, Math.round(n)))
      .toString(16)
      .padStart(2, "0");
  return `#${toHex(rgba[0])}${toHex(rgba[1])}${toHex(rgba[2])}`;
}

export default function ImageEditor({
  t,
  config,
  captureBusy,
  onStartCapture,
  onImportClipboardImage,
  onStatusMessage,
}: Props) {
  const configSolidHex = rgbaToHex(config.solid_fill_rgba);

  const [preview, setPreview] = useState<ImagePreviewResponse | null>(null);
  const [fitToView, setFitToView] = useState(true);
  const [mode, setMode] = useState<ImageMaskMode>(config.default_image_mask_mode);
  const [solidColorHex, setSolidColorHex] = useState<string>(configSolidHex);
  const [tool, setTool] = useState<"redact" | "crop">("redact");
  const [cropRect, setCropRect] = useState<RedactRect | null>(null);
  const [rects, setRects] = useState<RedactRect[]>([]);
  const [undoStack, setUndoStack] = useState<UndoEntry[]>([]);
  const [ocrSuggestions, setOcrSuggestions] = useState<OcrSuggestion[]>([]);
  const [visibleTiers, setVisibleTiers] = useState<Record<OcrTier, boolean>>(
    createDefaultVisibleTiers
  );
  const [dragStart, setDragStart] = useState<{ x: number; y: number } | null>(null);
  const [dragCurrent, setDragCurrent] = useState<{ x: number; y: number } | null>(null);
  const [imgLoadedTick, setImgLoadedTick] = useState(0);
  const [busy, setBusy] = useState(false);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const loadedImgRef = useRef<HTMLImageElement | null>(null);
  const previewReqSeqRef = useRef(0);
  const previewInFlightRef = useRef(false);
  const previewPendingReloadRef = useRef(false);
  const loadActivePreviewRef = useRef<() => Promise<void>>(async () => {});
  const activeGenerationRef = useRef<number | null>(null);
  const cropVersionRef = useRef(0);
  const mountedRef = useRef(true);
  const undoStackRef = useRef<UndoEntry[]>([]);
  const dragStartRef = useRef<{ x: number; y: number } | null>(null);
  const dragCurrentRef = useRef<{ x: number; y: number } | null>(null);
  const dragStartClientRef = useRef<{ x: number; y: number } | null>(null);
  const dragCurrentClientRef = useRef<{ x: number; y: number } | null>(null);
  const dragListenersCleanupRef = useRef<(() => void) | null>(null);
  const handleMouseMoveRef = useRef<(e: MouseEvent) => void>(() => {});
  const handleMouseUpRef = useRef<(e?: MouseEvent) => void>(() => {});
  const previewDecodeFailedMsgRef = useRef(t.editorPreviewDecodeFailed);
  previewDecodeFailedMsgRef.current = t.editorPreviewDecodeFailed;

  const commitUndoStack = useCallback((next: UndoEntry[]) => {
    undoStackRef.current = next;
    setUndoStack(next);
  }, []);

  const detachDragListeners = useCallback(() => {
    if (dragListenersCleanupRef.current) {
      dragListenersCleanupRef.current();
      dragListenersCleanupRef.current = null;
    }
  }, []);

  const clearDragState = useCallback(() => {
    detachDragListeners();
    dragStartRef.current = null;
    dragCurrentRef.current = null;
    dragStartClientRef.current = null;
    dragCurrentClientRef.current = null;
    setDragStart(null);
    setDragCurrent(null);
  }, [detachDragListeners]);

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
    previewPendingReloadRef.current = false;
    cropVersionRef.current += 1;
    activeGenerationRef.current = null;
    if (loadedImgRef.current) {
      loadedImgRef.current.onload = null;
      loadedImgRef.current.onerror = null;
      loadedImgRef.current.src = "";
      loadedImgRef.current = null;
    }
    clearCanvasBacking();
    clearDragState();
    setPreview(null);
    setRects([]);
    commitUndoStack([]);
    setCropRect(null);
    setOcrSuggestions([]);
    setVisibleTiers(createDefaultVisibleTiers());
  }, [clearCanvasBacking, clearDragState, commitUndoStack]);

  const loadActivePreview = useCallback(async () => {
    if (previewInFlightRef.current) {
      previewPendingReloadRef.current = true;
      return;
    }
    previewInFlightRef.current = true;
    previewPendingReloadRef.current = false;
    const reqId = ++previewReqSeqRef.current;
    try {
      const data = await invoke<ImagePreviewResponse | null>("get_active_image_preview");
      if (
        reqId !== previewReqSeqRef.current ||
        !mountedRef.current ||
        document.visibilityState === "hidden" ||
        previewPendingReloadRef.current
      ) {
        return;
      }
      if (data && activeGenerationRef.current === data.generation) {
        return;
      }
      activeGenerationRef.current = data?.generation ?? null;
      cropVersionRef.current += 1;
      clearDragState();
      if (!data) {
        clearCanvasBacking();
      }
      setPreview(data);
      setRects([]);
      commitUndoStack([]);
      setCropRect(null);
      setOcrSuggestions([]);
      setVisibleTiers(createDefaultVisibleTiers());
    } catch (e) {
      if (
        reqId === previewReqSeqRef.current &&
        mountedRef.current &&
        !previewPendingReloadRef.current
      ) {
        onStatusMessage(String(e), true);
      }
    } finally {
      previewInFlightRef.current = false;
      if (
        previewPendingReloadRef.current &&
        mountedRef.current &&
        document.visibilityState !== "hidden"
      ) {
        previewPendingReloadRef.current = false;
        void loadActivePreviewRef.current();
      }
    }
  }, [clearCanvasBacking, clearDragState, commitUndoStack, onStatusMessage]);
  loadActivePreviewRef.current = loadActivePreview;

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

    // ローカル OCR 3層候補枠（提案専用・第3層→第2層→第1層の順で描画）
    for (const tier of [3, 2, 1] as const) {
      if (!visibleTiers[tier]) continue;
      const style = TIER_STYLES[tier];
      for (const sug of ocrSuggestions) {
        if (sug.tier !== tier) continue;
        ctx.save();
        ctx.strokeStyle = style.stroke;
        ctx.lineWidth = 2;
        ctx.setLineDash([6, 4]);
        ctx.strokeRect(sug.x, sug.y, sug.width, sug.height);
        ctx.fillStyle = style.fill;
        ctx.fillRect(sug.x, sug.y, sug.width, sug.height);
        ctx.restore();
      }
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
  }, [preview, cropRect, rects, ocrSuggestions, visibleTiers, dragStart, dragCurrent, mode, solidColorHex, tool]);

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
      if (mountedRef.current) {
        releasePreviewImage();
        onStatusMessage(previewDecodeFailedMsgRef.current, true);
      } else {
        clearCanvasBacking();
      }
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
  }, [preview, clearCanvasBacking, releasePreviewImage, onStatusMessage]);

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
    clearDragState();
    const pt = toCanvasCoordsFromClient(e.clientX, e.clientY);
    dragStartRef.current = pt;
    dragCurrentRef.current = pt;
    dragStartClientRef.current = { x: e.clientX, y: e.clientY };
    dragCurrentClientRef.current = { x: e.clientX, y: e.clientY };
    setDragStart(pt);
    setDragCurrent(pt);

    // React 再描画前にマウスを離されても mouseup を取りこぼさないよう即座に同期登録する
    const onWindowMouseMove = (ev: MouseEvent) => handleMouseMoveRef.current(ev);
    const onWindowMouseUp = (ev: MouseEvent) => handleMouseUpRef.current(ev);
    const onWindowBlur = () => {
      clearDragState();
    };
    window.addEventListener("mousemove", onWindowMouseMove);
    window.addEventListener("mouseup", onWindowMouseUp);
    window.addEventListener("blur", onWindowBlur);
    dragListenersCleanupRef.current = () => {
      window.removeEventListener("mousemove", onWindowMouseMove);
      window.removeEventListener("mouseup", onWindowMouseUp);
      window.removeEventListener("blur", onWindowBlur);
    };
  };

  const handleMouseUp = (e?: MouseEvent) => {
    if (e && e.button !== 0) return;
    const startPt = dragStartRef.current;
    const endPt = e ? toCanvasCoordsFromClient(e.clientX, e.clientY) : dragCurrentRef.current;
    if (!startPt || !endPt) return;

    const x = Math.min(startPt.x, endPt.x);
    const y = Math.min(startPt.y, endPt.y);
    const width = Math.abs(endPt.x - startPt.x);
    const height = Math.abs(endPt.y - startPt.y);
    const sc = dragStartClientRef.current;
    const endClientX = e ? e.clientX : dragCurrentClientRef.current?.x;
    const endClientY = e ? e.clientY : dragCurrentClientRef.current?.y;
    const distCss =
      sc && endClientX !== undefined && endClientY !== undefined
        ? Math.hypot(endClientX - sc.x, endClientY - sc.y)
        : Math.hypot(width, height);
    clearDragState();

    if (busy) return;

    // CSS ピクセル距離ベースのクリック扱い：リリース実座標 (endPt) で逆Z順＋上位層優先ヒットテスト
    if (distCss < 5) {
      if (tool === "crop") return;
      const hitX = endPt.x;
      const hitY = endPt.y;
      let hitIdx = -1;
      for (const tier of OCR_TIERS) {
        if (!visibleTiers[tier]) continue;
        for (let idx = ocrSuggestions.length - 1; idx >= 0; idx -= 1) {
          const s = ocrSuggestions[idx];
          if (
            s.tier === tier &&
            hitX >= s.x &&
            hitX <= s.x + s.width &&
            hitY >= s.y &&
            hitY <= s.y + s.height
          ) {
            hitIdx = idx;
            break;
          }
        }
        if (hitIdx >= 0) break;
      }
      if (hitIdx >= 0) {
        const picked = ocrSuggestions[hitIdx];
        setRects((prev) => [
          ...prev,
          { x: picked.x, y: picked.y, width: picked.width, height: picked.height },
        ]);
        setOcrSuggestions((prev) => prev.filter((_, idx) => idx !== hitIdx));
        commitUndoStack([...undoStackRef.current, { kind: "ocr", count: 1, restored: [picked] }]);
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
      commitUndoStack([]);
      setOcrSuggestions([]);
      setVisibleTiers(createDefaultVisibleTiers());
      setTool("redact");
    } else if (width > 0 && height > 0) {
      setRects((prev) => [...prev, { x, y, width, height }]);
      commitUndoStack([...undoStackRef.current, { kind: "manual", count: 1 }]);
    }
  };
  handleMouseMoveRef.current = (e: MouseEvent) => {
    if (busy || !dragStartRef.current) return;
    const pt = toCanvasCoordsFromClient(e.clientX, e.clientY);
    dragCurrentRef.current = pt;
    dragCurrentClientRef.current = { x: e.clientX, y: e.clientY };
    setDragCurrent(pt);
  };
  handleMouseUpRef.current = handleMouseUp;

  const handleUndo = useCallback(() => {
    if (busy) return;
    const currentStack = undoStackRef.current;
    if (currentStack.length === 0) {
      setRects((prev) => prev.slice(0, -1));
      return;
    }
    const last = currentStack[currentStack.length - 1];
    commitUndoStack(currentStack.slice(0, -1));
    setRects((prev) => prev.slice(0, Math.max(0, prev.length - last.count)));
    if (last.kind === "ocr") {
      setOcrSuggestions((prev) => [...prev, ...last.restored]);
    }
  }, [busy, commitUndoStack]);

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
    clearDragState();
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
    clearDragState,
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
      // 旧OCR結果の再出現による混乱を防ぐため、既存OCR由来Undo履歴は手動矩形Undoへ正規化する
      commitUndoStack(
        undoStackRef.current.map((entry) =>
          entry.kind === "ocr" ? { kind: "manual", count: entry.count } : entry
        )
      );
      setOcrSuggestions(list);
      setVisibleTiers(createDefaultVisibleTiers());
      if (list.length === 0) {
        onStatusMessage(t.editorOcrNoHitsMsg);
      }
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

  const handleToggleTier = (tier: OcrTier) => {
    setVisibleTiers((prev) => ({ ...prev, [tier]: !prev[tier] }));
  };

  const handleApplyTier = (tier: OcrTier) => {
    if (busy || !visibleTiers[tier]) return;
    const targets = ocrSuggestions.filter((s) => s.tier === tier);
    if (targets.length === 0) return;
    setRects((prev) => [
      ...prev,
      ...targets.map((s) => ({ x: s.x, y: s.y, width: s.width, height: s.height })),
    ]);
    setOcrSuggestions((prev) => prev.filter((s) => s.tier !== tier));
    commitUndoStack([
      ...undoStackRef.current,
      { kind: "ocr", count: targets.length, restored: targets },
    ]);
  };

  const handleApplyVisibleOcr = () => {
    if (busy) return;
    const targets = ocrSuggestions.filter((s) => visibleTiers[s.tier]);
    if (targets.length === 0) return;
    setRects((prev) => [
      ...prev,
      ...targets.map((s) => ({ x: s.x, y: s.y, width: s.width, height: s.height })),
    ]);
    setOcrSuggestions((prev) => prev.filter((s) => !visibleTiers[s.tier]));
    commitUndoStack([
      ...undoStackRef.current,
      { kind: "ocr", count: targets.length, restored: targets },
    ]);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!preview || busy || e.isComposing) return;
      if (document.querySelector(".modal-backdrop")) return;
      const targetEl = e.target as HTMLElement | null;
      const isTextEditControl = Boolean(
        targetEl?.closest(
          "textarea, [contenteditable='true'], input:not([type='color']):not([type='checkbox']):not([type='radio']):not([type='button']):not([type='submit'])"
        )
      );
      const isInteractive = Boolean(
        targetEl?.closest("input, textarea, select, button, a, [contenteditable='true']")
      );
      if (e.key === "Escape") {
        if (dragStartRef.current !== null) {
          e.preventDefault();
          clearDragState();
          return;
        }
        if (!isTextEditControl) {
          e.preventDefault();
          void handleDiscard();
        }
      } else if (
        e.key === "Enter" &&
        !isInteractive &&
        dragStartRef.current === null &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.altKey &&
        !e.repeat
      ) {
        e.preventDefault();
        void handleCommit();
      } else if (
        (e.ctrlKey || e.metaKey) &&
        !e.shiftKey &&
        !e.altKey &&
        e.key.toLowerCase() === "z" &&
        !isTextEditControl
      ) {
        e.preventDefault();
        handleUndo();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [preview, busy, handleCommit, handleDiscard, handleUndo, clearDragState]);

  const tierCounts: Record<OcrTier, number> = { 1: 0, 2: 0, 3: 0 };
  for (const s of ocrSuggestions) {
    tierCounts[s.tier] += 1;
  }
  const visibleSuggestionCount = ocrSuggestions.reduce(
    (acc, s) => (visibleTiers[s.tier] ? acc + 1 : acc),
    0
  );
  const getTierLabel = (tier: OcrTier) => {
    if (tier === 1) return t.editorOcrTier1Label;
    if (tier === 2) return t.editorOcrTier2Label;
    return t.editorOcrTier3Label;
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>{t.editorTitle}</h2>
        <p className="muted">{t.editorDesc}</p>
      </div>

      <div className="step-guide">
        <span className="step-chip">{t.editorStep1}</span>
        <span className="step-arrow" aria-hidden="true">→</span>
        <span className="step-chip">{t.editorStep2}</span>
        <span className="step-arrow" aria-hidden="true">→</span>
        <span className="step-chip">{t.editorStep3}</span>
      </div>

      {!preview ? (
        <div className="empty-state">
          <p>{t.editorEmpty}</p>
          <div className="empty-actions">
            <button
              className="btn btn-primary"
              disabled={captureBusy}
              onClick={onStartCapture}
            >
              {t.editorStartCapture} ({config.capture_hotkey})
            </button>
            <button
              className="btn btn-secondary"
              disabled={captureBusy}
              onClick={onImportClipboardImage}
            >
              {t.editorImportClipboardBtn}
            </button>
          </div>
          <p className="hint-line">{t.editorOfflineNote}</p>
        </div>
      ) : (
        <div className="editor-workspace">
          <div className="toolbar-groups">
            <div className="toolbar-group">
              <span className="toolbar-group-label">{t.editorGroupTools}</span>
              <button
                className={`btn btn-sm ${tool === "redact" ? "btn-primary" : "btn-secondary"}`}
                disabled={busy}
                onClick={() => {
                  setTool("redact");
                }}
              >
                {t.editorToolRedact}
              </button>
              <button
                className={`btn btn-sm ${tool === "crop" ? "btn-primary" : "btn-secondary"}`}
                disabled={busy}
                onClick={() => {
                  setTool("crop");
                }}
              >
                {t.editorToolCrop}
              </button>
              {cropRect && (
                <button
                  className="btn btn-sm btn-secondary"
                  disabled={busy}
                  onClick={() => {
                    cropVersionRef.current += 1;
                    setCropRect(null);
                    setRects([]);
                    commitUndoStack([]);
                    setOcrSuggestions([]);
                    setVisibleTiers(createDefaultVisibleTiers());
                  }}
                >
                  {t.editorResetCrop}
                </button>
              )}
              <select
                aria-label={t.editorMaskModeLabel}
                disabled={busy}
                value={mode}
                onChange={(e) => {
                  setMode(e.target.value as ImageMaskMode);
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
                className="btn btn-sm btn-secondary"
                disabled={busy}
                onClick={() => setFitToView((prev) => !prev)}
              >
                {fitToView ? t.editorZoomFit : t.editorZoomActual}
              </button>
            </div>

            <div className="toolbar-group">
              <span className="toolbar-group-label">{t.editorGroupDetect}</span>
              <button
                className="btn btn-sm btn-primary"
                disabled={busy}
                onClick={() => {
                  void handleRunOcr();
                }}
              >
                {t.editorRunOcr}
              </button>
            </div>

            <div className="toolbar-group">
              <span className="toolbar-group-label">{t.editorGroupFinish}</span>
              <button
                className="btn btn-sm btn-secondary"
                disabled={busy || (undoStack.length === 0 && rects.length === 0)}
                onClick={() => {
                  handleUndo();
                }}
              >
                {t.editorUndo}
              </button>
              <button
                className="btn btn-sm btn-danger"
                disabled={busy}
                onClick={() => void handleDiscard()}
              >
                {t.editorDiscard}
              </button>
              <button
                className="btn btn-sm btn-success"
                disabled={busy}
                onClick={() => void handleCommit()}
              >
                {t.editorCommit}
              </button>
            </div>
          </div>

          {ocrSuggestions.length > 0 && (
            <div className="ocr-tier-bar">
              <button
                className="btn btn-sm btn-warning"
                disabled={busy || visibleSuggestionCount === 0}
                onClick={handleApplyVisibleOcr}
              >
                {t.editorApplyVisibleOcr} ({visibleSuggestionCount})
              </button>
              {OCR_TIERS.map((tier) => (
                <div
                  key={tier}
                  className={`ocr-tier-chip ${visibleTiers[tier] ? "" : "ocr-tier-chip-inactive"}`}
                >
                  <label className="ocr-tier-toggle">
                    <input
                      type="checkbox"
                      disabled={busy}
                      checked={visibleTiers[tier]}
                      onChange={() => handleToggleTier(tier)}
                    />
                    <span className={`ocr-tier-dot ocr-tier-dot-${tier}`} />
                    <span>
                      {getTierLabel(tier)} ({tierCounts[tier]})
                    </span>
                  </label>
                  <button
                    className="btn btn-sm btn-secondary"
                    aria-label={`${getTierLabel(tier)} ${t.editorApplyTierBtn}`}
                    disabled={busy || !visibleTiers[tier] || tierCounts[tier] === 0}
                    onClick={() => handleApplyTier(tier)}
                  >
                    {t.editorApplyTierBtn}
                  </button>
                </div>
              ))}
            </div>
          )}

          <p className="hint-line">
            {t.editorShortcuts} / {t.editorOcrHint}
          </p>

          <div className="canvas-scroll">
            <canvas
              ref={canvasRef}
              tabIndex={-1}
              className={fitToView ? "redactor-canvas canvas-fit" : "redactor-canvas"}
              onMouseDown={handleMouseDown}
            />
          </div>
        </div>
      )}
    </section>
  );
}
