import { type MouseEvent, useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { UiMessages } from "../i18n/messages";
import { VaultStatsInfo } from "../types";

const VIEWER_AUTO_CLEAR_SECS = 60;

interface Props {
  t: UiMessages;
  vaultStats: VaultStatsInfo | null;
  vaultClearSeq: number;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onVaultUpdated: () => void;
}

export default function UnmaskViewer({
  t,
  vaultStats,
  vaultClearSeq,
  onStatusMessage,
  onVaultUpdated,
}: Props) {
  const [maskedInput, setMaskedInput] = useState("");
  const [oneTimeConfirmed, setOneTimeConfirmed] = useState(false);
  const [unmaskedText, setUnmaskedText] = useState("");
  const [viewerCountdown, setViewerCountdown] = useState<number>(0);
  const [countdown, setCountdown] = useState<number>(0);
  const [busy, setBusy] = useState(false);

  const lastWipedGenRef = useRef<number | null>(null);
  const prevClearSeqRef = useRef<number>(vaultClearSeq);
  const hasUnmaskedRef = useRef<boolean>(false);
  const clearEpochRef = useRef<number>(0);
  const mountedRef = useRef<boolean>(true);
  const viewerDeadlineRef = useRef<number | null>(null);
  const clipDeadlineRef = useRef<number | null>(null);
  hasUnmaskedRef.current = Boolean(unmaskedText);

  const clearViewer = useCallback((alsoClearInput = false) => {
    clearEpochRef.current += 1;
    viewerDeadlineRef.current = null;
    setUnmaskedText("");
    setViewerCountdown(0);
    setOneTimeConfirmed(false);
    if (alsoClearInput) {
      setMaskedInput("");
    }
  }, []);

  const syncDeadlinesFromClock = useCallback(() => {
    const now = Date.now();
    const viewerDeadline = viewerDeadlineRef.current;
    if (viewerDeadline !== null) {
      const remViewer = Math.ceil((viewerDeadline - now) / 1000);
      if (remViewer <= 0) {
        if (hasUnmaskedRef.current || viewerDeadlineRef.current !== null) {
          clearViewer(false);
        }
      } else {
        setViewerCountdown(remViewer);
      }
    } else if (hasUnmaskedRef.current) {
      clearViewer(false);
    }

    const clipDeadline = clipDeadlineRef.current;
    if (clipDeadline !== null) {
      const remClip = Math.ceil((clipDeadline - now) / 1000);
      if (remClip <= 0) {
        clipDeadlineRef.current = null;
        setCountdown(0);
      } else {
        setCountdown(remClip);
      }
    }
  }, [clearViewer]);

  const hasClipCountdown = countdown > 0;
  const hasUnmasked = Boolean(unmaskedText);
  useEffect(() => {
    if (!hasUnmasked && !hasClipCountdown) return;
    syncDeadlinesFromClock();
    const timer = window.setInterval(syncDeadlinesFromClock, 250);
    const onResume = () => {
      if (document.visibilityState === "visible") {
        syncDeadlinesFromClock();
      }
    };
    window.addEventListener("focus", onResume);
    document.addEventListener("visibilitychange", onResume);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onResume);
      document.removeEventListener("visibilitychange", onResume);
    };
  }, [hasUnmasked, hasClipCountdown, syncDeadlinesFromClock]);

  // Vault 即時消去ボタン・バックエンドクリア通知・TTL 満了時に表示平文・入力欄を連動消去 (C-02 UI / R12)
  useEffect(() => {
    if (vaultClearSeq !== prevClearSeqRef.current) {
      prevClearSeqRef.current = vaultClearSeq;
      clearViewer(true);
    }
  }, [vaultClearSeq, clearViewer]);

  useEffect(() => {
    if (!vaultStats) return;
    if (lastWipedGenRef.current === null) {
      lastWipedGenRef.current = vaultStats.wiped_generation;
      if (
        hasUnmaskedRef.current &&
        (vaultStats.entry_count === 0 || vaultStats.remaining_ttl_secs === 0)
      ) {
        clearViewer(false);
      }
      return;
    }
    const wipedIncreased = vaultStats.wiped_generation > lastWipedGenRef.current;
    lastWipedGenRef.current = vaultStats.wiped_generation;

    if (
      wipedIncreased ||
      (hasUnmaskedRef.current &&
        (vaultStats.entry_count === 0 || vaultStats.remaining_ttl_secs === 0))
    ) {
      clearViewer(wipedIncreased);
    }
  }, [vaultStats, clearViewer]);

  useEffect(() => {
    mountedRef.current = true;
    const onBlur = () => clearViewer(false);
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        clearViewer(true);
      }
    };
    const onBeforePrint = () => clearViewer(true);
    window.addEventListener("blur", onBlur);
    window.addEventListener("beforeprint", onBeforePrint);
    document.addEventListener("visibilitychange", onVisibilityChange);
    const unlistenHidden = listen<boolean>("kuronuri://window-hidden", () => {
      clearViewer(true);
    });
    const unlistenVaultCleared = listen<boolean>("kuronuri://vault-cleared", () => {
      clearViewer(true);
    });
    return () => {
      mountedRef.current = false;
      clearEpochRef.current += 1;
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("beforeprint", onBeforePrint);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      void unlistenHidden.then((fn) => fn());
      void unlistenVaultCleared.then((fn) => fn());
      viewerDeadlineRef.current = null;
      clipDeadlineRef.current = null;
      setMaskedInput("");
      setUnmaskedText("");
      setViewerCountdown(0);
      setOneTimeConfirmed(false);
    };
  }, [clearViewer]);

  const extractButtonRect = (e: MouseEvent<HTMLButtonElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    if (
      !Number.isFinite(r.left) ||
      !Number.isFinite(r.top) ||
      !Number.isFinite(r.width) ||
      !Number.isFinite(r.height) ||
      r.width < 4 ||
      r.height < 4
    ) {
      return null;
    }
    const vw = Math.max(4, window.innerWidth);
    const vh = Math.max(4, window.innerHeight);
    const left = Math.max(0, Math.min(vw - 4, r.left));
    const top = Math.max(0, Math.min(vh - 4, r.top));
    const right = Math.max(left + 4, Math.min(vw, r.right));
    const bottom = Math.max(top + 4, Math.min(vh, r.bottom));
    return {
      left,
      top,
      right,
      bottom,
      device_pixel_ratio: window.devicePixelRatio || 1,
    };
  };

  const handleReveal = async (e: MouseEvent<HTMLButtonElement>) => {
    if (!maskedInput.trim() || !oneTimeConfirmed || busy) return;
    const buttonRect = extractButtonRect(e);
    if (!buttonRect) return;
    const epoch = clearEpochRef.current;
    setBusy(true);
    try {
      const restored = await invoke<string>("unmask_text_in_viewer", {
        maskedText: maskedInput,
        oneTimeConfirmed,
        buttonRect,
      });
      onVaultUpdated();
      if (
        !mountedRef.current ||
        clearEpochRef.current !== epoch ||
        document.visibilityState === "hidden" ||
        !document.hasFocus()
      ) {
        if (mountedRef.current) {
          setOneTimeConfirmed(false);
        }
        return;
      }
      viewerDeadlineRef.current = Date.now() + VIEWER_AUTO_CLEAR_SECS * 1000;
      setUnmaskedText(restored);
      setViewerCountdown(VIEWER_AUTO_CLEAR_SECS);
      setOneTimeConfirmed(false);
    } catch (err) {
      onVaultUpdated();
      if (mountedRef.current) {
        clearViewer(false);
        onStatusMessage(String(err), true);
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  };

  const handleCopy = async (e: MouseEvent<HTMLButtonElement>) => {
    if (!maskedInput.trim() || !oneTimeConfirmed || busy) return;
    const buttonRect = extractButtonRect(e);
    if (!buttonRect) return;
    const epoch = clearEpochRef.current;
    setBusy(true);
    try {
      const secs = await invoke<number>("copy_unmasked_with_auto_clear", {
        maskedText: maskedInput,
        oneTimeConfirmed,
        buttonRect,
      });
      onVaultUpdated();
      if (!mountedRef.current) return;
      clipDeadlineRef.current = Date.now() + secs * 1000;
      setCountdown(secs);
      if (clearEpochRef.current === epoch) {
        setOneTimeConfirmed(false);
      }
    } catch (err) {
      onVaultUpdated();
      if (mountedRef.current) {
        clearViewer(false);
        onStatusMessage(String(err), true);
      }
    } finally {
      if (mountedRef.current) {
        setBusy(false);
      }
    }
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>{t.unmaskTitle}</h2>
        <p className="muted">{t.unmaskDesc}</p>
      </div>

      <div className="step-guide">
        <span className="step-chip">{t.unmaskStep1}</span>
        <span className="step-arrow" aria-hidden="true">→</span>
        <span className="step-chip">{t.unmaskStep2}</span>
        <span className="step-arrow" aria-hidden="true">→</span>
        <span className="step-chip">{t.unmaskStep3}</span>
      </div>

      {vaultStats !== null && vaultStats.entry_count === 0 && (
        <div className="info-banner">{t.unmaskEmptyVaultHint}</div>
      )}

      <div className="warning-banner">{t.unmaskWarningBanner}</div>

      <textarea
        className="text-box"
        aria-label={t.unmaskInputLabel}
        rows={6}
        disabled={busy}
        value={maskedInput}
        onChange={(e) => {
          setMaskedInput(e.target.value);
          if (hasUnmaskedRef.current || viewerDeadlineRef.current !== null || oneTimeConfirmed) {
            clearViewer(false);
          }
        }}
        placeholder={t.unmaskPlaceholder}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
      />

      <label className="checkbox-row">
        <input
          type="checkbox"
          disabled={busy}
          checked={oneTimeConfirmed}
          onChange={(e) => setOneTimeConfirmed(e.target.checked)}
        />
        <span>{t.unmaskOneTimeCheck}</span>
      </label>

      <div className="action-row">
        <button
          className="btn btn-primary"
          disabled={busy || !oneTimeConfirmed || !maskedInput.trim()}
          onClick={(e) => void handleReveal(e)}
        >
          {t.unmaskRevealBtn}
        </button>
        <button
          className="btn btn-warning"
          disabled={busy || !oneTimeConfirmed || !maskedInput.trim()}
          onClick={(e) => void handleCopy(e)}
        >
          {t.unmaskCopyBtn}
        </button>
        {countdown > 0 && (
          <span className="badge-countdown">
            {t.unmaskAutoClearCountdown}: {countdown}s
          </span>
        )}
      </div>

      {unmaskedText && (
        <div className="result-card fortified-viewer">
          <div className="result-meta result-meta-row">
            <strong>{t.unmaskViewerLabel}</strong>
            <div className="action-row">
              {viewerCountdown > 0 && (
                <span className="badge-countdown">
                  {t.unmaskViewerAutoClearCountdown}: {viewerCountdown}s
                </span>
              )}
              <button className="btn btn-secondary btn-sm" onClick={() => clearViewer(false)}>
                {t.unmaskClearViewerBtn}
              </button>
            </div>
          </div>
          <pre
            className="viewer-pre"
            onCopy={(e) => e.preventDefault()}
            onCut={(e) => e.preventDefault()}
            onContextMenu={(e) => e.preventDefault()}
          >
            {unmaskedText}
          </pre>
        </div>
      )}
    </section>
  );
}
