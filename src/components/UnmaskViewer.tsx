import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { UiMessages } from "../i18n/messages";

const VIEWER_AUTO_CLEAR_SECS = 30;

interface Props {
  t: UiMessages;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onVaultUpdated: () => void;
}

export default function UnmaskViewer({ t, onStatusMessage, onVaultUpdated }: Props) {
  const [maskedInput, setMaskedInput] = useState("");
  const [oneTimeConfirmed, setOneTimeConfirmed] = useState(false);
  const [unmaskedText, setUnmaskedText] = useState("");
  const [viewerCountdown, setViewerCountdown] = useState<number>(0);
  const [countdown, setCountdown] = useState<number>(0);
  const [busy, setBusy] = useState(false);

  const clearViewer = useCallback(() => {
    setUnmaskedText("");
    setViewerCountdown(0);
    setOneTimeConfirmed(false);
  }, []);

  useEffect(() => {
    if (countdown <= 0) return;
    const timer = window.setInterval(() => {
      setCountdown((c) => Math.max(0, c - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [countdown]);

  useEffect(() => {
    if (viewerCountdown <= 0) {
      if (unmaskedText) {
        setUnmaskedText("");
        setOneTimeConfirmed(false);
      }
      return;
    }
    const timer = window.setInterval(() => {
      setViewerCountdown((c) => {
        if (c <= 1) {
          setUnmaskedText("");
          setOneTimeConfirmed(false);
          return 0;
        }
        return c - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [viewerCountdown, unmaskedText]);

  useEffect(() => {
    const onBlur = () => clearViewer();
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        clearViewer();
      }
    };
    window.addEventListener("blur", onBlur);
    document.addEventListener("visibilitychange", onVisibilityChange);
    const unlistenPromise = listen<boolean>("kuronuri://window-hidden", () => {
      clearViewer();
    });
    return () => {
      window.removeEventListener("blur", onBlur);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      void unlistenPromise.then((fn) => fn());
      setUnmaskedText("");
      setViewerCountdown(0);
      setOneTimeConfirmed(false);
    };
  }, [clearViewer]);

  const handleReveal = async () => {
    if (!maskedInput.trim() || !oneTimeConfirmed || busy) return;
    setBusy(true);
    try {
      const restored = await invoke<string>("unmask_text_in_viewer", {
        maskedText: maskedInput,
        oneTimeConfirmed,
      });
      setUnmaskedText(restored);
      setViewerCountdown(VIEWER_AUTO_CLEAR_SECS);
      setOneTimeConfirmed(false);
      onVaultUpdated();
    } catch (e) {
      clearViewer();
      onStatusMessage(String(e), true);
    } finally {
      setBusy(false);
    }
  };

  const handleCopy = async () => {
    if (!maskedInput.trim() || !oneTimeConfirmed || busy) return;
    setBusy(true);
    try {
      const secs = await invoke<number>("copy_unmasked_with_auto_clear", {
        maskedText: maskedInput,
        oneTimeConfirmed,
      });
      setOneTimeConfirmed(false);
      setCountdown(secs);
      onVaultUpdated();
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>{t.unmaskTitle}</h2>
        <p className="muted">{t.unmaskDesc}</p>
      </div>

      <div className="warning-banner">{t.unmaskWarningBanner}</div>

      <textarea
        className="text-box"
        rows={6}
        value={maskedInput}
        onChange={(e) => setMaskedInput(e.target.value)}
        placeholder={t.unmaskPlaceholder}
      />

      <label className="checkbox-row">
        <input
          type="checkbox"
          checked={oneTimeConfirmed}
          onChange={(e) => setOneTimeConfirmed(e.target.checked)}
        />
        <span>{t.unmaskOneTimeCheck}</span>
      </label>

      <div className="action-row">
        <button
          className="btn btn-primary"
          disabled={busy || !oneTimeConfirmed}
          onClick={() => void handleReveal()}
        >
          {t.unmaskRevealBtn}
        </button>
        <button
          className="btn btn-warning"
          disabled={busy || !oneTimeConfirmed}
          onClick={() => void handleCopy()}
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
              <button className="btn btn-secondary btn-sm" onClick={clearViewer}>
                {t.unmaskClearViewerBtn}
              </button>
            </div>
          </div>
          <pre className="viewer-pre">{unmaskedText}</pre>
        </div>
      )}
    </section>
  );
}
