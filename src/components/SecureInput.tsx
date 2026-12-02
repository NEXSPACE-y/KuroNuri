import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { UiMessages } from "../i18n/messages";
import { TextMaskResponse } from "../types";

const SECURE_INPUT_IDLE_CLEAR_MS = 60_000;

interface Props {
  t: UiMessages;
  clipBusy: boolean;
  vaultClearSeq: number;
  onMaskClipboard: () => void;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onVaultUpdated: () => void;
}

export default function SecureInput({
  t,
  clipBusy,
  vaultClearSeq,
  onMaskClipboard,
  onStatusMessage,
  onVaultUpdated,
}: Props) {
  const [rawInput, setRawInput] = useState("");
  const [result, setResult] = useState<TextMaskResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const clearEpochRef = useRef(0);
  const mountedRef = useRef(true);
  const prevClearSeqRef = useRef(vaultClearSeq);
  const idleDeadlineRef = useRef<number | null>(null);

  const clearInputs = useCallback(() => {
    clearEpochRef.current += 1;
    idleDeadlineRef.current = null;
    setRawInput("");
    setResult(null);
  }, []);

  useEffect(() => {
    if (vaultClearSeq !== prevClearSeqRef.current) {
      prevClearSeqRef.current = vaultClearSeq;
      clearInputs();
    }
  }, [vaultClearSeq, clearInputs]);

  useEffect(() => {
    mountedRef.current = true;
    const onBlur = () => {
      clearInputs();
    };
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        clearInputs();
      }
    };
    window.addEventListener("blur", onBlur);
    document.addEventListener("visibilitychange", onVisibilityChange);
    const unlistenHidden = listen<boolean>("kuronuri://window-hidden", () => {
      clearInputs();
    });
    const unlistenVaultCleared = listen<boolean>("kuronuri://vault-cleared", () => {
      clearInputs();
    });
    return () => {
      mountedRef.current = false;
      clearEpochRef.current += 1;
      idleDeadlineRef.current = null;
      window.removeEventListener("blur", onBlur);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      void unlistenHidden.then((fn) => fn());
      void unlistenVaultCleared.then((fn) => fn());
      setRawInput("");
      setResult(null);
    };
  }, [clearInputs]);

  const hasSensitiveContent = Boolean(rawInput || result);
  useEffect(() => {
    if (!hasSensitiveContent) {
      idleDeadlineRef.current = null;
      return;
    }
    idleDeadlineRef.current = Date.now() + SECURE_INPUT_IDLE_CLEAR_MS;
    const checkIdle = () => {
      if (idleDeadlineRef.current !== null && Date.now() >= idleDeadlineRef.current) {
        clearInputs();
      }
    };
    const onResume = () => {
      if (document.visibilityState === "visible") {
        checkIdle();
      }
    };
    const timer = window.setInterval(checkIdle, 1000);
    window.addEventListener("focus", onResume);
    document.addEventListener("visibilitychange", onResume);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onResume);
      document.removeEventListener("visibilitychange", onResume);
    };
  }, [hasSensitiveContent, rawInput, result, clearInputs]);

  const runMask = async (copyToClipboard: boolean) => {
    if (!rawInput.trim() || busy) return;
    const epoch = clearEpochRef.current;
    setBusy(true);
    try {
      const res = await invoke<TextMaskResponse>("mask_text_direct", {
        rawText: rawInput,
        copyToClipboard,
      });
      // バックエンド Vault は完了済みのため、アンマウントやクリアに関わらず親 Vault 統計を更新する
      onVaultUpdated();
      if (
        !mountedRef.current ||
        clearEpochRef.current !== epoch ||
        document.visibilityState === "hidden"
      ) {
        return;
      }
      setResult(res);
      if (copyToClipboard) {
        setRawInput("");
      }
      if (copyToClipboard) {
        onStatusMessage(`${t.secureMaskedCount}: ${res.masked_count}`);
      }
    } catch (e) {
      if (mountedRef.current && clearEpochRef.current === epoch) {
        setResult(null);
        onStatusMessage(String(e), true);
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
        <h2>{t.secureTitle}</h2>
        <p className="muted">{t.secureDesc}</p>
      </div>

      <div className="step-guide">
        <span className="step-chip">{t.secureStep1}</span>
        <span className="step-arrow" aria-hidden="true">→</span>
        <span className="step-chip">{t.secureStep2}</span>
        <span className="step-arrow" aria-hidden="true">→</span>
        <span className="step-chip">{t.secureStep3}</span>
      </div>

      <div className="quick-clip-card">
        <div>
          <strong>{t.secureQuickClipTitle}</strong>
          <p className="muted">{t.secureQuickClipDesc}</p>
        </div>
        <button
          className="btn btn-secondary"
          disabled={busy || clipBusy}
          onClick={onMaskClipboard}
        >
          {t.quickMaskClipBtn}
        </button>
      </div>

      <textarea
        className="text-box"
        aria-label={t.secureInputLabel}
        rows={7}
        disabled={busy}
        value={rawInput}
        onChange={(e) => {
          clearEpochRef.current += 1;
          setRawInput(e.target.value);
          setResult(null);
        }}
        placeholder={t.securePlaceholder}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
      />

      <div className="action-row">
        <button
          className="btn btn-primary"
          disabled={busy || !rawInput.trim()}
          onClick={() => void runMask(true)}
        >
          {t.secureRunAndCopy}
        </button>
        <button
          className="btn btn-secondary"
          disabled={busy || !rawInput.trim()}
          onClick={() => void runMask(false)}
        >
          {t.secureRunMask}
        </button>
        <button
          className="btn btn-danger"
          disabled={busy || (!rawInput && !result)}
          onClick={clearInputs}
        >
          {t.secureClearInputBtn}
        </button>
      </div>

      {result && (
        <div className="result-card">
          <div className="result-meta">
            <strong>{t.secureOutputLabel}</strong>
            <span>
              {t.secureMaskedCount}: {result.masked_count} ({result.categories.join(", ") || "-"})
            </span>
          </div>
          <textarea
            className="text-box readonly"
            aria-label={t.secureOutputLabel}
            rows={7}
            readOnly
            value={result.masked_text}
            spellCheck={false}
            autoComplete="off"
          />
        </div>
      )}
    </section>
  );
}
