import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { UiMessages } from "../i18n/messages";
import { TextMaskResponse } from "../types";

interface Props {
  t: UiMessages;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onVaultUpdated: () => void;
}

export default function SecureInput({ t, onStatusMessage, onVaultUpdated }: Props) {
  const [rawInput, setRawInput] = useState("");
  const [result, setResult] = useState<TextMaskResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const clearEpochRef = useRef(0);

  const clearInputs = useCallback(() => {
    clearEpochRef.current += 1;
    setRawInput("");
    setResult(null);
  }, []);

  useEffect(() => {
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        clearInputs();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    const unlistenHidden = listen<boolean>("kuronuri://window-hidden", () => {
      clearInputs();
    });
    return () => {
      clearEpochRef.current += 1;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      void unlistenHidden.then((fn) => fn());
      setRawInput("");
      setResult(null);
    };
  }, [clearInputs]);

  const runMask = async (copyToClipboard: boolean) => {
    if (!rawInput.trim() || busy) return;
    const epoch = clearEpochRef.current;
    setBusy(true);
    try {
      const res = await invoke<TextMaskResponse>("mask_text_direct", {
        rawText: rawInput,
        copyToClipboard,
      });
      if (clearEpochRef.current !== epoch || document.visibilityState === "hidden") {
        return;
      }
      setResult(res);
      onVaultUpdated();
      if (copyToClipboard) {
        onStatusMessage(`${t.secureMaskedCount}: ${res.masked_count}`);
      }
    } catch (e) {
      if (clearEpochRef.current === epoch) {
        onStatusMessage(String(e), true);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>{t.secureTitle}</h2>
        <p className="muted">{t.secureDesc}</p>
      </div>

      <textarea
        className="text-box"
        rows={7}
        value={rawInput}
        onChange={(e) => setRawInput(e.target.value)}
        placeholder={t.securePlaceholder}
        spellCheck={false}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
      />

      <div className="action-row">
        <button className="btn btn-secondary" disabled={busy} onClick={() => void runMask(false)}>
          {t.secureRunMask}
        </button>
        <button className="btn btn-primary" disabled={busy} onClick={() => void runMask(true)}>
          {t.secureRunAndCopy}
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
