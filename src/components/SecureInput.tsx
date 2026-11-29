import { useState } from "react";
import { invoke } from "@tauri-apps/api/core";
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

  const runMask = async (copyToClipboard: boolean) => {
    if (!rawInput.trim() || busy) return;
    setBusy(true);
    try {
      const res = await invoke<TextMaskResponse>("mask_text_direct", {
        rawText: rawInput,
        copyToClipboard,
      });
      setResult(res);
      onVaultUpdated();
      if (copyToClipboard) {
        onStatusMessage(`${t.secureMaskedCount}: ${res.masked_count}`);
      }
    } catch (e) {
      onStatusMessage(String(e), true);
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
      />

      <div className="action-row">
        <button className="btn btn-secondary" disabled={busy} onClick={() => void runMask(false)}>
          {t.secureRunMask}
        </button>
        <button className="btn btn-primary" disabled={busy} onClick={() => void runMask(true)}>
          {t.secureRunAndCopy}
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
          <textarea className="text-box readonly" rows={7} readOnly value={result.masked_text} />
        </div>
      )}
    </section>
  );
}
