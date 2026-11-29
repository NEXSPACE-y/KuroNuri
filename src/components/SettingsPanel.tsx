import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { UiMessages } from "../i18n/messages";
import { AppConfig, DictStatusInfo, HardeningReport, ImageMaskMode, Language } from "../types";

interface Props {
  t: UiMessages;
  config: AppConfig;
  hardening: HardeningReport | null;
  startupWarnings: string[];
  onConfigUpdated: (cfg: AppConfig) => void;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onShowSnippingWarning: () => void;
  onWarningsUpdated: () => void;
}

export default function SettingsPanel({
  t,
  config,
  hardening,
  startupWarnings,
  onConfigUpdated,
  onStatusMessage,
  onShowSnippingWarning,
  onWarningsUpdated,
}: Props) {
  const [draft, setDraft] = useState<AppConfig>(config);
  const [dictTerms, setDictTerms] = useState<string[]>([]);
  const [dictStatus, setDictStatus] = useState<DictStatusInfo | null>(null);
  const [newTerm, setNewTerm] = useState("");

  useEffect(() => {
    setDraft(config);
  }, [config]);

  useEffect(() => {
    void invoke<DictStatusInfo>("get_dict_status")
      .then(setDictStatus)
      .catch((e) => onStatusMessage(String(e), true));
    void invoke<string[]>("list_dict_entries")
      .then(setDictTerms)
      .catch((e) => onStatusMessage(String(e), true));
  }, [onStatusMessage]);

  const handleResetCorruptedDict = async () => {
    try {
      const list = await invoke<string[]>("reset_corrupted_dict");
      setDictTerms(list);
      const status = await invoke<DictStatusInfo>("get_dict_status");
      setDictStatus(status);
      onWarningsUpdated();
      onStatusMessage(t.dictResetDoneMsg);
    } catch (e) {
      onStatusMessage(String(e), true);
    }
  };

  const handleSaveConfig = async () => {
    try {
      const saved = await invoke<AppConfig>("update_config", { newConfig: draft });
      onConfigUpdated(saved);
      onWarningsUpdated();
      if (saved.snipping_watch_enabled && !saved.snipping_autosave_warned) {
        onShowSnippingWarning();
      }
      onStatusMessage(t.settingsSavedMsg);
    } catch (e) {
      onStatusMessage(String(e), true);
    }
  };

  const handleAddTerm = async () => {
    if (!newTerm.trim()) return;
    try {
      const list = await invoke<string[]>("add_dict_entry", { term: newTerm });
      setDictTerms(list);
      setNewTerm("");
    } catch (e) {
      onStatusMessage(String(e), true);
    }
  };

  const handleRemoveTerm = async (term: string) => {
    try {
      const list = await invoke<string[]>("remove_dict_entry", { term });
      setDictTerms(list);
    } catch (e) {
      onStatusMessage(String(e), true);
    }
  };

  const statusBadge = (ok: boolean) => (ok ? "ACTIVE" : "COMPAT_SKIP");

  return (
    <section className="panel settings-grid">
      {startupWarnings.length > 0 && (
        <div className="panel-card full-span">
          <div className="warning-banner">
            <strong>{t.startupWarningsTitle}</strong>
            <ul className="notes-list">
              {startupWarnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
      <div className="panel-card">
        <h3>{t.settingsGeneral}</h3>
        <div className="form-grid">
          <label>
            <span>{t.settingsLanguage}</span>
            <select
              value={draft.language}
              onChange={(e) => setDraft({ ...draft, language: e.target.value as Language })}
            >
              <option value="jp">日本語 (JP)</option>
              <option value="en">English (EN)</option>
            </select>
          </label>
          <label>
            <span>{t.settingsCaptureHotkey}</span>
            <input
              type="text"
              className="hotkey-input"
              value={draft.capture_hotkey}
              onChange={(e) => setDraft({ ...draft, capture_hotkey: e.target.value })}
            />
          </label>
          <label>
            <span>{t.settingsTextMaskHotkey}</span>
            <input
              type="text"
              className="hotkey-input"
              value={draft.text_mask_hotkey}
              onChange={(e) => setDraft({ ...draft, text_mask_hotkey: e.target.value })}
            />
          </label>
          <label>
            <span>{t.settingsUnmaskHotkey}</span>
            <input
              type="text"
              className="hotkey-input"
              value={draft.unmask_hotkey}
              onChange={(e) => setDraft({ ...draft, unmask_hotkey: e.target.value })}
            />
          </label>
          <label>
            <span>{t.settingsVaultTtl}</span>
            <input
              type="number"
              min={10}
              max={86400}
              value={draft.vault_ttl_secs}
              onChange={(e) => setDraft({ ...draft, vault_ttl_secs: Number(e.target.value) })}
            />
          </label>
          <label>
            <span>{t.settingsClipAutoClear}</span>
            <input
              type="number"
              min={5}
              max={3600}
              value={draft.clipboard_auto_clear_secs}
              onChange={(e) =>
                setDraft({ ...draft, clipboard_auto_clear_secs: Number(e.target.value) })
              }
            />
          </label>
          <label>
            <span>{t.settingsAiTimeoutMs}</span>
            <input
              type="number"
              min={10}
              max={10000}
              value={draft.ai_timeout_ms}
              onChange={(e) => setDraft({ ...draft, ai_timeout_ms: Number(e.target.value) })}
            />
          </label>
          <label>
            <span>{t.settingsAiCautionThreshold}</span>
            <input
              type="number"
              min={0.05}
              max={1.0}
              step={0.05}
              value={draft.ai_caution_threshold}
              onChange={(e) =>
                setDraft({ ...draft, ai_caution_threshold: Number(e.target.value) })
              }
            />
          </label>
          <label>
            <span>{t.settingsDefaultMaskMode}</span>
            <select
              value={draft.default_image_mask_mode}
              onChange={(e) =>
                setDraft({ ...draft, default_image_mask_mode: e.target.value as ImageMaskMode })
              }
            >
              <option value="solid">{t.editorModeSolid}</option>
              <option value="dummy_mosaic">{t.editorModeMosaic}</option>
            </select>
          </label>
          <label>
            <span>{t.settingsBlockSize}</span>
            <input
              type="number"
              min={4}
              max={128}
              value={draft.dummy_mosaic_block_size}
              onChange={(e) =>
                setDraft({ ...draft, dummy_mosaic_block_size: Number(e.target.value) })
              }
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={draft.snipping_watch_enabled}
              onChange={(e) => setDraft({ ...draft, snipping_watch_enabled: e.target.checked })}
            />
            <span>{t.settingsSnippingWatch}</span>
          </label>
        </div>
        <div className="action-row">
          <button className="btn btn-primary" onClick={() => void handleSaveConfig()}>
            {t.settingsSaveBtn}
          </button>
        </div>
      </div>

      <div className="panel-card">
        <h3>{t.dictTitle}</h3>
        <p className="muted">{t.dictDesc}</p>
        {dictStatus?.corrupted && (
          <div className="danger-banner">
            <p>{t.dictCorruptBanner}</p>
            {dictStatus.error && <p className="muted">{dictStatus.error}</p>}
            <button
              className="btn btn-danger btn-sm"
              onClick={() => void handleResetCorruptedDict()}
            >
              {t.dictResetCorruptBtn}
            </button>
          </div>
        )}
        <div className="action-row">
          <input
            type="text"
            className="text-input"
            value={newTerm}
            onChange={(e) => setNewTerm(e.target.value)}
            placeholder={t.dictPlaceholder}
            disabled={Boolean(dictStatus?.corrupted)}
          />
          <button
            className="btn btn-primary"
            disabled={Boolean(dictStatus?.corrupted)}
            onClick={() => void handleAddTerm()}
          >
            {t.dictAddBtn}
          </button>
        </div>
        <ul className="dict-list">
          {dictTerms.map((term) => (
            <li key={term}>
              <span>{term}</span>
              <button className="btn btn-danger btn-sm" onClick={() => void handleRemoveTerm(term)}>
                {t.dictDeleteBtn}
              </button>
            </li>
          ))}
        </ul>
      </div>

      {hardening && (
        <div className="panel-card full-span">
          <h3>{t.hardeningTitle}</h3>
          <div className="hardening-badges">
            <span>
              {t.hardeningCpuCap}: {hardening.cpu_affinity_applied ? "ACTIVE" : "OFF"} (
              {hardening.cpu_allowed_cores}/{hardening.cpu_total_cores} cores)
            </span>
            <span>
              {t.hardeningDacl}: {statusBadge(hardening.process_dacl_hardened)}
            </span>
            <span>
              {t.hardeningExtension}: {statusBadge(hardening.extension_point_disable)}
            </span>
            <span>
              {t.hardeningImageLoad}: {statusBadge(hardening.image_load_policy)}
            </span>
            <span>
              {t.hardeningSignature}: {statusBadge(hardening.signature_policy)}
            </span>
            <span>
              {t.hardeningAcg}: {statusBadge(hardening.dynamic_code_acg)}
            </span>
            <span>
              {t.hardeningWindowCapture}: {statusBadge(hardening.window_capture_excluded)}
            </span>
            <span>
              {t.hardeningPhysicalHooks}: {statusBadge(hardening.physical_hooks_active)}
            </span>
          </div>
          {hardening.notes.length > 0 && (
            <ul className="notes-list">
              {hardening.notes.map((n, idx) => (
                <li key={idx}>{n}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
