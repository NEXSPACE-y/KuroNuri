import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { UiMessages } from "../i18n/messages";
import { AppConfig, HardeningReport, ImageMaskMode, Language } from "../types";

interface Props {
  t: UiMessages;
  config: AppConfig;
  hardening: HardeningReport | null;
  onConfigUpdated: (cfg: AppConfig) => void;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onShowSnippingWarning: () => void;
}

export default function SettingsPanel({
  t,
  config,
  hardening,
  onConfigUpdated,
  onStatusMessage,
  onShowSnippingWarning,
}: Props) {
  const [draft, setDraft] = useState<AppConfig>(config);
  const [dictTerms, setDictTerms] = useState<string[]>([]);
  const [newTerm, setNewTerm] = useState("");

  useEffect(() => {
    setDraft(config);
  }, [config]);

  useEffect(() => {
    void invoke<string[]>("list_dict_entries")
      .then(setDictTerms)
      .catch((e) => onStatusMessage(String(e), true));
  }, [onStatusMessage]);

  const handleSaveConfig = async () => {
    try {
      const saved = await invoke<AppConfig>("update_config", { newConfig: draft });
      onConfigUpdated(saved);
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
        <div className="action-row">
          <input
            type="text"
            className="text-input"
            value={newTerm}
            onChange={(e) => setNewTerm(e.target.value)}
            placeholder={t.dictPlaceholder}
          />
          <button className="btn btn-primary" onClick={() => void handleAddTerm()}>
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
