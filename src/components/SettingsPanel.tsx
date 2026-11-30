import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getMessages, UiMessages } from "../i18n/messages";
import { AppConfig, DictStatusInfo, HardeningReport, ImageMaskMode, Language } from "../types";

interface Props {
  t: UiMessages;
  config: AppConfig;
  hardening: HardeningReport | null;
  onConfigUpdated: (cfg: AppConfig) => void;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onShowSnippingWarning: () => void;
  onWarningsUpdated: () => void;
}

function rgbaToHex(rgba: [number, number, number, number]): string {
  const toHex = (n: number) =>
    Math.max(0, Math.min(255, Math.round(n)))
      .toString(16)
      .padStart(2, "0");
  return `#${toHex(rgba[0])}${toHex(rgba[1])}${toHex(rgba[2])}`;
}

function hexToOpaqueRgba(hex: string): [number, number, number, number] {
  const clean = hex.replace("#", "");
  if (clean.length !== 6) return [0, 0, 0, 255];
  const r = parseInt(clean.slice(0, 2), 16) || 0;
  const g = parseInt(clean.slice(2, 4), 16) || 0;
  const b = parseInt(clean.slice(4, 6), 16) || 0;
  return [r, g, b, 255];
}

function mergeExternalConfig(
  prev: AppConfig,
  next: AppConfig,
  dirtyKeys: ReadonlySet<keyof AppConfig>
): AppConfig {
  return {
    language: dirtyKeys.has("language") ? prev.language : next.language,
    capture_hotkey: dirtyKeys.has("capture_hotkey") ? prev.capture_hotkey : next.capture_hotkey,
    text_mask_hotkey: dirtyKeys.has("text_mask_hotkey")
      ? prev.text_mask_hotkey
      : next.text_mask_hotkey,
    unmask_hotkey: dirtyKeys.has("unmask_hotkey") ? prev.unmask_hotkey : next.unmask_hotkey,
    vault_ttl_secs: dirtyKeys.has("vault_ttl_secs") ? prev.vault_ttl_secs : next.vault_ttl_secs,
    clipboard_auto_clear_secs: dirtyKeys.has("clipboard_auto_clear_secs")
      ? prev.clipboard_auto_clear_secs
      : next.clipboard_auto_clear_secs,
    default_image_mask_mode: dirtyKeys.has("default_image_mask_mode")
      ? prev.default_image_mask_mode
      : next.default_image_mask_mode,
    solid_fill_rgba: dirtyKeys.has("solid_fill_rgba") ? prev.solid_fill_rgba : next.solid_fill_rgba,
    dummy_mosaic_block_size: dirtyKeys.has("dummy_mosaic_block_size")
      ? prev.dummy_mosaic_block_size
      : next.dummy_mosaic_block_size,
    snipping_watch_enabled: dirtyKeys.has("snipping_watch_enabled")
      ? prev.snipping_watch_enabled
      : next.snipping_watch_enabled,
    snipping_autosave_warned: dirtyKeys.has("snipping_autosave_warned")
      ? prev.snipping_autosave_warned
      : next.snipping_autosave_warned,
    ai_timeout_ms: dirtyKeys.has("ai_timeout_ms") ? prev.ai_timeout_ms : next.ai_timeout_ms,
    ai_caution_threshold: dirtyKeys.has("ai_caution_threshold")
      ? prev.ai_caution_threshold
      : next.ai_caution_threshold,
    max_ai_input_bytes: dirtyKeys.has("max_ai_input_bytes")
      ? prev.max_ai_input_bytes
      : next.max_ai_input_bytes,
  };
}

export default function SettingsPanel({
  t,
  config,
  hardening,
  onConfigUpdated,
  onStatusMessage,
  onShowSnippingWarning,
  onWarningsUpdated,
}: Props) {
  const [draft, setDraft] = useState<AppConfig>(config);
  const [thresholdInput, setThresholdInput] = useState<string>(String(config.ai_caution_threshold));
  const [dictTerms, setDictTerms] = useState<string[]>([]);
  const [dictStatus, setDictStatus] = useState<DictStatusInfo | null>(null);
  const [newTerm, setNewTerm] = useState("");
  const [busy, setBusy] = useState(false);

  const mountedRef = useRef(true);
  const dictEpochRef = useRef(0);
  const dirtyKeysRef = useRef<Set<keyof AppConfig>>(new Set());

  const patchDraft = <K extends keyof AppConfig>(key: K, value: AppConfig[K]) => {
    dirtyKeysRef.current.add(key);
    setDraft((prev) => ({ ...prev, [key]: value }));
  };

  useEffect(() => {
    setDraft((prev) => mergeExternalConfig(prev, config, dirtyKeysRef.current));
    if (!dirtyKeysRef.current.has("ai_caution_threshold")) {
      setThresholdInput(String(config.ai_caution_threshold));
    }
  }, [config]);

  const refreshDict = useCallback(async () => {
    const epoch = ++dictEpochRef.current;
    try {
      const [status, list] = await Promise.all([
        invoke<DictStatusInfo>("get_dict_status"),
        invoke<string[]>("list_dict_entries"),
      ]);
      if (
        !mountedRef.current ||
        dictEpochRef.current !== epoch ||
        document.visibilityState === "hidden"
      ) {
        return;
      }
      setDictStatus(status);
      setDictTerms(list);
    } catch (e) {
      if (mountedRef.current && dictEpochRef.current === epoch) {
        onStatusMessage(String(e), true);
      }
    }
  }, [onStatusMessage]);

  useEffect(() => {
    mountedRef.current = true;
    void refreshDict();

    const clearDictView = () => {
      dictEpochRef.current += 1;
      setDictTerms([]);
      setNewTerm("");
    };
    const onVisibilityChange = () => {
      if (document.visibilityState === "hidden") {
        clearDictView();
      } else if (document.visibilityState === "visible") {
        void refreshDict();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    const unlistenHidden = listen<boolean>("kuronuri://window-hidden", () => {
      clearDictView();
    });
    const unlistenShown = listen<boolean>("kuronuri://window-shown", () => {
      void refreshDict();
    });
    return () => {
      mountedRef.current = false;
      dictEpochRef.current += 1;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      void unlistenHidden.then((fn) => fn());
      void unlistenShown.then((fn) => fn());
      setDictTerms([]);
      setNewTerm("");
    };
  }, [refreshDict]);

  const validateDraft = (d: AppConfig): string | null => {
    const isEn = config.language === "en";
    if (!Number.isInteger(d.vault_ttl_secs) || d.vault_ttl_secs < 1 || d.vault_ttl_secs > 86400) {
      return isEn
        ? "RAM Vault TTL must be an integer between 1 and 86400."
        : "RAM Vault 有効期限は 1〜86400 の整数で指定してください。";
    }
    if (
      !Number.isInteger(d.clipboard_auto_clear_secs) ||
      d.clipboard_auto_clear_secs < 1 ||
      d.clipboard_auto_clear_secs > 3600
    ) {
      return isEn
        ? "Clipboard Auto-Clear must be an integer between 1 and 3600."
        : "明示コピー自動消去は 1〜3600 の整数で指定してください。";
    }
    if (!Number.isInteger(d.ai_timeout_ms) || d.ai_timeout_ms < 10 || d.ai_timeout_ms > 10000) {
      return isEn
        ? "Detector AI Timeout must be an integer between 10 and 10000 ms."
        : "判定AI タイムアウトは 10〜10000 ms の整数で指定してください。";
    }
    if (
      !Number.isFinite(d.ai_caution_threshold) ||
      d.ai_caution_threshold < 0.01 ||
      d.ai_caution_threshold > 1.0
    ) {
      return isEn
        ? "Detector AI Caution Threshold must be between 0.01 and 1.0."
        : "判定AI Caution 閾値は 0.01〜1.0 の有限値で指定してください。";
    }
    if (
      !Number.isInteger(d.dummy_mosaic_block_size) ||
      d.dummy_mosaic_block_size < 4 ||
      d.dummy_mosaic_block_size > 128
    ) {
      return isEn
        ? "Dummy Mosaic Block Size must be an integer between 4 and 128."
        : "ダミーモザイク ブロックサイズは 4〜128 の整数で指定してください。";
    }
    return null;
  };

  const handleResetCorruptedDict = async () => {
    if (busy) return;
    const epoch = ++dictEpochRef.current;
    setBusy(true);
    try {
      const list = await invoke<string[]>("reset_corrupted_dict");
      const status = await invoke<DictStatusInfo>("get_dict_status");
      if (mountedRef.current && dictEpochRef.current === epoch) {
        setDictTerms(list);
        setDictStatus(status);
      }
      onWarningsUpdated();
      onStatusMessage(t.dictResetDoneMsg);
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleSaveConfig = async () => {
    if (busy) return;
    const errMsg = validateDraft(draft);
    if (errMsg) {
      onStatusMessage(errMsg, true);
      return;
    }
    setBusy(true);
    try {
      const saved = await invoke<AppConfig>("update_config", { newConfig: draft });
      dirtyKeysRef.current.clear();
      if (mountedRef.current) {
        setDraft(saved);
        setThresholdInput(String(saved.ai_caution_threshold));
      }
      onConfigUpdated(saved);
      onWarningsUpdated();
      if (saved.snipping_watch_enabled && !saved.snipping_autosave_warned) {
        onShowSnippingWarning();
      }
      onStatusMessage(getMessages(saved.language).settingsSavedMsg);
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleAddTerm = async () => {
    if (busy || !newTerm.trim()) return;
    const epoch = ++dictEpochRef.current;
    setBusy(true);
    try {
      const list = await invoke<string[]>("add_dict_entry", { term: newTerm });
      if (
        mountedRef.current &&
        dictEpochRef.current === epoch &&
        document.visibilityState !== "hidden"
      ) {
        setDictTerms(list);
      }
      setNewTerm("");
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleRemoveTerm = async (term: string) => {
    if (busy || dictStatus?.corrupted) return;
    const epoch = ++dictEpochRef.current;
    setBusy(true);
    try {
      const list = await invoke<string[]>("remove_dict_entry", { term });
      if (
        mountedRef.current &&
        dictEpochRef.current === epoch &&
        document.visibilityState !== "hidden"
      ) {
        setDictTerms(list);
      }
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      if (mountedRef.current) setBusy(false);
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
              disabled={busy}
              value={draft.language}
              onChange={(e) => patchDraft("language", e.target.value as Language)}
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
              disabled={busy}
              value={draft.capture_hotkey}
              onChange={(e) => patchDraft("capture_hotkey", e.target.value)}
              spellCheck={false}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
            />
          </label>
          <label>
            <span>{t.settingsTextMaskHotkey}</span>
            <input
              type="text"
              className="hotkey-input"
              disabled={busy}
              value={draft.text_mask_hotkey}
              onChange={(e) => patchDraft("text_mask_hotkey", e.target.value)}
              spellCheck={false}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
            />
          </label>
          <label>
            <span>{t.settingsUnmaskHotkey}</span>
            <input
              type="text"
              className="hotkey-input"
              disabled={busy}
              value={draft.unmask_hotkey}
              onChange={(e) => patchDraft("unmask_hotkey", e.target.value)}
              spellCheck={false}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
            />
          </label>
          <label>
            <span>{t.settingsVaultTtl}</span>
            <input
              type="number"
              min={1}
              max={86400}
              disabled={busy}
              value={Number.isFinite(draft.vault_ttl_secs) ? draft.vault_ttl_secs : ""}
              onChange={(e) => {
                const raw = e.target.value;
                patchDraft("vault_ttl_secs", raw === "" ? Number.NaN : Number(raw));
              }}
            />
          </label>
          <label>
            <span>{t.settingsClipAutoClear}</span>
            <input
              type="number"
              min={1}
              max={3600}
              disabled={busy}
              value={
                Number.isFinite(draft.clipboard_auto_clear_secs)
                  ? draft.clipboard_auto_clear_secs
                  : ""
              }
              onChange={(e) => {
                const raw = e.target.value;
                patchDraft("clipboard_auto_clear_secs", raw === "" ? Number.NaN : Number(raw));
              }}
            />
          </label>
          <label>
            <span>{t.settingsAiTimeoutMs}</span>
            <input
              type="number"
              min={10}
              max={10000}
              disabled={busy}
              value={Number.isFinite(draft.ai_timeout_ms) ? draft.ai_timeout_ms : ""}
              onChange={(e) => {
                const raw = e.target.value;
                patchDraft("ai_timeout_ms", raw === "" ? Number.NaN : Number(raw));
              }}
            />
          </label>
          <label>
            <span>{t.settingsAiCautionThreshold}</span>
            <input
              type="text"
              inputMode="decimal"
              className="threshold-input"
              disabled={busy}
              value={thresholdInput}
              onChange={(e) => {
                const raw = e.target.value;
                setThresholdInput(raw);
                const trimmed = raw.trim();
                const parsed = trimmed === "" ? Number.NaN : Number(trimmed);
                patchDraft("ai_caution_threshold", Number.isFinite(parsed) ? parsed : Number.NaN);
              }}
            />
          </label>
          <label>
            <span>{t.settingsDefaultMaskMode}</span>
            <select
              disabled={busy}
              value={draft.default_image_mask_mode}
              onChange={(e) =>
                patchDraft("default_image_mask_mode", e.target.value as ImageMaskMode)
              }
            >
              <option value="solid">{t.editorModeSolid}</option>
              <option value="dummy_mosaic">{t.editorModeMosaic}</option>
            </select>
          </label>
          <label>
            <span>{t.settingsSolidFillColor}</span>
            <input
              type="color"
              disabled={busy}
              value={rgbaToHex(draft.solid_fill_rgba)}
              onChange={(e) => patchDraft("solid_fill_rgba", hexToOpaqueRgba(e.target.value))}
              aria-label={t.settingsSolidFillColor}
            />
          </label>
          <label>
            <span>{t.settingsBlockSize}</span>
            <input
              type="number"
              min={4}
              max={128}
              disabled={busy}
              value={
                Number.isFinite(draft.dummy_mosaic_block_size) ? draft.dummy_mosaic_block_size : ""
              }
              onChange={(e) => {
                const raw = e.target.value;
                patchDraft("dummy_mosaic_block_size", raw === "" ? Number.NaN : Number(raw));
              }}
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={busy}
              checked={draft.snipping_watch_enabled}
              onChange={(e) => patchDraft("snipping_watch_enabled", e.target.checked)}
            />
            <span>{t.settingsSnippingWatch}</span>
          </label>
        </div>
        <div className="action-row">
          <button className="btn btn-primary" disabled={busy} onClick={() => void handleSaveConfig()}>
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
              disabled={busy}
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
            disabled={busy || Boolean(dictStatus?.corrupted)}
            spellCheck={false}
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
          />
          <button
            className="btn btn-primary"
            disabled={busy || Boolean(dictStatus?.corrupted)}
            onClick={() => void handleAddTerm()}
          >
            {t.dictAddBtn}
          </button>
        </div>
        <ul className="dict-list">
          {dictTerms.map((term) => (
            <li key={term}>
              <span>{term}</span>
              <button
                className="btn btn-danger btn-sm"
                disabled={busy || Boolean(dictStatus?.corrupted)}
                onClick={() => void handleRemoveTerm(term)}
              >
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
