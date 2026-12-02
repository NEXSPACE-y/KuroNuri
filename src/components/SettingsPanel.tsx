import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getMessages, UiMessages } from "../i18n/messages";
import { AppConfig, DictStatusInfo, HardeningReport, ImageMaskMode, Language } from "../types";

interface Props {
  t: UiMessages;
  config: AppConfig;
  configLoaded: boolean;
  configLoadError: string | null;
  quickBusy: boolean;
  configSaveBusy: boolean;
  hardening: HardeningReport | null;
  onSaveConfig: (nextConfig: AppConfig) => Promise<AppConfig>;
  onRetryLoadConfig: () => void;
  onStatusMessage: (msg: string, isError?: boolean) => void;
  onShowSnippingWarning: () => void;
  onWarningsUpdated: () => void;
}

const CONFIG_KEYS: Array<keyof AppConfig> = [
  "language",
  "capture_hotkey",
  "text_mask_hotkey",
  "unmask_hotkey",
  "vault_ttl_secs",
  "clipboard_auto_clear_secs",
  "default_image_mask_mode",
  "solid_fill_rgba",
  "dummy_mosaic_block_size",
  "snipping_watch_enabled",
  "snipping_autosave_warned",
  "ai_timeout_ms",
  "ai_caution_threshold",
  "max_ai_input_bytes",
];

function isConfigFieldEqual<K extends keyof AppConfig>(
  a: AppConfig[K],
  b: AppConfig[K]
): boolean {
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, i) => v === b[i]);
  }
  return a === b;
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
  configLoaded,
  configLoadError,
  quickBusy,
  configSaveBusy,
  hardening,
  onSaveConfig,
  onRetryLoadConfig,
  onStatusMessage,
  onShowSnippingWarning,
  onWarningsUpdated,
}: Props) {
  const [draft, setDraft] = useState<AppConfig>(config);
  const [vaultTtlInput, setVaultTtlInput] = useState<string>(String(config.vault_ttl_secs));
  const [clipAutoClearInput, setClipAutoClearInput] = useState<string>(
    String(config.clipboard_auto_clear_secs)
  );
  const [aiTimeoutInput, setAiTimeoutInput] = useState<string>(String(config.ai_timeout_ms));
  const [thresholdInput, setThresholdInput] = useState<string>(String(config.ai_caution_threshold));
  const [blockSizeInput, setBlockSizeInput] = useState<string>(
    String(config.dummy_mosaic_block_size)
  );
  const [dictTerms, setDictTerms] = useState<string[]>([]);
  const [dictStatus, setDictStatus] = useState<DictStatusInfo | null>(null);
  const [newTerm, setNewTerm] = useState("");
  const [busy, setBusy] = useState(false);

  const mountedRef = useRef(true);
  const dictEpochRef = useRef(0);
  const dirtyKeysRef = useRef<Set<keyof AppConfig>>(new Set());
  const prevConfigRef = useRef<AppConfig>(config);

  const patchDraft = <K extends keyof AppConfig>(key: K, value: AppConfig[K]) => {
    if (isConfigFieldEqual(value, config[key])) {
      dirtyKeysRef.current.delete(key);
    } else {
      dirtyKeysRef.current.add(key);
    }
    setDraft((prev) => ({ ...prev, [key]: value }));
  };

  useEffect(() => {
    const prevExt = prevConfigRef.current;
    for (const key of CONFIG_KEYS) {
      if (!isConfigFieldEqual(prevExt[key], config[key])) {
        dirtyKeysRef.current.delete(key);
      }
    }
    prevConfigRef.current = config;

    setDraft((prev) => mergeExternalConfig(prev, config, dirtyKeysRef.current));
    if (!dirtyKeysRef.current.has("vault_ttl_secs")) {
      setVaultTtlInput(String(config.vault_ttl_secs));
    }
    if (!dirtyKeysRef.current.has("clipboard_auto_clear_secs")) {
      setClipAutoClearInput(String(config.clipboard_auto_clear_secs));
    }
    if (!dirtyKeysRef.current.has("ai_timeout_ms")) {
      setAiTimeoutInput(String(config.ai_timeout_ms));
    }
    if (!dirtyKeysRef.current.has("ai_caution_threshold")) {
      setThresholdInput(String(config.ai_caution_threshold));
    }
    if (!dirtyKeysRef.current.has("dummy_mosaic_block_size")) {
      setBlockSizeInput(String(config.dummy_mosaic_block_size));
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

  const parseStrictIntInRange = (raw: string, min: number, max: number): number | null => {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) return null;
    const num = Number(trimmed);
    if (!Number.isSafeInteger(num) || num < min || num > max) return null;
    return num;
  };

  const validateAndBuildDraft = (d: AppConfig): { next?: AppConfig; error?: string } => {
    const ttl = parseStrictIntInRange(vaultTtlInput, 1, 86400);
    if (ttl === null) return { error: t.valVaultTtl };

    const autoClear = parseStrictIntInRange(clipAutoClearInput, 1, 3600);
    if (autoClear === null) return { error: t.valClipAutoClear };

    const aiTimeout = parseStrictIntInRange(aiTimeoutInput, 10, 10000);
    if (aiTimeout === null) return { error: t.valAiTimeout };

    const thTrim = thresholdInput.trim();
    if (!/^\d+(\.\d+)?$/.test(thTrim)) return { error: t.valAiThreshold };
    const threshold = Number(thTrim);
    if (!Number.isFinite(threshold) || threshold < 0.01 || threshold > 1.0) {
      return { error: t.valAiThreshold };
    }

    const blockSize = parseStrictIntInRange(blockSizeInput, 4, 128);
    if (blockSize === null) return { error: t.valBlockSize };

    return {
      next: {
        ...d,
        vault_ttl_secs: ttl,
        clipboard_auto_clear_secs: autoClear,
        ai_timeout_ms: aiTimeout,
        ai_caution_threshold: threshold,
        dummy_mosaic_block_size: blockSize,
      },
    };
  };

  const handleResetCorruptedDict = async () => {
    if (busy) return;
    const epoch = ++dictEpochRef.current;
    setBusy(true);
    try {
      const list = await invoke<string[]>("reset_corrupted_dict");
      const status = await invoke<DictStatusInfo>("get_dict_status");
      if (mountedRef.current) {
        setDictStatus(status);
        if (dictEpochRef.current === epoch && document.visibilityState !== "hidden") {
          setDictTerms(list);
        }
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
    if (busy || quickBusy || configSaveBusy || !configLoaded) return;
    const { next, error } = validateAndBuildDraft(draft);
    if (error || !next) {
      onStatusMessage(error ?? t.valAiThreshold, true);
      return;
    }
    setBusy(true);
    try {
      const saved = await onSaveConfig(next);
      dirtyKeysRef.current.clear();
      if (mountedRef.current) {
        setDraft(saved);
        setVaultTtlInput(String(saved.vault_ttl_secs));
        setClipAutoClearInput(String(saved.clipboard_auto_clear_secs));
        setAiTimeoutInput(String(saved.ai_timeout_ms));
        setThresholdInput(String(saved.ai_caution_threshold));
        setBlockSizeInput(String(saved.dummy_mosaic_block_size));
      }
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
    if (busy || dictStatus === null || dictStatus.corrupted || !newTerm.trim()) return;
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
      if (mountedRef.current) {
        setNewTerm("");
      }
    } catch (e) {
      onStatusMessage(String(e), true);
    } finally {
      if (mountedRef.current) setBusy(false);
    }
  };

  const handleRemoveTerm = async (term: string) => {
    if (busy || dictStatus === null || dictStatus.corrupted) return;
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
  const configEditDisabled = busy || quickBusy || configSaveBusy || !configLoaded;
  const dictEditDisabled = busy || dictStatus === null || Boolean(dictStatus?.corrupted);

  return (
    <section className="panel settings-grid">
      <div className="panel-header full-span">
        <h2>{t.settingsTitle}</h2>
      </div>
      {!configLoaded && (
        <div className="danger-banner full-span">
          <p>{configLoadError ? `${t.configLoadErrorMsg} (${configLoadError})` : t.configLoadErrorMsg}</p>
          <div className="action-row">
            <button className="btn btn-secondary btn-sm" disabled={busy} onClick={onRetryLoadConfig}>
              {t.configReloadBtn}
            </button>
          </div>
        </div>
      )}
      <div className="panel-card">
        <h3>{t.settingsGeneral}</h3>
        <div className="form-grid">
          <label>
            <span>{t.settingsLanguage}</span>
            <select
              disabled={configEditDisabled}
              value={draft.language}
              onChange={(e) => patchDraft("language", e.target.value as Language)}
            >
              <option value="jp">日本語 (JP)</option>
              <option value="en">English (EN)</option>
            </select>
          </label>
          <label>
            <span>{t.settingsDefaultMaskMode}</span>
            <select
              disabled={configEditDisabled}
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
              disabled={configEditDisabled}
              value={rgbaToHex(draft.solid_fill_rgba)}
              onChange={(e) => patchDraft("solid_fill_rgba", hexToOpaqueRgba(e.target.value))}
              aria-label={t.settingsSolidFillColor}
            />
          </label>
          <label>
            <span>{t.settingsCaptureHotkey}</span>
            <input
              type="text"
              className="hotkey-input"
              disabled={configEditDisabled}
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
              disabled={configEditDisabled}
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
              disabled={configEditDisabled}
              value={draft.unmask_hotkey}
              onChange={(e) => patchDraft("unmask_hotkey", e.target.value)}
              spellCheck={false}
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
            />
          </label>
          <label className="checkbox-row">
            <input
              type="checkbox"
              disabled={configEditDisabled}
              checked={draft.snipping_watch_enabled}
              onChange={(e) => patchDraft("snipping_watch_enabled", e.target.checked)}
            />
            <span>{t.settingsSnippingWatch}</span>
          </label>
        </div>
        <div className="action-row">
          <button
            className="btn btn-primary"
            disabled={configEditDisabled}
            onClick={() => void handleSaveConfig()}
          >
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
            disabled={dictEditDisabled}
            spellCheck={false}
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
          />
          <button
            className="btn btn-primary"
            disabled={dictEditDisabled || !newTerm.trim()}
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
                disabled={dictEditDisabled}
                onClick={() => void handleRemoveTerm(term)}
              >
                {t.dictDeleteBtn}
              </button>
            </li>
          ))}
        </ul>
      </div>

      <details className="panel-card full-span advanced-details">
        <summary className="advanced-summary">{t.settingsAdvancedSummary}</summary>
        <div className="advanced-body">
          <p className="muted">{t.settingsAdvancedDesc}</p>
          <div className="form-grid">
            <label>
              <span>{t.settingsVaultTtl}</span>
              <input
                type="text"
                inputMode="numeric"
                className="int-draft-input"
                disabled={configEditDisabled}
                value={vaultTtlInput}
                onChange={(e) => {
                  if (e.target.value.trim() === String(config.vault_ttl_secs)) {
                    dirtyKeysRef.current.delete("vault_ttl_secs");
                  } else {
                    dirtyKeysRef.current.add("vault_ttl_secs");
                  }
                  setVaultTtlInput(e.target.value);
                }}
              />
            </label>
            <label>
              <span>{t.settingsClipAutoClear}</span>
              <input
                type="text"
                inputMode="numeric"
                className="int-draft-input"
                disabled={configEditDisabled}
                value={clipAutoClearInput}
                onChange={(e) => {
                  if (e.target.value.trim() === String(config.clipboard_auto_clear_secs)) {
                    dirtyKeysRef.current.delete("clipboard_auto_clear_secs");
                  } else {
                    dirtyKeysRef.current.add("clipboard_auto_clear_secs");
                  }
                  setClipAutoClearInput(e.target.value);
                }}
              />
            </label>
            <label>
              <span>{t.settingsBlockSize}</span>
              <input
                type="text"
                inputMode="numeric"
                className="int-draft-input"
                disabled={configEditDisabled}
                value={blockSizeInput}
                onChange={(e) => {
                  if (e.target.value.trim() === String(config.dummy_mosaic_block_size)) {
                    dirtyKeysRef.current.delete("dummy_mosaic_block_size");
                  } else {
                    dirtyKeysRef.current.add("dummy_mosaic_block_size");
                  }
                  setBlockSizeInput(e.target.value);
                }}
              />
            </label>
            <label>
              <span>{t.settingsAiTimeoutMs}</span>
              <input
                type="text"
                inputMode="numeric"
                className="int-draft-input"
                disabled={configEditDisabled}
                value={aiTimeoutInput}
                onChange={(e) => {
                  if (e.target.value.trim() === String(config.ai_timeout_ms)) {
                    dirtyKeysRef.current.delete("ai_timeout_ms");
                  } else {
                    dirtyKeysRef.current.add("ai_timeout_ms");
                  }
                  setAiTimeoutInput(e.target.value);
                }}
              />
            </label>
            <label>
              <span>{t.settingsAiCautionThreshold}</span>
              <input
                type="text"
                inputMode="decimal"
                className="threshold-input"
                disabled={configEditDisabled}
                value={thresholdInput}
                onChange={(e) => {
                  if (e.target.value.trim() === String(config.ai_caution_threshold)) {
                    dirtyKeysRef.current.delete("ai_caution_threshold");
                  } else {
                    dirtyKeysRef.current.add("ai_caution_threshold");
                  }
                  setThresholdInput(e.target.value);
                }}
              />
            </label>
          </div>
          <div className="action-row">
            <button
              className="btn btn-primary"
              disabled={configEditDisabled}
              onClick={() => void handleSaveConfig()}
            >
              {t.settingsSaveBtn}
            </button>
          </div>

          {hardening && (
            <>
              <h3>{t.hardeningTitle}</h3>
              <div className="hardening-badges">
                <span>
                  {t.hardeningCpuCap}: {hardening.cpu_affinity_applied ? "ON" : "OFF"} (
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
            </>
          )}
        </div>
      </details>
    </section>
  );
}
