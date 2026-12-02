import {
  type KeyboardEvent as ReactKeyboardEvent,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import ImageEditor from "./components/ImageEditor";
import SecureInput from "./components/SecureInput";
import SettingsPanel from "./components/SettingsPanel";
import UnmaskViewer from "./components/UnmaskViewer";
import { getMessages } from "./i18n/messages";
import {
  AppConfig,
  HardeningReport,
  RouteTab,
  TextMaskResponse,
  VaultStatsInfo,
} from "./types";

const DEFAULT_CONFIG: AppConfig = {
  language: "jp",
  capture_hotkey: "Ctrl+Shift+S",
  text_mask_hotkey: "Ctrl+Shift+M",
  unmask_hotkey: "Ctrl+Shift+U",
  vault_ttl_secs: 600,
  clipboard_auto_clear_secs: 30,
  default_image_mask_mode: "solid",
  solid_fill_rgba: [0, 0, 0, 255],
  dummy_mosaic_block_size: 16,
  snipping_watch_enabled: false,
  snipping_autosave_warned: false,
  ai_timeout_ms: 500,
  ai_caution_threshold: 0.65,
  max_ai_input_bytes: 2000000,
};

const TAB_ORDER: RouteTab[] = ["editor", "secure_input", "unmask", "settings"];

export default function App() {
  const [config, setConfig] = useState<AppConfig>(DEFAULT_CONFIG);
  const [configLoaded, setConfigLoaded] = useState(false);
  const [configLoadError, setConfigLoadError] = useState<string | null>(null);
  const [hardening, setHardening] = useState<HardeningReport | null>(null);
  const [vaultStats, setVaultStats] = useState<VaultStatsInfo | null>(null);
  const [vaultClearSeq, setVaultClearSeq] = useState(0);
  const [startupWarnings, setStartupWarnings] = useState<string[]>([]);
  const [activeTab, setActiveTab] = useState<RouteTab>("editor");
  const [banner, setBanner] = useState<{ text: string; isError: boolean } | null>(null);
  const [showSnippingModal, setShowSnippingModal] = useState(false);
  const [snippingModalError, setSnippingModalError] = useState<string | null>(null);
  const [snippingModalBusy, setSnippingModalBusy] = useState(false);
  const [quickBusy, setQuickBusy] = useState(false);
  const [configSaveCount, setConfigSaveCount] = useState(0);
  const configSaveBusy = configSaveCount > 0;

  const configReqSeqRef = useRef(0);
  const vaultStatsSeqRef = useRef(0);
  const warningsReqSeqRef = useRef(0);
  const hardeningReqSeqRef = useRef(0);
  const prevFocusedElRef = useRef<HTMLElement | null>(null);
  const tabRefs = useRef<Partial<Record<RouteTab, HTMLButtonElement | null>>>({});
  const modalBoxRef = useRef<HTMLDivElement | null>(null);
  const modalAckBtnRef = useRef<HTMLButtonElement | null>(null);
  const t = getMessages(config.language);

  useEffect(() => {
    document.documentElement.lang = config.language === "en" ? "en" : "ja";
  }, [config.language]);

  const showStatus = useCallback((text: string, isError = false) => {
    setBanner({ text, isError });
  }, []);

  const handleConfigUpdated = useCallback((cfg: AppConfig) => {
    configReqSeqRef.current += 1;
    setConfig(cfg);
    setConfigLoaded(true);
    setConfigLoadError(null);
  }, []);

  const fetchLatestConfig = useCallback(async () => {
    const seq = ++configReqSeqRef.current;
    try {
      const cfg = await invoke<AppConfig>("get_config");
      if (seq === configReqSeqRef.current) {
        setConfig(cfg);
        setConfigLoaded(true);
        setConfigLoadError(null);
      }
    } catch (e) {
      if (seq === configReqSeqRef.current) {
        setConfigLoadError(String(e));
      }
    }
  }, []);

  const refreshVaultStats = useCallback(async () => {
    const seq = ++vaultStatsSeqRef.current;
    try {
      const stats = await invoke<VaultStatsInfo>("get_vault_stats");
      if (seq === vaultStatsSeqRef.current) {
        setVaultStats(stats);
      }
    } catch {
      // 初期化中の場合は次回更新で取得
    }
  }, []);

  const refreshStartupWarnings = useCallback(async () => {
    const seq = ++warningsReqSeqRef.current;
    try {
      const warnings = await invoke<string[]>("get_startup_warnings");
      if (seq === warningsReqSeqRef.current) {
        setStartupWarnings(warnings);
      }
    } catch {
      // 初期化中の場合は次回更新で取得
    }
  }, []);

  const refreshHardening = useCallback(async () => {
    const seq = ++hardeningReqSeqRef.current;
    try {
      const report = await invoke<HardeningReport>("get_hardening_report");
      if (seq === hardeningReqSeqRef.current) {
        setHardening(report);
      }
    } catch {
      // 初期化中の場合は次回更新で取得
    }
  }, []);

  useEffect(() => {
    void fetchLatestConfig();
    void refreshHardening();
    void refreshVaultStats();
    void refreshStartupWarnings();

    const u1 = listen<string>("kuronuri://navigate", (e) => {
      if (
        e.payload === "editor" ||
        e.payload === "secure_input" ||
        e.payload === "unmask" ||
        e.payload === "settings"
      ) {
        setActiveTab(e.payload);
      }
    });
    const u2 = listen<boolean>("kuronuri://snipping-warning", () => {
      setSnippingModalError(null);
      setShowSnippingModal(true);
    });
    const u3 = listen<boolean>("kuronuri://vault-cleared", () => {
      setVaultClearSeq((s) => s + 1);
      void refreshVaultStats();
    });
    const u4 = listen<{ is_error: boolean; message: string }>(
      "kuronuri://operation-alert",
      (e) => {
        showStatus(e.payload.message, e.payload.is_error);
        void refreshVaultStats();
      }
    );
    const u5 = listen<AppConfig>("kuronuri://config-updated", (e) => {
      handleConfigUpdated(e.payload);
      void refreshStartupWarnings();
    });

    const interval = window.setInterval(() => {
      void refreshVaultStats();
    }, 5000);

    return () => {
      void u1.then((f) => f());
      void u2.then((f) => f());
      void u3.then((f) => f());
      void u4.then((f) => f());
      void u5.then((f) => f());
      window.clearInterval(interval);
    };
  }, [
    fetchLatestConfig,
    handleConfigUpdated,
    refreshHardening,
    refreshVaultStats,
    refreshStartupWarnings,
    showStatus,
  ]);

  useEffect(() => {
    const onKeyDownCapture = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      const key = e.key.toLowerCase();
      if (
        (mod && !e.altKey && (key === "p" || key === "s" || key === "f")) ||
        (mod && e.shiftKey && (key === "i" || key === "j")) ||
        e.key === "F3" ||
        e.key === "F12"
      ) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    const onBeforePrint = (e: Event) => {
      e.preventDefault();
    };
    window.addEventListener("keydown", onKeyDownCapture, true);
    window.addEventListener("beforeprint", onBeforePrint);
    return () => {
      window.removeEventListener("keydown", onKeyDownCapture, true);
      window.removeEventListener("beforeprint", onBeforePrint);
    };
  }, []);

  useEffect(() => {
    if (activeTab === "settings") {
      void fetchLatestConfig();
      void refreshHardening();
      void refreshStartupWarnings();
    }
  }, [activeTab, fetchLatestConfig, refreshHardening, refreshStartupWarnings]);

  useLayoutEffect(() => {
    if (!showSnippingModal) return;
    prevFocusedElRef.current = document.activeElement as HTMLElement | null;
    modalAckBtnRef.current?.focus();
    return () => {
      const prev = prevFocusedElRef.current;
      prevFocusedElRef.current = null;
      if (prev && prev.isConnected) {
        prev.focus();
      }
    };
  }, [showSnippingModal]);

  useEffect(() => {
    if (!showSnippingModal) return;
    const onModalKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !snippingModalBusy) {
        e.preventDefault();
        setSnippingModalError(null);
        setShowSnippingModal(false);
        return;
      }
      if (e.key === "Tab" && modalBoxRef.current) {
        const focusables = Array.from(
          modalBoxRef.current.querySelectorAll<HTMLElement>(
            "button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])"
          )
        );
        if (focusables.length === 0) {
          e.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement as HTMLElement | null;
        if (!active || !modalBoxRef.current.contains(active)) {
          e.preventDefault();
          (e.shiftKey ? last : first).focus();
        } else if (e.shiftKey && active === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && active === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onModalKeyDown);
    return () => window.removeEventListener("keydown", onModalKeyDown);
  }, [showSnippingModal, snippingModalBusy]);

  const runConfigUpdate = useCallback(
    async (newConfig: AppConfig): Promise<AppConfig> => {
      setConfigSaveCount((c) => c + 1);
      try {
        const saved = await invoke<AppConfig>("update_config", { newConfig });
        handleConfigUpdated(saved);
        void refreshStartupWarnings();
        return saved;
      } finally {
        setConfigSaveCount((c) => Math.max(0, c - 1));
      }
    },
    [handleConfigUpdated, refreshStartupWarnings]
  );

  const handleQuickToggleLang = async () => {
    if (quickBusy || configSaveBusy || !configLoaded) return;
    const nextLang = config.language === "jp" ? "en" : "jp";
    setQuickBusy(true);
    try {
      await runConfigUpdate({ ...config, language: nextLang });
    } catch (e) {
      showStatus(String(e), true);
    } finally {
      setQuickBusy(false);
    }
  };

  const handleQuickMaskClipboard = async () => {
    if (quickBusy) return;
    setQuickBusy(true);
    try {
      const res = await invoke<TextMaskResponse>("mask_clipboard_text_now");
      await refreshVaultStats();
      showStatus(`${t.secureMaskedCount}: ${res.masked_count}`);
    } catch (e) {
      showStatus(String(e), true);
    } finally {
      setQuickBusy(false);
    }
  };

  const handleQuickNativeCapture = async () => {
    if (quickBusy) return;
    setQuickBusy(true);
    try {
      await invoke("start_native_capture");
    } catch (e) {
      showStatus(String(e), true);
    } finally {
      setQuickBusy(false);
    }
  };

  const handleImportClipboardImage = async () => {
    if (quickBusy) return;
    setQuickBusy(true);
    try {
      await invoke("import_clipboard_image_now");
    } catch (e) {
      showStatus(String(e), true);
    } finally {
      setQuickBusy(false);
    }
  };

  const handleClearVault = async () => {
    if (quickBusy) return;
    setQuickBusy(true);
    try {
      await invoke("clear_vault_now");
      await refreshVaultStats();
    } catch (e) {
      showStatus(String(e), true);
    } finally {
      setQuickBusy(false);
    }
  };

  const handleAckSnippingWarning = async () => {
    if (snippingModalBusy) return;
    setSnippingModalBusy(true);
    setSnippingModalError(null);
    try {
      await invoke("acknowledge_snipping_warning");
      configReqSeqRef.current += 1;
      setConfig((prev) => ({ ...prev, snipping_autosave_warned: true }));
      setShowSnippingModal(false);
      void refreshStartupWarnings();
    } catch (e) {
      const msg = String(e);
      setSnippingModalError(msg);
      showStatus(msg, true);
    } finally {
      setSnippingModalBusy(false);
    }
  };

  const handleTabKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>, current: RouteTab) => {
    const idx = TAB_ORDER.indexOf(current);
    if (idx < 0) return;
    let nextIdx: number | null = null;
    if (e.key === "ArrowRight") {
      nextIdx = (idx + 1) % TAB_ORDER.length;
    } else if (e.key === "ArrowLeft") {
      nextIdx = (idx - 1 + TAB_ORDER.length) % TAB_ORDER.length;
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = TAB_ORDER.length - 1;
    }
    if (nextIdx !== null) {
      e.preventDefault();
      const nextTab = TAB_ORDER[nextIdx];
      setActiveTab(nextTab);
      tabRefs.current[nextTab]?.focus();
    }
  };

  const tabLabels: Record<RouteTab, string> = {
    editor: t.navEditor,
    secure_input: t.navSecureInput,
    unmask: t.navUnmask,
    settings: t.navSettings,
  };

  return (
    <div className="app-shell">
      <header className="top-bar" aria-hidden={showSnippingModal || undefined}>
        <div>
          <h1>KuroNuri</h1>
          <span className="subtitle">{t.appSubtitle}</span>
        </div>
        <div className="top-actions">
          <span className="vault-pill">
            {t.vaultEntriesLabel}: {vaultStats?.entry_count ?? 0}
          </span>
          <button
            className="btn btn-secondary btn-sm"
            disabled={quickBusy}
            onClick={() => void handleClearVault()}
          >
            {t.clearVaultBtn}
          </button>
          <button
            className="btn btn-secondary btn-sm"
            disabled={quickBusy || configSaveBusy || !configLoaded}
            onClick={() => void handleQuickToggleLang()}
          >
            {t.langToggle}
          </button>
        </div>
      </header>

      <nav
        className="tab-nav"
        role="tablist"
        aria-label={t.navTabsLabel}
        aria-hidden={showSnippingModal || undefined}
      >
        {TAB_ORDER.map((tab) => (
          <button
            key={tab}
            ref={(el) => {
              tabRefs.current[tab] = el;
            }}
            id={`tab-${tab}`}
            role="tab"
            aria-selected={activeTab === tab}
            aria-controls={activeTab === tab ? `tabpanel-${tab}` : undefined}
            tabIndex={activeTab === tab ? 0 : -1}
            className={`tab-btn ${activeTab === tab ? "active" : ""}`}
            onClick={() => setActiveTab(tab)}
            onKeyDown={(e) => handleTabKeyDown(e, tab)}
          >
            {tabLabels[tab]}
          </button>
        ))}
      </nav>

      {banner && (
        <div
          className={`status-banner ${banner.isError ? "error" : "ok"}`}
          role={banner.isError ? "alert" : "status"}
          aria-hidden={showSnippingModal || undefined}
        >
          <span>{banner.text}</span>
          <button
            className="btn-close"
            aria-label={t.closeBannerLabel}
            onClick={() => setBanner(null)}
          >
            ×
          </button>
        </div>
      )}

      {startupWarnings.length > 0 && (
        <div className="warning-banner" aria-hidden={showSnippingModal || undefined}>
          <strong>{t.startupWarningsTitle}</strong>
          <ul className="notes-list">
            {startupWarnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      <main className="main-content" aria-hidden={showSnippingModal || undefined}>
        <div
          role="tabpanel"
          id={`tabpanel-${activeTab}`}
          aria-labelledby={`tab-${activeTab}`}
        >
          {activeTab === "editor" && (
            <ImageEditor
              t={t}
              config={config}
              captureBusy={quickBusy}
              onStartCapture={() => void handleQuickNativeCapture()}
              onImportClipboardImage={() => void handleImportClipboardImage()}
              onStatusMessage={showStatus}
            />
          )}
          {activeTab === "secure_input" && (
            <SecureInput
              t={t}
              clipBusy={quickBusy}
              vaultClearSeq={vaultClearSeq}
              onMaskClipboard={() => void handleQuickMaskClipboard()}
              onStatusMessage={showStatus}
              onVaultUpdated={() => void refreshVaultStats()}
            />
          )}
          {activeTab === "unmask" && (
            <UnmaskViewer
              t={t}
              vaultStats={vaultStats}
              vaultClearSeq={vaultClearSeq}
              onStatusMessage={showStatus}
              onVaultUpdated={() => void refreshVaultStats()}
            />
          )}
          {activeTab === "settings" && (
            <SettingsPanel
              t={t}
              config={config}
              configLoaded={configLoaded}
              configLoadError={configLoadError}
              quickBusy={quickBusy}
              configSaveBusy={configSaveBusy}
              hardening={hardening}
              onSaveConfig={runConfigUpdate}
              onRetryLoadConfig={() => void fetchLatestConfig()}
              onStatusMessage={showStatus}
              onShowSnippingWarning={() => {
                setSnippingModalError(null);
                setShowSnippingModal(true);
              }}
              onWarningsUpdated={() => void refreshStartupWarnings()}
            />
          )}
        </div>
      </main>

      {showSnippingModal && (
        <div className="modal-backdrop">
          <div
            ref={modalBoxRef}
            className="modal-box"
            role="dialog"
            aria-modal="true"
            aria-labelledby="snipping-modal-title"
          >
            <h3 id="snipping-modal-title">{t.snippingModalTitle}</h3>
            <p>{t.snippingModalBody.replace("Ctrl+Shift+S", config.capture_hotkey)}</p>
            {snippingModalError && <div className="modal-error">{snippingModalError}</div>}
            <div className="modal-actions">
              <button
                className="btn btn-secondary"
                disabled={snippingModalBusy}
                onClick={() => {
                  setSnippingModalError(null);
                  setShowSnippingModal(false);
                }}
              >
                {t.snippingModalClose}
              </button>
              <button
                ref={modalAckBtnRef}
                className="btn btn-primary"
                disabled={snippingModalBusy}
                onClick={() => void handleAckSnippingWarning()}
              >
                {t.snippingModalAck}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
