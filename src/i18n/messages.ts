import { Language } from "../types";

export interface UiMessages {
  appSubtitle: string;
  navEditor: string;
  navSecureInput: string;
  navUnmask: string;
  navSettings: string;
  navTabsLabel: string;
  langToggle: string;
  quickMaskClipBtn: string;
  quickCaptureBtn: string;
  vaultEntriesLabel: string;
  clearVaultBtn: string;
  // Image Editor
  editorTitle: string;
  editorDesc: string;
  editorEmpty: string;
  editorStartCapture: string;
  editorModeSolid: string;
  editorModeMosaic: string;
  editorToolRedact: string;
  editorToolCrop: string;
  editorResetCrop: string;
  editorRunOcr: string;
  editorOcrTier1Label: string;
  editorOcrTier2Label: string;
  editorOcrTier3Label: string;
  editorApplyTierBtn: string;
  editorApplyVisibleOcr: string;
  editorOcrNoHitsMsg: string;
  editorUndo: string;
  editorCommit: string;
  editorDiscard: string;
  editorShortcuts: string;
  editorOcrHint: string;
  editorCommittedMsg: string;
  editorPreviewDecodeFailed: string;
  editorFillColorLabel: string;
  editorMaskModeLabel: string;
  // Secure Input
  secureTitle: string;
  secureDesc: string;
  securePlaceholder: string;
  secureInputLabel: string;
  secureRunMask: string;
  secureRunAndCopy: string;
  secureClearInputBtn: string;
  secureOutputLabel: string;
  secureMaskedCount: string;
  // Unmask Viewer
  unmaskTitle: string;
  unmaskDesc: string;
  unmaskPlaceholder: string;
  unmaskInputLabel: string;
  unmaskOneTimeCheck: string;
  unmaskRevealBtn: string;
  unmaskCopyBtn: string;
  unmaskViewerLabel: string;
  unmaskClearViewerBtn: string;
  unmaskViewerAutoClearCountdown: string;
  unmaskAutoClearCountdown: string;
  unmaskWarningBanner: string;
  // Settings & Dictionary
  settingsTitle: string;
  settingsGeneral: string;
  settingsLanguage: string;
  settingsVaultTtl: string;
  settingsClipAutoClear: string;
  settingsDefaultMaskMode: string;
  settingsSolidFillColor: string;
  settingsBlockSize: string;
  settingsSnippingWatch: string;
  settingsCaptureHotkey: string;
  settingsTextMaskHotkey: string;
  settingsUnmaskHotkey: string;
  settingsAiTimeoutMs: string;
  settingsAiCautionThreshold: string;
  startupWarningsTitle: string;
  settingsSaveBtn: string;
  settingsSavedMsg: string;
  closeBannerLabel: string;
  configLoadErrorMsg: string;
  configReloadBtn: string;
  valVaultTtl: string;
  valClipAutoClear: string;
  valAiTimeout: string;
  valAiThreshold: string;
  valBlockSize: string;
  dictTitle: string;
  dictDesc: string;
  dictPlaceholder: string;
  dictAddBtn: string;
  dictDeleteBtn: string;
  dictCorruptBanner: string;
  dictResetCorruptBtn: string;
  dictResetDoneMsg: string;
  hardeningTitle: string;
  hardeningCpuCap: string;
  hardeningDacl: string;
  hardeningExtension: string;
  hardeningImageLoad: string;
  hardeningSignature: string;
  hardeningAcg: string;
  hardeningWindowCapture: string;
  hardeningPhysicalHooks: string;
  snippingModalTitle: string;
  snippingModalBody: string;
  snippingModalAck: string;
  snippingModalClose: string;
}

const JP: UiMessages = {
  appSubtitle: "完全オフライン・不可逆マスキング＆クリップボード防御",
  navEditor: "画像マスキング",
  navSecureInput: "セキュア入力欄",
  navUnmask: "アンマスクビューア",
  navSettings: "設定・暗号化辞書",
  navTabsLabel: "機能タブ",
  langToggle: "EN へ切替",
  quickMaskClipBtn: "クリップボード即時マスク",
  quickCaptureBtn: "自前キャプチャ起動",
  vaultEntriesLabel: "RAM Vault 保持数",
  clearVaultBtn: "Vault即時消去",
  editorTitle: "画像 破壊的マスキングエディタ",
  editorDesc:
    "生RGBAピクセルを直接破壊・上書きし、EXIF・PNGテキストチャンク・余剰バイトを完全剥離して再エンコードします。",
  editorEmpty: "現在編集中の画像はありません。自前キャプチャを起動するか、Snipping連携でコピーしてください。",
  editorStartCapture: "自前画面キャプチャを起動",
  editorModeSolid: "完全ベタ塗り (不可逆)",
  editorModeMosaic: "破壊的ダミーモザイク (元画素非依存)",
  editorToolRedact: "黒塗り矩形を追加",
  editorToolCrop: "範囲切り抜き (Crop)",
  editorResetCrop: "切り抜き解除",
  editorRunOcr: "ローカルOCR候補抽出 (3層提案)",
  editorOcrTier1Label: "第1層: 高確度機密",
  editorOcrTier2Label: "第2層: 番号・金額",
  editorOcrTier3Label: "第3層: 表セル・日付",
  editorApplyTierBtn: "一括適用",
  editorApplyVisibleOcr: "表示中の候補を一括適用",
  editorOcrNoHitsMsg: "ローカルOCRでマスク候補は検出されませんでした。必要に応じて手動ドラッグで指定してください。",
  editorUndo: "1つ取消 (Ctrl+Z)",
  editorCommit: "破壊確定＆コピー (Enter)",
  editorDiscard: "破棄 (Esc)",
  editorShortcuts: "操作: ドラッグで矩形指定 / 候補枠クリックで個別採用 / Enter 確定 / Ctrl+Z 取消 / Esc 破棄",
  editorOcrHint: "OCR提案は読み落とし防止のため自動確定されません。必ず目視確認の上クリックしてください。",
  editorCommittedMsg: "不可逆マスキングとメタデータ剥離を完了し、履歴除外フラグ付きでクリップボードへ書き込みました。",
  editorPreviewDecodeFailed: "画像プレビューのデコードに失敗しました",
  editorFillColorLabel: "塗りつぶし色",
  editorMaskModeLabel: "画像マスク方式",
  secureTitle: "セキュア入力欄（クリップボード非経由）",
  secureDesc: "生テキストをクリップボードへ置かずに直接 Rust 要塞コアへ渡し、[KN:xxxxxx] 形式へ不可逆置換します。",
  securePlaceholder: "AIやチャットへ送りたい機密含むテキストを直接入力してください...",
  secureInputLabel: "マスキング対象の入力テキスト",
  secureRunMask: "マスク生成のみ",
  secureRunAndCopy: "マスク生成して安全コピー",
  secureClearInputBtn: "入力・結果を即時消去",
  secureOutputLabel: "マスキング済みテキスト（貼り付け可能）",
  secureMaskedCount: "置換件数",
  unmaskTitle: "要塞化アンマスク専用ビューア",
  unmaskDesc:
    "WDA_EXCLUDEFROMCAPTURE 保護＋物理入力検証（LLKHF_INJECTED 拒否）を通過した場合のみ RAM Vault から復元表示します。",
  unmaskPlaceholder: "[KN:xxxxxx] を含むテキストを貼り付けてください...",
  unmaskInputLabel: "復元対象のマスキング済みテキスト",
  unmaskOneTimeCheck: "物理マウスでワンタイム復元を確認しました（自動入力・合成入力を拒否）",
  unmaskRevealBtn: "専用ビューア内で復元表示",
  unmaskCopyBtn: "明示コピー（履歴除外＋自動消去）",
  unmaskViewerLabel: "復元結果（原則クリップボード非書き込み・画面キャプチャ不可視）",
  unmaskClearViewerBtn: "表示を即時消去",
  unmaskViewerAutoClearCountdown: "表示自動消去まで",
  unmaskAutoClearCountdown: "クリップボード自動消去まで",
  unmaskWarningBanner: "セキュリティ警告: ソフトウェア合成入力（SendInput等）は OS フックで即時遮断されます。",
  settingsTitle: "設定・DPAPI暗号化辞書・要塞化状態",
  settingsGeneral: "基本設定 (config.toml)",
  settingsLanguage: "表示言語",
  settingsVaultTtl: "RAM Vault 有効期限 (秒)",
  settingsClipAutoClear: "明示コピー自動消去 (秒)",
  settingsDefaultMaskMode: "デフォルト画像マスク方式",
  settingsSolidFillColor: "デフォルト黒塗り色 (完全不透明)",
  settingsBlockSize: "ダミーモザイク ブロックサイズ",
  settingsSnippingWatch: "クリップボード画像監視 (Snipping Tool連携)",
  settingsCaptureHotkey: "自前キャプチャ ホットキー",
  settingsTextMaskHotkey: "クリップボード即時マスク ホットキー",
  settingsUnmaskHotkey: "アンマスクビューア ホットキー",
  settingsAiTimeoutMs: "判定AI タイムアウト (ms)",
  settingsAiCautionThreshold: "判定AI Caution 閾値 (0.01〜1.0)",
  startupWarningsTitle: "起動時の設定・辞書読み込み警告",
  settingsSaveBtn: "設定を保存",
  settingsSavedMsg: "設定を config.toml へ保存しました。",
  closeBannerLabel: "通知を閉じる",
  configLoadErrorMsg: "設定 (config.toml) の読み込みが完了していないため、設定保存を安全側で停止しています。",
  configReloadBtn: "設定を再読込",
  valVaultTtl: "RAM Vault 有効期限は 1〜86400 の整数で指定してください。",
  valClipAutoClear: "明示コピー自動消去は 1〜3600 の整数で指定してください。",
  valAiTimeout: "判定AI タイムアウトは 10〜10000 ms の整数で指定してください。",
  valAiThreshold: "判定AI Caution 閾値は 0.01〜1.0 の10進数で指定してください。",
  valBlockSize: "ダミーモザイク ブロックサイズは 4〜128 の整数で指定してください。",
  dictTitle: "DPAPI 暗号化カスタム辞書 (dictionary.enc)",
  dictDesc: "社名・顧客名・プロジェクト名等を登録します。Windows DPAPI でユーザー紐付け暗号化され平文保存されません。",
  dictPlaceholder: "保護したい固有名詞を入力...",
  dictAddBtn: "暗号化辞書へ追加",
  dictDeleteBtn: "削除",
  dictCorruptBanner:
    "暗号化辞書 (dictionary.enc) の復号または整合性検証に失敗したため、既存データの誤上書きを防ぐ目的で追加・削除を停止しています。",
  dictResetCorruptBtn: "破損ファイルを退避して初期化",
  dictResetDoneMsg: "破損した辞書ファイルをバックアップ退避し、空の暗号化辞書で再初期化しました。",
  hardeningTitle: "OS 要塞化・CPU上限制御ステータス",
  hardeningCpuCap: "CPU リソース 80% 上限制御",
  hardeningDacl: "プロセス DACL 強化",
  hardeningExtension: "拡張ポイント無効化",
  hardeningImageLoad: "イメージロード保護",
  hardeningSignature: "署名強制ポリシー",
  hardeningAcg: "動的コード生成禁止 (ACG)",
  hardeningWindowCapture: "画面キャプチャ除外 (WDA)",
  hardeningPhysicalHooks: "物理入力監視フック",
  snippingModalTitle: "Snipping Tool 自動保存オフのお願い",
  snippingModalBody:
    "Windows 標準 Snipping Tool 側の「スクリーンショットを自動的に保存」が ON だと、マスク前の生画像がピクチャフォルダへ自動保存されてしまいます。ゼロリーク運用を徹底するため、Snipping Tool の設定で自動保存を OFF にしてください（または自前キャプチャ Ctrl+Shift+S を推奨します）。",
  snippingModalAck: "確認しました",
  snippingModalClose: "閉じる",
};

const EN: UiMessages = {
  appSubtitle: "Fully Offline Irreversible Redaction & Clipboard Defense",
  navEditor: "Image Redactor",
  navSecureInput: "Secure Input",
  navUnmask: "Unmask Viewer",
  navSettings: "Settings & Dict",
  navTabsLabel: "Feature Tabs",
  langToggle: "Switch to JP",
  quickMaskClipBtn: "Mask Clipboard Text",
  quickCaptureBtn: "Native Capture",
  vaultEntriesLabel: "RAM Vault Entries",
  clearVaultBtn: "Wipe Vault Now",
  editorTitle: "Destructive Image Redactor",
  editorDesc:
    "Overwrites raw RGBA pixels directly and re-encodes a clean PNG/DIB stripped of EXIF, text chunks, and trailing bytes.",
  editorEmpty: "No active image session. Start native capture or copy an image with Snipping watch enabled.",
  editorStartCapture: "Start Native Screen Capture",
  editorModeSolid: "Solid Fill (Irreversible)",
  editorModeMosaic: "Destructive Dummy Mosaic (Source-Independent)",
  editorToolRedact: "Draw Redaction Rect",
  editorToolCrop: "Crop Region",
  editorResetCrop: "Reset Crop",
  editorRunOcr: "Local OCR Suggestions (3-Tier)",
  editorOcrTier1Label: "Tier 1: High-Confidence",
  editorOcrTier2Label: "Tier 2: Numbers & Amounts",
  editorOcrTier3Label: "Tier 3: Table & Dates",
  editorApplyTierBtn: "Apply",
  editorApplyVisibleOcr: "Apply Visible Suggestions",
  editorOcrNoHitsMsg: "No OCR mask suggestions were found. Draw redaction boxes manually if needed.",
  editorUndo: "Undo (Ctrl+Z)",
  editorCommit: "Commit & Copy (Enter)",
  editorDiscard: "Discard (Esc)",
  editorShortcuts: "Drag to draw / Click suggestion box to adopt / Enter commit / Ctrl+Z undo / Esc discard",
  editorOcrHint: "OCR suggestions are never auto-committed. Inspect and click manually.",
  editorCommittedMsg: "Irreversible redaction and metadata stripping completed. Written to clipboard with history exclusion.",
  editorPreviewDecodeFailed: "Failed to decode image preview",
  editorFillColorLabel: "Fill Color",
  editorMaskModeLabel: "Image Redaction Mode",
  secureTitle: "Secure Input Box (Clipboard-Bypassing)",
  secureDesc: "Masks sensitive spans directly in Rust core without exposing raw text to the OS clipboard.",
  securePlaceholder: "Enter raw text containing secrets directly here...",
  secureInputLabel: "Source Text to Mask",
  secureRunMask: "Mask Only",
  secureRunAndCopy: "Mask & Safe Copy",
  secureClearInputBtn: "Clear Input Now",
  secureOutputLabel: "Masked Output ([KN:xxxxxx])",
  secureMaskedCount: "Masked Count",
  unmaskTitle: "Fortified Unmask Viewer",
  unmaskDesc:
    "Protected by WDA_EXCLUDEFROMCAPTURE and physical input validation (blocks LLKHF_INJECTED synthetic input).",
  unmaskPlaceholder: "Paste text containing [KN:xxxxxx] tokens...",
  unmaskInputLabel: "Masked Text to Unmask",
  unmaskOneTimeCheck: "One-time physical confirmation (rejects synthetic/injected input)",
  unmaskRevealBtn: "Reveal in Protected Viewer",
  unmaskCopyBtn: "Explicit Copy (No History + Auto-Clear)",
  unmaskViewerLabel: "Unmasked Output (Capture-Excluded Viewer)",
  unmaskClearViewerBtn: "Clear Viewer Now",
  unmaskViewerAutoClearCountdown: "Viewer auto-clear in",
  unmaskAutoClearCountdown: "Clipboard auto-clear in",
  unmaskWarningBanner: "Security Notice: Synthetic input (SendInput/keybd_event) is rejected at OS hook level.",
  settingsTitle: "Settings, DPAPI Dictionary & Hardening",
  settingsGeneral: "General Settings (config.toml)",
  settingsLanguage: "UI Language",
  settingsVaultTtl: "RAM Vault TTL (secs)",
  settingsClipAutoClear: "Unmask Copy Auto-Clear (secs)",
  settingsDefaultMaskMode: "Default Image Redaction Mode",
  settingsSolidFillColor: "Default Solid Fill Color (Opaque)",
  settingsBlockSize: "Dummy Mosaic Block Size",
  settingsSnippingWatch: "Clipboard Image Watch (Snipping Tool)",
  settingsCaptureHotkey: "Native Capture Hotkey",
  settingsTextMaskHotkey: "Mask Clipboard Text Hotkey",
  settingsUnmaskHotkey: "Unmask Viewer Hotkey",
  settingsAiTimeoutMs: "Detector AI Timeout (ms)",
  settingsAiCautionThreshold: "Detector AI Caution Threshold (0.01-1.0)",
  startupWarningsTitle: "Startup Configuration / Dictionary Warnings",
  settingsSaveBtn: "Save Settings",
  settingsSavedMsg: "Saved configuration to config.toml.",
  closeBannerLabel: "Close notification",
  configLoadErrorMsg: "Configuration (config.toml) has not loaded yet. Saving is disabled fail-closed.",
  configReloadBtn: "Reload Settings",
  valVaultTtl: "RAM Vault TTL must be an integer between 1 and 86400.",
  valClipAutoClear: "Clipboard Auto-Clear must be an integer between 1 and 3600.",
  valAiTimeout: "Detector AI Timeout must be an integer between 10 and 10000 ms.",
  valAiThreshold: "Detector AI Caution Threshold must be a decimal number between 0.01 and 1.0.",
  valBlockSize: "Dummy Mosaic Block Size must be an integer between 4 and 128.",
  dictTitle: "DPAPI Encrypted Dictionary (dictionary.enc)",
  dictDesc: "Terms are encrypted per Windows user via CryptProtectData. Never stored in plaintext.",
  dictPlaceholder: "Add confidential term...",
  dictAddBtn: "Add Encrypted Term",
  dictDeleteBtn: "Remove",
  dictCorruptBanner:
    "Encrypted dictionary (dictionary.enc) failed decryption/integrity verification. Modifications are blocked fail-closed to protect existing data.",
  dictResetCorruptBtn: "Backup Corrupted & Reset",
  dictResetDoneMsg: "Backed up corrupted dictionary file and re-initialized an empty encrypted dictionary.",
  hardeningTitle: "OS Hardening & CPU Cap Status",
  hardeningCpuCap: "CPU 80% Affinity Cap",
  hardeningDacl: "Process DACL Hardened",
  hardeningExtension: "Extension Point Disable",
  hardeningImageLoad: "Image Load Policy",
  hardeningSignature: "Signature Policy",
  hardeningAcg: "Dynamic Code Prohibited (ACG)",
  hardeningWindowCapture: "Capture Excluded (WDA)",
  hardeningPhysicalHooks: "Physical Input Hooks",
  snippingModalTitle: "Disable Snipping Tool Auto-Save",
  snippingModalBody:
    "If Windows Snipping Tool auto-save is ON, unmasked raw screenshots are written to disk automatically. Turn OFF auto-save in Snipping Tool settings, or use KuroNuri Native Capture (Ctrl+Shift+S) for zero disk exposure.",
  snippingModalAck: "Understood",
  snippingModalClose: "Close",
};

export function getMessages(lang: Language): UiMessages {
  return lang === "en" ? EN : JP;
}
