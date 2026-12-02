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
  editorStep1: string;
  editorStep2: string;
  editorStep3: string;
  editorEmpty: string;
  editorOfflineNote: string;
  editorStartCapture: string;
  editorImportClipboardBtn: string;
  editorModeSolid: string;
  editorModeMosaic: string;
  editorToolRedact: string;
  editorToolCrop: string;
  editorResetCrop: string;
  editorZoomFit: string;
  editorZoomActual: string;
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
  editorGroupTools: string;
  editorGroupDetect: string;
  editorGroupFinish: string;
  // Secure Input
  secureTitle: string;
  secureDesc: string;
  secureStep1: string;
  secureStep2: string;
  secureStep3: string;
  secureInputLabel: string;
  securePlaceholder: string;
  secureQuickClipTitle: string;
  secureQuickClipDesc: string;
  secureRunMask: string;
  secureRunAndCopy: string;
  secureClearInputBtn: string;
  secureOutputLabel: string;
  secureMaskedCount: string;
  // Unmask Viewer
  unmaskTitle: string;
  unmaskDesc: string;
  unmaskStep1: string;
  unmaskStep2: string;
  unmaskStep3: string;
  unmaskInputLabel: string;
  unmaskEmptyVaultHint: string;
  unmaskPlaceholder: string;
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
  settingsAdvancedSummary: string;
  settingsAdvancedDesc: string;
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
  appSubtitle: "通信なし・完全ローカルで画像や文章の個人情報を黒塗り",
  navEditor: "1. 画像を隠す",
  navSecureInput: "2. 文章を隠す",
  navUnmask: "3. 元に戻す",
  navSettings: "設定",
  navTabsLabel: "機能メニュー",
  langToggle: "English",
  quickMaskClipBtn: "コピー中の文章をすぐ隠す",
  quickCaptureBtn: "画面を撮る",
  vaultEntriesLabel: "一時記憶中",
  clearVaultBtn: "記憶を消す",
  editorTitle: "画像の個人情報を黒塗りする",
  editorDesc: "見せたくない箇所を隠してからコピーします。撮影時刻や位置情報などの裏データも自動で消去します。",
  editorStep1: "① 画面を撮る / 貼り付け",
  editorStep2: "② 自動検出やドラッグで黒塗り",
  editorStep3: "③ コピーして完了",
  editorEmpty: "まず隠したい画面や画像を用意しましょう。左の「画面を撮る」を押すか、他のアプリでコピーした画像を取り込めます。",
  editorOfflineNote: "すべての処理はパソコン内だけで完結し、インターネットへ送信されることはありません。",
  editorStartCapture: "画面を撮影する",
  editorImportClipboardBtn: "コピー中の画像を読み込む",
  editorModeSolid: "黒塗り (単色)",
  editorModeMosaic: "モザイク (復元不可)",
  editorToolRedact: "黒塗り枠を引く",
  editorToolCrop: "必要な範囲だけ切り抜く",
  editorResetCrop: "切り抜きを戻す",
  editorZoomFit: "原寸で拡大表示",
  editorZoomActual: "画面全体に合わせる",
  editorRunOcr: "隠す候補を自動で探す",
  editorOcrTier1Label: "名前・鍵など",
  editorOcrTier2Label: "番号・金額",
  editorOcrTier3Label: "表・日付",
  editorApplyTierBtn: "選択して黒塗り",
  editorApplyVisibleOcr: "見えている候補をまとめて黒塗り",
  editorOcrNoHitsMsg: "自動で見つかった候補はありませんでした。必要な場所をマウスでドラッグして囲ってください。",
  editorUndo: "1つ戻す",
  editorCommit: "黒塗りしてコピー",
  editorDiscard: "やり直す",
  editorShortcuts: "ヒント: ドラッグで範囲を囲う / 点線枠をクリックで個別追加 / Ctrl+Z で1つ戻す / Enter でコピー",
  editorOcrHint: "自動候補（点線枠）は押すまで確定されません。目視で確認してから適用してください。",
  editorCommittedMsg: "黒塗りと裏データの消去が完了し、クリップボードへコピーしました（履歴には残りません）。",
  editorPreviewDecodeFailed: "画像の読み込みに失敗しました",
  editorFillColorLabel: "塗りつぶし色",
  editorMaskModeLabel: "隠す方法",
  editorGroupTools: "塗る・切り抜く",
  editorGroupDetect: "自動で見つける",
  editorGroupFinish: "仕上げ",
  secureTitle: "文章の個人情報を伏せ字 [KN:...] に置き換える",
  secureDesc: "AI チャットやメールに送る前に、名前・電話番号・パスワードなどを自動で [KN:xxxxxx] に置き換えます。",
  secureStep1: "① 文章を貼る・入力する",
  secureStep2: "② 伏せ字に置き換えてコピー",
  secureStep3: "③ そのまま AI 等に貼り付け",
  secureInputLabel: "隠したい元の文章",
  securePlaceholder: "ここに AI やチャットへ送りたい文章を入力・貼り付けしてください...",
  secureQuickClipTitle: "クリップボードをそのまま伏せ字にする",
  secureQuickClipDesc: "別の画面で文章をコピー済みなら、貼り付けずに 1 クリックで中身を伏せ字へ変換してコピーし直せます。",
  secureRunMask: "結果だけ下に表示",
  secureRunAndCopy: "伏せ字にしてコピー",
  secureClearInputBtn: "入力を消す",
  secureOutputLabel: "伏せ字になった文章（このまま AI 等へ貼り付けられます）",
  secureMaskedCount: "隠した件数",
  unmaskTitle: "[KN:...] の伏せ字を元の文字に戻す",
  unmaskDesc: "AI から返ってきた文章に含まれる [KN:xxxxxx] を、一時記憶している元の文字へ安全に戻して確認できます。",
  unmaskStep1: "① [KN:...] を含む文章を貼る",
  unmaskStep2: "② 確認チェックを入れて押す",
  unmaskStep3: "③ 元の文字を確認・コピー",
  unmaskInputLabel: "元に戻したい伏せ字入りの文章",
  unmaskEmptyVaultHint: "現在、一時記憶されている元の文字はありません。先に「2. 文章を隠す」で文章を変換してからご利用ください。",
  unmaskPlaceholder: "[KN:xxxxxx] が入った文章をここに貼り付けてください...",
  unmaskOneTimeCheck: "自分自身のマウス操作で元の文字を表示・コピーすることを確認しました",
  unmaskRevealBtn: "この画面に元の文字を表示",
  unmaskCopyBtn: "元の文字をコピー",
  unmaskViewerLabel: "元の文字（画面キャプチャに写らず、一定時間で自動消去されます）",
  unmaskClearViewerBtn: "表示をすぐ消す",
  unmaskViewerAutoClearCountdown: "表示が消えるまで",
  unmaskAutoClearCountdown: "コピーが消えるまで",
  unmaskWarningBanner: "安全保護のため、他アプリによる自動クリックや疑似入力では元の文字を開けない仕組みになっています。",
  settingsTitle: "アプリの設定とカスタム辞書",
  settingsGeneral: "よく使う設定",
  settingsLanguage: "表示言語",
  settingsVaultTtl: "元の文字を一時記憶する時間 (秒)",
  settingsClipAutoClear: "戻したコピーを自動消去する時間 (秒)",
  settingsDefaultMaskMode: "いつもの隠し方",
  settingsSolidFillColor: "塗りつぶしの色",
  settingsBlockSize: "モザイクの粗さ (px)",
  settingsSnippingWatch: "Windows のスクショ機能 (Snipping Tool) のコピーを自動監視する",
  settingsCaptureHotkey: "「画面を撮る」ショートカット",
  settingsTextMaskHotkey: "「コピー中の文章を隠す」ショートカット",
  settingsUnmaskHotkey: "「元に戻す画面を開く」ショートカット",
  settingsAiTimeoutMs: "自動検出の制限時間 (ms)",
  settingsAiCautionThreshold: "AI 判定の感度 (0.01〜1.0)",
  settingsAdvancedSummary: "詳細設定・セキュリティ保護状態（上級者向け）",
  settingsAdvancedDesc: "通常は初期値のまま変更不要です。自動消去の時間や AI 検出の感度、OS レベルの保護状態を確認できます。",
  startupWarningsTitle: "起動時のお知らせ",
  settingsSaveBtn: "設定を保存する",
  settingsSavedMsg: "設定を保存しました。",
  closeBannerLabel: "閉じる",
  configLoadErrorMsg: "設定ファイルの読み込みが完了していないため、保存を一時停止しています。",
  configReloadBtn: "再読み込み",
  valVaultTtl: "一時記憶時間は 1〜86400 の整数で入力してください。",
  valClipAutoClear: "コピー自動消去時間は 1〜3600 の整数で入力してください。",
  valAiTimeout: "自動検出の制限時間は 10〜10000 の整数で入力してください。",
  valAiThreshold: "AI 判定の感度は 0.01〜1.0 の小数で入力してください。",
  valBlockSize: "モザイクの粗さは 4〜128 の整数で入力してください。",
  dictTitle: "必ず隠したい言葉（マイ辞書）",
  dictDesc: "会社名・顧客名・案件名などを登録すると、自動で見つけて隠せます（このパソコン専用の暗号化形式で保存されます）。",
  dictPlaceholder: "隠したい固有名詞を入力...",
  dictAddBtn: "追加",
  dictDeleteBtn: "削除",
  dictCorruptBanner:
    "辞書ファイルが壊れているか別の環境のものと一致しないため、データ保護のため変更を一時停止しています。",
  dictResetCorruptBtn: "古い辞書を退避して新しく作る",
  dictResetDoneMsg: "破損していた辞書ファイルをバックアップ退避し、新しい空の辞書を作成しました。",
  hardeningTitle: "OS セキュリティ保護状態",
  hardeningCpuCap: "CPU 負荷上限制御 (80%)",
  hardeningDacl: "他プロセスからのメモリ覗き見防御",
  hardeningExtension: "外部拡張ポイント無効化",
  hardeningImageLoad: "外部 DLL 読み込み制限",
  hardeningSignature: "署名検証ポリシー",
  hardeningAcg: "動的コード実行禁止",
  hardeningWindowCapture: "元に戻す画面の撮影防止",
  hardeningPhysicalHooks: "疑似クリック防御フック",
  snippingModalTitle: "Snipping Tool の「自動保存」をオフにしてください",
  snippingModalBody:
    "Windows の Snipping Tool で「スクリーンショットを自動的に保存」がオンだと、黒塗りする前の画像がピクチャフォルダへ自動保存されてしまいます。安全のため Snipping Tool 側の自動保存をオフにするか、本アプリの「画面を撮る (Ctrl+Shift+S)」をご利用ください。",
  snippingModalAck: "了解しました",
  snippingModalClose: "閉じる",
};

const EN: UiMessages = {
  appSubtitle: "Hide sensitive info in screenshots & text 100% offline",
  navEditor: "1. Hide Image",
  navSecureInput: "2. Hide Text",
  navUnmask: "3. Restore Text",
  navSettings: "Settings",
  navTabsLabel: "Main Features",
  langToggle: "日本語",
  quickMaskClipBtn: "Hide Copied Text Now",
  quickCaptureBtn: "Capture Screen",
  vaultEntriesLabel: "Memorized",
  clearVaultBtn: "Forget All",
  editorTitle: "Black Out Sensitive Parts of an Image",
  editorDesc: "Cover private areas before copying. Hidden photo metadata is stripped automatically.",
  editorStep1: "1. Capture or paste",
  editorStep2: "2. Auto-detect or drag",
  editorStep3: "3. Copy when done",
  editorEmpty: "Start by capturing your screen or loading an image already copied to your clipboard.",
  editorOfflineNote: "Everything runs locally on your PC — nothing is ever sent to the internet.",
  editorStartCapture: "Capture Screen",
  editorImportClipboardBtn: "Load Copied Image",
  editorModeSolid: "Solid Fill",
  editorModeMosaic: "Irreversible Mosaic",
  editorToolRedact: "Draw Box",
  editorToolCrop: "Crop Area",
  editorResetCrop: "Reset Crop",
  editorZoomFit: "Actual Size (1:1)",
  editorZoomActual: "Fit to Window",
  editorRunOcr: "Auto-Find Private Info",
  editorOcrTier1Label: "Names & Keys",
  editorOcrTier2Label: "Numbers & Money",
  editorOcrTier3Label: "Tables & Dates",
  editorApplyTierBtn: "Cover Group",
  editorApplyVisibleOcr: "Cover All Found",
  editorOcrNoHitsMsg: "No automatic suggestions found. Drag boxes manually over any area you want to cover.",
  editorUndo: "Undo",
  editorCommit: "Apply & Copy",
  editorDiscard: "Start Over",
  editorShortcuts: "Tip: Drag to draw / Click dashed box to add / Ctrl+Z undo / Enter copy",
  editorOcrHint: "Dashed boxes are suggestions only — review them and click to apply.",
  editorCommittedMsg: "Covered selected areas, stripped metadata, and copied the image safely.",
  editorPreviewDecodeFailed: "Failed to load image preview",
  editorFillColorLabel: "Fill Color",
  editorMaskModeLabel: "Cover Style",
  editorGroupTools: "Edit",
  editorGroupDetect: "Auto-Find",
  editorGroupFinish: "Finish",
  secureTitle: "Replace Private Info in Text with [KN:...]",
  secureDesc: "Before sending text to AI chat or email, replace names, phone numbers, and keys with [KN:xxxxxx].",
  secureStep1: "1. Paste or type text",
  secureStep2: "2. Mask & copy",
  secureStep3: "3. Paste into AI/chat",
  secureInputLabel: "Source Text to Hide",
  securePlaceholder: "Paste or type the text you want to mask before sharing...",
  secureQuickClipTitle: "Mask Text Already in Clipboard",
  secureQuickClipDesc: "Already copied text elsewhere? Mask it in place with one click without pasting here.",
  secureRunMask: "Preview Below",
  secureRunAndCopy: "Mask & Copy",
  secureClearInputBtn: "Clear",
  secureOutputLabel: "Masked Text (Safe to Paste)",
  secureMaskedCount: "Items Hidden",
  unmaskTitle: "Restore [KN:...] Back to Original Text",
  unmaskDesc: "Paste replies containing [KN:xxxxxx] to safely view or copy back the temporarily memorized originals.",
  unmaskStep1: "1. Paste [KN:...] text",
  unmaskStep2: "2. Tick confirmation",
  unmaskStep3: "3. View or copy",
  unmaskInputLabel: "Masked Text to Restore",
  unmaskEmptyVaultHint: "No original items are currently memorized. Run \"2. Hide Text\" first to generate [KN:...] tokens.",
  unmaskPlaceholder: "Paste text containing [KN:xxxxxx] here...",
  unmaskOneTimeCheck: "I confirm I am clicking with my own mouse to reveal or copy once",
  unmaskRevealBtn: "Show Here Safely",
  unmaskCopyBtn: "Copy Original (Auto-Clears)",
  unmaskViewerLabel: "Restored Text (Hidden from Screen Capture, Auto-Clears)",
  unmaskClearViewerBtn: "Hide Now",
  unmaskViewerAutoClearCountdown: "Hides in",
  unmaskAutoClearCountdown: "Clipboard clears in",
  unmaskWarningBanner: "Security Protection: Automated clicks or synthetic keystrokes are blocked from revealing secrets.",
  settingsTitle: "Settings & Custom Word List",
  settingsGeneral: "Common Settings",
  settingsLanguage: "Language",
  settingsVaultTtl: "Keep Memorized Words For (sec)",
  settingsClipAutoClear: "Auto-Clear Copied Original After (sec)",
  settingsDefaultMaskMode: "Default Cover Style",
  settingsSolidFillColor: "Fill Color",
  settingsBlockSize: "Mosaic Block Size (px)",
  settingsSnippingWatch: "Auto-load screenshots copied via Windows Snipping Tool",
  settingsCaptureHotkey: "Capture Screen Shortcut",
  settingsTextMaskHotkey: "Mask Clipboard Text Shortcut",
  settingsUnmaskHotkey: "Open Restore Screen Shortcut",
  settingsAiTimeoutMs: "Detection Time Limit (ms)",
  settingsAiCautionThreshold: "AI Sensitivity (0.01-1.0)",
  settingsAdvancedSummary: "Advanced Settings & Security Status",
  settingsAdvancedDesc: "Defaults work well for most users. Adjust timers, AI sensitivity, or inspect OS-level protections.",
  startupWarningsTitle: "Startup Notices",
  settingsSaveBtn: "Save Settings",
  settingsSavedMsg: "Settings saved.",
  closeBannerLabel: "Close",
  configLoadErrorMsg: "Settings are still loading or unreadable; saving is temporarily disabled.",
  configReloadBtn: "Reload",
  valVaultTtl: "Memory duration must be an integer between 1 and 86400.",
  valClipAutoClear: "Auto-clear delay must be an integer between 1 and 3600.",
  valAiTimeout: "Detection time limit must be an integer between 10 and 10000 ms.",
  valAiThreshold: "AI sensitivity must be a number between 0.01 and 1.0.",
  valBlockSize: "Mosaic block size must be an integer between 4 and 128.",
  dictTitle: "Always-Hide Word List (Encrypted)",
  dictDesc: "Add company, client, or project names you always want covered automatically (encrypted on this PC).",
  dictPlaceholder: "Add custom name or keyword...",
  dictAddBtn: "Add",
  dictDeleteBtn: "Remove",
  dictCorruptBanner: "The custom word list failed verification. Editing is paused to protect existing data.",
  dictResetCorruptBtn: "Back Up & Reset List",
  dictResetDoneMsg: "Backed up the damaged word list and created a fresh empty one.",
  hardeningTitle: "OS Security Protection Status",
  hardeningCpuCap: "CPU 80% Limit",
  hardeningDacl: "Process Memory Guard",
  hardeningExtension: "Extension Point Lock",
  hardeningImageLoad: "DLL Load Guard",
  hardeningSignature: "Binary Signature Policy",
  hardeningAcg: "Dynamic Code Block (ACG)",
  hardeningWindowCapture: "Capture-Excluded Window",
  hardeningPhysicalHooks: "Physical Click Verification",
  snippingModalTitle: "Turn Off Snipping Tool Auto-Save",
  snippingModalBody:
    "When Snipping Tool auto-save is ON, unmasked screenshots are saved automatically to your Pictures folder. Turn OFF auto-save in Snipping Tool, or use KuroNuri Capture (Ctrl+Shift+S).",
  snippingModalAck: "Got It",
  snippingModalClose: "Close",
};

export function getMessages(lang: Language): UiMessages {
  return lang === "en" ? EN : JP;
}
