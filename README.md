# KuroNuri — ローカル完結・不可逆マスキング＆クリップボード防御システム

## 概要
**KuroNuri** は、生成 AI やチャットツール・SNS へテキストやスクリーンショットを貼り付ける直前に、**完全ローカル・通信ゼロ・不可逆（復元不能）** で機密情報を破壊・無害化する Windows 常駐セキュリティユーティリティです。

### コア原則
1. **完全オフライン・通信ゼロ**：外部ネットワーク通信・テレメトリ・自動アップデート通信を行わず、Windows ビルド対象にネットワーク通信クレートおよび外部 LLM ランタイムを一切含みません。
2. **不可逆な破壊的マスキング**：ぼかし（Blur）や透過オーバーレイ、元ピクセル依存モザイクを禁止し、生 RGBA ピクセルを直接破壊・上書きしたうえでメタデータ（EXIF / `tEXt` / `zTXt` / `iTXt` / `iCCP`）および余剰末尾データを完全剥離して再エンコードします。
3. **非言語・自己構築の判定エンジン**：LLM や外部学習済みウェイトを使用せず、バイナリ内蔵の純 Rust 決定論的エンジン（Isolation Forest ＋ 小規模 MLP ＋ 構造ヒューリスティック）により、正規表現・DPAPI 暗号化辞書と OR 統合された加点専用検知（線形時間 $O(n)$・タイムアウト時フェイルクローズ）を行います。
4. **要塞化コア＆ゼロリーク**：RAM 常時暗号化 Vault（`CryptProtectMemory` + `VirtualLock` + `zeroize` + TTL）、`WDA_EXCLUDEFROMCAPTURE`、プロセス要塞化（`SetProcessMitigationPolicy` + DACL 強化）、物理入力検証（`LLKHF_INJECTED` / `LLMHF_INJECTED` 拒否）を備えます。
5. **CPU リソース上限制御**：ビルド時（`.cargo/config.toml` の `jobs = 4`）および実機稼働時（`SetProcessAffinityMask`）ともに論理コア数の 80% 以下（6コア機で最大4コア = 66.7%）を上限として動作します。

---

## 進捗状況（Phase 0〜Phase 5 ＋ 外部監査改修 Phase R1〜R19 ＋ 機能拡張 Phase R20〜R23 ＋ 全コード不具合監査改修 Phase R24〜R28 完了）

| Phase | 内容 | 状態 | 主な成果物・実測検証 |
| :--- | :--- | :--- | :--- |
| **Phase 0** | リポジトリ初期化・Tauri v2 基盤・CPU制限制御 | 完了 | `.cargo/config.toml`, `src-tauri/Cargo.toml`, `config.rs`, React/TS 基盤（`config` 単体テスト 2件 PASS） |
| **Phase 1** | テキスト＆非言語判定AIコア | 完了 | `detector_ai.rs`, `text_masker.rs`, `encrypted_dict.rs`, `unmask_vault.rs`（T-04 / T-05 / T-06 PASS） |
| **Phase 2** | 画像破壊コア | 完了 | `image_redactor.rs`（T-01 / T-02 / T-03 PASS） |
| **Phase 3** | OS要塞化＆クリップボード基盤 | 完了 | `hardening.rs`, `clipboard.rs`, `hotkey.rs`, `capture.rs`, `tray.rs`（T-07 PASS） |
| **Phase 4** | Tauri v2 UI結合＆ローカルOCR | 完了 | `ocr_detector.rs`, `lib.rs` 統合, React UI 一式（`npm.cmd run build` 成功） |
| **Phase 5** | 最終監査＆リリースビルド | 完了 | `tests/security_audit.rs`（T-08 PASS）、単一リリースバイナリ実機起動確認済み |
| **Phase R1** | 監査改修：コアセキュリティ・検知精度 | 完了 | `C-01`/`C-02(Rust)`/`C-03`/`H-02`/`H-03` 是正（`cargo test` 計19件 PASS） |
| **Phase R2** | 監査改修：OS連携・OCR・クリップボード信頼性 | 完了 | `H-05`/`M-01`/`M-02`/`M-03`/`M-05` 是正（`cargo test` 計20件 PASS） |
| **Phase R3** | 監査改修：UI自動消去・設定・CSP厳格化 | 完了 | `C-02(UI)`/`H-01`/`H-04`/`L-01`〜`L-04` 是正（`npm build` 成功・`cargo test` 計21件 PASS） |
| **Phase R4** | 監査改修：T-08拡張・自己診断・本番検証 | 完了 | `M-04`・`--self-check-hardening`・実機確認（`cargo test` 計22件 PASS） |
| **Phase R5** | 監査改修：残ギャップ完全補完・全17項目100%整合 | 完了 | `H-04`/`M-04`/`C-02(UI)`/`M-05`/`H-01`/`L-01`/`L-02` 補完（`cargo test` 計22件 PASS・本番ビルド実測完了） |
| **Phase R6** | 実運用競合解消・TTL自動解放・ビューア60秒化 | 完了 | ホットキー同期再登録・Vault TTL自動ゼロクリア・`UnmaskViewer` 純粋状態更新/60秒化（`cargo test` 計23件 PASS） |
| **Phase R7** | メモリフォレンジック・認証厳格化・検知抜け是正 | 完了 | キー打鍵バイパス/領域外クリック拒否・WDA未適用アンマスク拒否・0バイト辞書拒否・`Zeroizing`徹底・偽`[KN:`耐性・カード/トークン/日本語助詞検知強化（`cargo test` 計23件 PASS） |
| **Phase R8** | OS保護・画像/OCR安全化・多重起動排他制御 | 完了 | DXGI全モニター検証・`CF_DIB`上限/`BI_BITFIELDS`・OCR MTA分離/3pxパディング・クリップボード上限/CAS消去・ホットキー競合ロールバック・`SingleInstanceGuard`（`cargo test` 計25件 PASS） |
| **Phase R9** | UI安全性・通知改善・要塞化下実動作自己診断 | 完了 | `ImageEditor`再描画競合/ドラッグ解放是正・`SecureInput`自動消去/手動クリア・`SettingsPanel`インラインスタイル完全撤廃・`kuronuri://operation-alert`異常通知・D3D11/OCR/Vault要塞化下自己診断（`cargo test` 計25件 PASS） |
| **Phase R10** | 再監査改修：検出精度・NFKC正規化・メモリ安全性強化 | 完了 | 結合クラスタ単位NFKC・不可視文字先行除外・カード短縮検知・JSON/URI/`氏名`検知是正・Vault 2パス確保・`image_redactor`/OCR `Zeroizing`化・OCR記号連結・辞書部分重複/破損JSON拒否（`cargo test` 計30件 PASS） |
| **Phase R11** | 再監査改修：OS要塞化・デッドロック・最小権限・監査強化 | 完了 | クリップボード保護フラグ先入れ/ロールバック/TOCTOU根絶・AB-BAデッドロック解消・ライブWDA検証・単調時計/Seqlock/クライアント領域＆Zオーダー認証・DXGI形式/RowPitch検証・最小権限capability化・T-08抜け穴閉鎖（`cargo test` 計30件 PASS） |
| **Phase R12** | 再監査改修：UI非同期競合・直接コピー遮断・世代検証・最終リリース | 完了 | Rust/UI世代必須検証・`UnmaskViewer`直接コピー禁止＆非同期/隠蔽消去・`ImageEditor`キャンバス解放/ウィンドウ外ドラッグ/高DPIクリック/誤Enter抑止・`SecureInput`/`SettingsPanel`隠蔽時消去＆数値検証・トレイ設定同期（`cargo test` 計30件 PASS・`npm run build` / `tauri build --no-bundle` 成功） |
| **Phase R13** | 最終差分再検証改修：監視終了デッドロック・Seqlock・失敗保護・破棄世代検証 | 完了 | クリップボード監視コールバック非同期オフロード＆終了時Mutex解放順序是正・`PhysicalInputGuard` Seqlockメモリオーダリング＆枯渇時フェイルクローズ・クリップボード未開錠時外部シーケンス保護・`discard_image_session`世代検証＆確定/破棄後次世代保護（`cargo test` 計30件 PASS・`tauri build --no-bundle` 成功） |
| **Phase R14** | コアセキュリティ強化：Vault上限/増幅防止・検知境界・OCR縮小・画像/設定/辞書検証 | 完了 | Vaultエントリ/総容量/展開増幅・トークン衝突上限設定、`Basic`/PGP/`IPv6`/括弧・単一ハイフン電話番号検知強化、AI URLクエリ区切り・スペース区切り氏名/節境界クリア・特徴量計算タイムアウト監視、OCR自動縮小＆座標逆算＆`SoftwareBitmap::Close()`解放、画像事前寸法上限検証・不透明アルファ検証・辞書上限`try_add_term`実装（`cargo test` 計36件 PASS・`npm run build` 成功） |
| **Phase R15** | OS要塞化・フェイルクローズ統合・最終リリース検証 | 完了 | `dict_corrupted` 時マスク/OCRフェイルクローズ、`capture_in_progress` RAII排他制御、`backup_corrupted_config` 破損設定退避、トレイ即時マスク非同期オフロード、`instance.lock` + SID派生DACLミューテックスによるスクワッティング耐性、`read_clipboard_text` オープン先行TOCTOU排除＆UTF-16 `Zeroizing` 復号、IPC不透明/辞書検証結合（`cargo test` 計40件 PASS・`tauri build --no-bundle` 成功） |
| **Phase R16** | 完全是正第1段：コア検知・Vault・辞書・設定・画像処理・panic戦略（`#01`〜`#24`・`main` `31ef91a`） | 完了 | 1修正1コミット＋独立クロス監査追跡8件の計32コミット実施（単体69件＋統合2件＝計71件 PASS） |
| **Phase R17** | 完全是正第2段：OS要塞化・IPC・クリップボード・キャプチャ・T-08（`#25`〜`#40`・`main` `50626bc`） | 完了 | 1修正1コミット＋独立クロス監査追跡4件の計20コミット実施（単体81件＋統合4件＝計85件 PASS） |
| **Phase R18** | 完全是正第3段：WebView2要塞化・UI非同期競合・CSP厳格化（`#41`〜`#53`・`main` `cb2490a`） | 完了 | 1修正1コミット＋独立クロス監査追跡4件の計17コミット実施（単体84件＋統合4件＝計88件 PASS・`npm.cmd run build` 成功） |
| **Phase R19** | 最終リリースビルド・自己診断・53件エビデンス記録 | 完了 | `cargo test` 計88件 PASS・`npm.cmd run build` 成功・`tauri build --no-bundle`（`11,762,688 bytes`）・`--self-check-hardening` 終了コード `0`・53件エビデンス確定 |
| **Phase R20** | 画像OCR 3層候補データモデル＆第2層（番号・金額系）線形検出 | 完了 | `OcrSuggestion.tier` 追加・第2層線形検出（金額/カンマ数値/ハイフン番号/4桁以上連続数字・時刻/日付除外）・上位層優先重複排除（`cargo test` 単体85件＋統合4件＝計89件 PASS・警告0） |
| **Phase R21** | 画像OCR 第3層（表見出し直下セル＋日付表記）検出エンジン | 完了 | 2次元視覚行グルーピング・見出し列境界算出・直下文字セル抽出（フッター打切り）・日付表記抽出・タイムアウトフェイルクローズ（`cargo test` 単体87件＋統合4件＝計91件 PASS・警告0） |
| **Phase R22** | フロントエンドUI 3層色分け描画＆層別ON/OFF・一括/個別選択 | 完了 | `types.ts`, `messages.ts`(JP/EN), `ImageEditor.tsx`, `styles.css` 更新（赤/橙/青枠描画・層別トグル/一括適用・表示中一括適用・0件通知、`npm.cmd run build` 成功・`INLINE_STYLE_COUNT=0`・T-08 4件 PASS） |
| **Phase R23** | 3層OCR拡張 総合検証・単一リリースビルド・自己診断確定 | 完了 | 禁止パターン新規混入0件、`cargo test` 計91件 PASS（警告0）、`npm.cmd run build` 成功、`tauri build --no-bundle`（`11,808,256 bytes`）、`--self-check-hardening` 終了コード `0`・残存プロセス `0` |
| **Phase R24** | 全コード監査改修第1段：コア検知・OCR・画像マスキング | 完了 | `text_masker.rs` / `detector_ai.rs` / `ocr_detector.rs` / `image_redactor.rs` の33件是正（単体91件＋統合4件＝計95件 PASS・警告0） |
| **Phase R25** | 全コード監査改修第2段：Vault・辞書・設定・T-08監査 | 完了 | `unmask_vault.rs` / `encrypted_dict.rs` / `config.rs` / `tauri.conf.json` / `security_audit.rs` の19件是正（単体94件＋統合5件＝計99件 PASS・警告0） |
| **Phase R26** | 全コード監査改修第3段：OS要塞化・クリップボード・IPC | 完了 | `Cargo.toml` / `hardening.rs` / `clipboard.rs` / `capture.rs` / `hotkey.rs` / `lib.rs` / `main.rs` の20件是正（単体97件＋統合5件＝計102件 PASS・警告0） |
| **Phase R27** | 全コード監査改修第4段：フロントエンドUI・状態同期・入力保護 | 完了 | `App.tsx` / `ImageEditor.tsx` / `SettingsPanel.tsx` / `UnmaskViewer.tsx` / `SecureInput.tsx` / `messages.ts` / `styles.css` の18件是正（`npm.cmd run build` 成功・`INLINE_STYLE_COUNT=0`・T-08 5件 PASS） |
| **Phase R28** | 全コード監査改修第5段：最終検証・リリースビルド・自己診断確定 | 完了 | 新規禁止パターン0件、`INLINE_STYLE_COUNT=0`、`cargo test` 計102件 PASS（警告0）、`npm.cmd run build` 成功、`tauri build --no-bundle`（`12,205,056 bytes`）、`--self-check-hardening` で要塞化/D3D11/OCR/Vault全PASS・非対話シェル制約によるキャプチャ `0x80070005` を `AUD-89` 厳格判定で終了コード `1` 検知・残存プロセス `0` |

---

## 検収テスト実測結果（T-01〜T-08）

`cargo test --manifest-path src-tauri\Cargo.toml -- --nocapture` 実行結果：**102 passed / 0 failed / 0 ignored**（ライブラリ単体 97件 ＋ 統合監査 5件・警告 0 件）

| テストID | 対象 | 検証内容と実測結果 |
| :--- | :--- | :--- |
| **T-01** | `image_redactor` | 純赤画像 `(10,10)-(50,50)` のベタ塗り→PNG再エンコード→デコード後、矩形内 `(0,0,0,255)`・矩形外 `(255,0,0,255)` 全ピクセル一致（PASS） |
| **T-02** | `image_redactor` | 純赤・純青の2画像へ同一シードで破壊的ダミーモザイク適用後、対象領域ピクセルが 1ビット差異なく完全一致（PASS） |
| **T-03** | `image_redactor` | `tEXt("SECRET_META")`・`eXIf`・`IEND` 後の余剰末尾データ入りPNG処理後、出力バイナリに不要チャンク・余剰データが 0バイト残存（PASS） |
| **T-04** | `text_masker` | 全角電話番号・ゼロ幅文字混入メール・`sk-...`・DPAPI暗号化辞書語・文脈機密を処理し、元文字列残存ゼロ・`[KN:xxxxxx]` 置換・同一語同一トークン（PASS） |
| **T-05** | `detector_ai` / `text_masker` | AI検知0件でも正規表現・辞書検知が解除されず、超長文・タイムアウト・上限超過入力で安全にフェイルクローズ（PASS） |
| **T-06** | `unmask_vault` | `CryptProtectMemory` 暗号化格納・復元・TTL超過／手動クリア後の復元不能とゼロクリア完了、および 1秒未満残時間切り上げを検証（PASS） |
| **T-07** | `hardening` / `clipboard` | `LLKHF_INJECTED` / `LLMHF_INJECTED` 偽装入力拒否、ボタン矩形・有限性・クライアント境界検証、`ClipboardLoopGuard` 自己書き込みループ遮断＆ワーカーデッドロック回避を検証（PASS） |
| **T-08** | `security_audit` | `Cargo.toml` / `Cargo.lock`・Windows 依存グラフ禁止クレート/feature 0件、`TODO`/`FIXME`/禁止マーカー 0件、Rust 通信（`std::net`/`WinHttp`/`Win32::Networking`/`Web::Http`/`Networking::Sockets` 等）・プロセス起動 API・ブラー 0件、TS/TSX/CSS 通信・インラインコメント悪用・Web ストレージ・インラインスタイル 0件、WebView2 要塞化（`incognito`/`generalAutofillEnabled:false`/`browser_accelerator_keys(false)`/`@media print`）・CSP（`connect-src 'none'`, `blob:` 禁止, `frame-ancestors 'none'`）・`visible: false` 確認、辞書破損フェイルクローズ＆Vault 統合確認（4件 PASS） |

> **注記（T-08 依存ロックについて）**: `tauri v2.13.0` 本体の `Cargo.toml` が Android/iOS 専用ターゲット条件付き依存として `reqwest` を定義しているため、`Cargo.lock` には非Windowsターゲット用の `reqwest` / `hyper` エントリが記録されますが、`cargo metadata --filter-platform x86_64-pc-windows-msvc` で Windows ビルド依存グラフには 1件も含まれないことを機械的に検証済みです。

---

## 全53件是正エビデンス一覧（Phase R16〜R18）

| ID | コミット（追跡含む） | 主な対象ファイル | 是正内容・検証根拠 |
| :--- | :--- | :--- | :--- |
| `#01` | `203fa3e` | `detector_ai.rs` | クエリ・フラグメント専用走査による URL 秘密抽出と一般パスワード値保護（`r16_01_*` PASS） |
| `#02` | `0a3a69a`, `dc53d34` | `text_masker.rs` | IPv6/IPv4/電話番号境界拒否時の1文字前進と過大不正一致45Bジャンプで線形時間維持（`r16_02_*` PASS） |
| `#03` | `494f2a9` | `unmask_vault.rs` | 固定11バイト `[KN:xxxxxx]` 判定による O(N²) 擬似トークン退行解消（`r16_03_*` PASS） |
| `#04` | `a085e2e` | `encrypted_dict.rs` | 辞書読み込み件数・項目長超過時の無言切り捨て廃止とフェイルクローズ化（`r16_04_*` PASS） |
| `#05` | `655bda2` | `encrypted_dict.rs`, `config.rs` | `Path::exists()` 廃止と `ErrorKind::NotFound` 明示分岐による誤初期化防止（`r16_05_*` PASS） |
| `#06` | `e69f00f` | `ocr_detector.rs` | OCR 単語間の広ギャップへの空白挿入による日本語・英数字連結改善（`r16_06_*` PASS） |
| `#07` | `f0648c2` | `detector_ai.rs` | 1文字姓/名および漢字・カナ・ひらがな混在氏名の検知対応（`r16_07_*` PASS） |
| `#08` | `983aacd`, `080bb98`, `7265081` | `encrypted_dict.rs` | 辞書一致上限と 2x ヒステリシス圧縮・時間計測によるメモリ枯渇・遅延防御（`r16_08_*` PASS） |
| `#09` | `4b0c401` | `image_redactor.rs` | デコード前後の総画素数上限チェックによる RGBA 変換ピークメモリ制限（`r16_09_*` PASS） |
| `#10` | `9808c3b` | `text_masker.rs` | ハイフン後続数値列があるカード番号の部分Luhn誤一致・漏洩防止（`r16_10_*` PASS） |
| `#11` | `a922cd1` | `text_masker.rs` | 異体字セレクタ・タグ文字・非空白 C0 制御文字の不可視文字事前除去（`r16_11_*` PASS） |
| `#12` | `2be0dac`, `5dab5d0` | `detector_ai.rs` | 日本語助詞・接尾辞剝離および敬称終端での個人情報後続ウィンドウ閉鎖（`r16_12_*` PASS） |
| `#13` | `5d9755b`, `a386ad0` | `detector_ai.rs` | 接頭辞付き代入と URL フラグメント/直書き URL 値の保護（`r16_13_*` PASS） |
| `#14` | `cb6ff5a`, `403f6a9` | `text_masker.rs`, `detector_ai.rs` | 日付/符号付き数値/C++スコープ/`spin` 誤検知抑止と camelCase 機密キー維持（`r16_14_*` PASS） |
| `#15` | `70223c3` | `ocr_detector.rs` | `std::thread::scope` による全画像複製削減と WinRT `IBuffer` 即時解放（`ocr_detector` 全テスト PASS） |
| `#16` | `0b17383` | `encrypted_dict.rs` | 事前 NFKC 生語長検証・辞書ファイル上限・ロード時 O(N log N) 一括ソート（`r16_16_*` PASS） |
| `#17` | `e94b6e9`, `c1a7c05` | `config.rs` | `backup_corrupted_config` の `create_new` 原子的書き込みと 1 MiB ストリーミング上限（`r16_17_*` PASS） |
| `#18` | `4264703`, `7fbbf22` | `text_masker.rs` | 8文字以上の Basic 認証（片側/URL安全/非パディング含む）の英単語誤爆なし検知（`r16_18_*` PASS） |
| `#19` | `b870f93` | `detector_ai.rs` | 空の引用符値・空トークン到達時の `recent_label_state` 即時クリア（`r16_19_*` PASS） |
| `#20` | `8774b55` | `unmask_vault.rs` | 格納成功および既存ヒット時のみ Vault `last_activity` を更新し失敗時の TTL 延長遮断（`r16_20_*` PASS） |
| `#21` | `e92b195` | `image_redactor.rs` | `BI_ALPHABITFIELDS` 16バイトマスクオフセットの正確な `CF_DIB` デコード（`r16_21_*` PASS） |
| `#22` | `6d17752` | `encrypted_dict.rs` | `DictPayloadV1` 内の語句要素を `SecretTerm` 化し部分パース失敗時も含め `Zeroize`（`r16_22_*` PASS） |
| `#23` | `f72ccf1` | `config.rs` | `AppConfig::load_or_default` での 1 MiB ファイルサイズ上限検証（`r16_23_*` PASS） |
| `#24` | `cc84137` | `src-tauri/Cargo.toml` | release プロファイルを `panic = "unwind"` へ設定し `Drop` ゼロ化と OCR 異常回復を維持 |
| `#25` | `0b1ede3` | `hardening.rs` | `SingleInstanceGuard` の `AlreadyRunning` を共有/ロック違反のみに限定し非ファイル/リパースポイントを拒否（`r17_25_*` PASS） |
| `#26` | `9707fb3` | `capture.rs` | DXGI アダプタ・出力エラー発生時の確実な失敗返却と GDI フォールバック強制（`r17_26_*` PASS） |
| `#27` | `f3e21a2` | `capture.rs` | GDI キャプチャで `BitBlt` 直後・`GetDIBits` 前に `SelectObject(..., old_obj)` を復元 |
| `#28` | `47c86db`, `84806b9` | `clipboard.rs`, `lib.rs` | 単一 `Condvar` 自動消去ワーカーの世代管理・競合リトライ・終了時自己 `join` デッドロック防止（`r17_28_*` PASS） |
| `#29` | `0a1d280` | `clipboard.rs` | `GlobalSize == 0` 時に空文字で成功扱いせず明示的 `Err` 返却（`r17_29_*` PASS） |
| `#30` | `25cd342` | `clipboard.rs` | バッファ複製直後の即時 `CloseClipboard()` によるデコード前のクリップボードロック解放 |
| `#31` | `bc08e95` | `clipboard.rs` | `OpenClipboard` ロック内での `GetClipboardSequenceNumber()` 再検証による画像 TOCTOU 遮断（`r17_31_*` PASS） |
| `#32` | `f33c6b7` | `lib.rs` | ホットキー未変更の `update_config` 時にホットキー競合警告を保持（`r17_32_*` PASS） |
| `#33` | `187dac1` | `lib.rs` | トレイ `MENU_TOGGLE_SNIPPING` 失敗時に永続設定とメニューチェックを再同期 |
| `#34` | `1685ce9`, `60ac390` | `hardening.rs`, `lib.rs`, `UnmaskViewer.tsx` | コピー含むライブ WDA 強制・800ms クリック窓・ボタンクライアント矩形（境界/有限性/上限含む）検証（`r17_34_*` PASS） |
| `#35` | `24649e4` | `lib.rs` | `get_active_image_preview` / `commit_image_redaction` の短ロック＋`spawn_blocking` 非同期化と世代検証 |
| `#36` | `33b609b` | `hardening.rs`, `clipboard.rs`, `hotkey.rs` | 全4常駐スレッドの RAII `ThreadIdClearGuard` と `stop()` 内 `swap(0)`（`r17_36_*` PASS） |
| `#37` | `4b05c7d` | `hardening.rs` | `CreateMutexW` 直後かつ `LocalFree` 前の `GetLastError()` 退避 |
| `#38` | `2da2095` | `lib.rs` | `mask_text_direct` / `add_dict_entry` / `remove_dict_entry` 引数の先頭 `Zeroizing` 化 |
| `#39` | `a201b54`, `782a646` | `clipboard.rs`, `lib.rs` | 破損 PNG の `CF_DIB` フォールバック・失敗時 `WATCH_CONTEXT` 解放・非活性リスナーの警告と有効化拒否（`r17_39_*` PASS） |
| `#40` | `1396e29`, `3b55ade` | `tests/security_audit.rs` | T-08 へ `Cargo.toml` feature・`Win32::Networking`/`Web::Http`/`Networking::Sockets`・CSS/コメントバイパス検査を追加（`r17_40_*` PASS） |
| `#41` | `ce4ea65` | `tauri.conf.json`, `lib.rs`, `styles.css`, `App.tsx`, `UnmaskViewer.tsx`, `security_audit.rs` | WebView2 `incognito` / `generalAutofillEnabled:false` / `browser_accelerator_keys(false)`・`@media print`・印刷/保存/検索遮断（T-08 PASS・`npm build` 成功） |
| `#42` | `993cbbd` | `App.tsx`, `SecureInput.tsx` | Vault 消去連動・`blur`・60秒アイドル壁時計・安全コピー後 `rawInput` 自動消去（`npm build` 成功） |
| `#43` | `93ddb17` | `unmask_vault.rs` | `remaining_ttl_secs` の1秒未満切り上げ（`vault_ttl_secs = 1` 即失効防止）（`r18_43_*` PASS） |
| `#44` | `dcb78e4`, `0928488` | `lib.rs`, `ImageEditor.tsx`, `SettingsPanel.tsx` | 可視状態確認付き `kuronuri://window-shown` 通知とエディタ/辞書再読込（`r18_44_*` PASS・`npm build` 成功） |
| `#45` | `2b48198`, `54e127f` | `ImageEditor.tsx`, `styles.css` | `Escape`/`Ctrl+Z` 修正と `<canvas tabIndex={-1}>` への `focusCanvas()` による誤 `Enter` 抑止（T-08 PASS・`npm build` 成功） |
| `#46` | `53a46b2` | `UnmaskViewer.tsx` | ビューア60秒・クリップボード自動消去の壁時計デッドライン化と復帰時即再計算（`npm build` 成功） |
| `#47` | `b26ec25` | `UnmaskViewer.tsx` | `mountedRef`・`clearEpochRef`・エラー時 `clearViewer(false)` による非同期競合・残留防止（`npm build` 成功） |
| `#48` | `95a2760`, `2c59d5f` | `SettingsPanel.tsx` | `dirtyKeysRef` による項目別未保存保護と外部変更（言語・Snipping設定等）の非破壊マージ（`npm build` 成功） |
| `#49` | `1ea8382` | `lib.rs`, `App.tsx` | 破損 `config.toml` 保存回復時の警告単独解除と UI 側警告再同期（`r18_49_*` PASS・`npm build` 成功） |
| `#50` | `36aff88`, `72d0528` | `SecureInput.tsx` | 入力変更・失敗時の結果消去、処理中 `disabled={busy}`、編集時エポック更新（`npm build` 成功） |
| `#51` | `4fdab74` | `ImageEditor.tsx`, `styles.css` | `e.preventDefault()`/`user-select: none`・`blur` 時ドラッグ中断・Canvas バッファ再利用・`handleDiscard` `busy` 保護（`npm build` 成功） |
| `#52` | `b6a2285` | `App.tsx`, `SettingsPanel.tsx`, `ImageEditor.tsx`, `messages.ts` | クイック操作連打抑止・永続 `solid_fill_rgba` カラーピッカー・閾値下限一致・残語句 i18n 化（`npm build` 成功） |
| `#53` | `e51b4f6` | `tauri.conf.json`, `types.ts`, `security_audit.rs` | CSP から `blob:` 削除＋`frame-ancestors 'none'` 追加・未使用型削除・T-08 強制（T-08 PASS・`npm build` 成功） |

---

## モジュール構成

```text
src-tauri/src/
├── core/
│   ├── detector_ai.rs      # 非言語・自己構築判定エンジン（IsolationForest + SmallMlp + O(n) 特徴抽出）
│   ├── text_masker.rs      # NFKC正規化・正規表現・辞書・AIのOR統合＆[KN:xxxxxx]置換
│   ├── unmask_vault.rs     # RAM常時暗号化Vault（CryptProtectMemory・VirtualLock・zeroize・TTL）
│   ├── image_redactor.rs   # 生RGBA破壊・ダミーモザイク・メタデータ剥離クリーンPNG/DIB再エンコード
│   └── ocr_detector.rs     # Windows.Media.Ocr ローカルOCR 3層候補抽出（第1層高確度機密・第2層番号/金額・第3層表セル/日付・提案専用）
├── os/
│   ├── hardening.rs        # CPU 80%アフィニティ制御・Mitigation・DACL・WDA・LLKHF_INJECTED検証
│   ├── clipboard.rs        # AddClipboardFormatListener・無限ループ防止・履歴/クラウド同期遮断
│   ├── hotkey.rs           # グローバルホットキー登録・イベントディスパッチ
│   ├── capture.rs          # 自前画面キャプチャ（DXGI Desktop Duplication優先＋GDIフォールバック）
│   └── tray.rs             # タスクトレイ常駐・JP/EN連動メニュー制御
├── storage/
│   └── encrypted_dict.rs   # DPAPI（CryptProtectData）によるカスタム辞書暗号化保存
├── config.rs               # config.toml の読み書き・バリデーション
├── lib.rs                  # 全モジュール統合・Tauri IPCコマンド・終了時Vaultゼロクリア
└── main.rs                 # エントリーポイント
```

---

## ビルド・テスト・起動手順（CPU 80% 上限遵守）

```powershell
# フロントエンド依存関係導入・本番ビルド
$env:UV_THREADPOOL_SIZE = "4"
npm.cmd install
npm.cmd run build

# 全自動テスト実行（T-01〜T-08 / .cargo/config.toml にて jobs = 4 固定）
$env:CARGO_BUILD_JOBS = "4"
cargo test --manifest-path src-tauri\Cargo.toml -- --nocapture

# 単一リリースバイナリのビルド
$env:CARGO_BUILD_JOBS = "4"
$env:UV_THREADPOOL_SIZE = "4"
npx.cmd tauri build --no-bundle
```

* 生成バイナリ実測：`src-tauri\target\release\kuronuri.exe`（`12,559,872 bytes`）
* 自動テスト実測：Rust 単体・統合 `124` 件 PASS（警告 `0` 件）＋ 静的セキュリティ監査 `8` 件 PASS（計 `132` 件）、`npm.cmd run build` 0 エラー、禁止パターン（新規 `unwrap_or(false)`・`#[allow`・`style=`・`.blur(` 等）新規 `0` 件
* 要塞化自己診断（`--self-check-hardening`）：`cpu_affinity_applied: true`（`4/6 cores`）、`dynamic_code_acg: true`、`signature_policy: true`、`extension_point_disable: true`、`image_load_policy: true`、`process_dacl_hardened: true`、`d3d11_after_hardening_ok: true`（`2` アダプタ）、`ocr_after_hardening_ok: true`、`vault_lock_after_hardening_ok: true`、`notes: []`（実行前後とも残存 `kuronuri` プロセス `0` 件）
  * ※ 非対話シェル環境ではデスクトップセッション権限制約により `capture_after_hardening_ok: false`（DXGI `DuplicateOutput` / GDI `BitBlt` ともに `0x80070005`、今回は `0/1` 出力・`d3d11_adapters_ok: 2` を検出）となり、`AUD-89` で厳格化した自己診断の終了コード判定により期待通り終了コード `1` を返却しました（通常デスクトップセッションでの起動・キャプチャ・UI 操作・自己診断再実行等の対話 GUI E2E は未検証です）。

---

## 全コード不具合監査 90 件是正サマリ（Phase R24〜R28）

全 28 ソースファイルに対する敵対的監査で検出した 90 件（`AUD-01`〜`AUD-90`）の是正を 5 フェーズで完了しています。

| Phase | ブランチ | 統合コミット | 対象ファイル・是正件数 |
| :--- | :--- | :--- | :--- |
| **Phase R24** | `feature/r24-audit-core-detection-ocr-image` | `8fe9272` | `text_masker.rs`, `detector_ai.rs`, `ocr_detector.rs`, `image_redactor.rs`（33 件） |
| **Phase R25** | `feature/r25-audit-vault-dict-config-t08` | `f32dbb4` | `unmask_vault.rs`, `encrypted_dict.rs`, `config.rs`, `tauri.conf.json`, `security_audit.rs`（19 件） |
| **Phase R26** | `feature/r26-audit-os-clipboard-ipc` | `d809952` | `Cargo.toml`, `hardening.rs`, `clipboard.rs`, `capture.rs`, `hotkey.rs`, `lib.rs`, `main.rs`（20 件） |
| **Phase R27** | `feature/r27-audit-frontend-ui` | `f0eb77c` | `App.tsx`, `ImageEditor.tsx`, `SettingsPanel.tsx`, `UnmaskViewer.tsx`, `SecureInput.tsx`, `messages.ts`, `styles.css`（18 件） |
| **Phase R28** | `feature/r28-audit-90-release-evidence` | `15a41ce` | 全体静的・単体・統合テスト再検証、単一リリースバイナリ生成、`--self-check-hardening` 実測、証跡記録 |

---

## 第2次全コード不具合監査 65 件是正サマリ（Phase R29〜R33）

第 2 次敵対的監査で検出した 65 件の是正を 5 フェーズで完了しています。

| Phase | ブランチ | 統合コミット | 対象ファイル・是正件数 |
| :--- | :--- | :--- | :--- |
| **Phase R29** | `feature/r29-audit2-core-detection-ocr-image` | `d026e78` | `text_masker.rs`, `detector_ai.rs`, `ocr_detector.rs`, `image_redactor.rs`（14 件 / Rust テスト 101 + 5 件 PASS） |
| **Phase R30** | `feature/r30-audit2-vault-dict-config-t08` | `39c8dc5` | `unmask_vault.rs`, `encrypted_dict.rs`, `config.rs`, `Cargo.toml`, `tauri.conf.json`, `security_audit.rs`（17 件 / Rust テスト 104 + 6 件 PASS） |
| **Phase R31** | `feature/r31-audit2-os-clipboard-capture-ipc` | `1129afa` | `clipboard.rs`, `capture.rs`, `hardening.rs`, `lib.rs`（17 件 + B-M06 / Rust テスト 108 + 6 件 PASS） |
| **Phase R32** | `feature/r32-audit2-frontend-ui` | `0399067` | `App.tsx`, `ImageEditor.tsx`, `SettingsPanel.tsx`, `SecureInput.tsx`, `UnmaskViewer.tsx`, `messages.ts`, `styles.css`, `tauri.conf.json`（16 件 / `npm run build` + `INLINE_STYLE_COUNT=0` + `security_audit` 6 件 PASS） |
| **Phase R33** | `feature/r33-audit2-65-release-evidence` | `8f45e23` | 禁止パターン新規 `0` 件・Rust 全テスト `108 + 6` 件 PASS・`npm run build` 0 エラー・リリースビルド `12,368,896 bytes`・`--self-check-hardening` 実測（証跡記録） |

---

## 実機 OCR 精度改善（Phase R34）

実画面検証で確認された OCR 候補の誤分断・敬称氏名漏れ・金融表見出しや金額表記揺れ・表境界の誤吸収・タスクバー誤読の 6 系統を `ocr_detector.rs` で改善しました。

| Phase | ブランチ | 統合コミット | 対象ファイル・内容 |
| :--- | :--- | :--- | :--- |
| **Phase R34** | `feature/r34-ocr-realworld-precision` | `9113193` | `ocr_detector.rs`（敬称付き氏名 Tier 1 検出、超近接数字連結、金融見出し拡充・空白/`.` 区切り金額許容、空白揺れ日付結合・日本語時刻除外、英字プレフィックスコード、`円` 単独セル・セクション区切り・タスクバー雑音抑止 / Rust テスト `109 + 6` 件 PASS、`npm run build` 0 エラー、`12,390,912 bytes`） |

---

## 第3次全コード不具合監査 44 件是正サマリ（Phase R35〜R39）

第 3 次敵対的監査で検出した 44 件（重大 0 / 高 13 / 中 17 / 低 14）の是正を全 5 フェーズで完了しています（自動テスト・静的監査・リリースビルド実測済み／実デスクトップ GUI E2E は未検証）。

| Phase | ブランチ | 統合コミット | 対象ファイル・是正件数 |
| :--- | :--- | :--- | :--- |
| **Phase R35** | `feature/r35-audit3-core-detection-ocr-image` | `e661f10` | `text_masker.rs`, `detector_ai.rs`, `ocr_detector.rs`（13 件 / Rust テスト `112 + 6` 件 PASS） |
| **Phase R36** | `feature/r36-audit3-vault-dict-config-t08` | `e89d155` | `unmask_vault.rs`, `encrypted_dict.rs`, `config.rs`, `security_audit.rs`（10 件 / Rust テスト `114 + 7` 件 PASS） |
| **Phase R37** | `feature/r37-audit3-os-clipboard-capture-ipc` | `d547aa1` | `clipboard.rs`, `capture.rs`, `hardening.rs`, `main.rs`, `lib.rs`（12 件 / Rust テスト `117 + 7` 件 PASS） |
| **Phase R38** | `feature/r38-audit3-frontend-ui` | `789cc8f` | `styles.css`, `messages.ts`, `App.tsx`, `SettingsPanel.tsx`, `ImageEditor.tsx`, `SecureInput.tsx`, `UnmaskViewer.tsx`（9 件 / `npm.cmd run build` + 静的監査 `7` 件 PASS） |
| **Phase R39** | `feature/r39-audit3-44-release-evidence` | `9134fba` | 最終検証（`117 + 7 = 124` 件 PASS / 禁止パターン新規 0 件）・`kuronuri.exe`（`12,476,928 bytes`）実測・`--self-check-hardening` 実測・証跡更新 |

---

## 変更差分監査（Phase R35〜R38 対象）25 件是正サマリ（Phase R40〜R42）

Phase R35〜R38 の変更差分に対する敵対的コード監査で検出した 25 件（重大 1 / 高 9 / 中 8 / 低 7）の是正を全 3 フェーズで完了しています（自動テスト・静的監査・リリースビルド実測済み／実デスクトップ GUI E2E は未検証）。

| Phase | ブランチ | 統合コミット | 対象ファイル・是正件数 |
| :--- | :--- | :--- | :--- |
| **Phase R40** | `feature/r40-diff-audit-os-core` | `ef5fa77` | `clipboard.rs`, `lib.rs`, `capture.rs`, `text_masker.rs`, `detector_ai.rs`, `ocr_detector.rs`（12 件 / Rust テスト `122 + 7` 件 PASS） |
| **Phase R41** | `feature/r41-diff-audit-config-t08-frontend` | `a836143` | `config.rs`, `encrypted_dict.rs`, `security_audit.rs`, `App.tsx`, `SettingsPanel.tsx`, `ImageEditor.tsx`（13 件 / `npm.cmd run build` + Rust テスト `123 + 8` 件 PASS） |
| **Phase R42** | `feature/r42-diff-audit-release-evidence` | `0b4412c` | 最終検証（`123 + 8 = 131` 件 PASS / 禁止パターン新規 0 件）・`kuronuri.exe`（`12,507,136 bytes`）再ビルド・`--self-check-hardening` 実測・証跡更新 |

---

## 一般ユーザー向け UI 全面刷新・実画面 OCR 3 課題改善（Phase R43〜R45）

自動テスト・静的監査・リリースビルド実測済み／実デスクトップ GUI E2E は未検証です。

| Phase | ブランチ | 統合コミット | 主な改修内容・検証実測 |
| :--- | :--- | :--- | :--- |
| **Phase R43** | `feature/r43-ux-friendly-ui-redesign` | `8f74976` | 文言の全面日常語化・3 ステップ導線・上部バー整理・画像フィット表示切替・クリップボード画像取込・設定画面階層化（`npm.cmd run build` + Rust テスト `123 + 8` 件 PASS） |
| **Phase R44** | `feature/r44-ocr-realworld-kv-wrapped-secrets` | `489cff3` | 横並び KV 表値セル抽出・複数行折り返し API キー追跡・金額カンマ前後空白分断＆伏字メール検出（`ocr_detector.rs` / Rust テスト `124 + 8` 件 PASS） |
| **Phase R45** | `feature/r45-ux-ocr-release-evidence` | 本コミット | 最終検証・リリースビルド・証跡更新（`npm.cmd run build` 0 エラー / Rust `124 + 8 = 132` 件 PASS・警告 `0` 件 / `kuronuri.exe` `12,559,872 bytes` / `--self-check-hardening` 実測・残存プロセス `0` 件） |
