# KuroNuri — ローカル完結・不可逆マスキング＆クリップボード防御システム

## 概要
**KuroNuri** は、生成 AI やチャットツール・SNS へテキストやスクリーンショットを貼り付ける直前に、**完全ローカル・通信ゼロ・不可逆（復元不能）** で機密情報を破壊・無害化する Windows 常駐セキュリティユーティリティです。

### コア原則
1. **完全オフライン・通信ゼロ**：外部ネットワーク通信・テレメトリ・自動アップデート通信を行わず、ネットワーク通信系クレートおよび外部 LLM ランタイムを一切使用しません。
2. **不可逆な破壊的マスキング**：ぼかし（Blur）や透過オーバーレイ、元ピクセル依存モザイクを禁止し、生 RGBA ピクセルを直接破壊・上書きしたうえでメタデータおよび余剰データを剥離再エンコードします。
3. **非言語・自己構築の判定エンジン**：LLM や外部学習済みウェイトを使用せず、バイナリ内蔵の純 Rust 決定論的エンジン（Isolation Forest ＋ 小規模 MLP ＋ 構造ヒューリスティック）により、正規表現・DPAPI 暗号化辞書と OR 統合された加点専用検知を行います。
4. **要塞化コア＆ゼロリーク**：RAM 常時暗号化 Vault（`CryptProtectMemory` + `VirtualLock` + `zeroize`）、`WDA_EXCLUDEFROMCAPTURE`、プロセス要塞化、物理入力検証（`LLKHF_INJECTED` 拒否）を備えます。
5. **CPU リソース上限制御**：ビルド時（`.cargo/config.toml` の `jobs = 4`）および実機稼働時ともに論理コア数の 80% 以下（6コア機で最大4コア）を上限として動作します。

---

## 進捗状況（Phase 0〜Phase 5）

| Phase | 内容 | 状態 | 主な成果物・検証 |
| :--- | :--- | :--- | :--- |
| **Phase 0** | リポジトリ初期化・Tauri v2 基盤・CPU制限制御 | 完了 | `.cargo/config.toml`, `src-tauri/Cargo.toml`, `config.rs`, React/TS 基盤（`config` 単体テスト 2件 PASS） |
| **Phase 1** | テキスト＆非言語判定AIコア | 完了 | `detector_ai.rs`, `text_masker.rs`, `encrypted_dict.rs`, `unmask_vault.rs`（`cargo test` 8件 PASS：T-04 / T-05 / T-06 含む） |
| **Phase 2** | 画像破壊コア | 完了 | `image_redactor.rs`（`cargo test` 11件 PASS：T-01 / T-02 / T-03 含む） |
| **Phase 3** | OS要塞化＆クリップボード基盤 | 完了 | `hardening.rs`, `clipboard.rs`, `hotkey.rs`, `capture.rs`, `tray.rs`（`cargo test` 15件 PASS：T-07 含む） |
| **Phase 4** | Tauri v2 UI結合＆ローカルOCR | 完了 | `ocr_detector.rs`, `lib.rs` 統合, React UI 一式（`npm run build` 成功・`cargo test` 16件 PASS） |
| **Phase 5** | 最終監査＆リリースビルド | 未着手 | `security_audit.rs`（T-08）, リリースバイナリ検証 |

---

## ビルド・テスト手順（CPU 80% 上限遵守）

```powershell
# フロントエンド依存関係導入・ビルド
$env:UV_THREADPOOL_SIZE = "4"
npm.cmd install
npm.cmd run build

# Rust テスト実行（.cargo/config.toml にて jobs = 4 固定）
$env:CARGO_BUILD_JOBS = "4"
cargo test --manifest-path src-tauri\Cargo.toml
```
