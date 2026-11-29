use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn collect_files(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | "node_modules" | "dist" | ".git" | "gen") {
                continue;
            }
            collect_files(&path, exts, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if exts.contains(&ext) {
                out.push(path);
            }
        }
    }
}

#[test]
fn t08_security_audit_passes_all_static_checks() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let manifest_path = manifest_dir.join("Cargo.toml");
    let repo_root = manifest_dir
        .parent()
        .expect("repo root")
        .to_path_buf();

    let cargo_toml = fs::read_to_string(&manifest_path).expect("read Cargo.toml");
    let cargo_lock = fs::read_to_string(manifest_dir.join("Cargo.lock")).expect("read Cargo.lock");

    let forbidden_crates = [
        "reqwest",
        "hyper",
        "ureq",
        "tokio-tungstenite",
        "surf",
        "isahc",
        "awc",
        "curl",
        "tauri-plugin-http",
        "tauri-plugin-updater",
        "ort",
        "llama-cpp",
        "candle-core",
        "mistralrs",
    ];

    // 1. Cargo.toml に禁止ネットワーク・外部LLMクレートが 0件であること
    for crate_name in forbidden_crates {
        let toml_pat = format!("{crate_name} ");
        let toml_eq = format!("{crate_name}=");
        assert!(
            !cargo_toml.contains(&toml_pat) && !cargo_toml.contains(&toml_eq),
            "Cargo.toml に禁止クレート '{crate_name}' が含まれています"
        );
    }

    // 2. Windows 実ビルド依存グラフ（x86_64-pc-windows-msvc / --locked）に禁止クレートが 0件であること
    let metadata_out = Command::new("cargo")
        .arg("metadata")
        .arg("--manifest-path")
        .arg(&manifest_path)
        .arg("--locked")
        .arg("--format-version")
        .arg("1")
        .arg("--filter-platform")
        .arg("x86_64-pc-windows-msvc")
        .output()
        .expect("run cargo metadata");
    assert!(
        metadata_out.status.success(),
        "cargo metadata が失敗しました: {}",
        String::from_utf8_lossy(&metadata_out.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&metadata_out.stdout).expect("parse cargo metadata json");

    let mut id_to_name = HashMap::new();
    if let Some(packages) = metadata.get("packages").and_then(|v| v.as_array()) {
        for pkg in packages {
            if let (Some(id), Some(name)) = (
                pkg.get("id").and_then(|v| v.as_str()),
                pkg.get("name").and_then(|v| v.as_str()),
            ) {
                id_to_name.insert(id.to_string(), name.to_string());
            }
        }
    }

    let mut windows_resolved_names = HashSet::new();
    let resolve_nodes = metadata
        .pointer("/resolve/nodes")
        .and_then(|v| v.as_array())
        .expect("resolve.nodes present");
    for node in resolve_nodes {
        if let Some(id) = node.get("id").and_then(|v| v.as_str()) {
            if let Some(name) = id_to_name.get(id) {
                windows_resolved_names.insert(name.as_str());
            }
        }
        if let Some(deps) = node.get("deps").and_then(|v| v.as_array()) {
            for dep in deps {
                if let Some(pkg_id) = dep.get("pkg").and_then(|v| v.as_str()) {
                    if let Some(name) = id_to_name.get(pkg_id) {
                        windows_resolved_names.insert(name.as_str());
                    }
                }
            }
        }
    }
    assert!(
        windows_resolved_names.contains("kuronuri"),
        "Windows 依存グラフに kuronuri が含まれていません"
    );
    for crate_name in forbidden_crates {
        assert!(
            !windows_resolved_names.contains(crate_name),
            "Windows 実ビルド依存グラフに禁止クレート '{crate_name}' が含まれています"
        );
    }

    // 3. Cargo.lock 検査:
    //    Tauri v2 本体 (Android/iOS条件付き依存) による reqwest/hyper 以外の全禁止クレートは Cargo.lock 全体で 0件、
    //    かつ kuronuri 自体の直接依存にも一切存在しないこと
    for crate_name in forbidden_crates {
        if matches!(crate_name, "reqwest" | "hyper") {
            continue;
        }
        let lock_pat = format!("name = \"{crate_name}\"");
        assert!(
            !cargo_lock.contains(&lock_pat),
            "Cargo.lock に禁止クレート '{crate_name}' が含まれています"
        );
    }

    // 4. 全ソースコード（Rust + TS）に TODO / FIXME / unimplemented! / todo! が 0件であること
    let mut source_files = Vec::new();
    collect_files(&manifest_dir.join("src"), &["rs"], &mut source_files);
    collect_files(&repo_root.join("src"), &["ts", "tsx"], &mut source_files);
    assert!(
        !source_files.is_empty(),
        "ソースファイルが走査されていません"
    );

    let forbidden_markers = [
        ["TO", "DO"].concat(),
        ["FIX", "ME"].concat(),
        ["unimplemented", "!"].concat(),
        ["to", "do!"].concat(),
    ];

    for path in &source_files {
        let content = fs::read_to_string(path).expect("read source");
        for marker in &forbidden_markers {
            assert!(
                !content.contains(marker),
                "禁止マーカー '{marker}' が {} に残存しています",
                path.display()
            );
        }
    }

    // 5. TS 側（UIガワ）に localStorage / IndexedDB / sessionStorage 永続化が 0件であること
    let mut ts_files = Vec::new();
    collect_files(&repo_root.join("src"), &["ts", "tsx"], &mut ts_files);
    for path in &ts_files {
        let content = fs::read_to_string(path).expect("read ts");
        for forbidden_web_storage in ["localStorage", "indexedDB", "IndexedDB", "sessionStorage"] {
            assert!(
                !content.contains(forbidden_web_storage),
                "Webストレージ '{forbidden_web_storage}' が {} で使用されています",
                path.display()
            );
        }
    }

    // 6. Vault がディスク書き出し API を一切持たず、辞書が平文ファイル保存を行わないこと
    let vault_src = fs::read_to_string(manifest_dir.join("src/core/unmask_vault.rs"))
        .expect("read unmask_vault.rs");
    for fs_api in ["std::fs", "File::create", "OpenOptions", "fs::write"] {
        assert!(
            !vault_src.contains(fs_api),
            "unmask_vault.rs にディスク書き出し API '{fs_api}' が含まれています"
        );
    }

    let dict_src = fs::read_to_string(manifest_dir.join("src/storage/encrypted_dict.rs"))
        .expect("read encrypted_dict.rs");
    assert!(
        dict_src.contains("CryptProtectData") && dict_src.contains("CryptUnprotectData"),
        "encrypted_dict.rs で DPAPI が使用されていません"
    );
    assert!(
        !dict_src.contains("dictionary.json") && !dict_src.contains("dictionary.txt"),
        "encrypted_dict.rs に平文辞書ファイル参照が含まれています"
    );

    // 7. DevTools 無効化、厳格 CSP（connect-src 'none' かつ 'unsafe-inline' なし）、visible: false の検査
    assert!(
        !cargo_toml.contains("devtools"),
        "Cargo.toml で devtools feature が有効化されています"
    );
    assert!(
        cargo_toml.contains("crate-type = [\"rlib\"]")
            && !cargo_toml.contains("staticlib")
            && !cargo_toml.contains("cdylib"),
        "Cargo.toml の crate-type が [\"rlib\"] のみになっていません"
    );

    let tauri_conf_raw =
        fs::read_to_string(manifest_dir.join("tauri.conf.json")).expect("read tauri.conf.json");
    let tauri_conf_json: serde_json::Value =
        serde_json::from_str(&tauri_conf_raw).expect("parse tauri.conf.json");
    let csp = tauri_conf_json
        .pointer("/app/security/csp")
        .and_then(|v| v.as_str())
        .expect("app.security.csp present");
    assert!(
        csp.contains("connect-src 'none'"),
        "tauri.conf.json の CSP に connect-src 'none' が設定されていません"
    );
    assert!(
        !csp.contains("'unsafe-inline'"),
        "tauri.conf.json の CSP に 'unsafe-inline' が残存しています"
    );
    let visible = tauri_conf_json
        .pointer("/app/windows/0/visible")
        .and_then(|v| v.as_bool())
        .expect("app.windows[0].visible present");
    assert!(
        !visible,
        "tauri.conf.json のメインウィンドウ初期状態が visible: false になっていません"
    );

    // 8. UI (src/ および index.html) にインラインスタイルが 0件であること (L-03)
    let mut ui_files = Vec::new();
    collect_files(&repo_root.join("src"), &["ts", "tsx", "html"], &mut ui_files);
    ui_files.push(repo_root.join("index.html"));
    for path in &ui_files {
        let content = fs::read_to_string(path).expect("read ui file");
        assert!(
            !content.contains("style={{") && !content.contains("style="),
            "インラインスタイル参照が {} に残存しています",
            path.display()
        );
    }

    // 9. Vault の VirtualLock / zeroize 整合性および辞書のアトミック置換・DPAPI 検証
    assert!(
        vault_src.contains("VirtualLock")
            && vault_src.contains("Zeroizing")
            && vault_src.contains("secure_zero_raw"),
        "unmask_vault.rs に VirtualLock / zeroize の必須保護が不足しています"
    );
    assert!(
        dict_src.contains("MoveFileExW") || dict_src.contains("atomic_replace_file"),
        "encrypted_dict.rs にアトミック置換保存が実装されていません"
    );
}

#[test]
fn t08_ext_runtime_dict_and_vault_integrity() {
    let dir = std::env::temp_dir().join(format!(
        "kuronuri_t08_ext_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    let dict_path = dir.join("dictionary.enc");
    let secret_term = "KuroNuriAuditSecretCorp2026";

    let mut dict = kuronuri_lib::storage::encrypted_dict::EncryptedDictionary::new();
    dict.add_term(secret_term);
    dict.save_encrypted(&dict_path).expect("save encrypted dict");

    // オンディスクに平文語句が含まれないこと
    let disk_bytes = fs::read(&dict_path).expect("read encrypted dict");
    assert!(
        !disk_bytes
            .windows(secret_term.len())
            .any(|w| w == secret_term.as_bytes()),
        "暗号化辞書ファイルに平文語句が露出しています"
    );

    // 正常ロードできること
    let loaded =
        kuronuri_lib::storage::encrypted_dict::EncryptedDictionary::load_encrypted(&dict_path)
            .expect("load valid encrypted dict");
    assert_eq!(loaded.list_terms(), vec![secret_term.to_string()]);

    // 1バイト改ざんで必ずフェイルクローズ(Err)すること
    let mut tampered = disk_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;
    fs::write(&dict_path, &tampered).expect("write tampered dict");
    assert!(
        kuronuri_lib::storage::encrypted_dict::EncryptedDictionary::load_encrypted(&dict_path)
            .is_err(),
        "改ざんされた暗号化辞書がフェイルクローズしませんでした"
    );

    // Vault の VirtualLock + zeroize ライフサイクル検証
    let mut vault = kuronuri_lib::core::unmask_vault::UnmaskVault::new(60);
    let token = vault
        .store_or_get_token(secret_term)
        .expect("store token with VirtualLock");
    assert_eq!(vault.stats().virtual_locked_count, 1);
    let restored = vault.unmask_text(&token).expect("unmask stored token");
    assert_eq!(restored.as_str(), secret_term);
    vault.clear();
    assert_eq!(vault.stats().entry_count, 0);
    assert_eq!(vault.stats().virtual_locked_count, 0);
    assert!(vault.unmask_text(&token).is_err());

    let _ = fs::remove_dir_all(&dir);
}
