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
    if let Some(forbidden_feat) = find_forbidden_cargo_feature(&cargo_toml) {
        panic!("Cargo.toml に禁止ネットワーク feature '{forbidden_feat}' が含まれています");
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

    // 3. Cargo.lock 直接構造解析:
    //    (a) reqwest/hyper 以外の全禁止クレートは Cargo.lock 全体で 0件
    //    (b) Cargo.lock の name = "kuronuri" パッケージの dependencies に禁止クレートが 0件
    //    (c) Cargo.lock 内で reqwest を参照するパッケージは "tauri" のみ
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

    let lock_toml: toml::Value = toml::from_str(&cargo_lock).expect("parse Cargo.lock as TOML");
    let lock_packages = lock_toml
        .get("package")
        .and_then(|v| v.as_array())
        .expect("Cargo.lock package array");
    let mut found_kuronuri_pkg = false;
    let mut reqwest_dependents: Vec<String> = Vec::new();
    let mut hyper_dependents: Vec<String> = Vec::new();
    for pkg in lock_packages {
        let Some(pkg_name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let deps = pkg
            .get("dependencies")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if pkg_name == "kuronuri" {
            found_kuronuri_pkg = true;
            for dep_val in &deps {
                if let Some(dep_str) = dep_val.as_str() {
                    let dep_name = dep_str.split_whitespace().next().unwrap_or(dep_str);
                    assert!(
                        !forbidden_crates.contains(&dep_name),
                        "Cargo.lock の kuronuri 直接依存に禁止クレート '{dep_name}' が含まれています"
                    );
                }
            }
        }
        for dep_val in &deps {
            if let Some(dep_str) = dep_val.as_str() {
                let dep_name = dep_str.split_whitespace().next().unwrap_or(dep_str);
                if dep_name == "reqwest" {
                    reqwest_dependents.push(pkg_name.to_string());
                } else if dep_name == "hyper" {
                    hyper_dependents.push(pkg_name.to_string());
                }
            }
        }
    }
    assert!(
        found_kuronuri_pkg,
        "Cargo.lock に name = \"kuronuri\" ブロックが見つかりません"
    );
    assert!(
        !reqwest_dependents.is_empty() && reqwest_dependents.iter().all(|n| n == "tauri"),
        "Cargo.lock で reqwest を参照しているパッケージが tauri 以外に含まれています: {:?}",
        reqwest_dependents
    );
    assert!(
        hyper_dependents
            .iter()
            .all(|n| n != "kuronuri" && !windows_resolved_names.contains(n.as_str())),
        "Cargo.lock で hyper を参照しているパッケージに Windows ビルド対象が含まれています: {:?}",
        hyper_dependents
    );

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
        !csp.contains("'unsafe-inline'") && !csp.contains("'unsafe-eval'"),
        "tauri.conf.json の CSP に安全でないディレクティブ('unsafe-inline'/'unsafe-eval')が残存しています"
    );
    assert!(
        !csp.contains("blob:"),
        "tauri.conf.json の CSP に不要な blob: スキームが残存しています"
    );
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "tauri.conf.json の CSP に frame-ancestors 'none' が設定されていません"
    );
    assert_ne!(
        tauri_conf_json
            .pointer("/app/security/dangerousDisableAssetCspModification")
            .and_then(|v| v.as_bool()),
        Some(true),
        "tauri.conf.json で dangerousDisableAssetCspModification が有効化されています"
    );
    let visible = tauri_conf_json
        .pointer("/app/windows/0/visible")
        .and_then(|v| v.as_bool())
        .expect("app.windows[0].visible present");
    assert!(
        !visible,
        "tauri.conf.json のメインウィンドウ初期状態が visible: false になっていません"
    );
    assert_eq!(
        tauri_conf_json
            .pointer("/app/windows/0/incognito")
            .and_then(|v| v.as_bool()),
        Some(true),
        "tauri.conf.json のメインウィンドウが incognito: true になっていません"
    );
    assert_eq!(
        tauri_conf_json
            .pointer("/app/windows/0/generalAutofillEnabled")
            .and_then(|v| v.as_bool()),
        Some(false),
        "tauri.conf.json のメインウィンドウで generalAutofillEnabled: false が設定されていません"
    );
    assert_eq!(
        tauri_conf_json
            .pointer("/app/windows/0/create")
            .and_then(|v| v.as_bool()),
        Some(false),
        "tauri.conf.json のメインウィンドウで create: false が設定されていません"
    );
    assert_eq!(
        tauri_conf_json
            .pointer("/app/windows/0/devtools")
            .and_then(|v| v.as_bool()),
        Some(false),
        "tauri.conf.json のメインウィンドウで devtools: false が設定されていません"
    );
    let lib_rs = fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("read lib.rs");
    assert!(
        lib_rs.contains(".browser_accelerator_keys(false)"),
        "lib.rs で WebviewWindowBuilder::browser_accelerator_keys(false) が有効化されていません"
    );
    let styles_css = fs::read_to_string(repo_root.join("src/styles.css")).expect("read styles.css");
    assert!(
        styles_css.contains("@media print") && styles_css.contains("display: none"),
        "styles.css に @media print による印刷遮断ルールが設定されていません"
    );

    // 7b. capabilities/default.json 最小権限検証（core:default や外部アクセス権限禁止）
    let cap_raw = fs::read_to_string(manifest_dir.join("capabilities/default.json"))
        .expect("read capabilities/default.json");
    let cap_json: serde_json::Value =
        serde_json::from_str(&cap_raw).expect("parse capabilities/default.json");
    let permissions = cap_json
        .get("permissions")
        .and_then(|v| v.as_array())
        .expect("capabilities permissions array");
    assert!(!permissions.is_empty(), "capabilities permissions が空です");
    for perm in permissions {
        let p = perm.as_str().expect("permission string");
        assert!(
            matches!(p, "core:event:allow-listen" | "core:event:allow-unlisten"),
            "過剰または未許可の capability 権限 '{p}' が設定されています"
        );
    }

    // 8. UI (src/ および index.html) にインラインスタイル・外部URL読込が 0件であること (L-03 / R11)
    let mut ui_files = Vec::new();
    collect_files(&repo_root.join("src"), &["ts", "tsx", "html"], &mut ui_files);
    let index_html_path = repo_root.join("index.html");
    let index_html = fs::read_to_string(&index_html_path).expect("read index.html");
    let index_lower = index_html.to_ascii_lowercase();
    for ext_ref in [
        "src=\"http",
        "src='http",
        "src=\"//",
        "src='//",
        "href=\"http",
        "href='http",
        "href=\"//",
        "href='//",
    ] {
        assert!(
            !index_lower.contains(ext_ref),
            "index.html に外部リソース参照 '{ext_ref}' が含まれています"
        );
    }
    ui_files.push(index_html_path);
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

    // 10. Rust ソース全体(build.rs含む)の通信 API・外部コマンド呼び出し・ブラー画像処理の完全禁止 (M-04 / R11)
    let mut rust_files = Vec::new();
    collect_files(&manifest_dir.join("src"), &["rs"], &mut rust_files);
    let build_rs_path = manifest_dir.join("build.rs");
    if build_rs_path.exists() {
        rust_files.push(build_rs_path);
    }
    assert!(!rust_files.is_empty(), "Rust ソースファイルが走査されていません");
    for path in &rust_files {
        let content = fs::read_to_string(path).expect("read rust source");
        for (line_idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden_rust in [
                "std::net::",
                "use std::net",
                "TcpStream",
                "UdpSocket",
                "TcpListener",
                "std::process::Command",
                "use std::process",
                "WinHttp",
                "WinInet",
                "WinSock",
                "Win32_Networking",
                "Win32::Networking",
                "Web_Http",
                "Web::Http",
                "Networking_Sockets",
                "Networking::Sockets",
                "CreateProcess",
                "ShellExecute",
                "URLDownloadToFile",
            ] {
                assert!(
                    !trimmed.contains(forbidden_rust),
                    "禁止 Rust API '{forbidden_rust}' が {}:{} に存在します",
                    path.display(),
                    line_idx + 1
                );
            }
            let lower = trimmed.to_ascii_lowercase();
            for forbidden_blur in ["blur", "gaussian"] {
                assert!(
                    !lower.contains(forbidden_blur),
                    "禁止画像処理キーワード '{forbidden_blur}' が {}:{} に存在します",
                    path.display(),
                    line_idx + 1
                );
            }
        }
    }

    // 11. TS/TSX/CSS ソースの通信・直接クリップボード API（fetch / XMLHttpRequest / WebSocket / sendBeacon / EventSource / navigator.clipboard）およびブラー描画禁止
    let mut web_files = Vec::new();
    collect_files(&repo_root.join("src"), &["ts", "tsx", "css"], &mut web_files);
    assert!(!web_files.is_empty(), "Web ソースファイルが走査されていません");
    for path in &web_files {
        let content = fs::read_to_string(path).expect("read web source");
        let is_css = path.extension().and_then(|e| e.to_str()) == Some("css");
        for (line_idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim_start();
            let stripped = strip_inline_block_comments(trimmed);
            let active = stripped.trim_start();
            if active.is_empty() || active.starts_with("//") || active.starts_with('*') {
                continue;
            }
            if !is_css {
                for forbidden_net in [
                    "fetch(",
                    "XMLHttpRequest",
                    "WebSocket",
                    "sendBeacon",
                    "EventSource",
                    "navigator.clipboard",
                    "window.open",
                    "location.href",
                    "globalThis.fetch",
                    "execCommand(\"copy\")",
                    "execCommand('copy')",
                ] {
                    assert!(
                        !active.contains(forbidden_net),
                        "禁止 Web API '{forbidden_net}' が {}:{} に存在します",
                        path.display(),
                        line_idx + 1
                    );
                }
                assert!(
                    !has_whitespace_fetch_call(active),
                    "空白を含む禁止 Web API 'fetch (...)' が {}:{} に存在します",
                    path.display(),
                    line_idx + 1
                );
            } else {
                let compact_css = active.to_ascii_lowercase().replace([' ', '\t'], "");
                for forbidden_css in [
                    "@import",
                    "url(http",
                    "url(\"http",
                    "url('http",
                    "url(//",
                    "url(\"//",
                    "url('//",
                ] {
                    assert!(
                        !compact_css.contains(forbidden_css),
                        "禁止 CSS 外部参照 '{forbidden_css}' が {}:{} に存在します",
                        path.display(),
                        line_idx + 1
                    );
                }
            }
            let lower = active.to_ascii_lowercase();
            for forbidden_blur in ["blur(", "gaussian", "ctx.filter"] {
                assert!(
                    !lower.contains(forbidden_blur),
                    "禁止画像処理パターン '{forbidden_blur}' が {}:{} に存在します",
                    path.display(),
                    line_idx + 1
                );
            }
        }
    }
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

fn has_whitespace_fetch_call(line: &str) -> bool {
    let bytes = line.as_bytes();
    for (idx, _) in line.match_indices("fetch") {
        let prev_ok = idx == 0 || {
            let b = bytes[idx - 1];
            !b.is_ascii_alphanumeric() && b != b'_' && b != b'$'
        };
        if !prev_ok {
            continue;
        }
        if line[idx + 5..].trim_start().starts_with('(') {
            return true;
        }
    }
    false
}

#[test]
fn r17_40_static_audit_detects_spaced_fetch_and_preserves_refetch() {
    assert!(has_whitespace_fetch_call("void fetch ('https://example.com')"));
    assert!(has_whitespace_fetch_call("globalThis.fetch\t(url)"));
    assert!(!has_whitespace_fetch_call("void refetch(x)"));
    assert!(!has_whitespace_fetch_call("const prefetch_ok = true;"));
}

fn find_forbidden_cargo_feature(cargo_toml: &str) -> Option<&'static str> {
    const FORBIDDEN_FEATURES: [&str; 6] = [
        "Win32_Networking",
        "Web_Http",
        "Networking_Sockets",
        "WinHttp",
        "WinInet",
        "WinSock",
    ];
    for raw_line in cargo_toml.lines() {
        let code = raw_line.split('#').next().unwrap_or("");
        for feat in FORBIDDEN_FEATURES {
            if code.contains(feat) {
                return Some(feat);
            }
        }
    }
    None
}

fn strip_inline_block_comments(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("*/") {
            rest = &after_open[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

#[test]
fn r17_40_static_audit_catches_windows_network_features_and_inline_comment_bypass() {
    assert_eq!(
        find_forbidden_cargo_feature("features = [\"Web_Http\"]"),
        Some("Web_Http")
    );
    assert_eq!(
        find_forbidden_cargo_feature("features = [\"Networking_Sockets\"]"),
        Some("Networking_Sockets")
    );
    assert_eq!(
        find_forbidden_cargo_feature("features = [\"Win32_Networking_WinHttp\"]"),
        Some("Win32_Networking")
    );
    assert_eq!(
        find_forbidden_cargo_feature("# Web_Http in comment\nfeatures = [\"Win32_Foundation\"]"),
        None
    );

    let bypass = strip_inline_block_comments("/* ok */ @import url('https://x');");
    assert!(bypass.trim().contains("@import url('https://x');"));
    assert!(strip_inline_block_comments("/* only comment */").trim().is_empty());
}
