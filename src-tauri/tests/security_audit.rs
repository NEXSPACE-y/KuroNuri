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
    let active_cargo_toml: String = cargo_toml
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    for crate_name in forbidden_crates {
        let toml_pat = format!("{crate_name} ");
        let toml_eq = format!("{crate_name}=");
        let toml_tbl = format!("[dependencies.{crate_name}]");
        assert!(
            !active_cargo_toml.contains(&toml_pat)
                && !active_cargo_toml.contains(&toml_eq)
                && !active_cargo_toml.contains(&toml_tbl),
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
    let vault_code = strip_comments_preserving_lines(&vault_src, false);
    for fs_api in [
        "std::fs",
        "File::create",
        "OpenOptions",
        "fs::write",
        "CreateFileW",
        "CreateFileA",
        "WriteFile",
    ] {
        assert!(
            !vault_code.contains(fs_api),
            "unmask_vault.rs にディスク書き出し API '{fs_api}' が含まれています"
        );
    }

    let dict_src = fs::read_to_string(manifest_dir.join("src/storage/encrypted_dict.rs"))
        .expect("read encrypted_dict.rs");
    let dict_code = strip_comments_preserving_lines(&dict_src, false);
    assert!(
        dict_code.contains("CryptProtectData") && dict_code.contains("CryptUnprotectData"),
        "encrypted_dict.rs で DPAPI が使用されていません"
    );
    assert!(
        !dict_code.contains("dictionary.json") && !dict_code.contains("dictionary.txt"),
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
    for danger_key in [
        "dangerousDisableAssetCspModification",
        "dangerous-disable-asset-csp-modification",
    ] {
        if let Some(val) = tauri_conf_json.pointer(&format!("/app/security/{danger_key}")) {
            assert_eq!(
                val,
                &serde_json::Value::Bool(false),
                "tauri.conf.json の {danger_key} が false 以外で無効化されています: {val}"
            );
        }
    }
    if let Some(asset_enable) = tauri_conf_json.pointer("/app/security/assetProtocol/enable") {
        assert_ne!(
            asset_enable.as_bool(),
            Some(true),
            "tauri.conf.json で assetProtocol.enable が有効化されています"
        );
    }
    if let Some(dev_csp) = tauri_conf_json
        .pointer("/app/security/devCsp")
        .and_then(|v| v.as_str())
    {
        assert!(
            dev_csp.contains("connect-src 'none'")
                && !dev_csp.contains("'unsafe-inline'")
                && !dev_csp.contains("'unsafe-eval'")
                && !dev_csp.contains("blob:"),
            "tauri.conf.json の devCsp が厳格 CSP 要件を満たしていません"
        );
    }
    let cap_list = tauri_conf_json
        .pointer("/app/security/capabilities")
        .and_then(|v| v.as_array())
        .expect("app.security.capabilities present");
    assert_eq!(
        cap_list
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>(),
        vec!["default"],
        "tauri.conf.json の capabilities は [\"default\"] のみに限定する必要があります"
    );
    let windows = tauri_conf_json
        .pointer("/app/windows")
        .and_then(|v| v.as_array())
        .expect("app.windows array present");
    assert!(!windows.is_empty(), "app.windows が空です");
    for (idx, win) in windows.iter().enumerate() {
        assert_eq!(
            win.get("visible").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].visible が false になっていません"
        );
        assert_eq!(
            win.get("incognito").and_then(|v| v.as_bool()),
            Some(true),
            "app.windows[{idx}].incognito が true になっていません"
        );
        assert_eq!(
            win.get("generalAutofillEnabled").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].generalAutofillEnabled が false になっていません"
        );
        assert_eq!(
            win.get("create").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].create が false になっていません"
        );
        assert_eq!(
            win.get("devtools").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].devtools が false になっていません"
        );
        assert_eq!(
            win.get("dragDropEnabled").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].dragDropEnabled が false になっていません"
        );
        assert_eq!(
            win.get("zoomHotkeysEnabled").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].zoomHotkeysEnabled が false になっていません"
        );
        assert_eq!(
            win.get("browserExtensionsEnabled").and_then(|v| v.as_bool()),
            Some(false),
            "app.windows[{idx}].browserExtensionsEnabled が false になっていません"
        );
    }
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

    // 7b. capabilities/ 配下全ファイルの最小権限検証（core:default や未登録権限ファイル禁止）
    let mut cap_files = Vec::new();
    collect_files(&manifest_dir.join("capabilities"), &["json"], &mut cap_files);
    assert!(!cap_files.is_empty(), "capabilities JSON が存在しません");
    for cap_path in &cap_files {
        assert_eq!(
            cap_path.file_name().and_then(|n| n.to_str()),
            Some("default.json"),
            "未承認の capability ファイル {} が存在します",
            cap_path.display()
        );
        let cap_raw = fs::read_to_string(cap_path).expect("read capability json");
        let cap_json: serde_json::Value =
            serde_json::from_str(&cap_raw).expect("parse capability json");
        let permissions = cap_json
            .get("permissions")
            .and_then(|v| v.as_array())
            .expect("capabilities permissions array");
        assert!(!permissions.is_empty(), "capabilities permissions が空です");
        for perm in permissions {
            let p = perm.as_str().expect("permission string");
            assert!(
                matches!(p, "core:event:allow-listen" | "core:event:allow-unlisten"),
                "過剰または未許可の capability 権限 '{p}' が {} に設定されています",
                cap_path.display()
            );
        }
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
        vault_code.contains("VirtualLock")
            && vault_code.contains("Zeroizing")
            && vault_code.contains("secure_zero_raw"),
        "unmask_vault.rs に VirtualLock / zeroize の必須保護が不足しています"
    );
    assert!(
        dict_code.contains("MoveFileExW") || dict_code.contains("atomic_replace_file"),
        "encrypted_dict.rs にアトミック置換保存が実装されていません"
    );

    // 10. Rust ソース全体(build.rs含む)の通信 API・外部コマンド呼び出し・自前FFI・ブラー画像処理の完全禁止 (M-04 / R11 / R25)
    let mut rust_files = Vec::new();
    collect_files(&manifest_dir.join("src"), &["rs"], &mut rust_files);
    let build_rs_path = manifest_dir.join("build.rs");
    if build_rs_path.exists() {
        rust_files.push(build_rs_path);
    }
    assert!(!rust_files.is_empty(), "Rust ソースファイルが走査されていません");
    for path in &rust_files {
        let content = fs::read_to_string(path).expect("read rust source");
        let stripped = strip_comments_preserving_lines(&content, false);
        for (line_idx, raw_line) in stripped.lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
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
                "WinExec",
                "URLDownloadToFile",
                "#[link",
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

    // 11. TS/TSX/CSS ソースの通信・直接クリップボード API・動的スクリプト実行およびブラー描画禁止
    let mut web_files = Vec::new();
    collect_files(&repo_root.join("src"), &["ts", "tsx", "css"], &mut web_files);
    assert!(!web_files.is_empty(), "Web ソースファイルが走査されていません");
    for path in &web_files {
        let content = fs::read_to_string(path).expect("read web source");
        let is_css = path.extension().and_then(|e| e.to_str()) == Some("css");
        let stripped = strip_comments_preserving_lines(&content, true);
        for (line_idx, raw_line) in stripped.lines().enumerate() {
            let active = raw_line.trim();
            if active.is_empty() {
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
                    "location.assign",
                    "location.replace",
                    "document.write",
                    "eval(",
                    "new Function",
                    "import(",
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
    dict.try_add_term(secret_term).expect("add secret term");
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

/// 文字列リテラル内を保護しつつ `//` および複数行 `/* ... */` コメントを除去（改行は維持）
fn strip_comments_preserving_lines(src: &str, single_quote_strings: bool) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut in_block = false;
    let mut in_line = false;
    let mut quote: Option<u8> = None;

    while i < len {
        let b = bytes[i];
        if in_line {
            if b == b'\n' {
                in_line = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_block {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                in_block = false;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < len {
                let ch_end = (i + 2).min(len);
                out.push_str(&src[i..ch_end]);
                i = ch_end;
                continue;
            }
            if b == q {
                quote = None;
            }
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            in_line = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            in_block = true;
            i += 2;
            continue;
        }
        if matches!(b, b'"' | b'`') {
            quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'\'' {
            // Rust のライフタイム ('a, 'de, 'static) を文字列誤認識しないよう、同一行内の短い文字リテラルのみ処理
            if i + 2 < len && bytes[i + 1] != b'\n' {
                if bytes[i + 1] == b'\\' {
                    let mut scan = i + 2;
                    if scan < len && bytes[scan] != b'\n' {
                        scan += 1;
                    }
                    let limit = (i + 16).min(len);
                    let mut end_q = None;
                    while scan < limit && bytes[scan] != b'\n' {
                        if bytes[scan] == b'\'' {
                            end_q = Some(scan + 1);
                            break;
                        }
                        scan += 1;
                    }
                    if let Some(eq) = end_q {
                        out.push_str(&src[i..eq]);
                        i = eq;
                        continue;
                    }
                } else if let Some(ch) = src[i + 1..].chars().next() {
                    let after_ch = i + 1 + ch.len_utf8();
                    if after_ch < len && bytes[after_ch] == b'\'' {
                        let eq = after_ch + 1;
                        out.push_str(&src[i..eq]);
                        i = eq;
                        continue;
                    }
                }
            }
            if single_quote_strings {
                if let Some(nl_rel) = src[i + 1..].find('\n') {
                    let line_rest = &src[i + 1..i + 1 + nl_rel];
                    if let Some(close_rel) = find_unescaped_single_quote(line_rest) {
                        let eq = i + 1 + close_rel + 1;
                        out.push_str(&src[i..eq]);
                        i = eq;
                        continue;
                    }
                }
            }
            out.push('\'');
            i += 1;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_unescaped_single_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\'' {
            return Some(i);
        }
        i += 1;
    }
    None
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

#[test]
fn r25_aud_security_audit_strips_multiline_comments_preserving_strings() {
    let sample = "/* ignored\nWinExec\n*/\nlet s = \"keep // ok\";\n// WinExec\nWinExec();";
    let stripped = strip_comments_preserving_lines(sample, false);
    assert!(!stripped.contains("// WinExec"));
    assert!(stripped.contains("\"keep // ok\""));
    assert!(stripped.contains("WinExec();"));
}
