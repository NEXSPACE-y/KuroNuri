use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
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
            collect_all_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn strip_ascii_whitespace(s: &str) -> String {
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn collapse_ascii_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn has_ident_paren_or_opt_call(text: &str, ident: &str) -> bool {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices(ident) {
        let prev_ok = idx == 0 || {
            let b = bytes[idx - 1];
            !b.is_ascii_alphanumeric() && b != b'_' && b != b'$'
        };
        if !prev_ok {
            continue;
        }
        let after = text[idx + ident.len()..].trim_start();
        if after.starts_with('(') || after.starts_with("?.") {
            return true;
        }
    }
    false
}

fn has_js_forbidden_call_or_ref(text: &str, ident: &str) -> bool {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices(ident) {
        let prev_ok = idx == 0 || {
            let b = bytes[idx - 1];
            !b.is_ascii_alphanumeric() && b != b'_' && b != b'$'
        };
        if !prev_ok {
            continue;
        }
        let prev_non_ws = text[..idx].trim_end().as_bytes().last().copied();
        let after = text[idx + ident.len()..].trim_start();
        let after_ok = after.starts_with('(')
            || after.starts_with("?.")
            || after.starts_with('`')
            || after.starts_with(".call")
            || after.starts_with(".apply")
            || after.starts_with(".bind")
            || (matches!(prev_non_ws, Some(b'(' | b',')) && after.starts_with(')'));
        if after_ok {
            return true;
        }
    }
    false
}

fn try_skip_rust_char_literal(src: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if bytes[i] != b'\'' || i + 2 >= len || bytes[i + 1] == b'\n' {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        let esc_len = src[i + 2..].chars().next().map_or(1, char::len_utf8);
        let mut scan = (i + 2 + esc_len).min(len);
        let limit = (i + 20).min(len);
        while scan < limit && bytes[scan] != b'\n' {
            if bytes[scan] == b'\'' {
                return Some(scan + 1);
            }
            let ch_len = src[scan..].chars().next().map_or(1, char::len_utf8);
            scan += ch_len;
        }
        return None;
    }
    if let Some(ch) = src[i + 1..].chars().next() {
        let after_ch = i + 1 + ch.len_utf8();
        if after_ch < len && bytes[after_ch] == b'\'' {
            return Some(after_ch + 1);
        }
    }
    None
}

fn is_cfg_test_attribute(compact_attr: &str) -> bool {
    if compact_attr == "cfg(test)" {
        return true;
    }
    let Some(inner) = compact_attr
        .strip_prefix("cfg(all(")
        .and_then(|s| s.strip_suffix("))"))
    else {
        return false;
    };
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if &inner[start..idx] == "test" {
                    return true;
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    &inner[start..] == "test"
}

fn parse_cfg_test_attr_end(rust_code: &str, bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 1 >= len || bytes[start] != b'#' || bytes[start + 1] != b'[' {
        return None;
    }
    let mut j = start + 2;
    let mut depth = 1usize;
    let mut compact_inner = String::new();
    while j < len && depth > 0 {
        if bytes[j] == b'"' {
            let s_start = j;
            j += 1;
            while j < len {
                if bytes[j] == b'\\' && j + 1 < len {
                    let nl = rust_code[j + 1..].chars().next().map_or(1, char::len_utf8);
                    j = (j + 1 + nl).min(len);
                    continue;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                j += rust_code[j..].chars().next().map_or(1, char::len_utf8);
            }
            compact_inner.push_str(&rust_code[s_start..j]);
            continue;
        }
        let mut raw_tmp = String::new();
        if let Some(nr) = try_skip_rust_raw_string(rust_code, bytes, j, &mut raw_tmp) {
            compact_inner.push_str(&raw_tmp);
            j = nr;
            continue;
        }
        if let Some(nc) = try_skip_rust_char_literal(rust_code, bytes, j) {
            compact_inner.push_str(&rust_code[j..nc]);
            j = nc;
            continue;
        }
        if bytes[j] == b'[' {
            depth += 1;
            compact_inner.push('[');
            j += 1;
            continue;
        }
        if bytes[j] == b']' {
            depth -= 1;
            if depth == 0 {
                let end = j + 1;
                if is_cfg_test_attribute(&compact_inner) {
                    return Some(end);
                }
                return None;
            }
            compact_inner.push(']');
            j += 1;
            continue;
        }
        let ch = rust_code[j..].chars().next().unwrap();
        if !ch.is_ascii_whitespace() {
            compact_inner.push(ch);
        }
        j += ch.len_utf8();
    }
    None
}

fn strip_cfg_test_module(rust_code: &str) -> String {
    let bytes = rust_code.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    let next_len = rust_code[i + 1..].chars().next().map_or(1, char::len_utf8);
                    i = (i + 1 + next_len).min(len);
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += rust_code[i..].chars().next().map_or(1, char::len_utf8);
            }
            out.push_str(&rust_code[start..i]);
            continue;
        }
        if let Some(next_i) = try_skip_rust_raw_string(rust_code, bytes, i, &mut out) {
            i = next_i;
            continue;
        }
        if let Some(next_i) = try_skip_rust_char_literal(rust_code, bytes, i) {
            out.push_str(&rust_code[i..next_i]);
            i = next_i;
            continue;
        }
        if let Some(attr_end) = parse_cfg_test_attr_end(rust_code, bytes, i) {
            for ch in rust_code[i..attr_end].chars() {
                if ch == '\n' {
                    out.push('\n');
                }
            }
            let mut scan = attr_end;
            let mut brace_depth = 0usize;
            let mut started_braces = false;
            let mut paren_depth = 0usize;
            let mut bracket_depth = 0usize;
            while scan < len {
                if bytes[scan] == b'"' {
                    scan += 1;
                    while scan < len {
                        if bytes[scan] == b'\\' && scan + 1 < len {
                            let next_len =
                                rust_code[scan + 1..].chars().next().map_or(1, char::len_utf8);
                            scan = (scan + 1 + next_len).min(len);
                            continue;
                        }
                        if bytes[scan] == b'"' {
                            scan += 1;
                            break;
                        }
                        scan += rust_code[scan..].chars().next().map_or(1, char::len_utf8);
                    }
                    continue;
                }
                let mut dummy = String::new();
                if let Some(next_r) = try_skip_rust_raw_string(rust_code, bytes, scan, &mut dummy) {
                    for ch in dummy.chars() {
                        if ch == '\n' {
                            out.push('\n');
                        }
                    }
                    scan = next_r;
                    continue;
                }
                if let Some(next_c) = try_skip_rust_char_literal(rust_code, bytes, scan) {
                    for ch in rust_code[scan..next_c].chars() {
                        if ch == '\n' {
                            out.push('\n');
                        }
                    }
                    scan = next_c;
                    continue;
                }
                if bytes[scan] == b'\n' {
                    out.push('\n');
                }
                if !started_braces {
                    if bytes[scan] == b'(' {
                        paren_depth += 1;
                        scan += 1;
                        continue;
                    }
                    if bytes[scan] == b')' {
                        paren_depth = paren_depth.saturating_sub(1);
                        scan += 1;
                        continue;
                    }
                    if bytes[scan] == b'[' {
                        bracket_depth += 1;
                        scan += 1;
                        continue;
                    }
                    if bytes[scan] == b']' {
                        bracket_depth = bracket_depth.saturating_sub(1);
                        scan += 1;
                        continue;
                    }
                }
                if bytes[scan] == b'{' {
                    brace_depth += 1;
                    started_braces = true;
                    scan += 1;
                    continue;
                }
                if bytes[scan] == b'}' && started_braces {
                    brace_depth = brace_depth.saturating_sub(1);
                    scan += 1;
                    if brace_depth == 0 {
                        break;
                    }
                    continue;
                }
                if bytes[scan] == b';'
                    && !started_braces
                    && paren_depth == 0
                    && bracket_depth == 0
                {
                    scan += 1;
                    break;
                }
                scan += rust_code[scan..].chars().next().map_or(1, char::len_utf8);
            }
            i = scan;
            continue;
        }
        let ch = rust_code[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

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
        reqwest_dependents.iter().all(|n| n == "tauri"),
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

    // 4. 全ソースコード（Rust + TS/JS）に TODO / FIXME / unimplemented! / todo! が 0件であること
    let mut source_files = Vec::new();
    collect_files(&manifest_dir.join("src"), &["rs"], &mut source_files);
    collect_files(
        &repo_root.join("src"),
        &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"],
        &mut source_files,
    );
    if repo_root.join("public").exists() {
        collect_all_files(&repo_root.join("public"), &mut source_files);
    }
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

    // 5. TS/JS/HTML 側（UIガワ）に localStorage / IndexedDB / sessionStorage 永続化が 0件であること
    let mut ts_files = Vec::new();
    collect_files(
        &repo_root.join("src"),
        &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "html"],
        &mut ts_files,
    );
    if repo_root.join("public").exists() {
        collect_files(
            &repo_root.join("public"),
            &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "html"],
            &mut ts_files,
        );
    }
    if repo_root.join("index.html").is_file() {
        ts_files.push(repo_root.join("index.html"));
    }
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
    let vault_compact = strip_ascii_whitespace(&vault_code);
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
            !vault_code.contains(fs_api) && !vault_compact.contains(fs_api),
            "unmask_vault.rs にディスク書き出し API '{fs_api}' が含まれています"
        );
    }

    let dict_src = fs::read_to_string(manifest_dir.join("src/storage/encrypted_dict.rs"))
        .expect("read encrypted_dict.rs");
    let dict_code = strip_comments_preserving_lines(&dict_src, false);
    let dict_prod = strip_cfg_test_module(&dict_code);
    assert!(
        dict_prod.contains("CryptProtectData(") && dict_prod.contains("CryptUnprotectData("),
        "encrypted_dict.rs 本番コードで DPAPI 呼び出しが使用されていません"
    );
    assert!(
        !dict_code.contains("dictionary.json") && !dict_code.contains("dictionary.txt"),
        "encrypted_dict.rs に平文辞書ファイル参照が含まれています"
    );

    // 7. DevTools 無効化、厳格 CSP（connect-src 'none' かつ 'unsafe-inline' なし）、visible: false の検査
    assert!(
        !active_cargo_toml.contains("devtools"),
        "Cargo.toml で devtools feature が有効化されています"
    );
    assert!(
        active_cargo_toml.contains("crate-type = [\"rlib\"]")
            && !active_cargo_toml.contains("staticlib")
            && !active_cargo_toml.contains("cdylib"),
        "Cargo.toml の crate-type が [\"rlib\"] のみになっていません"
    );

    let tauri_conf_raw =
        fs::read_to_string(manifest_dir.join("tauri.conf.json")).expect("read tauri.conf.json");
    let tauri_conf_json: serde_json::Value =
        serde_json::from_str(&tauri_conf_raw).expect("parse tauri.conf.json");
    assert_eq!(
        tauri_conf_json
            .pointer("/app/security/freezePrototype")
            .and_then(|v| v.as_bool()),
        Some(true),
        "tauri.conf.json の app.security.freezePrototype が true になっていません"
    );
    let csp = tauri_conf_json
        .pointer("/app/security/csp")
        .and_then(|v| v.as_str())
        .expect("app.security.csp present");
    for required_csp in [
        "default-src 'self'",
        "connect-src 'none'",
        "img-src 'self' data:",
        "script-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "worker-src 'none'",
        "frame-src 'none'",
        "media-src 'none'",
    ] {
        assert!(
            csp.contains(required_csp),
            "tauri.conf.json の CSP に '{required_csp}' が設定されていません"
        );
    }
    assert!(
        !csp.contains("'unsafe-inline'") && !csp.contains("'unsafe-eval'"),
        "tauri.conf.json の CSP に安全でないディレクティブ('unsafe-inline'/'unsafe-eval')が残存しています"
    );
    assert!(
        !csp.contains("blob:"),
        "tauri.conf.json の CSP に不要な blob: スキームが残存しています"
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
    let lib_rs_raw = fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("read lib.rs");
    let lib_rs = strip_comments_preserving_lines(&lib_rs_raw, false);
    assert!(
        lib_rs.contains(".browser_accelerator_keys(false)"),
        "lib.rs で WebviewWindowBuilder::browser_accelerator_keys(false) が有効化されていません"
    );
    let styles_css_raw =
        fs::read_to_string(repo_root.join("src/styles.css")).expect("read styles.css");
    let styles_css = strip_css_comments_preserving_lines(&styles_css_raw);
    let styles_compact = strip_ascii_whitespace(&styles_css.to_ascii_lowercase());
    assert!(
        styles_css.contains("@media print") && styles_compact.contains("display:none"),
        "styles.css に @media print による印刷遮断ルールが設定されていません"
    );

    // 7b. capabilities/ 配下全ファイルの最小権限検証（core:default や未登録権限・remote・windows逸脱禁止）
    let mut cap_files = Vec::new();
    collect_all_files(&manifest_dir.join("capabilities"), &mut cap_files);
    assert!(!cap_files.is_empty(), "capabilities ファイルが存在しません");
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
        assert!(
            cap_json.get("remote").is_none(),
            "capabilities {} に remote 権限設定を含めることは禁止されています",
            cap_path.display()
        );
        let cap_windows: Vec<&str> = cap_json
            .get("windows")
            .and_then(|v| v.as_array())
            .expect("capabilities windows array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            cap_windows,
            vec!["main"],
            "capabilities {} の windows は [\"main\"] のみ許可されます",
            cap_path.display()
        );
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

    // 8. UI (src/, public/, index.html) にインラインスタイル・外部URL読込が 0件であること (L-03 / R11)
    let mut ui_files = Vec::new();
    collect_files(
        &repo_root.join("src"),
        &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "html"],
        &mut ui_files,
    );
    if repo_root.join("public").exists() {
        collect_all_files(&repo_root.join("public"), &mut ui_files);
    }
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

    // 10. Rust ソース全体(build.rs含む)の通信 API・外部コマンド呼び出し・自前FFI・ブラー画像処理の完全禁止 (M-04 / R11 / R25 / R30)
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
        check_forbidden_rust_source(&stripped, path);
    }

    // 11. TS/JS/CSS/HTML ソース（public・index.html含む）の通信・直接クリップボード API・動的スクリプト実行およびブラー描画禁止
    let mut web_files = Vec::new();
    collect_files(
        &repo_root.join("src"),
        &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "css", "scss", "html"],
        &mut web_files,
    );
    if repo_root.join("public").exists() {
        collect_files(
            &repo_root.join("public"),
            &["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts", "css", "scss", "html"],
            &mut web_files,
        );
    }
    if repo_root.join("index.html").is_file() {
        web_files.push(repo_root.join("index.html"));
    }
    assert!(!web_files.is_empty(), "Web ソースファイルが走査されていません");
    for path in &web_files {
        let content = fs::read_to_string(path).expect("read web source");
        let ext = path.extension().and_then(|e| e.to_str());
        let is_css = matches!(ext, Some("css" | "scss"));
        let is_html = matches!(ext, Some("html" | "htm"));
        let stripped = if is_css {
            strip_css_comments_preserving_lines(&content)
        } else if is_html {
            strip_comments_preserving_lines_with_mode(&content, CommentStripMode::Html)
        } else {
            strip_comments_preserving_lines(&content, true)
        };
        check_forbidden_web_source(&stripped, is_css, path);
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

fn has_rust_attr_link(compact: &str) -> bool {
    let bytes = compact.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i + 1 < len {
        let start_opt = if bytes[i] == b'#' && bytes[i + 1] == b'[' {
            Some(i + 2)
        } else if bytes[i] == b'#' && i + 2 < len && bytes[i + 1] == b'!' && bytes[i + 2] == b'[' {
            Some(i + 3)
        } else {
            None
        };
        if let Some(start) = start_opt {
            let mut depth = 1usize;
            let mut j = start;
            while j < len && depth > 0 {
                if bytes[j] == b'"' {
                    j += 1;
                    while j < len {
                        if bytes[j] == b'\\' && j + 1 < len {
                            let nl = compact[j + 1..].chars().next().map_or(1, char::len_utf8);
                            j = (j + 1 + nl).min(len);
                            continue;
                        }
                        if bytes[j] == b'"' {
                            j += 1;
                            break;
                        }
                        j += compact[j..].chars().next().map_or(1, char::len_utf8);
                    }
                    continue;
                }
                let mut dummy = String::new();
                if let Some(nr) = try_skip_rust_raw_string(compact, bytes, j, &mut dummy) {
                    j = nr;
                    continue;
                }
                if let Some(nc) = try_skip_rust_char_literal(compact, bytes, j) {
                    j = nc;
                    continue;
                }
                if bytes[j] == b'[' {
                    depth += 1;
                } else if bytes[j] == b']' {
                    depth -= 1;
                    if depth == 0 {
                        let inner = &compact[start..j];
                        if inner.starts_with("link(") || inner.contains(",link(") {
                            return true;
                        }
                        break;
                    }
                }
                j += 1;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    false
}

fn check_forbidden_rust_source(stripped: &str, path: &Path) {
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
            "LoadLibraryW",
            "LoadLibraryA",
            "LoadLibraryExW",
            "LoadLibraryExA",
            "GetProcAddress",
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
    let compact = strip_ascii_whitespace(stripped);
    for forbidden_compact in [
        "std::net::",
        "usestd::net",
        "std::process::Command",
        "usestd::process",
        "std::process::{",
        "usestd::{process",
        "WinHttp",
        "WinInet",
        "WinSock",
        "Win32_Networking",
        "Win32::Networking",
        "Web_Http",
        "Web::Http",
        "Networking_Sockets",
        "Networking::Sockets",
        "URLDownloadToFile",
        "#[link",
        "LoadLibraryW",
        "LoadLibraryA",
        "LoadLibraryExW",
        "LoadLibraryExA",
        "GetProcAddress",
    ] {
        assert!(
            !compact.contains(forbidden_compact),
            "空白/改行またぎ禁止 Rust パターン '{forbidden_compact}' が {} に存在します",
            path.display()
        );
    }
    assert!(
        !has_rust_attr_link(&compact),
        "cfg_attr 等を介した禁止 Rust FFI #[...link(...)] 属性が {} に存在します",
        path.display()
    );
    let compact_lower = compact.to_ascii_lowercase();
    for forbidden_blur in ["blur", "gaussian"] {
        assert!(
            !compact_lower.contains(forbidden_blur),
            "禁止画像処理キーワード '{forbidden_blur}' が {} に存在します",
            path.display()
        );
    }
}

fn has_compact_call(compact: &str, pat: &str) -> bool {
    let bytes = compact.as_bytes();
    for (idx, _) in compact.match_indices(pat) {
        let prev_ok = idx == 0 || {
            let b = bytes[idx - 1];
            !b.is_ascii_alphanumeric() && b != b'_' && b != b'$'
        };
        if prev_ok {
            return true;
        }
    }
    false
}

fn check_forbidden_web_source(stripped: &str, is_css: bool, path: &Path) {
    for (line_idx, raw_line) in stripped.lines().enumerate() {
        let active = raw_line.trim();
        if active.is_empty() {
            continue;
        }
        if !is_css {
            for forbidden_net in [
                "fetch(",
                "fetch?.",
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
                "RTCPeerConnection",
                "new Worker",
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

    let collapsed = collapse_ascii_whitespace(stripped);
    let compact = strip_ascii_whitespace(stripped);
    if !is_css {
        assert!(
            !has_js_forbidden_call_or_ref(&collapsed, "fetch")
                && !has_js_forbidden_call_or_ref(&collapsed, "Function")
                && !has_js_forbidden_call_or_ref(&collapsed, "eval")
                && !has_js_forbidden_call_or_ref(&compact, "fetch")
                && !has_js_forbidden_call_or_ref(&compact, "Function")
                && !has_js_forbidden_call_or_ref(&compact, "eval")
                && !has_ident_paren_or_opt_call(&collapsed, "import")
                && !has_compact_call(&compact, "fetch(")
                && !has_compact_call(&compact, "fetch?.(")
                && !has_compact_call(&compact, "Function(")
                && !has_compact_call(&compact, "import("),
            "空白/改行またぎ禁止 Web 呼び出し (fetch / Function / eval / import) が {} に存在します",
            path.display()
        );
        for forbidden_compact in [
            "[\"fetch\"]",
            "['fetch']",
            "[`fetch`]",
            "[\"eval\"]",
            "['eval']",
            "[`eval`]",
            "[\"Function\"]",
            "['Function']",
            "[`Function`]",
            ",eval)(",
            "eval?.(",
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
            "newFunction(",
            "RTCPeerConnection",
            "newWorker(",
            "execCommand(\"copy\")",
            "execCommand('copy')",
        ] {
            assert!(
                !compact.contains(forbidden_compact),
                "空白/改行またぎ禁止 Web パターン '{forbidden_compact}' が {} に存在します",
                path.display()
            );
        }
    } else {
        let compact_css = compact.to_ascii_lowercase();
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
                "空白/改行またぎ禁止 CSS 外部参照 '{forbidden_css}' が {} に存在します",
                path.display()
            );
        }
    }
    let compact_lower = compact.to_ascii_lowercase();
    for forbidden_blur in ["blur(", "gaussian", "ctx.filter"] {
        assert!(
            !compact_lower.contains(forbidden_blur),
            "禁止画像処理パターン '{forbidden_blur}' が {} に存在します",
            path.display()
        );
    }
}

fn try_skip_rust_raw_string(src: &str, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    let len = bytes.len();
    let prev_ok = i == 0 || {
        let p = bytes[i - 1];
        !p.is_ascii_alphanumeric() && p != b'_'
    };
    if !prev_ok {
        return None;
    }
    let r_pos = if matches!(bytes[i], b'b' | b'c') {
        if i + 1 >= len || bytes[i + 1] != b'r' {
            return None;
        }
        i + 1
    } else if bytes[i] == b'r' {
        i
    } else {
        return None;
    };
    let mut scan = r_pos + 1;
    let mut hashes = 0usize;
    while scan < len && bytes[scan] == b'#' {
        hashes += 1;
        scan += 1;
    }
    if scan >= len || bytes[scan] != b'"' {
        return None;
    }
    let body_start = scan + 1;
    let mut cur = body_start;
    while cur < len {
        if bytes[cur] == b'"' {
            let after_q = cur + 1;
            if after_q + hashes <= len && bytes[after_q..after_q + hashes].iter().all(|&c| c == b'#')
            {
                let end = after_q + hashes;
                out.push_str(&src[i..end]);
                return Some(end);
            }
        }
        cur += 1;
    }
    out.push_str(&src[i..]);
    Some(len)
}

fn is_jsx_closing_slash(src: &str, i: usize, out: &str) -> bool {
    if !out.trim_end().ends_with('<') {
        return false;
    }
    let bytes = src.as_bytes();
    let mut k = i + 1;
    while k < bytes.len() {
        let b = bytes[k];
        if b == b'>' {
            return true;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.' | b'-' | b':') {
            k += 1;
            continue;
        }
        return false;
    }
    false
}

fn is_control_paren_close(out: &str) -> bool {
    let trimmed = out.trim_end();
    if !trimmed.ends_with(')') {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut open_idx = None;
    for idx in (0..bytes.len()).rev() {
        match bytes[idx] {
            b')' => depth += 1,
            b'(' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    open_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(oi) = open_idx else {
        return false;
    };
    let before = trimmed[..oi].trim_end();
    if let Some(word) = before
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
    {
        return matches!(word, "if" | "while" | "for" | "with");
    }
    false
}

fn is_js_regex_start_context(src: &str, i: usize, out: &str) -> bool {
    let trimmed = out.trim_end();
    let Some(last) = trimmed.chars().next_back() else {
        return true;
    };
    if last == '<' {
        return !is_jsx_closing_slash(src, i, out);
    }
    if last == ')' {
        return is_control_paren_close(out);
    }
    if matches!(
        last,
        '=' | '(' | ',' | ':' | '[' | '!' | '&' | '|' | '?' | ';' | '{' | '}' | '+' | '-' | '*' | '%' | '^' | '~' | '>'
    ) {
        return true;
    }
    if let Some(word) = trimmed
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
    {
        return matches!(
            word,
            "return"
                | "throw"
                | "case"
                | "typeof"
                | "void"
                | "delete"
                | "await"
                | "yield"
                | "in"
                | "instanceof"
                | "else"
                | "do"
                | "of"
        );
    }
    false
}

fn try_scan_js_regex_literal(src: &str, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
    let len = bytes.len();
    if i + 1 >= len || bytes[i] != b'/' || matches!(bytes[i + 1], b'/' | b'*') {
        return None;
    }
    if !is_js_regex_start_context(src, i, out) {
        return None;
    }
    let mut scan = i + 1;
    let mut in_class = false;
    while scan < len {
        let b = bytes[scan];
        if b == b'\n' || b == b'\r' {
            return None;
        }
        if b == b'\\' {
            scan += 1;
            if scan < len {
                let ch_len = src[scan..].chars().next().map_or(1, char::len_utf8);
                if matches!(bytes[scan], b'\n' | b'\r') {
                    return None;
                }
                scan += ch_len;
            }
            continue;
        }
        if b == b'[' {
            in_class = true;
            scan += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            scan += 1;
            continue;
        }
        if b == b'/' && !in_class {
            let mut end = scan + 1;
            while end < len && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            out.push_str(&src[i..end]);
            return Some(end);
        }
        let ch_len = src[scan..].chars().next().map_or(1, char::len_utf8);
        scan += ch_len;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentStripMode {
    Rust,
    JsTs,
    Css,
    Html,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanCtx {
    Code { expr_brace_depth: usize },
    Quote(u8),
    Template,
}

fn strip_html_comments_preserving_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut in_comment = false;
    while i < len {
        if in_comment {
            if src[i..].starts_with("-->") {
                in_comment = false;
                i += 3;
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += src[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if src[i..].starts_with("<!--") {
            in_comment = true;
            i += 4;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn strip_comments_preserving_lines_with_mode(src: &str, mode: CommentStripMode) -> String {
    if mode == CommentStripMode::Html {
        return strip_html_comments_preserving_lines(src);
    }
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut block_start = 0usize;
    let mut out_len_at_block_start = 0usize;
    let mut in_line = false;
    let mut ctx_stack = vec![ScanCtx::Code {
        expr_brace_depth: 0,
    }];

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
        if block_depth > 0 {
            if mode == CommentStripMode::Rust && b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
                continue;
            }
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
            continue;
        }

        let top_ctx = *ctx_stack.last().unwrap_or(&ScanCtx::Code {
            expr_brace_depth: 0,
        });
        match top_ctx {
            ScanCtx::Quote(q) => {
                if b == b'\\' && i + 1 < len {
                    let next_len = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                    let ch_end = (i + 1 + next_len).min(len);
                    out.push_str(&src[i..ch_end]);
                    i = ch_end;
                    continue;
                }
                if b == q {
                    ctx_stack.pop();
                }
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            ScanCtx::Template => {
                if b == b'\\' && i + 1 < len {
                    let next_len = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                    let ch_end = (i + 1 + next_len).min(len);
                    out.push_str(&src[i..ch_end]);
                    i = ch_end;
                    continue;
                }
                if b == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                    out.push_str("${");
                    ctx_stack.push(ScanCtx::Code {
                        expr_brace_depth: 1,
                    });
                    i += 2;
                    continue;
                }
                if b == b'`' {
                    ctx_stack.pop();
                }
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            ScanCtx::Code { expr_brace_depth } => {
                if mode == CommentStripMode::Rust {
                    if let Some(next_i) = try_skip_rust_raw_string(src, bytes, i, &mut out) {
                        i = next_i;
                        continue;
                    }
                    // C-string `c"..."` の `'c'` が直前識別子の一部でない場合は通常文字列開始へ接続
                    if b == b'c' && i + 1 < len && bytes[i + 1] == b'"' {
                        let prev_ok = i == 0 || {
                            let p = bytes[i - 1];
                            !p.is_ascii_alphanumeric() && p != b'_'
                        };
                        if prev_ok {
                            out.push('c');
                            i += 1;
                            continue;
                        }
                    }
                }
                if mode != CommentStripMode::Css && b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                    in_line = true;
                    i += 2;
                    continue;
                }
                if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    block_depth = 1;
                    block_start = i;
                    out_len_at_block_start = out.len();
                    i += 2;
                    continue;
                }
                if mode == CommentStripMode::JsTs {
                    if let Some(next_i) = try_scan_js_regex_literal(src, bytes, i, &mut out) {
                        i = next_i;
                        continue;
                    }
                    if b == b'`' {
                        ctx_stack.push(ScanCtx::Template);
                        out.push('`');
                        i += 1;
                        continue;
                    }
                    if expr_brace_depth > 0 {
                        if b == b'{' {
                            if let Some(ScanCtx::Code { expr_brace_depth: ref mut d }) =
                                ctx_stack.last_mut()
                            {
                                *d += 1;
                            }
                            out.push('{');
                            i += 1;
                            continue;
                        }
                        if b == b'}' {
                            if expr_brace_depth == 1 {
                                ctx_stack.pop();
                            } else if let Some(ScanCtx::Code { expr_brace_depth: ref mut d }) =
                                ctx_stack.last_mut()
                            {
                                *d -= 1;
                            }
                            out.push('}');
                            i += 1;
                            continue;
                        }
                    }
                }
                if b == b'"' {
                    ctx_stack.push(ScanCtx::Quote(b'"'));
                    out.push('"');
                    i += 1;
                    continue;
                }
                if b == b'\'' {
                    if mode == CommentStripMode::Rust {
                        if let Some(eq) = try_skip_rust_char_literal(src, bytes, i) {
                            out.push_str(&src[i..eq]);
                            i = eq;
                            continue;
                        }
                    } else {
                        ctx_stack.push(ScanCtx::Quote(b'\''));
                        out.push('\'');
                        i += 1;
                        continue;
                    }
                }
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    if block_depth > 0 {
        // 未閉鎖ブロックコメントによる EOF までの飲み込みを構造的に遮断（フェイルクローズ）
        out.truncate(out_len_at_block_start);
        out.push_str(&src[block_start..]);
    }
    out
}

fn strip_comments_preserving_lines(src: &str, single_quote_strings: bool) -> String {
    let mode = if single_quote_strings {
        CommentStripMode::JsTs
    } else {
        CommentStripMode::Rust
    };
    strip_comments_preserving_lines_with_mode(src, mode)
}

fn strip_css_comments_preserving_lines(src: &str) -> String {
    strip_comments_preserving_lines_with_mode(src, CommentStripMode::Css)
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

    let bypass = strip_comments_preserving_lines("/* ok */ @import url('https://x');", true);
    assert!(bypass.trim().contains("@import url('https://x');"));
    assert!(strip_comments_preserving_lines("/* only comment */", true).trim().is_empty());
}

#[test]
fn r25_aud_security_audit_strips_multiline_comments_preserving_strings() {
    let sample = "/* ignored\nWinExec\n*/\nlet s = \"keep // ok\";\n// WinExec\nWinExec();";
    let stripped = strip_comments_preserving_lines(sample, false);
    assert!(!stripped.contains("// WinExec"));
    assert!(stripped.contains("\"keep // ok\""));
    assert!(stripped.contains("WinExec();"));
}

#[test]
fn r30_aud2_security_audit_parser_handles_utf8_escapes_nested_comments_raw_strings_regex_and_bypasses() {
    // [B-H02]: 日本語直前のバックスラッシュでパニックしないこと
    let jp_escape_rust = "let s = \"\\あ\";\nlet t = 'あ';";
    assert_eq!(strip_comments_preserving_lines(jp_escape_rust, false), jp_escape_rust);
    let jp_escape_ts = "const a = '\\あ';\nconst b = `\\い`;";
    assert_eq!(strip_comments_preserving_lines(jp_escape_ts, true), jp_escape_ts);

    // [B-H03]: Rust 生文字列・ネストブロックコメント・バッククォート / TS 最終行改行なし・正規表現リテラル
    let rust_nested = "/* outer /* inner */ still_comment_WinExec(); */ fn ok() {}\nlet r = r#\"/* keep */ // keep\"#;";
    let stripped_rust = strip_comments_preserving_lines(rust_nested, false);
    assert!(!stripped_rust.contains("still_comment_WinExec"));
    assert!(stripped_rust.contains("r#\"/* keep */ // keep\"#"));

    let ts_last_line = "const re = /[/*]/g; const s = '/* last_line_no_nl */'";
    let stripped_ts = strip_comments_preserving_lines(ts_last_line, true);
    assert!(stripped_ts.contains("const s = '/* last_line_no_nl */'"));
    assert!(stripped_ts.contains("/[/*]/g"));

    // [B-H04]: 空白/改行またぎ回避検知の検証
    assert!(has_ident_paren_or_opt_call(&collapse_ascii_whitespace("void fetch\n('x')"), "fetch"));
    assert!(has_ident_paren_or_opt_call(&collapse_ascii_whitespace("fetch\n?.('x')"), "fetch"));
    assert!(!has_ident_paren_or_opt_call(&collapse_ascii_whitespace("void refetch\n('x')"), "fetch"));
    assert!(has_compact_call(&strip_ascii_whitespace("globalThis.fetch\n('x')"), "fetch("));
}

#[test]
fn r36_aud3_security_audit_parser_and_checks_fixes() {
    // [B-H3]: 途中に #[cfg(test)] 属性があっても後続の本番 DPAPI コードを切り捨てないこと
    let rust_mixed = "#[cfg(test)] pub fn test_only() { let _ = \"}\"; }\npub fn prod_dpapi() { CryptProtectData(); CryptUnprotectData(); }";
    let prod = strip_cfg_test_module(rust_mixed);
    assert!(!prod.contains("test_only"));
    assert!(prod.contains("CryptProtectData(") && prod.contains("CryptUnprotectData("));

    // [B-H4]: JS 単一引用符エスケープ・ネストテンプレート・Rust cr#"..."#・CSS url(//)・TSX 閉じタグ
    let js_escaped_sq = "const s = '\\'\\' /* '; fetch(\"https://example.com\");";
    let s1 = strip_comments_preserving_lines(js_escaped_sq, true);
    assert!(s1.contains("fetch("), "Escaped single-quote swallowed fetch: {s1}");

    let js_nested_tpl = "const x = `${` /* `}`; fetch(\"https://example.com\");";
    let s2 = strip_comments_preserving_lines(js_nested_tpl, true);
    assert!(s2.contains("fetch("), "Nested template swallowed fetch: {s2}");

    let rust_cr = "let _s = cr#\"a \" /* \"#; std::process::Command::new(\"calc\");";
    let s3 = strip_comments_preserving_lines(rust_cr, false);
    assert!(s3.contains("std::process::Command"), "cr# raw string swallowed Command: {s3}");

    let css_proto_rel = ".x { background: url(//evil.example/a.png); }";
    let s4 = strip_css_comments_preserving_lines(css_proto_rel);
    assert!(s4.contains("url(//"), "CSS // was stripped erroneously: {s4}");

    let tsx_close = "const v = <div>a</div>{/* fetch(\"x\") */}<div>b</div>;";
    let s5 = strip_comments_preserving_lines(tsx_close, true);
    assert!(!s5.contains("fetch"), "TSX closing tag broke JSX comment stripping: {s5}");

    // [B-M3]: import 空白跨ぎ / cfg_attr link / 間接 eval
    assert!(has_ident_paren_or_opt_call(&collapse_ascii_whitespace("import\n('./x.js')"), "import"));
    assert!(has_rust_attr_link(&strip_ascii_whitespace("#[cfg_attr(windows, link(name = \"winhttp\"))]")));
    assert!(!has_rust_attr_link(&strip_ascii_whitespace("fn my_link(x: i32) {}")));
    assert!(strip_ascii_whitespace("(0, eval)(\"x\")").contains(",eval)("));
}

#[test]
fn r41_diff_audit_security_audit_bypasses_blocked() {
    // [B-1]: HTML 本文の /*・// で後続 script を消さないこと / 未閉鎖 /* はフェイルクローズ復元されること
    let html_trick = "<p>/* http://example.com</p>\n<script>fetch(\"https://evil.example\");</script>";
    let h1 = strip_comments_preserving_lines_with_mode(html_trick, CommentStripMode::Html);
    assert!(h1.contains("fetch("), "HTML body swallowed script: {h1}");

    let jsx_unclosed = "const el = <div>/*</div>;\nfetch(\"https://evil.example\");";
    let h2 = strip_comments_preserving_lines(jsx_unclosed, true);
    assert!(h2.contains("fetch("), "Unclosed /* swallowed EOF: {h2}");

    // [B-1]: < / if (...) / else 後の正規表現リテラル内 /* をブロックコメントと誤認しないこと
    for js_regex_case in [
        "const ok = 0 < /[/*]/.source.length;\nfetch(\"https://evil.example\");",
        "if (true) /[/*]/.test(\"a\");\nfetch(\"https://evil.example\");",
        "if (false) {} else /[/*]/.test(\"a\");\nfetch(\"https://evil.example\");",
    ] {
        let s = strip_comments_preserving_lines(js_regex_case, true);
        assert!(s.contains("fetch("), "Regex /* swallowed fetch: {s}");
    }

    // [B-2]: 文字リテラル '{'/'}/'"'・配列長 [u8; 4]・複合 #[cfg(all(test, windows))] を正しく切除/保持すること
    let rust_complex = "\
const Q: char = '\"';
#[cfg(all(test, windows))]
mod tests {
    fn fake_helper(buf: [u8; 4]) {
        let _a = '{';
        let _b = '}';
        CryptProtectData();
        CryptUnprotectData();
    }
}
pub fn prod_only() { let ok = 1; }";
    let prod = strip_cfg_test_module(rust_complex);
    assert!(!prod.contains("CryptProtectData"), "Test DPAPI leaked into prod: {prod}");
    assert!(prod.contains("prod_only"), "Prod function truncated: {prod}");

    // [B-5]: 文字列リテラル内 ']' や #![...] 内属性でも #[cfg_attr(..., link(...))] を検知すること
    assert!(has_rust_attr_link(&strip_ascii_whitespace(
        "#[cfg_attr(not(feature = \"]\"), link(name = \"winhttp\"))]"
    )));
    assert!(has_rust_attr_link(&strip_ascii_whitespace(
        "#![cfg_attr(windows, link(name = \"wininet\"))]"
    )));

    // [B-6]: (eval)(...) / (0, fetch)(...) / タグ付きテンプレート fetch`...` / .call / 任意ブラケット参照
    for call_expr in [
        "(eval)(\"1\")",
        "(0, fetch)(\"https://evil.example\")",
        "fetch`https://evil.example`",
        "fetch.call(globalThis, \"https://evil.example\")",
    ] {
        let collapsed = collapse_ascii_whitespace(call_expr);
        assert!(
            has_js_forbidden_call_or_ref(&collapsed, "fetch")
                || has_js_forbidden_call_or_ref(&collapsed, "eval"),
            "Bypassed call detection: {call_expr}"
        );
    }
    let bracket_expr = strip_ascii_whitespace("window?.[\"fetch\"](\"x\")");
    assert!(bracket_expr.contains("[\"fetch\"]"));

    // [B-8]: CSS url(//...) が @media print 判定に影響しないこと
    let css = ".x { background: url(//a); } @media print { body { display: none; } }";
    let stripped_css = strip_css_comments_preserving_lines(css);
    assert!(stripped_css.contains("@media print") && stripped_css.contains("display: none"));
}
