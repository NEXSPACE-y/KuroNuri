#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|arg| arg == "--self-check-hardening") {
        kuronuri_lib::attach_parent_console_if_needed();
        if let Err(err) = kuronuri_lib::run_self_check_hardening() {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return;
    }
    let _single_instance = match kuronuri_lib::os::hardening::SingleInstanceGuard::acquire() {
        Ok(guard) => guard,
        Err(kuronuri_lib::os::hardening::SingleInstanceError::AlreadyRunning) => return,
        Err(kuronuri_lib::os::hardening::SingleInstanceError::OsError(err)) => {
            kuronuri_lib::attach_parent_console_if_needed();
            let msg = format!("単一インスタンス保護の初期化に失敗しました: {err}");
            eprintln!("{msg}");
            kuronuri_lib::show_fatal_error_dialog("KuroNuri 起動エラー", &msg);
            std::process::exit(1);
        }
    };
    kuronuri_lib::run()
}
