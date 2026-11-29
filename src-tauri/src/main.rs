#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|arg| arg == "--self-check-hardening") {
        if let Err(err) = kuronuri_lib::run_self_check_hardening() {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return;
    }
    kuronuri_lib::run()
}
