#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|arg| arg == "--self-check-hardening") {
        if let Err(err) = kuronuri_lib::run_self_check_hardening() {
            eprintln!("{err}");
            std::process::exit(1);
        }
        return;
    }
    let _single_instance = match kuronuri_lib::os::hardening::SingleInstanceGuard::acquire() {
        Ok(guard) => guard,
        Err(_) => return,
    };
    kuronuri_lib::run()
}
