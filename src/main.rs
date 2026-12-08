#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
fn attach_parent_console() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}

fn main() {
    if std::env::args_os().len() <= 1 {
        if let Err(e) = crypto_tool::gui::run() {
            eprintln!("GUI error: {e}");
            std::process::exit(1);
        }
    } else {
        attach_parent_console();
        crypto_tool::cli::run();
    }
}
