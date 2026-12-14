#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;
mod core;
mod gui;

use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = gui::run_gui() {
            unsafe {
                AttachConsole(ATTACH_PARENT_PROCESS);
            }
            eprintln!("启动图形界面失败: {e}");
            std::process::exit(1);
        }
    } else {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let code = cli::run(&args);
        std::process::exit(code);
    }
}
