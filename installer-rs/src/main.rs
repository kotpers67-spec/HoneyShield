#![windows_subsystem = "windows"]

use std::fs;
use std::process::Command;

static SETUP_EXE: &[u8] = include_bytes!("I:/tmp/hs-target/release/honeyshield-setup.exe");
static WV2_LOADER_DLL: &[u8] = include_bytes!("I:/tmp/hs-target/release/WebView2Loader.dll");

#[link(name = "user32")]
extern "system" {
    fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
}

fn show_error(msg: &str) {
    let text: Vec<u16> = msg.encode_utf16().chain(Some(0)).collect();
    let title: Vec<u16> = "HoneyShield Setup".encode_utf16().chain(Some(0)).collect();
    unsafe {
        let _ = MessageBoxW(0, text.as_ptr(), title.as_ptr(), 0x10);
    }
}

fn main() {
    let temp_dir = std::env::temp_dir().join("HoneyShieldSetup");
    if let Err(e) = fs::create_dir_all(&temp_dir) {
        show_error(&format!(
            "Не удалось создать временный каталог для установки:\n{e}"
        ));
        return;
    }

    let exe_path = temp_dir.join("honeyshield-setup.exe");
    let dll_path = temp_dir.join("WebView2Loader.dll");

    if let Err(e) = fs::write(&dll_path, WV2_LOADER_DLL) {
        show_error(&format!(
            "Не удалось распаковать WebView2Loader.dll (возможно, установщик уже запущен):\n{e}"
        ));
        return;
    }
    if let Err(e) = fs::write(&exe_path, SETUP_EXE) {
        show_error(&format!(
            "Не удалось распаковать мастер установки (возможно, он уже запущен):\n{e}"
        ));
        return;
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    match Command::new(&exe_path).args(&args).spawn() {
        Ok(mut child) => {
            let _ = child.wait();
        }
        Err(e) => {
            show_error(&format!("Не удалось запустить мастер установки:\n{e}"));
        }
    }
    let _ = fs::remove_dir_all(&temp_dir);
}
