#![windows_subsystem = "windows"]

use std::fs;
use std::process::Command;

static SETUP_EXE: &[u8] = include_bytes!("I:/tmp/hs-target/release/honeyshield-setup.exe");
static WV2_LOADER_DLL: &[u8] = include_bytes!("I:/tmp/hs-target/release/WebView2Loader.dll");

fn main() {
    let temp_dir = std::env::temp_dir().join("HoneyShieldSetup");
    let _ = fs::create_dir_all(&temp_dir);

    let exe_path = temp_dir.join("honeyshield-setup.exe");
    let dll_path = temp_dir.join("WebView2Loader.dll");

    if fs::write(&dll_path, WV2_LOADER_DLL).is_err() {
        return;
    }
    if fs::write(&exe_path, SETUP_EXE).is_err() {
        return;
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Ok(mut child) = Command::new(&exe_path).args(&args).spawn() {
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&temp_dir);
}
