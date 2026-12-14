#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn configure_embedded_webview2() {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let local_wv2 = dir.join("WebView2Runtime");
            if local_wv2.exists() {
                std::env::set_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", local_wv2);
            }
        }
    }
}

fn main() {
    configure_embedded_webview2();
    honeyshield_lib::run()
}
