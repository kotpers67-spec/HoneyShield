#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tauri::{AppHandle, Emitter};
use windows::core::{w, PCWSTR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ,
};

static APP_PAYLOAD: &[u8] = include_bytes!(env!("HS_BIN_PATH"));
static WV2_LOADER_DLL: &[u8] = include_bytes!("I:/tmp/hs-target/release/WebView2Loader.dll");
static WV2_SETUP: &[u8] = include_bytes!("G:/tmp/wv2/MicrosoftEdgeWebview2Setup.exe");

#[derive(Clone, Serialize)]
struct InstallProgress {
    percent: u8,
    message: String,
    log_line: String,
}

fn is_webview2_present() -> bool {
    let subkey = w!("SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}");
    let subkey_cu = w!("Software\\Microsoft\\EdgeUpdate\\Clients\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}");
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &mut hkey).is_ok() {
            let _ = RegCloseKey(hkey);
            return true;
        }
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey_cu, 0, KEY_READ, &mut hkey).is_ok() {
            let _ = RegCloseKey(hkey);
            return true;
        }
    }
    false
}

#[tauri::command]
fn get_default_install_dir() -> String {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    PathBuf::from(local)
        .join("Programs")
        .join("HoneyShield")
        .to_string_lossy()
        .to_string()
}

#[tauri::command]
fn check_webview2_installed() -> bool {
    is_webview2_present()
}

#[tauri::command]
fn is_uninstall_mode() -> bool {
    std::env::args().any(|a| a == "--uninstall")
}

#[tauri::command]
async fn run_install(
    app: AppHandle,
    install_dir: String,
    desktop_shortcut: bool,
    start_menu_shortcut: bool,
    auto_start: bool,
    install_webview2: bool,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let emit_prog = |percent: u8, msg: &str, log_line: &str| {
            let _ = app.emit(
                "install-progress",
                InstallProgress {
                    percent,
                    message: msg.to_string(),
                    log_line: log_line.to_string(),
                },
            );
        };

        emit_prog(15, "Создание каталога установки...", &format!("[mkdir] {install_dir}"));
        let dir = PathBuf::from(&install_dir);
        fs::create_dir_all(&dir).map_err(|e| format!("Ошибка создания папки: {e}"))?;

        emit_prog(40, "Копирование HoneyShield.exe и WebView2Loader.dll...", "[write] HoneyShield.exe + WebView2Loader.dll");
        let exe_path = dir.join("HoneyShield.exe");
        fs::write(&exe_path, APP_PAYLOAD).map_err(|e| format!("Ошибка записи HoneyShield.exe: {e}"))?;
        let dll_path = dir.join("WebView2Loader.dll");
        fs::write(&dll_path, WV2_LOADER_DLL).map_err(|e| format!("Ошибка записи WebView2Loader.dll: {e}"))?;

        let uninst_path = dir.join("uninstall.exe");
        if let Ok(cur_exe) = std::env::current_exe() {
            let _ = fs::copy(&cur_exe, &uninst_path);
        }

        let wv2_dst = dir.join("MicrosoftEdgeWebview2Setup.exe");
        let _ = fs::write(&wv2_dst, WV2_SETUP);
        emit_prog(55, "Проверка встроенного WebView2 Runtime...", "[check] MicrosoftEdgeWebview2Setup.exe");

        if install_webview2 && !is_webview2_present() {
            emit_prog(70, "Установка WebView2 Runtime...", "[exec] MicrosoftEdgeWebview2Setup.exe /silent /install");
            let _ = Command::new(&wv2_dst).args(["/silent", "/install"]).status();
        } else {
            emit_prog(70, "WebView2 Runtime активен", "[ok] WebView2 Runtime verified");
        }

        emit_prog(85, "Создание ярлыков и настройка автозапуска...", "[win32] Shortcuts & Registry");
        let exe_str = exe_path.to_string_lossy().replace('\'', "''");
        let mut ps_parts = vec!["$ws = New-Object -ComObject WScript.Shell".to_string()];
        if desktop_shortcut {
            ps_parts.push(format!(
                "$d = [Environment]::GetFolderPath('Desktop'); $s = $ws.CreateShortcut(\"$d\\HoneyShield.lnk\"); $s.TargetPath = '{exe_str}'; $s.Save()"
            ));
        }
        if start_menu_shortcut {
            ps_parts.push(format!(
                "$sm = Join-Path ([Environment]::GetFolderPath('Programs')) 'HoneyShield.lnk'; $s2 = $ws.CreateShortcut($sm); $s2.TargetPath = '{exe_str}'; $s2.Save()"
            ));
        }
        if desktop_shortcut || start_menu_shortcut {
            let _ = Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_parts.join("; ")])
                .output();
        }

        unsafe {
            let mut hkey = HKEY::default();
            let subkey = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\HoneyShield");
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey,
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hkey,
                None,
            )
            .is_ok()
            {
                let set_sz = |name: PCWSTR, val: &str| {
                    let wide: Vec<u16> = val.encode_utf16().chain(Some(0)).collect();
                    let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
                    let _ = RegSetValueExW(hkey, name, 0, REG_SZ, Some(bytes));
                };
                set_sz(w!("DisplayName"), "HoneyShield — Антивирус-ловушка");
                set_sz(w!("DisplayVersion"), "1.0.0");
                set_sz(w!("Publisher"), "HoneyShield");
                set_sz(w!("InstallLocation"), &dir.to_string_lossy());
                set_sz(w!("DisplayIcon"), &exe_path.to_string_lossy());
                set_sz(
                    w!("UninstallString"),
                    &format!("\"{}\" --uninstall", uninst_path.to_string_lossy()),
                );
                let _ = RegCloseKey(hkey);
            }

            if auto_start {
                let mut run_key = HKEY::default();
                if RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                    0,
                    None,
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    None,
                    &mut run_key,
                    None,
                )
                .is_ok()
                {
                    let val = format!("\"{}\"", exe_path.to_string_lossy());
                    let wide: Vec<u16> = val.encode_utf16().chain(Some(0)).collect();
                    let bytes = std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
                    let _ = RegSetValueExW(run_key, w!("HoneyShield"), 0, REG_SZ, Some(bytes));
                    let _ = RegCloseKey(run_key);
                }
            }
        }

        emit_prog(100, "Установка успешно завершена!", "[done] HoneyShield v1.0.0 ready");
        Ok(())
    })
    .await
    .map_err(|e| format!("Ошибка потока установки: {e}"))?
}

#[tauri::command]
async fn run_uninstall(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let dir = PathBuf::from(get_default_install_dir());
        let _ = Command::new("taskkill").args(["/IM", "HoneyShield.exe", "/F"]).output();

        let ps_clean = "$d = [Environment]::GetFolderPath('Desktop'); Remove-Item \"$d\\HoneyShield.lnk\" -Force -ErrorAction SilentlyContinue; $sm = Join-Path ([Environment]::GetFolderPath('Programs')) 'HoneyShield.lnk'; Remove-Item $sm -Force -ErrorAction SilentlyContinue";
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_clean])
            .output();

        unsafe {
            let _ = RegDeleteTreeW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\HoneyShield"),
            );
            let mut run_key = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                0,
                KEY_WRITE,
                &mut run_key,
            )
            .is_ok()
            {
                let _ = RegDeleteValueW(run_key, w!("HoneyShield"));
                let _ = RegCloseKey(run_key);
            }
        }

        let _ = fs::remove_file(dir.join("HoneyShield.exe"));
        let _ = fs::remove_file(dir.join("WebView2Loader.dll"));
        let _ = fs::remove_file(dir.join("MicrosoftEdgeWebview2Setup.exe"));
        let _ = app.emit(
            "install-progress",
            InstallProgress {
                percent: 100,
                message: "HoneyShield удалён с компьютера".to_string(),
                log_line: "[done] Uninstall completed".to_string(),
            },
        );
        Ok(())
    })
    .await
    .map_err(|e| format!("Ошибка удаления: {e}"))?
}

#[tauri::command]
fn launch_app(app: AppHandle, install_dir: String) -> Result<(), String> {
    let exe = PathBuf::from(&install_dir).join("HoneyShield.exe");
    Command::new(&exe)
        .spawn()
        .map_err(|e| format!("Не удалось запустить HoneyShield: {e}"))?;
    app.exit(0);
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_default_install_dir,
            check_webview2_installed,
            is_uninstall_mode,
            run_install,
            run_uninstall,
            launch_app
        ])
        .run(tauri::generate_context!())
        .expect("error while running HoneyShield Setup");
}
