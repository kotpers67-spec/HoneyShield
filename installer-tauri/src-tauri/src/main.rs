#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use tauri::{AppHandle, Emitter};
use windows::core::{w, PCWSTR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

static APP_PAYLOAD: &[u8] = include_bytes!(env!("HS_BIN_PATH"));
static WV2_SETUP: &[u8] = include_bytes!("G:/tmp/wv2/MicrosoftEdgeWebview2Setup.exe");
static APP_ICON_ICO: &[u8] = include_bytes!("../icons/icon.ico");
const CREATE_NO_WINDOW: u32 = 0x08000000;
const APP_VERSION: &str = "2.3.0";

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

fn run_ps_hidden(script: &str, envs: &[(&str, &str)]) -> Result<(), String> {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {script}"
    );
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Ошибка запуска PowerShell: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !err.is_empty() {
            return Err(err);
        }
    }
    Ok(())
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
fn browse_install_dir() -> Option<String> {
    rfd::FileDialog::new()
        .pick_folder()
        .map(|p| p.to_string_lossy().to_string())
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

        emit_prog(12, "Остановка предыдущей версии...", "[stop] HoneyShield.exe");
        let _ = Command::new("taskkill")
            .args(["/IM", "HoneyShield.exe", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        emit_prog(24, "Создание каталога установки...", &format!("[mkdir] {install_dir}"));
        let dir = PathBuf::from(&install_dir);
        fs::create_dir_all(&dir).map_err(|e| format!("Ошибка создания папки: {e}"))?;

        emit_prog(42, "Копирование HoneyShield.exe и иконки...", "[write] HoneyShield.exe + HoneyShield.ico");
        let exe_path = dir.join("HoneyShield.exe");
        let ico_path = dir.join("HoneyShield.ico");
        fs::write(&exe_path, APP_PAYLOAD)
            .map_err(|e| format!("Ошибка записи HoneyShield.exe: {e}"))?;
        let _ = fs::write(&ico_path, APP_ICON_ICO);

        let uninst_path = dir.join("uninstall.exe");
        if let Ok(cur_exe) = std::env::current_exe() {
            let _ = fs::copy(&cur_exe, &uninst_path);
        }

        let wv2_dst = dir.join("MicrosoftEdgeWebview2Setup.exe");
        let _ = fs::write(&wv2_dst, WV2_SETUP);
        emit_prog(58, "Проверка WebView2 Runtime...", "[check] MicrosoftEdgeWebview2Setup.exe");

        if install_webview2 && !is_webview2_present() {
            emit_prog(70, "Установка WebView2 Runtime...", "[exec] WebView2 /silent /install");
            let _ = Command::new(&wv2_dst)
                .args(["/silent", "/install"])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        } else {
            emit_prog(70, "WebView2 Runtime готов", "[ok] WebView2 Runtime verified");
        }

        emit_prog(84, "Создание ярлыков с новой иконкой...", "[win32] Shortcuts & Registry");
        let dst_str = dir.to_string_lossy().to_string();
        let exe_str = exe_path.to_string_lossy().to_string();
        let ico_str = ico_path.to_string_lossy().to_string();

        if desktop_shortcut || start_menu_shortcut {
            let desk_flag = if desktop_shortcut { "$true" } else { "$false" };
            let sm_flag = if start_menu_shortcut { "$true" } else { "$false" };
            let ps_links = format!(
                "$ErrorActionPreference='Stop'; \
                 $ws = New-Object -ComObject WScript.Shell; \
                 $icoLoc = if (Test-Path $env:HS_ICO) {{ \"$($env:HS_ICO),0\" }} else {{ \"$($env:HS_EXE),0\" }}; \
                 if ({desk_flag}) {{ \
                   $d = [Environment]::GetFolderPath('Desktop'); \
                   $s = $ws.CreateShortcut((Join-Path $d 'HoneyShield.lnk')); \
                   $s.TargetPath = $env:HS_EXE; \
                   $s.WorkingDirectory = $env:HS_DST; \
                   $s.Description = 'HoneyShield — Антивирус-ловушка (ETW + WFP + YARA-X)'; \
                   $s.IconLocation = $icoLoc; \
                   $s.Save(); \
                 }} \
                 if ({sm_flag}) {{ \
                   $sm = [Environment]::GetFolderPath('Programs'); \
                   $s2 = $ws.CreateShortcut((Join-Path $sm 'HoneyShield.lnk')); \
                   $s2.TargetPath = $env:HS_EXE; \
                   $s2.WorkingDirectory = $env:HS_DST; \
                   $s2.Description = 'HoneyShield — Антивирус-ловушка (ETW + WFP + YARA-X)'; \
                   $s2.IconLocation = $icoLoc; \
                   $s2.Save(); \
                 }}"
            );
            let _ = run_ps_hidden(
                &ps_links,
                &[
                    ("HS_EXE", &exe_str),
                    ("HS_DST", &dst_str),
                    ("HS_ICO", &ico_str),
                ],
            );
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
                    let bytes =
                        std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
                    let _ = RegSetValueExW(hkey, name, 0, REG_SZ, Some(bytes));
                };
                let est_kb: u32 = ((APP_PAYLOAD.len() + WV2_SETUP.len()) / 1024) as u32;
                let est_bytes = est_kb.to_le_bytes();
                let _ = RegSetValueExW(hkey, w!("EstimatedSize"), 0, REG_DWORD, Some(&est_bytes));

                set_sz(w!("DisplayName"), "HoneyShield — Антивирус-ловушка");
                set_sz(w!("DisplayVersion"), APP_VERSION);
                set_sz(w!("Publisher"), "HoneyShield");
                set_sz(w!("InstallLocation"), &dst_str);
                set_sz(w!("DisplayIcon"), &format!("{ico_str},0"));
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
                    let val = format!("\"{exe_str}\"");
                    let wide: Vec<u16> = val.encode_utf16().chain(Some(0)).collect();
                    let bytes =
                        std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2);
                    let _ = RegSetValueExW(run_key, w!("HoneyShield"), 0, REG_SZ, Some(bytes));
                    let _ = RegCloseKey(run_key);
                }
            }
        }

        // Refresh Windows shell icon cache silently so the new shortcut icon shows immediately
        let _ = run_ps_hidden(
            "ie4uinit.exe -show 2>$null | Out-Null",
            &[],
        );

        emit_prog(
            100,
            "Установка завершена",
            &format!("[done] HoneyShield v{APP_VERSION} ready"),
        );
        Ok(())
    })
    .await
    .map_err(|e| format!("Ошибка потока установки: {e}"))?
}

#[tauri::command]
async fn run_uninstall(app: AppHandle) -> Result<(), String> {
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

        let dir = PathBuf::from(get_default_install_dir());
        emit_prog(25, "Остановка процессов HoneyShield...", "[stop] HoneyShield.exe");
        let _ = Command::new("taskkill")
            .args(["/IM", "HoneyShield.exe", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        emit_prog(55, "Удаление ярлыков и записей реестра...", "[clean] Shortcuts & Registry");
        let ps_clean = "$d = [Environment]::GetFolderPath('Desktop'); Remove-Item (Join-Path $d 'HoneyShield.lnk') -Force -ErrorAction SilentlyContinue; $sm = [Environment]::GetFolderPath('Programs'); Remove-Item (Join-Path $sm 'HoneyShield.lnk') -Force -ErrorAction SilentlyContinue";
        let _ = run_ps_hidden(ps_clean, &[]);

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

        emit_prog(85, "Удаление файлов...", "[rm] HoneyShield files");
        let _ = fs::remove_file(dir.join("HoneyShield.exe"));
        let _ = fs::remove_file(dir.join("HoneyShield.ico"));
        let _ = fs::remove_file(dir.join("WebView2Loader.dll"));
        let _ = fs::remove_file(dir.join("MicrosoftEdgeWebview2Setup.exe"));

        emit_prog(100, "HoneyShield удалён с компьютера", "[done] Uninstall completed");
        Ok(())
    })
    .await
    .map_err(|e| format!("Ошибка удаления: {e}"))?
}

#[tauri::command]
fn launch_app(app: AppHandle, install_dir: String) -> Result<(), String> {
    let exe = PathBuf::from(&install_dir).join("HoneyShield.exe");
    Command::new(&exe)
        .current_dir(&install_dir)
        .spawn()
        .map_err(|e| format!("Не удалось запустить HoneyShield: {e}"))?;
    app.exit(0);
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_default_install_dir,
            browse_install_dir,
            check_webview2_installed,
            is_uninstall_mode,
            run_install,
            run_uninstall,
            launch_app
        ])
        .run(tauri::generate_context!())
        .expect("error while running HoneyShield Setup");
}
