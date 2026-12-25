#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, WebviewWindow};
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
const APP_VERSION: &str = "2.5.1";

#[cfg(windows)]
#[link(name = "dwmapi")]
extern "system" {
    fn DwmSetWindowAttribute(
        hwnd: isize,
        dw_attribute: u32,
        pv_attribute: *const u32,
        cb_attribute: u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn GetWindowLongW(hwnd: isize, n_index: i32) -> i32;
    fn SetWindowLongW(hwnd: isize, n_index: i32, dw_new_long: i32) -> i32;
    fn SetWindowPos(
        hwnd: isize,
        hwnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
}

fn apply_frameless_dwm_style(window: &WebviewWindow, dark: bool) {
    let bg = if dark {
        Color(0x14, 0x16, 0x1e, 0xff)
    } else {
        Color(0xee, 0xf0, 0xf8, 0xff)
    };
    let _ = window.set_background_color(Some(bg));

    #[cfg(windows)]
    if let Ok(hwnd_raw) = window.hwnd() {
        let hwnd = hwnd_raw.0 as isize;
        unsafe {
            // Strip native resize/border frame flags that produce white strips on left/right/bottom
            const GWL_STYLE: i32 = -16;
            const WS_THICKFRAME: i32 = 0x00040000;
            const WS_BORDER: i32 = 0x00800000;
            const WS_DLGFRAME: i32 = 0x00400000;
            const SWP_NOSIZE: u32 = 0x0001;
            const SWP_NOMOVE: u32 = 0x0002;
            const SWP_NOZORDER: u32 = 0x0004;
            const SWP_FRAMECHANGED: u32 = 0x0020;

            let style = GetWindowLongW(hwnd, GWL_STYLE);
            let clean = style & !(WS_THICKFRAME | WS_BORDER | WS_DLGFRAME);
            if clean != style {
                SetWindowLongW(hwnd, GWL_STYLE, clean);
                SetWindowPos(hwnd, 0, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
            }

            // Rounded corners (DWMWCP_ROUND = 2)
            let round_pref: u32 = 2;
            let _ = DwmSetWindowAttribute(hwnd, 33, &round_pref as *const u32, 4);

            // Disable Windows 11 bright window border (DWMWA_BORDER_COLOR = 34, DWMWA_COLOR_NONE = 0xFFFFFFFE)
            let no_border: u32 = 0xFFFFFFFE;
            let _ = DwmSetWindowAttribute(hwnd, 34, &no_border as *const u32, 4);

            // Match caption color (COLORREF is 0x00BBGGRR)
            let caption_color: u32 = if dark { 0x001E1614 } else { 0x00F8F0EE };
            let _ = DwmSetWindowAttribute(hwnd, 35, &caption_color as *const u32, 4);
        }
    }
}

#[tauri::command]
fn set_window_theme(window: WebviewWindow, dark: bool) {
    apply_frameless_dwm_style(&window, dark);
}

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

/// Safely write/replace a file even if an older instance is still releasing locks
/// (or is running in memory on NTFS, where rename succeeds while overwrite fails).
fn safe_write_replace(target: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Clear readonly attribute on existing target if present
    if target.exists() {
        if let Ok(meta) = fs::metadata(target) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(target, perms);
            }
        }
    }

    // Clean up any stale .old files from earlier updates
    if let (Some(parent), Some(fname)) = (target.parent(), target.file_name().and_then(|s| s.to_str())) {
        if let Ok(entries) = fs::read_dir(parent) {
            let prefix = format!("{fname}.old.");
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(&prefix) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    let tmp_path = target.with_extension(format!(
        "{}.new",
        target.extension().and_then(|s| s.to_str()).unwrap_or("tmp")
    ));
    let _ = fs::remove_file(&tmp_path);

    let mut last_err = None;
    for _ in 0..6 {
        match fs::write(&tmp_path, bytes) {
            Ok(()) => {
                last_err = None;
                break;
            }
            Err(e) => {
                last_err = Some(e);
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
    if let Some(e) = last_err {
        return Err(format!(
            "Ошибка записи {label} ({}). Проверьте права на папку или закройте HoneyShield и антивирус.",
            e
        ));
    }

    // Remove or move aside existing target file
    if target.exists() {
        let mut removed_or_moved = false;
        for _ in 0..4 {
            if fs::remove_file(target).is_ok() {
                removed_or_moved = true;
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        if !removed_or_moved {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let backup_name = format!(
                "{}.old.{stamp}",
                target.file_name().and_then(|s| s.to_str()).unwrap_or("file")
            );
            let backup_path = target.with_file_name(backup_name);
            if let Err(e) = fs::rename(target, &backup_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "Файл {label} занят другим процессом ({e}). Закройте HoneyShield в трее или запустите установщик от имени администратора."
                ));
            }
        }
    }

    let mut rename_err = None;
    for _ in 0..5 {
        match fs::rename(&tmp_path, target) {
            Ok(()) => {
                rename_err = None;
                break;
            }
            Err(e) => {
                rename_err = Some(e);
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
    if let Some(e) = rename_err {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Не удалось завершить запись {label} ({e}). Попробуйте закрыть HoneyShield и повторить."
        ));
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
        thread::sleep(Duration::from_millis(650));

        emit_prog(24, "Создание каталога установки...", &format!("[mkdir] {install_dir}"));
        let dir = PathBuf::from(&install_dir);
        fs::create_dir_all(&dir).map_err(|e| {
            format!("Ошибка создания папки «{install_dir}» ({e}). Выберите другую папку или запустите установщик от имени администратора.")
        })?;

        emit_prog(42, "Копирование HoneyShield.exe и иконки...", "[write] HoneyShield.exe + HoneyShield.ico");
        let exe_path = dir.join("HoneyShield.exe");
        let ico_path = dir.join("HoneyShield.ico");
        safe_write_replace(&exe_path, APP_PAYLOAD, "HoneyShield.exe")?;
        let _ = safe_write_replace(&ico_path, APP_ICON_ICO, "HoneyShield.ico");

        let uninst_path = dir.join("uninstall.exe");
        if let Ok(cur_exe) = std::env::current_exe() {
            if cur_exe.canonicalize().ok() != uninst_path.canonicalize().ok() {
                if let Ok(bytes) = fs::read(&cur_exe) {
                    let _ = safe_write_replace(&uninst_path, &bytes, "uninstall.exe");
                }
            }
            if let Some(cur_dir) = cur_exe.parent() {
                let wv2_dll_src = cur_dir.join("WebView2Loader.dll");
                if wv2_dll_src.exists() {
                    let wv2_dll_dst = dir.join("WebView2Loader.dll");
                    if cur_dir.canonicalize().ok() != dir.canonicalize().ok() {
                        if let Ok(dll_bytes) = fs::read(&wv2_dll_src) {
                            let _ = safe_write_replace(&wv2_dll_dst, &dll_bytes, "WebView2Loader.dll");
                        }
                    }
                }
            }
        }

        let wv2_dst = dir.join("MicrosoftEdgeWebview2Setup.exe");
        let _ = safe_write_replace(&wv2_dst, WV2_SETUP, "MicrosoftEdgeWebview2Setup.exe");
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
                   $lnk = Join-Path $d 'HoneyShield.lnk'; \
                   if (Test-Path $lnk) {{ Remove-Item -LiteralPath $lnk -Force -ErrorAction SilentlyContinue }}; \
                   $s = $ws.CreateShortcut($lnk); \
                   $s.TargetPath = $env:HS_EXE; \
                   $s.WorkingDirectory = $env:HS_DST; \
                   $s.Description = 'HoneyShield — Антивирус-ловушка (ETW + WFP + YARA-X)'; \
                   $s.IconLocation = $icoLoc; \
                   $s.Save(); \
                 }} \
                 if ({sm_flag}) {{ \
                   $sm = [Environment]::GetFolderPath('Programs'); \
                   $lnk2 = Join-Path $sm 'HoneyShield.lnk'; \
                   if (Test-Path $lnk2) {{ Remove-Item -LiteralPath $lnk2 -Force -ErrorAction SilentlyContinue }}; \
                   $s2 = $ws.CreateShortcut($lnk2); \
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
            } else {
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
        }

        let _ = run_ps_hidden("ie4uinit.exe -show 2>$null | Out-Null", &[]);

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

        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .filter(|d| d.join("HoneyShield.exe").exists())
            .unwrap_or_else(|| PathBuf::from(get_default_install_dir()));
        emit_prog(25, "Остановка процессов HoneyShield...", "[stop] HoneyShield.exe");
        let _ = Command::new("taskkill")
            .args(["/IM", "HoneyShield.exe", "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        thread::sleep(Duration::from_millis(500));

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
    let dir = PathBuf::from(install_dir.trim());
    let exe = dir.join("HoneyShield.exe");
    if !exe.exists() {
        return Err(format!("Файл не найден: {}", exe.to_string_lossy()));
    }

    let exe_str = exe.to_string_lossy().to_string();
    let dir_str = dir.to_string_lossy().to_string();

    // Launch detached through PowerShell Start-Process so the GUI survives installer exit
    // and works cleanly across paths with spaces or Cyrillic characters.
    let ps_launch = "Start-Process -FilePath $env:HS_EXE -WorkingDirectory $env:HS_DST";
    if let Err(_) = run_ps_hidden(ps_launch, &[("HS_EXE", &exe_str), ("HS_DST", &dir_str)]) {
        Command::new(&exe)
            .current_dir(&dir)
            .spawn()
            .map_err(|e| format!("Не удалось запустить HoneyShield: {e}"))?;
    }

    thread::sleep(Duration::from_millis(200));
    app.exit(0);
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            if let Some(win) = app.get_webview_window("main") {
                apply_frameless_dwm_style(&win, true);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            set_window_theme,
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
