#![windows_subsystem = "windows"]

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
    FillRect, InvalidateRect, LineTo, MoveToEx, RoundRect, SelectObject, SetBkMode, SetTextColor,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER, DT_LEFT,
    DT_SINGLELINE, DT_VCENTER, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    PS_SOLID, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    RegCreateKeyExW, RegSetValueExW, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, LoadCursorW, PostQuitMessage,
    RegisterClassW, SendMessageW, ShowWindow, TranslateMessage, CS_HREDRAW,
    CS_VREDRAW, HTCAPTION, IDC_ARROW, MSG, SW_SHOW, WM_DESTROY, WM_LBUTTONDOWN, WM_NCLBUTTONDOWN,
    WM_PAINT, WM_USER, WNDCLASSW, WS_POPUP, WS_VISIBLE,
};

static PAYLOAD: &[u8] = include_bytes!(env!("HS_BIN_PATH"));

// States: 0 = Ready, 1 = Installing, 2 = Done, 3 = Error
static STATE: AtomicU8 = AtomicU8::new(0);
static HOVER_CLOSE: AtomicBool = AtomicBool::new(false);
const WM_INSTALL_DONE: u32 = WM_USER + 1;

const WIN_W: i32 = 520;
const WIN_H: i32 = 340;

fn install_dir() -> PathBuf {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    PathBuf::from(local).join("Programs").join("HoneyShield")
}

fn perform_install(hwnd_val: usize) {
    let dir = install_dir();
    if fs::create_dir_all(&dir).is_err() {
        STATE.store(3, Ordering::SeqCst);
        unsafe {
            let _ = InvalidateRect(HWND(hwnd_val as *mut _), None, false);
        }
        return;
    }

    let exe_path = dir.join("HoneyShield.exe");
    if fs::write(&exe_path, PAYLOAD).is_err() {
        STATE.store(3, Ordering::SeqCst);
        unsafe {
            let _ = InvalidateRect(HWND(hwnd_val as *mut _), None, false);
        }
        return;
    }

    // Create Desktop & Start Menu shortcuts
    let exe_str = exe_path.to_string_lossy().replace('\'', "''");
    let ps_cmd = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $d = [Environment]::GetFolderPath('Desktop'); \
         $s = $ws.CreateShortcut(\"$d\\HoneyShield.lnk\"); $s.TargetPath = '{exe_str}'; $s.Save(); \
         $sm = Join-Path ([Environment]::GetFolderPath('Programs')) 'HoneyShield.lnk'; \
         $s2 = $ws.CreateShortcut($sm); $s2.TargetPath = '{exe_str}'; $s2.Save()"
    );
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
        .output();

    // Register Uninstall entry in HKCU
    unsafe {
        let mut hkey = Default::default();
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
            set_sz(w!("DisplayName"), "HoneyShield Антивирус-ловушка");
            set_sz(w!("DisplayVersion"), "1.0.0");
            set_sz(w!("Publisher"), "HoneyShield");
            set_sz(w!("InstallLocation"), &dir.to_string_lossy());
            set_sz(w!("DisplayIcon"), &exe_path.to_string_lossy());
        }
    }

    STATE.store(2, Ordering::SeqCst);
    unsafe {
        let _ = SendMessageW(HWND(hwnd_val as *mut _), WM_INSTALL_DONE, WPARAM(0), LPARAM(0));
    }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_LBUTTONDOWN => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;

            // Top-right Close button (476..508, 10..34)
            if x >= 476 && x <= 508 && y >= 10 && y <= 34 {
                PostQuitMessage(0);
                return LRESULT(0);
            }

            // Titlebar drag (y < 44)
            if y < 44 {
                let _ = ReleaseCapture();
                let _ = SendMessageW(hwnd, WM_NCLBUTTONDOWN, WPARAM(HTCAPTION as usize), LPARAM(0));
                return LRESULT(0);
            }

            // Primary CTA button (36..256, 266..310)
            if x >= 36 && x <= 260 && y >= 264 && y <= 308 {
                let cur = STATE.load(Ordering::SeqCst);
                if cur == 0 {
                    STATE.store(1, Ordering::SeqCst);
                    let _ = InvalidateRect(hwnd, None, false);
                    let hwnd_val = hwnd.0 as usize;
                    std::thread::spawn(move || perform_install(hwnd_val));
                } else if cur == 2 {
                    let exe = install_dir().join("HoneyShield.exe");
                    let _ = Command::new(&exe).spawn();
                    PostQuitMessage(0);
                }
                return LRESULT(0);
            }

            LRESULT(0)
        }
        WM_INSTALL_DONE => {
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);

            let bg_base = CreateSolidBrush(COLORREF(0x00161312)); // #121316 BGR
            let bg_raised = CreateSolidBrush(COLORREF(0x001F1A18)); // #181a1f BGR
            let accent = CreateSolidBrush(COLORREF(0x0081B910)); // #10b981 BGR
            let hairline_pen = CreatePen(PS_SOLID, 1, COLORREF(0x002E2A26));

            let full_rect = RECT {
                left: 0,
                top: 0,
                right: WIN_W,
                bottom: WIN_H,
            };
            FillRect(hdc, &full_rect, bg_base);

            // Outer border
            SelectObject(hdc, hairline_pen);
            SelectObject(hdc, bg_base);
            let _ = RoundRect(hdc, 0, 0, WIN_W, WIN_H, 16, 16);

            // Titlebar line
            let _ = MoveToEx(hdc, 0, 44, None);
            let _ = LineTo(hdc, WIN_W, 44);

            SetBkMode(hdc, TRANSPARENT);

            let font_title = CreateFontW(
                22, 0, 0, 0, FW_BOLD.0 as i32, 0, 0, 0, DEFAULT_CHARSET.0 as u32,
                OUT_DEFAULT_PRECIS.0 as u32, CLIP_DEFAULT_PRECIS.0 as u32,
                CLEARTYPE_QUALITY.0 as u32, DEFAULT_PITCH.0 as u32, w!("Segoe UI"),
            );
            let font_body = CreateFontW(
                15, 0, 0, 0, FW_NORMAL.0 as i32, 0, 0, 0, DEFAULT_CHARSET.0 as u32,
                OUT_DEFAULT_PRECIS.0 as u32, CLIP_DEFAULT_PRECIS.0 as u32,
                CLEARTYPE_QUALITY.0 as u32, DEFAULT_PITCH.0 as u32, w!("Segoe UI"),
            );
            let font_btn = CreateFontW(
                15, 0, 0, 0, FW_SEMIBOLD.0 as i32, 0, 0, 0, DEFAULT_CHARSET.0 as u32,
                OUT_DEFAULT_PRECIS.0 as u32, CLIP_DEFAULT_PRECIS.0 as u32,
                CLEARTYPE_QUALITY.0 as u32, DEFAULT_PITCH.0 as u32, w!("Segoe UI"),
            );

            // Header title
            SelectObject(hdc, font_btn);
            SetTextColor(hdc, COLORREF(0x00F6F4F4));
            let mut hdr_rect = RECT { left: 18, top: 10, right: 400, bottom: 34 };
            let mut hdr_txt: Vec<u16> = "HoneyShield Setup v1.0.0".encode_utf16().collect();
            DrawTextW(hdc, &mut hdr_txt, &mut hdr_rect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            // Close X
            let mut close_rect = RECT { left: 476, top: 10, right: 508, bottom: 34 };
            SetTextColor(hdc, COLORREF(if HOVER_CLOSE.load(Ordering::Relaxed) { 0x004444EF } else { 0x00CECDC2 }));
            let mut x_txt: Vec<u16> = "✕".encode_utf16().collect();
            DrawTextW(hdc, &mut x_txt, &mut close_rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            // Card container
            SelectObject(hdc, bg_raised);
            let _ = RoundRect(hdc, 24, 62, WIN_W - 24, 242, 16, 16);

            SelectObject(hdc, font_title);
            SetTextColor(hdc, COLORREF(0x00F6F4F4));
            let mut t_rect = RECT { left: 42, top: 82, right: WIN_W - 42, bottom: 112 };
            let mut t_txt: Vec<u16> = "Установка HoneyShield".encode_utf16().collect();
            DrawTextW(hdc, &mut t_txt, &mut t_rect, DT_LEFT | DT_SINGLELINE);

            let state = STATE.load(Ordering::SeqCst);
            SelectObject(hdc, font_body);
            SetTextColor(hdc, COLORREF(0x00CECDC2));
            let desc = match state {
                0 => "Антивирус-ловушка на Rust: ETW-перехват стиллеров, WFP-блокировка сети, карантин и сканер YARA-X.\n\nПуть: %LocalAppData%\\Programs\\HoneyShield",
                1 => "Копирование файлов, создание ярлыков и регистрация в Windows...",
                2 => "Установка завершена успешно! Ярлыки созданы на Рабочем столе и в меню Пуск.",
                _ => "Ошибка записи файлов. Закройте работающие копии и повторите.",
            };
            let mut d_rect = RECT { left: 42, top: 124, right: WIN_W - 42, bottom: 224 };
            let mut d_txt: Vec<u16> = desc.encode_utf16().collect();
            DrawTextW(hdc, &mut d_txt, &mut d_rect, DT_LEFT);

            // CTA Button
            SelectObject(hdc, accent);
            let _ = RoundRect(hdc, 36, 264, 260, 308, 12, 12);
            SelectObject(hdc, font_btn);
            SetTextColor(hdc, COLORREF(0x000D0E0A));
            let btn_label = match state {
                0 => "Установить сейчас",
                1 => "Установка...",
                2 => "Запустить HoneyShield",
                _ => "Повторить",
            };
            let mut b_rect = RECT { left: 36, top: 264, right: 260, bottom: 308 };
            let mut b_txt: Vec<u16> = btn_label.encode_utf16().collect();
            DrawTextW(hdc, &mut b_txt, &mut b_rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            let _ = DeleteObject(bg_base);
            let _ = DeleteObject(bg_raised);
            let _ = DeleteObject(accent);
            let _ = DeleteObject(hairline_pen);
            let _ = DeleteObject(font_title);
            let _ = DeleteObject(font_body);
            let _ = DeleteObject(font_btn);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn main() {
    unsafe {
        let hinstance = GetModuleHandleW(None).unwrap();
        let class_name = w!("HoneyShieldSetupWnd");
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap(),
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&wc);

        let sx = (windows::Win32::UI::WindowsAndMessaging::GetSystemMetrics(
            windows::Win32::UI::WindowsAndMessaging::SM_CXSCREEN,
        ) - WIN_W)
            / 2;
        let sy = (windows::Win32::UI::WindowsAndMessaging::GetSystemMetrics(
            windows::Win32::UI::WindowsAndMessaging::SM_CYSCREEN,
        ) - WIN_H)
            / 2;

        let hwnd = CreateWindowExW(
            Default::default(),
            class_name,
            w!("HoneyShield Setup"),
            WS_POPUP | WS_VISIBLE,
            sx,
            sy,
            WIN_W,
            WIN_H,
            None,
            None,
            hinstance,
            None,
        )
        .unwrap();

        let _ = ShowWindow(hwnd, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
