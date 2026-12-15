use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;

#[cfg(target_arch = "x86_64")]
const EMBEDDED_DLL: &[u8] = include_bytes!("../x64/WebView2Loader.dll");
#[cfg(target_arch = "x86")]
const EMBEDDED_DLL: &[u8] = include_bytes!("../x86/WebView2Loader.dll");
#[cfg(target_arch = "aarch64")]
const EMBEDDED_DLL: &[u8] = include_bytes!("../arm64/WebView2Loader.dll");

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lpLibFileName: *const u16) -> *mut c_void;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *const c_void;
}

const E_FAIL: windows_core::HRESULT = windows_core::HRESULT(0x80004005u32 as i32);

fn get_module() -> Option<usize> {
    static HANDLE: OnceLock<usize> = OnceLock::new();
    let val = *HANDLE.get_or_init(|| {
        let dir = std::env::temp_dir().join("HoneyShield_WebView2");
        let _ = fs::create_dir_all(&dir);
        let dll_path = dir.join("WebView2Loader.dll");
        let need_write = match fs::metadata(&dll_path) {
            Ok(m) => m.len() != EMBEDDED_DLL.len() as u64,
            Err(_) => true,
        };
        if need_write {
            let _ = fs::write(&dll_path, EMBEDDED_DLL);
        }
        let wide: Vec<u16> = Path::new(&dll_path)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if !h.is_null() {
            return h as usize;
        }
        // Fallback: try system/current directory search
        let fallback: Vec<u16> = "WebView2Loader.dll\0".encode_utf16().collect();
        let h2 = unsafe { LoadLibraryW(fallback.as_ptr()) };
        h2 as usize
    });
    if val == 0 { None } else { Some(val) }
}

unsafe fn get_proc(name: &[u8]) -> Option<*const c_void> {
    let h = get_module()? as *mut c_void;
    let p = GetProcAddress(h, name.as_ptr());
    if p.is_null() { None } else { Some(p) }
}

pub unsafe fn compare_browser_versions(
    version1: windows_core::PCWSTR,
    version2: windows_core::PCWSTR,
    result: *mut i32,
) -> windows_core::HRESULT {
    type Fn = unsafe extern "system" fn(
        windows_core::PCWSTR,
        windows_core::PCWSTR,
        *mut i32,
    ) -> windows_core::HRESULT;
    match get_proc(b"CompareBrowserVersions\0") {
        Some(p) => {
            let f: Fn = std::mem::transmute(p);
            f(version1, version2, result)
        }
        None => E_FAIL,
    }
}

pub unsafe fn create_environment(handler: *mut c_void) -> windows_core::HRESULT {
    type Fn = unsafe extern "system" fn(*mut c_void) -> windows_core::HRESULT;
    match get_proc(b"CreateCoreWebView2Environment\0") {
        Some(p) => {
            let f: Fn = std::mem::transmute(p);
            f(handler)
        }
        None => E_FAIL,
    }
}

pub unsafe fn create_environment_with_options(
    browser_folder: windows_core::PCWSTR,
    user_data_folder: windows_core::PCWSTR,
    options: *mut c_void,
    handler: *mut c_void,
) -> windows_core::HRESULT {
    type Fn = unsafe extern "system" fn(
        windows_core::PCWSTR,
        windows_core::PCWSTR,
        *mut c_void,
        *mut c_void,
    ) -> windows_core::HRESULT;
    match get_proc(b"CreateCoreWebView2EnvironmentWithOptions\0") {
        Some(p) => {
            let f: Fn = std::mem::transmute(p);
            f(browser_folder, user_data_folder, options, handler)
        }
        None => E_FAIL,
    }
}

pub unsafe fn get_browser_version_string(
    browser_folder: windows_core::PCWSTR,
    version_info: *mut windows_core::PWSTR,
) -> windows_core::HRESULT {
    type Fn = unsafe extern "system" fn(
        windows_core::PCWSTR,
        *mut windows_core::PWSTR,
    ) -> windows_core::HRESULT;
    match get_proc(b"GetAvailableCoreWebView2BrowserVersionString\0") {
        Some(p) => {
            let f: Fn = std::mem::transmute(p);
            f(browser_folder, version_info)
        }
        None => E_FAIL,
    }
}

pub unsafe fn get_browser_version_string_with_options(
    browser_folder: windows_core::PCWSTR,
    options: *mut c_void,
    version_info: *mut windows_core::PWSTR,
) -> windows_core::HRESULT {
    type Fn = unsafe extern "system" fn(
        windows_core::PCWSTR,
        *mut c_void,
        *mut windows_core::PWSTR,
    ) -> windows_core::HRESULT;
    match get_proc(b"GetAvailableCoreWebView2BrowserVersionStringWithOptions\0") {
        Some(p) => {
            let f: Fn = std::mem::transmute(p);
            f(browser_folder, options, version_info)
        }
        None => E_FAIL,
    }
}
