use std::path::Path;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

const SYSTEM_SAFE_PROCESSES: &[&str] = &[
    "system",
    "idle",
    "svchost.exe",
    "services.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "dwm.exe",
    "taskhostw.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "smartscreen.exe",
    "explorer.exe",
    "honeyshield.exe",
];

pub fn is_process_allowlisted(pid: u32, exe_path: &str, custom_allowlist: &[String], trust_signed: bool) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }

    let lower_path = exe_path.to_lowercase();
    for allowed in custom_allowlist {
        if lower_path == allowed.to_lowercase() {
            return true;
        }
    }

    let file_name = Path::new(&lower_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    // Core Windows system binaries in System32 / Windows / Defender
    if SYSTEM_SAFE_PROCESSES.contains(&file_name.as_str()) {
        if lower_path.contains("\\windows\\") || lower_path.contains("\\program files\\windows defender\\") || file_name == "honeyshield.exe" {
            return true;
        }
    }

    if trust_signed && verify_authenticode_signature(exe_path) {
        // Only trust signed system/OS utilities automatically if they reside in Windows/Program Files
        if lower_path.starts_with("c:\\windows\\")
            || lower_path.starts_with("c:\\program files\\")
            || lower_path.starts_with("c:\\program files (x86)\\")
        {
            return true;
        }
    }

    false
}

pub fn verify_authenticode_signature(exe_path: &str) -> bool {
    let path_w: Vec<u16> = exe_path.encode_utf16().chain(Some(0)).collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_w.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut action_guid: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            HWND(INVALID_HANDLE_VALUE.0),
            &mut action_guid,
            &mut trust_data as *mut _ as *mut _,
        )
    };

    // Close state data
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND(INVALID_HANDLE_VALUE.0),
            &mut action_guid,
            &mut trust_data as *mut _ as *mut _,
        );
    }

    status == 0
}
