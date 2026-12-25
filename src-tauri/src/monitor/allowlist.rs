use crate::models::{is_critical_os_process_name, is_lolbin_process_name};
use std::path::Path;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowlistDecision {
    Allowlisted,
    LolbinEnforce,
    NotAllowlisted,
}

impl AllowlistDecision {
    pub fn is_allowed(self) -> bool {
        matches!(self, AllowlistDecision::Allowlisted)
    }
}

fn normalize_path(path: &str) -> String {
    let p = path.trim().replace('/', "\\").to_lowercase();
    p.strip_prefix("\\\\?\\").unwrap_or(&p).to_string()
}

pub fn is_process_allowlisted(
    pid: u32,
    exe_path: &str,
    custom_allowlist: &[String],
    trust_signed: bool,
) -> bool {
    is_process_allowlisted_for_decoy(pid, exe_path, custom_allowlist, trust_signed).is_allowed()
}

pub fn is_process_allowlisted_for_decoy(
    pid: u32,
    exe_path: &str,
    custom_allowlist: &[String],
    trust_signed: bool,
) -> AllowlistDecision {
    if pid <= 4 || pid == std::process::id() {
        return AllowlistDecision::Allowlisted;
    }

    let lower_path = normalize_path(exe_path);
    let file_name = Path::new(&lower_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    // Critical OS processes (explorer.exe, lsass.exe, svchost.exe, Defender, HoneyShield)
    if is_critical_os_process_name(&file_name, &lower_path) {
        return AllowlistDecision::Allowlisted;
    }

    // Explicit user allowlist always wins
    for allowed in custom_allowlist {
        let allowed_norm = normalize_path(allowed);
        if !allowed_norm.is_empty() && lower_path == allowed_norm {
            return AllowlistDecision::Allowlisted;
        }
    }

    // LOLBins / script interpreters are NEVER skipped by trust_signed on decoy triggers
    if is_lolbin_process_name(&file_name) {
        return AllowlistDecision::LolbinEnforce;
    }

    if trust_signed && verify_authenticode_signature(exe_path) {
        if lower_path.starts_with("c:\\windows\\")
            || lower_path.starts_with("c:\\program files\\")
            || lower_path.starts_with("c:\\program files (x86)\\")
        {
            return AllowlistDecision::Allowlisted;
        }
    }

    AllowlistDecision::NotAllowlisted
}

pub fn verify_authenticode_signature(exe_path: &str) -> bool {
    if exe_path.trim().is_empty() {
        return false;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_os_and_lolbin_safety_split() {
        assert_eq!(
            is_process_allowlisted_for_decoy(4, "", &[], true),
            AllowlistDecision::Allowlisted
        );
        assert_eq!(
            is_process_allowlisted_for_decoy(std::process::id(), "", &[], false),
            AllowlistDecision::Allowlisted
        );
        assert_eq!(
            is_process_allowlisted_for_decoy(1234, r"C:\Windows\explorer.exe", &[], false),
            AllowlistDecision::Allowlisted
        );
        assert_eq!(
            is_process_allowlisted_for_decoy(1234, r"C:\Temp\svchost.exe", &[], true),
            AllowlistDecision::NotAllowlisted
        );

        // Signed LOLBin must NOT be skipped when trust_signed = true
        let ps_path = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        assert_eq!(
            is_process_allowlisted_for_decoy(5555, ps_path, &[], true),
            AllowlistDecision::LolbinEnforce
        );
        assert!(!is_process_allowlisted(5555, ps_path, &[], true));

        // Explicit user allowlist overrides LOLBin enforcement
        let custom = vec![ps_path.to_string()];
        assert_eq!(
            is_process_allowlisted_for_decoy(5555, ps_path, &custom, true),
            AllowlistDecision::Allowlisted
        );
        assert!(is_process_allowlisted(5555, ps_path, &custom, true));
    }
}
