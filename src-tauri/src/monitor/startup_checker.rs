use crate::models::{EventCategory, EventLogEntry, EventSeverity, StartupEntry, StartupSource};
use crate::monitor::process_monitor::verify_authenticode_cached;
use crate::state::AppState;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use windows::core::{s, w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FreeLibrary, HMODULE,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ,
};

const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
const SC_ENUM_PROCESS_INFO: u32 = 0;
const SERVICE_WIN32: u32 = 0x0000_0030;
const SERVICE_STATE_ALL: u32 = 0x0000_0003;
const SERVICE_QUERY_CONFIG: u32 = 0x0001;
const SERVICE_BOOT_START: u32 = 0;
const SERVICE_SYSTEM_START: u32 = 1;
const SERVICE_AUTO_START: u32 = 2;

const HIGH_RISK_DIRS: &[&str] = &[
    "\\temp\\",
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
    "\\downloads\\",
];

const MEDIUM_RISK_DIRS: &[&str] = &["\\appdata\\roaming\\", "\\appdata\\local\\", "\\programdata\\"];

const SUSPICIOUS_FLAGS: &[&str] = &[
    "-encodedcommand",
    "-enc ",
    "frombase64string",
    "downloadstring",
    "iex(",
    "-windowstyle hidden",
    "certutil -urlcache",
    "bitsadmin /transfer",
    "http://",
    "https://",
];

const LOLBIN_EXES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "regsvr32.exe",
    "rundll32.exe",
];

struct RegKeyGuard(HKEY);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct ModuleGuard(HMODULE);
impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

type OpenSCManagerWFn = unsafe extern "system" fn(*const u16, *const u16, u32) -> *mut c_void;
type EnumServicesStatusExWFn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    u32,
    u32,
    *mut u8,
    u32,
    *mut u32,
    *mut u32,
    *mut u32,
    *const u16,
) -> i32;
type OpenServiceWFn = unsafe extern "system" fn(*mut c_void, *const u16, u32) -> *mut c_void;
type QueryServiceConfigWFn =
    unsafe extern "system" fn(*mut c_void, *mut u8, u32, *mut u32) -> i32;
type CloseServiceHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;

struct ScHandleGuard(*mut c_void, CloseServiceHandleFn);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                (self.1)(self.0);
            }
        }
    }
}

#[repr(C)]
struct ServiceStatusProcess {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
    dw_process_id: u32,
    dw_service_flags: u32,
}

#[repr(C)]
struct EnumServiceStatusProcessW {
    lp_service_name: *const u16,
    lp_display_name: *const u16,
    service_status_process: ServiceStatusProcess,
}

#[repr(C)]
struct QueryServiceConfigW {
    dw_service_type: u32,
    dw_start_type: u32,
    dw_error_control: u32,
    lp_binary_path_name: *const u16,
    lp_load_order_group: *const u16,
    dw_tag_id: u32,
    lp_dependencies: *const u16,
    lp_service_start_name: *const u16,
    lp_display_name: *const u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DisabledRegistryBackup {
    id: String,
    name: String,
    location: String,
    command: String,
    disabled_at: String,
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 && len < 4096 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

pub fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let var_name: String = chars[i + 1..i + 1 + rel_end].iter().collect();
                if !var_name.is_empty() {
                    if let Ok(val) = std::env::var(&var_name) {
                        out.push_str(&val);
                        i += rel_end + 2;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn find_extension_boundaries(cmd: &str, exts: &[&str]) -> Vec<usize> {
    let lower = cmd.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut ends = Vec::new();

    for ext in exts {
        let mut search_from = 0;
        while let Some(pos) = lower[search_from..].find(ext) {
            let abs_start = search_from + pos;
            let abs_end = abs_start + ext.len();
            let valid_boundary = if abs_end == bytes.len() {
                true
            } else {
                let next = bytes[abs_end];
                next == b' ' || next == b'\t' || next == b'"' || next == b','
            };
            if valid_boundary {
                ends.push(abs_end);
            }
            search_from = abs_end;
        }
    }

    ends.sort_unstable();
    ends.dedup();
    ends
}

pub fn extract_exe_path_from_command(raw_command: &str) -> String {
    let mut expanded = expand_env_vars(raw_command.trim());
    if let Some(rest) = expanded.strip_prefix("\\SystemRoot\\") {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        expanded = format!("{sys_root}\\{rest}");
    } else if let Some(rest) = expanded.strip_prefix("\\??\\") {
        expanded = rest.to_string();
    }

    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some(without_quote) = trimmed.strip_prefix('"') {
        if let Some(end_q) = without_quote.find('"') {
            return without_quote[..end_q].trim().to_string();
        }
        return without_quote.trim().to_string();
    }

    // First priority: longest-existing-.exe-prefix resolution on disk
    let exe_ends = find_extension_boundaries(trimmed, &[".exe"]);
    for &end_idx in exe_ends.iter().rev() {
        let candidate = trimmed[..end_idx].trim();
        if !candidate.is_empty() && Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }

    // Second priority: longest existing script/other executable prefix on disk
    let other_ends =
        find_extension_boundaries(trimmed, &[".com", ".bat", ".cmd", ".ps1", ".vbs", ".hta", ".scr"]);
    for &end_idx in other_ends.iter().rev() {
        let candidate = trimmed[..end_idx].trim();
        if !candidate.is_empty() && Path::new(candidate).is_file() {
            return candidate.to_string();
        }
    }

    // Fallback when binary does not exist on disk (e.g. missing entry or synthetic test command):
    // split at first .exe boundary (or first other executable extension boundary)
    if let Some(&first_exe_end) = exe_ends.first() {
        return trimmed[..first_exe_end].trim().to_string();
    }
    if let Some(&first_other_end) = other_ends.first() {
        return trimmed[..first_other_end].trim().to_string();
    }

    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}

fn deterministic_startup_id(source: StartupSource, location: &str, name: &str) -> String {
    let input = format!(
        "{source:?}|{}|{}",
        location.trim().to_lowercase(),
        name.trim().to_lowercase()
    );
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..16])
}

fn normalize_path_lower(path: &str) -> String {
    let replaced = path.trim().replace('/', "\\").to_lowercase();
    if let Some(stripped) = replaced.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        replaced
    }
}

fn is_trusted_windows_or_program_files(path_lower: &str) -> bool {
    (path_lower.starts_with("c:\\windows\\") && !path_lower.starts_with("c:\\windows\\temp\\"))
        || path_lower.starts_with("c:\\program files\\")
        || path_lower.starts_with("c:\\program files (x86)\\")
}

pub fn analyze_startup_command(
    name: &str,
    source: StartupSource,
    location: &str,
    command: &str,
    enabled: bool,
) -> StartupEntry {
    let exe_path = extract_exe_path_from_command(command);
    let exists = !exe_path.is_empty() && Path::new(&exe_path).exists();
    let is_lnk = exe_path.to_ascii_lowercase().ends_with(".lnk");
    let is_signed = if exists && !is_lnk {
        verify_authenticode_cached(&exe_path)
    } else {
        false
    };

    let exe_lower = normalize_path_lower(&exe_path);
    let cmd_lower = command.to_lowercase();
    let base_exe = Path::new(&exe_lower)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    let has_suspicious_flags = SUSPICIOUS_FLAGS.iter().any(|f| cmd_lower.contains(f))
        || cmd_lower.split_whitespace().any(|tok| tok == "-enc");
    let is_lolbin_cmd = LOLBIN_EXES.contains(&base_exe.as_str())
        || cmd_lower.contains("cmd.exe /c")
        || cmd_lower.contains("cmd /c");
    let in_high_risk_dir = HIGH_RISK_DIRS.iter().any(|d| exe_lower.contains(d));
    let in_medium_risk_dir = MEDIUM_RISK_DIRS.iter().any(|d| exe_lower.contains(d));

    let mut score: u16 = 0;
    let mut reasons: Vec<String> = Vec::new();

    if is_signed
        && is_trusted_windows_or_program_files(&exe_lower)
        && !has_suspicious_flags
        && !is_lolbin_cmd
    {
        score = 0;
    } else {
        if in_high_risk_dir {
            score += 35;
            reasons.push("Исполняемый файл расположен в каталоге высокого риска".to_string());
        } else if in_medium_risk_dir {
            score += 15;
            reasons.push("Исполняемый файл расположен в пользовательском каталоге AppData/ProgramData".to_string());
        }

        if has_suspicious_flags {
            score += 35;
            reasons.push("Подозрительные флаги или загрузка из сети в командной строке".to_string());
        }

        if is_lolbin_cmd {
            score += 25;
            reasons.push(format!("Использование скриптового интерпретатора/LOLBin ({base_exe})"));
        }

        if !exe_path.is_empty() && !exists {
            score += 15;
            reasons.push("Целевой файл автозагрузки не найден на диске".to_string());
        } else if exists && !is_signed && !is_lnk {
            score += 15;
            reasons.push("Файл не имеет действительной цифровой подписи".to_string());
        }
    }

    let risk_score = score.min(100) as u8;
    let severity = if risk_score >= 75 {
        EventSeverity::Critical
    } else if risk_score >= 50 {
        EventSeverity::High
    } else if risk_score >= 25 {
        EventSeverity::Warning
    } else {
        EventSeverity::Info
    };

    let loc_upper = location.to_uppercase();
    let can_disable = match source {
        StartupSource::RegistryRun | StartupSource::RegistryRunOnce => loc_upper.starts_with("HKCU\\"),
        StartupSource::StartupFolder => !location.to_lowercase().contains("\\programdata\\"),
        StartupSource::ScheduledTask | StartupSource::WindowsService => false,
    };

    StartupEntry {
        id: deterministic_startup_id(source, location, name),
        name: name.to_string(),
        source,
        location: location.to_string(),
        command: command.to_string(),
        exe_path,
        exists,
        is_signed,
        enabled,
        risk_score,
        severity,
        reasons,
        can_disable,
    }
}

fn collect_registry_entries(out: &mut Vec<StartupEntry>) {
    let specs: &[(HKEY, &str, StartupSource, &str)] = &[
        (
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            StartupSource::RegistryRun,
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            StartupSource::RegistryRunOnce,
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            StartupSource::RegistryRun,
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            StartupSource::RegistryRunOnce,
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            StartupSource::RegistryRun,
            "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
    ];

    for &(root, subkey, source, label) in specs {
        let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
        let mut hkey = HKEY::default();
        let open_res = unsafe { RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) };
        if open_res != ERROR_SUCCESS {
            continue;
        }
        let _guard = RegKeyGuard(hkey);

        let mut index = 0u32;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut val_type = 0u32;
            let mut data_buf = vec![0u8; 4096];
            let mut data_len = data_buf.len() as u32;

            let err = unsafe {
                RegEnumValueW(
                    hkey,
                    index,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut val_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };

            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            index += 1;
            if err != ERROR_SUCCESS {
                continue;
            }

            if val_type != REG_SZ.0 && val_type != REG_EXPAND_SZ.0 {
                continue;
            }

            let val_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16_count = (data_len as usize) / 2;
            let mut wide_vals = Vec::with_capacity(u16_count);
            for chunk in data_buf[..u16_count * 2].chunks_exact(2) {
                let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
                if ch == 0 {
                    break;
                }
                wide_vals.push(ch);
            }
            let command = String::from_utf16_lossy(&wide_vals);
            if command.trim().is_empty() {
                continue;
            }

            out.push(analyze_startup_command(
                &val_name,
                source,
                label,
                &command,
                true,
            ));
        }
    }
}

fn collect_startup_folder_entries(out: &mut Vec<StartupEntry>) {
    let mut dirs_to_check: Vec<PathBuf> = Vec::new();
    if let Some(roaming) = dirs::data_dir() {
        dirs_to_check.push(roaming.join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
    }
    if let Ok(program_data) = std::env::var("ProgramData") {
        dirs_to_check.push(
            PathBuf::from(program_data).join("Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
        );
    }

    for folder in dirs_to_check {
        let Ok(rd) = fs::read_dir(&folder) else {
            continue;
        };
        let folder_str = folder.to_string_lossy().to_string();
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let cmd = format!("\"{}\"", path.to_string_lossy());
            out.push(analyze_startup_command(
                &name,
                StartupSource::StartupFolder,
                &folder_str,
                &cmd,
                true,
            ));
        }
    }
}

fn collect_windows_services(out: &mut Vec<StartupEntry>) {
    unsafe {
        let Ok(advapi) = LoadLibraryW(w!("advapi32.dll")) else {
            return;
        };
        let _mod_guard = ModuleGuard(advapi);

        let (Some(p_open_scm), Some(p_enum_svc), Some(p_open_svc), Some(p_query_cfg), Some(p_close)) = (
            GetProcAddress(advapi, s!("OpenSCManagerW")),
            GetProcAddress(advapi, s!("EnumServicesStatusExW")),
            GetProcAddress(advapi, s!("OpenServiceW")),
            GetProcAddress(advapi, s!("QueryServiceConfigW")),
            GetProcAddress(advapi, s!("CloseServiceHandle")),
        ) else {
            return;
        };

        let open_scm: OpenSCManagerWFn = std::mem::transmute(p_open_scm);
        let enum_svc: EnumServicesStatusExWFn = std::mem::transmute(p_enum_svc);
        let open_svc: OpenServiceWFn = std::mem::transmute(p_open_svc);
        let query_cfg: QueryServiceConfigWFn = std::mem::transmute(p_query_cfg);
        let close_handle: CloseServiceHandleFn = std::mem::transmute(p_close);

        let scm = open_scm(std::ptr::null(), std::ptr::null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return;
        }
        let _scm_guard = ScHandleGuard(scm, close_handle);

        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume_handle = 0u32;

        let _ = enum_svc(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            std::ptr::null(),
        );

        let last_err = windows::Win32::Foundation::GetLastError();
        if bytes_needed == 0 || (last_err != ERROR_MORE_DATA && last_err != ERROR_SUCCESS) {
            return;
        }

        let mut buf = vec![0u8; bytes_needed as usize + 4096];
        resume_handle = 0;
        let ok = enum_svc(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            std::ptr::null(),
        );
        if ok == 0 {
            return;
        }

        let entries = std::slice::from_raw_parts(
            buf.as_ptr() as *const EnumServiceStatusProcessW,
            services_returned as usize,
        );

        let mut cfg_buf = vec![0u8; 8192];
        for svc in entries {
            let svc_name = wide_ptr_to_string(svc.lp_service_name);
            if svc_name.is_empty() {
                continue;
            }
            let svc_name_w: Vec<u16> = svc_name.encode_utf16().chain(Some(0)).collect();
            let h_svc = open_svc(scm, svc_name_w.as_ptr(), SERVICE_QUERY_CONFIG);
            if h_svc.is_null() {
                continue;
            }
            let _svc_guard = ScHandleGuard(h_svc, close_handle);

            let mut cfg_needed = 0u32;
            let q_ok = query_cfg(
                h_svc,
                cfg_buf.as_mut_ptr(),
                cfg_buf.len() as u32,
                &mut cfg_needed,
            );
            if q_ok == 0 {
                continue;
            }

            let cfg = &*(cfg_buf.as_ptr() as *const QueryServiceConfigW);
            if cfg.dw_start_type != SERVICE_BOOT_START
                && cfg.dw_start_type != SERVICE_SYSTEM_START
                && cfg.dw_start_type != SERVICE_AUTO_START
            {
                continue;
            }

            let binary_cmd = wide_ptr_to_string(cfg.lp_binary_path_name);
            if binary_cmd.trim().is_empty() {
                continue;
            }

            let display_name = wide_ptr_to_string(cfg.lp_display_name);
            let label = if display_name.is_empty() {
                svc_name.clone()
            } else {
                format!("{svc_name} ({display_name})")
            };

            out.push(analyze_startup_command(
                &label,
                StartupSource::WindowsService,
                &format!("SCM\\{svc_name}"),
                &binary_cmd,
                true,
            ));
        }
    }
}

fn decode_xml_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    // Heuristic UTF-16LE without BOM (e.g. "<\0?\0x\0m\0l\0")
    if bytes.len() >= 4 && bytes[1] == 0 && bytes[3] == 0 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }

    let utf8 = String::from_utf8_lossy(bytes);
    utf8.trim_start_matches('\u{FEFF}').to_string()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let open_pat = format!("<{}", tag.to_ascii_lowercase());
    let close_pat = format!("</{}>", tag.to_ascii_lowercase());

    let mut search_from = 0usize;
    while let Some(rel_pos) = lower[search_from..].find(&open_pat) {
        let start_tag_pos = search_from + rel_pos;
        let after_open_idx = start_tag_pos + open_pat.len();
        let after_open = &lower[after_open_idx..];
        let Some(first_ch) = after_open.chars().next() else {
            return None;
        };
        if first_ch != '>' && !first_ch.is_ascii_whitespace() {
            search_from = after_open_idx;
            continue;
        }
        let gt_rel = after_open.find('>')?;
        let content_start = after_open_idx + gt_rel + 1;
        let close_rel = lower[content_start..].find(&close_pat)?;
        let raw = &xml[content_start..content_start + close_rel];
        return Some(
            raw.trim()
                .replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'"),
        );
    }
    None
}

pub fn parse_scheduled_task_xml(bytes: &[u8]) -> Option<(String, String, bool)> {
    let xml = decode_xml_bytes(bytes);
    let exec_block = extract_xml_tag(&xml, "Exec").unwrap_or_else(|| xml.clone());
    let command = extract_xml_tag(&exec_block, "Command")?;
    if command.trim().is_empty() {
        return None;
    }
    let arguments = extract_xml_tag(&exec_block, "Arguments").unwrap_or_default();
    let enabled = extract_xml_tag(&xml, "Enabled")
        .map(|v| !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    Some((command, arguments, enabled))
}

fn walk_scheduled_tasks(dir: &Path, root: &Path, out: &mut Vec<StartupEntry>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_scheduled_tasks(&path, root, out);
        } else if path.is_file() {
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Some((cmd, args, enabled)) = parse_scheduled_task_xml(&bytes) else {
                continue;
            };

            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| entry.file_name().to_string_lossy().to_string());
            let task_name = entry.file_name().to_string_lossy().to_string();

            let full_cmd = if args.trim().is_empty() {
                cmd.clone()
            } else if cmd.contains(' ') && !cmd.starts_with('"') {
                format!("\"{cmd}\" {args}")
            } else {
                format!("{cmd} {args}")
            };

            out.push(analyze_startup_command(
                &task_name,
                StartupSource::ScheduledTask,
                &format!("Tasks\\{rel}"),
                &full_cmd,
                enabled,
            ));
        }
    }
}

fn collect_scheduled_tasks(out: &mut Vec<StartupEntry>) {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let tasks_dir = PathBuf::from(sys_root).join("System32\\Tasks");
    if tasks_dir.is_dir() {
        walk_scheduled_tasks(&tasks_dir, &tasks_dir, out);
    }
}

pub fn scan_startup_entries_raw() -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    collect_registry_entries(&mut entries);
    collect_startup_folder_entries(&mut entries);
    collect_windows_services(&mut entries);
    collect_scheduled_tasks(&mut entries);

    entries.sort_by(|a, b| {
        b.risk_score
            .cmp(&a.risk_score)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    entries
}

pub fn scan_startup_entries(state: &AppState) -> Result<Vec<StartupEntry>, String> {
    let entries = scan_startup_entries_raw();
    let threshold = state.get_settings().process_risk_threshold;
    let risky: Vec<&StartupEntry> = entries
        .iter()
        .filter(|e| e.enabled && e.risk_score >= threshold)
        .collect();

    if !risky.is_empty() {
        let _ = state
            .storage
            .increment_stat("startup_alerts_total", risky.len() as i64);
        let top_names: Vec<String> = risky.iter().take(3).map(|e| e.name.clone()).collect();
        let mut ev = EventLogEntry::new(
            EventSeverity::Warning,
            EventCategory::StartupCheck,
            "Подозрительные записи автозагрузки",
            format!(
                "Проверка автозагрузки выявила {} рискованных элементов: {}",
                risky.len(),
                top_names.join(", ")
            ),
        );
        ev.action_taken = Some("Требуется проверка пользователем".to_string());
        state.record_event(ev);
    }

    Ok(entries)
}

pub fn disable_startup_entry(state: &AppState, id: &str) -> Result<StartupEntry, String> {
    let entries = scan_startup_entries_raw();
    let mut entry = entries
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| format!("Запись автозагрузки с ID {id} не найдена"))?;

    if !entry.can_disable {
        return Err(
            "Отключение этой системной службы, задачи или HKLM-ключа запрещено для безопасности Windows"
                .to_string(),
        );
    }

    let disabled_dir = state.data_dir.join("DisabledStartup");
    fs::create_dir_all(&disabled_dir)
        .map_err(|e| format!("Не удалось создать папку DisabledStartup: {e}"))?;

    match entry.source {
        StartupSource::RegistryRun | StartupSource::RegistryRunOnce => {
            let subkey = if entry.source == StartupSource::RegistryRunOnce {
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
            } else {
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            };
            let backup_path = disabled_dir.join("disabled_registry_backup.json");
            let mut backups: Vec<DisabledRegistryBackup> = fs::read_to_string(&backup_path)
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            backups.push(DisabledRegistryBackup {
                id: entry.id.clone(),
                name: entry.name.clone(),
                location: entry.location.clone(),
                command: entry.command.clone(),
                disabled_at: Utc::now().to_rfc3339(),
            });
            if let Ok(json) = serde_json::to_string_pretty(&backups) {
                let _ = fs::write(&backup_path, json);
            }

            let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
            let val_w: Vec<u16> = entry.name.encode_utf16().chain(Some(0)).collect();
            let mut hkey = HKEY::default();
            let open_res = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey_w.as_ptr()),
                    0,
                    KEY_SET_VALUE,
                    &mut hkey,
                )
            };
            if open_res != ERROR_SUCCESS {
                return Err(format!(
                    "Не удалось открыть ключ реестра {} для изменения (код {})",
                    entry.location, open_res.0
                ));
            }
            let _guard = RegKeyGuard(hkey);
            let del_res = unsafe { RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())) };
            if del_res != ERROR_SUCCESS {
                return Err(format!(
                    "Не удалось удалить параметр автозагрузки {} (код {})",
                    entry.name, del_res.0
                ));
            }
        }
        StartupSource::StartupFolder => {
            let src_path = PathBuf::from(&entry.location).join(&entry.name);
            if !src_path.exists() {
                return Err(format!(
                    "Файл автозагрузки не найден: {}",
                    src_path.display()
                ));
            }
            let mut dst_path = disabled_dir.join(&entry.name);
            if dst_path.exists() {
                dst_path = disabled_dir.join(format!("{}_{}", Utc::now().timestamp(), entry.name));
            }
            if fs::rename(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path)
                    .map_err(|e| format!("Не удалось переместить файл автозагрузки: {e}"))?;
                fs::remove_file(&src_path)
                    .map_err(|e| format!("Не удалось удалить исходный файл автозагрузки: {e}"))?;
            }
        }
        StartupSource::ScheduledTask | StartupSource::WindowsService => {
            return Err("Отключение служб и планировщика не поддерживается".to_string());
        }
    }

    entry.enabled = false;
    entry.can_disable = false;

    let mut ev = EventLogEntry::new(
        EventSeverity::Info,
        EventCategory::StartupCheck,
        "Элемент автозагрузки отключён",
        format!(
            "Отключён элемент автозагрузки {} ({})",
            entry.name, entry.location
        ),
    );
    ev.target_path = Some(entry.exe_path.clone());
    ev.action_taken = Some("Элемент автозагрузки отключён пользователем".to_string());
    state.record_event(ev);

    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_longest_existing_exe_prefix_resolution_with_spaces() {
        let tmp = std::env::temp_dir().join(format!("hs_startup_sp_{}", Uuid::new_v4()));
        let nested = tmp.join("My Vendor").join("Service App");
        fs::create_dir_all(&nested).unwrap();

        let real_exe = nested.join("agent service.exe");
        fs::write(&real_exe, b"MZ").unwrap();

        // Also create a shorter conflicting .exe prefix to prove longest-prefix wins
        let decoy_prefix_exe = tmp.join("My.exe");
        fs::write(&decoy_prefix_exe, b"MZ").unwrap();

        let cmd = format!("{} --run-service --arg value", real_exe.to_string_lossy());
        let extracted = extract_exe_path_from_command(&cmd);
        assert_eq!(extracted, real_exe.to_string_lossy());

        // Synthetic unquoted path with spaces that doesn't exist on disk still parses cleanly
        let synthetic = extract_exe_path_from_command(
            "C:\\Program Files\\Custom Tool\\worker host.exe -silent -target foo.exe",
        );
        assert_eq!(
            synthetic,
            "C:\\Program Files\\Custom Tool\\worker host.exe"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_parse_scheduled_task_xml_utf8_and_utf16le() {
        let utf8_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Task>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions><Exec><Command>C:\Users\Public\dropper.exe</Command><Arguments>-silent</Arguments></Exec></Actions>
</Task>"#;
        let (cmd, args, enabled) =
            parse_scheduled_task_xml(utf8_xml).expect("UTF-8 XML should parse");
        assert_eq!(cmd, "C:\\Users\\Public\\dropper.exe");
        assert_eq!(args, "-silent");
        assert!(enabled);

        let raw_utf16_str = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\
<Task><Settings><Enabled>false</Enabled></Settings>\
<Actions><Exec><Command>%SystemRoot%\\System32\\cmd.exe</Command><Arguments>/c calc</Arguments></Exec></Actions></Task>";
        let mut utf16le_bytes = vec![0xFFu8, 0xFEu8];
        for unit in raw_utf16_str.encode_utf16() {
            utf16le_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let (cmd16, args16, enabled16) =
            parse_scheduled_task_xml(&utf16le_bytes).expect("UTF-16LE XML should parse");
        assert_eq!(cmd16, "%SystemRoot%\\System32\\cmd.exe");
        assert_eq!(args16, "/c calc");
        assert!(!enabled16);

        let prefix_xml = br#"<Task><Triggers><CommandLine>ignored.exe</CommandLine></Triggers><Actions><Exec><Command>C:\Real\app.exe</Command><Arguments>--ok</Arguments></Exec></Actions></Task>"#;
        let (cmd_pref, args_pref, _) =
            parse_scheduled_task_xml(prefix_xml).expect("Should skip <CommandLine> prefix");
        assert_eq!(cmd_pref, "C:\\Real\\app.exe");
        assert_eq!(args_pref, "--ok");
    }

    #[test]
    fn test_analyze_startup_command_scoring() {
        let safe = analyze_startup_command(
            "SecurityHealth",
            StartupSource::RegistryRun,
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "\"C:\\Windows\\System32\\svchost.exe\" -k netsvcs",
            true,
        );
        assert_eq!(safe.risk_score, 0);
        assert!(!safe.can_disable);

        let evil = analyze_startup_command(
            "Updater",
            StartupSource::RegistryRun,
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "C:\\Users\\Public\\powershell.exe -WindowStyle Hidden -EncodedCommand AAAA",
            true,
        );
        assert!(evil.risk_score >= 70);
        assert!(evil.can_disable);
        assert!(!evil.reasons.is_empty());
    }

    #[test]
    fn test_scan_startup_entries_runs_gracefully() {
        let dir = std::env::temp_dir().join(format!("hs_startup_scan_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = AppState::new_with_data_dir(dir.clone());

        let entries = scan_startup_entries(&state).expect("scan_startup_entries must not fail");
        assert!(
            entries
                .iter()
                .any(|e| e.source == StartupSource::WindowsService),
            "Should enumerate Windows services gracefully"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
