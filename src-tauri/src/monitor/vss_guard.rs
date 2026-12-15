use crate::monitor::allowlist::is_process_allowlisted;
use crate::response::quarantine::{inspect_process_path, suspend_and_kill_process};
use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

pub type VssBlockedCallback = Arc<dyn Fn(u32, String, String) + Send + Sync>;

const WATCHED_TOOLS: &[&str] = &["vssadmin.exe", "wbadmin.exe"];
const DESTRUCTIVE_FLAGS: &[&str] = &["delete", "resize", "catalog"];

#[repr(C)]
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[repr(C)]
#[derive(Default)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: usize,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn ReadProcessMemory(
        h_process: HANDLE,
        lp_base_address: *const c_void,
        lp_buffer: *mut c_void,
        n_size: usize,
        lp_number_of_bytes_read: *mut usize,
    ) -> i32;
}

pub fn is_destructive_vss_command(cmd_line: &str) -> bool {
    let lower = cmd_line.to_lowercase();
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| DESTRUCTIVE_FLAGS.contains(&token))
}

fn read_process_command_line(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok()?;
        let result = (|| {
            let mut pbi = ProcessBasicInformation::default();
            let mut ret_len = 0u32;
            let status = NtQueryInformationProcess(
                handle,
                0, // ProcessBasicInformation
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );
            if status < 0 || pbi.peb_base_address == 0 {
                return None;
            }

            #[cfg(target_pointer_width = "64")]
            const PEB_PROCESS_PARAMS_OFFSET: usize = 0x20;
            #[cfg(target_pointer_width = "32")]
            const PEB_PROCESS_PARAMS_OFFSET: usize = 0x10;

            let mut process_params_addr: usize = 0;
            let mut bytes_read: usize = 0;
            if ReadProcessMemory(
                handle,
                (pbi.peb_base_address + PEB_PROCESS_PARAMS_OFFSET) as *const c_void,
                &mut process_params_addr as *mut _ as *mut c_void,
                std::mem::size_of::<usize>(),
                &mut bytes_read,
            ) == 0
                || process_params_addr == 0
            {
                return None;
            }

            #[cfg(target_pointer_width = "64")]
            const PARAMS_COMMAND_LINE_OFFSET: usize = 0x70;
            #[cfg(target_pointer_width = "32")]
            const PARAMS_COMMAND_LINE_OFFSET: usize = 0x40;

            let mut cmd_unicode = UnicodeString::default();
            if ReadProcessMemory(
                handle,
                (process_params_addr + PARAMS_COMMAND_LINE_OFFSET) as *const c_void,
                &mut cmd_unicode as *mut _ as *mut c_void,
                std::mem::size_of::<UnicodeString>(),
                &mut bytes_read,
            ) == 0
                || cmd_unicode.length == 0
                || cmd_unicode.buffer == 0
            {
                return None;
            }

            let byte_len = (cmd_unicode.length as usize).min(32768);
            let char_len = byte_len / 2;
            let mut wide_buf = vec![0u16; char_len];
            if ReadProcessMemory(
                handle,
                cmd_unicode.buffer as *const c_void,
                wide_buf.as_mut_ptr() as *mut c_void,
                char_len * 2,
                &mut bytes_read,
            ) == 0
            {
                return None;
            }

            let actual_chars = bytes_read / 2;
            Some(String::from_utf16_lossy(&wide_buf[..actual_chars]))
        })();
        let _ = CloseHandle(handle);
        result
    }
}

pub fn start_vss_guard(running: Arc<AtomicBool>, on_blocked: VssBlockedCallback) {
    std::thread::Builder::new()
        .name("honeyshield-vss-guard".to_string())
        .spawn(move || {
            let mut seen_pids: HashSet<u32> = HashSet::new();

            while running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                unsafe {
                    let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                        continue;
                    };
                    let mut entry = PROCESSENTRY32W {
                        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                        ..Default::default()
                    };

                    if Process32FirstW(snap, &mut entry).is_ok() {
                        loop {
                            let pid = entry.th32ProcessID;
                            if pid > 4 && !seen_pids.contains(&pid) {
                                let name_end = entry
                                    .szExeFile
                                    .iter()
                                    .position(|&c| c == 0)
                                    .unwrap_or(entry.szExeFile.len());
                                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..name_end])
                                    .to_lowercase();

                                if WATCHED_TOOLS.contains(&exe_name.as_str()) {
                                    seen_pids.insert(pid);
                                    let is_destructive = read_process_command_line(pid)
                                        .map(|cmd| is_destructive_vss_command(&cmd))
                                        .unwrap_or(false);
                                    if is_destructive {
                                        let parent_pid = entry.th32ParentProcessID;
                                        if let Ok((parent_path, parent_name)) = inspect_process_path(parent_pid) {
                                            if !is_process_allowlisted(parent_pid, &parent_path, &[], true) {
                                                let _ = suspend_and_kill_process(pid);
                                                let _ = suspend_and_kill_process(parent_pid);
                                                on_blocked(parent_pid, parent_name, parent_path);
                                            }
                                        }
                                    }
                                }
                            }
                            if Process32NextW(snap, &mut entry).is_err() {
                                break;
                            }
                        }
                    }
                    let _ = CloseHandle(snap);
                }

                if seen_pids.len() > 512 {
                    seen_pids.clear();
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::is_destructive_vss_command;

    #[test]
    fn classifies_destructive_and_safe_vss_commands() {
        assert!(is_destructive_vss_command("vssadmin.exe delete shadows /all /quiet"));
        assert!(is_destructive_vss_command("vssadmin Resize ShadowStorage /for=C: /on=C: /maxsize=401MB"));
        assert!(is_destructive_vss_command("wbadmin delete catalog -quiet"));
        assert!(!is_destructive_vss_command("vssadmin.exe list shadows"));
        assert!(!is_destructive_vss_command("vssadmin list writers"));
        assert!(!is_destructive_vss_command("wbadmin get versions"));
    }
}
