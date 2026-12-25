use std::ffi::c_void;
use std::path::Path;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

#[derive(Debug, Clone)]
pub struct ProcessSnapshotEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0.0 != std::ptr::null_mut() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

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

pub fn snapshot_processes() -> Result<Vec<ProcessSnapshotEntry>, String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| format!("CreateToolhelp32Snapshot failed: {e}"))?;
        let _guard = HandleGuard(snap);

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut out = Vec::with_capacity(256);
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let name_end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..name_end]);
                out.push(ProcessSnapshotEntry {
                    pid: entry.th32ProcessID,
                    parent_pid: entry.th32ParentProcessID,
                    exe_name,
                });

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        Ok(out)
    }
}

pub fn query_process_image_path(pid: u32) -> Result<(String, String), String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;
        let _guard = HandleGuard(handle);

        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_err()
        {
            return Err(format!("Не удалось получить путь к процессу PID={pid}"));
        }

        let exe_path = String::from_utf16_lossy(&buf[..size as usize]);
        let proc_name = Path::new(&exe_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("pid_{pid}.exe"));

        Ok((exe_path, proc_name))
    }
}

pub fn read_process_command_line(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).ok()?;
        let _guard = HandleGuard(handle);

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
        Some(
            String::from_utf16_lossy(&wide_buf[..actual_chars])
                .trim_end_matches('\0')
                .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proc_utils_self_inspection() {
        let self_pid = std::process::id();
        let snap = snapshot_processes().expect("snapshot_processes should succeed");
        assert!(
            snap.iter().any(|p| p.pid == self_pid),
            "Current process PID must appear in snapshot"
        );

        let (exe_path, proc_name) =
            query_process_image_path(self_pid).expect("query_process_image_path should succeed");
        assert!(!exe_path.is_empty());
        assert!(!proc_name.is_empty());

        let cmd = read_process_command_line(self_pid).unwrap_or_default();
        assert!(!cmd.is_empty(), "Current process command line should be readable");
    }
}
