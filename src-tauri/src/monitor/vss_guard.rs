use crate::monitor::allowlist::is_process_allowlisted;
use crate::response::quarantine::{inspect_process_path, suspend_and_kill_process};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

pub type VssBlockedCallback = Arc<dyn Fn(u32, String, String) + Send + Sync>;

const WATCHED_TOOLS: &[&str] = &["vssadmin.exe", "wbadmin.exe"];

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
