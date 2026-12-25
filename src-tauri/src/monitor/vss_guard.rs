use crate::models::{is_critical_os_process_name, EventCategory, EventLogEntry, EventSeverity};
use crate::monitor::allowlist::is_process_allowlisted;
use crate::monitor::proc_utils::{
    query_process_image_path, read_process_command_line, snapshot_processes,
};
use crate::response::quarantine::suspend_and_kill_process;
use crate::state::AppState;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter;

pub type VssBlockedCallback = Arc<dyn Fn(u32, String, String) + Send + Sync>;

const WATCHED_TOOLS: &[&str] = &["vssadmin.exe", "wbadmin.exe", "wmic.exe", "bcdedit.exe"];
const DESTRUCTIVE_FLAGS: &[&str] = &["delete", "resize", "catalog"];

pub fn is_destructive_vss_command(cmd_line: &str) -> bool {
    let lower = cmd_line.to_lowercase();
    if lower.contains("wmic") {
        return lower.contains("shadowcopy") && lower.contains("delete");
    }
    if lower.contains("bcdedit") {
        return lower.contains("recoveryenabled") && lower.contains("no");
    }
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|token| DESTRUCTIVE_FLAGS.contains(&token))
}

pub fn record_vss_block_event(
    state: &AppState,
    pid: u32,
    process_name: &str,
    exe_path: &str,
) -> EventLogEntry {
    let mut entry = EventLogEntry::new(
        EventSeverity::Critical,
        EventCategory::VssGuard,
        "Блокировка саботажа теневых копий (VSS)",
        format!(
            "VSS GUARD: заблокирована попытка удаления теневых копий ({process_name}, PID {pid}, {exe_path})"
        ),
    );
    entry.process_name = Some(process_name.to_string());
    entry.pid = Some(pid);
    if !exe_path.is_empty() {
        entry.target_path = Some(exe_path.to_string());
    }
    entry.action_taken = Some("Завершены процесс VSS и родительский процесс".to_string());

    state.record_event(entry.clone());
    let _ = state.storage.increment_stat("vss_blocked_total", 1);
    entry
}

fn scan_vss_once<F>(seen_pids: &mut HashSet<u32>, custom_allowlist: &[String], trust_signed: bool, mut on_block: F)
where
    F: FnMut(u32, String, String),
{
    let Ok(procs) = snapshot_processes() else {
        return;
    };

    for entry in procs {
        let pid = entry.pid;
        if pid <= 4 || seen_pids.contains(&pid) {
            continue;
        }

        let exe_name_lower = entry.exe_name.to_ascii_lowercase();
        if !WATCHED_TOOLS.contains(&exe_name_lower.as_str()) {
            continue;
        }

        seen_pids.insert(pid);
        let is_destructive = read_process_command_line(pid)
            .map(|cmd| is_destructive_vss_command(&cmd))
            .unwrap_or(false);

        if !is_destructive {
            continue;
        }

        let parent_pid = entry.parent_pid;
        let (parent_path, parent_name) = query_process_image_path(parent_pid)
            .unwrap_or_else(|_| (String::new(), format!("pid_{parent_pid}")));

        if !is_process_allowlisted(parent_pid, &parent_path, custom_allowlist, trust_signed) {
            let _ = suspend_and_kill_process(pid);
            let parent_name_lower = parent_name.to_ascii_lowercase();
            let parent_path_lower = parent_path.to_ascii_lowercase();
            if parent_pid > 4
                && parent_pid != std::process::id()
                && !is_critical_os_process_name(&parent_name_lower, &parent_path_lower)
            {
                let _ = suspend_and_kill_process(parent_pid);
            }
            on_block(parent_pid, parent_name, parent_path);
        }
    }

    if seen_pids.len() > 512 {
        seen_pids.clear();
    }
}

pub fn start_vss_guard(running: Arc<AtomicBool>, on_blocked: VssBlockedCallback) {
    std::thread::Builder::new()
        .name("honeyshield-vss-guard".to_string())
        .spawn(move || {
            let mut seen_pids: HashSet<u32> = HashSet::new();

            while running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                scan_vss_once(&mut seen_pids, &[], true, |pid, name, path| {
                    on_blocked(pid, name, path);
                });
            }
        })
        .ok();
}

pub fn start_vss_guard_with_state_and_flag(
    running: Arc<AtomicBool>,
    state: Arc<AppState>,
    on_blocked: VssBlockedCallback,
) {
    std::thread::Builder::new()
        .name("honeyshield-vss-guard".to_string())
        .spawn(move || {
            let mut seen_pids: HashSet<u32> = HashSet::new();

            while running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                let allowlist = state.allowlist.lock().map(|a| a.clone()).unwrap_or_default();
                let trust_signed = state.trust_signed.load(Ordering::Relaxed);

                scan_vss_once(&mut seen_pids, &allowlist, trust_signed, |pid, name, path| {
                    on_blocked(pid, name, path);
                });
            }
        })
        .ok();
}

pub fn start_vss_guard_with_state(app: Option<tauri::AppHandle>, state: Arc<AppState>) {
    std::thread::Builder::new()
        .name("honeyshield-vss-guard".to_string())
        .spawn(move || {
            let mut seen_pids: HashSet<u32> = HashSet::new();

            while state.vss_guard_active.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                let allowlist = state.allowlist.lock().map(|a| a.clone()).unwrap_or_default();
                let trust_signed = state.trust_signed.load(Ordering::Relaxed);

                scan_vss_once(&mut seen_pids, &allowlist, trust_signed, |pid, name, path| {
                    let entry = record_vss_block_event(&state, pid, &name, &path);
                    if let Some(ref app_handle) = app {
                        let _ = app_handle.emit("event-log-added", &entry);
                        let _ = app_handle.emit("stats-updated", state.get_statistics());
                    }
                });
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::{is_destructive_vss_command, record_vss_block_event};
    use crate::models::{EventCategory, EventFilter, EventSeverity};
    use crate::state::AppState;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn classifies_destructive_and_safe_vss_commands() {
        assert!(is_destructive_vss_command(
            "vssadmin.exe delete shadows /all /quiet"
        ));
        assert!(is_destructive_vss_command(
            "vssadmin Resize ShadowStorage /for=C: /on=C: /maxsize=401MB"
        ));
        assert!(is_destructive_vss_command("wbadmin delete catalog -quiet"));
        assert!(!is_destructive_vss_command("vssadmin.exe list shadows"));
        assert!(!is_destructive_vss_command("vssadmin list writers"));
        assert!(!is_destructive_vss_command("wbadmin get versions"));
    }

    #[test]
    fn records_structured_vss_event_and_increments_stat() {
        let dir = std::env::temp_dir().join(format!("hs_vss_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = AppState::new_with_data_dir(dir.clone());

        let ev = record_vss_block_event(
            &state,
            4242,
            "ransom_sim.exe",
            "C:\\Users\\Public\\ransom_sim.exe",
        );
        assert_eq!(ev.category, EventCategory::VssGuard);
        assert_eq!(ev.severity, EventSeverity::Critical);
        assert_eq!(ev.pid, Some(4242));

        let stats = state.get_statistics();
        assert_eq!(stats.vss_blocked_total, 1);

        let events = state
            .list_events(Some(EventFilter {
                category: Some(EventCategory::VssGuard),
                ..Default::default()
            }))
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].severity, EventSeverity::Critical);

        let _ = fs::remove_dir_all(&dir);
    }
}
