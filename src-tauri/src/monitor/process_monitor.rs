use crate::models::{
    is_critical_os_process_name, is_protected_os_binary_path, EventCategory, EventLogEntry,
    EventSeverity, ProcessInspection, QuarantineItem, QuarantineStatus,
};
use crate::monitor::allowlist::verify_authenticode_signature;
use crate::monitor::proc_utils::{
    query_process_image_path, read_process_command_line, snapshot_processes,
};
use crate::response::quarantine::{compute_sha256, move_to_quarantine, suspend_and_kill_process};
use crate::state::AppState;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use tauri::Emitter;
use uuid::Uuid;

const SYSTEM_MASQUERADE_NAMES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "winlogon.exe",
    "explorer.exe",
    "conhost.exe",
    "dllhost.exe",
];

const HIGH_RISK_WRITABLE_DIRS: &[&str] = &[
    "\\temp\\",
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
    "\\downloads\\",
    "\\programdata\\",
];

const OFFICE_PARENTS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"];

const SUSPICIOUS_CHILD_LOLBINS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
];

const SUSPICIOUS_CMD_FLAGS: &[&str] = &[
    "-encodedcommand",
    "-enc ",
    "frombase64string",
    "downloadstring",
    "iex(",
    "vssadmin delete",
    "wbadmin delete",
    "bcdedit /set",
    "certutil -urlcache",
    "bitsadmin /transfer",
    "-windowstyle hidden",
];

type SigCacheKey = (String, u64, u128);

fn signature_cache() -> &'static Mutex<HashMap<SigCacheKey, bool>> {
    static CACHE: OnceLock<Mutex<HashMap<SigCacheKey, bool>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn normalize_path_lower(path: &str) -> String {
    let replaced = path.trim().replace('/', "\\").to_lowercase();
    if let Some(stripped) = replaced.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        replaced
    }
}

fn extract_base_name_lower(name: &str, exe_path: &str) -> String {
    let trimmed = name.trim();
    if !trimmed.is_empty() {
        Path::new(trimmed)
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_else(|| trimmed.to_lowercase())
    } else {
        Path::new(exe_path.trim())
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default()
    }
}

pub fn verify_authenticode_cached(exe_path: &str) -> bool {
    let trimmed = exe_path.trim();
    if trimmed.is_empty() {
        return false;
    }

    let Ok(meta) = fs::metadata(trimmed) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }

    let file_size = meta.len();
    let modified_unix_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let key = (normalize_path_lower(trimmed), file_size, modified_unix_ns);

    if let Ok(cache) = signature_cache().lock() {
        if let Some(&cached) = cache.get(&key) {
            return cached;
        }
    }

    let verified = verify_authenticode_signature(trimmed);

    if let Ok(mut cache) = signature_cache().lock() {
        if cache.len() >= 4096 {
            cache.clear();
        }
        cache.insert(key, verified);
    }

    verified
}

fn is_legit_windows_system_location(path_lower: &str) -> bool {
    if path_lower.starts_with("c:\\windows\\system32\\")
        || path_lower.starts_with("c:\\windows\\syswow64\\")
        || path_lower.starts_with("c:\\windows\\winsxs\\")
    {
        return true;
    }

    path_lower
        .strip_prefix("c:\\windows\\")
        .map(|rest| !rest.is_empty() && !rest.contains('\\'))
        .unwrap_or(false)
}

fn is_trusted_windows_or_program_files(path_lower: &str) -> bool {
    (path_lower.starts_with("c:\\windows\\") && !path_lower.starts_with("c:\\windows\\temp\\"))
        || path_lower.starts_with("c:\\program files\\")
        || path_lower.starts_with("c:\\program files (x86)\\")
}

fn collapse_whitespace_lower(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_ws = false;
        }
    }
    out
}

pub fn evaluate_process_risk(
    name: &str,
    parent_name: &str,
    exe_path: &str,
    command_line: &str,
    is_signed: bool,
    is_allowlisted: bool,
) -> (u8, Vec<String>) {
    if is_allowlisted {
        return (0, Vec::new());
    }

    let base_name = extract_base_name_lower(name, exe_path);
    let parent_base = extract_base_name_lower(parent_name, "");
    let path_norm = normalize_path_lower(exe_path);
    let cmd_norm = collapse_whitespace_lower(command_line);

    let mut score: u16 = 0;
    let mut flags: Vec<String> = Vec::new();

    let has_masquerade = SYSTEM_MASQUERADE_NAMES.contains(&base_name.as_str())
        && !path_norm.is_empty()
        && !is_legit_windows_system_location(&path_norm);

    if has_masquerade {
        score += 45;
        flags.push(format!(
            "Маскировка под системный процесс {base_name} вне каталога Windows (+45)"
        ));
    }

    if !is_signed
        && !path_norm.is_empty()
        && HIGH_RISK_WRITABLE_DIRS.iter().any(|d| path_norm.contains(d))
    {
        score += 25;
        flags.push("Неподписанный процесс в каталоге высокого риска (+25)".to_string());
    }

    let has_suspicious_parent = OFFICE_PARENTS.contains(&parent_base.as_str())
        && SUSPICIOUS_CHILD_LOLBINS.contains(&base_name.as_str());

    if has_suspicious_parent {
        score += 30;
        flags.push(format!(
            "Подозрительный запуск {base_name} от родителя {parent_base} (+30)"
        ));
    }

    let has_suspicious_cmdline = SUSPICIOUS_CMD_FLAGS
        .iter()
        .any(|flag| cmd_norm.contains(flag))
        || cmd_norm.split_whitespace().any(|tok| tok == "-enc");

    if has_suspicious_cmdline {
        score += 35;
        flags.push("Обнаружены подозрительные флаги командной строки (+35)".to_string());
    }

    if !is_signed
        && !is_allowlisted
        && (path_norm.contains("\\appdata\\roaming\\") || path_norm.contains("\\appdata\\local\\"))
    {
        score += 15;
        flags.push("Неподписанный процесс из каталога AppData (+15)".to_string());
    }

    if is_signed
        && is_trusted_windows_or_program_files(&path_norm)
        && !has_masquerade
        && !has_suspicious_cmdline
        && !has_suspicious_parent
    {
        return (0, Vec::new());
    }

    ((score.min(100)) as u8, flags)
}

fn severity_for_risk(risk_score: u8) -> EventSeverity {
    if risk_score >= 75 {
        EventSeverity::Critical
    } else if risk_score >= 50 {
        EventSeverity::High
    } else if risk_score >= 25 {
        EventSeverity::Warning
    } else {
        EventSeverity::Info
    }
}

pub fn scan_running_processes(state: &AppState) -> Result<Vec<ProcessInspection>, String> {
    let snapshot = snapshot_processes()?;
    let pid_to_name: HashMap<u32, String> = snapshot
        .iter()
        .map(|entry| (entry.pid, entry.exe_name.clone()))
        .collect();

    let allowlist = state
        .allowlist
        .lock()
        .map(|a| a.clone())
        .unwrap_or_default();
    let self_pid = std::process::id();

    let mut inspections = Vec::with_capacity(snapshot.len());

    for entry in snapshot {
        if entry.pid <= 4 {
            continue;
        }

        let (exe_path, resolved_name) = query_process_image_path(entry.pid)
            .unwrap_or_else(|_| (String::new(), entry.exe_name.clone()));
        let process_name = if resolved_name.is_empty() {
            entry.exe_name.clone()
        } else {
            resolved_name
        };
        let parent_name = pid_to_name
            .get(&entry.parent_pid)
            .cloned()
            .unwrap_or_default();
        let command_line = read_process_command_line(entry.pid).unwrap_or_default();
        let is_signed = verify_authenticode_cached(&exe_path);

        let name_lower = process_name.to_lowercase();
        let path_lower = normalize_path_lower(&exe_path);

        let is_critical = entry.pid <= 4
            || entry.pid == self_pid
            || is_critical_os_process_name(&name_lower, &path_lower);

        let in_custom_allowlist = !path_lower.is_empty()
            && allowlist
                .iter()
                .any(|allowed| normalize_path_lower(allowed) == path_lower);

        let is_allowlisted = entry.pid <= 4
            || entry.pid == self_pid
            || in_custom_allowlist
            || is_critical;

        let (risk_score, flags) = evaluate_process_risk(
            &process_name,
            &parent_name,
            &exe_path,
            &command_line,
            is_signed,
            is_allowlisted,
        );
        let severity = severity_for_risk(risk_score);

        inspections.push(ProcessInspection {
            pid: entry.pid,
            parent_pid: entry.parent_pid,
            process_name,
            parent_name,
            exe_path,
            command_line,
            is_signed,
            is_critical,
            is_allowlisted,
            risk_score,
            severity,
            flags,
        });
    }

    inspections.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then_with(|| a.pid.cmp(&b.pid)));
    Ok(inspections)
}

pub fn start_process_monitor(app: tauri::AppHandle, state: Arc<AppState>) {
    let my_gen = state.process_thread_gen.fetch_add(1, Ordering::SeqCst) + 1;
    std::thread::Builder::new()
        .name("honeyshield-process-monitor".to_string())
        .spawn(move || {
            let mut seen_alerts: HashSet<(u32, String)> = HashSet::new();

            while state.process_monitor_active.load(Ordering::Relaxed)
                && state.process_thread_gen.load(Ordering::Relaxed) == my_gen
            {
                let threshold = state.get_settings().process_risk_threshold;

                if let Ok(processes) = scan_running_processes(&state) {
                    let live_pids: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
                    seen_alerts.retain(|(pid, _)| live_pids.contains(pid));
                    if seen_alerts.len() > 4096 {
                        seen_alerts.clear();
                    }

                    for proc in processes {
                        if proc.is_allowlisted || proc.risk_score < threshold {
                            continue;
                        }

                        let dedup_key = (proc.pid, normalize_path_lower(&proc.exe_path));
                        if !seen_alerts.insert(dedup_key) {
                            continue;
                        }

                        let reasons_text = if proc.flags.is_empty() {
                            format!("Оценка риска {}", proc.risk_score)
                        } else {
                            proc.flags.join("; ")
                        };

                        let mut entry = EventLogEntry::new(
                            proc.severity,
                            EventCategory::ProcessMonitor,
                            "Обнаружен подозрительный процесс",
                            format!(
                                "{} (PID {}, риск {}/100): {}",
                                proc.process_name, proc.pid, proc.risk_score, reasons_text
                            ),
                        );
                        entry.process_name = Some(proc.process_name.clone());
                        entry.pid = Some(proc.pid);
                        if !proc.exe_path.is_empty() {
                            entry.target_path = Some(proc.exe_path.clone());
                        }
                        entry.action_taken = Some("Уведомление монитора процессов".to_string());

                        state.record_event(entry.clone());
                        let _ = state.storage.increment_stat("process_alerts_total", 1);

                        let _ = app.emit("event-log-added", &entry);
                        let _ = app.emit("stats-updated", state.get_statistics());
                    }
                }

                for _ in 0..12 {
                    if !state.process_monitor_active.load(Ordering::Relaxed)
                        || state.process_thread_gen.load(Ordering::Relaxed) != my_gen
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        })
        .ok();
}

pub fn terminate_and_quarantine_process(
    state: &AppState,
    pid: u32,
) -> Result<QuarantineItem, String> {
    if pid <= 4 {
        return Err("Запрещено завершать системное ядро (PID <= 4)".to_string());
    }
    if pid == std::process::id() {
        return Err("Запрещено завершать собственный процесс HoneyShield".to_string());
    }

    let (exe_path, proc_name) = query_process_image_path(pid)?;
    let name_lower = proc_name.to_lowercase();
    let path_lower = normalize_path_lower(&exe_path);

    if is_critical_os_process_name(&name_lower, &path_lower) {
        return Err(format!(
            "Процесс {proc_name} защищён политикой критических процессов ОС"
        ));
    }

    let allowlist = state
        .allowlist
        .lock()
        .map(|a| a.clone())
        .unwrap_or_default();
    if allowlist
        .iter()
        .any(|allowed| normalize_path_lower(allowed) == path_lower)
    {
        return Err(format!(
            "Процесс {proc_name} находится в списке исключений (allowlist)"
        ));
    }

    suspend_and_kill_process(pid)?;

    let is_protected_os_file =
        is_protected_os_binary_path(&path_lower) || path_lower.contains("\\windows\\");

    let item = if is_protected_os_file {
        let sha256 = compute_sha256(Path::new(&exe_path)).unwrap_or_default();
        QuarantineItem {
            id: Uuid::new_v4().to_string(),
            original_path: exe_path.clone(),
            quarantine_path: String::new(),
            process_name: proc_name.clone(),
            pid,
            sha256,
            decoy_hit: "ProcessMonitor (системный бинарник сохранён)".to_string(),
            wfp_blocked: false,
            wfp_filter_ids: Vec::new(),
            timestamp: Utc::now().to_rfc3339(),
            status: QuarantineStatus::Quarantined,
        }
    } else {
        match move_to_quarantine(
            &state.data_dir,
            &exe_path,
            &proc_name,
            pid,
            "ProcessMonitor Threat Termination",
            false,
            Vec::new(),
        ) {
            Ok(q) => {
                let _ = state.storage.increment_stat("quarantined_total", 1);
                q
            }
            Err(_) => {
                let sha256 = compute_sha256(Path::new(&exe_path)).unwrap_or_default();
                QuarantineItem {
                    id: Uuid::new_v4().to_string(),
                    original_path: exe_path.clone(),
                    quarantine_path: String::new(),
                    process_name: proc_name.clone(),
                    pid,
                    sha256,
                    decoy_hit: "ProcessMonitor (процесс завершён)".to_string(),
                    wfp_blocked: false,
                    wfp_filter_ids: Vec::new(),
                    timestamp: Utc::now().to_rfc3339(),
                    status: QuarantineStatus::Quarantined,
                }
            }
        }
    };

    if let Ok(mut q) = state.quarantine.lock() {
        q.insert(0, item.clone());
    }
    state.save_quarantine();
    let _ = state.storage.increment_stat("processes_blocked_total", 1);

    let action_desc = if is_protected_os_file {
        "Процесс завершён (системный файл в C:\\Windows не удалялся)"
    } else if item.quarantine_path.is_empty() {
        "Процесс завершён"
    } else {
        "Процесс завершён и помещён в карантин"
    };

    let mut ev = EventLogEntry::new(
        EventSeverity::High,
        EventCategory::ProcessMonitor,
        "Принудительное завершение подозрительного процесса",
        format!("{action_desc}: {proc_name} (PID {pid}, {exe_path})"),
    );
    ev.process_name = Some(proc_name);
    ev.pid = Some(pid);
    ev.target_path = Some(exe_path);
    ev.action_taken = Some(action_desc.to_string());
    state.record_event(ev);

    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_process_risk_rules() {
        // Signed Windows binary in System32 -> 0
        let (score, flags) = evaluate_process_risk(
            "svchost.exe",
            "services.exe",
            "C:\\Windows\\System32\\svchost.exe",
            "C:\\Windows\\system32\\svchost.exe -k netsvcs",
            true,
            false,
        );
        assert_eq!(score, 0);
        assert!(flags.is_empty());

        // Masquerading svchost.exe in Temp (+45) + unsigned high-risk dir (+25) + AppData\Local (+15)
        let (score_masq, flags_masq) = evaluate_process_risk(
            "svchost.exe",
            "explorer.exe",
            "C:\\Users\\Alice\\AppData\\Local\\Temp\\svchost.exe",
            "svchost.exe",
            false,
            false,
        );
        assert_eq!(score_masq, 85);
        assert!(flags_masq.iter().any(|f| f.contains("Маскировка")));

        // Masquerading svchost.exe in C:\Windows\Temp\ must also be caught (+45 + 25 = 70)
        let (score_win_temp, _) = evaluate_process_risk(
            "svchost.exe",
            "cmd.exe",
            "C:\\Windows\\Temp\\svchost.exe",
            "svchost.exe",
            false,
            false,
        );
        assert_eq!(score_win_temp, 70);

        // Office parent spawning PowerShell (+30) with EncodedCommand (+35)
        let (score_office, _) = evaluate_process_risk(
            "powershell.exe",
            "WINWORD.EXE",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "powershell.exe -NoP -WindowStyle Hidden -EncodedCommand SQBFAFgA",
            true,
            false,
        );
        assert_eq!(score_office, 65);

        // Allowlisted process -> 0 regardless of path/flags
        let (score_allow, flags_allow) = evaluate_process_risk(
            "svchost.exe",
            "winword.exe",
            "C:\\Users\\Public\\svchost.exe",
            "svchost.exe -EncodedCommand ABC",
            false,
            true,
        );
        assert_eq!(score_allow, 0);
        assert!(flags_allow.is_empty());

        // Cap at 100
        let (score_cap, _) = evaluate_process_risk(
            "powershell.exe",
            "excel.exe",
            "C:\\Users\\Alice\\AppData\\Local\\Temp\\powershell.exe",
            "powershell.exe -enc AAAA -WindowStyle Hidden FromBase64String",
            false,
            false,
        );
        assert!(score_cap <= 100);
        assert!(score_cap >= 80);
    }

    #[test]
    fn test_scan_running_processes_live() {
        let dir = std::env::temp_dir().join(format!("hs_pm_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = AppState::new_with_data_dir(dir.clone());

        let procs = scan_running_processes(&state).expect("scan_running_processes should succeed");
        assert!(!procs.is_empty());
        let self_pid = std::process::id();
        let self_proc = procs
            .iter()
            .find(|p| p.pid == self_pid)
            .expect("self process must be listed");
        assert!(self_proc.is_allowlisted);
        assert_eq!(self_proc.risk_score, 0);

        // Refuses terminating system / self PID
        assert!(terminate_and_quarantine_process(&state, 4).is_err());
        assert!(terminate_and_quarantine_process(&state, self_pid).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
