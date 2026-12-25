use crate::decoy::{file_decoys, system_decoys};
use crate::models::{
    is_protected_os_binary_path, DecoyStatus, EventCategory, EventLogEntry, EventSeverity,
    QuarantineItem, QuarantineStatus, ThreatAlertEvent, WfpBlockEntry,
};
use crate::monitor::allowlist::{is_process_allowlisted_for_decoy, AllowlistDecision};
use crate::response::quarantine::{
    compute_sha256, inspect_process_path, move_to_quarantine, suspend_and_kill_process,
};
use crate::response::wfp_blocker;
use crate::state::AppState;
use chrono::Utc;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Emitter, Manager};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapSource {
    EtwFile,
    FileWatcher,
    NamedPipe,
    RegistryTrap,
    Simulation,
}

impl TrapSource {
    pub fn label(self) -> &'static str {
        match self {
            TrapSource::EtwFile => "ETW Kernel-File",
            TrapSource::FileWatcher => "FS Watcher",
            TrapSource::NamedPipe => "Named Pipe Trap",
            TrapSource::RegistryTrap => "Registry Trap",
            TrapSource::Simulation => "Simulation",
        }
    }
}

struct PidHandlingGuard {
    set: Arc<Mutex<HashSet<u32>>>,
    pid: u32,
    cooldown: bool,
}

impl Drop for PidHandlingGuard {
    fn drop(&mut self) {
        if self.cooldown {
            std::thread::sleep(Duration::from_millis(150));
        }
        if let Ok(mut guard) = self.set.lock() {
            guard.remove(&self.pid);
        }
    }
}

fn normalize_cmp(path: &str) -> String {
    let s = path.trim().replace('/', "\\").to_lowercase();
    s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string()
}

fn mark_decoy_triggered_and_check_enabled(state: &AppState, decoy_target: &str) -> bool {
    let target_norm = normalize_cmp(decoy_target);
    let mut should_process = true;
    let mut matched_any = false;
    let now = Utc::now().to_rfc3339();

    if let Ok(mut decoys) = state.decoys.lock() {
        for d in decoys.iter_mut() {
            let d_norm = normalize_cmp(&d.path);
            if d_norm == target_norm
                || (!d_norm.is_empty() && target_norm.starts_with(&format!("{d_norm}\\")))
            {
                matched_any = true;
                if !d.enabled {
                    should_process = false;
                    break;
                }
                d.status = DecoyStatus::Triggered;
                d.trigger_count += 1;
                d.last_triggered_at = Some(now.clone());
            }
        }
    }

    if matched_any && should_process {
        state.sync_decoy_paths();
    }

    should_process
}

fn is_matching_decoy_enabled(state: &AppState, decoy_target: &str) -> bool {
    let target_norm = normalize_cmp(decoy_target);
    if let Ok(decoys) = state.decoys.lock() {
        for d in decoys.iter() {
            let d_norm = normalize_cmp(&d.path);
            if d_norm == target_norm
                || (!d_norm.is_empty() && target_norm.starts_with(&format!("{d_norm}\\")))
            {
                return d.enabled;
            }
        }
    }
    true
}

fn emit_ui_updates(
    app: Option<&tauri::AppHandle>,
    state: &AppState,
    alert: &ThreatAlertEvent,
    event: &EventLogEntry,
    focus_window: bool,
) {
    if let Some(app_handle) = app {
        if focus_window {
            if let Some(w) = app_handle.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }
        let _ = app_handle.emit("threat-detected", alert.clone());
        let _ = app_handle.emit("stats-updated", state.get_statistics());
        let _ = app_handle.emit("event-log-added", event.clone());
    }
}

pub fn execute_decoy_auto_response(
    app: Option<&tauri::AppHandle>,
    state: &Arc<AppState>,
    pid: Option<u32>,
    decoy_target: String,
    source: TrapSource,
) -> Option<ThreatAlertEvent> {
    let started = Instant::now();

    match pid {
        None => {
            if !mark_decoy_triggered_and_check_enabled(state, &decoy_target) {
                return None;
            }

            // Auto-redeploy tampered decoy without self-triggering watchers
            match source {
                TrapSource::FileWatcher | TrapSource::EtwFile => {
                    state.suppress_decoy_path(&decoy_target, 3000);
                    let _ = file_decoys::restore_file_decoy(&state.data_dir, Path::new(&decoy_target));
                }
                TrapSource::RegistryTrap => {
                    state.suppress_decoy_path("HKCU\\Software\\HoneyShield\\Traps", 2500);
                    state.suppress_decoy_path(&decoy_target, 2500);
                    let _ = system_decoys::restore_registry_trap_by_path(&decoy_target);
                }
                _ => {}
            }

            let _ = state.storage.increment_stat("decoy_triggers_total", 1);
            let reaction_ms = started.elapsed().as_millis().max(1) as u64;
            let action = "Оповещение пользователя и автовосстановление приманки".to_string();

            let mut ev = EventLogEntry::new(
                EventSeverity::Critical,
                EventCategory::DecoyTrigger,
                format!("Срабатывание приманки ({})", source.label()),
                format!(
                    "Обнаружено вмешательство в приманку {} [{}]. Выполнено автовосстановление.",
                    decoy_target,
                    source.label()
                ),
            );
            ev.target_path = Some(decoy_target.clone());
            ev.action_taken = Some(action);
            state.record_event(ev.clone());

            let item = QuarantineItem {
                id: Uuid::new_v4().to_string(),
                original_path: decoy_target.clone(),
                quarantine_path: String::new(),
                process_name: source.label().to_string(),
                pid: 0,
                sha256: String::new(),
                decoy_hit: decoy_target,
                wfp_blocked: false,
                wfp_filter_ids: Vec::new(),
                timestamp: Utc::now().to_rfc3339(),
                status: QuarantineStatus::Quarantined,
            };

            let alert = ThreatAlertEvent {
                quarantine_item: item,
                reaction_ms,
            };
            emit_ui_updates(app, state, &alert, &ev, true);
            Some(alert)
        }
        Some(target_pid) => {
            if target_pid <= 4 || target_pid == std::process::id() {
                return None;
            }

            {
                let Ok(mut set) = state.active_pids_handling.lock() else {
                    return None;
                };
                if !set.insert(target_pid) {
                    return None;
                }
            }
            let mut guard = PidHandlingGuard {
                set: Arc::clone(&state.active_pids_handling),
                pid: target_pid,
                cooldown: false,
            };

            let Ok((exe_path, proc_name)) = inspect_process_path(target_pid) else {
                if !mark_decoy_triggered_and_check_enabled(state, &decoy_target) {
                    return None;
                }
                let _ = state.storage.increment_stat("decoy_triggers_total", 1);
                let mut ev = EventLogEntry::new(
                    EventSeverity::Critical,
                    EventCategory::DecoyTrigger,
                    format!("Срабатывание приманки ({})", source.label()),
                    format!(
                        "Процесс PID {target_pid} обратился к приманке {decoy_target} [{}] и завершился до завершения инспекции.",
                        source.label()
                    ),
                );
                ev.process_name = Some("exited_process".to_string());
                ev.pid = Some(target_pid);
                ev.target_path = Some(decoy_target);
                ev.action_taken = Some("Процесс уже завершился; событие зафиксировано".to_string());
                state.record_event(ev.clone());
                if let Some(app_handle) = app {
                    let _ = app_handle.emit("stats-updated", state.get_statistics());
                    let _ = app_handle.emit("event-log-added", ev);
                }
                return None;
            };

            let custom_allowlist = state.list_allowlist();
            let trust_signed = state.trust_signed.load(Ordering::Relaxed);
            let decision = is_process_allowlisted_for_decoy(
                target_pid,
                &exe_path,
                &custom_allowlist,
                trust_signed,
            );
            if decision.is_allowed() {
                return None;
            }

            if !is_matching_decoy_enabled(state, &decoy_target) {
                return None;
            }

            guard.cooldown = true;
            let settings = state.get_settings();
            let exe_lower = exe_path.to_lowercase();
            let protected_os_bin = is_protected_os_binary_path(&exe_lower);

            let mut killed = false;
            if settings.auto_response_enabled {
                if let Err(e) = suspend_and_kill_process(target_pid) {
                    state.push_log(
                        "warn",
                        &format!("Не удалось завершить процесс {proc_name} (PID={target_pid}): {e}"),
                    );
                } else {
                    killed = true;
                    let _ = state.storage.increment_stat("processes_blocked_total", 1);
                }
            }

            let (wfp_blocked, filter_ids) =
                if settings.auto_response_enabled && settings.wfp_auto_block {
                    match wfp_blocker::block_app_network(&exe_path) {
                        Ok(ids) => {
                            if let Ok(mut blocks) = state.wfp_blocks.lock() {
                                blocks.insert(
                                    0,
                                    WfpBlockEntry {
                                        id: Uuid::new_v4().to_string(),
                                        exe_path: exe_path.clone(),
                                        filter_ids: ids.clone(),
                                        created_at: Utc::now().to_rfc3339(),
                                        reason: format!("Обращение к приманке: {decoy_target}"),
                                    },
                                );
                            }
                            state.save_wfp_blocks();
                            let _ = state.storage.increment_stat("wfp_blocks_total", 1);
                            (true, ids)
                        }
                        Err(e) => {
                            state.push_log(
                                "warn",
                                &format!("WFP блок не применён ({exe_path}): {e}"),
                            );
                            (false, Vec::new())
                        }
                    }
                } else {
                    (false, Vec::new())
                };

            let mut quarantined_real = false;
            let q_item = if settings.auto_response_enabled
                && state.auto_quarantine.load(Ordering::Relaxed)
                && !protected_os_bin
                && Path::new(&exe_path).exists()
            {
                match move_to_quarantine(
                    &state.data_dir,
                    &exe_path,
                    &proc_name,
                    target_pid,
                    &decoy_target,
                    wfp_blocked,
                    filter_ids.clone(),
                ) {
                    Ok(item) => {
                        quarantined_real = true;
                        let _ = state.storage.increment_stat("quarantined_total", 1);
                        item
                    }
                    Err(e) => {
                        state.push_log(
                            "warn",
                            &format!("Не удалось переместить {exe_path} в карантин: {e}"),
                        );
                        QuarantineItem {
                            id: Uuid::new_v4().to_string(),
                            original_path: exe_path.clone(),
                            quarantine_path: String::new(),
                            process_name: proc_name.clone(),
                            pid: target_pid,
                            sha256: compute_sha256(Path::new(&exe_path)).unwrap_or_default(),
                            decoy_hit: decoy_target.clone(),
                            wfp_blocked,
                            wfp_filter_ids: filter_ids,
                            timestamp: Utc::now().to_rfc3339(),
                            status: QuarantineStatus::Quarantined,
                        }
                    }
                }
            } else {
                QuarantineItem {
                    id: Uuid::new_v4().to_string(),
                    original_path: exe_path.clone(),
                    quarantine_path: String::new(),
                    process_name: proc_name.clone(),
                    pid: target_pid,
                    sha256: compute_sha256(Path::new(&exe_path)).unwrap_or_default(),
                    decoy_hit: decoy_target.clone(),
                    wfp_blocked,
                    wfp_filter_ids: filter_ids,
                    timestamp: Utc::now().to_rfc3339(),
                    status: QuarantineStatus::Quarantined,
                }
            };

            if settings.auto_response_enabled {
                if let Ok(mut q) = state.quarantine.lock() {
                    q.insert(0, q_item.clone());
                }
                state.save_quarantine();
            }

            let _ = mark_decoy_triggered_and_check_enabled(state, &decoy_target);
            let _ = state.storage.increment_stat("decoy_triggers_total", 1);

            let reaction_ms = started.elapsed().as_millis().max(1) as u64;
            let quar_label = if quarantined_real {
                "Карантин=OK"
            } else if protected_os_bin {
                "Карантин=Пропущен (системный файл ОС)"
            } else {
                "Карантин=Метаданные"
            };
            let lolbin_note = if decision == AllowlistDecision::LolbinEnforce {
                " [LOLBin]"
            } else {
                ""
            };
            let action_taken = format!(
                "{}{}; WFP={}; {}",
                if killed {
                    "Процесс остановлен"
                } else {
                    "Только оповещение"
                },
                lolbin_note,
                if wfp_blocked { "OK" } else { "Нет" },
                quar_label
            );

            let mut ev = EventLogEntry::new(
                EventSeverity::Critical,
                EventCategory::DecoyTrigger,
                format!("Перехват угрозы: {proc_name}"),
                format!(
                    "ПЕРЕХВАТ за {reaction_ms} мс [{}]: {proc_name} (PID {target_pid}) обратился к приманке {decoy_target}. {action_taken}",
                    source.label()
                ),
            );
            ev.process_name = Some(proc_name);
            ev.pid = Some(target_pid);
            ev.target_path = Some(decoy_target);
            ev.action_taken = Some(action_taken);
            state.record_event(ev.clone());

            let alert = ThreatAlertEvent {
                quarantine_item: q_item,
                reaction_ms,
            };
            emit_ui_updates(app, state, &alert, &ev, true);
            Some(alert)
        }
    }
}

pub fn simulate_decoy_trigger(
    app: Option<&tauri::AppHandle>,
    state: &Arc<AppState>,
    decoy_id: Option<String>,
) -> Result<ThreatAlertEvent, String> {
    let started = Instant::now();
    let decoy_target = {
        let decoys = state
            .decoys
            .lock()
            .map_err(|_| "Не удалось получить список приманок".to_string())?;
        if let Some(ref id) = decoy_id {
            let found = decoys
                .iter()
                .find(|d| &d.id == id)
                .ok_or_else(|| format!("Приманка с ID {id} не найдена"))?;
            if !found.enabled {
                return Err("Выбранная приманка отключена".to_string());
            }
            found.path.clone()
        } else {
            decoys
                .iter()
                .find(|d| d.enabled)
                .map(|d| d.path.clone())
                .unwrap_or_else(|| "SelfTest: Exodus_Seed_Phrases_2026.txt".to_string())
        }
    };

    let test_dir = state.data_dir.join("SelfTest");
    std::fs::create_dir_all(&test_dir).map_err(|e| e.to_string())?;
    let sim_exe = test_dir.join(format!("stealer_simulator_{}.exe", Uuid::new_v4()));
    std::fs::write(&sim_exe, b"MZ_HONEYSHIELD_SAFE_SIMULATION_BINARY")
        .map_err(|e| e.to_string())?;

    let item = move_to_quarantine(
        &state.data_dir,
        &sim_exe.to_string_lossy(),
        "stealer_simulator_test.exe",
        99999,
        &decoy_target,
        false,
        Vec::new(),
    )?;

    if let Ok(mut q) = state.quarantine.lock() {
        q.insert(0, item.clone());
    }
    state.save_quarantine();

    let _ = mark_decoy_triggered_and_check_enabled(state, &decoy_target);
    let _ = state.storage.increment_stat("decoy_triggers_total", 1);
    let _ = state.storage.increment_stat("processes_blocked_total", 1);
    let _ = state.storage.increment_stat("quarantined_total", 1);

    let reaction_ms = started.elapsed().as_millis().max(1) as u64;
    let mut ev = EventLogEntry::new(
        EventSeverity::Critical,
        EventCategory::DecoyTrigger,
        "Симуляция перехвата приманки",
        format!(
            "ТЕСТ ЗАЩИТЫ ({reaction_ms} мс): симулятор stealer_simulator_test.exe обратился к {decoy_target} и изолирован в карантин"
        ),
    );
    ev.process_name = Some("stealer_simulator_test.exe".to_string());
    ev.pid = Some(99999);
    ev.target_path = Some(decoy_target);
    ev.action_taken = Some("Симуляция: изоляция в карантин (.hsquar)".to_string());
    state.record_event(ev.clone());

    let alert = ThreatAlertEvent {
        quarantine_item: item,
        reaction_ms,
    };
    emit_ui_updates(app, state, &alert, &ev, false);
    Ok(alert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DecoyKind, EventFilter};
    use std::fs;
    use std::process::{Command, Stdio};

    #[test]
    fn pid_none_alerts_logs_updates_stats_and_redeploys_file_decoy() {
        let dir = std::env::temp_dir().join(format!("hs_auto_resp_none_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(AppState::new_with_data_dir(dir.clone()));
        let decoys = state.reconcile_default_decoys().unwrap();
        let env_path = decoys
            .iter()
            .find(|d| d.kind == DecoyKind::File && d.path.ends_with(".env.production"))
            .unwrap()
            .path
            .clone();

        fs::remove_file(&env_path).unwrap();
        assert!(!Path::new(&env_path).exists());

        let alert = execute_decoy_auto_response(
            None,
            &state,
            None,
            env_path.clone(),
            TrapSource::FileWatcher,
        )
        .expect("expected alert for pid=None");

        assert_eq!(alert.quarantine_item.pid, 0);
        assert!(
            Path::new(&env_path).exists(),
            "tampered decoy should be auto-redeployed"
        );

        let stats = state.get_statistics();
        assert_eq!(stats.decoy_triggers_total, 1);

        let events = state
            .list_events(Some(EventFilter {
                category: Some(EventCategory::DecoyTrigger),
                severity: Some(EventSeverity::Critical),
                ..Default::default()
            }))
            .unwrap();
        assert_eq!(events.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lolbin_triggers_termination_without_deleting_system32_binary() {
        let dir = std::env::temp_dir().join(format!("hs_auto_resp_lolbin_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(AppState::new_with_data_dir(dir.clone()));
        let decoys = state.reconcile_default_decoys().unwrap();
        let target_decoy = decoys[0].path.clone();

        let cmd_path = r"C:\Windows\System32\cmd.exe";
        assert!(Path::new(cmd_path).exists());

        let mut child = Command::new(cmd_path)
            .args(["/c", "set /p hs_wait="])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cmd.exe");

        let child_pid = child.id();
        let alert = execute_decoy_auto_response(
            None,
            &state,
            Some(child_pid),
            target_decoy,
            TrapSource::NamedPipe,
        )
        .expect("LOLBin cmd.exe must NOT be skipped by trust_signed");

        let _ = child.wait();

        assert_eq!(alert.quarantine_item.pid, child_pid);
        assert!(
            alert.quarantine_item.quarantine_path.is_empty(),
            "System32 LOLBin must never be quarantined/deleted"
        );
        assert!(
            Path::new(cmd_path).exists(),
            "System32 cmd.exe must remain intact"
        );

        let stats = state.get_statistics();
        assert_eq!(stats.decoy_triggers_total, 1);
        assert_eq!(stats.processes_blocked_total, 1);
        assert_eq!(stats.quarantined_total, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn simulate_decoy_trigger_produces_quarantine_and_event() {
        let dir = std::env::temp_dir().join(format!("hs_auto_resp_sim_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(AppState::new_with_data_dir(dir.clone()));
        state.reconcile_default_decoys().unwrap();

        let alert = simulate_decoy_trigger(None, &state, None).expect("simulate");
        assert!(Path::new(&alert.quarantine_item.quarantine_path).exists());
        let stats = state.get_statistics();
        assert_eq!(stats.decoy_triggers_total, 1);
        assert_eq!(stats.quarantined_total, 1);

        // Disabled explicit decoy must return Err
        let first_id = state.decoys.lock().unwrap()[0].id.clone();
        state.set_decoy_enabled(&first_id, false).unwrap();
        assert!(simulate_decoy_trigger(None, &state, Some(first_id)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exited_pid_still_records_decoy_trigger_event_and_stats() {
        let dir = std::env::temp_dir().join(format!("hs_auto_resp_exited_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(AppState::new_with_data_dir(dir.clone()));
        let decoys = state.reconcile_default_decoys().unwrap();
        let target_decoy = decoys[0].path.clone();

        // Non-existent high PID simulating a process that exited immediately
        let res = execute_decoy_auto_response(
            None,
            &state,
            Some(999_991),
            target_decoy,
            TrapSource::EtwFile,
        );
        assert!(res.is_none());

        let stats = state.get_statistics();
        assert_eq!(stats.decoy_triggers_total, 1);

        let events = state
            .list_events(Some(EventFilter {
                category: Some(EventCategory::DecoyTrigger),
                severity: Some(EventSeverity::Critical),
                ..Default::default()
            }))
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].process_name.as_deref(), Some("exited_process"));
        assert_eq!(events[0].pid, Some(999_991));

        let _ = fs::remove_dir_all(&dir);
    }
}
