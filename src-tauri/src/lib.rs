mod decoy;
mod models;
mod monitor;
mod response;
mod scanner;
mod state;

use chrono::Utc;
use models::{
    ActivityLogEntry, DecoyEntry, DecoyStatus, ProtectionStatus, QuarantineItem, QuarantineStatus,
    ScanResult, ThreatAlertEvent, WfpBlockEntry,
};
use monitor::allowlist::is_process_allowlisted;
use monitor::etw_watcher::{start_etw_monitor, stop_etw_monitor};
use response::quarantine::{
    delete_permanently, inspect_process_path, move_to_quarantine, restore_from_quarantine,
    suspend_and_kill_process,
};
use response::wfp_blocker;
use scanner::yara_engine::{default_quick_scan_targets, scan_paths};
use state::{save_json, AppState};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

fn handle_decoy_hit(app: AppHandle, state: Arc<AppState>, pid: u32, decoy_path: String) {
    // Deduplicate concurrent ETW events for the same PID
    {
        let Ok(mut set) = state.active_pids_handling.lock() else {
            return;
        };
        if !set.insert(pid) {
            return;
        }
    }

    let started = Instant::now();
    let result = (|| -> Result<Option<ThreatAlertEvent>, String> {
        let (exe_path, proc_name) = inspect_process_path(pid)?;
        let allowlist = state.allowlist.lock().map(|a| a.clone()).unwrap_or_default();
        let trust_signed = state.trust_signed.load(Ordering::Relaxed);

        if is_process_allowlisted(pid, &exe_path, &allowlist, trust_signed) {
            return Ok(None);
        }

        // 1. Instant freeze + terminate
        suspend_and_kill_process(pid)?;

        // 2. Instant kernel-level network block via WFP
        let (wfp_blocked, filter_ids) = match wfp_blocker::block_app_network(&exe_path) {
            Ok(ids) => {
                if let Ok(mut blocks) = state.wfp_blocks.lock() {
                    blocks.insert(
                        0,
                        WfpBlockEntry {
                            id: Uuid::new_v4().to_string(),
                            exe_path: exe_path.clone(),
                            filter_ids: ids.clone(),
                            created_at: Utc::now().to_rfc3339(),
                            reason: format!("Обращение к приманке: {decoy_path}"),
                        },
                    );
                }
                state.save_wfp_blocks();
                (true, ids)
            }
            Err(e) => {
                state.push_log("warn", &format!("WFP блок не применён ({exe_path}): {e}"));
                (false, Vec::new())
            }
        };

        // 3. Move binary to encrypted quarantine
        let q_item = move_to_quarantine(
            &state.data_dir,
            &exe_path,
            &proc_name,
            pid,
            &decoy_path,
            wfp_blocked,
            filter_ids,
        )?;

        if let Ok(mut q) = state.quarantine.lock() {
            q.insert(0, q_item.clone());
        }
        state.save_quarantine();

        // Update decoy trigger stats
        if let Ok(mut decoys) = state.decoys.lock() {
            for d in decoys.iter_mut() {
                if d.path.eq_ignore_ascii_case(&decoy_path) {
                    d.status = DecoyStatus::Triggered;
                    d.trigger_count += 1;
                }
            }
        }
        state.sync_decoy_paths();

        let reaction_ms = started.elapsed().as_millis() as u64;
        state.push_log(
            "critical",
            &format!(
                "ПЕРЕХВАТ за {reaction_ms} мс: {} (PID {pid}) полез в приманку! Сеть WFP={}, Карантин=OK",
                proc_name, wfp_blocked
            ),
        );

        Ok(Some(ThreatAlertEvent {
            quarantine_item: q_item,
            reaction_ms,
        }))
    })();

    if let Ok(Some(alert)) = result {
        let _ = app.emit("threat-detected", alert);
    } else if let Err(e) = result {
        state.push_log("error", &format!("Ошибка перехвата PID={pid}: {e}"));
    }

    std::thread::sleep(std::time::Duration::from_millis(400));
    if let Ok(mut set) = state.active_pids_handling.lock() {
        set.remove(&pid);
    }
}

#[tauri::command]
fn get_protection_status(state: State<'_, Arc<AppState>>) -> ProtectionStatus {
    state.get_status()
}

#[tauri::command]
fn toggle_etw_monitor(app: AppHandle, state: State<'_, Arc<AppState>>, enable: bool) -> Result<ProtectionStatus, String> {
    if enable {
        if !state.etw_running.load(Ordering::Relaxed) {
            state.etw_running.store(true, Ordering::Relaxed);
            let app_clone = app.clone();
            let state_clone = Arc::clone(&state);
            let cb = Arc::new(move |pid: u32, decoy: String| {
                let a = app_clone.clone();
                let s = Arc::clone(&state_clone);
                std::thread::spawn(move || handle_decoy_hit(a, s, pid, decoy));
            });
            if let Err(e) = start_etw_monitor(
                Arc::clone(&state.decoy_paths_lower),
                Arc::clone(&state.etw_running),
                cb,
            ) {
                state.etw_running.store(false, Ordering::Relaxed);
                state.push_log("error", &format!("Не удалось запустить ETW-монитор: {e}"));
                return Err(e);
            }
            state.push_log("info", "ETW-монитор приманок запущен");
        }
    } else {
        state.etw_running.store(false, Ordering::Relaxed);
        stop_etw_monitor();
        state.push_log("warn", "ETW-монитор приманок остановлен пользователем");
    }
    Ok(state.get_status())
}

#[tauri::command]
fn set_trust_signed(state: State<'_, Arc<AppState>>, trust: bool) -> ProtectionStatus {
    state.trust_signed.store(trust, Ordering::Relaxed);
    state.get_status()
}

#[tauri::command]
fn list_decoys(state: State<'_, Arc<AppState>>) -> Vec<DecoyEntry> {
    state.decoys.lock().map(|d| d.clone()).unwrap_or_default()
}

#[tauri::command]
fn add_custom_decoy(state: State<'_, Arc<AppState>>, path: String, name: Option<String>) -> Result<DecoyEntry, String> {
    state.add_custom_decoy(path, name)
}

#[tauri::command]
fn remove_decoy(state: State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    state.remove_decoy(&id)
}

#[tauri::command]
fn redeploy_decoys(state: State<'_, Arc<AppState>>) -> Result<Vec<DecoyEntry>, String> {
    state.redeploy_default_decoys()
}

#[tauri::command]
fn list_quarantine(state: State<'_, Arc<AppState>>) -> Vec<QuarantineItem> {
    state.quarantine.lock().map(|q| q.clone()).unwrap_or_default()
}

#[tauri::command]
fn delete_quarantine_item(state: State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    let mut target_item = None;
    if let Ok(mut q) = state.quarantine.lock() {
        if let Some(item) = q.iter_mut().find(|x| x.id == id) {
            delete_permanently(item)?;
            item.status = QuarantineStatus::Deleted;
            target_item = Some(item.process_name.clone());
        }
    }
    state.save_quarantine();
    if let Some(name) = target_item {
        state.push_log("info", &format!("Угроза удалена навсегда: {name}"));
    }
    Ok(())
}

#[tauri::command]
fn restore_quarantine_item(state: State<'_, Arc<AppState>>, id: String, add_to_allowlist: bool) -> Result<(), String> {
    let mut restored_path = None;
    let mut filter_ids = Vec::new();
    if let Ok(mut q) = state.quarantine.lock() {
        if let Some(item) = q.iter_mut().find(|x| x.id == id) {
            restore_from_quarantine(item)?;
            item.status = QuarantineStatus::Restored;
            restored_path = Some(item.original_path.clone());
            filter_ids = item.wfp_filter_ids.clone();
        }
    }
    state.save_quarantine();

    if !filter_ids.is_empty() {
        let _ = wfp_blocker::unblock_app_network(&filter_ids);
        if let Ok(mut blocks) = state.wfp_blocks.lock() {
            blocks.retain(|b| b.filter_ids != filter_ids);
        }
        state.save_wfp_blocks();
    }

    if let Some(path) = restored_path {
        if add_to_allowlist {
            if let Ok(mut al) = state.allowlist.lock() {
                if !al.iter().any(|x| x.eq_ignore_ascii_case(&path)) {
                    al.push(path.clone());
                    save_json(&state.data_dir.join("allowlist.json"), &*al);
                }
            }
        }
        state.push_log("info", &format!("Файл восстановлен из карантина: {path}"));
    }
    Ok(())
}

#[tauri::command]
fn list_wfp_blocks(state: State<'_, Arc<AppState>>) -> Vec<WfpBlockEntry> {
    state.wfp_blocks.lock().map(|w| w.clone()).unwrap_or_default()
}

#[tauri::command]
fn unblock_wfp(state: State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    state.unblock_wfp_entry(&id)
}

#[tauri::command]
fn list_logs(state: State<'_, Arc<AppState>>) -> Vec<ActivityLogEntry> {
    state.logs.lock().map(|l| l.clone()).unwrap_or_default()
}

#[tauri::command]
async fn run_yara_scan(
    state: State<'_, Arc<AppState>>,
    custom_path: Option<String>,
) -> Result<ScanResult, String> {
    let targets = match custom_path {
        Some(p) if !p.trim().is_empty() => vec![PathBuf::from(p)],
        _ => default_quick_scan_targets(),
    };
    state.push_log("info", "Запущено быстрое YARA-X сканирование...");
    let res = tokio::task::spawn_blocking(move || scan_paths(targets, &[]))
        .await
        .map_err(|e| format!("Ошибка потока сканирования: {e}"))??;
    state.push_log(
        if res.threats_found > 0 { "warn" } else { "info" },
        &format!(
            "YARA-X сканирование завершено за {} мс: проверено {} файлов, угроз: {}",
            res.duration_ms, res.scanned_files, res.threats_found
        ),
    );
    Ok(res)
}

#[tauri::command]
fn quarantine_scanned_file(state: State<'_, Arc<AppState>>, path: String) -> Result<QuarantineItem, String> {
    let proc_name = PathBuf::from(&path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.exe".to_string());
    let (wfp_blocked, filter_ids) = match wfp_blocker::block_app_network(&path) {
        Ok(ids) => (true, ids),
        Err(_) => (false, Vec::new()),
    };
    let item = move_to_quarantine(
        &state.data_dir,
        &path,
        &proc_name,
        0,
        "YARA-X Scanner Detection",
        wfp_blocked,
        filter_ids,
    )?;
    if let Ok(mut q) = state.quarantine.lock() {
        q.insert(0, item.clone());
    }
    state.save_quarantine();
    state.push_log("warn", &format!("Файл из сканера помещён в карантин: {path}"));
    Ok(item)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let shared_state = Arc::new(AppState::new());

    tauri::Builder::default()
        .manage(Arc::clone(&shared_state))
        .setup(move |app| {
            let handle = app.handle().clone();
            let state_for_etw = Arc::clone(&shared_state);

            if state_for_etw.is_admin {
                state_for_etw.etw_running.store(true, Ordering::Relaxed);
                let h_clone = handle.clone();
                let s_clone = Arc::clone(&state_for_etw);
                let cb = Arc::new(move |pid: u32, decoy: String| {
                    let a = h_clone.clone();
                    let s = Arc::clone(&s_clone);
                    std::thread::spawn(move || handle_decoy_hit(a, s, pid, decoy));
                });
                if let Err(e) = start_etw_monitor(
                    Arc::clone(&state_for_etw.decoy_paths_lower),
                    Arc::clone(&state_for_etw.etw_running),
                    cb,
                ) {
                    state_for_etw.etw_running.store(false, Ordering::Relaxed);
                    state_for_etw.push_log("error", &format!("Ошибка автозапуска ETW: {e}"));
                } else {
                    state_for_etw.push_log("info", "HoneyShield запущен: ETW-монитор и WFP активны");
                }
            } else {
                state_for_etw.push_log(
                    "warn",
                    "Запуск без прав администратора: ETW-монитор и WFP ограничены",
                );
            }
            Ok(())
        })
        .on_window_event(|_window, event| {
            if let tauri::WindowEvent::Destroyed = event {
                stop_etw_monitor();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_protection_status,
            toggle_etw_monitor,
            set_trust_signed,
            list_decoys,
            add_custom_decoy,
            remove_decoy,
            redeploy_decoys,
            list_quarantine,
            delete_quarantine_item,
            restore_quarantine_item,
            list_wfp_blocks,
            unblock_wfp,
            list_logs,
            run_yara_scan,
            quarantine_scanned_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
