pub mod decoy;
pub mod models;
pub mod monitor;
pub mod response;
pub mod scanner;
pub mod state;
pub mod storage;
pub mod unlocker;
pub mod updater;

use chrono::Utc;
use decoy::verify_decoys_integrity;
use models::{
    ActivityLogEntry, DecoyCategory, DecoyEntry, DecoyKind, EventCategory, EventFilter,
    EventLogEntry, EventSeverity, FileLockReport, LiveTcpConnection, ProcessInspection,
    ProtectionSettings, ProtectionSettingsPatch, ProtectionStats, ProtectionStatus,
    QuarantineItem, QuarantineStatus, ScanResult, StartupEntry, ThreatAlertEvent,
    UnlockFileResult, UpdateInfo, WfpBlockEntry,
};
use monitor::clipper_guard::{record_clipper_block, start_clipper_guard};
use monitor::etw_watcher::{start_etw_monitor, stop_etw_monitor};
use monitor::fs_decoy_watcher::start_fs_decoy_watcher;
use monitor::net_monitor::list_active_tcp_connections;
use monitor::process_monitor::{
    scan_running_processes as run_process_scan, start_process_monitor,
    terminate_and_quarantine_process as kill_and_quarantine_pid,
};
use monitor::startup_checker::{
    disable_startup_entry as disable_startup_entry_impl,
    scan_startup_entries as run_startup_scan,
};
use monitor::vss_guard::{record_vss_block_event, start_vss_guard_with_state_and_flag};
use response::auto_response::{
    execute_decoy_auto_response, simulate_decoy_trigger as run_decoy_simulation, TrapSource,
};
use response::quarantine::{delete_permanently, move_to_quarantine, restore_from_quarantine};
use response::wfp_blocker;
use scanner::yara_engine::{default_quick_scan_targets, scan_paths_with_exclusions};
use state::{save_json, AppState};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;

fn handle_decoy_hit(app: AppHandle, state: Arc<AppState>, pid: u32, decoy_path: String) {
    let _ = execute_decoy_auto_response(
        Some(&app),
        &state,
        Some(pid),
        decoy_path,
        TrapSource::EtwFile,
    );
}

fn emit_event_and_stats(app: &AppHandle, state: &AppState, entry: &EventLogEntry) {
    let _ = app.emit("event-log-added", entry.clone());
    let _ = app.emit("stats-updated", state.get_statistics());
}

static CLIPPER_THREAD_FLAG: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();
static VSS_THREAD_FLAG: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();

fn stop_clipper_worker_flag() {
    if let Ok(mut guard) = CLIPPER_THREAD_FLAG.get_or_init(|| Mutex::new(None)).lock() {
        if let Some(prev) = guard.take() {
            prev.store(false, Ordering::SeqCst);
        }
    }
}

fn stop_vss_worker_flag() {
    if let Ok(mut guard) = VSS_THREAD_FLAG.get_or_init(|| Mutex::new(None)).lock() {
        if let Some(prev) = guard.take() {
            prev.store(false, Ordering::SeqCst);
        }
    }
}

fn spawn_clipper_guard_for_app(app: &AppHandle, state: &Arc<AppState>) {
    stop_clipper_worker_flag();
    let my_gen = state.clipper_thread_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let flag = Arc::new(AtomicBool::new(true));
    if let Ok(mut guard) = CLIPPER_THREAD_FLAG.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some(Arc::clone(&flag));
    }

    let s_clip = Arc::clone(state);
    let a_clip = app.clone();
    start_clipper_guard(
        flag,
        Arc::new(move |orig, hijacked| {
            if !s_clip.clipper_guard_active.load(Ordering::Relaxed)
                || s_clip.clipper_thread_gen.load(Ordering::Relaxed) != my_gen
                || s_clip.system_trap_shutdown.load(Ordering::Relaxed)
            {
                return;
            }
            record_clipper_block(&s_clip, &orig, &hijacked);
            let _ = a_clip.emit(
                "clipper-blocked",
                serde_json::json!({ "original": orig, "hijacked": hijacked }),
            );
            if let Ok(mut latest) = s_clip.list_events(Some(EventFilter {
                category: Some(EventCategory::ClipperGuard),
                limit: Some(1),
                ..Default::default()
            })) {
                if let Some(ev) = latest.pop() {
                    let _ = a_clip.emit("event-log-added", ev);
                }
            }
            let _ = a_clip.emit("stats-updated", s_clip.get_statistics());
        }),
    );
}

fn spawn_vss_guard_for_app(app: &AppHandle, state: &Arc<AppState>) {
    stop_vss_worker_flag();
    let my_gen = state.vss_thread_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let flag = Arc::new(AtomicBool::new(true));
    if let Ok(mut guard) = VSS_THREAD_FLAG.get_or_init(|| Mutex::new(None)).lock() {
        *guard = Some(Arc::clone(&flag));
    }

    let s_vss = Arc::clone(state);
    let a_vss = app.clone();
    start_vss_guard_with_state_and_flag(
        flag,
        Arc::clone(&s_vss),
        Arc::new(move |pid, name, path| {
            if !s_vss.vss_guard_active.load(Ordering::Relaxed)
                || s_vss.vss_thread_gen.load(Ordering::Relaxed) != my_gen
                || s_vss.system_trap_shutdown.load(Ordering::Relaxed)
            {
                return;
            }
            let entry = record_vss_block_event(&s_vss, pid, &name, &path);
            emit_event_and_stats(&a_vss, &s_vss, &entry);
        }),
    );
}

fn make_reg_hit_callback(app: &AppHandle, state: &Arc<AppState>) -> decoy::RegistryHitCallback {
    let h_reg = app.clone();
    let s_reg = Arc::clone(state);
    Arc::new(move |key_path, _detail| {
        let a = h_reg.clone();
        let s = Arc::clone(&s_reg);
        std::thread::spawn(move || {
            let _ = execute_decoy_auto_response(
                Some(&a),
                &s,
                None,
                key_path,
                TrapSource::RegistryTrap,
            );
        });
    })
}

fn make_pipe_hit_callback(app: &AppHandle, state: &Arc<AppState>) -> decoy::NamedPipeHitCallback {
    let h_pipe = app.clone();
    let s_pipe = Arc::clone(state);
    Arc::new(move |client_pid, pipe_name| {
        let a = h_pipe.clone();
        let s = Arc::clone(&s_pipe);
        std::thread::spawn(move || {
            let _ = execute_decoy_auto_response(
                Some(&a),
                &s,
                Some(client_pid),
                pipe_name,
                TrapSource::NamedPipe,
            );
        });
    })
}

fn arm_enabled_decoy(app: &AppHandle, state: &Arc<AppState>, entry: &DecoyEntry) {
    match entry.kind {
        DecoyKind::File => {
            if !Path::new(&entry.path).exists() {
                state.suppress_decoy_path(&entry.path, 3000);
                let _ = decoy::restore_file_decoy(&state.data_dir, Path::new(&entry.path));
            }
        }
        DecoyKind::CredentialManager => {
            if !decoy::verify_credential_trap_exists(&entry.path) {
                if let Some(&(_, _, user, secret, _)) = decoy::system_decoys::DEFAULT_CREDENTIAL_TRAPS
                    .iter()
                    .find(|(target, _, _, _, _)| target.eq_ignore_ascii_case(&entry.path))
                {
                    let _ = decoy::create_windows_credential_trap(&entry.path, user, secret);
                } else {
                    let _ = decoy::create_windows_credential_trap(
                        &entry.path,
                        "honeyshield_trap",
                        "HS_DECOY_NON_PRODUCTION",
                    );
                }
            }
        }
        DecoyKind::RegistryTrap => {
            state.suppress_decoy_path(&entry.path, 2500);
            if !decoy::verify_registry_trap_exists(&entry.path) {
                let _ = decoy::system_decoys::restore_registry_trap_by_path(&entry.path);
            }
            decoy::ensure_registry_trap_watcher_started(
                entry.path.clone(),
                Arc::clone(state),
                make_reg_hit_callback(app, state),
            );
        }
        DecoyKind::NamedPipe => {
            let _ = decoy::ensure_named_pipe_trap_started(
                entry.path.clone(),
                Arc::clone(state),
                make_pipe_hit_callback(app, state),
            );
        }
    }
}

#[tauri::command]
fn get_protection_status(state: State<'_, Arc<AppState>>) -> ProtectionStatus {
    state.get_status()
}

#[tauri::command]
fn toggle_etw_monitor(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> Result<ProtectionStatus, String> {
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
                let mut ev = EventLogEntry::new(
                    EventSeverity::High,
                    EventCategory::System,
                    "Ошибка запуска ETW-монитора",
                    format!("Не удалось запустить ETW-монитор: {e}"),
                );
                ev.action_taken = Some("ETW остановлен".to_string());
                state.record_event(ev.clone());
                emit_event_and_stats(&app, &state, &ev);
                return Err(e);
            }
            let ev = EventLogEntry::new(
                EventSeverity::Info,
                EventCategory::System,
                "ETW-монитор приманок",
                "ETW-монитор приманок запущен",
            );
            state.record_event(ev.clone());
            emit_event_and_stats(&app, &state, &ev);
        }
    } else {
        state.etw_running.store(false, Ordering::Relaxed);
        stop_etw_monitor();
        let ev = EventLogEntry::new(
            EventSeverity::Warning,
            EventCategory::System,
            "ETW-монитор приманок",
            "ETW-монитор приманок остановлен пользователем",
        );
        state.record_event(ev.clone());
        emit_event_and_stats(&app, &state, &ev);
    }
    Ok(state.get_status())
}

#[tauri::command]
fn toggle_clipper_guard(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> ProtectionStatus {
    let _ = state.update_settings(ProtectionSettingsPatch {
        clipper_guard_enabled: Some(enable),
        ..Default::default()
    });
    if enable {
        let was_active = state.clipper_guard_active.swap(true, Ordering::SeqCst);
        if !was_active {
            spawn_clipper_guard_for_app(&app, &state);
            let ev = EventLogEntry::new(
                EventSeverity::Info,
                EventCategory::ClipperGuard,
                "Защита буфера обмена",
                "Crypto-Clipper Guard включён",
            );
            state.record_event(ev.clone());
            emit_event_and_stats(&app, &state, &ev);
        }
    } else {
        let was_active = state.clipper_guard_active.swap(false, Ordering::SeqCst);
        stop_clipper_worker_flag();
        if was_active {
            let ev = EventLogEntry::new(
                EventSeverity::Warning,
                EventCategory::ClipperGuard,
                "Защита буфера обмена",
                "Crypto-Clipper Guard отключён",
            );
            state.record_event(ev.clone());
            emit_event_and_stats(&app, &state, &ev);
        }
    }
    state.get_status()
}

#[tauri::command]
fn toggle_vss_guard(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> ProtectionStatus {
    let _ = state.update_settings(ProtectionSettingsPatch {
        vss_guard_enabled: Some(enable),
        ..Default::default()
    });
    if enable {
        let was_active = state.vss_guard_active.swap(true, Ordering::SeqCst);
        if !was_active {
            spawn_vss_guard_for_app(&app, &state);
            let ev = EventLogEntry::new(
                EventSeverity::Info,
                EventCategory::VssGuard,
                "Защита теневых копий",
                "Anti-Ransomware VSS Guard включён",
            );
            state.record_event(ev.clone());
            emit_event_and_stats(&app, &state, &ev);
        }
    } else {
        let was_active = state.vss_guard_active.swap(false, Ordering::SeqCst);
        stop_vss_worker_flag();
        if was_active {
            let ev = EventLogEntry::new(
                EventSeverity::Warning,
                EventCategory::VssGuard,
                "Защита теневых копий",
                "Anti-Ransomware VSS Guard отключён",
            );
            state.record_event(ev.clone());
            emit_event_and_stats(&app, &state, &ev);
        }
    }
    state.get_status()
}

#[tauri::command]
fn set_trust_signed(state: State<'_, Arc<AppState>>, trust: bool) -> ProtectionStatus {
    state.set_trust_signed(trust);
    state.get_status()
}

#[tauri::command]
fn list_decoys(state: State<'_, Arc<AppState>>) -> Vec<DecoyEntry> {
    state.decoys.lock().map(|d| d.clone()).unwrap_or_default()
}

#[tauri::command]
fn add_custom_decoy(
    state: State<'_, Arc<AppState>>,
    path: String,
    name: Option<String>,
) -> Result<DecoyEntry, String> {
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
fn set_decoy_enabled(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    id: String,
    enabled: bool,
) -> Result<DecoyEntry, String> {
    let entry = state.set_decoy_enabled(&id, enabled)?;
    if enabled {
        arm_enabled_decoy(&app, &state, &entry);
    }
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(entry)
}

#[tauri::command]
fn set_decoy_category_enabled(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    category: DecoyCategory,
    enabled: bool,
) -> Result<Vec<DecoyEntry>, String> {
    let entries = state.set_decoy_category_enabled(category, enabled)?;
    if enabled {
        for entry in &entries {
            if entry.category == category && entry.enabled {
                arm_enabled_decoy(&app, &state, entry);
            }
        }
    }
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(entries)
}

#[tauri::command]
fn verify_decoys(state: State<'_, Arc<AppState>>) -> Result<Vec<DecoyEntry>, String> {
    verify_decoys_integrity(&state)
}

#[tauri::command]
fn simulate_decoy_trigger(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    decoy_id: Option<String>,
) -> Result<ThreatAlertEvent, String> {
    run_decoy_simulation(Some(&app), &state, decoy_id)
}

#[tauri::command]
fn list_quarantine(state: State<'_, Arc<AppState>>) -> Vec<QuarantineItem> {
    state.quarantine.lock().map(|q| q.clone()).unwrap_or_default()
}

#[tauri::command]
fn delete_quarantine_item(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<(), String> {
    let mut target_item = None;
    let mut target_path = None;
    if let Ok(mut q) = state.quarantine.lock() {
        if let Some(item) = q.iter_mut().find(|x| x.id == id) {
            delete_permanently(item)?;
            item.status = QuarantineStatus::Deleted;
            target_item = Some(item.process_name.clone());
            target_path = Some(item.original_path.clone());
        } else {
            return Err(format!("Элемент карантина с ID {id} не найден"));
        }
    }
    state.save_quarantine();
    if let Some(name) = target_item {
        let mut ev = EventLogEntry::new(
            EventSeverity::Info,
            EventCategory::Quarantine,
            "Удаление из карантина",
            format!("Угроза удалена навсегда: {name}"),
        );
        ev.process_name = Some(name);
        ev.target_path = target_path;
        ev.action_taken = Some("Файл .hsquar удалён с диска".to_string());
        state.record_event(ev.clone());
        emit_event_and_stats(&app, &state, &ev);
    }
    Ok(())
}

#[tauri::command]
fn restore_quarantine_item(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    id: String,
    add_to_allowlist: bool,
) -> Result<(), String> {
    let mut restored_path = None;
    let mut proc_name = None;
    let mut filter_ids = Vec::new();
    if let Ok(mut q) = state.quarantine.lock() {
        if let Some(item) = q.iter_mut().find(|x| x.id == id) {
            restore_from_quarantine(item)?;
            item.status = QuarantineStatus::Restored;
            restored_path = Some(item.original_path.clone());
            proc_name = Some(item.process_name.clone());
            filter_ids = item.wfp_filter_ids.clone();
        } else {
            return Err(format!("Элемент карантина с ID {id} не найден"));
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
        let mut ev = EventLogEntry::new(
            EventSeverity::Info,
            EventCategory::Quarantine,
            "Восстановление из карантина",
            format!("Файл восстановлен из карантина: {path}"),
        );
        ev.process_name = proc_name;
        ev.target_path = Some(path);
        ev.action_taken = Some(if add_to_allowlist {
            "Файл восстановлен и добавлен в белый список".to_string()
        } else {
            "Файл восстановлен".to_string()
        });
        state.record_event(ev.clone());
        emit_event_and_stats(&app, &state, &ev);
    }
    Ok(())
}

#[tauri::command]
fn list_wfp_blocks(state: State<'_, Arc<AppState>>) -> Vec<WfpBlockEntry> {
    state.wfp_blocks.lock().map(|w| w.clone()).unwrap_or_default()
}

#[tauri::command]
fn unblock_wfp(app: AppHandle, state: State<'_, Arc<AppState>>, id: String) -> Result<(), String> {
    state.unblock_wfp_entry(&id)?;
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(())
}

#[tauri::command]
fn block_process_wfp(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    exe_path: String,
    reason: Option<String>,
) -> Result<WfpBlockEntry, String> {
    let ids = wfp_blocker::block_app_network(&exe_path)?;
    let reason_str = reason.unwrap_or_else(|| "Ручная блокировка из Live-монитора сети".to_string());
    let entry = WfpBlockEntry {
        id: Uuid::new_v4().to_string(),
        exe_path: exe_path.clone(),
        filter_ids: ids,
        created_at: Utc::now().to_rfc3339(),
        reason: reason_str.clone(),
    };
    if let Ok(mut blocks) = state.wfp_blocks.lock() {
        blocks.insert(0, entry.clone());
    }
    state.save_wfp_blocks();
    let _ = state.storage.increment_stat("wfp_blocks_total", 1);

    let mut ev = EventLogEntry::new(
        EventSeverity::Warning,
        EventCategory::NetworkWfp,
        "WFP-блокировка сети",
        format!("WFP-блокировка сети применена к {exe_path}"),
    );
    ev.target_path = Some(exe_path);
    ev.action_taken = Some(reason_str);
    state.record_event(ev.clone());
    emit_event_and_stats(&app, &state, &ev);

    Ok(entry)
}

#[tauri::command]
async fn list_live_connections() -> Result<Vec<LiveTcpConnection>, String> {
    tokio::task::spawn_blocking(list_active_tcp_connections)
        .await
        .map_err(|e| format!("Ошибка потока сети: {e}"))?
}

#[tauri::command]
fn list_logs(state: State<'_, Arc<AppState>>) -> Vec<ActivityLogEntry> {
    state.logs.lock().map(|l| l.clone()).unwrap_or_default()
}

#[tauri::command]
fn list_allowlist(state: State<'_, Arc<AppState>>) -> Vec<String> {
    state.list_allowlist()
}

#[tauri::command]
fn add_allowlist_entry(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<Vec<String>, String> {
    state.add_allowlist_entry(path)
}

#[tauri::command]
fn remove_allowlist_entry(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<Vec<String>, String> {
    state.remove_allowlist_entry(path)
}

#[tauri::command]
fn export_logs(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    state.export_logs()
}

#[tauri::command]
fn set_auto_update(state: State<'_, Arc<AppState>>, enable: bool) -> ProtectionStatus {
    state.set_auto_update(enable);
    state.get_status()
}

#[tauri::command]
async fn check_for_updates(state: State<'_, Arc<AppState>>) -> Result<UpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let info = tokio::task::spawn_blocking(move || updater::check_latest_release(&current))
        .await
        .map_err(|e| format!("Ошибка потока проверки обновлений: {e}"))??;
    if info.update_available {
        state.push_log(
            "info",
            &format!("Доступно обновление HoneyShield v{}", info.latest_version),
        );
    }
    Ok(info)
}

#[tauri::command]
async fn install_update(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    installer_url: String,
) -> Result<(), String> {
    state.push_log("info", "Загрузка и запуск установщика обновления...");
    tokio::task::spawn_blocking(move || updater::download_and_launch_installer(&installer_url))
        .await
        .map_err(|e| format!("Ошибка потока обновления: {e}"))??;
    std::thread::sleep(std::time::Duration::from_millis(250));
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn run_yara_scan(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    custom_path: Option<String>,
) -> Result<ScanResult, String> {
    let targets = match custom_path {
        Some(p) if !p.trim().is_empty() => vec![PathBuf::from(p)],
        _ => default_quick_scan_targets(),
    };
    let exclusions = state.get_settings().scan_exclusions;
    state.push_log("info", "Запущено быстрое YARA-X сканирование...");
    let res = tokio::task::spawn_blocking(move || scan_paths_with_exclusions(targets, &[], &exclusions))
        .await
        .map_err(|e| format!("Ошибка потока сканирования: {e}"))??;

    let _ = state
        .storage
        .set_stat_meta("last_scan_at", &Utc::now().to_rfc3339());
    if res.threats_found > 0 {
        let _ = state
            .storage
            .increment_stat("scanner_threats_total", res.threats_found as i64);
    }

    let mut ev = EventLogEntry::new(
        if res.threats_found > 0 {
            EventSeverity::High
        } else {
            EventSeverity::Info
        },
        EventCategory::Scanner,
        "YARA-X сканирование завершено",
        format!(
            "YARA-X сканирование завершено за {} мс: проверено {} файлов, угроз: {}",
            res.duration_ms, res.scanned_files, res.threats_found
        ),
    );
    ev.action_taken = Some(if res.threats_found > 0 {
        format!("Обнаружено угроз: {}", res.threats_found)
    } else {
        "Угроз не найдено".to_string()
    });
    state.record_event(ev.clone());
    emit_event_and_stats(&app, &state, &ev);

    Ok(res)
}

#[tauri::command]
fn quarantine_scanned_file(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<QuarantineItem, String> {
    let proc_name = PathBuf::from(&path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown.exe".to_string());
    let (wfp_blocked, filter_ids) = match wfp_blocker::block_app_network(&path) {
        Ok(ids) => {
            if let Ok(mut blocks) = state.wfp_blocks.lock() {
                blocks.insert(
                    0,
                    WfpBlockEntry {
                        id: Uuid::new_v4().to_string(),
                        exe_path: path.clone(),
                        filter_ids: ids.clone(),
                        created_at: Utc::now().to_rfc3339(),
                        reason: "Изоляция файла по результату YARA-X сканирования".to_string(),
                    },
                );
            }
            state.save_wfp_blocks();
            let _ = state.storage.increment_stat("wfp_blocks_total", 1);
            (true, ids)
        }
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
    let _ = state.storage.increment_stat("quarantined_total", 1);

    let mut ev = EventLogEntry::new(
        EventSeverity::High,
        EventCategory::Quarantine,
        "Изоляция файла из сканера",
        format!("Файл из сканера помещён в карантин: {path}"),
    );
    ev.process_name = Some(proc_name);
    ev.target_path = Some(path);
    ev.action_taken = Some(if wfp_blocked {
        "Файл зашифрован в карантин + применён WFP-блок".to_string()
    } else {
        "Файл зашифрован в карантин (.hsquar)".to_string()
    });
    state.record_event(ev.clone());
    emit_event_and_stats(&app, &state, &ev);

    Ok(item)
}

#[tauri::command]
fn run_protection_self_test(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ThreatAlertEvent, String> {
    run_decoy_simulation(Some(&app), &state, None)
}

#[tauri::command]
async fn scan_running_processes(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ProcessInspection>, String> {
    let st = Arc::clone(&state);
    tokio::task::spawn_blocking(move || run_process_scan(&st))
        .await
        .map_err(|e| format!("Ошибка потока инспекции процессов: {e}"))?
}

#[tauri::command]
fn toggle_process_monitor(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> Result<ProtectionStatus, String> {
    state.update_settings(ProtectionSettingsPatch {
        process_monitor_enabled: Some(enable),
        ..Default::default()
    })?;
    if enable {
        let was_active = state.process_monitor_active.swap(true, Ordering::Relaxed);
        if !was_active {
            start_process_monitor(app.clone(), Arc::clone(&state));
            let ev = EventLogEntry::new(
                EventSeverity::Info,
                EventCategory::ProcessMonitor,
                "Монитор процессов",
                "Фоновый мониторинг подозрительных процессов включён",
            );
            state.record_event(ev.clone());
            emit_event_and_stats(&app, &state, &ev);
        }
    } else {
        state.process_monitor_active.store(false, Ordering::Relaxed);
        let ev = EventLogEntry::new(
            EventSeverity::Warning,
            EventCategory::ProcessMonitor,
            "Монитор процессов",
            "Фоновый мониторинг процессов отключён пользователем",
        );
        state.record_event(ev.clone());
        emit_event_and_stats(&app, &state, &ev);
    }
    Ok(state.get_status())
}

#[tauri::command]
async fn terminate_and_quarantine_process(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    pid: u32,
) -> Result<QuarantineItem, String> {
    let st = Arc::clone(&state);
    let item = tokio::task::spawn_blocking(move || kill_and_quarantine_pid(&st, pid))
        .await
        .map_err(|e| format!("Ошибка потока завершения процесса: {e}"))??;

    if let Ok(mut latest) = state.list_events(Some(EventFilter {
        category: Some(EventCategory::ProcessMonitor),
        limit: Some(1),
        ..Default::default()
    })) {
        if let Some(ev) = latest.pop() {
            let _ = app.emit("event-log-added", ev);
        }
    }
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(item)
}

#[tauri::command]
async fn scan_startup_entries(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<StartupEntry>, String> {
    let st = Arc::clone(&state);
    let entries = tokio::task::spawn_blocking(move || run_startup_scan(&st))
        .await
        .map_err(|e| format!("Ошибка потока проверки автозагрузки: {e}"))??;

    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(entries)
}

#[tauri::command]
async fn disable_startup_entry(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<StartupEntry, String> {
    let st = Arc::clone(&state);
    let entry = tokio::task::spawn_blocking(move || disable_startup_entry_impl(&st, &id))
        .await
        .map_err(|e| format!("Ошибка потока отключения автозагрузки: {e}"))??;

    if let Ok(mut latest) = state.list_events(Some(EventFilter {
        category: Some(EventCategory::StartupCheck),
        limit: Some(1),
        ..Default::default()
    })) {
        if let Some(ev) = latest.pop() {
            let _ = app.emit("event-log-added", ev);
        }
    }
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(entry)
}

#[tauri::command]
fn list_events(
    state: State<'_, Arc<AppState>>,
    filter: Option<EventFilter>,
) -> Result<Vec<EventLogEntry>, String> {
    state.list_events(filter)
}

#[tauri::command]
fn clear_events(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    state.clear_events()?;
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(())
}

#[tauri::command]
fn export_events(
    state: State<'_, Arc<AppState>>,
    format: Option<String>,
) -> Result<String, String> {
    state.export_events(format)
}

#[tauri::command]
fn get_statistics(state: State<'_, Arc<AppState>>) -> ProtectionStats {
    state.get_statistics()
}

#[tauri::command]
fn get_settings(state: State<'_, Arc<AppState>>) -> ProtectionSettings {
    state.get_settings()
}

#[tauri::command]
fn update_settings(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    patch: ProtectionSettingsPatch,
) -> Result<ProtectionSettings, String> {
    let updated = state.update_settings(patch.clone())?;

    if let Some(clip) = patch.clipper_guard_enabled {
        if clip {
            if !state.clipper_guard_active.swap(true, Ordering::SeqCst) {
                spawn_clipper_guard_for_app(&app, &state);
            }
        } else {
            state.clipper_guard_active.store(false, Ordering::SeqCst);
            stop_clipper_worker_flag();
        }
    }

    if let Some(vss) = patch.vss_guard_enabled {
        if vss {
            if !state.vss_guard_active.swap(true, Ordering::SeqCst) {
                spawn_vss_guard_for_app(&app, &state);
            }
        } else {
            state.vss_guard_active.store(false, Ordering::SeqCst);
            stop_vss_worker_flag();
        }
    }

    if let Some(pm) = patch.process_monitor_enabled {
        if pm {
            if !state.process_monitor_active.swap(true, Ordering::SeqCst) {
                start_process_monitor(app.clone(), Arc::clone(&state));
            }
        } else {
            state.process_monitor_active.store(false, Ordering::SeqCst);
        }
    }

    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(updated)
}

#[tauri::command]
fn add_scan_exclusion(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<ProtectionSettings, String> {
    let trimmed = path.trim().to_string();
    if trimmed.is_empty() {
        return Err("Путь исключения не может быть пустым".to_string());
    }
    let mut exclusions = state.get_settings().scan_exclusions;
    if !exclusions.iter().any(|x| x.eq_ignore_ascii_case(&trimmed)) {
        exclusions.push(trimmed.clone());
    }
    let updated = state.update_settings(ProtectionSettingsPatch {
        scan_exclusions: Some(exclusions),
        ..Default::default()
    })?;
    state.push_log("info", &format!("Добавлено исключение сканера: {trimmed}"));
    Ok(updated)
}

#[tauri::command]
fn remove_scan_exclusion(
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<ProtectionSettings, String> {
    let trimmed = path.trim();
    let mut exclusions = state.get_settings().scan_exclusions;
    exclusions.retain(|x| !x.eq_ignore_ascii_case(trimmed));
    let updated = state.update_settings(ProtectionSettingsPatch {
        scan_exclusions: Some(exclusions),
        ..Default::default()
    })?;
    state.push_log("info", &format!("Удалено исключение сканера: {trimmed}"));
    Ok(updated)
}

#[tauri::command]
async fn inspect_file_locks(path: String) -> Result<FileLockReport, String> {
    tokio::task::spawn_blocking(move || unlocker::inspect_file_locks(path))
        .await
        .map_err(|e| format!("Ошибка потока анализа блокировок файла: {e}"))?
}

#[tauri::command]
async fn unlock_file_processes(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    path: String,
    pids: Vec<u32>,
) -> Result<UnlockFileResult, String> {
    let st = Arc::clone(&state);
    let res = tokio::task::spawn_blocking(move || {
        unlocker::unlock_file_processes(Some(&st), path, pids)
    })
    .await
    .map_err(|e| format!("Ошибка потока разблокировки файла: {e}"))??;

    if let Ok(mut latest) = state.list_events(Some(EventFilter {
        category: Some(EventCategory::FileUnlocker),
        limit: Some(1),
        ..Default::default()
    })) {
        if let Some(ev) = latest.pop() {
            let _ = app.emit("event-log-added", ev);
        }
    }
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(res)
}

#[tauri::command]
async fn unlock_file_all(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    path: String,
) -> Result<UnlockFileResult, String> {
    let st = Arc::clone(&state);
    let res = tokio::task::spawn_blocking(move || unlocker::unlock_file_all(Some(&st), path))
        .await
        .map_err(|e| format!("Ошибка потока разблокировки файла: {e}"))??;

    if let Ok(mut latest) = state.list_events(Some(EventFilter {
        category: Some(EventCategory::FileUnlocker),
        limit: Some(1),
        ..Default::default()
    })) {
        if let Some(ev) = latest.pop() {
            let _ = app.emit("event-log-added", ev);
        }
    }
    let _ = app.emit("stats-updated", state.get_statistics());
    Ok(res)
}

#[tauri::command]
async fn pick_file_dialog() -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(unlocker::pick_file_dialog)
        .await
        .map_err(|e| format!("Ошибка потока диалога выбора файла: {e}"))?
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let shared_state = Arc::new(AppState::new());

    tauri::Builder::default()
        .manage(Arc::clone(&shared_state))
        .setup(move |app| {
            let handle = app.handle().clone();
            let state_for_etw = Arc::clone(&shared_state);
            let state_for_tray = Arc::clone(&shared_state);
            let settings = state_for_etw.get_settings();

            // System Tray Icon + Menu
            if let Ok(open_i) =
                MenuItem::with_id(app, "open", "Открыть HoneyShield", true, None::<&str>)
            {
                if let Ok(quit_i) = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>) {
                    if let Ok(menu) = Menu::with_items(app, &[&open_i, &quit_i]) {
                        let mut builder = TrayIconBuilder::new()
                            .menu(&menu)
                            .tooltip("HoneyShield — Антивирус-ловушка")
                            .on_menu_event(move |app, event| match event.id.as_ref() {
                                "open" => {
                                    if let Some(w) = app.get_webview_window("main") {
                                        let _ = w.show();
                                        let _ = w.set_focus();
                                    }
                                }
                                "quit" => {
                                    stop_clipper_worker_flag();
                                    stop_vss_worker_flag();
                                    state_for_tray.shutdown();
                                    stop_etw_monitor();
                                    app.exit(0);
                                }
                                _ => {}
                            })
                            .on_tray_icon_event(|tray, event| {
                                if let TrayIconEvent::Click {
                                    button: MouseButton::Left,
                                    button_state: MouseButtonState::Up,
                                    ..
                                } = event
                                {
                                    if let Some(w) = tray.app_handle().get_webview_window("main") {
                                        let _ = w.show();
                                        let _ = w.set_focus();
                                    }
                                }
                            });
                        if let Some(icon) = app.default_window_icon() {
                            builder = builder.icon(icon.clone());
                        }
                        let _ = builder.build(app);
                    }
                }
            }

            // Start Clipper Guard (respecting persisted settings)
            if settings.clipper_guard_enabled {
                state_for_etw
                    .clipper_guard_active
                    .store(true, Ordering::Relaxed);
                spawn_clipper_guard_for_app(&handle, &state_for_etw);
            } else {
                state_for_etw
                    .clipper_guard_active
                    .store(false, Ordering::Relaxed);
            }

            // Start VSS Guard (respecting persisted settings)
            if settings.vss_guard_enabled {
                state_for_etw
                    .vss_guard_active
                    .store(true, Ordering::Relaxed);
                spawn_vss_guard_for_app(&handle, &state_for_etw);
            } else {
                state_for_etw
                    .vss_guard_active
                    .store(false, Ordering::Relaxed);
            }

            // Start ReadDirectoryChangesW Decoy Watcher (PID-less unprivileged/companion trap)
            {
                let h_fs = handle.clone();
                let s_fs = Arc::clone(&state_for_etw);
                start_fs_decoy_watcher(
                    Arc::clone(&state_for_etw),
                    Arc::new(move |decoy_path| {
                        let a = h_fs.clone();
                        let s = Arc::clone(&s_fs);
                        std::thread::spawn(move || {
                            let _ = execute_decoy_auto_response(
                                Some(&a),
                                &s,
                                None,
                                decoy_path,
                                TrapSource::FileWatcher,
                            );
                        });
                    }),
                );
            }

            // Start HKCU Registry Trap Watcher
            decoy::start_registry_trap_watcher(
                Arc::clone(&state_for_etw),
                make_reg_hit_callback(&handle, &state_for_etw),
            );

            // Start Named Pipe Traps (exact client PID capture even without Admin)
            decoy::start_default_named_pipe_traps(
                Arc::clone(&state_for_etw),
                make_pipe_hit_callback(&handle, &state_for_etw),
            );

            // Start Process Monitor if enabled in settings
            if settings.process_monitor_enabled {
                state_for_etw
                    .process_monitor_active
                    .store(true, Ordering::Relaxed);
                start_process_monitor(handle.clone(), Arc::clone(&state_for_etw));
            }

            // Background Auto-Update check (only when enabled)
            if state_for_etw.auto_update.load(Ordering::Relaxed) {
                let s_upd = Arc::clone(&state_for_etw);
                let a_upd = handle.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(6));
                    if !s_upd.auto_update.load(Ordering::Relaxed) {
                        return;
                    }
                    let current = env!("CARGO_PKG_VERSION");
                    if let Ok(info) = updater::check_latest_release(current) {
                        if info.update_available {
                            s_upd.push_log(
                                "info",
                                &format!("Найдено обновление HoneyShield v{}", info.latest_version),
                            );
                            let _ = a_upd.emit("update-available", info);
                        }
                    }
                });
            }

            if state_for_etw.is_admin && settings.etw_enabled_on_start {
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
                    state_for_etw.push_log(
                        "info",
                        "HoneyShield запущен: ETW, WFP, FS/Registry/Pipe-ловушки, Clipper Guard и VSS Guard активны",
                    );
                }
            } else if state_for_etw.is_admin {
                state_for_etw.push_log(
                    "info",
                    "HoneyShield запущен (автозапуск ETW отключён в настройках); системные ловушки активны",
                );
            } else {
                state_for_etw.push_log(
                    "warn",
                    "Запуск без прав администратора: ETW-монитор и WFP ограничены; активны FS Watcher, Registry и NamedPipe ловушки",
                );
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            } else if let tauri::WindowEvent::Destroyed = event {
                stop_clipper_worker_flag();
                stop_vss_worker_flag();
                window.app_handle().state::<Arc<AppState>>().shutdown();
                stop_etw_monitor();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_protection_status,
            toggle_etw_monitor,
            toggle_clipper_guard,
            toggle_vss_guard,
            set_trust_signed,
            list_decoys,
            add_custom_decoy,
            remove_decoy,
            redeploy_decoys,
            set_decoy_enabled,
            set_decoy_category_enabled,
            verify_decoys,
            simulate_decoy_trigger,
            list_quarantine,
            delete_quarantine_item,
            restore_quarantine_item,
            list_wfp_blocks,
            unblock_wfp,
            block_process_wfp,
            list_live_connections,
            list_logs,
            list_allowlist,
            add_allowlist_entry,
            remove_allowlist_entry,
            export_logs,
            set_auto_update,
            check_for_updates,
            install_update,
            run_yara_scan,
            quarantine_scanned_file,
            run_protection_self_test,
            scan_running_processes,
            toggle_process_monitor,
            terminate_and_quarantine_process,
            scan_startup_entries,
            disable_startup_entry,
            list_events,
            clear_events,
            export_events,
            get_statistics,
            get_settings,
            update_settings,
            add_scan_exclusion,
            remove_scan_exclusion,
            inspect_file_locks,
            unlock_file_processes,
            unlock_file_all,
            pick_file_dialog,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
