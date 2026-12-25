use crate::decoy::{
    create_custom_decoy, create_default_decoys_filtered, delete_windows_credential_trap,
};
use crate::models::{
    ActivityLogEntry, DecoyCategory, DecoyEntry, DecoyKind, DecoyStatus, EventCategory,
    EventFilter, EventLogEntry, EventSeverity, ProtectionSettings, ProtectionSettingsPatch,
    ProtectionStats, ProtectionStatus, QuarantineItem, QuarantineStatus, WfpBlockEntry,
};
use crate::response::wfp_blocker;
use crate::storage::{infer_category_from_message, EventStore};
use serde::{de::DeserializeOwned, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub struct AppState {
    pub data_dir: PathBuf,
    pub is_admin: bool,
    pub etw_running: Arc<AtomicBool>,
    pub wfp_active: Arc<AtomicBool>,
    pub clipper_guard_active: Arc<AtomicBool>,
    pub clipper_blocked_count: Arc<AtomicUsize>,
    pub vss_guard_active: Arc<AtomicBool>,
    pub process_monitor_active: Arc<AtomicBool>,
    pub clipper_thread_gen: Arc<AtomicU64>,
    pub vss_thread_gen: Arc<AtomicU64>,
    pub process_thread_gen: Arc<AtomicU64>,
    pub system_trap_shutdown: Arc<AtomicBool>,
    pub trust_signed: Arc<AtomicBool>,
    pub auto_quarantine: Arc<AtomicBool>,
    pub auto_update: Arc<AtomicBool>,
    pub storage: Arc<EventStore>,
    pub settings: Arc<Mutex<ProtectionSettings>>,
    pub decoys: Arc<Mutex<Vec<DecoyEntry>>>,
    pub decoy_paths_lower: Arc<RwLock<Vec<String>>>,
    pub suppressed_decoy_ops: Arc<Mutex<HashMap<String, Instant>>>,
    pub quarantine: Arc<Mutex<Vec<QuarantineItem>>>,
    pub wfp_blocks: Arc<Mutex<Vec<WfpBlockEntry>>>,
    pub allowlist: Arc<Mutex<Vec<String>>>,
    pub active_pids_handling: Arc<Mutex<HashSet<u32>>>,
    pub logs: Arc<Mutex<Vec<ActivityLogEntry>>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        let data_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("G:\\Projects\\HoneyShield\\data"))
            .join("HoneyShield");
        let state = Self::new_with_data_dir(data_dir);
        let _ = state.reconcile_default_decoys();
        state
    }

    pub fn new_with_data_dir(data_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let is_admin = check_is_admin();

        let storage = Arc::new(
            EventStore::open(&data_dir.join("honeyshield.db"))
                .or_else(|_| EventStore::open_in_memory())
                .expect("Failed to initialize HoneyShield EventStore"),
        );

        let settings_loaded = load_settings(&data_dir.join("config.json"));
        // Persist normalized settings on startup if config.json didn't exist yet
        if !data_dir.join("config.json").exists() {
            save_json(&data_dir.join("config.json"), &settings_loaded);
        }

        let mut decoys: Vec<DecoyEntry> = load_json(&data_dir.join("decoys.json")).unwrap_or_default();
        normalize_loaded_decoys(&mut decoys);

        let paths_lower = collect_active_file_decoy_paths(&decoys);

        let quarantine: Vec<QuarantineItem> =
            load_json(&data_dir.join("quarantine.json")).unwrap_or_default();
        let wfp_blocks: Vec<WfpBlockEntry> =
            load_json(&data_dir.join("wfp_blocks.json")).unwrap_or_default();
        let allowlist: Vec<String> =
            load_json(&data_dir.join("allowlist.json")).unwrap_or_default();

        let legacy_logs: Vec<ActivityLogEntry> =
            load_json(&data_dir.join("logs.json")).unwrap_or_default();
        if !legacy_logs.is_empty() {
            let _ = storage.migrate_legacy_logs(&legacy_logs);
        }
        let logs = storage
            .list_legacy_activity_logs(200)
            .unwrap_or(legacy_logs);

        Self {
            data_dir,
            is_admin,
            etw_running: Arc::new(AtomicBool::new(false)),
            wfp_active: Arc::new(AtomicBool::new(is_admin)),
            clipper_guard_active: Arc::new(AtomicBool::new(settings_loaded.clipper_guard_enabled)),
            clipper_blocked_count: Arc::new(AtomicUsize::new(0)),
            vss_guard_active: Arc::new(AtomicBool::new(settings_loaded.vss_guard_enabled)),
            process_monitor_active: Arc::new(AtomicBool::new(false)),
            clipper_thread_gen: Arc::new(AtomicU64::new(0)),
            vss_thread_gen: Arc::new(AtomicU64::new(0)),
            process_thread_gen: Arc::new(AtomicU64::new(0)),
            system_trap_shutdown: Arc::new(AtomicBool::new(false)),
            trust_signed: Arc::new(AtomicBool::new(settings_loaded.trust_signed_microsoft)),
            auto_quarantine: Arc::new(AtomicBool::new(settings_loaded.auto_quarantine)),
            auto_update: Arc::new(AtomicBool::new(settings_loaded.auto_update)),
            storage,
            settings: Arc::new(Mutex::new(settings_loaded)),
            decoys: Arc::new(Mutex::new(decoys)),
            decoy_paths_lower: Arc::new(RwLock::new(paths_lower)),
            suppressed_decoy_ops: Arc::new(Mutex::new(HashMap::new())),
            quarantine: Arc::new(Mutex::new(quarantine)),
            wfp_blocks: Arc::new(Mutex::new(wfp_blocks)),
            allowlist: Arc::new(Mutex::new(allowlist)),
            active_pids_handling: Arc::new(Mutex::new(HashSet::new())),
            logs: Arc::new(Mutex::new(logs)),
        }
    }

    pub fn suppress_decoy_path(&self, path: &str, duration_ms: u64) {
        let now = Instant::now();
        let deadline = now + Duration::from_millis(duration_ms.max(50));
        let norm = normalize_path_key(path);
        let canon = fs::canonicalize(path)
            .ok()
            .map(|p| normalize_path_key(&p.to_string_lossy()));

        if let Ok(mut map) = self.suppressed_decoy_ops.lock() {
            map.retain(|_, exp| *exp > now);
            if !norm.is_empty() {
                map.insert(norm, deadline);
            }
            if let Some(c) = canon {
                if !c.is_empty() {
                    map.insert(c, deadline);
                }
            }
        }
    }

    pub fn is_decoy_path_suppressed(&self, path: &str) -> bool {
        let now = Instant::now();
        let norm = normalize_path_key(path);
        if norm.is_empty() {
            return false;
        }
        let canon = fs::canonicalize(path)
            .ok()
            .map(|p| normalize_path_key(&p.to_string_lossy()));

        if let Ok(mut map) = self.suppressed_decoy_ops.lock() {
            map.retain(|_, exp| *exp > now);
            if map.get(&norm).map(|exp| *exp > now).unwrap_or(false) {
                return true;
            }
            if let Some(ref c) = canon {
                if map.get(c).map(|exp| *exp > now).unwrap_or(false) {
                    return true;
                }
            }
            for (k, exp) in map.iter() {
                if *exp > now && (norm == *k || norm.starts_with(&format!("{k}\\"))) {
                    return true;
                }
            }
        }
        false
    }

    pub fn record_event(&self, entry: EventLogEntry) {
        let _ = self.storage.insert_event(&entry);
        if let Ok(mut logs) = self.logs.lock() {
            logs.insert(
                0,
                ActivityLogEntry {
                    timestamp: entry.timestamp,
                    level: match entry.severity {
                        EventSeverity::Critical => "critical".to_string(),
                        EventSeverity::High => "error".to_string(),
                        EventSeverity::Warning => "warn".to_string(),
                        EventSeverity::Info => "info".to_string(),
                    },
                    message: entry.message,
                },
            );
            if logs.len() > 200 {
                logs.truncate(200);
            }
        }
    }

    pub fn push_log(&self, level: &str, message: &str) {
        let severity = EventSeverity::from_str_lossy(level);
        let category = infer_category_from_message(message);
        let entry = EventLogEntry::new(severity, category, category_title(category), message);
        self.record_event(entry);
    }

    pub fn list_events(&self, filter: Option<EventFilter>) -> Result<Vec<EventLogEntry>, String> {
        self.storage.list_events(&filter.unwrap_or_default())
    }

    pub fn clear_events(&self) -> Result<(), String> {
        self.storage.clear_events()?;
        if let Ok(mut logs) = self.logs.lock() {
            logs.clear();
        }
        Ok(())
    }

    pub fn export_events(&self, format: Option<String>) -> Result<String, String> {
        self.storage
            .export_events(&self.data_dir, format.as_deref())
    }

    pub fn get_statistics(&self) -> ProtectionStats {
        let (active_decoys, total_decoys) = self
            .decoys
            .lock()
            .map(|d| {
                let total = d.len();
                let active = d
                    .iter()
                    .filter(|x| x.enabled && x.status == DecoyStatus::Active)
                    .count();
                (active, total)
            })
            .unwrap_or((0, 0));

        self.storage
            .get_stats(active_decoys, total_decoys)
            .unwrap_or(ProtectionStats {
                active_decoys_count: active_decoys,
                total_decoys_count: total_decoys,
                ..Default::default()
            })
    }

    pub fn get_settings(&self) -> ProtectionSettings {
        self.settings
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn update_settings(
        &self,
        patch: ProtectionSettingsPatch,
    ) -> Result<ProtectionSettings, String> {
        let updated = {
            let mut guard = self
                .settings
                .lock()
                .map_err(|_| "Не удалось заблокировать настройки".to_string())?;
            patch.apply_to(&mut guard);
            self.trust_signed
                .store(guard.trust_signed_microsoft, Ordering::Relaxed);
            self.auto_quarantine
                .store(guard.auto_quarantine, Ordering::Relaxed);
            self.auto_update
                .store(guard.auto_update, Ordering::Relaxed);
            save_json(&self.data_dir.join("config.json"), &*guard);
            guard.clone()
        };
        Ok(updated)
    }

    pub fn sync_decoy_paths(&self) {
        if let (Ok(decoys), Ok(mut paths)) = (self.decoys.lock(), self.decoy_paths_lower.write()) {
            *paths = collect_active_file_decoy_paths(&decoys);
            save_json(&self.data_dir.join("decoys.json"), &*decoys);
        }
    }

    pub fn get_status(&self) -> ProtectionStatus {
        let decoys_guard = self.decoys.lock().ok();
        let total_decoys = decoys_guard.as_ref().map(|d| d.len()).unwrap_or(0);
        let active_decoys = decoys_guard
            .as_ref()
            .map(|d| {
                d.iter()
                    .filter(|x| x.enabled && x.status == DecoyStatus::Active)
                    .count()
            })
            .unwrap_or(0);
        let triggered_count = decoys_guard
            .as_ref()
            .map(|d| d.iter().map(|x| x.trigger_count as usize).sum())
            .unwrap_or(0);
        let quarantine_count = self
            .quarantine
            .lock()
            .map(|q| {
                q.iter()
                    .filter(|x| x.status == QuarantineStatus::Quarantined)
                    .count()
            })
            .unwrap_or(0);
        let wfp_blocks_count = self.wfp_blocks.lock().map(|w| w.len()).unwrap_or(0);
        let settings = self.get_settings();
        let stats = self
            .storage
            .get_stats(active_decoys, total_decoys)
            .unwrap_or(ProtectionStats {
                active_decoys_count: active_decoys,
                total_decoys_count: total_decoys,
                ..Default::default()
            });

        ProtectionStatus {
            is_admin: self.is_admin,
            etw_active: self.etw_running.load(Ordering::Relaxed),
            wfp_active: self.wfp_active.load(Ordering::Relaxed),
            clipper_guard_active: self.clipper_guard_active.load(Ordering::Relaxed),
            clipper_blocked_count: self.clipper_blocked_count.load(Ordering::Relaxed),
            vss_guard_active: self.vss_guard_active.load(Ordering::Relaxed),
            active_decoys,
            triggered_count,
            quarantine_count,
            wfp_blocks_count,
            trust_signed_microsoft: self.trust_signed.load(Ordering::Relaxed),
            auto_quarantine: self.auto_quarantine.load(Ordering::Relaxed),
            auto_update: self.auto_update.load(Ordering::Relaxed),
            data_dir: self.data_dir.to_string_lossy().to_string(),
            process_monitor_active: self.process_monitor_active.load(Ordering::Relaxed),
            total_decoys,
            auto_response_enabled: settings.auto_response_enabled,
            stats,
        }
    }

    pub fn set_auto_update(&self, enable: bool) {
        self.auto_update.store(enable, Ordering::Relaxed);
        if let Ok(mut guard) = self.settings.lock() {
            guard.auto_update = enable;
            save_json(&self.data_dir.join("config.json"), &*guard);
        }
        self.push_log(
            "info",
            if enable {
                "Автообновление HoneyShield включено"
            } else {
                "Автообновление HoneyShield выключено"
            },
        );
    }

    pub fn set_trust_signed(&self, trust: bool) {
        self.trust_signed.store(trust, Ordering::Relaxed);
        if let Ok(mut guard) = self.settings.lock() {
            guard.trust_signed_microsoft = trust;
            save_json(&self.data_dir.join("config.json"), &*guard);
        }
    }

    pub fn add_custom_decoy(
        &self,
        path: String,
        name: Option<String>,
    ) -> Result<DecoyEntry, String> {
        let trimmed = path.trim().to_string();
        if trimmed.is_empty() {
            return Err("Путь к приманке не может быть пустым".to_string());
        }
        if Path::new(&trimmed).is_dir() {
            return Err("Укажите путь к файлу, а не к папке".to_string());
        }

        let norm_new = normalize_path_key(&trimmed);
        if let Ok(decoys) = self.decoys.lock() {
            if decoys.iter().any(|d| normalize_path_key(&d.path) == norm_new) {
                return Err("Приманка с таким путём уже существует".to_string());
            }
        }

        self.suppress_decoy_path(&trimmed, 3000);
        let entry = create_custom_decoy(&trimmed, name)?;
        if let Ok(mut decoys) = self.decoys.lock() {
            if decoys.iter().any(|d| normalize_path_key(&d.path) == norm_new) {
                return Err("Приманка с таким путём уже существует".to_string());
            }
            decoys.push(entry.clone());
        }
        self.sync_decoy_paths();
        self.push_log(
            "info",
            &format!("Добавлена пользовательская приманка: {}", entry.path),
        );
        Ok(entry)
    }

    pub fn remove_decoy(&self, id: &str) -> Result<(), String> {
        let mut removed_item: Option<DecoyEntry> = None;
        if let Ok(mut decoys) = self.decoys.lock() {
            if let Some(pos) = decoys.iter().position(|d| d.id == id) {
                removed_item = Some(decoys.remove(pos));
            }
        }
        if let Some(removed) = removed_item {
            if removed.kind == DecoyKind::CredentialManager || removed.is_credential {
                delete_windows_credential_trap(&removed.path);
            } else if removed.kind == DecoyKind::File {
                self.suppress_decoy_path(&removed.path, 3000);
                let _ = fs::remove_file(&removed.path);
            }
        }
        self.sync_decoy_paths();
        Ok(())
    }

    pub fn set_decoy_enabled(&self, id: &str, enabled: bool) -> Result<DecoyEntry, String> {
        let updated = {
            let mut decoys = self
                .decoys
                .lock()
                .map_err(|_| "Не удалось заблокировать список приманок".to_string())?;
            let entry = decoys
                .iter_mut()
                .find(|d| d.id == id)
                .ok_or_else(|| format!("Приманка с ID {id} не найдена"))?;
            entry.enabled = enabled;
            if entry.kind == DecoyKind::File {
                self.suppress_decoy_path(&entry.path, 2500);
            }
            entry.clone()
        };
        self.sync_decoy_paths();
        Ok(updated)
    }

    pub fn set_decoy_category_enabled(
        &self,
        category: DecoyCategory,
        enabled: bool,
    ) -> Result<Vec<DecoyEntry>, String> {
        let cat_name = serde_json::to_value(category)
            .ok()
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| format!("{category:?}"));

        if let Ok(mut settings) = self.settings.lock() {
            if enabled {
                settings
                    .disabled_decoy_categories
                    .retain(|c| !c.eq_ignore_ascii_case(&cat_name));
            } else if !settings
                .disabled_decoy_categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&cat_name))
            {
                settings.disabled_decoy_categories.push(cat_name);
            }
            save_json(&self.data_dir.join("config.json"), &*settings);
        }

        let updated = {
            let mut decoys = self
                .decoys
                .lock()
                .map_err(|_| "Не удалось заблокировать список приманок".to_string())?;
            for d in decoys.iter_mut() {
                if d.category == category {
                    d.enabled = enabled;
                    if d.kind == DecoyKind::File {
                        self.suppress_decoy_path(&d.path, 2500);
                    }
                }
            }
            decoys.clone()
        };
        self.sync_decoy_paths();
        Ok(updated)
    }

    pub fn reconcile_default_decoys(&self) -> Result<Vec<DecoyEntry>, String> {
        self.reconcile_default_decoys_with_options(true)
    }

    pub fn reconcile_default_decoys_with_options(
        &self,
        include_system_traps: bool,
    ) -> Result<Vec<DecoyEntry>, String> {
        self.suppress_decoy_path(&self.data_dir.join("Decoys").to_string_lossy(), 4000);
        self.suppress_decoy_path("hkcu\\software\\honeyshield\\traps", 4000);
        self.suppress_decoy_path("HKCU\\Software\\HoneyShield\\Traps\\WalletKeys", 4000);
        self.suppress_decoy_path("HKCU\\Software\\HoneyShield\\Traps\\CloudTokens", 4000);

        let disabled_cats = self.get_settings().disabled_decoy_categories;
        let disabled_paths: Vec<String> = self
            .decoys
            .lock()
            .map(|decoys| {
                decoys
                    .iter()
                    .filter(|d| !d.enabled)
                    .map(|d| d.path.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let defaults = create_default_decoys_filtered(
            &self.data_dir,
            include_system_traps,
            &disabled_cats,
            &disabled_paths,
        )?;

        if let Ok(mut decoys) = self.decoys.lock() {
            normalize_loaded_decoys(&mut decoys);
            for mut def in defaults {
                let cat_str = serde_json::to_value(def.category)
                    .ok()
                    .and_then(|v| v.as_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| format!("{:?}", def.category));
                let is_cat_disabled = disabled_cats
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&cat_str));

                if let Some(existing) = decoys
                    .iter_mut()
                    .find(|d| d.path.eq_ignore_ascii_case(&def.path))
                {
                    // Preserve user enabled/status/trigger_count/last_triggered_at/id
                    if existing.description.is_empty() && !def.description.is_empty() {
                        existing.description = def.description;
                    }
                    if existing.kind == DecoyKind::File && def.kind != DecoyKind::File {
                        existing.kind = def.kind;
                    }
                } else {
                    if is_cat_disabled {
                        def.enabled = false;
                    }
                    if def.kind == DecoyKind::File {
                        self.suppress_decoy_path(&def.path, 3000);
                    }
                    decoys.push(def);
                }
            }
        }
        self.sync_decoy_paths();
        Ok(self.decoys.lock().map(|d| d.clone()).unwrap_or_default())
    }

    pub fn redeploy_default_decoys(&self) -> Result<Vec<DecoyEntry>, String> {
        let entries = self.reconcile_default_decoys()?;
        self.push_log("info", "Приманки для стиллеров проверены и обновлены");
        Ok(entries)
    }

    pub fn save_quarantine(&self) {
        if let Ok(q) = self.quarantine.lock() {
            save_json(&self.data_dir.join("quarantine.json"), &*q);
        }
    }

    pub fn save_wfp_blocks(&self) {
        if let Ok(w) = self.wfp_blocks.lock() {
            save_json(&self.data_dir.join("wfp_blocks.json"), &*w);
        }
    }

    pub fn unblock_wfp_entry(&self, id: &str) -> Result<(), String> {
        let mut removed_ids = Vec::new();
        if let Ok(mut blocks) = self.wfp_blocks.lock() {
            if let Some(pos) = blocks.iter().position(|b| b.id == id) {
                let item = blocks.remove(pos);
                removed_ids = item.filter_ids;
                self.push_log(
                    "info",
                    &format!("Снята WFP-блокировка сети для {}", item.exe_path),
                );
            }
        }
        wfp_blocker::unblock_app_network(&removed_ids)?;
        self.save_wfp_blocks();
        Ok(())
    }

    pub fn list_allowlist(&self) -> Vec<String> {
        self.allowlist.lock().map(|a| a.clone()).unwrap_or_default()
    }

    pub fn add_allowlist_entry(&self, path: String) -> Result<Vec<String>, String> {
        let trimmed = path.trim().to_string();
        if trimmed.is_empty() {
            return Err("Путь для исключения не может быть пустым".to_string());
        }
        let updated = {
            let mut al = self
                .allowlist
                .lock()
                .map_err(|_| "Не удалось заблокировать список исключений".to_string())?;
            if !al.iter().any(|x| x.eq_ignore_ascii_case(&trimmed)) {
                al.push(trimmed.clone());
                save_json(&self.data_dir.join("allowlist.json"), &*al);
            }
            al.clone()
        };
        self.push_log("info", &format!("Добавлено в исключения: {trimmed}"));
        Ok(updated)
    }

    pub fn remove_allowlist_entry(&self, path: String) -> Result<Vec<String>, String> {
        let trimmed = path.trim();
        let updated = {
            let mut al = self
                .allowlist
                .lock()
                .map_err(|_| "Не удалось заблокировать список исключений".to_string())?;
            al.retain(|x| !x.eq_ignore_ascii_case(trimmed));
            save_json(&self.data_dir.join("allowlist.json"), &*al);
            al.clone()
        };
        self.push_log("info", &format!("Удалено из исключений: {trimmed}"));
        Ok(updated)
    }

    pub fn export_logs(&self) -> Result<String, String> {
        self.storage.export_events(&self.data_dir, Some("json"))
    }

    pub fn shutdown(&self) {
        self.etw_running.store(false, Ordering::Relaxed);
        self.clipper_guard_active.store(false, Ordering::Relaxed);
        self.vss_guard_active.store(false, Ordering::Relaxed);
        self.process_monitor_active.store(false, Ordering::Relaxed);
        self.system_trap_shutdown.store(true, Ordering::Relaxed);
        self.sync_decoy_paths();
        self.save_quarantine();
        self.save_wfp_blocks();
        if let Ok(settings) = self.settings.lock() {
            save_json(&self.data_dir.join("config.json"), &*settings);
        }
    }
}

fn collect_active_file_decoy_paths(decoys: &[DecoyEntry]) -> Vec<String> {
    decoys
        .iter()
        .filter(|d| d.enabled && d.kind == DecoyKind::File && !d.is_credential)
        .map(|d| d.path.to_lowercase())
        .collect()
}

fn normalize_loaded_decoys(decoys: &mut [DecoyEntry]) {
    for d in decoys.iter_mut() {
        if d.is_credential && d.kind == DecoyKind::File {
            d.kind = DecoyKind::CredentialManager;
        }
    }
}

fn normalize_path_key(path: &str) -> String {
    let trimmed = path.trim().replace('/', "\\").to_lowercase();
    if let Some(stripped) = trimmed.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        trimmed
    }
}

fn load_settings(path: &Path) -> ProtectionSettings {
    let Some(raw) = fs::read_to_string(path).ok() else {
        return ProtectionSettings::default();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return ProtectionSettings::default();
    };
    let mut settings: ProtectionSettings =
        serde_json::from_value(val.clone()).unwrap_or_default();

    // Backward-compatible migration for legacy config.json with `trust_signed`
    if val.get("trust_signed_microsoft").is_none() {
        if let Some(legacy_trust) = val.get("trust_signed").and_then(|v| v.as_bool()) {
            settings.trust_signed_microsoft = legacy_trust;
        }
    }
    settings
}

fn category_title(cat: EventCategory) -> &'static str {
    match cat {
        EventCategory::DecoyTrigger => "Срабатывание приманки",
        EventCategory::ProcessMonitor => "Монитор процессов",
        EventCategory::StartupCheck => "Проверка автозагрузки",
        EventCategory::Scanner => "Сканер YARA-X",
        EventCategory::Quarantine => "Карантин",
        EventCategory::NetworkWfp => "WFP Брандмауэр",
        EventCategory::ClipperGuard => "Защита буфера обмена",
        EventCategory::VssGuard => "Защита теневых копий",
        EventCategory::FileUnlocker => "Разблокировщик файлов",
        EventCategory::System => "Система защиты",
    }
}

pub fn load_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_json<T: Serialize>(path: &Path, data: &T) {
    if let Ok(json) = serde_json::to_string_pretty(data) {
        let tmp_name = format!(
            "{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("honeyshield")
        );
        let tmp_path = path.with_file_name(tmp_name);
        if fs::write(&tmp_path, &json).is_ok() {
            if fs::rename(&tmp_path, path).is_err() {
                let _ = fs::remove_file(&tmp_path);
                let _ = fs::write(path, json);
            }
        } else {
            let _ = fs::write(path, json);
        }
    }
}

fn check_is_admin() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_app_state_isolated_settings_and_suppression() {
        let dir = std::env::temp_dir().join(format!("hs_state_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        // Seed legacy config.json
        fs::write(
            dir.join("config.json"),
            r#"{"auto_update": false, "trust_signed": false}"#,
        )
        .unwrap();

        let state = AppState::new_with_data_dir(dir.clone());
        let st = state.get_status();
        assert!(!st.auto_update);
        assert!(!st.trust_signed_microsoft);

        state
            .update_settings(ProtectionSettingsPatch {
                process_risk_threshold: Some(65),
                scan_exclusions: Some(vec!["C:\\Safe\\".to_string()]),
                ..Default::default()
            })
            .unwrap();

        let reloaded = AppState::new_with_data_dir(dir.clone());
        let s2 = reloaded.get_settings();
        assert_eq!(s2.process_risk_threshold, 65);
        assert_eq!(s2.scan_exclusions, vec!["C:\\Safe\\".to_string()]);

        reloaded.suppress_decoy_path("C:\\Decoys\\Login Data", 2000);
        assert!(reloaded.is_decoy_path_suppressed("c:/decoys/login data"));
        assert!(!reloaded.is_decoy_path_suppressed("c:/decoys/other.txt"));

        let _ = fs::remove_dir_all(&dir);
    }
}
