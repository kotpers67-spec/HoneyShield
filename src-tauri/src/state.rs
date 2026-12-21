use crate::decoy::{create_custom_decoy, create_default_decoys, delete_windows_credential_trap};
use crate::models::{
    ActivityLogEntry, DecoyEntry, DecoyStatus, ProtectionStatus, QuarantineItem, QuarantineStatus,
    WfpBlockEntry,
};
use crate::response::wfp_blocker;
use chrono::Utc;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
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
    pub trust_signed: Arc<AtomicBool>,
    pub auto_quarantine: Arc<AtomicBool>,
    pub auto_update: Arc<AtomicBool>,
    pub decoys: Arc<Mutex<Vec<DecoyEntry>>>,
    pub decoy_paths_lower: Arc<RwLock<Vec<String>>>,
    pub quarantine: Arc<Mutex<Vec<QuarantineItem>>>,
    pub wfp_blocks: Arc<Mutex<Vec<WfpBlockEntry>>>,
    pub allowlist: Arc<Mutex<Vec<String>>>,
    pub active_pids_handling: Arc<Mutex<HashSet<u32>>>,
    pub logs: Arc<Mutex<Vec<ActivityLogEntry>>>,
}

impl AppState {
    pub fn new() -> Self {
        let data_dir = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("H:\\Projects\\HoneyShield\\data"))
            .join("HoneyShield");
        let _ = fs::create_dir_all(&data_dir);

        let is_admin = check_is_admin();

        let mut decoys: Vec<DecoyEntry> = load_json(&data_dir.join("decoys.json")).unwrap_or_default();
        if decoys.is_empty() {
            if let Ok(created) = create_default_decoys(&data_dir) {
                decoys = created;
                save_json(&data_dir.join("decoys.json"), &decoys);
            }
        }

        let paths_lower: Vec<String> = decoys
            .iter()
            .filter(|d| !d.is_credential)
            .map(|d| d.path.to_lowercase())
            .collect();

        let quarantine: Vec<QuarantineItem> =
            load_json(&data_dir.join("quarantine.json")).unwrap_or_default();
        let wfp_blocks: Vec<WfpBlockEntry> =
            load_json(&data_dir.join("wfp_blocks.json")).unwrap_or_default();
        let allowlist: Vec<String> =
            load_json(&data_dir.join("allowlist.json")).unwrap_or_default();
        let logs: Vec<ActivityLogEntry> =
            load_json(&data_dir.join("logs.json")).unwrap_or_default();
        let auto_update_saved: bool = load_json::<serde_json::Value>(&data_dir.join("config.json"))
            .and_then(|v| v.get("auto_update").and_then(|x| x.as_bool()))
            .unwrap_or(true);

        Self {
            data_dir,
            is_admin,
            etw_running: Arc::new(AtomicBool::new(false)),
            wfp_active: Arc::new(AtomicBool::new(is_admin)),
            clipper_guard_active: Arc::new(AtomicBool::new(true)),
            clipper_blocked_count: Arc::new(AtomicUsize::new(0)),
            vss_guard_active: Arc::new(AtomicBool::new(true)),
            trust_signed: Arc::new(AtomicBool::new(true)),
            auto_quarantine: Arc::new(AtomicBool::new(true)),
            auto_update: Arc::new(AtomicBool::new(auto_update_saved)),
            decoys: Arc::new(Mutex::new(decoys)),
            decoy_paths_lower: Arc::new(RwLock::new(paths_lower)),
            quarantine: Arc::new(Mutex::new(quarantine)),
            wfp_blocks: Arc::new(Mutex::new(wfp_blocks)),
            allowlist: Arc::new(Mutex::new(allowlist)),
            active_pids_handling: Arc::new(Mutex::new(HashSet::new())),
            logs: Arc::new(Mutex::new(logs)),
        }
    }

    pub fn push_log(&self, level: &str, message: &str) {
        if let Ok(mut logs) = self.logs.lock() {
            logs.insert(
                0,
                ActivityLogEntry {
                    timestamp: Utc::now().to_rfc3339(),
                    level: level.to_string(),
                    message: message.to_string(),
                },
            );
            if logs.len() > 200 {
                logs.truncate(200);
            }
            save_json(&self.data_dir.join("logs.json"), &*logs);
        }
    }

    pub fn sync_decoy_paths(&self) {
        if let (Ok(decoys), Ok(mut paths)) = (self.decoys.lock(), self.decoy_paths_lower.write()) {
            *paths = decoys
                .iter()
                .filter(|d| !d.is_credential)
                .map(|d| d.path.to_lowercase())
                .collect();
            save_json(&self.data_dir.join("decoys.json"), &*decoys);
        }
    }

    pub fn get_status(&self) -> ProtectionStatus {
        let decoys_guard = self.decoys.lock().ok();
        let active_decoys = decoys_guard
            .as_ref()
            .map(|d| d.iter().filter(|x| x.status == DecoyStatus::Active).count())
            .unwrap_or(0);
        let triggered_count = decoys_guard
            .as_ref()
            .map(|d| d.iter().map(|x| x.trigger_count as usize).sum())
            .unwrap_or(0);
        let quarantine_count = self
            .quarantine
            .lock()
            .map(|q| q.iter().filter(|x| x.status == QuarantineStatus::Quarantined).count())
            .unwrap_or(0);
        let wfp_blocks_count = self.wfp_blocks.lock().map(|w| w.len()).unwrap_or(0);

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
            trust_signed_microsoft: self.trust_signed.load(std::sync::atomic::Ordering::Relaxed),
            auto_quarantine: self.auto_quarantine.load(std::sync::atomic::Ordering::Relaxed),
            auto_update: self.auto_update.load(Ordering::Relaxed),
            data_dir: self.data_dir.to_string_lossy().to_string(),
        }
    }

    pub fn set_auto_update(&self, enable: bool) {
        self.auto_update.store(enable, Ordering::Relaxed);
        let cfg_path = self.data_dir.join("config.json");
        let mut cfg: serde_json::Value = load_json(&cfg_path).unwrap_or_else(|| serde_json::json!({}));
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("auto_update".to_string(), serde_json::Value::Bool(enable));
        }
        save_json(&cfg_path, &cfg);
        self.push_log(
            "info",
            if enable {
                "Автообновление HoneyShield включено"
            } else {
                "Автообновление HoneyShield выключено"
            },
        );
    }

    pub fn add_custom_decoy(&self, path: String, name: Option<String>) -> Result<DecoyEntry, String> {
        let entry = create_custom_decoy(&path, name)?;
        if let Ok(mut decoys) = self.decoys.lock() {
            decoys.push(entry.clone());
        }
        self.sync_decoy_paths();
        self.push_log("info", &format!("Добавлена пользовательская приманка: {}", entry.path));
        Ok(entry)
    }

    pub fn remove_decoy(&self, id: &str) -> Result<(), String> {
        if let Ok(mut decoys) = self.decoys.lock() {
            if let Some(pos) = decoys.iter().position(|d| d.id == id) {
                let removed = decoys.remove(pos);
                if removed.is_credential {
                    delete_windows_credential_trap(&removed.path);
                } else {
                    let _ = fs::remove_file(&removed.path);
                }
            }
        }
        self.sync_decoy_paths();
        Ok(())
    }

    pub fn redeploy_default_decoys(&self) -> Result<Vec<DecoyEntry>, String> {
        let defaults = create_default_decoys(&self.data_dir)?;
        if let Ok(mut decoys) = self.decoys.lock() {
            for def in defaults {
                if !decoys.iter().any(|d| d.path.eq_ignore_ascii_case(&def.path)) {
                    decoys.push(def);
                }
            }
        }
        self.sync_decoy_paths();
        self.push_log("info", "Приманки для стиллеров проверены и обновлены");
        Ok(self.decoys.lock().map(|d| d.clone()).unwrap_or_default())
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
                self.push_log("info", &format!("Снята WFP-блокировка сети для {}", item.exe_path));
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
        let logs = self
            .logs
            .lock()
            .map_err(|_| "Не удалось прочитать журнал".to_string())?
            .clone();
        let filename = format!("honeyshield-logs-{}.json", Utc::now().format("%Y%m%d-%H%M%S"));
        let export_path = self.data_dir.join(filename);
        let json = serde_json::to_string_pretty(&logs).map_err(|e| e.to_string())?;
        fs::write(&export_path, json).map_err(|e| e.to_string())?;
        Ok(export_path.to_string_lossy().to_string())
    }
}

pub fn load_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_json<T: Serialize>(path: &Path, data: &T) {
    if let Ok(json) = serde_json::to_string_pretty(data) {
        let _ = fs::write(path, json);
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
