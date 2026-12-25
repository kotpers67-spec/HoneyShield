use crate::models::{
    ActivityLogEntry, EventCategory, EventFilter, EventLogEntry, EventSeverity, ProtectionStats,
};
use chrono::Utc;
use rusqlite::{params, types::Value, Connection};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

pub struct EventStore {
    conn: Mutex<Connection>,
}

impl EventStore {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Ошибка создания каталога БД: {e}"))?;
        }
        let conn = Connection::open(db_path)
            .map_err(|e| format!("Ошибка открытия SQLite БД {}: {e}", db_path.display()))?;
        Self::init_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("Ошибка открытия SQLite in-memory БД: {e}"))?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=3000;
             PRAGMA synchronous=NORMAL;

             CREATE TABLE IF NOT EXISTS events (
                 id TEXT PRIMARY KEY,
                 timestamp TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 category TEXT NOT NULL,
                 title TEXT NOT NULL,
                 message TEXT NOT NULL,
                 process_name TEXT,
                 pid INTEGER,
                 target_path TEXT,
                 action_taken TEXT
             );

             CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
             CREATE INDEX IF NOT EXISTS idx_events_category ON events(category);
             CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

             CREATE TABLE IF NOT EXISTS stats (
                 key TEXT PRIMARY KEY,
                 value INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS stats_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("Ошибка инициализации схемы SQLite: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn insert_event(&self, entry: &EventLogEntry) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД событий".to_string())?;

        conn.execute(
            "INSERT OR REPLACE INTO events
             (id, timestamp, severity, category, title, message, process_name, pid, target_path, action_taken)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.id,
                entry.timestamp,
                entry.severity.as_str(),
                entry.category.as_str(),
                entry.title,
                entry.message,
                entry.process_name,
                entry.pid.map(|p| p as i64),
                entry.target_path,
                entry.action_taken,
            ],
        )
        .map_err(|e| format!("Ошибка записи события в SQLite: {e}"))?;

        conn.execute(
            "INSERT INTO stats_meta (key, value) VALUES ('last_event_at', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![entry.timestamp],
        )
        .map_err(|e| format!("Ошибка обновления last_event_at: {e}"))?;

        Ok(())
    }

    pub fn list_events(&self, filter: &EventFilter) -> Result<Vec<EventLogEntry>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД событий".to_string())?;

        let mut conditions: Vec<String> = Vec::new();
        let mut bind_values: Vec<Value> = Vec::new();

        if let Some(sev) = filter.severity {
            conditions.push("severity = ?".to_string());
            bind_values.push(Value::Text(sev.as_str().to_string()));
        }

        if let Some(cat) = filter.category {
            conditions.push("category = ?".to_string());
            bind_values.push(Value::Text(cat.as_str().to_string()));
        }

        if let Some(ref raw_search) = filter.search {
            let trimmed = raw_search.trim();
            if !trimmed.is_empty() {
                let escaped = trimmed
                    .to_lowercase()
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_");
                let pattern = format!("%{escaped}%");
                conditions.push(
                    "(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(message) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(process_name, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(target_path, '')) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(action_taken, '')) LIKE ? ESCAPE '\\')"
                        .to_string(),
                );
                for _ in 0..5 {
                    bind_values.push(Value::Text(pattern.clone()));
                }
            }
        }

        let limit = filter.limit.unwrap_or(200).clamp(1, 1000) as i64;
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let sql = format!(
            "SELECT id, timestamp, severity, category, title, message, process_name, pid, target_path, action_taken
             FROM events
             {where_clause}
             ORDER BY timestamp DESC, rowid DESC
             LIMIT ?"
        );
        bind_values.push(Value::Integer(limit));

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("Ошибка подготовки запроса событий: {e}"))?;

        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_values.iter()), |row| {
                let sev_str: String = row.get(2)?;
                let cat_str: String = row.get(3)?;
                let pid_val: Option<i64> = row.get(7)?;
                Ok(EventLogEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    severity: EventSeverity::from_str_lossy(&sev_str),
                    category: EventCategory::from_str_lossy(&cat_str),
                    title: row.get(4)?,
                    message: row.get(5)?,
                    process_name: row.get(6)?,
                    pid: pid_val.and_then(|v| u32::try_from(v).ok()),
                    target_path: row.get(8)?,
                    action_taken: row.get(9)?,
                })
            })
            .map_err(|e| format!("Ошибка выборки событий: {e}"))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| format!("Ошибка чтения строки события: {e}"))?);
        }
        Ok(out)
    }

    pub fn clear_events(&self) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД событий".to_string())?;
        conn.execute("DELETE FROM events", [])
            .map_err(|e| format!("Ошибка очистки журнала событий: {e}"))?;
        Ok(())
    }

    pub fn export_events(&self, out_dir: &Path, format: Option<&str>) -> Result<String, String> {
        fs::create_dir_all(out_dir).map_err(|e| format!("Ошибка создания папки экспорта: {e}"))?;
        let events = self.list_events(&EventFilter {
            limit: Some(1000),
            ..Default::default()
        })?;

        let fmt = format
            .unwrap_or("json")
            .trim()
            .to_ascii_lowercase();
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");

        if fmt == "csv" {
            let filename = format!("honeyshield-events-{stamp}.csv");
            let export_path = out_dir.join(filename);
            let mut csv = String::from(
                "id,timestamp,severity,category,title,message,process_name,pid,target_path,action_taken\n",
            );
            for ev in &events {
                let fields = [
                    ev.id.as_str(),
                    ev.timestamp.as_str(),
                    ev.severity.as_str(),
                    ev.category.as_str(),
                    ev.title.as_str(),
                    ev.message.as_str(),
                    ev.process_name.as_deref().unwrap_or(""),
                    &ev.pid.map(|p| p.to_string()).unwrap_or_default(),
                    ev.target_path.as_deref().unwrap_or(""),
                    ev.action_taken.as_deref().unwrap_or(""),
                ];
                let line = fields
                    .iter()
                    .map(|f| csv_escape(f))
                    .collect::<Vec<_>>()
                    .join(",");
                csv.push_str(&line);
                csv.push('\n');
            }
            fs::write(&export_path, csv)
                .map_err(|e| format!("Ошибка записи CSV экспорта: {e}"))?;
            Ok(export_path.to_string_lossy().to_string())
        } else {
            let filename = format!("honeyshield-events-{stamp}.json");
            let export_path = out_dir.join(filename);
            let json = serde_json::to_string_pretty(&events)
                .map_err(|e| format!("Ошибка сериализации JSON экспорта: {e}"))?;
            fs::write(&export_path, json)
                .map_err(|e| format!("Ошибка записи JSON экспорта: {e}"))?;
            Ok(export_path.to_string_lossy().to_string())
        }
    }

    pub fn increment_stat(&self, key: &str, delta: i64) -> Result<u64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД статистики".to_string())?;

        conn.execute(
            "INSERT INTO stats (key, value) VALUES (?1, MAX(0, ?2))
             ON CONFLICT(key) DO UPDATE SET value = MAX(0, value + ?2)",
            params![key, delta],
        )
        .map_err(|e| format!("Ошибка обновления счётчика {key}: {e}"))?;

        let val: i64 = conn
            .query_row("SELECT value FROM stats WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        Ok(val.max(0) as u64)
    }

    pub fn set_stat_meta(&self, key: &str, val: &str) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД статистики".to_string())?;

        conn.execute(
            "INSERT INTO stats_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, val],
        )
        .map_err(|e| format!("Ошибка записи мета-статистики {key}: {e}"))?;
        Ok(())
    }

    pub fn get_stats(&self, active_decoys: usize, total_decoys: usize) -> Result<ProtectionStats, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД статистики".to_string())?;

        let mut stats = ProtectionStats {
            active_decoys_count: active_decoys,
            total_decoys_count: total_decoys,
            ..Default::default()
        };

        {
            let mut stmt = conn
                .prepare("SELECT key, value FROM stats")
                .map_err(|e| format!("Ошибка чтения таблицы stats: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    let k: String = row.get(0)?;
                    let v: i64 = row.get(1)?;
                    Ok((k, v.max(0) as u64))
                })
                .map_err(|e| format!("Ошибка выборки stats: {e}"))?;

            for row in rows {
                if let Ok((k, v)) = row {
                    match k.as_str() {
                        "decoy_triggers_total" => stats.decoy_triggers_total = v,
                        "processes_blocked_total" => stats.processes_blocked_total = v,
                        "quarantined_total" => stats.quarantined_total = v,
                        "wfp_blocks_total" => stats.wfp_blocks_total = v,
                        "clipper_blocked_total" => stats.clipper_blocked_total = v,
                        "vss_blocked_total" => stats.vss_blocked_total = v,
                        "scanner_threats_total" => stats.scanner_threats_total = v,
                        "process_alerts_total" => stats.process_alerts_total = v,
                        "startup_alerts_total" => stats.startup_alerts_total = v,
                        "files_unlocked_total" => stats.files_unlocked_total = v,
                        _ => {}
                    }
                }
            }
        }

        {
            let mut stmt = conn
                .prepare("SELECT key, value FROM stats_meta")
                .map_err(|e| format!("Ошибка чтения stats_meta: {e}"))?;
            let rows = stmt
                .query_map([], |row| {
                    let k: String = row.get(0)?;
                    let v: String = row.get(1)?;
                    Ok((k, v))
                })
                .map_err(|e| format!("Ошибка выборки stats_meta: {e}"))?;

            for row in rows {
                if let Ok((k, v)) = row {
                    match k.as_str() {
                        "last_event_at" if !v.is_empty() => stats.last_event_at = Some(v),
                        "last_scan_at" if !v.is_empty() => stats.last_scan_at = Some(v),
                        _ => {}
                    }
                }
            }
        }

        Ok(stats)
    }

    pub fn migrate_legacy_logs(&self, logs: &[ActivityLogEntry]) -> Result<usize, String> {
        if logs.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "Не удалось заблокировать БД для миграции".to_string())?;

        let existing_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .map_err(|e| format!("Ошибка проверки events при миграции: {e}"))?;
        if existing_count > 0 {
            return Ok(0);
        }

        let tx = conn
            .transaction()
            .map_err(|e| format!("Ошибка старта транзакции миграции: {e}"))?;
        let mut migrated = 0usize;
        let mut latest_ts: Option<String> = None;

        for entry in logs {
            let severity = EventSeverity::from_str_lossy(&entry.level);
            let category = infer_category_from_message(&entry.message);
            let title = legacy_title_for_category(category);
            tx.execute(
                "INSERT OR IGNORE INTO events
                 (id, timestamp, severity, category, title, message, process_name, pid, target_path, action_taken)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL, NULL)",
                params![
                    Uuid::new_v4().to_string(),
                    entry.timestamp,
                    severity.as_str(),
                    category.as_str(),
                    title,
                    entry.message,
                ],
            )
            .map_err(|e| format!("Ошибка вставки мигрированного события: {e}"))?;

            if latest_ts
                .as_ref()
                .map(|cur| entry.timestamp > *cur)
                .unwrap_or(true)
            {
                latest_ts = Some(entry.timestamp.clone());
            }
            migrated += 1;
        }

        if let Some(ts) = latest_ts {
            tx.execute(
                "INSERT INTO stats_meta (key, value) VALUES ('last_event_at', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![ts],
            )
            .map_err(|e| format!("Ошибка записи last_event_at при миграции: {e}"))?;
        }

        tx.commit()
            .map_err(|e| format!("Ошибка фиксации миграции логов: {e}"))?;
        Ok(migrated)
    }

    pub fn list_legacy_activity_logs(&self, limit: usize) -> Result<Vec<ActivityLogEntry>, String> {
        let events = self.list_events(&EventFilter {
            limit: Some(limit.clamp(1, 1000)),
            ..Default::default()
        })?;
        Ok(events
            .into_iter()
            .map(|e| ActivityLogEntry {
                timestamp: e.timestamp,
                level: match e.severity {
                    EventSeverity::Critical => "critical".to_string(),
                    EventSeverity::High => "error".to_string(),
                    EventSeverity::Warning => "warn".to_string(),
                    EventSeverity::Info => "info".to_string(),
                },
                message: e.message,
            })
            .collect())
    }
}

pub fn infer_category_from_message(msg: &str) -> EventCategory {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("clipper") || lower.contains("подмена адреса") {
        EventCategory::ClipperGuard
    } else if lower.contains("vss") || lower.contains("теневых копий") {
        EventCategory::VssGuard
    } else if lower.contains("wfp") {
        EventCategory::NetworkWfp
    } else if lower.contains("yara") || lower.contains("сканирован") {
        EventCategory::Scanner
    } else if lower.contains("карантин") {
        EventCategory::Quarantine
    } else if lower.contains("перехват") || lower.contains("приманк") {
        EventCategory::DecoyTrigger
    } else if lower.contains("разблок") || lower.contains("unlocker") {
        EventCategory::FileUnlocker
    } else {
        EventCategory::System
    }
}

fn legacy_title_for_category(cat: EventCategory) -> &'static str {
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

fn csv_escape(field: &str) -> String {
    let trimmed_spaces = field.trim_start_matches(' ');
    let safe = if field.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || trimmed_spaces.starts_with(['=', '+', '-', '@', '\t', '\r'])
    {
        format!("'{field}")
    } else {
        field.to_string()
    };
    let escaped = safe.replace('"', "\"\"");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_store_crud_stats_migration_and_export() {
        let dir = std::env::temp_dir().join(format!("hs_storage_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("honeyshield.db");
        let store = EventStore::open(&db_path).expect("open store");

        // Legacy migration
        let legacy = vec![
            ActivityLogEntry {
                timestamp: "2026-01-01T10:00:00Z".to_string(),
                level: "critical".to_string(),
                message: "CLIPPER GUARD: test hijack".to_string(),
            },
            ActivityLogEntry {
                timestamp: "2026-01-01T10:01:00Z".to_string(),
                level: "info".to_string(),
                message: "Система запущена".to_string(),
            },
        ];
        let migrated = store.migrate_legacy_logs(&legacy).expect("migrate");
        assert_eq!(migrated, 2);
        // Second migration is no-op because events table is non-empty
        assert_eq!(store.migrate_legacy_logs(&legacy).expect("migrate 2"), 0);

        let mut ev = EventLogEntry::new(
            EventSeverity::High,
            EventCategory::DecoyTrigger,
            "Trap Hit",
            "Process stealer.exe touched Login Data",
        );
        ev.process_name = Some("stealer.exe".to_string());
        ev.pid = Some(4321);
        store.insert_event(&ev).expect("insert");

        let filtered = store
            .list_events(&EventFilter {
                severity: Some(EventSeverity::High),
                category: Some(EventCategory::DecoyTrigger),
                search: Some("stealer".to_string()),
                limit: Some(50),
            })
            .expect("list filtered");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].pid, Some(4321));

        store.increment_stat("decoy_triggers_total", 3).unwrap();
        store.increment_stat("files_unlocked_total", 1).unwrap();
        store.set_stat_meta("last_scan_at", "2026-01-02T00:00:00Z").unwrap();

        let stats = store.get_stats(20, 22).unwrap();
        assert_eq!(stats.decoy_triggers_total, 3);
        assert_eq!(stats.files_unlocked_total, 1);
        assert_eq!(stats.active_decoys_count, 20);
        assert_eq!(stats.total_decoys_count, 22);
        assert_eq!(stats.last_scan_at.as_deref(), Some("2026-01-02T00:00:00Z"));

        let csv_path = store.export_events(&dir, Some("csv")).expect("export csv");
        assert!(Path::new(&csv_path).exists());
        let json_path = store.export_events(&dir, Some("json")).expect("export json");
        assert!(Path::new(&json_path).exists());

        // Wildcard search must match literals only
        let mut special_ev = EventLogEntry::new(
            EventSeverity::Info,
            EventCategory::System,
            "100% check_literal",
            "Literal % and _ test",
        );
        special_ev.action_taken = Some("=CMD|'/C calc'!A0".to_string());
        store.insert_event(&special_ev).expect("insert special");

        let pct_hits = store
            .list_events(&EventFilter {
                search: Some("%".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(pct_hits.len(), 1);
        assert_eq!(pct_hits[0].id, special_ev.id);

        let underscore_hits = store
            .list_events(&EventFilter {
                search: Some("_".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(underscore_hits.len(), 1);
        assert_eq!(underscore_hits[0].id, special_ev.id);

        assert_eq!(csv_escape("=SUM(A1:A2)"), "\"'=SUM(A1:A2)\"");
        assert_eq!(csv_escape(" +cmd"), "\"' +cmd\"");
        assert_eq!(csv_escape("\t@foo"), "\"'\t@foo\"");

        store.clear_events().unwrap();
        let after_clear = store.list_events(&EventFilter::default()).unwrap();
        assert!(after_clear.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
