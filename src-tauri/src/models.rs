use serde::{Deserialize, Serialize};
use std::path::Path;
use uuid::Uuid;

fn default_true() -> bool {
    true
}

fn default_risk_threshold() -> u8 {
    50
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum DecoyCategory {
    Browser,
    CryptoWallet,
    DevSecrets,
    RemoteAccess,
    PasswordManager,
    CanaryDocs,
    CredentialManager,
    SystemTrap,
    #[default]
    Custom,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub enum DecoyKind {
    #[default]
    File,
    CredentialManager,
    RegistryTrap,
    NamedPipe,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum DecoyStatus {
    #[default]
    Active,
    Triggered,
    Missing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyEntry {
    pub id: String,
    pub name: String,
    pub category: DecoyCategory,
    pub path: String,
    #[serde(default)]
    pub is_credential: bool,
    #[serde(default)]
    pub status: DecoyStatus,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub trigger_count: u32,
    #[serde(default)]
    pub kind: DecoyKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub last_triggered_at: Option<String>,
}

impl Default for DecoyEntry {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: String::new(),
            category: DecoyCategory::Custom,
            path: String::new(),
            is_credential: false,
            status: DecoyStatus::Active,
            created_at: chrono::Utc::now().to_rfc3339(),
            trigger_count: 0,
            kind: DecoyKind::File,
            enabled: true,
            description: String::new(),
            last_triggered_at: None,
        }
    }
}

impl DecoyEntry {
    pub fn new_file(
        name: impl Into<String>,
        category: DecoyCategory,
        path: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            category,
            path: path.into(),
            is_credential: false,
            status: DecoyStatus::Active,
            created_at: chrono::Utc::now().to_rfc3339(),
            trigger_count: 0,
            kind: DecoyKind::File,
            enabled: true,
            description: description.into(),
            last_triggered_at: None,
        }
    }

    pub fn new_system(
        name: impl Into<String>,
        category: DecoyCategory,
        kind: DecoyKind,
        path: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: name.into(),
            category,
            path: path.into(),
            is_credential: kind == DecoyKind::CredentialManager,
            status: DecoyStatus::Active,
            created_at: chrono::Utc::now().to_rfc3339(),
            trigger_count: 0,
            kind,
            enabled: true,
            description: description.into(),
            last_triggered_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum QuarantineStatus {
    Quarantined,
    Restored,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub process_name: String,
    pub pid: u32,
    pub sha256: String,
    pub decoy_hit: String,
    pub wfp_blocked: bool,
    pub wfp_filter_ids: Vec<u64>,
    pub timestamp: String,
    pub status: QuarantineStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WfpBlockEntry {
    pub id: String,
    pub exe_path: String,
    pub filter_ids: Vec<u64>,
    pub created_at: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub path: String,
    pub rules: Vec<String>,
    pub severity: String,
    pub entropy: f64,
    pub is_signed: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub scanned_files: usize,
    pub threats_found: usize,
    pub duration_ms: u64,
    pub findings: Vec<ScanFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionSettings {
    #[serde(default = "default_true")]
    pub etw_enabled_on_start: bool,
    #[serde(default = "default_true")]
    pub auto_response_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_quarantine: bool,
    #[serde(default = "default_true")]
    pub wfp_auto_block: bool,
    #[serde(default = "default_true")]
    pub clipper_guard_enabled: bool,
    #[serde(default = "default_true")]
    pub vss_guard_enabled: bool,
    #[serde(default = "default_true")]
    pub process_monitor_enabled: bool,
    #[serde(default = "default_risk_threshold")]
    pub process_risk_threshold: u8,
    #[serde(default = "default_true")]
    pub trust_signed_microsoft: bool,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default)]
    pub scan_exclusions: Vec<String>,
    #[serde(default)]
    pub disabled_decoy_categories: Vec<String>,
}

impl Default for ProtectionSettings {
    fn default() -> Self {
        Self {
            etw_enabled_on_start: true,
            auto_response_enabled: true,
            auto_quarantine: true,
            wfp_auto_block: true,
            clipper_guard_enabled: true,
            vss_guard_enabled: true,
            process_monitor_enabled: true,
            process_risk_threshold: 50,
            trust_signed_microsoft: true,
            auto_update: true,
            scan_exclusions: Vec::new(),
            disabled_decoy_categories: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProtectionSettingsPatch {
    #[serde(default)]
    pub etw_enabled_on_start: Option<bool>,
    #[serde(default)]
    pub auto_response_enabled: Option<bool>,
    #[serde(default)]
    pub auto_quarantine: Option<bool>,
    #[serde(default)]
    pub wfp_auto_block: Option<bool>,
    #[serde(default)]
    pub clipper_guard_enabled: Option<bool>,
    #[serde(default)]
    pub vss_guard_enabled: Option<bool>,
    #[serde(default)]
    pub process_monitor_enabled: Option<bool>,
    #[serde(default)]
    pub process_risk_threshold: Option<u8>,
    #[serde(default)]
    pub trust_signed_microsoft: Option<bool>,
    #[serde(default)]
    pub auto_update: Option<bool>,
    #[serde(default)]
    pub scan_exclusions: Option<Vec<String>>,
    #[serde(default)]
    pub disabled_decoy_categories: Option<Vec<String>>,
}

impl ProtectionSettingsPatch {
    pub fn apply_to(&self, settings: &mut ProtectionSettings) {
        if let Some(v) = self.etw_enabled_on_start {
            settings.etw_enabled_on_start = v;
        }
        if let Some(v) = self.auto_response_enabled {
            settings.auto_response_enabled = v;
        }
        if let Some(v) = self.auto_quarantine {
            settings.auto_quarantine = v;
        }
        if let Some(v) = self.wfp_auto_block {
            settings.wfp_auto_block = v;
        }
        if let Some(v) = self.clipper_guard_enabled {
            settings.clipper_guard_enabled = v;
        }
        if let Some(v) = self.vss_guard_enabled {
            settings.vss_guard_enabled = v;
        }
        if let Some(v) = self.process_monitor_enabled {
            settings.process_monitor_enabled = v;
        }
        if let Some(v) = self.process_risk_threshold {
            settings.process_risk_threshold = v.min(100);
        }
        if let Some(v) = self.trust_signed_microsoft {
            settings.trust_signed_microsoft = v;
        }
        if let Some(v) = self.auto_update {
            settings.auto_update = v;
        }
        if let Some(ref v) = self.scan_exclusions {
            settings.scan_exclusions = v.clone();
        }
        if let Some(ref v) = self.disabled_decoy_categories {
            settings.disabled_decoy_categories = v.clone();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProtectionStats {
    #[serde(default)]
    pub decoy_triggers_total: u64,
    #[serde(default)]
    pub processes_blocked_total: u64,
    #[serde(default)]
    pub quarantined_total: u64,
    #[serde(default)]
    pub wfp_blocks_total: u64,
    #[serde(default)]
    pub clipper_blocked_total: u64,
    #[serde(default)]
    pub vss_blocked_total: u64,
    #[serde(default)]
    pub scanner_threats_total: u64,
    #[serde(default)]
    pub process_alerts_total: u64,
    #[serde(default)]
    pub startup_alerts_total: u64,
    #[serde(default)]
    pub files_unlocked_total: u64,
    #[serde(default)]
    pub active_decoys_count: usize,
    #[serde(default)]
    pub total_decoys_count: usize,
    #[serde(default)]
    pub last_event_at: Option<String>,
    #[serde(default)]
    pub last_scan_at: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum EventSeverity {
    #[default]
    Info,
    Warning,
    High,
    Critical,
}

impl EventSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventSeverity::Info => "Info",
            EventSeverity::Warning => "Warning",
            EventSeverity::High => "High",
            EventSeverity::Critical => "Critical",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" | "crit" => EventSeverity::Critical,
            "high" | "error" | "err" => EventSeverity::High,
            "warning" | "warn" => EventSeverity::Warning,
            _ => EventSeverity::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum EventCategory {
    DecoyTrigger,
    ProcessMonitor,
    StartupCheck,
    Scanner,
    Quarantine,
    NetworkWfp,
    ClipperGuard,
    VssGuard,
    FileUnlocker,
    #[default]
    System,
}

impl EventCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventCategory::DecoyTrigger => "DecoyTrigger",
            EventCategory::ProcessMonitor => "ProcessMonitor",
            EventCategory::StartupCheck => "StartupCheck",
            EventCategory::Scanner => "Scanner",
            EventCategory::Quarantine => "Quarantine",
            EventCategory::NetworkWfp => "NetworkWfp",
            EventCategory::ClipperGuard => "ClipperGuard",
            EventCategory::VssGuard => "VssGuard",
            EventCategory::FileUnlocker => "FileUnlocker",
            EventCategory::System => "System",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "decoytrigger" | "decoy_trigger" | "decoy" => EventCategory::DecoyTrigger,
            "processmonitor" | "process_monitor" | "process" => EventCategory::ProcessMonitor,
            "startupcheck" | "startup_check" | "startup" => EventCategory::StartupCheck,
            "scanner" | "yara" => EventCategory::Scanner,
            "quarantine" => EventCategory::Quarantine,
            "networkwfp" | "network_wfp" | "wfp" | "network" => EventCategory::NetworkWfp,
            "clipperguard" | "clipper_guard" | "clipper" => EventCategory::ClipperGuard,
            "vssguard" | "vss_guard" | "vss" => EventCategory::VssGuard,
            "fileunlocker" | "file_unlocker" | "unlocker" => EventCategory::FileUnlocker,
            _ => EventCategory::System,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogEntry {
    pub id: String,
    pub timestamp: String,
    pub severity: EventSeverity,
    pub category: EventCategory,
    pub title: String,
    pub message: String,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub target_path: Option<String>,
    #[serde(default)]
    pub action_taken: Option<String>,
}

impl EventLogEntry {
    pub fn new(
        severity: EventSeverity,
        category: EventCategory,
        title: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            severity,
            category,
            title: title.into(),
            message: message.into(),
            process_name: None,
            pid: None,
            target_path: None,
            action_taken: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EventFilter {
    #[serde(default)]
    pub severity: Option<EventSeverity>,
    #[serde(default)]
    pub category: Option<EventCategory>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInspection {
    pub pid: u32,
    pub parent_pid: u32,
    pub process_name: String,
    pub parent_name: String,
    pub exe_path: String,
    pub command_line: String,
    pub is_signed: bool,
    pub is_critical: bool,
    pub is_allowlisted: bool,
    pub risk_score: u8,
    pub severity: EventSeverity,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum StartupSource {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
    WindowsService,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub source: StartupSource,
    pub location: String,
    pub command: String,
    pub exe_path: String,
    pub exists: bool,
    pub is_signed: bool,
    pub enabled: bool,
    pub risk_score: u8,
    pub severity: EventSeverity,
    pub reasons: Vec<String>,
    pub can_disable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLockProcess {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub app_type: String,
    pub service_name: Option<String>,
    pub restartable: bool,
    pub is_critical: bool,
    pub lock_source: String,
    pub handle_count: usize,
    #[serde(default)]
    pub handle_values: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLockReport {
    pub path: String,
    pub file_exists: bool,
    pub file_accessible: bool,
    pub processes: Vec<FileLockProcess>,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProcessUnlockOutcome {
    ReleasedByHandleClose,
    ReleasedByTermination,
    SkippedCritical,
    AlreadyExited,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessUnlockResult {
    pub pid: u32,
    pub process_name: String,
    pub status: ProcessUnlockOutcome,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockFileResult {
    pub path: String,
    pub file_accessible: bool,
    pub results: Vec<ProcessUnlockResult>,
    pub remaining_locks: Vec<FileLockProcess>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionStatus {
    pub is_admin: bool,
    pub etw_active: bool,
    pub wfp_active: bool,
    pub clipper_guard_active: bool,
    pub clipper_blocked_count: usize,
    pub vss_guard_active: bool,
    pub active_decoys: usize,
    pub triggered_count: usize,
    pub quarantine_count: usize,
    pub wfp_blocks_count: usize,
    pub trust_signed_microsoft: bool,
    pub auto_quarantine: bool,
    pub auto_update: bool,
    pub data_dir: String,
    #[serde(default)]
    pub process_monitor_active: bool,
    #[serde(default)]
    pub total_decoys: usize,
    #[serde(default = "default_true")]
    pub auto_response_enabled: bool,
    #[serde(default)]
    pub stats: ProtectionStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub installer_url: Option<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTcpConnection {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAlertEvent {
    pub quarantine_item: QuarantineItem,
    pub reaction_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityLogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

// ============================================================================
// Shared Safety Helpers (used by allowlist, process_monitor, unlocker)
// ============================================================================

fn normalize_win_path_lower(path_lower: &str) -> String {
    let replaced = path_lower.trim().replace('/', "\\");
    if let Some(stripped) = replaced.strip_prefix("\\\\?\\") {
        stripped.to_string()
    } else {
        replaced
    }
}

pub fn is_protected_os_binary_path(path_lower: &str) -> bool {
    let p = normalize_win_path_lower(path_lower);
    if p.is_empty() {
        return false;
    }

    if p.starts_with("c:\\windows\\")
        || p.contains("\\windows\\system32\\")
        || p.contains("\\windows\\syswow64\\")
        || p.contains("\\windows\\winsxs\\")
        || p.contains("\\windows\\servicing\\")
        || p.contains("\\program files\\windows defender\\")
        || p.contains("\\programdata\\microsoft\\windows defender\\")
    {
        return true;
    }

    if let Ok(sys_root) = std::env::var("SystemRoot") {
        let root_norm = normalize_win_path_lower(&sys_root.to_ascii_lowercase());
        if !root_norm.is_empty() && p.starts_with(&format!("{root_norm}\\")) {
            return true;
        }
    }

    // Handle NT device paths such as \device\harddiskvolume3\windows\...
    if let Some(idx) = p.find("\\windows\\") {
        if idx == 0 || p[..idx].starts_with("\\device\\") {
            return true;
        }
    }

    false
}

pub fn is_critical_os_process_name(name_lower: &str, path_lower: &str) -> bool {
    let base_name = Path::new(name_lower.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| name_lower.trim().to_ascii_lowercase());

    match base_name.as_str() {
        "system" | "idle" | "registry" | "memory compression" => return true,
        _ => {}
    }

    let p = normalize_win_path_lower(path_lower);

    if base_name == "honeyshield.exe" {
        if p.is_empty() {
            return true;
        }
        if let Ok(self_exe) = std::env::current_exe() {
            let self_lower = normalize_win_path_lower(&self_exe.to_string_lossy().to_ascii_lowercase());
            if p == self_lower {
                return true;
            }
        }
        return is_protected_os_binary_path(&p)
            || p.contains("\\program files\\honeyshield\\honeyshield.exe")
            || p.contains("\\programs\\honeyshield\\honeyshield.exe");
    }

    let in_defender_or_os = p.is_empty()
        || is_protected_os_binary_path(&p)
        || p.contains("\\windows\\");

    match base_name.as_str() {
        "msmpeng.exe"
        | "mpdefendercoreservice.exe"
        | "nissrv.exe"
        | "securityhealthservice.exe"
        | "smartscreen.exe" => in_defender_or_os,
        "smss.exe"
        | "csrss.exe"
        | "wininit.exe"
        | "services.exe"
        | "lsass.exe"
        | "svchost.exe"
        | "winlogon.exe"
        | "dwm.exe"
        | "explorer.exe"
        | "taskhostw.exe"
        | "sihost.exe"
        | "fontdrvhost.exe"
        | "audiodg.exe"
        | "spoolsv.exe"
        | "searchindexer.exe"
        | "searchprotocolhost.exe"
        | "searchfilterhost.exe" => in_defender_or_os,
        _ => false,
    }
}

pub fn is_lolbin_process_name(name_lower: &str) -> bool {
    let base_name = Path::new(name_lower.trim())
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| name_lower.trim().to_ascii_lowercase());

    matches!(
        base_name.as_str(),
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "curl.exe"
            | "bitsadmin.exe"
            | "certutil.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "python.exe"
            | "python3.exe"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safety_helpers_masquerade_and_os_paths() {
        assert!(is_critical_os_process_name("system", ""));
        assert!(is_critical_os_process_name("svchost.exe", "c:\\windows\\system32\\svchost.exe"));
        assert!(is_critical_os_process_name("explorer.exe", "c:\\windows\\explorer.exe"));
        assert!(is_critical_os_process_name("lsass.exe", ""));
        assert!(!is_critical_os_process_name("svchost.exe", "c:\\temp\\svchost.exe"));
        assert!(!is_critical_os_process_name("explorer.exe", "c:\\users\\public\\explorer.exe"));

        assert!(is_protected_os_binary_path("c:\\windows\\system32\\cmd.exe"));
        assert!(is_protected_os_binary_path("\\\\?\\c:\\windows\\syswow64\\notepad.exe"));
        assert!(is_protected_os_binary_path("c:\\windows\\explorer.exe"));
        assert!(!is_protected_os_binary_path("c:\\users\\user\\downloads\\evil.exe"));

        assert!(is_lolbin_process_name("powershell.exe"));
        assert!(is_lolbin_process_name("c:\\windows\\system32\\cmd.exe"));
        assert!(is_lolbin_process_name("python3.exe"));
        assert!(!is_lolbin_process_name("notepad.exe"));
    }

    #[test]
    fn test_legacy_decoy_deserialization() {
        let legacy_json = r#"{
            "id": "1",
            "name": "Legacy",
            "category": "Browser",
            "path": "C:\\decoys\\Login Data",
            "is_credential": false,
            "status": "Active",
            "created_at": "2026-01-01T00:00:00Z",
            "trigger_count": 2
        }"#;
        let entry: DecoyEntry = serde_json::from_str(legacy_json).expect("deserialize legacy decoy");
        assert_eq!(entry.kind, DecoyKind::File);
        assert!(entry.enabled);
        assert_eq!(entry.description, "");
        assert_eq!(entry.last_triggered_at, None);
    }
}
