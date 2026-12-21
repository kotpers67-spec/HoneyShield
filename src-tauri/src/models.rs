use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DecoyCategory {
    Browser,
    CryptoWallet,
    DevSecrets,
    CredentialManager,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum DecoyStatus {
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
    pub is_credential: bool,
    pub status: DecoyStatus,
    pub created_at: String,
    pub trigger_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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
