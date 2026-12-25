export type DecoyCategory =
  | 'Browser'
  | 'CryptoWallet'
  | 'DevSecrets'
  | 'RemoteAccess'
  | 'PasswordManager'
  | 'CanaryDocs'
  | 'CredentialManager'
  | 'SystemTrap'
  | 'Custom';

export type DecoyKind = 'File' | 'CredentialManager' | 'RegistryTrap' | 'NamedPipe';
export type DecoyStatus = 'Active' | 'Triggered' | 'Missing';
export type QuarantineStatus = 'Quarantined' | 'Restored' | 'Deleted';

export interface DecoyEntry {
  id: string;
  name: string;
  category: DecoyCategory;
  path: string;
  is_credential: boolean;
  status: DecoyStatus;
  created_at: string;
  trigger_count: number;
  kind: DecoyKind;
  enabled: boolean;
  description: string;
  last_triggered_at?: string | null;
}

export interface QuarantineItem {
  id: string;
  original_path: string;
  quarantine_path: string;
  process_name: string;
  pid: number;
  sha256: string;
  decoy_hit: string;
  wfp_blocked: boolean;
  wfp_filter_ids: number[];
  timestamp: string;
  status: QuarantineStatus;
}

export interface WfpBlockEntry {
  id: string;
  exe_path: string;
  filter_ids: number[];
  created_at: string;
  reason: string;
}

export interface LiveTcpConnection {
  pid: number;
  process_name: string;
  exe_path: string;
  local_addr: string;
  local_port: number;
  remote_addr: string;
  remote_port: number;
  state: string;
}

export interface ScanFinding {
  path: string;
  rules: string[];
  severity: string;
  entropy: number;
  is_signed: boolean;
  sha256: string;
}

export interface ScanResult {
  scanned_files: number;
  threats_found: number;
  duration_ms: number;
  findings: ScanFinding[];
}

export interface ProtectionSettings {
  etw_enabled_on_start: boolean;
  auto_response_enabled: boolean;
  auto_quarantine: boolean;
  wfp_auto_block: boolean;
  clipper_guard_enabled: boolean;
  vss_guard_enabled: boolean;
  process_monitor_enabled: boolean;
  process_risk_threshold: number;
  trust_signed_microsoft: boolean;
  auto_update: boolean;
  scan_exclusions: string[];
  disabled_decoy_categories: string[];
}

export type ProtectionSettingsPatch = Partial<ProtectionSettings>;

export interface ProtectionStats {
  decoy_triggers_total: number;
  processes_blocked_total: number;
  quarantined_total: number;
  wfp_blocks_total: number;
  clipper_blocked_total: number;
  vss_blocked_total: number;
  scanner_threats_total: number;
  process_alerts_total: number;
  startup_alerts_total: number;
  files_unlocked_total: number;
  active_decoys_count: number;
  total_decoys_count: number;
  last_event_at?: string | null;
  last_scan_at?: string | null;
}

export type EventSeverity = 'Info' | 'Warning' | 'High' | 'Critical';

export type EventCategory =
  | 'DecoyTrigger'
  | 'ProcessMonitor'
  | 'StartupCheck'
  | 'Scanner'
  | 'Quarantine'
  | 'NetworkWfp'
  | 'ClipperGuard'
  | 'VssGuard'
  | 'FileUnlocker'
  | 'System';

export interface EventLogEntry {
  id: string;
  timestamp: string;
  severity: EventSeverity;
  category: EventCategory;
  title: string;
  message: string;
  process_name?: string | null;
  pid?: number | null;
  target_path?: string | null;
  action_taken?: string | null;
}

export interface EventFilter {
  severity?: EventSeverity | null;
  category?: EventCategory | null;
  search?: string | null;
  limit?: number | null;
}

export interface ProcessInspection {
  pid: number;
  parent_pid: number;
  process_name: string;
  parent_name: string;
  exe_path: string;
  command_line: string;
  is_signed: boolean;
  is_critical: boolean;
  is_allowlisted: boolean;
  risk_score: number;
  severity: EventSeverity;
  flags: string[];
}

export type StartupSource =
  | 'RegistryRun'
  | 'RegistryRunOnce'
  | 'StartupFolder'
  | 'ScheduledTask'
  | 'WindowsService';

export interface StartupEntry {
  id: string;
  name: string;
  source: StartupSource;
  location: string;
  command: string;
  exe_path: string;
  exists: boolean;
  is_signed: boolean;
  enabled: boolean;
  risk_score: number;
  severity: EventSeverity;
  reasons: string[];
  can_disable: boolean;
}

export interface FileLockProcess {
  pid: number;
  process_name: string;
  exe_path: string;
  app_type: string;
  service_name?: string | null;
  restartable: boolean;
  is_critical: boolean;
  lock_source: string;
  handle_count: number;
  handle_values?: number[];
}

export interface FileLockReport {
  path: string;
  file_exists: boolean;
  file_accessible: boolean;
  processes: FileLockProcess[];
  scanned_at: string;
}

export type ProcessUnlockOutcome =
  | 'ReleasedByHandleClose'
  | 'ReleasedByTermination'
  | 'SkippedCritical'
  | 'AlreadyExited'
  | 'Failed';

export interface ProcessUnlockResult {
  pid: number;
  process_name: string;
  status: ProcessUnlockOutcome;
  detail: string;
}

export interface UnlockFileResult {
  path: string;
  file_accessible: boolean;
  results: ProcessUnlockResult[];
  remaining_locks: FileLockProcess[];
}

export interface ProtectionStatus {
  is_admin: boolean;
  etw_active: boolean;
  wfp_active: boolean;
  clipper_guard_active: boolean;
  clipper_blocked_count: number;
  vss_guard_active: boolean;
  active_decoys: number;
  triggered_count: number;
  quarantine_count: number;
  wfp_blocks_count: number;
  trust_signed_microsoft: boolean;
  auto_quarantine: boolean;
  auto_update?: boolean;
  data_dir: string;
  process_monitor_active: boolean;
  total_decoys: number;
  auto_response_enabled: boolean;
  stats: ProtectionStats;
}

export interface UpdateInfo {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  installer_url?: string | null;
  notes: string;
}

export interface ThreatAlertEvent {
  quarantine_item: QuarantineItem;
  reaction_ms: number;
}

export interface ActivityLogEntry {
  timestamp: string;
  level: string;
  message: string;
}

export type UiStyle =
  | 'swiss'
  | 'liquid_glass'
  | 'skeuomorphism'
  | 'neumorphism'
  | 'neobrutalism'
  | 'claymorphism';

export type NavPos = 'left' | 'right' | 'top' | 'bottom';
export type NavMode = 'docked' | 'bento' | 'floating';
export type ThemeMode = 'dark' | 'light' | 'classic' | 'oled' | 'system';
export type AnimDensity = 'off' | 'minimal' | 'full';
export type WidgetId = 'status_cards' | 'quick_actions' | 'activity_log';

export type TabId =
  | 'dashboard'
  | 'decoys'
  | 'processes'
  | 'startup'
  | 'unlocker'
  | 'quarantine'
  | 'network'
  | 'scanner'
  | 'events'
  | 'settings';

export type ToastType = 'info' | 'success' | 'warning' | 'error';

export interface ToastItem {
  id: string;
  type: ToastType;
  message: string;
}

export interface UiPreferences {
  uiStyle: UiStyle;
  theme: ThemeMode;
  accent: string;
  glassEnabled: boolean;
  blurPx: number;
  ambientEnabled: boolean;
  animDensity: AnimDensity;
  navPos: NavPos;
  navMode: NavMode;
  widgetOrder: WidgetId[];
  hiddenWidgets: WidgetId[];
}
