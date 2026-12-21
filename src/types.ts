export type DecoyCategory = 'Browser' | 'CryptoWallet' | 'DevSecrets' | 'CredentialManager' | 'Custom';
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

export type TabId = 'dashboard' | 'decoys' | 'quarantine' | 'network' | 'scanner' | 'settings';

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
