import { invoke } from '@tauri-apps/api/core';
import type {
  ActivityLogEntry,
  DecoyCategory,
  DecoyEntry,
  EventFilter,
  EventLogEntry,
  FileLockReport,
  LiveTcpConnection,
  ProcessInspection,
  ProtectionSettings,
  ProtectionSettingsPatch,
  ProtectionStats,
  ProtectionStatus,
  QuarantineItem,
  ScanResult,
  StartupEntry,
  ThreatAlertEvent,
  UnlockFileResult,
  UpdateInfo,
  WfpBlockEntry,
} from '../types';

export const honeyshieldApi = {
  // Core status & guards
  getProtectionStatus: () => invoke<ProtectionStatus>('get_protection_status'),
  toggleEtwMonitor: (enable: boolean) =>
    invoke<ProtectionStatus>('toggle_etw_monitor', { enable }),
  toggleClipperGuard: (enable: boolean) =>
    invoke<ProtectionStatus>('toggle_clipper_guard', { enable }),
  toggleVssGuard: (enable: boolean) =>
    invoke<ProtectionStatus>('toggle_vss_guard', { enable }),
  toggleProcessMonitor: (enable: boolean) =>
    invoke<ProtectionStatus>('toggle_process_monitor', { enable }),
  setTrustSigned: (trust: boolean) =>
    invoke<ProtectionStatus>('set_trust_signed', { trust }),
  setAutoUpdate: (enable: boolean) =>
    invoke<ProtectionStatus>('set_auto_update', { enable }),

  // Decoys (R1 / R4)
  listDecoys: () => invoke<DecoyEntry[]>('list_decoys'),
  addCustomDecoy: (path: string, name?: string | null) =>
    invoke<DecoyEntry>('add_custom_decoy', { path, name: name ?? null }),
  removeDecoy: (id: string) => invoke<void>('remove_decoy', { id }),
  redeployDecoys: () => invoke<DecoyEntry[]>('redeploy_decoys'),
  setDecoyEnabled: (id: string, enabled: boolean) =>
    invoke<DecoyEntry>('set_decoy_enabled', { id, enabled }),
  setDecoyCategoryEnabled: (category: DecoyCategory, enabled: boolean) =>
    invoke<DecoyEntry[]>('set_decoy_category_enabled', { category, enabled }),
  verifyDecoys: () => invoke<DecoyEntry[]>('verify_decoys'),
  simulateDecoyTrigger: (decoyId?: string | null) =>
    invoke<ThreatAlertEvent>('simulate_decoy_trigger', { decoyId: decoyId ?? null }),
  runProtectionSelfTest: () => invoke<ThreatAlertEvent>('run_protection_self_test'),

  // Quarantine & WFP
  listQuarantine: () => invoke<QuarantineItem[]>('list_quarantine'),
  deleteQuarantineItem: (id: string) => invoke<void>('delete_quarantine_item', { id }),
  restoreQuarantineItem: (id: string, addToAllowlist = true) =>
    invoke<void>('restore_quarantine_item', { id, addToAllowlist }),
  listWfpBlocks: () => invoke<WfpBlockEntry[]>('list_wfp_blocks'),
  unblockWfp: (id: string) => invoke<void>('unblock_wfp', { id }),
  blockProcessWfp: (exePath: string, reason?: string | null) =>
    invoke<WfpBlockEntry>('block_process_wfp', { exePath, reason: reason ?? null }),
  listLiveConnections: () => invoke<LiveTcpConnection[]>('list_live_connections'),

  // Allowlist
  listAllowlist: () => invoke<string[]>('list_allowlist'),
  addAllowlistEntry: (path: string) => invoke<string[]>('add_allowlist_entry', { path }),
  removeAllowlistEntry: (path: string) => invoke<string[]>('remove_allowlist_entry', { path }),

  // Scanner (R3)
  runYaraScan: (customPath?: string | null) =>
    invoke<ScanResult>('run_yara_scan', { customPath: customPath ?? null }),
  quarantineScannedFile: (path: string) =>
    invoke<QuarantineItem>('quarantine_scanned_file', { path }),

  // Process Monitor & Startup Checker (R3)
  scanRunningProcesses: () => invoke<ProcessInspection[]>('scan_running_processes'),
  terminateAndQuarantineProcess: (pid: number) =>
    invoke<QuarantineItem>('terminate_and_quarantine_process', { pid }),
  scanStartupEntries: () => invoke<StartupEntry[]>('scan_startup_entries'),
  disableStartupEntry: (id: string) => invoke<StartupEntry>('disable_startup_entry', { id }),

  // Events, Stats & Settings (R4)
  listLogs: () => invoke<ActivityLogEntry[]>('list_logs'),
  exportLogs: () => invoke<string>('export_logs'),
  listEvents: (filter?: EventFilter | null) =>
    invoke<EventLogEntry[]>('list_events', { filter: filter ?? null }),
  clearEvents: () => invoke<void>('clear_events'),
  exportEvents: (format?: 'json' | 'csv' | null) =>
    invoke<string>('export_events', { format: format ?? null }),
  getStatistics: () => invoke<ProtectionStats>('get_statistics'),
  getSettings: () => invoke<ProtectionSettings>('get_settings'),
  updateSettings: (patch: ProtectionSettingsPatch) =>
    invoke<ProtectionSettings>('update_settings', { patch }),
  addScanExclusion: (path: string) =>
    invoke<ProtectionSettings>('add_scan_exclusion', { path }),
  removeScanExclusion: (path: string) =>
    invoke<ProtectionSettings>('remove_scan_exclusion', { path }),

  // File Unlocker (R5)
  inspectFileLocks: (path: string) => invoke<FileLockReport>('inspect_file_locks', { path }),
  unlockFileProcesses: (path: string, pids: number[]) =>
    invoke<UnlockFileResult>('unlock_file_processes', { path, pids }),
  unlockFileAll: (path: string) => invoke<UnlockFileResult>('unlock_file_all', { path }),
  pickFileDialog: () => invoke<string | null>('pick_file_dialog'),

  // Updates
  checkForUpdates: () => invoke<UpdateInfo>('check_for_updates'),
  installUpdate: (installerUrl: string) => invoke<void>('install_update', { installerUrl }),
};
