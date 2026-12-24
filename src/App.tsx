import { TelemetrySettings } from './TelemetrySettings';
import { useEffect, useState, useCallback } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import {
  ShieldCheck,
  ShieldAlert,
  Bug,
  Lock,
  WifiOff,
  Search,
  Sliders,
  Plus,
  Trash2,
  RotateCcw,
  RefreshCw,
  ArrowUp,
  ArrowDown,
  Activity,
  FolderSearch,
  CheckCircle2,
  Network,
  ClipboardCheck,
  Zap,
  Shield,
  Download,
} from 'lucide-react';
import { WindowTitleBar } from './components/WindowTitleBar';
import { TactileToggle } from './components/TactileToggle';
import { ThreatAlertModal } from './components/ThreatAlertModal';
import { StylePickerGrid } from './components/StylePickerGrid';
import { CommandPalette } from './components/CommandPalette';
import { ToastContainer } from './components/ToastContainer';
import { RingGauge } from './components/RingGauge';
import { getContrastText } from './utils/contrast';
import type {
  ActivityLogEntry,
  AnimDensity,
  DecoyEntry,
  LiveTcpConnection,
  NavMode,
  NavPos,
  ProtectionStatus,
  QuarantineItem,
  ScanResult,
  TabId,
  ThemeMode,
  ThreatAlertEvent,
  ToastItem,
  ToastType,
  UiPreferences,
  UiStyle,
  UpdateInfo,
  WfpBlockEntry,
  WidgetId,
} from './types';

const PREFS_KEY = 'honeyshield_ui_prefs_v3';

const DEFAULT_PREFS: UiPreferences = {
  uiStyle: 'claymorphism',
  theme: 'dark',
  accent: '#5b4ff0',
  glassEnabled: false,
  blurPx: 14,
  ambientEnabled: false,
  animDensity: 'full',
  navPos: 'left',
  navMode: 'docked',
  widgetOrder: ['status_cards', 'quick_actions', 'activity_log'],
  hiddenWidgets: [],
};

const ACCENT_PRESETS = [
  { name: 'Изумруд', value: '#10b981' },
  { name: 'Индиго', value: '#4f46e5' },
  { name: 'Кобальт', value: '#3b82f6' },
  { name: 'Янтарь', value: '#f59e0b' },
  { name: 'Рубин', value: '#ef4444' },
  { name: 'Бирюза', value: '#06b6d4' },
  { name: 'Фиалка', value: '#8b5cf6' },
];

export function App() {
  const [tab, setTab] = useState<TabId>('dashboard');
  const [status, setStatus] = useState<ProtectionStatus | null>(null);
  const [decoys, setDecoys] = useState<DecoyEntry[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [wfpBlocks, setWfpBlocks] = useState<WfpBlockEntry[]>([]);
  const [allowlist, setAllowlist] = useState<string[]>([]);
  const [newAllowlistPath, setNewAllowlistPath] = useState('');
  const [liveConns, setLiveConns] = useState<LiveTcpConnection[]>([]);
  const [netFilter, setNetFilter] = useState('');
  const [netAutoRefresh, setNetAutoRefresh] = useState(false);
  const [logs, setLogs] = useState<ActivityLogEntry[]>([]);
  const [activeAlert, setActiveAlert] = useState<ThreatAlertEvent | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [customDecoyPath, setCustomDecoyPath] = useState('');
  const [customDecoyName, setCustomDecoyName] = useState('');

  const [scanTarget, setScanTarget] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const addToast = useCallback(
    (message: string, type: ToastType = 'info') => {
      const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
      setToasts((prev) => [...prev.slice(-3), { id, type, message }]);
      setTimeout(() => dismissToast(id), 4500);
    },
    [dismissToast],
  );

  const [prefs, setPrefs] = useState<UiPreferences>(() => {
    try {
      const saved = localStorage.getItem(PREFS_KEY);
      if (saved) return { ...DEFAULT_PREFS, ...JSON.parse(saved) };
    } catch {
      // ignore
    }
    return DEFAULT_PREFS;
  });

  useEffect(() => {
    localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));

    const resolvedTheme =
      prefs.theme === 'system'
        ? window.matchMedia('(prefers-color-scheme: dark)').matches
          ? 'dark'
          : 'light'
        : prefs.theme;
    document.documentElement.setAttribute('data-theme', resolvedTheme);
    document.documentElement.setAttribute('data-ui-style', prefs.uiStyle);
    document.documentElement.style.setProperty('--accent', prefs.accent);
    document.documentElement.style.setProperty('--lg-blur', `${prefs.blurPx}px`);
  }, [prefs]);

  const updatePrefs = useCallback((patch: Partial<UiPreferences>) => {
    setPrefs((prev) => ({ ...prev, ...patch }));
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [st, dc, qr, wf, lg, al] = await Promise.all([
        invoke<ProtectionStatus>('get_protection_status'),
        invoke<DecoyEntry[]>('list_decoys'),
        invoke<QuarantineItem[]>('list_quarantine'),
        invoke<WfpBlockEntry[]>('list_wfp_blocks'),
        invoke<ActivityLogEntry[]>('list_logs'),
        invoke<string[]>('list_allowlist'),
      ]);
      setStatus(st);
      setDecoys(dc);
      setQuarantine(qr);
      setWfpBlocks(wf);
      setLogs(lg);
      setAllowlist(al);
    } catch (e) {
      addToast(String(e), 'error');
    }
  }, [addToast]);

  const refreshLiveNet = useCallback(async () => {
    try {
      const conns = await invoke<LiveTcpConnection[]>('list_live_connections');
      setLiveConns(conns ?? []);
    } catch (e) {
      addToast(String(e), 'error');
    }
  }, [addToast]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    refreshAll();
    const timer = setInterval(refreshAll, 4000);
    const unlistenPromise = listen<ThreatAlertEvent>('threat-detected', (event) => {
      setActiveAlert(event.payload);
      refreshAll();
    });
    const unlistenUpdatePromise = listen<UpdateInfo>('update-available', (event) => {
      setUpdateInfo(event.payload);
      addToast(`Доступно обновление HoneyShield v${event.payload.latest_version}`, 'info');
    });
    return () => {
      clearInterval(timer);
      unlistenPromise.then((u) => u()).catch(() => {});
      unlistenUpdatePromise.then((u) => u()).catch(() => {});
    };
  }, [refreshAll, addToast]);

  useEffect(() => {
    if (tab !== 'network') return;
    refreshLiveNet();
    if (!netAutoRefresh) return;
    const timer = setInterval(refreshLiveNet, 2000);
    return () => clearInterval(timer);
  }, [tab, netAutoRefresh, refreshLiveNet]);

  const handleToggleEtw = async (enable: boolean) => {
    try {
      const st = await invoke<ProtectionStatus>('toggle_etw_monitor', { enable });
      setStatus(st);
      await refreshAll();
      addToast(enable ? 'ETW-монитор приманок включён' : 'ETW-монитор приманок остановлен', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleClipper = async (enable: boolean) => {
    try {
      const st = await invoke<ProtectionStatus>('toggle_clipper_guard', { enable });
      setStatus(st);
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleVss = async (enable: boolean) => {
    try {
      const st = await invoke<ProtectionStatus>('toggle_vss_guard', { enable });
      setStatus(st);
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleTrustSigned = async (trust: boolean) => {
    try {
      const st = await invoke<ProtectionStatus>('set_trust_signed', { trust });
      setStatus(st);
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleAutoUpdate = async (enable: boolean) => {
    try {
      const st = await invoke<ProtectionStatus>('set_auto_update', { enable });
      setStatus(st);
      addToast(
        enable ? 'Автопроверка обновлений включено' : 'Автопроверка обновлений выключено',
        'info',
      );
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    try {
      const info = await invoke<UpdateInfo>('check_for_updates');
      setUpdateInfo(info);
      if (info.update_available) {
        addToast(`Доступно обновление v${info.latest_version}`, 'info');
      } else {
        addToast(`Установлена последняя версия v${info.current_version}`, 'success');
      }
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleInstallUpdate = async () => {
    if (!updateInfo?.installer_url) return;
    setInstallingUpdate(true);
    try {
      await invoke('install_update', { installerUrl: updateInfo.installer_url });
      addToast('Открыта официальная страница релизов.', 'info');
    } catch (e) { addToast(String(e), 'error'); }
    finally { setInstallingUpdate(false); }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newAllowlistPath.trim();
    if (!trimmed) return;
    try {
      const updated = await invoke<string[]>('add_allowlist_entry', { path: trimmed });
      setAllowlist(updated);
      setNewAllowlistPath('');
      addToast('Путь добавлен в белый список', 'success');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleRemoveAllowlist = async (path: string) => {
    try {
      const updated = await invoke<string[]>('remove_allowlist_entry', { path });
      setAllowlist(updated);
      addToast('Удалено из белого списка', 'info');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleAddDecoy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customDecoyPath.trim()) return;
    try {
      await invoke('add_custom_decoy', {
        path: customDecoyPath.trim(),
        name: customDecoyName.trim() || null,
      });
      setCustomDecoyPath('');
      setCustomDecoyName('');
      await refreshAll();
      addToast('Приманка создана', 'success');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleDeleteQuarantine = async (id: string) => {
    try {
      await invoke('delete_quarantine_item', { id });
      if (activeAlert?.quarantine_item.id === id) setActiveAlert(null);
      await refreshAll();
      addToast('Объект удалён из карантина', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleRestoreQuarantine = async (id: string) => {
    try {
      await invoke('restore_quarantine_item', { id, addToAllowlist: true });
      if (activeAlert?.quarantine_item.id === id) setActiveAlert(null);
      await refreshAll();
      addToast('Файл восстановлен и добавлен в белый список', 'success');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleUnblockWfp = async (id: string) => {
    try {
      await invoke('unblock_wfp', { id });
      await refreshAll();
      addToast('Сеть для процесса разблокирована', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleBlockLiveProcess = async (exePath: string) => {
    if (!exePath) return;
    try {
      await invoke('block_process_wfp', { exePath, reason: null });
      await refreshAll();
      addToast('Сетевой доступ заблокирован через WFP', 'warning');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleRunSelfTest = async () => {
    try {
      const alert = await invoke<ThreatAlertEvent>('run_protection_self_test');
      if (alert) setActiveAlert(alert);
      await refreshAll();
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleRunScan = async (customPath?: string) => {
    setScanning(true);
    try {
      const res = await invoke<ScanResult>('run_yara_scan', {
        customPath: customPath ?? (scanTarget.trim() || null),
      });
      setScanResult(res);
      await refreshAll();
      addToast(
        res.threats_found > 0
          ? `Найдено угроз: ${res.threats_found}`
          : `Проверка завершена (${res.scanned_files} файлов)`,
        res.threats_found > 0 ? 'warning' : 'success',
      );
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setScanning(false);
    }
  };

  const handleQuarantineScanned = async (path: string) => {
    try {
      await invoke('quarantine_scanned_file', { path });
      setScanResult((prev) =>
        prev
          ? {
              ...prev,
              findings: prev.findings.filter((f) => f.path !== path),
            }
          : null,
      );
      await refreshAll();
      addToast('Файл помещён в карантин', 'success');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const moveWidget = (id: WidgetId, dir: -1 | 1) => {
    setPrefs((prev) => {
      const idx = prev.widgetOrder.indexOf(id);
      if (idx < 0) return prev;
      const target = idx + dir;
      if (target < 0 || target >= prev.widgetOrder.length) return prev;
      const copy = [...prev.widgetOrder];
      [copy[idx], copy[target]] = [copy[target], copy[idx]];
      return { ...prev, widgetOrder: copy };
    });
  };

  const toggleWidgetVisibility = (id: WidgetId) => {
    setPrefs((prev) => {
      const exists = prev.hiddenWidgets.includes(id);
      return {
        ...prev,
        hiddenWidgets: exists
          ? prev.hiddenWidgets.filter((w) => w !== id)
          : [...prev.hiddenWidgets, id],
      };
    });
  };

  const navItems: { id: TabId; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: 'dashboard', label: 'Обзор', icon: <ShieldCheck className="w-4 h-4" /> },
    { id: 'decoys', label: 'Приманки', icon: <Bug className="w-4 h-4" />, badge: status?.active_decoys },
    {
      id: 'quarantine',
      label: 'Карантин',
      icon: <Lock className="w-4 h-4" />,
      badge: status?.quarantine_count,
    },
    { id: 'network', label: 'Сеть (Live)', icon: <Network className="w-4 h-4" /> },
    { id: 'scanner', label: 'Сканер YARA-X', icon: <Search className="w-4 h-4" /> },
    { id: 'settings', label: 'Стили и Настройки', icon: <Sliders className="w-4 h-4" /> },
  ];

  const widgetLabels: Record<WidgetId, string> = {
    status_cards: 'Телеметрия защиты',
    quick_actions: 'Быстрые действия',
    activity_log: 'Журнал перехватов',
  };

  const filteredConns = liveConns.filter((c) => {
    if (!netFilter.trim()) return true;
    const q = netFilter.toLowerCase();
    return (
      c.process_name.toLowerCase().includes(q) ||
      c.remote_addr.includes(q) ||
      String(c.remote_port).includes(q)
    );
  });

  const accentText = getContrastText(prefs.accent);
  const activeModules = [
    status?.etw_active,
    status?.wfp_active,
    status?.clipper_guard_active,
    status?.vss_guard_active,
  ].filter(Boolean).length;

  return (
    <div
      className={`flex flex-col h-screen w-screen overflow-hidden ${
        prefs.animDensity === 'off' ? 'anim-off' : ''
      }`}
    >
      <WindowTitleBar
        title="HoneyShield"
        status={status}
        prefs={prefs}
        onUpdatePrefs={updatePrefs}
        onOpenPalette={() => setPaletteOpen(true)}
      />

      <div
        className="workspace"
        data-nav-pos={prefs.navPos}
        data-nav-mode={prefs.navMode}
      >
        {(prefs.ambientEnabled || prefs.uiStyle === 'liquid_glass') && (
          <div className="ambient-layer" />
        )}

        <nav className="app-nav" aria-label="Основная навигация">
          <div className="app-nav-list">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`nav-item ${tab === item.id ? 'is-active' : ''}`}
              >
                {item.icon}
                <span className="nav-label truncate">{item.label}</span>
                {typeof item.badge === 'number' && item.badge > 0 && (
                  <span
                    className="nav-badge ml-auto px-2 py-0.5 text-[11px] font-mono-num rounded-full"
                    style={
                      tab === item.id
                        ? { backgroundColor: 'rgba(255,255,255,0.2)', color: '#ffffff' }
                        : { backgroundColor: 'var(--bg-recessed)', color: 'var(--accent)' }
                    }
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            ))}
          </div>

          <div className="app-nav-footer nav-label mt-auto pt-3 border-t border-[var(--hairline)] px-2 space-y-0.5">
            <div className="text-[11px] font-medium text-[var(--fg-muted)]">Ядро защиты</div>
            <div className="text-[11px] font-mono-num text-[var(--fg-secondary)] truncate">
              ETW + WFP • v2.4.0
            </div>
          </div>
        </nav>

        <main className="app-main space-y-6">
          {status && !status.is_admin && (
            <div className="rounded-xl p-3.5 tactile-card border border-[var(--accent-warm)]/50 flex items-center gap-3 text-xs text-[var(--accent-warm)]">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>
                Запущено без прав администратора. Для перехвата PID через ETW и блокировки сети через WFP перезапустите HoneyShield от имени администратора.
              </span>
            </div>
          )}

          {tab === 'dashboard' && (
            <div className="space-y-5">
              {/* Top Header Row (PC Bot Controller layout) */}
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-[28px] font-bold tracking-tight text-[var(--fg-primary)] leading-tight">
                    Обзор
                  </h1>
                  <p className="text-xs text-[var(--fg-muted)] mt-0.5 font-mono-num">
                    Обновлено в {new Date().toLocaleTimeString()}
                  </p>
                </div>
                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => invoke<string>('export_logs').then((p) => addToast(`Журнал экспортирован: ${p}`, 'success')).catch((e) => addToast(String(e), 'error'))}
                    className="keycap-btn px-4 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-2 cursor-pointer"
                  >
                    <Activity className="w-3.5 h-3.5 text-[var(--fg-secondary)]" />
                    Журнал
                  </button>
                  <button
                    type="button"
                    onClick={() => refreshAll().then(() => addToast('Данные обновлены', 'success'))}
                    style={{
                      background: 'linear-gradient(135deg, var(--accent), color-mix(in srgb, var(--accent) 82%, #7c3aed))',
                      color: accentText,
                      boxShadow: '0 6px 16px color-mix(in srgb, var(--accent) 30%, transparent)',
                    }}
                    className="px-4 py-2 rounded-xl text-xs font-semibold flex items-center gap-2 cursor-pointer transition-transform active:scale-95"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    Обновить
                  </button>
                </div>
              </div>

              {/* Row 1: 3 Ring Gauge Metric Cards (PC Bot Controller style) */}
              <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="rounded-[20px] tactile-card p-5 flex items-center gap-4">
                  <RingGauge
                    percent={Math.round((activeModules / 4) * 100)}
                    color="var(--accent)"
                    icon={<ShieldCheck className="w-5 h-5" />}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--fg-secondary)]">Модули защиты</div>
                    <div className="text-2xl font-bold font-mono-num text-[var(--fg-primary)] mt-0.5">
                      {Math.round((activeModules / 4) * 100)}%
                    </div>
                    <div className="text-[11px] text-[var(--fg-muted)] mt-0.5 truncate">
                      {activeModules} из 4 активны
                    </div>
                  </div>
                </div>

                <div className="rounded-[20px] tactile-card p-5 flex items-center gap-4">
                  <RingGauge
                    percent={status?.active_decoys ? Math.min(100, status.active_decoys * 20) : 0}
                    color="#10b981"
                    icon={<Bug className="w-5 h-5" />}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--fg-secondary)]">Приманки</div>
                    <div className="text-2xl font-bold font-mono-num text-[var(--fg-primary)] mt-0.5">
                      {status?.active_decoys ?? 0}
                    </div>
                    <div className="text-[11px] text-[var(--fg-muted)] mt-0.5 truncate">
                      Срабатываний: {status?.triggered_count ?? 0}
                    </div>
                  </div>
                </div>

                <div className="rounded-[20px] tactile-card p-5 flex items-center gap-4">
                  <RingGauge
                    percent={Math.min(100, ((status?.wfp_blocks_count ?? 0) + (status?.clipper_blocked_count ?? 0)) * 20)}
                    color="#f59e0b"
                    icon={<WifiOff className="w-5 h-5" />}
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-medium text-[var(--fg-secondary)]">Блокировки</div>
                    <div className="text-2xl font-bold font-mono-num text-[var(--fg-primary)] mt-0.5">
                      {(status?.wfp_blocks_count ?? 0) + (status?.clipper_blocked_count ?? 0)}
                    </div>
                    <div className="text-[11px] text-[var(--fg-muted)] mt-0.5 truncate">
                      WFP: {status?.wfp_blocks_count ?? 0} • Буфер: {status?.clipper_blocked_count ?? 0}
                    </div>
                  </div>
                </div>
              </section>

              {/* Row 2: 2fr : 1fr Split (Modules List + Core Status Card) */}
              <section className="grid grid-cols-1 lg:grid-cols-[1.85fr_1fr] gap-4">
                <div className="rounded-[20px] tactile-card p-5 space-y-4">
                  <div className="flex items-center justify-between">
                    <h2 className="text-base font-bold text-[var(--fg-primary)]">Модули защиты</h2>
                    <button
                      type="button"
                      onClick={() => setTab('settings')}
                      className="text-xs font-medium text-[var(--accent)] hover:underline cursor-pointer"
                    >
                      Все настройки &gt;
                    </button>
                  </div>

                  <div className="divide-y divide-[var(--hairline)]">
                    <div className="py-3 flex items-center justify-between gap-4 first:pt-1">
                      <div className="flex items-center gap-3.5 min-w-0">
                        <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ backgroundColor: 'rgba(91, 79, 240, 0.14)', color: '#7c71ff' }}>
                          <Bug className="w-5 h-5" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">ETW-монитор</div>
                          <div className="text-xs text-[var(--fg-muted)] truncate">Перехват обращений к приманкам</div>
                        </div>
                      </div>
                      <div className="flex items-center gap-4 shrink-0">
                        <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: status?.etw_active ? '#10b981' : '#64748b' }} />
                          {status?.etw_active ? 'Работает' : 'Остановлен'}
                        </span>
                        <TactileToggle checked={Boolean(status?.etw_active)} onChange={handleToggleEtw} label="Переключить ETW-монитор" />
                      </div>
                    </div>

                    <div className="py-3 flex items-center justify-between gap-4">
                      <div className="flex items-center gap-3.5 min-w-0">
                        <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ backgroundColor: 'rgba(59, 130, 246, 0.14)', color: '#60a5fa' }}>
                          <WifiOff className="w-5 h-5" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">WFP-фаервол</div>
                          <div className="text-xs text-[var(--fg-muted)] truncate">Блокировка сети в ядре Windows</div>
                        </div>
                      </div>
                      <div className="flex items-center gap-4 shrink-0">
                        <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: status?.wfp_active ? '#10b981' : '#f59e0b' }} />
                          {status?.wfp_active ? 'Активен' : 'Нужен Админ'}
                        </span>
                        <button
                          type="button"
                          onClick={() => addToast(status?.is_admin ? 'WFP управляется ядром Windows' : 'Перезапустите от имени администратора', 'info')}
                          className="h-7 px-3 rounded-full text-[11px] font-semibold border cursor-pointer transition-opacity hover:opacity-85 shrink-0"
                          style={{
                            backgroundColor: status?.wfp_active ? 'color-mix(in srgb, var(--accent) 16%, transparent)' : 'rgba(245, 158, 11, 0.14)',
                            borderColor: status?.wfp_active ? 'color-mix(in srgb, var(--accent) 40%, transparent)' : 'rgba(245, 158, 11, 0.4)',
                            color: status?.wfp_active ? 'var(--accent)' : '#f59e0b',
                          }}
                        >
                          {status?.wfp_active ? 'Ядро ОС' : 'Ограничено'}
                        </button>
                      </div>
                    </div>

                    <div className="py-3 flex items-center justify-between gap-4">
                      <div className="flex items-center gap-3.5 min-w-0">
                        <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ backgroundColor: 'rgba(16, 185, 129, 0.14)', color: '#34d399' }}>
                          <ClipboardCheck className="w-5 h-5" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">Защита буфера</div>
                          <div className="text-xs text-[var(--fg-muted)] truncate">Откат подмены криптокошельков</div>
                        </div>
                      </div>
                      <div className="flex items-center gap-4 shrink-0">
                        <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: status?.clipper_guard_active ? '#10b981' : '#64748b' }} />
                          {status?.clipper_guard_active ? 'Работает' : 'Остановлен'}
                        </span>
                        <TactileToggle checked={Boolean(status?.clipper_guard_active)} onChange={handleToggleClipper} label="Переключить защиту буфера" />
                      </div>
                    </div>

                    <div className="py-3 flex items-center justify-between gap-4 last:pb-1">
                      <div className="flex items-center gap-3.5 min-w-0">
                        <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0" style={{ backgroundColor: 'rgba(245, 158, 11, 0.14)', color: '#fbbf24' }}>
                          <Lock className="w-5 h-5" />
                        </div>
                        <div className="min-w-0">
                          <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">Защита копий (VSS)</div>
                          <div className="text-xs text-[var(--fg-muted)] truncate">Блокировка удаления теневых копий</div>
                        </div>
                      </div>
                      <div className="flex items-center gap-4 shrink-0">
                        <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: status?.vss_guard_active ? '#10b981' : '#64748b' }} />
                          {status?.vss_guard_active ? 'Работает' : 'Остановлен'}
                        </span>
                        <TactileToggle checked={Boolean(status?.vss_guard_active)} onChange={handleToggleVss} label="Переключить защиту теневых копий" />
                      </div>
                    </div>
                  </div>
                </div>

                {/* Right Core Status Card (like Telegram-bot card in PC Bot Controller) */}
                <div className="rounded-[20px] tactile-card p-5 flex flex-col justify-between gap-5">
                  <div className="space-y-4">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <div className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0" style={{ backgroundColor: 'rgba(59, 130, 246, 0.16)', color: '#60a5fa' }}>
                          <ShieldCheck className="w-4 h-4" />
                        </div>
                        <h2 className="text-base font-bold text-[var(--fg-primary)] truncate">Ядро HoneyShield</h2>
                      </div>
                      <span className="flex items-center gap-1.5 text-xs font-medium shrink-0" style={{ color: status?.etw_active ? '#10b981' : '#f59e0b' }}>
                        <span className="w-2 h-2 rounded-full" style={{ backgroundColor: status?.etw_active ? '#10b981' : '#f59e0b' }} />
                        {status?.etw_active ? 'На страже' : 'Ожидание'}
                      </span>
                    </div>

                    <div className="divide-y divide-[var(--hairline)] text-xs">
                      <div className="py-2.5 flex items-center justify-between gap-2">
                        <span className="text-[var(--fg-muted)]">Права доступа</span>
                        <span className="font-semibold text-[var(--fg-primary)]">{status?.is_admin ? 'Администратор' : 'Пользователь'}</span>
                      </div>
                      <div className="py-2.5 flex items-center justify-between gap-2">
                        <span className="text-[var(--fg-muted)]">Сканер YARA-X</span>
                        <span className="font-semibold text-[var(--fg-primary)]">Готов</span>
                      </div>
                      <div className="py-2.5 flex items-center justify-between gap-2">
                        <span className="text-[var(--fg-muted)]">В карантине</span>
                        <span className="font-semibold font-mono-num text-[var(--fg-primary)]">
                          {(() => {
                            const n = status?.quarantine_count ?? 0;
                            const mod10 = n % 10;
                            const mod100 = n % 100;
                            if (mod10 === 1 && mod100 !== 11) return `${n} файл`;
                            if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return `${n} файла`;
                            return `${n} файлов`;
                          })()}
                        </span>
                      </div>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      setTab('scanner');
                      handleRunScan();
                    }}
                    className="keycap-btn w-full py-2.5 rounded-xl bg-[var(--bg-recessed)] text-xs font-semibold text-[var(--fg-primary)] flex items-center justify-center gap-2 cursor-pointer"
                  >
                    <Search className="w-4 h-4 text-[var(--accent)]" />
                    Быстрая проверка YARA-X
                  </button>
                </div>
              </section>

              {/* Row 3: Quick Actions Bar (4 tiles in a row, PC Bot Controller style) */}
              <section className="space-y-3">
                <h2 className="text-sm font-bold text-[var(--fg-primary)]">Быстрые действия</h2>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
                  <button
                    type="button"
                    onClick={handleRunSelfTest}
                    className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
                  >
                    <Zap className="w-4 h-4 text-[var(--accent-warm)] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">Тест защиты</div>
                      <div className="text-[11px] text-[var(--fg-muted)] truncate">Симулятор стиллера</div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => invoke('redeploy_decoys').then(() => { refreshAll(); addToast('Приманки обновлены', 'success'); })}
                    className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
                  >
                    <RefreshCw className="w-4 h-4 text-[var(--accent)] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">Обновить приманки</div>
                      <div className="text-[11px] text-[var(--fg-muted)] truncate">Восстановить ловушки</div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setTab('network')}
                    className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
                  >
                    <Network className="w-4 h-4 text-[var(--accent-info)] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">Монитор сети</div>
                      <div className="text-[11px] text-[var(--fg-muted)] truncate">Live TCP + WFP</div>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setTab('quarantine')}
                    className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent-danger)] transition-colors cursor-pointer"
                  >
                    <Lock className="w-4 h-4 text-[var(--accent-danger)] shrink-0" />
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-[var(--accent-danger)] truncate">Открыть карантин</div>
                      <div className="text-[11px] text-[var(--fg-muted)] truncate">{status?.quarantine_count ?? 0} изолировано</div>
                    </div>
                  </button>
                </div>
              </section>
            </div>
          )}

          {tab === 'decoys' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold text-[var(--fg-primary)]">Приманки для стиллеров</h1>
                  <p className="text-sm text-[var(--fg-secondary)]">
                    Любой неизвестный процесс, обратившийся к этим файлам, мгновенно блокируется
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => invoke('redeploy_decoys').then(refreshAll)}
                  className="keycap-btn px-4 py-2.5 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-2 cursor-pointer"
                >
                  <RefreshCw className="w-4 h-4 text-[var(--accent)]" />
                  Восстановить все базовые приманки
                </button>
              </div>

              <form onSubmit={handleAddDecoy} className="rounded-2xl tactile-card p-5 space-y-3">
                <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
                  Добавить свою приманку
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <input
                    type="text"
                    value={customDecoyPath}
                    onChange={(e) => setCustomDecoyPath(e.target.value)}
                    placeholder="Путь, например C:\Users\User\Desktop\passwords.txt"
                    className="md:col-span-2 px-3.5 py-2.5 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
                  />
                  <input
                    type="text"
                    value={customDecoyName}
                    onChange={(e) => setCustomDecoyName(e.target.value)}
                    placeholder="Название (необязательно)"
                    className="px-3.5 py-2.5 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
                  />
                </div>
                <button
                  type="submit"
                  style={{ color: accentText }}
                  className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-bold inline-flex items-center gap-2 cursor-pointer"
                >
                  <Plus className="w-4 h-4" />
                  Создать приманку
                </button>
              </form>

              <div className="grid grid-cols-1 gap-3">
                {decoys.map((d) => (
                  <div
                    key={d.id}
                    className="rounded-2xl tactile-card p-4 flex flex-wrap items-center justify-between gap-4"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                          {d.name}
                        </span>
                        <span className="text-[11px] px-2 py-0.5 rounded-md tactile-well text-[var(--accent)]">
                          {d.category === 'Browser'
                            ? 'Браузер'
                            : d.category === 'CryptoWallet'
                            ? 'Криптокошелёк'
                            : d.category === 'DevSecrets'
                            ? 'Секреты'
                            : d.category === 'CredentialManager'
                            ? 'Пароли Windows'
                            : 'Своя'}
                        </span>
                      </div>
                      <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate">{d.path}</p>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <span
                        className="text-xs font-mono-num px-2.5 py-1 rounded-full tactile-well"
                        style={{
                          color:
                            d.status === 'Triggered' ? 'var(--accent-danger)' : 'var(--accent)',
                        }}
                      >
                        {d.status === 'Triggered'
                          ? `Сработала (${d.trigger_count})`
                          : 'Активна'}
                      </span>
                      <button
                        type="button"
                        onClick={() => invoke('remove_decoy', { id: d.id }).then(refreshAll)}
                        aria-label="Удалить приманку"
                        className="keycap-btn p-2 rounded-xl bg-[var(--bg-raised)] text-[var(--fg-muted)] hover:text-[var(--accent-danger)] cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {tab === 'quarantine' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-bold text-[var(--fg-primary)]">Карантин и Блокировки сети</h1>
                <p className="text-sm text-[var(--fg-secondary)]">
                  Изолированные угрозы и активные правила Windows Filtering Platform (WFP)
                </p>
              </div>

              <section className="space-y-3">
                <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
                  Пойманные процессы и файлы ({quarantine.length})
                </h2>
                {quarantine.length === 0 ? (
                  <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
                    Карантин пуст — угроз не обнаружено.
                  </div>
                ) : (
                  quarantine.map((item) => (
                    <div
                      key={item.id}
                      className="rounded-2xl tactile-card p-4 flex flex-wrap items-center justify-between gap-4"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-bold text-[var(--fg-primary)]">
                            {item.process_name}
                          </span>
                          <span className="text-[11px] font-mono-num px-2 py-0.5 rounded-md tactile-well text-[var(--fg-secondary)]">
                            {item.status === 'Quarantined'
                              ? 'В карантине'
                              : item.status === 'Restored'
                              ? 'Восстановлен'
                              : 'Удалён'}
                          </span>
                          {item.wfp_blocked && (
                            <span className="text-[11px] px-2 py-0.5 rounded-md bg-[var(--accent-info)]/15 text-[var(--accent-info)]">
                              WFP Сеть заблокирована
                            </span>
                          )}
                        </div>
                        <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate">
                          {item.original_path}
                        </p>
                        <p className="text-[11px] text-[var(--fg-secondary)] truncate">
                          Причина: {item.decoy_hit}
                        </p>
                      </div>

                      {item.status === 'Quarantined' && (
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => handleRestoreQuarantine(item.id)}
                            className="keycap-btn px-3 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-secondary)] flex items-center gap-1.5 cursor-pointer"
                          >
                            <RotateCcw className="w-3.5 h-3.5" />
                            Восстановить
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDeleteQuarantine(item.id)}
                            className="keycap-btn px-3 py-2 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            Удалить
                          </button>
                        </div>
                      )}
                    </div>
                  ))
                )}
              </section>

              <section className="space-y-3">
                <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
                  Активные WFP-блокировки интернета ({wfpBlocks.length})
                </h2>
                {wfpBlocks.length === 0 ? (
                  <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
                    Нет заблокированных программ в WFP.
                  </div>
                ) : (
                  wfpBlocks.map((b) => (
                    <div
                      key={b.id}
                      className="rounded-2xl tactile-card p-4 flex flex-wrap items-center justify-between gap-4"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <p className="text-xs font-mono-num text-[var(--fg-primary)] truncate">
                          {b.exe_path}
                        </p>
                        <p className="text-[11px] text-[var(--fg-muted)] truncate">{b.reason}</p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleUnblockWfp(b.id)}
                        className="keycap-btn px-3 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] cursor-pointer"
                      >
                        Разблокировать сеть
                      </button>
                    </div>
                  ))
                )}
              </section>
            </div>
          )}

          {tab === 'network' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold text-[var(--fg-primary)]">
                    Монитор сети (Live TCP)
                  </h1>
                  <p className="text-sm text-[var(--fg-secondary)]">
                    Активные подключения программ в реальном времени с блокировкой в WFP за 1 клик
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-xl tactile-card">
                    <span className="text-xs text-[var(--fg-secondary)]">Авто (2с)</span>
                    <TactileToggle
                      checked={netAutoRefresh}
                      onChange={setNetAutoRefresh}
                      label="Автопроверка обновлений сети каждые 2 секунды"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={refreshLiveNet}
                    className="keycap-btn px-4 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-2 cursor-pointer"
                  >
                    <RefreshCw className="w-4 h-4 text-[var(--accent)]" />
                    Обновить список
                  </button>
                </div>
              </div>

              <div className="rounded-2xl tactile-card p-4 space-y-3">
                <input
                  type="text"
                  value={netFilter}
                  onChange={(e) => setNetFilter(e.target.value)}
                  placeholder="Фильтр по процессу, IP или порту..."
                  className="w-full px-3.5 py-2.5 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
                />

                <div className="space-y-2 max-h-[440px] overflow-y-auto">
                  {filteredConns.length === 0 ? (
                    <p className="text-xs text-[var(--fg-muted)] py-4 text-center">
                      Активные внешние TCP-соединения не найдены.
                    </p>
                  ) : (
                    filteredConns.slice(0, 60).map((c, idx) => (
                      <div
                        key={`${c.pid}-${c.local_port}-${c.remote_addr}-${idx}`}
                        className="rounded-xl tactile-well p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
                      >
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-[var(--fg-primary)]">
                              {c.process_name}
                            </span>
                            <span className="font-mono-num text-[11px] text-[var(--fg-muted)]">
                              PID {c.pid}
                            </span>
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-mono-num bg-[var(--accent)]/15 text-[var(--accent)]">
                              {c.state}
                            </span>
                          </div>
                          <div className="font-mono-num text-[11px] text-[var(--fg-secondary)] truncate">
                            {c.local_addr}:{c.local_port} → {c.remote_addr}:{c.remote_port}
                          </div>
                        </div>
                        {c.exe_path && (
                          <button
                            type="button"
                            onClick={() => handleBlockLiveProcess(c.exe_path)}
                            className="keycap-btn px-3 py-1.5 rounded-lg bg-[var(--bg-raised)] text-[11px] font-semibold text-[var(--accent-danger)] flex items-center gap-1.5 cursor-pointer shrink-0"
                          >
                            <WifiOff className="w-3.5 h-3.5" />
                            Заблокировать WFP
                          </button>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {tab === 'scanner' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-bold text-[var(--fg-primary)]">Быстрый сканер YARA-X</h1>
                <p className="text-sm text-[var(--fg-secondary)]">
                  Многопоточный движок VirusTotal YARA-X на Rust с низким приоритетом I/O, проверкой подписи и энтропии
                </p>
              </div>

              <div className="rounded-2xl tactile-card p-5 space-y-4">
                <div className="flex flex-wrap gap-3">
                  <input
                    type="text"
                    value={scanTarget}
                    onChange={(e) => setScanTarget(e.target.value)}
                    placeholder="Оставьте пустым для быстрой проверки (Загрузки, Рабочий стол, Temp, Автозагрузка)"
                    className="flex-1 min-w-[240px] px-3.5 py-2.5 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
                  />
                  <button
                    type="button"
                    disabled={scanning}
                    onClick={() => handleRunScan()}
                    style={{ color: accentText }}
                    className="keycap-btn px-5 py-2.5 rounded-xl bg-[var(--accent)] text-xs font-bold flex items-center gap-2 cursor-pointer disabled:opacity-60"
                  >
                    <FolderSearch className="w-4 h-4" />
                    {scanning ? 'Сканирование...' : 'Запустить проверку'}
                  </button>
                </div>

                {scanResult && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
                    <div className="rounded-xl tactile-well p-3">
                      <span className="text-[11px] text-[var(--fg-muted)]">Проверено файлов</span>
                      <div className="text-lg font-bold font-mono-num">{scanResult.scanned_files}</div>
                    </div>
                    <div className="rounded-xl tactile-well p-3">
                      <span className="text-[11px] text-[var(--fg-muted)]">Найдено угроз</span>
                      <div
                        className="text-lg font-bold font-mono-num"
                        style={{
                          color: scanResult.threats_found > 0 ? 'var(--accent-danger)' : 'var(--accent)',
                        }}
                      >
                        {scanResult.threats_found}
                      </div>
                    </div>
                    <div className="rounded-xl tactile-well p-3">
                      <span className="text-[11px] text-[var(--fg-muted)]">Время</span>
                      <div className="text-lg font-bold font-mono-num">{scanResult.duration_ms} мс</div>
                    </div>
                  </div>
                )}
              </div>

              {scanResult && scanResult.findings.length === 0 && (
                <div className="rounded-2xl tactile-card p-6 flex items-center gap-3 text-sm text-[var(--accent)]">
                  <CheckCircle2 className="w-5 h-5" />
                  <span>Угроз по базам YARA-X и эвристике не обнаружено.</span>
                </div>
              )}

              {scanResult && scanResult.findings.length > 0 && (
                <div className="space-y-3">
                  {scanResult.findings.map((f) => (
                    <div
                      key={f.path}
                      className="rounded-2xl tactile-card p-4 flex flex-wrap items-center justify-between gap-4 border border-[var(--accent-danger)]/40"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-xs font-bold px-2 py-0.5 rounded-md bg-[var(--accent-danger)]/20 text-[var(--accent-danger)]">
                            {f.severity}
                          </span>
                          <span className="text-xs font-mono-num text-[var(--fg-primary)]">
                            {f.rules.join(', ')}
                          </span>
                        </div>
                        <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate">{f.path}</p>
                        <p className="text-[11px] font-mono-num text-[var(--fg-secondary)]">
                          Энтропия: {f.entropy} | Подпись: {f.is_signed ? 'Есть' : 'Нет'}
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleQuarantineScanned(f.path)}
                        className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
                      >
                        <Lock className="w-3.5 h-3.5" />
                        В карантин
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'settings' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-bold text-[var(--fg-primary)]">Стили, Акценты и Защита</h1>
                <p className="text-sm text-[var(--fg-secondary)]">
                  6 визуальных стилей интерфейса, палитра акцентов и модули активной защиты
                </p>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                <section className="rounded-2xl tactile-card p-5 space-y-4">
                  <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
                    Визуальный стиль интерфейса
                  </h2>
                  <StylePickerGrid
                    value={prefs.uiStyle}
                    onChange={(uiStyle: UiStyle) => setPrefs((p) => ({ ...p, uiStyle }))}
                  />

                  <div className="space-y-2 pt-2">
                    <span className="text-xs text-[var(--fg-muted)]">Тема оформления (CraftSphere Palette)</span>
                    <div className="flex flex-wrap gap-2">
                      {(
                        [
                          { id: 'dark', label: 'Обсидиан' },
                          { id: 'light', label: 'Снежная' },
                          { id: 'classic', label: 'Сланец' },
                          { id: 'oled', label: 'OLED' },
                          { id: 'system', label: 'Система' },
                        ] as { id: ThemeMode; label: string }[]
                      ).map((mode) => (
                        <button
                          key={mode.id}
                          type="button"
                          onClick={() => setPrefs((p) => ({ ...p, theme: mode.id }))}
                          style={prefs.theme === mode.id ? { color: accentText } : undefined}
                          className={`keycap-btn px-3.5 py-2 rounded-xl text-xs font-medium cursor-pointer ${
                            prefs.theme === mode.id
                              ? 'bg-[var(--accent)] font-bold'
                              : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                          }`}
                        >
                          {mode.label}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <span className="text-xs text-[var(--fg-muted)]">Цветовой акцент</span>
                    <div className="flex flex-wrap items-center gap-2.5">
                      {ACCENT_PRESETS.map((a) => (
                        <button
                          key={a.value}
                          type="button"
                          title={a.name}
                          onClick={() => setPrefs((p) => ({ ...p, accent: a.value }))}
                          className="w-7 h-7 rounded-full border-2 cursor-pointer transition-transform hover:scale-110"
                          style={{
                            backgroundColor: a.value,
                            borderColor: prefs.accent === a.value ? 'var(--fg-primary)' : 'transparent',
                          }}
                        />
                      ))}
                      <input
                        type="color"
                        aria-label="Свой цвет акцента"
                        value={prefs.accent}
                        onChange={(e) => setPrefs((p) => ({ ...p, accent: e.target.value }))}
                        className="w-8 h-7 rounded cursor-pointer bg-transparent border-0"
                      />
                    </div>
                  </div>

                  {prefs.uiStyle === 'liquid_glass' && (
                    <div className="space-y-1.5 pt-1">
                      <div className="flex justify-between text-xs">
                        <span className="text-[var(--fg-secondary)]">Интенсивность размытия</span>
                        <span className="font-mono-num min-w-[4ch] text-right">{prefs.blurPx}px</span>
                      </div>
                      <input
                        type="range"
                        min={0}
                        max={28}
                        value={prefs.blurPx}
                        onChange={(e) => setPrefs((p) => ({ ...p, blurPx: Number(e.target.value) }))}
                        className="w-full accent-[var(--accent)]"
                      />
                    </div>
                  )}
                </section>

                <section className="rounded-2xl tactile-card p-5 space-y-4">
                  <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
                    Расположение меню и Модули защиты
                  </h2>

                  <div className="space-y-2">
                    <span className="text-xs text-[var(--fg-muted)]">Сторона панели навигации</span>
                    <div className="flex flex-wrap gap-2">
                      {(['left', 'right', 'top', 'bottom'] as NavPos[]).map((pos) => (
                        <button
                          key={pos}
                          type="button"
                          onClick={() => setPrefs((p) => ({ ...p, navPos: pos }))}
                          style={prefs.navPos === pos ? { color: accentText } : undefined}
                          className={`keycap-btn px-3 py-1.5 rounded-xl text-xs cursor-pointer ${
                            prefs.navPos === pos
                              ? 'bg-[var(--accent)] font-bold'
                              : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                          }`}
                        >
                          {pos === 'left'
                            ? 'Слева'
                            : pos === 'right'
                            ? 'Справа'
                            : pos === 'top'
                            ? 'Сверху'
                            : 'Снизу'}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <span className="text-xs text-[var(--fg-muted)]">Стиль панели (Макет)</span>
                    <div className="flex flex-wrap gap-2">
                      {(['docked', 'bento', 'floating'] as NavMode[]).map((m) => (
                        <button
                          key={m}
                          type="button"
                          onClick={() => setPrefs((p) => ({ ...p, navMode: m }))}
                          style={prefs.navMode === m ? { color: accentText } : undefined}
                          className={`keycap-btn px-3 py-1.5 rounded-xl text-xs cursor-pointer ${
                            prefs.navMode === m
                              ? 'bg-[var(--accent)] font-bold'
                              : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                          }`}
                        >
                          {m === 'docked' ? 'Asymmetric (224px)' : m === 'bento' ? 'Bento Rail (64px)' : 'Плавающая'}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <span className="text-xs text-[var(--fg-muted)]">Плотность анимаций</span>
                    <div className="flex flex-wrap gap-2">
                      {(['off', 'minimal', 'full'] as AnimDensity[]).map((d) => (
                        <button
                          key={d}
                          type="button"
                          onClick={() => setPrefs((p) => ({ ...p, animDensity: d }))}
                          style={prefs.animDensity === d ? { color: accentText } : undefined}
                          className={`keycap-btn px-3 py-1.5 rounded-xl text-xs cursor-pointer ${
                            prefs.animDensity === d
                              ? 'bg-[var(--accent)] font-bold'
                              : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                          }`}
                        >
                          {d === 'off' ? 'Выкл' : d === 'minimal' ? 'Минимум' : 'Полные'}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2 pt-1">
                    <span className="text-xs text-[var(--fg-muted)]">Порядок и видимость виджетов</span>
                    <div className="space-y-2">
                      {prefs.widgetOrder.map((wId, idx) => (
                        <div
                          key={wId}
                          className="flex items-center justify-between gap-2 p-2.5 rounded-xl tactile-well"
                        >
                          <span className="text-xs text-[var(--fg-primary)]">
                            {widgetLabels[wId]}
                          </span>
                          <div className="flex items-center gap-2">
                            <button
                              type="button"
                              disabled={idx === 0}
                              onClick={() => moveWidget(wId, -1)}
                              className="p-1.5 rounded-lg bg-[var(--bg-raised)] disabled:opacity-30 cursor-pointer"
                            >
                              <ArrowUp className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={idx === prefs.widgetOrder.length - 1}
                              onClick={() => moveWidget(wId, 1)}
                              className="p-1.5 rounded-lg bg-[var(--bg-raised)] disabled:opacity-30 cursor-pointer"
                            >
                              <ArrowDown className="w-3.5 h-3.5" />
                            </button>
                            <TactileToggle
                              checked={!prefs.hiddenWidgets.includes(wId)}
                              onChange={() => toggleWidgetVisibility(wId)}
                            />
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2.5 pt-2 border-t border-[var(--hairline)]">
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-[var(--fg-secondary)]">
                        Crypto-Clipper Guard (защита буфера)
                      </span>
                      <TactileToggle
                        checked={Boolean(status?.clipper_guard_active)}
                        onChange={handleToggleClipper}
                      />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-[var(--fg-secondary)]">
                        VSS Guard (защита теневых копий)
                      </span>
                      <TactileToggle
                        checked={Boolean(status?.vss_guard_active)}
                        onChange={handleToggleVss}
                      />
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-[var(--fg-secondary)]">
                        Доверять подписанным системным файлам
                      </span>
                      <TactileToggle
                        checked={Boolean(status?.trust_signed_microsoft)}
                        onChange={handleToggleTrustSigned}
                      />
                    </div>
                    <div className="pt-2.5 border-t border-[var(--hairline)] space-y-2.5">
                      <div className="flex items-center justify-between gap-3">
                        <div className="min-w-0">
                          <div className="text-xs font-medium text-[var(--fg-secondary)]">
                            Автопроверка обновлений
                          </div>
                          <div className="text-[11px] text-[var(--fg-muted)] font-mono-num">
                            Текущая версия: v{updateInfo?.current_version ?? '2.4.1'}
                          </div>
                        </div>
                        <TactileToggle
                          checked={status?.auto_update !== false}
                          onChange={handleToggleAutoUpdate}
                          label="Переключить автопроверку обновлений"
                        />
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={checkingUpdate}
                          onClick={handleCheckUpdates}
                          className="keycap-btn px-3 py-1.5 rounded-xl text-xs font-medium bg-[var(--bg-recessed)] border border-[var(--hairline)] text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                        >
                          <RefreshCw className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin' : ''}`} />
                          <span>{checkingUpdate ? 'Проверка...' : 'Проверить обновления'}</span>
                        </button>

                        {updateInfo?.update_available && updateInfo.installer_url && (
                          <button
                            type="button"
                            disabled={installingUpdate}
                            onClick={handleInstallUpdate}
                            className="keycap-btn px-3 py-1.5 rounded-xl text-xs font-semibold bg-[var(--accent)] text-white flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                          >
                            <Download className="w-3.5 h-3.5" />
                            <span>
                              {installingUpdate
                                ? 'Открытие...'
                                : `Страница v${updateInfo.latest_version}`}
                            </span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                </section>
              </div>

              <TelemetrySettings />
              {/* Allowlist Manager */}
              <section className="rounded-2xl tactile-card p-5 space-y-4">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold text-[var(--fg-primary)] flex items-center gap-2">
                      <Shield className="w-4 h-4 text-[var(--accent)]" />
                      Белый список (Allowlist)
                    </h2>
                    <p className="text-xs text-[var(--fg-muted)]">
                      Процессы и пути, которым разрешён доступ без срабатывания ловушек
                    </p>
                  </div>
                  <span className="text-xs font-mono-num px-2.5 py-1 rounded-full tactile-well text-[var(--fg-secondary)]">
                    {allowlist.length}
                  </span>
                </div>

                <form onSubmit={handleAddAllowlist} className="flex flex-wrap gap-2.5">
                  <input
                    type="text"
                    value={newAllowlistPath}
                    onChange={(e) => setNewAllowlistPath(e.target.value)}
                    placeholder="Путь к .exe или папке, например C:\Program Files\MyApp\app.exe"
                    className="flex-1 min-w-[240px] px-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
                  />
                  <button
                    type="submit"
                    style={{ color: accentText }}
                    className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Plus className="w-4 h-4" />
                    Добавить
                  </button>
                </form>

                {allowlist.length === 0 ? (
                  <div className="rounded-xl tactile-well p-4 text-xs text-[var(--fg-muted)] text-center">
                    Белый список пуст.
                  </div>
                ) : (
                  <div className="space-y-2 max-h-56 overflow-y-auto">
                    {allowlist.map((entry) => (
                      <div
                        key={entry}
                        className="rounded-xl tactile-well px-3.5 py-2.5 flex items-center justify-between gap-3"
                      >
                        <span className="text-xs font-mono-num text-[var(--fg-primary)] truncate">
                          {entry}
                        </span>
                        <button
                          type="button"
                          aria-label={`Удалить ${entry}`}
                          onClick={() => handleRemoveAllowlist(entry)}
                          className="p-1.5 rounded-lg bg-[var(--bg-raised)] text-[var(--fg-muted)] hover:text-[var(--accent-danger)] cursor-pointer shrink-0"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          )}
        </main>
      </div>

      <ThreatAlertModal
        alert={activeAlert}
        onDelete={handleDeleteQuarantine}
        onKeep={() => setActiveAlert(null)}
        onRestore={handleRestoreQuarantine}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setTab}
        onRunScan={() => {
          setTab('scanner');
          handleRunScan();
        }}
        onRunSelfTest={handleRunSelfTest}
        onSelectTheme={(theme) => updatePrefs({ theme })}
        onSelectStyle={(uiStyle) => updatePrefs({ uiStyle })}
      />

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

export default App;
