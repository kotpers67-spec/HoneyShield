import { useEffect, useState, useCallback } from 'react';
import { listen } from '@tauri-apps/api/event';
import {
  ShieldCheck,
  ShieldAlert,
  Bug,
  Lock,
  WifiOff,
  Search,
  Sliders,
  Trash2,
  RotateCcw,
  RefreshCw,
  Activity,
  FolderSearch,
  CheckCircle2,
  Network,
  ClipboardCheck,
  Zap,
  Cpu,
  ListChecks,
  Unlock,
  ArrowRight,
} from 'lucide-react';
import { honeyshieldApi } from './api/honeyshield';
import { telemetry } from './telemetryRuntime';
import { WindowTitleBar } from './components/WindowTitleBar';
import { TactileToggle } from './components/TactileToggle';
import { ThreatAlertModal } from './components/ThreatAlertModal';
import { CommandPalette } from './components/CommandPalette';
import { ToastContainer } from './components/ToastContainer';
import { RingGauge } from './components/RingGauge';
import { DecoysTab } from './tabs/DecoysTab';
import { ProcessesTab } from './tabs/ProcessesTab';
import { StartupTab } from './tabs/StartupTab';
import { UnlockerTab } from './tabs/UnlockerTab';
import { EventsTab } from './tabs/EventsTab';
import { SettingsTab } from './tabs/SettingsTab';
import { getContrastText } from './utils/contrast';
import type {
  DecoyEntry,
  EventLogEntry,
  LiveTcpConnection,
  ProtectionSettings,
  ProtectionStats,
  ProtectionStatus,
  QuarantineItem,
  ScanResult,
  TabId,
  ThreatAlertEvent,
  ToastItem,
  ToastType,
  UiPreferences,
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

export function App() {
  const [tab, setTab] = useState<TabId>('dashboard');
  useEffect(() => {
    telemetry.trackFeature('tab_' + tab);
  }, [tab]);
  const [status, setStatus] = useState<ProtectionStatus | null>(null);
  const [stats, setStats] = useState<ProtectionStats | null>(null);
  const [settings, setSettings] = useState<ProtectionSettings | null>(null);
  const [decoys, setDecoys] = useState<DecoyEntry[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantineItem[]>([]);
  const [wfpBlocks, setWfpBlocks] = useState<WfpBlockEntry[]>([]);
  const [allowlist, setAllowlist] = useState<string[]>([]);
  const [liveConns, setLiveConns] = useState<LiveTcpConnection[]>([]);
  const [netFilter, setNetFilter] = useState('');
  const [netAutoRefresh, setNetAutoRefresh] = useState(false);
  const [recentEvents, setRecentEvents] = useState<EventLogEntry[]>([]);
  const [eventsTick, setEventsTick] = useState(0);
  const [activeAlert, setActiveAlert] = useState<ThreatAlertEvent | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);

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

    const applyTheme = () => {
      const resolvedTheme =
        prefs.theme === 'system'
          ? window.matchMedia('(prefers-color-scheme: dark)').matches
            ? 'dark'
            : 'light'
          : prefs.theme;
      document.documentElement.setAttribute('data-theme', resolvedTheme);
    };

    applyTheme();
    document.documentElement.setAttribute('data-ui-style', prefs.uiStyle);
    document.documentElement.style.setProperty('--accent', prefs.accent);
    document.documentElement.style.setProperty('--lg-blur', `${prefs.blurPx}px`);

    if (prefs.theme === 'system') {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      const onChange = () => applyTheme();
      mq.addEventListener('change', onChange);
      return () => mq.removeEventListener('change', onChange);
    }
  }, [prefs]);

  const updatePrefs = useCallback((patch: Partial<UiPreferences>) => {
    setPrefs((prev) => ({ ...prev, ...patch }));
  }, []);

  const refreshAll = useCallback(
    async (silent = false) => {
      try {
        const [st, cfg, dc, qr, wf, ev, al] = await Promise.all([
          honeyshieldApi.getProtectionStatus(),
          honeyshieldApi.getSettings(),
          honeyshieldApi.listDecoys(),
          honeyshieldApi.listQuarantine(),
          honeyshieldApi.listWfpBlocks(),
          honeyshieldApi.listEvents({ limit: 8 }),
          honeyshieldApi.listAllowlist(),
        ]);
        setStatus(st);
        setStats(st.stats);
        setSettings(cfg);
        setDecoys(dc);
        setQuarantine(qr);
        setWfpBlocks(wf);
        setRecentEvents(ev);
        setAllowlist(al);
      } catch (e) {
        if (!silent) addToast(String(e), 'error');
      }
    },
    [addToast],
  );

  const refreshLiveNet = useCallback(async () => {
    try {
      const conns = await honeyshieldApi.listLiveConnections();
      setLiveConns(conns ?? []);
    } catch (e) {
      addToast(String(e), 'error');
    }
  }, [addToast]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && (e.code === 'KeyK' || e.key.toLowerCase() === 'k')) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    refreshAll();
    const timer = setInterval(() => refreshAll(true), 4500);
    const unlistenThreat = listen<ThreatAlertEvent>('threat-detected', (event) => {
      setActiveAlert(event.payload);
      setEventsTick((n) => n + 1);
      refreshAll();
    });
    const unlistenStats = listen<ProtectionStats>('stats-updated', (event) => {
      setStats(event.payload);
      setStatus((prev) => (prev ? { ...prev, stats: event.payload } : prev));
    });
    const unlistenEventLog = listen<EventLogEntry>('event-log-added', (event) => {
      setRecentEvents((prev) => [event.payload, ...prev.filter((x) => x.id !== event.payload.id)].slice(0, 8));
      setEventsTick((n) => n + 1);
    });
    const unlistenClipper = listen<{ original: string; hijacked: string }>(
      'clipper-blocked',
      (event) => {
        addToast(
          `Clipper Guard: предотвращена подмена адреса (${event.payload.hijacked})`,
          'warning',
        );
        refreshAll();
      },
    );
    const unlistenUpdate = listen<UpdateInfo>('update-available', (event) => {
      setUpdateInfo(event.payload);
      addToast(`Доступно обновление HoneyShield v${event.payload.latest_version}`, 'info');
    });
    return () => {
      clearInterval(timer);
      unlistenThreat.then((u) => u()).catch(() => {});
      unlistenStats.then((u) => u()).catch(() => {});
      unlistenEventLog.then((u) => u()).catch(() => {});
      unlistenClipper.then((u) => u()).catch(() => {});
      unlistenUpdate.then((u) => u()).catch(() => {});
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
      const st = await honeyshieldApi.toggleEtwMonitor(enable);
      setStatus(st);
      await refreshAll();
      addToast(
        enable ? 'ETW-монитор приманок включён' : 'ETW-монитор приманок остановлен',
        'info',
      );
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleClipper = async (enable: boolean) => {
    try {
      const st = await honeyshieldApi.toggleClipperGuard(enable);
      setStatus(st);
      await refreshAll();
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleVss = async (enable: boolean) => {
    try {
      const st = await honeyshieldApi.toggleVssGuard(enable);
      setStatus(st);
      await refreshAll();
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleProcessMonitor = async (enable: boolean) => {
    try {
      const st = await honeyshieldApi.toggleProcessMonitor(enable);
      setStatus(st);
      await refreshAll();
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleCheckUpdates = async () => {
    setCheckingUpdate(true);
    try {
      const info = await honeyshieldApi.checkForUpdates();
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
      addToast('Загрузка установщика обновления...', 'info');
      await honeyshieldApi.installUpdate(updateInfo.installer_url);
    } catch (e) {
      addToast(String(e), 'error');
      setInstallingUpdate(false);
    }
  };

  const handleDeleteQuarantine = async (id: string) => {
    try {
      await honeyshieldApi.deleteQuarantineItem(id);
      if (activeAlert?.quarantine_item.id === id) setActiveAlert(null);
      await refreshAll();
      addToast('Объект удалён из карантина', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleRestoreQuarantine = async (id: string) => {
    try {
      await honeyshieldApi.restoreQuarantineItem(id, true);
      if (activeAlert?.quarantine_item.id === id) setActiveAlert(null);
      await refreshAll();
      addToast('Файл восстановлен и добавлен в белый список', 'success');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleUnblockWfp = async (id: string) => {
    try {
      await honeyshieldApi.unblockWfp(id);
      await refreshAll();
      addToast('Сеть для процесса разблокирована', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleBlockLiveProcess = async (exePath: string) => {
    if (!exePath) return;
    try {
      await honeyshieldApi.blockProcessWfp(exePath, null);
      await refreshAll();
      addToast('Сетевой доступ заблокирован через WFP', 'warning');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleRunSelfTest = async () => {
    try {
      const alert = await honeyshieldApi.runProtectionSelfTest();
      if (alert) setActiveAlert(alert);
      await refreshAll();
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleRunScan = async (customPath?: string) => {
    setScanning(true);
    try {
      const res = await honeyshieldApi.runYaraScan(customPath ?? (scanTarget.trim() || null));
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
      await honeyshieldApi.quarantineScannedFile(path);
      setScanResult((prev) => {
        if (!prev) return null;
        const nextFindings = prev.findings.filter((f) => f.path !== path);
        return {
          ...prev,
          threats_found: nextFindings.length,
          findings: nextFindings,
        };
      });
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
    { id: 'dashboard', label: 'Обзор', icon: <ShieldCheck className="w-4 h-4 shrink-0" /> },
    {
      id: 'decoys',
      label: 'Приманки',
      icon: <Bug className="w-4 h-4 shrink-0" />,
      badge: status?.active_decoys,
    },
    { id: 'processes', label: 'Процессы', icon: <Cpu className="w-4 h-4 shrink-0" /> },
    { id: 'startup', label: 'Автозагрузка', icon: <ListChecks className="w-4 h-4 shrink-0" /> },
    { id: 'unlocker', label: 'Разблокировка', icon: <Unlock className="w-4 h-4 shrink-0" /> },
    {
      id: 'quarantine',
      label: 'Карантин',
      icon: <Lock className="w-4 h-4 shrink-0" />,
      badge: status?.quarantine_count,
    },
    { id: 'network', label: 'Сеть (Live)', icon: <Network className="w-4 h-4 shrink-0" /> },
    { id: 'scanner', label: 'Сканер YARA-X', icon: <Search className="w-4 h-4 shrink-0" /> },
    { id: 'events', label: 'События', icon: <Activity className="w-4 h-4 shrink-0" /> },
    { id: 'settings', label: 'Настройки', icon: <Sliders className="w-4 h-4 shrink-0" /> },
  ];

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
    status?.process_monitor_active,
  ].filter(Boolean).length;
  const liveStats = stats ?? status?.stats ?? null;
  const totalBlocks =
    (liveStats?.wfp_blocks_total ?? status?.wfp_blocks_count ?? 0) +
    (liveStats?.clipper_blocked_total ?? status?.clipper_blocked_count ?? 0) +
    (liveStats?.vss_blocked_total ?? 0);

  const renderDashboardWidget = (wId: WidgetId) => {
    if (prefs.hiddenWidgets.includes(wId)) return null;

    if (wId === 'status_cards') {
      return (
        <div key={wId} className="space-y-5">
          {/* Row 1: 3 Ring Gauge Metric Cards */}
          <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-[20px] tactile-card p-5 flex items-center gap-4">
              <RingGauge
                percent={Math.round((activeModules / 5) * 100)}
                color="var(--accent)"
                icon={<ShieldCheck className="w-5 h-5" />}
              />
              <div className="min-w-0">
                <div className="text-xs font-medium text-[var(--fg-secondary)]">Модули защиты</div>
                <div className="text-2xl font-bold font-mono-num text-[var(--fg-primary)] mt-0.5">
                  {Math.round((activeModules / 5) * 100)}%
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] mt-0.5 truncate">
                  {activeModules} из 5 активны
                </div>
              </div>
            </div>

            <div className="rounded-[20px] tactile-card p-5 flex items-center gap-4">
              <RingGauge
                percent={
                  status?.total_decoys
                    ? Math.round(((status.active_decoys ?? 0) / status.total_decoys) * 100)
                    : 0
                }
                color="#10b981"
                icon={<Bug className="w-5 h-5" />}
              />
              <div className="min-w-0">
                <div className="text-xs font-medium text-[var(--fg-secondary)]">Приманки</div>
                <div className="text-2xl font-bold font-mono-num text-[var(--fg-primary)] mt-0.5">
                  {status?.active_decoys ?? 0} / {status?.total_decoys ?? decoys.length}
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] mt-0.5 truncate">
                  Перехватов: {liveStats?.decoy_triggers_total ?? status?.triggered_count ?? 0}
                </div>
              </div>
            </div>

            <div className="rounded-[20px] tactile-card p-5 flex items-center gap-4">
              <RingGauge
                percent={Math.min(100, totalBlocks * 15)}
                color="#f59e0b"
                icon={<WifiOff className="w-5 h-5" />}
              />
              <div className="min-w-0">
                <div className="text-xs font-medium text-[var(--fg-secondary)]">Блокировки</div>
                <div className="text-2xl font-bold font-mono-num text-[var(--fg-primary)] mt-0.5">
                  {totalBlocks}
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] mt-0.5 truncate">
                  WFP: {liveStats?.wfp_blocks_total ?? status?.wfp_blocks_count ?? 0} • Буфер:{' '}
                  {liveStats?.clipper_blocked_total ?? status?.clipper_blocked_count ?? 0} • VSS:{' '}
                  {liveStats?.vss_blocked_total ?? 0}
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
                    <div
                      className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(91, 79, 240, 0.14)', color: '#7c71ff' }}
                    >
                      <Bug className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                        ETW-монитор и Ловушки
                      </div>
                      <div className="text-xs text-[var(--fg-muted)] truncate">
                        ETW Kernel-File + FS Watcher + Registry + NamedPipes
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                      <span
                        className="w-2 h-2 rounded-full"
                        style={{ backgroundColor: status?.etw_active ? '#10b981' : '#64748b' }}
                      />
                      {status?.etw_active ? 'ETW Активен' : 'FS/Pipe Активны'}
                    </span>
                    <TactileToggle
                      checked={Boolean(status?.etw_active)}
                      onChange={handleToggleEtw}
                      label="Переключить ETW-монитор"
                    />
                  </div>
                </div>

                <div className="py-3 flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div
                      className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(59, 130, 246, 0.14)', color: '#60a5fa' }}
                    >
                      <WifiOff className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                        WFP-фаервол
                      </div>
                      <div className="text-xs text-[var(--fg-muted)] truncate">
                        Блокировка сети в ядре Windows
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                      <span
                        className="w-2 h-2 rounded-full"
                        style={{ backgroundColor: status?.wfp_active ? '#10b981' : '#f59e0b' }}
                      />
                      {status?.wfp_active ? 'Активен' : 'Нужен Админ'}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        addToast(
                          status?.is_admin
                            ? 'WFP управляется ядром Windows'
                            : 'Перезапустите от имени администратора',
                          'info',
                        )
                      }
                      className="h-7 px-3 rounded-full text-[11px] font-semibold border cursor-pointer transition-opacity hover:opacity-85 shrink-0"
                      style={{
                        backgroundColor: status?.wfp_active
                          ? 'color-mix(in srgb, var(--accent) 16%, transparent)'
                          : 'rgba(245, 158, 11, 0.14)',
                        borderColor: status?.wfp_active
                          ? 'color-mix(in srgb, var(--accent) 40%, transparent)'
                          : 'rgba(245, 158, 11, 0.4)',
                        color: status?.wfp_active ? 'var(--accent)' : '#f59e0b',
                      }}
                    >
                      {status?.wfp_active ? 'Ядро ОС' : 'Ограничено'}
                    </button>
                  </div>
                </div>

                <div className="py-3 flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div
                      className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(16, 185, 129, 0.14)', color: '#34d399' }}
                    >
                      <ClipboardCheck className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                        Защита буфера обмена
                      </div>
                      <div className="text-xs text-[var(--fg-muted)] truncate">
                        Откат подмены криптокошельков
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                      <span
                        className="w-2 h-2 rounded-full"
                        style={{
                          backgroundColor: status?.clipper_guard_active ? '#10b981' : '#64748b',
                        }}
                      />
                      {status?.clipper_guard_active ? 'Работает' : 'Остановлен'}
                    </span>
                    <TactileToggle
                      checked={Boolean(status?.clipper_guard_active)}
                      onChange={handleToggleClipper}
                      label="Переключить защиту буфера"
                    />
                  </div>
                </div>

                <div className="py-3 flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div
                      className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(245, 158, 11, 0.14)', color: '#fbbf24' }}
                    >
                      <Lock className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                        Защита теневых копий (VSS)
                      </div>
                      <div className="text-xs text-[var(--fg-muted)] truncate">
                        Блокировка саботажа vssadmin / wbadmin
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                      <span
                        className="w-2 h-2 rounded-full"
                        style={{
                          backgroundColor: status?.vss_guard_active ? '#10b981' : '#64748b',
                        }}
                      />
                      {status?.vss_guard_active ? 'Работает' : 'Остановлен'}
                    </span>
                    <TactileToggle
                      checked={Boolean(status?.vss_guard_active)}
                      onChange={handleToggleVss}
                      label="Переключить защиту теневых копий"
                    />
                  </div>
                </div>

                <div className="py-3 flex items-center justify-between gap-4 last:pb-1">
                  <div className="flex items-center gap-3.5 min-w-0">
                    <div
                      className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(139, 92, 246, 0.14)', color: '#a78bfa' }}
                    >
                      <Cpu className="w-5 h-5" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                        Монитор процессов
                      </div>
                      <div className="text-xs text-[var(--fg-muted)] truncate">
                        Анализ маскировки, подписи и командной строки
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4 shrink-0">
                    <span className="hidden sm:flex items-center gap-1.5 text-xs font-medium text-[var(--fg-secondary)]">
                      <span
                        className="w-2 h-2 rounded-full"
                        style={{
                          backgroundColor: status?.process_monitor_active ? '#10b981' : '#64748b',
                        }}
                      />
                      {status?.process_monitor_active ? 'Работает' : 'Остановлен'}
                    </span>
                    <TactileToggle
                      checked={Boolean(status?.process_monitor_active)}
                      onChange={handleToggleProcessMonitor}
                      label="Переключить монитор процессов"
                    />
                  </div>
                </div>
              </div>
            </div>

            {/* Right Core Status Card */}
            <div className="rounded-[20px] tactile-card p-5 flex flex-col justify-between gap-5">
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div
                      className="w-8 h-8 rounded-lg flex items-center justify-center shrink-0"
                      style={{ backgroundColor: 'rgba(59, 130, 246, 0.16)', color: '#60a5fa' }}
                    >
                      <ShieldCheck className="w-4 h-4" />
                    </div>
                    <h2 className="text-base font-bold text-[var(--fg-primary)] truncate">
                      Ядро HoneyShield
                    </h2>
                  </div>
                  <span
                    className="flex items-center gap-1.5 text-xs font-medium shrink-0"
                    style={{
                      color:
                        status?.etw_active || status?.process_monitor_active
                          ? '#10b981'
                          : '#f59e0b',
                    }}
                  >
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{
                        backgroundColor:
                          status?.etw_active || status?.process_monitor_active
                            ? '#10b981'
                            : '#f59e0b',
                      }}
                    />
                    {status?.etw_active ? 'На страже' : 'Ловушки активны'}
                  </span>
                </div>

                <div className="divide-y divide-[var(--hairline)] text-xs">
                  <div className="py-2 flex items-center justify-between gap-2">
                    <span className="text-[var(--fg-muted)]">Права доступа</span>
                    <span className="font-semibold text-[var(--fg-primary)]">
                      {status?.is_admin ? 'Администратор' : 'Пользователь'}
                    </span>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-2">
                    <span className="text-[var(--fg-muted)]">Автореагирование</span>
                    <span className="font-semibold text-[var(--fg-primary)]">
                      {status?.auto_response_enabled ? 'Обязательное' : 'Оповещение'}
                    </span>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-2">
                    <span className="text-[var(--fg-muted)]">Остановлено угроз</span>
                    <span className="font-semibold font-mono-num text-[var(--fg-primary)]">
                      {liveStats?.processes_blocked_total ?? 0}
                    </span>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-2">
                    <span className="text-[var(--fg-muted)]">В карантине</span>
                    <span className="font-semibold font-mono-num text-[var(--fg-primary)]">
                      {status?.quarantine_count ?? 0}
                    </span>
                  </div>
                  <div className="py-2 flex items-center justify-between gap-2">
                    <span className="text-[var(--fg-muted)]">Разблокировано файлов</span>
                    <span className="font-semibold font-mono-num text-[var(--fg-primary)]">
                      {liveStats?.files_unlocked_total ?? 0}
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
        </div>
      );
    }

    if (wId === 'quick_actions') {
      return (
        <section key={wId} className="space-y-3">
          <h2 className="text-sm font-bold text-[var(--fg-primary)]">Быстрые действия и Инструменты</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
            <button
              type="button"
              onClick={handleRunSelfTest}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <Zap className="w-4 h-4 text-[var(--accent-warm)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  Тест защиты
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  Симулятор стиллера
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTab('unlocker')}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <Unlock className="w-4 h-4 text-[#10b981] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  Разблокировщик
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  Снятие блокировок файлов
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTab('processes')}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <Cpu className="w-4 h-4 text-[var(--accent)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  Процессы
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  Анализ риска PID
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTab('startup')}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <ListChecks className="w-4 h-4 text-[var(--accent-info)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  Автозагрузка
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  Реестр, службы, задачи
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() =>
                honeyshieldApi
                  .redeployDecoys()
                  .then(() => {
                    refreshAll();
                    addToast('Приманки обновлены', 'success');
                  })
                  .catch((e) => addToast(String(e), 'error'))
              }
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <RefreshCw className="w-4 h-4 text-[var(--accent)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  Обновить приманки
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  Восстановить ловушки
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTab('network')}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <Network className="w-4 h-4 text-[var(--accent-info)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  Монитор сети
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">Live TCP + WFP</div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTab('events')}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent)] transition-colors cursor-pointer"
            >
              <Activity className="w-4 h-4 text-[var(--accent)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--fg-primary)] truncate">
                  События и отчёты
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  SQLite-журнал телеметрии
                </div>
              </div>
            </button>

            <button
              type="button"
              onClick={() => setTab('quarantine')}
              className="rounded-2xl tactile-card p-4 flex items-center gap-3 text-left hover:border-[var(--accent-danger)] transition-colors cursor-pointer"
            >
              <Lock className="w-4 h-4 text-[var(--accent-danger)] shrink-0" />
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--accent-danger)] truncate">
                  Открыть карантин
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] truncate">
                  {status?.quarantine_count ?? 0} изолировано
                </div>
              </div>
            </button>
          </div>
        </section>
      );
    }

    if (wId === 'activity_log') {
      return (
        <section key={wId} className="rounded-[20px] tactile-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <Activity className="w-4 h-4 text-[var(--accent)] shrink-0" />
              <h2 className="text-base font-bold text-[var(--fg-primary)] truncate">
                Журнал перехватов и событий
              </h2>
            </div>
            <button
              type="button"
              onClick={() => setTab('events')}
              className="text-xs font-medium text-[var(--accent)] hover:underline flex items-center gap-1 cursor-pointer shrink-0"
            >
              <span>Весь журнал</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
            <div className="rounded-xl tactile-well p-2.5 min-w-0">
              <div className="text-[10px] text-[var(--fg-muted)] truncate">Приманки</div>
              <div className="text-sm font-bold font-mono-num text-[var(--fg-primary)]">
                {liveStats?.decoy_triggers_total ?? 0}
              </div>
            </div>
            <div className="rounded-xl tactile-well p-2.5 min-w-0">
              <div className="text-[10px] text-[var(--fg-muted)] truncate">Угрозы YARA-X</div>
              <div className="text-sm font-bold font-mono-num text-[var(--fg-primary)]">
                {liveStats?.scanner_threats_total ?? 0}
              </div>
            </div>
            <div className="rounded-xl tactile-well p-2.5 min-w-0">
              <div className="text-[10px] text-[var(--fg-muted)] truncate">Процессы</div>
              <div className="text-sm font-bold font-mono-num text-[var(--fg-primary)]">
                {liveStats?.process_alerts_total ?? 0}
              </div>
            </div>
            <div className="rounded-xl tactile-well p-2.5 min-w-0">
              <div className="text-[10px] text-[var(--fg-muted)] truncate">Автозагрузка</div>
              <div className="text-sm font-bold font-mono-num text-[var(--fg-primary)]">
                {liveStats?.startup_alerts_total ?? 0}
              </div>
            </div>
            <div className="rounded-xl tactile-well p-2.5 min-w-0">
              <div className="text-[10px] text-[var(--fg-muted)] truncate">Разблокировано</div>
              <div className="text-sm font-bold font-mono-num text-[var(--fg-primary)]">
                {liveStats?.files_unlocked_total ?? 0}
              </div>
            </div>
          </div>

          {recentEvents.length === 0 ? (
            <p className="text-xs text-[var(--fg-muted)] py-3 text-center">
              События пока не зафиксированы.
            </p>
          ) : (
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {recentEvents.map((ev) => (
                <div
                  key={ev.id}
                  className="rounded-xl tactile-well px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0 flex-1 flex items-center gap-2">
                    <span
                      className="w-2 h-2 rounded-full shrink-0"
                      style={{
                        backgroundColor:
                          ev.severity === 'Critical'
                            ? 'var(--accent-danger)'
                            : ev.severity === 'High'
                            ? 'var(--accent-warm)'
                            : ev.severity === 'Warning'
                            ? '#eab308'
                            : '#10b981',
                      }}
                    />
                    <span className="font-semibold text-[var(--fg-primary)] shrink-0">
                      {ev.title}:
                    </span>
                    <span className="text-[var(--fg-secondary)] truncate">{ev.message}</span>
                  </div>
                  <span className="text-[11px] font-mono-num text-[var(--fg-muted)] shrink-0">
                    {new Date(ev.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      );
    }

    return null;
  };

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

      <div className="workspace" data-nav-pos={prefs.navPos} data-nav-mode={prefs.navMode}>
        {(prefs.ambientEnabled || prefs.uiStyle === 'liquid_glass') && (
          <div className="ambient-layer" />
        )}

        <nav className="app-nav" aria-label="Основная навигация">
          <div className="app-nav-list">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                title={item.label}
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
              ETW + WFP • v2.5.1
            </div>
          </div>
        </nav>

        <main className="app-main space-y-6">
          {status && !status.is_admin && (
            <div className="rounded-xl p-3.5 tactile-card border border-[var(--accent-warm)]/50 flex items-center gap-3 text-xs text-[var(--accent-warm)]">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span>
                Запущено без прав администратора. ETW-монитор и WFP ограничены, но FS Watcher, Registry-ловушки, NamedPipe-ловушки, сканер, процессы и Unlocker активны.
              </span>
            </div>
          )}

          {tab === 'dashboard' && (
            <div className="space-y-5">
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
                    onClick={() =>
                      honeyshieldApi
                        .exportEvents('json')
                        .then((p) => addToast(`Журнал экспортирован: ${p}`, 'success'))
                        .catch((e) => addToast(String(e), 'error'))
                    }
                    className="keycap-btn px-4 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-2 cursor-pointer"
                  >
                    <Activity className="w-3.5 h-3.5 text-[var(--fg-secondary)]" />
                    Экспорт
                  </button>
                  <button
                    type="button"
                    onClick={() => refreshAll().then(() => addToast('Данные обновлены', 'success'))}
                    style={{
                      background:
                        'linear-gradient(135deg, var(--accent), color-mix(in srgb, var(--accent) 82%, #7c3aed))',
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

              {prefs.widgetOrder.map((wId) => renderDashboardWidget(wId))}
            </div>
          )}

          {tab === 'decoys' && (
            <DecoysTab
              decoys={decoys}
              accentText={accentText}
              onRefresh={refreshAll}
              onAlert={setActiveAlert}
              addToast={addToast}
            />
          )}

          {tab === 'processes' && (
            <ProcessesTab
              status={status}
              settings={settings}
              accentText={accentText}
              onRefresh={refreshAll}
              addToast={addToast}
            />
          )}

          {tab === 'startup' && (
            <StartupTab accentText={accentText} onRefresh={refreshAll} addToast={addToast} />
          )}

          {tab === 'unlocker' && (
            <UnlockerTab
              status={status}
              accentText={accentText}
              onRefresh={refreshAll}
              addToast={addToast}
            />
          )}

          {tab === 'quarantine' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-bold text-[var(--fg-primary)]">
                  Карантин и Блокировки сети
                </h1>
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
                      label="Автообновление сети каждые 2 секунды"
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
                <h1 className="text-2xl font-bold text-[var(--fg-primary)]">
                  Быстрый сканер YARA-X
                </h1>
                <p className="text-sm text-[var(--fg-secondary)]">
                  Многопоточный движок VirusTotal YARA-X на Rust с PE-эвристикой, проверкой подписи и энтропии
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
                      <div className="text-lg font-bold font-mono-num">
                        {scanResult.scanned_files}
                      </div>
                    </div>
                    <div className="rounded-xl tactile-well p-3">
                      <span className="text-[11px] text-[var(--fg-muted)]">Найдено угроз</span>
                      <div
                        className="text-lg font-bold font-mono-num"
                        style={{
                          color:
                            scanResult.threats_found > 0 ? 'var(--accent-danger)' : 'var(--accent)',
                        }}
                      >
                        {scanResult.threats_found}
                      </div>
                    </div>
                    <div className="rounded-xl tactile-well p-3">
                      <span className="text-[11px] text-[var(--fg-muted)]">Время</span>
                      <div className="text-lg font-bold font-mono-num">
                        {scanResult.duration_ms} мс
                      </div>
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
                        <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate">
                          {f.path}
                        </p>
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

          {tab === 'events' && (
            <EventsTab
              stats={liveStats}
              accentText={accentText}
              onRefresh={refreshAll}
              addToast={addToast}
              refreshTick={eventsTick}
            />
          )}

          {tab === 'settings' && (
            <SettingsTab
              status={status}
              settings={settings}
              allowlist={allowlist}
              prefs={prefs}
              accentText={accentText}
              updateInfo={updateInfo}
              checkingUpdate={checkingUpdate}
              installingUpdate={installingUpdate}
              onUpdatePrefs={updatePrefs}
              onMoveWidget={moveWidget}
              onToggleWidgetVisibility={toggleWidgetVisibility}
              onCheckUpdates={handleCheckUpdates}
              onInstallUpdate={handleInstallUpdate}
              onRefresh={refreshAll}
              addToast={addToast}
            />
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
