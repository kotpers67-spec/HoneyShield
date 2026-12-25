import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bug,
  Download,
  ListChecks,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  Skull,
  Trash2,
  Unlock,
  WifiOff,
} from 'lucide-react';
import { honeyshieldApi } from '../api/honeyshield';
import type {
  EventCategory,
  EventLogEntry,
  EventSeverity,
  ProtectionStats,
  ToastType,
} from '../types';

interface Props {
  stats: ProtectionStats | null;
  accentText: string;
  onRefresh: () => Promise<void>;
  addToast: (message: string, type?: ToastType) => void;
  refreshTick: number;
}

const SEVERITY_OPTIONS: { id: 'All' | EventSeverity; label: string }[] = [
  { id: 'All', label: 'Все уровни' },
  { id: 'Critical', label: 'Критичный' },
  { id: 'High', label: 'Высокий' },
  { id: 'Warning', label: 'Предупреждение' },
  { id: 'Info', label: 'Инфо' },
];

const CATEGORY_OPTIONS: { id: 'All' | EventCategory; label: string }[] = [
  { id: 'All', label: 'Все модули' },
  { id: 'DecoyTrigger', label: 'Приманки' },
  { id: 'ProcessMonitor', label: 'Процессы' },
  { id: 'StartupCheck', label: 'Автозагрузка' },
  { id: 'Scanner', label: 'Сканер YARA-X' },
  { id: 'Quarantine', label: 'Карантин' },
  { id: 'NetworkWfp', label: 'WFP Сеть' },
  { id: 'ClipperGuard', label: 'Буфер обмена' },
  { id: 'VssGuard', label: 'Теневые копии' },
  { id: 'FileUnlocker', label: 'Разблокировщик' },
  { id: 'System', label: 'Система' },
];

function severityBadge(sev: EventSeverity): { label: string; color: string; bg: string } {
  switch (sev) {
    case 'Critical':
      return { label: 'Критичный', color: 'var(--accent-danger)', bg: 'rgba(239, 68, 68, 0.16)' };
    case 'High':
      return { label: 'Высокий', color: 'var(--accent-warm)', bg: 'rgba(245, 158, 11, 0.16)' };
    case 'Warning':
      return { label: 'Предупреждение', color: '#eab308', bg: 'rgba(234, 179, 8, 0.14)' };
    default:
      return { label: 'Инфо', color: 'var(--accent-info)', bg: 'rgba(59, 130, 246, 0.14)' };
  }
}

function categoryLabel(cat: EventCategory): string {
  return CATEGORY_OPTIONS.find((c) => c.id === cat)?.label ?? cat;
}

export function EventsTab({ stats, accentText, onRefresh, addToast, refreshTick }: Props) {
  const [events, setEvents] = useState<EventLogEntry[]>([]);
  const [severity, setSeverity] = useState<'All' | EventSeverity>('All');
  const [category, setCategory] = useState<'All' | EventCategory>('All');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(false);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    try {
      const list = await honeyshieldApi.listEvents({
        severity: severity === 'All' ? null : severity,
        category: category === 'All' ? null : category,
        search: search.trim() || null,
        limit: 250,
      });
      setEvents(list);
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setLoading(false);
    }
  }, [severity, category, search, addToast]);

  useEffect(() => {
    loadEvents();
  }, [loadEvents, refreshTick]);

  const handleExport = async (format: 'json' | 'csv') => {
    try {
      const path = await honeyshieldApi.exportEvents(format);
      addToast(`Журнал экспортирован (${format.toUpperCase()}): ${path}`, 'success');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleClear = async () => {
    try {
      await honeyshieldApi.clearEvents();
      await Promise.all([loadEvents(), onRefresh()]);
      addToast('Журнал событий очищен', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const statCards = [
    {
      label: 'Срабатывания приманок',
      value: stats?.decoy_triggers_total ?? 0,
      icon: <Bug className="w-4 h-4 text-[var(--accent-danger)]" />,
    },
    {
      label: 'Процессы остановлены',
      value: stats?.processes_blocked_total ?? 0,
      icon: <Skull className="w-4 h-4 text-[var(--accent-warm)]" />,
    },
    {
      label: 'Файлы в карантине',
      value: stats?.quarantined_total ?? 0,
      icon: <Lock className="w-4 h-4 text-[var(--accent)]" />,
    },
    {
      label: 'Блокировки WFP',
      value: stats?.wfp_blocks_total ?? 0,
      icon: <WifiOff className="w-4 h-4 text-[var(--accent-info)]" />,
    },
    {
      label: 'Угрозы YARA-X',
      value: stats?.scanner_threats_total ?? 0,
      icon: <ShieldAlert className="w-4 h-4 text-[var(--accent-danger)]" />,
    },
    {
      label: 'Алерты процессов',
      value: stats?.process_alerts_total ?? 0,
      icon: <Activity className="w-4 h-4 text-[var(--accent-warm)]" />,
    },
    {
      label: 'Алерты автозагрузки',
      value: stats?.startup_alerts_total ?? 0,
      icon: <ListChecks className="w-4 h-4 text-[var(--accent-info)]" />,
    },
    {
      label: 'Файлов разблокировано',
      value: stats?.files_unlocked_total ?? 0,
      icon: <Unlock className="w-4 h-4 text-[#10b981]" />,
    },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold text-[var(--fg-primary)] truncate">
            События и Статистика
          </h1>
          <p className="text-sm text-[var(--fg-secondary)]">
            Единый SQLite-журнал телеметрии, инцидентов и действий модулей HoneyShield
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleExport('json')}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[var(--accent)]" />
            <span>Экспорт JSON</span>
          </button>
          <button
            type="button"
            onClick={() => handleExport('csv')}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#10b981]" />
            <span>Экспорт CSV</span>
          </button>
          <button
            type="button"
            onClick={handleClear}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--accent-danger)] flex items-center gap-1.5 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>Очистить журнал</span>
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={loadEvents}
            style={{ color: accentText }}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--accent)] text-xs font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Обновить</span>
          </button>
        </div>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {statCards.map((card) => (
          <div
            key={card.label}
            className="rounded-2xl tactile-card p-3.5 flex items-center gap-3 min-w-0"
          >
            <div className="w-9 h-9 rounded-xl tactile-well flex items-center justify-center shrink-0">
              {card.icon}
            </div>
            <div className="min-w-0">
              <div className="text-[11px] text-[var(--fg-muted)] truncate">{card.label}</div>
              <div className="text-lg font-bold font-mono-num text-[var(--fg-primary)]">
                {card.value}
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="rounded-2xl tactile-card p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          {SEVERITY_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setSeverity(opt.id)}
              style={severity === opt.id ? { color: accentText } : undefined}
              className={`px-3 py-1.5 rounded-xl text-xs font-medium cursor-pointer transition-colors ${
                severity === opt.id
                  ? 'bg-[var(--accent)] font-semibold'
                  : 'tactile-well text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5">
            {CATEGORY_OPTIONS.map((cat) => (
              <button
                key={cat.id}
                type="button"
                onClick={() => setCategory(cat.id)}
                style={category === cat.id ? { color: accentText } : undefined}
                className={`px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer transition-colors ${
                  category === cat.id
                    ? 'bg-[var(--accent)] font-semibold'
                    : 'tactile-well text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                }`}
              >
                {cat.label}
              </button>
            ))}
          </div>

          <div className="relative flex-1 min-w-[220px] max-w-sm">
            <Search className="w-3.5 h-3.5 text-[var(--fg-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск по тексту, процессу или пути..."
              className="w-full pl-9 pr-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
            />
          </div>
        </div>
      </div>

      {/* Events List */}
      <div className="space-y-2.5">
        {events.length === 0 ? (
          <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
            События по выбранному фильтру отсутствуют.
          </div>
        ) : (
          events.map((ev) => {
            const sev = severityBadge(ev.severity);
            return (
              <div
                key={ev.id}
                className="rounded-2xl tactile-card p-4 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div className="flex items-center gap-2 flex-wrap min-w-0">
                    <span
                      className="text-[10px] font-mono-num font-semibold px-2 py-0.5 rounded-full"
                      style={{ color: sev.color, backgroundColor: sev.bg }}
                    >
                      {sev.label}
                    </span>
                    <span className="text-[11px] px-2 py-0.5 rounded-md tactile-well text-[var(--accent)]">
                      {categoryLabel(ev.category)}
                    </span>
                    <span className="text-xs font-bold text-[var(--fg-primary)] truncate">
                      {ev.title}
                    </span>
                    {ev.process_name && (
                      <span className="text-[11px] font-mono-num text-[var(--fg-secondary)]">
                        {ev.process_name}
                        {ev.pid ? ` (PID ${ev.pid})` : ''}
                      </span>
                    )}
                  </div>
                  <span className="text-[11px] font-mono-num text-[var(--fg-muted)] shrink-0">
                    {new Date(ev.timestamp).toLocaleString()}
                  </span>
                </div>

                <p className="text-xs text-[var(--fg-secondary)] break-words">{ev.message}</p>

                {(ev.target_path || ev.action_taken) && (
                  <div className="flex flex-wrap items-center gap-3 text-[11px] pt-0.5">
                    {ev.target_path && (
                      <span className="font-mono-num text-[var(--fg-muted)] truncate max-w-full">
                        Цель: {ev.target_path}
                      </span>
                    )}
                    {ev.action_taken && (
                      <span className="px-2 py-0.5 rounded-md bg-[var(--bg-recessed)] text-[var(--fg-secondary)]">
                        Действие: {ev.action_taken}
                      </span>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
