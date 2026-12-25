import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Ban,
  FolderOpen,
  ListChecks,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { honeyshieldApi } from '../api/honeyshield';
import type { StartupEntry, StartupSource, ToastType } from '../types';

interface Props {
  accentText: string;
  onRefresh: () => Promise<void>;
  addToast: (message: string, type?: ToastType) => void;
}

type SourceFilter = 'All' | StartupSource;
type RiskFilter = 'all' | 'suspicious' | 'high';

const SOURCE_LABELS: { id: SourceFilter; label: string }[] = [
  { id: 'All', label: 'Все' },
  { id: 'RegistryRun', label: 'Реестр Run' },
  { id: 'RegistryRunOnce', label: 'Реестр RunOnce' },
  { id: 'StartupFolder', label: 'Папка автозагрузки' },
  { id: 'ScheduledTask', label: 'Планировщик задач' },
  { id: 'WindowsService', label: 'Служба Windows' },
];

function sourceLabel(src: StartupSource): string {
  return SOURCE_LABELS.find((s) => s.id === src)?.label ?? src;
}

function riskBadge(score: number): { color: string; bg: string } {
  if (score >= 70) return { color: 'var(--accent-danger)', bg: 'rgba(239, 68, 68, 0.16)' };
  if (score >= 40) return { color: 'var(--accent-warm)', bg: 'rgba(245, 158, 11, 0.16)' };
  if (score > 0) return { color: 'var(--accent-info)', bg: 'rgba(59, 130, 246, 0.14)' };
  return { color: '#10b981', bg: 'rgba(16, 185, 129, 0.14)' };
}

export function StartupTab({ accentText, onRefresh, addToast }: Props) {
  const [entries, setEntries] = useState<StartupEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('All');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [search, setSearch] = useState('');
  const [disablingId, setDisablingId] = useState<string | null>(null);

  const handleScan = async () => {
    setLoading(true);
    try {
      const list = await honeyshieldApi.scanStartupEntries();
      setEntries(list);
      await onRefresh();
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    handleScan();
  }, []);

  const handleDisable = async (entry: StartupEntry) => {
    if (!entry.can_disable) return;
    setDisablingId(entry.id);
    try {
      await honeyshieldApi.disableStartupEntry(entry.id);
      addToast(`Элемент автозагрузки «${entry.name}» отключён`, 'success');
      await Promise.all([handleScan(), onRefresh()]);
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setDisablingId(null);
    }
  };

  const counts = useMemo(() => {
    const map: Record<string, number> = { All: entries.length };
    for (const e of entries) {
      map[e.source] = (map[e.source] ?? 0) + 1;
    }
    return map;
  }, [entries]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((e) => {
      if (sourceFilter !== 'All' && e.source !== sourceFilter) return false;
      if (riskFilter === 'suspicious' && e.risk_score < 25) return false;
      if (riskFilter === 'high' && e.risk_score < 50) return false;
      if (!q) return true;
      return (
        e.name.toLowerCase().includes(q) ||
        e.location.toLowerCase().includes(q) ||
        e.exe_path.toLowerCase().includes(q) ||
        e.command.toLowerCase().includes(q) ||
        e.reasons.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [entries, sourceFilter, riskFilter, search]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold text-[var(--fg-primary)] truncate">
            Автозагрузка и Службы
          </h1>
          <p className="text-sm text-[var(--fg-secondary)]">
            Аудит реестра Run/RunOnce, папок Startup, планировщика задач и автозапускаемых служб Windows
          </p>
        </div>
        <button
          type="button"
          disabled={loading}
          onClick={handleScan}
          style={{ color: accentText }}
          className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-semibold flex items-center gap-2 cursor-pointer disabled:opacity-60"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{loading ? 'Проверка...' : 'Проверить автозагрузку'}</span>
        </button>
      </div>

      {/* Filters */}
      <div className="rounded-2xl tactile-card p-4 space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {SOURCE_LABELS.map((s) => {
            const active = sourceFilter === s.id;
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => setSourceFilter(s.id)}
                style={active ? { color: accentText } : undefined}
                className={`px-3 py-1.5 rounded-xl text-xs font-medium flex items-center gap-1.5 cursor-pointer transition-colors ${
                  active
                    ? 'bg-[var(--accent)] font-semibold'
                    : 'tactile-well text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                }`}
              >
                <span>{s.label}</span>
                <span className="font-mono-num text-[10px] opacity-80">{counts[s.id] ?? 0}</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-2">
            {(
              [
                { id: 'all', label: 'Все уровни' },
                { id: 'suspicious', label: 'Подозрительные (≥ 25)' },
                { id: 'high', label: 'Высокий риск (≥ 50)' },
              ] as { id: RiskFilter; label: string }[]
            ).map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => setRiskFilter(r.id)}
                style={riskFilter === r.id ? { color: accentText } : undefined}
                className={`px-3 py-1.5 rounded-xl text-xs font-medium cursor-pointer transition-colors ${
                  riskFilter === r.id
                    ? 'bg-[var(--accent)] font-semibold'
                    : 'tactile-well text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                }`}
              >
                {r.label}
              </button>
            ))}
          </div>

          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-3.5 h-3.5 text-[var(--fg-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск по имени, пути, ключу реестра или причине..."
              className="w-full pl-9 pr-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
            />
          </div>
        </div>
      </div>

      {/* Entries */}
      <div className="space-y-3">
        {filtered.length === 0 ? (
          <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
            {loading ? 'Сканирование точек автозагрузки...' : 'Записи автозагрузки не найдены.'}
          </div>
        ) : (
          filtered.slice(0, 150).map((entry) => {
            const badge = riskBadge(entry.risk_score);
            return (
              <div
                key={entry.id}
                className="rounded-2xl tactile-card p-4 flex flex-wrap items-start justify-between gap-4"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <ListChecks className="w-4 h-4 text-[var(--accent)] shrink-0" />
                    <span className="text-sm font-bold text-[var(--fg-primary)] truncate">
                      {entry.name}
                    </span>
                    <span className="text-[10px] font-mono-num px-2 py-0.5 rounded-md tactile-well text-[var(--accent)]">
                      {sourceLabel(entry.source)}
                    </span>
                    <span
                      className="text-[11px] font-mono-num font-semibold px-2 py-0.5 rounded-full"
                      style={{ color: badge.color, backgroundColor: badge.bg }}
                    >
                      Риск: {entry.risk_score}/100
                    </span>
                    <span
                      className="text-[11px] px-2 py-0.5 rounded-md flex items-center gap-1"
                      style={{
                        backgroundColor: entry.is_signed
                          ? 'rgba(16, 185, 129, 0.14)'
                          : 'rgba(245, 158, 11, 0.14)',
                        color: entry.is_signed ? '#10b981' : '#f59e0b',
                      }}
                    >
                      {entry.is_signed ? (
                        <ShieldCheck className="w-3 h-3" />
                      ) : (
                        <ShieldAlert className="w-3 h-3" />
                      )}
                      {entry.is_signed ? 'Подписан' : 'Без подписи'}
                    </span>
                    {!entry.exists && (
                      <span className="text-[10px] px-2 py-0.5 rounded-md bg-[var(--accent-warm)]/15 text-[var(--accent-warm)] flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3" />
                        Файл отсутствует
                      </span>
                    )}
                    {!entry.enabled && (
                      <span className="text-[10px] px-2 py-0.5 rounded-md bg-[var(--bg-recessed)] text-[var(--fg-muted)]">
                        Отключён
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 text-[11px] text-[var(--fg-secondary)] min-w-0">
                    <FolderOpen className="w-3 h-3 shrink-0 text-[var(--fg-muted)]" />
                    <span className="font-mono-num truncate">{entry.location}</span>
                  </div>

                  {entry.exe_path && (
                    <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate">
                      {entry.exe_path}
                    </p>
                  )}

                  {entry.reasons.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {entry.reasons.map((r) => (
                        <span
                          key={r}
                          className="text-[11px] px-2 py-0.5 rounded-md bg-[var(--accent-danger)]/12 text-[var(--accent-danger)]"
                        >
                          {r}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {entry.can_disable && (
                  <button
                    type="button"
                    disabled={disablingId === entry.id}
                    onClick={() => handleDisable(entry)}
                    className="keycap-btn px-3 py-1.5 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer shrink-0 disabled:opacity-60"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    <span>{disablingId === entry.id ? 'Отключение...' : 'Отключить'}</span>
                  </button>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
