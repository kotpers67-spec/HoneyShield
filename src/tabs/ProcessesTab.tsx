import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Cpu,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Skull,
  WifiOff,
} from 'lucide-react';
import { honeyshieldApi } from '../api/honeyshield';
import { TactileToggle } from '../components/TactileToggle';
import type { ProcessInspection, ProtectionSettings, ProtectionStatus, ToastType } from '../types';

interface Props {
  status: ProtectionStatus | null;
  settings: ProtectionSettings | null;
  accentText: string;
  onRefresh: () => Promise<void>;
  addToast: (message: string, type?: ToastType) => void;
}

type RiskFilter = 'all' | 'suspicious' | 'high';

function riskBadgeStyle(score: number, threshold: number): { color: string; bg: string } {
  if (score >= 75) {
    return { color: 'var(--accent-danger)', bg: 'rgba(239, 68, 68, 0.16)' };
  }
  if (score >= threshold) {
    return { color: 'var(--accent-warm)', bg: 'rgba(245, 158, 11, 0.16)' };
  }
  if (score > 0) {
    return { color: 'var(--accent-info)', bg: 'rgba(59, 130, 246, 0.14)' };
  }
  return { color: '#10b981', bg: 'rgba(16, 185, 129, 0.14)' };
}

export function ProcessesTab({ status, settings, accentText, onRefresh, addToast }: Props) {
  const [processes, setProcesses] = useState<ProcessInspection[]>([]);
  const [loading, setLoading] = useState(false);
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [search, setSearch] = useState('');
  const [busyPid, setBusyPid] = useState<number | null>(null);

  const threshold = settings?.process_risk_threshold ?? 50;

  const handleScan = async () => {
    setLoading(true);
    try {
      const list = await honeyshieldApi.scanRunningProcesses();
      setProcesses(list);
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    handleScan();
  }, []);

  const handleToggleMonitor = async (enable: boolean) => {
    try {
      await honeyshieldApi.toggleProcessMonitor(enable);
      await onRefresh();
      addToast(
        enable ? 'Фоновый монитор процессов включён' : 'Монитор процессов остановлен',
        'info',
      );
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleTerminateAndQuarantine = async (p: ProcessInspection) => {
    if (p.is_critical || p.is_allowlisted) return;
    setBusyPid(p.pid);
    try {
      await honeyshieldApi.terminateAndQuarantineProcess(p.pid);
      addToast(`Процесс ${p.process_name} (PID ${p.pid}) остановлен и изолирован`, 'warning');
      await Promise.all([handleScan(), onRefresh()]);
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setBusyPid(null);
    }
  };

  const handleBlockWfp = async (p: ProcessInspection) => {
    if (!p.exe_path || p.is_critical) return;
    setBusyPid(p.pid);
    try {
      await honeyshieldApi.blockProcessWfp(
        p.exe_path,
        `Блокировка из монитора процессов (${p.process_name}, PID ${p.pid})`,
      );
      await onRefresh();
      addToast(`WFP-блокировка сети применена к ${p.process_name}`, 'warning');
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setBusyPid(null);
    }
  };

  const handleAllowlist = async (p: ProcessInspection) => {
    if (!p.exe_path) return;
    setBusyPid(p.pid);
    try {
      await honeyshieldApi.addAllowlistEntry(p.exe_path);
      addToast(`${p.process_name} добавлен в белый список`, 'success');
      await Promise.all([handleScan(), onRefresh()]);
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setBusyPid(null);
    }
  };

  const suspiciousCount = useMemo(
    () => processes.filter((p) => !p.is_allowlisted && p.risk_score >= threshold).length,
    [processes, threshold],
  );
  const highRiskCount = useMemo(
    () => processes.filter((p) => !p.is_allowlisted && p.risk_score >= 70).length,
    [processes],
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return processes.filter((p) => {
      if (riskFilter === 'suspicious' && (p.is_allowlisted || p.risk_score < threshold)) {
        return false;
      }
      if (riskFilter === 'high' && (p.is_allowlisted || p.risk_score < 70)) {
        return false;
      }
      if (!q) return true;
      return (
        p.process_name.toLowerCase().includes(q) ||
        p.parent_name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        p.exe_path.toLowerCase().includes(q) ||
        p.command_line.toLowerCase().includes(q) ||
        p.flags.some((f) => f.toLowerCase().includes(q))
      );
    });
  }, [processes, riskFilter, search, threshold]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold text-[var(--fg-primary)] truncate">
            Монитор процессов
          </h1>
          <p className="text-sm text-[var(--fg-secondary)]">
            Эвристическая оценка запущенных процессов (маскировка, командная строка, подпись, родительский PID)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-xl tactile-card">
            <Activity className="w-3.5 h-3.5 text-[var(--accent)]" />
            <span className="text-xs text-[var(--fg-secondary)]">Фоновый монитор (3с)</span>
            <TactileToggle
              checked={Boolean(status?.process_monitor_active)}
              onChange={handleToggleMonitor}
              label="Переключить фоновый монитор процессов"
            />
          </div>
          <button
            type="button"
            disabled={loading}
            onClick={handleScan}
            style={{ color: accentText }}
            className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-semibold flex items-center gap-2 cursor-pointer disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? 'Сканирование...' : 'Сканировать процессы'}</span>
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="rounded-2xl tactile-card p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-2">
            {(
              [
                { id: 'all', label: `Все (${processes.length})` },
                { id: 'suspicious', label: `Подозрительные ≥ ${threshold} (${suspiciousCount})` },
                { id: 'high', label: `Высокий риск ≥ 70 (${highRiskCount})` },
              ] as { id: RiskFilter; label: string }[]
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setRiskFilter(f.id)}
                style={riskFilter === f.id ? { color: accentText } : undefined}
                className={`px-3 py-1.5 rounded-xl text-xs font-medium cursor-pointer transition-colors ${
                  riskFilter === f.id
                    ? 'bg-[var(--accent)] font-semibold'
                    : 'tactile-well text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-3.5 h-3.5 text-[var(--fg-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Фильтр по процессу, PID, пути или аргументам..."
              className="w-full pl-9 pr-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
            />
          </div>
        </div>
      </div>

      {/* Process List */}
      <div className="space-y-3">
        {filtered.length === 0 ? (
          <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
            {loading ? 'Сканирование активных процессов...' : 'Процессы по фильтру не найдены.'}
          </div>
        ) : (
          filtered.slice(0, 120).map((p) => {
            const badge = riskBadgeStyle(p.risk_score, threshold);
            const protectedProc = p.is_critical || p.is_allowlisted;
            return (
              <div
                key={p.pid}
                className="rounded-2xl tactile-card p-4 flex flex-wrap items-start justify-between gap-4"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    <Cpu className="w-4 h-4 text-[var(--accent)] shrink-0" />
                    <span className="text-sm font-bold text-[var(--fg-primary)] truncate">
                      {p.process_name}
                    </span>
                    <span className="text-[11px] font-mono-num px-2 py-0.5 rounded-md tactile-well text-[var(--fg-secondary)]">
                      PID {p.pid}
                    </span>
                    {p.parent_name && (
                      <span className="text-[11px] font-mono-num text-[var(--fg-muted)] truncate">
                        Родитель: {p.parent_name} ({p.parent_pid})
                      </span>
                    )}
                    <span
                      className="text-[11px] font-mono-num font-semibold px-2 py-0.5 rounded-full"
                      style={{ color: badge.color, backgroundColor: badge.bg }}
                    >
                      Риск: {p.risk_score}/100
                    </span>
                    <span
                      className="text-[11px] px-2 py-0.5 rounded-md flex items-center gap-1"
                      style={{
                        backgroundColor: p.is_signed
                          ? 'rgba(16, 185, 129, 0.14)'
                          : 'rgba(245, 158, 11, 0.14)',
                        color: p.is_signed ? '#10b981' : '#f59e0b',
                      }}
                    >
                      {p.is_signed ? (
                        <ShieldCheck className="w-3 h-3" />
                      ) : (
                        <ShieldAlert className="w-3 h-3" />
                      )}
                      {p.is_signed ? 'Подписан' : 'Без подписи'}
                    </span>
                    {p.is_critical && (
                      <span className="text-[10px] font-semibold px-2 py-0.5 rounded-md bg-[var(--accent-info)]/15 text-[var(--accent-info)]">
                        Защищён ОС
                      </span>
                    )}
                    {p.is_allowlisted && !p.is_critical && (
                      <span className="text-[10px] font-semibold px-2 py-0.5 rounded-md bg-[#10b981]/15 text-[#10b981]">
                        В исключениях
                      </span>
                    )}
                  </div>

                  {p.exe_path && (
                    <p className="text-xs font-mono-num text-[var(--fg-secondary)] truncate">
                      {p.exe_path}
                    </p>
                  )}

                  {p.command_line && (
                    <p className="text-[11px] font-mono-num text-[var(--fg-muted)] truncate">
                      {p.command_line}
                    </p>
                  )}

                  {p.flags.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {p.flags.map((flag) => (
                        <span
                          key={flag}
                          className="text-[11px] px-2 py-0.5 rounded-md bg-[var(--accent-danger)]/12 text-[var(--accent-danger)]"
                        >
                          {flag}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={protectedProc || busyPid === p.pid}
                    onClick={() => handleTerminateAndQuarantine(p)}
                    title={
                      protectedProc
                        ? 'Системный или доверенный процесс защищён от завершения'
                        : 'Остановить процесс и поместить файл в карантин'
                    }
                    className="keycap-btn px-3 py-1.5 rounded-xl bg-[var(--accent-danger)] text-white text-[11px] font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                  >
                    <Skull className="w-3.5 h-3.5" />
                    <span>Остановить и в карантин</span>
                  </button>
                  <button
                    type="button"
                    disabled={!p.exe_path || p.is_critical || busyPid === p.pid}
                    onClick={() => handleBlockWfp(p)}
                    className="keycap-btn px-3 py-1.5 rounded-xl bg-[var(--bg-raised)] text-[11px] font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                  >
                    <WifiOff className="w-3.5 h-3.5 text-[var(--accent-warm)]" />
                    <span>Блок сети WFP</span>
                  </button>
                  <button
                    type="button"
                    disabled={!p.exe_path || p.is_allowlisted || busyPid === p.pid}
                    onClick={() => handleAllowlist(p)}
                    className="keycap-btn px-3 py-1.5 rounded-xl bg-[var(--bg-raised)] text-[11px] font-medium text-[var(--fg-secondary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed"
                  >
                    <Shield className="w-3.5 h-3.5 text-[#10b981]" />
                    <span>В исключения</span>
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
