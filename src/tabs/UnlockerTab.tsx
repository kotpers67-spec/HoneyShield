import { useCallback, useEffect, useState } from 'react';
import { getCurrentWebview } from '@tauri-apps/api/webview';
import {
  CheckCircle2,
  FileSearch,
  FolderOpen,
  Info,
  Lock,
  RefreshCw,
  Shield,
  Unlock,
  Upload,
} from 'lucide-react';
import { honeyshieldApi } from '../api/honeyshield';
import { TactileToggle } from '../components/TactileToggle';
import type {
  FileLockReport,
  ProcessUnlockOutcome,
  ProtectionStatus,
  ToastType,
  UnlockFileResult,
} from '../types';

interface Props {
  status: ProtectionStatus | null;
  accentText: string;
  onRefresh: () => Promise<void>;
  addToast: (message: string, type?: ToastType) => void;
}

function outcomeBadge(outcome: ProcessUnlockOutcome): { label: string; color: string; bg: string } {
  switch (outcome) {
    case 'ReleasedByHandleClose':
      return {
        label: 'Дескриптор закрыт',
        color: '#10b981',
        bg: 'rgba(16, 185, 129, 0.14)',
      };
    case 'ReleasedByTermination':
      return {
        label: 'Процесс завершён',
        color: 'var(--accent-warm)',
        bg: 'rgba(245, 158, 11, 0.16)',
      };
    case 'SkippedCritical':
      return {
        label: 'Пропущен (Защищён ОС)',
        color: 'var(--accent-info)',
        bg: 'rgba(59, 130, 246, 0.14)',
      };
    case 'AlreadyExited':
      return {
        label: 'Уже завершился',
        color: 'var(--fg-secondary)',
        bg: 'var(--bg-recessed)',
      };
    case 'Failed':
      return {
        label: 'Ошибка',
        color: 'var(--accent-danger)',
        bg: 'rgba(239, 68, 68, 0.16)',
      };
  }
}

export function UnlockerTab({ status, accentText, onRefresh, addToast }: Props) {
  const [targetPath, setTargetPath] = useState('');
  const [isDraggingOver, setIsDraggingOver] = useState(false);
  const [inspecting, setInspecting] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [report, setReport] = useState<FileLockReport | null>(null);
  const [selectedPids, setSelectedPids] = useState<number[]>([]);
  const [unlockResult, setUnlockResult] = useState<UnlockFileResult | null>(null);

  const runInspect = useCallback(
    async (rawPath: string) => {
      const cleaned = rawPath.trim();
      if (!cleaned) {
        addToast('Укажите путь к файлу для анализа', 'warning');
        return;
      }
      setInspecting(true);
      setUnlockResult(null);
      try {
        const rep = await honeyshieldApi.inspectFileLocks(cleaned);
        setReport(rep);
        setTargetPath(rep.path);
        const nonCriticalPids = rep.processes.filter((p) => !p.is_critical).map((p) => p.pid);
        setSelectedPids(nonCriticalPids);
      } catch (e) {
        addToast(String(e), 'error');
      } finally {
        setInspecting(false);
      }
    },
    [addToast],
  );

  useEffect(() => {
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (cancelled) return;
        const payload = event.payload;
        if (payload.type === 'enter' || payload.type === 'over') {
          setIsDraggingOver(true);
        } else if (payload.type === 'leave') {
          setIsDraggingOver(false);
        } else if (payload.type === 'drop') {
          setIsDraggingOver(false);
          const firstPath = payload.paths?.[0];
          if (firstPath) {
            setTargetPath(firstPath);
            runInspect(firstPath);
          }
        }
      })
      .then((fn) => {
        if (cancelled) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [runInspect]);

  const handlePickFile = async () => {
    try {
      const picked = await honeyshieldApi.pickFileDialog();
      if (picked) {
        setTargetPath(picked);
        await runInspect(picked);
      }
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const togglePid = (pid: number) => {
    setSelectedPids((prev) =>
      prev.includes(pid) ? prev.filter((id) => id !== pid) : [...prev, pid],
    );
  };

  const handleUnlockSelected = async () => {
    if (!report || selectedPids.length === 0) return;
    setUnlocking(true);
    try {
      const res = await honeyshieldApi.unlockFileProcesses(report.path, selectedPids);
      setUnlockResult(res);
      setReport((prev) =>
        prev
          ? {
              ...prev,
              file_accessible: res.file_accessible,
              processes: res.remaining_locks,
              scanned_at: new Date().toISOString(),
            }
          : null,
      );
      setSelectedPids(
        res.remaining_locks.filter((p) => !p.is_critical).map((p) => p.pid),
      );
      await onRefresh();
      addToast(
        res.file_accessible
          ? 'Файл успешно разблокирован'
          : 'Выбранные блокировки обработаны',
        res.file_accessible ? 'success' : 'info',
      );
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setUnlocking(false);
    }
  };

  const handleUnlockAll = async () => {
    if (!report) return;
    setUnlocking(true);
    try {
      const res = await honeyshieldApi.unlockFileAll(report.path);
      setUnlockResult(res);
      setReport((prev) =>
        prev
          ? {
              ...prev,
              file_accessible: res.file_accessible,
              processes: res.remaining_locks,
              scanned_at: new Date().toISOString(),
            }
          : null,
      );
      setSelectedPids(
        res.remaining_locks.filter((p) => !p.is_critical).map((p) => p.pid),
      );
      await onRefresh();
      addToast(
        res.file_accessible
          ? 'Все доступные блокировки файла сняты'
          : 'Обработка блокировок завершена',
        res.file_accessible ? 'success' : 'warning',
      );
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setUnlocking(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold text-[var(--fg-primary)] truncate">
            Разблокировщик файлов
          </h1>
          <p className="text-sm text-[var(--fg-secondary)]">
            Поиск процессов, удерживающих файл (Restart Manager + дескрипторы ядра + модули), и безопасное освобождение
          </p>
        </div>
      </div>

      {status?.is_admin && (
        <div className="rounded-xl p-3.5 tactile-card border border-[var(--accent-info)]/40 flex items-center gap-3 text-xs text-[var(--fg-secondary)]">
          <Info className="w-4 h-4 text-[var(--accent-info)] shrink-0" />
          <span>
            В режиме администратора Windows (UIPI) может блокировать перетаскивание файлов из обычного Проводника — используйте кнопку «Выбрать файл» или ввод пути вручную.
          </span>
        </div>
      )}

      {/* Drag & Drop Zone + Manual Input */}
      <div
        className={`rounded-2xl tactile-card p-6 border-2 border-dashed transition-colors space-y-4 ${
          isDraggingOver
            ? 'border-[var(--accent)] bg-[var(--accent)]/10'
            : 'border-[var(--hairline)]'
        }`}
      >
        <div className="flex flex-col items-center justify-center text-center py-3 space-y-2">
          <div className="w-12 h-12 rounded-2xl tactile-well flex items-center justify-center text-[var(--accent)]">
            <Upload className="w-6 h-6" />
          </div>
          <div className="text-sm font-semibold text-[var(--fg-primary)]">
            {isDraggingOver
              ? 'Отпустите файл для проверки блокировок'
              : 'Перетащите заблокированный файл сюда'}
          </div>
          <p className="text-xs text-[var(--fg-muted)]">
            Или выберите файл через системный диалог Windows / вставьте путь ниже
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runInspect(targetPath);
          }}
          className="flex flex-wrap gap-2.5"
        >
          <input
            type="text"
            value={targetPath}
            onChange={(e) => setTargetPath(e.target.value)}
            placeholder="Например: C:\Users\User\Documents\locked_report.xlsx"
            className="flex-1 min-w-[240px] px-3.5 py-2.5 rounded-xl tactile-well text-xs font-mono-num text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
          />
          <button
            type="button"
            onClick={handlePickFile}
            className="keycap-btn px-4 py-2.5 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer"
          >
            <FolderOpen className="w-4 h-4 text-[var(--accent)]" />
            <span>Выбрать файл</span>
          </button>
          <button
            type="submit"
            disabled={inspecting}
            style={{ color: accentText }}
            className="keycap-btn px-4 py-2.5 rounded-xl bg-[var(--accent)] text-xs font-bold flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
          >
            <FileSearch className="w-4 h-4" />
            <span>{inspecting ? 'Проверка...' : 'Проверить'}</span>
          </button>
        </form>
      </div>

      {/* Target File Status & Processes */}
      {report && (
        <div className="space-y-4">
          <div className="rounded-2xl tactile-card p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex items-center gap-2 flex-wrap">
                <span
                  className="text-xs font-semibold px-2.5 py-1 rounded-full flex items-center gap-1.5"
                  style={{
                    color: !report.file_exists
                      ? 'var(--accent-warm)'
                      : report.file_accessible
                      ? '#10b981'
                      : 'var(--accent-danger)',
                    backgroundColor: !report.file_exists
                      ? 'rgba(245, 158, 11, 0.14)'
                      : report.file_accessible
                      ? 'rgba(16, 185, 129, 0.14)'
                      : 'rgba(239, 68, 68, 0.14)',
                  }}
                >
                  {report.file_accessible ? (
                    <CheckCircle2 className="w-3.5 h-3.5" />
                  ) : (
                    <Lock className="w-3.5 h-3.5" />
                  )}
                  {!report.file_exists
                    ? 'Файл не найден'
                    : report.file_accessible
                    ? 'Доступен'
                    : 'Заблокирован'}
                </span>
                <span className="text-xs font-mono-num text-[var(--fg-muted)]">
                  Процессов: {report.processes.length}
                </span>
              </div>
              <p className="text-xs font-mono-num text-[var(--fg-primary)] truncate">
                {report.path}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={inspecting || unlocking}
                onClick={() => runInspect(report.path)}
                className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${inspecting ? 'animate-spin' : ''}`} />
                <span>Обновить</span>
              </button>
              <button
                type="button"
                disabled={unlocking || selectedPids.length === 0}
                onClick={handleUnlockSelected}
                style={{ color: accentText }}
                className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--accent)] text-xs font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-45"
              >
                <Unlock className="w-3.5 h-3.5" />
                <span>Освободить выбранные ({selectedPids.length})</span>
              </button>
              <button
                type="button"
                disabled={unlocking || report.processes.length === 0}
                onClick={handleUnlockAll}
                className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-45"
              >
                <Unlock className="w-3.5 h-3.5" />
                <span>Освободить все</span>
              </button>
            </div>
          </div>

          {report.processes.length === 0 ? (
            <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
              {report.file_accessible
                ? 'Блокирующие процессы не обнаружены — файл свободен для чтения, записи и удаления.'
                : 'Прямые процессы-блокировщики не найдены (возможно, доступ ограничен правами NTFS или дескриптором ядра).'}
            </div>
          ) : (
            <div className="space-y-2.5">
              {report.processes.map((proc) => {
                const checked = selectedPids.includes(proc.pid);
                return (
                  <div
                    key={proc.pid}
                    onClick={() => {
                      if (!proc.is_critical) togglePid(proc.pid);
                    }}
                    className={`rounded-2xl tactile-card p-4 flex flex-wrap items-center justify-between gap-4 ${
                      proc.is_critical ? 'opacity-85 cursor-not-allowed' : 'cursor-pointer'
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0 flex-1">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-sm font-bold text-[var(--fg-primary)] truncate">
                            {proc.process_name}
                          </span>
                          <span className="text-[11px] font-mono-num px-2 py-0.5 rounded-md tactile-well text-[var(--fg-secondary)]">
                            PID {proc.pid}
                          </span>
                          <span className="text-[10px] px-2 py-0.5 rounded-md bg-[var(--bg-recessed)] border border-[var(--hairline)] text-[var(--fg-secondary)]">
                            {proc.app_type}
                          </span>
                          <span className="text-[10px] font-mono-num px-2 py-0.5 rounded-md bg-[var(--accent)]/15 text-[var(--accent)]">
                            {proc.lock_source}
                          </span>
                          <span className="text-[10px] font-mono-num text-[var(--fg-muted)]">
                            Дескрипторов: {proc.handle_count}
                          </span>
                          {proc.is_critical && (
                            <span className="text-[10px] font-semibold px-2 py-0.5 rounded-md bg-[var(--accent-info)]/15 text-[var(--accent-info)] flex items-center gap-1">
                              <Shield className="w-3 h-3" />
                              Защищён ОС
                            </span>
                          )}
                        </div>
                        {proc.exe_path && (
                          <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate">
                            {proc.exe_path}
                          </p>
                        )}
                      </div>
                      <div
                        className="shrink-0"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <TactileToggle
                          checked={checked}
                          disabled={proc.is_critical}
                          onChange={() => togglePid(proc.pid)}
                          label={`Выбрать процесс ${proc.process_name} (PID ${proc.pid})`}
                        />
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {unlockResult && unlockResult.results.length > 0 && (
            <div className="rounded-2xl tactile-card p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
                Результаты освобождения
              </h2>
              <div className="space-y-2">
                {unlockResult.results.map((r) => {
                  const badge = outcomeBadge(r.status);
                  return (
                    <div
                      key={`${r.pid}-${r.status}`}
                      className="rounded-xl tactile-well p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-semibold text-[var(--fg-primary)]">
                            {r.process_name}
                          </span>
                          <span className="font-mono-num text-[11px] text-[var(--fg-muted)]">
                            PID {r.pid}
                          </span>
                          <span
                            className="text-[11px] px-2 py-0.5 rounded-full font-medium"
                            style={{ color: badge.color, backgroundColor: badge.bg }}
                          >
                            {badge.label}
                          </span>
                        </div>
                        <p className="text-[11px] text-[var(--fg-secondary)] truncate">
                          {r.detail}
                        </p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
