import { ShieldAlert, Trash2, Lock, RotateCcw, WifiOff, Clock } from 'lucide-react';
import type { ThreatAlertEvent } from '../types';

interface Props {
  alert: ThreatAlertEvent | null;
  onDelete: (id: string) => void;
  onKeep: () => void;
  onRestore: (id: string) => void;
}

export function ThreatAlertModal({ alert, onDelete, onKeep, onRestore }: Props) {
  if (!alert) return null;
  const item = alert.quarantine_item;
  const isPidLessTamper = item.pid === 0 || !item.quarantine_path;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/65 backdrop-blur-sm">
      <div className="w-full max-w-lg rounded-2xl tactile-card p-6 space-y-5 border border-[var(--accent-danger)]/50">
        <div className="flex items-start gap-4">
          <div className="w-12 h-12 rounded-xl tactile-well flex items-center justify-center shrink-0">
            <ShieldAlert className="w-6 h-6 text-[var(--accent-danger)]" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-xs font-semibold uppercase tracking-wider px-2 py-0.5 rounded-md bg-[var(--accent-danger)]/20 text-[var(--accent-danger)]">
                {isPidLessTamper ? 'Вмешательство в приманку' : 'Угроза перехвачена'}
              </span>
              <span className="text-xs font-mono-num text-[var(--accent)] flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" />
                {alert.reaction_ms} мс
              </span>
            </div>
            <h2 className="text-lg font-bold text-[var(--fg-primary)] mt-1 truncate">
              {isPidLessTamper
                ? `${item.process_name} (без PID процесса)`
                : `${item.process_name} (PID: ${item.pid})`}
            </h2>
            <p className="text-xs text-[var(--fg-secondary)] break-all mt-0.5">
              {item.original_path}
            </p>
          </div>
        </div>

        <div className="rounded-xl tactile-well p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--fg-muted)]">Затронута приманка:</span>
            <span className="font-mono-num text-[var(--fg-primary)] truncate max-w-[280px]">
              {item.decoy_hit}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--fg-muted)]">Доступ в интернет (WFP):</span>
            <span className="font-semibold text-[var(--accent)] flex items-center gap-1">
              <WifiOff className="w-3.5 h-3.5" />
              {item.wfp_blocked ? 'Заблокирован на уровне ядра' : 'Не применён'}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--fg-muted)]">Статус:</span>
            <span className="font-semibold text-[var(--accent-warm)] flex items-center gap-1">
              <Lock className="w-3.5 h-3.5" />
              {isPidLessTamper
                ? 'Обнаружено вмешательство в приманку (приманка восстановлена)'
                : 'Заморожен и помещён в карантин'}
            </span>
          </div>
          {item.sha256 && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-[var(--fg-muted)]">SHA-256:</span>
              <span className="font-mono-num text-[var(--fg-secondary)] truncate max-w-[280px]">
                {item.sha256}
              </span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2.5 pt-1">
          {!isPidLessTamper ? (
            <>
              <button
                type="button"
                onClick={() => onRestore(item.id)}
                className="keycap-btn px-3.5 py-2.5 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-secondary)] flex items-center gap-2 cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" />
                Восстановить (Доверять)
              </button>
              <button
                type="button"
                onClick={onKeep}
                className="keycap-btn px-3.5 py-2.5 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-2 cursor-pointer"
              >
                <Lock className="w-4 h-4" />
                Оставить в карантине
              </button>
              <button
                type="button"
                onClick={() => onDelete(item.id)}
                className="keycap-btn px-4 py-2.5 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-semibold flex items-center gap-2 cursor-pointer"
              >
                <Trash2 className="w-4 h-4" />
                Удалить навсегда
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onKeep}
              className="keycap-btn px-4 py-2.5 rounded-xl bg-[var(--accent)] text-white text-xs font-semibold flex items-center gap-2 cursor-pointer"
            >
              Понятно
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
