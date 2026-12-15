import { AlertTriangle, CheckCircle2, Info, ShieldAlert, X } from 'lucide-react';
import type { ToastItem } from '../types';

interface Props {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

const ICON_MAP = {
  success: { Icon: CheckCircle2, color: 'var(--accent)' },
  warning: { Icon: AlertTriangle, color: 'var(--accent-warm)' },
  error: { Icon: ShieldAlert, color: 'var(--accent-danger)' },
  info: { Icon: Info, color: 'var(--accent-info)' },
};

export function ToastContainer({ toasts, onDismiss }: Props) {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-full max-w-sm pointer-events-none px-4 sm:px-0"
    >
      {toasts.map((toast) => {
        const { Icon, color } = ICON_MAP[toast.type];
        return (
          <div
            key={toast.id}
            role="status"
            className="pointer-events-auto tactile-card rounded-xl px-3.5 py-2.5 flex items-start gap-2.5 shadow-lg border"
            style={{
              borderColor: `color-mix(in srgb, ${color} 45%, var(--hairline))`,
            }}
          >
            <Icon className="w-4 h-4 shrink-0 mt-0.5" style={{ color }} />
            <p className="text-xs text-[var(--fg-primary)] flex-1 min-w-0 break-words leading-relaxed">
              {toast.message}
            </p>
            <button
              type="button"
              aria-label="Закрыть уведомление"
              onClick={() => onDismiss(toast.id)}
              className="p-1 rounded-lg text-[var(--fg-muted)] hover:text-[var(--fg-primary)] hover:bg-[var(--bg-recessed)] shrink-0 cursor-pointer transition-colors"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
