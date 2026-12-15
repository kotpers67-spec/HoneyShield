import { getCurrentWindow } from '@tauri-apps/api/window';
import { useEffect, useState } from 'react';
import { Minus, Square, Copy, X, ShieldCheck, ShieldAlert, Search } from 'lucide-react';
import type { ProtectionStatus, UiPreferences } from '../types';
import { ThemePopover } from './ThemePopover';

interface Props {
  title: string;
  status: ProtectionStatus | null;
  prefs: UiPreferences;
  onUpdatePrefs: (patch: Partial<UiPreferences>) => void;
  onOpenPalette: () => void;
}

export function WindowTitleBar({ title, status, prefs, onUpdatePrefs, onOpenPalette }: Props) {
  const [isMaximized, setIsMaximized] = useState(false);
  const appWindow = getCurrentWindow();

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    appWindow.isMaximized().then(setIsMaximized).catch(() => {});
    appWindow
      .onResized(async () => {
        setIsMaximized(await appWindow.isMaximized());
      })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});
    return () => unlisten?.();
  }, []);

  const handlePointerDown = (e: React.PointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement;
    if (target.closest('button, a, input, select, textarea, [data-no-drag]')) return;
    appWindow.startDragging().catch(() => {});
  };

  return (
    <header
      onPointerDown={handlePointerDown}
      onDoubleClick={(e) => {
        const target = e.target as HTMLElement;
        if (!target.closest('button, [data-no-drag]')) {
          appWindow.toggleMaximize().catch(() => {});
        }
      }}
      className="h-11 px-3 flex items-center justify-between select-none bg-[var(--bg-base)] border-b border-[var(--hairline)]"
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <div className="w-7 h-7 rounded-lg tactile-well flex items-center justify-center shrink-0">
          {status?.etw_active ? (
            <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-[var(--accent-warm)]" />
          )}
        </div>
        <span className="text-sm font-semibold tracking-tight text-[var(--fg-primary)] truncate">
          {title}
        </span>
        {status && (
          <div className="hidden sm:flex items-center gap-2 px-2.5 py-1 rounded-full tactile-well text-xs text-[var(--fg-secondary)]">
            <span
              className="w-2 h-2 rounded-full"
              style={{
                backgroundColor: status.etw_active ? 'var(--accent)' : 'var(--accent-warm)',
                boxShadow: status.etw_active ? '0 0 8px var(--accent)' : 'none',
              }}
            />
            <span className="font-mono-num">
              {status.etw_active ? 'ETW + WFP АКТИВНЫ' : 'ЗАЩИТА ПРИОСТАНОВЛЕНА'}
            </span>
          </div>
        )}
      </div>

      {/* Center Ctrl+K Command Palette Trigger */}
      <button
        type="button"
        data-no-drag
        onClick={onOpenPalette}
        className="hidden sm:flex items-center gap-2 h-7 px-3 rounded-lg tactile-well text-xs text-[var(--fg-muted)] hover:text-[var(--fg-primary)] transition-colors cursor-pointer"
      >
        <Search className="w-3.5 h-3.5 text-[var(--accent)]" />
        <span>Поиск команд...</span>
        <kbd className="px-1.5 py-0.5 text-[10px] font-mono-num rounded bg-[var(--bg-raised)] border border-[var(--hairline)] text-[var(--fg-secondary)]">
          Ctrl+K
        </kbd>
      </button>

      {/* Top-Right ThemePopover + Window Controls */}
      <div className="flex items-center gap-1.5" data-no-drag>
        <ThemePopover prefs={prefs} onUpdatePrefs={onUpdatePrefs} />
        <button
          type="button"
          aria-label="Свернуть"
          onClick={() => appWindow.minimize().catch(() => {})}
          className="w-9 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-raised)] active:scale-95 transition-transform"
        >
          <Minus className="w-4 h-4" />
        </button>
        <button
          type="button"
          aria-label={isMaximized ? 'Восстановить' : 'Развернуть'}
          onClick={() => appWindow.toggleMaximize().catch(() => {})}
          className="w-9 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-raised)] active:scale-95 transition-transform"
        >
          {isMaximized ? <Copy className="w-3.5 h-3.5" /> : <Square className="w-3.5 h-3.5" />}
        </button>
        <button
          type="button"
          aria-label="Закрыть"
          onClick={() => appWindow.close().catch(() => {})}
          className="w-9 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--accent-danger)] hover:text-white active:scale-95 transition-all"
        >
          <X className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
}
