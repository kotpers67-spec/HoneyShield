import { getCurrentWindow } from '@tauri-apps/api/window';
import { useEffect, useState } from 'react';
import { Minus, Square, Copy, X, ShieldCheck, Search, Sun, Moon } from 'lucide-react';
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

  const isLight = prefs.theme === 'light';

  return (
    <header
      onPointerDown={handlePointerDown}
      onDoubleClick={(e) => {
        const target = e.target as HTMLElement;
        if (!target.closest('button, [data-no-drag]')) {
          appWindow.toggleMaximize().catch(() => {});
        }
      }}
      className="h-12 px-4 flex items-center justify-between select-none bg-[var(--bg-sidebar)] border-b border-[var(--hairline)]"
    >
      {/* Left: Brand Mark (PC Bot Controller style) */}
      <div className="flex items-center gap-2.5 min-w-0">
        <div
          className="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 text-white"
          style={{
            background: 'linear-gradient(135deg, var(--accent), color-mix(in srgb, var(--accent) 72%, #8b5cf6))',
            boxShadow: '0 4px 12px color-mix(in srgb, var(--accent) 35%, transparent)',
          }}
        >
          <ShieldCheck className="w-4 h-4" />
        </div>
        <div className="flex items-baseline gap-1.5 min-w-0">
          <span className="text-[14px] font-bold tracking-tight text-[var(--fg-primary)] truncate">
            {title}
          </span>
          <span className="text-[12px] font-medium text-[var(--fg-muted)] hidden sm:inline">
            Security
          </span>
        </div>
      </div>

      {/* Center: Compact Command Palette Trigger */}
      <button
        type="button"
        data-no-drag
        onClick={onOpenPalette}
        className="hidden md:flex items-center gap-2 h-8 px-3 rounded-full bg-[var(--bg-recessed)] border border-[var(--hairline)] text-xs text-[var(--fg-muted)] hover:text-[var(--fg-primary)] transition-colors cursor-pointer"
      >
        <Search className="w-3.5 h-3.5 text-[var(--accent)]" />
        <span>Поиск команд...</span>
        <kbd className="px-1.5 py-0.5 text-[10px] font-mono-num rounded bg-[var(--bg-raised)] border border-[var(--hairline)] text-[var(--fg-secondary)]">
          Ctrl+K
        </kbd>
      </button>

      {/* Right: Status Pill + Theme Toggle + Style Popover + Window Controls */}
      <div className="flex items-center gap-2" data-no-drag>
        {status && (
          <div className="hidden sm:flex items-center gap-2 px-3 py-1 rounded-full bg-[var(--bg-recessed)] border border-[var(--hairline)] text-xs font-medium text-[var(--fg-secondary)]">
            <span
              className="w-2 h-2 rounded-full"
              style={{
                backgroundColor: status.etw_active ? '#10b981' : '#f59e0b',
                boxShadow: status.etw_active ? '0 0 8px rgba(16,185,129,0.65)' : 'none',
              }}
            />
            <span>{status.etw_active ? 'Защита активна' : 'Ограничено'}</span>
          </div>
        )}

        <button
          type="button"
          aria-label="Переключить светлую/тёмную тему"
          onClick={() => onUpdatePrefs({ theme: isLight ? 'dark' : 'light' })}
          className="w-8 h-8 rounded-full bg-[var(--bg-recessed)] border border-[var(--hairline)] flex items-center justify-center text-[var(--fg-secondary)] hover:text-[var(--fg-primary)] transition-colors cursor-pointer"
        >
          {isLight ? <Moon className="w-3.5 h-3.5" /> : <Sun className="w-3.5 h-3.5" />}
        </button>

        <ThemePopover prefs={prefs} onUpdatePrefs={onUpdatePrefs} />

        <div className="w-px h-5 bg-[var(--hairline)] mx-0.5" />

        <button
          type="button"
          aria-label="Свернуть"
          onClick={() => appWindow.minimize().catch(() => {})}
          className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-raised)] active:scale-95 transition-transform cursor-pointer"
        >
          <Minus className="w-4 h-4" />
        </button>
        <button
          type="button"
          aria-label={isMaximized ? 'Восстановить' : 'Развернуть'}
          onClick={() => appWindow.toggleMaximize().catch(() => {})}
          className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-raised)] active:scale-95 transition-transform cursor-pointer"
        >
          {isMaximized ? <Copy className="w-3.5 h-3.5" /> : <Square className="w-3.5 h-3.5" />}
        </button>
        <button
          type="button"
          aria-label="Закрыть"
          onClick={() => appWindow.close().catch(() => {})}
          className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--accent-danger)] hover:text-white active:scale-95 transition-all cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>
    </header>
  );
}
