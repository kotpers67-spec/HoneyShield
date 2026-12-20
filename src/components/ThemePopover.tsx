import { useEffect, useRef, useState } from 'react';
import { Palette, Check } from 'lucide-react';
import type { ThemeMode, UiPreferences, UiStyle } from '../types';
import { getContrastText } from '../utils/contrast';

interface Props {
  prefs: UiPreferences;
  onUpdatePrefs: (patch: Partial<UiPreferences>) => void;
}

const THEMES: { id: ThemeMode; label: string }[] = [
  { id: 'dark', label: 'Обсидиан' },
  { id: 'light', label: 'Снежная' },
  { id: 'classic', label: 'Сланец' },
  { id: 'oled', label: 'OLED' },
  { id: 'system', label: 'Система' },
];

const STYLES: { id: UiStyle; label: string }[] = [
  { id: 'swiss', label: 'Швейцарский' },
  { id: 'liquid_glass', label: 'Жидкое стекло' },
  { id: 'skeuomorphism', label: 'Скевоморфизм' },
  { id: 'neumorphism', label: 'Неоморфизм' },
  { id: 'neobrutalism', label: 'Необрутализм' },
  { id: 'claymorphism', label: 'Клейморфизм' },
];

const ACCENTS = [
  { name: 'Изумруд', value: '#10b981' },
  { name: 'Индиго', value: '#4f46e5' },
  { name: 'Кобальт', value: '#3b82f6' },
  { name: 'Янтарь', value: '#f59e0b' },
  { name: 'Рубин', value: '#ef4444' },
  { name: 'Бирюза', value: '#06b6d4' },
  { name: 'Фиалка', value: '#8b5cf6' },
];

export function ThemePopover({ prefs, onUpdatePrefs }: Props) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onPointer = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    window.addEventListener('mousedown', onPointer);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('mousedown', onPointer);
    };
  }, [open]);

  const activeTextColor = getContrastText(prefs.accent);

  return (
    <div ref={rootRef} className="relative" data-no-drag>
      <button
        type="button"
        aria-label="Тема и стиль"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="h-8 px-2.5 rounded-lg flex items-center gap-1.5 text-xs text-[var(--fg-secondary)] hover:text-[var(--fg-primary)] hover:bg-[var(--bg-raised)] active:scale-95 transition-all cursor-pointer"
      >
        <Palette className="w-3.5 h-3.5 text-[var(--accent)]" />
        <span className="hidden md:inline font-medium">Вид</span>
      </button>

      {open && (
        <div
          className="absolute right-0 top-10 z-[100] w-[304px] rounded-2xl p-4 space-y-4 border border-[var(--hairline)]"
          style={{
            backgroundColor: 'var(--bg-raised)',
            backdropFilter: 'none',
            WebkitBackdropFilter: 'none',
            boxShadow: '0 22px 48px rgba(0, 0, 0, 0.52), 0 0 0 1px var(--hairline)',
          }}
        >
          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
              Тема
            </div>
            <div className="flex flex-wrap gap-1.5">
              {THEMES.map((t) => {
                const active = prefs.theme === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => onUpdatePrefs({ theme: t.id })}
                    style={
                      active
                        ? { backgroundColor: prefs.accent, color: activeTextColor }
                        : undefined
                    }
                    className={`px-2.5 py-1.5 rounded-lg text-[11px] cursor-pointer transition-colors ${
                      active
                        ? 'font-bold'
                        : 'bg-[var(--bg-recessed)] text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                    }`}
                  >
                    {t.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
              Стиль
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              {STYLES.map((s) => {
                const active = prefs.uiStyle === s.id;
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => onUpdatePrefs({ uiStyle: s.id })}
                    style={
                      active
                        ? { backgroundColor: prefs.accent, color: activeTextColor }
                        : undefined
                    }
                    className={`px-2.5 py-2 rounded-lg text-[11px] text-left truncate cursor-pointer transition-colors ${
                      active
                        ? 'font-bold'
                        : 'bg-[var(--bg-recessed)] text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                    }`}
                  >
                    {s.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
              Акцент
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {ACCENTS.map((a) => {
                const active = prefs.accent.toLowerCase() === a.value.toLowerCase();
                return (
                  <button
                    key={a.value}
                    type="button"
                    title={a.name}
                    onClick={() => onUpdatePrefs({ accent: a.value })}
                    className="w-6 h-6 rounded-full flex items-center justify-center border-2 cursor-pointer transition-transform hover:scale-110"
                    style={{
                      backgroundColor: a.value,
                      borderColor: active ? 'var(--fg-primary)' : 'transparent',
                    }}
                  >
                    {active && (
                      <Check
                        className="w-3 h-3"
                        style={{ color: getContrastText(a.value) }}
                      />
                    )}
                  </button>
                );
              })}
              <input
                type="color"
                aria-label="Свой цвет акцента"
                value={prefs.accent}
                onChange={(e) => onUpdatePrefs({ accent: e.target.value })}
                className="w-7 h-6 rounded cursor-pointer bg-transparent border-0"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
