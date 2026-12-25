import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bug,
  Cpu,
  ListChecks,
  Lock,
  Network,
  Palette,
  Search,
  ShieldCheck,
  Sliders,
  Sparkles,
  Unlock,
  Zap,
} from 'lucide-react';
import type { TabId, ThemeMode, UiStyle } from '../types';

interface PaletteAction {
  id: string;
  group: 'Навигация' | 'Действия' | 'Темы' | 'Стили';
  label: string;
  keywords: string;
  icon: React.ReactNode;
  run: () => void;
}

interface Props {
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: TabId) => void;
  onRunScan: () => void;
  onRunSelfTest: () => void;
  onSelectTheme: (theme: ThemeMode) => void;
  onSelectStyle: (style: UiStyle) => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  onRunScan,
  onRunSelfTest,
  onSelectTheme,
  onSelectStyle,
}: Props) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const actions = useMemo<PaletteAction[]>(
    () => [
      {
        id: 'nav-dashboard',
        group: 'Навигация',
        label: 'Перейти: Обзор (Центр защиты)',
        keywords: 'dashboard обзор защита центр',
        icon: <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onNavigate('dashboard'),
      },
      {
        id: 'nav-decoys',
        group: 'Навигация',
        label: 'Перейти: Приманки и ловушки',
        keywords: 'decoys приманки ловушки pipe registry credential',
        icon: <Bug className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onNavigate('decoys'),
      },
      {
        id: 'nav-processes',
        group: 'Навигация',
        label: 'Перейти: Монитор процессов',
        keywords: 'processes процессы pid риск эвристика',
        icon: <Cpu className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onNavigate('processes'),
      },
      {
        id: 'nav-startup',
        group: 'Навигация',
        label: 'Перейти: Автозагрузка и службы',
        keywords: 'startup автозагрузка службы задачи реестр',
        icon: <ListChecks className="w-4 h-4 text-[var(--accent-info)]" />,
        run: () => onNavigate('startup'),
      },
      {
        id: 'nav-unlocker',
        group: 'Навигация',
        label: 'Перейти: Разблокировщик файлов',
        keywords: 'unlocker lock разблокировка файл дескриптор drag drop',
        icon: <Unlock className="w-4 h-4 text-[#10b981]" />,
        run: () => onNavigate('unlocker'),
      },
      {
        id: 'nav-quarantine',
        group: 'Навигация',
        label: 'Перейти: Карантин и WFP-блокировки',
        keywords: 'quarantine карантин wfp',
        icon: <Lock className="w-4 h-4 text-[var(--accent-warm)]" />,
        run: () => onNavigate('quarantine'),
      },
      {
        id: 'nav-network',
        group: 'Навигация',
        label: 'Перейти: Сеть (Live TCP)',
        keywords: 'network сеть tcp live',
        icon: <Network className="w-4 h-4 text-[var(--accent-info)]" />,
        run: () => onNavigate('network'),
      },
      {
        id: 'nav-scanner',
        group: 'Навигация',
        label: 'Перейти: Сканер YARA-X',
        keywords: 'scanner yara сканер проверка',
        icon: <Search className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onNavigate('scanner'),
      },
      {
        id: 'nav-events',
        group: 'Навигация',
        label: 'Перейти: События и статистика',
        keywords: 'events logs stats журнал события статистика sqlite',
        icon: <Activity className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onNavigate('events'),
      },
      {
        id: 'nav-settings',
        group: 'Навигация',
        label: 'Перейти: Стили, Настройки и Политика',
        keywords: 'settings настройки стили allowlist исключения политика',
        icon: <Sliders className="w-4 h-4 text-[var(--fg-secondary)]" />,
        run: () => onNavigate('settings'),
      },
      {
        id: 'act-scan',
        group: 'Действия',
        label: 'Запустить быструю проверку YARA-X',
        keywords: 'run yara scan проверка сканирование',
        icon: <Search className="w-4 h-4 text-[var(--accent)]" />,
        run: onRunScan,
      },
      {
        id: 'act-selftest',
        group: 'Действия',
        label: 'Запустить Self-Test защиты (Симулятор)',
        keywords: 'self test симулятор тест защиты',
        icon: <Zap className="w-4 h-4 text-[var(--accent-warm)]" />,
        run: onRunSelfTest,
      },
      {
        id: 'act-unlock',
        group: 'Действия',
        label: 'Открыть Разблокировщик файлов (Unlocker)',
        keywords: 'unlock file unlocker разблокировать файл',
        icon: <Unlock className="w-4 h-4 text-[#10b981]" />,
        run: () => onNavigate('unlocker'),
      },
      {
        id: 'act-proc-scan',
        group: 'Действия',
        label: 'Проверить запущенные процессы',
        keywords: 'scan processes процессы проверка',
        icon: <Cpu className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onNavigate('processes'),
      },
      {
        id: 'theme-dark',
        group: 'Темы',
        label: 'Тема: Obsidian (Тёмная)',
        keywords: 'theme dark obsidian тёмная',
        icon: <Palette className="w-4 h-4 text-[var(--fg-secondary)]" />,
        run: () => onSelectTheme('dark'),
      },
      {
        id: 'theme-light',
        group: 'Темы',
        label: 'Тема: Snow (Светлая)',
        keywords: 'theme light snow светлая',
        icon: <Palette className="w-4 h-4 text-[var(--fg-secondary)]" />,
        run: () => onSelectTheme('light'),
      },
      {
        id: 'theme-classic',
        group: 'Темы',
        label: 'Тема: Slate (Классическая)',
        keywords: 'theme classic slate',
        icon: <Palette className="w-4 h-4 text-[var(--fg-secondary)]" />,
        run: () => onSelectTheme('classic'),
      },
      {
        id: 'theme-oled',
        group: 'Темы',
        label: 'Тема: OLED (Чёрная)',
        keywords: 'theme oled чёрная',
        icon: <Palette className="w-4 h-4 text-[var(--fg-secondary)]" />,
        run: () => onSelectTheme('oled'),
      },
      {
        id: 'theme-system',
        group: 'Темы',
        label: 'Тема: Система (Авто)',
        keywords: 'theme system система',
        icon: <Palette className="w-4 h-4 text-[var(--fg-secondary)]" />,
        run: () => onSelectTheme('system'),
      },
      {
        id: 'style-swiss',
        group: 'Стили',
        label: 'Стиль: Швейцарский (Swiss Clean)',
        keywords: 'style swiss швейцарский',
        icon: <Sparkles className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onSelectStyle('swiss'),
      },
      {
        id: 'style-glass',
        group: 'Стили',
        label: 'Стиль: Жидкое стекло (Liquid Glass)',
        keywords: 'style liquid glass жидкое стекло',
        icon: <Sparkles className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onSelectStyle('liquid_glass'),
      },
      {
        id: 'style-skeuo',
        group: 'Стили',
        label: 'Стиль: Скевоморфизм',
        keywords: 'style skeuomorphism скевоморфизм',
        icon: <Sparkles className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onSelectStyle('skeuomorphism'),
      },
      {
        id: 'style-neuro',
        group: 'Стили',
        label: 'Стиль: Неоморфизм',
        keywords: 'style neumorphism неоморфизм',
        icon: <Sparkles className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onSelectStyle('neumorphism'),
      },
      {
        id: 'style-brutal',
        group: 'Стили',
        label: 'Стиль: Необрутализм',
        keywords: 'style neobrutalism необрутализм',
        icon: <Sparkles className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onSelectStyle('neobrutalism'),
      },
      {
        id: 'style-clay',
        group: 'Стили',
        label: 'Стиль: Клейморфизм',
        keywords: 'style claymorphism клейморфизм',
        icon: <Sparkles className="w-4 h-4 text-[var(--accent)]" />,
        run: () => onSelectStyle('claymorphism'),
      },
    ],
    [onNavigate, onRunScan, onRunSelfTest, onSelectTheme, onSelectStyle],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) =>
        a.label.toLowerCase().includes(q) ||
        a.group.toLowerCase().includes(q) ||
        a.keywords.toLowerCase().includes(q),
    );
  }, [actions, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIndex(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  if (!open) return null;

  const execute = (action: PaletteAction) => {
    action.run();
    onClose();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0));
    } else if (e.key === 'Enter' && filtered[selectedIndex]) {
      e.preventDefault();
      execute(filtered[selectedIndex]);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-start justify-center pt-20 px-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Палитра команд"
        className="w-full max-w-lg rounded-2xl tactile-card overflow-hidden shadow-2xl border border-[var(--hairline)]"
        style={{ background: 'var(--bg-raised)' }}
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-[var(--hairline)]">
          <Search className="w-4 h-4 text-[var(--accent)] shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск команд, вкладок, тем и стилей..."
            className="flex-1 bg-transparent text-sm text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)] focus:outline-none"
          />
          <kbd className="px-1.5 py-0.5 text-[10px] font-mono-num rounded bg-[var(--bg-recessed)] text-[var(--fg-muted)] border border-[var(--hairline)]">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 space-y-1">
          {filtered.length === 0 ? (
            <p className="text-xs text-[var(--fg-muted)] text-center py-6">
              Ничего не найдено по запросу «{query}»
            </p>
          ) : (
            filtered.map((item, idx) => {
              const active = idx === selectedIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={() => execute(item)}
                  className={`w-full px-3 py-2 rounded-xl flex items-center justify-between gap-3 text-left text-xs cursor-pointer transition-colors ${
                    active
                      ? 'bg-[var(--bg-recessed)] text-[var(--fg-primary)]'
                      : 'text-[var(--fg-secondary)] hover:bg-[var(--bg-recessed)]/60'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {item.icon}
                    <span className="truncate font-medium">{item.label}</span>
                  </div>
                  <span className="text-[10px] text-[var(--fg-muted)] shrink-0">
                    {item.group}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
