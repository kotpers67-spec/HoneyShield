import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { Sun, Moon, Minus, Square, X, FolderOpen, Rocket, Trash2 } from 'lucide-react';
import appIcon from './assets/app_icon.png';

interface ProgressPayload {
  percent: number;
  message: string;
  log_line: string;
}

export function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [uninstallMode, setUninstallMode] = useState(false);
  const [installDir, setInstallDir] = useState('C:\\Users\\User\\AppData\\Local\\Programs\\HoneyShield');
  const [shortcuts, setShortcuts] = useState(true);
  const [autostart, setAutostart] = useState(true);
  const [installWv2, setInstallWv2] = useState(true);
  const [wv2Present, setWv2Present] = useState(true);

  const [phase, setPhase] = useState<'idle' | 'working' | 'done' | 'error'>('idle');
  const [percent, setPercent] = useState(0);
  const [statusLabel, setStatusLabel] = useState('Ожидание запуска');
  const [errorText, setErrorText] = useState('');

  const appWindow = getCurrentWindow();

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    invoke('set_window_theme', { dark: theme === 'dark' }).catch(() => {});
  }, [theme]);

  useEffect(() => {
    invoke<string>('get_default_install_dir')
      .then((d) => setInstallDir(d))
      .catch(() => {});
    invoke<boolean>('is_uninstall_mode')
      .then((u) => setUninstallMode(u))
      .catch(() => {});
    invoke<boolean>('check_webview2_installed')
      .then((present) => setWv2Present(present))
      .catch(() => {});

    let unlisten: (() => void) | undefined;
    listen<ProgressPayload>('install-progress', (ev) => {
      setPercent(ev.payload.percent);
      setStatusLabel(ev.payload.message);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    return () => unlisten?.();
  }, []);

  const handleHeaderPointerDown = (e: React.PointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    if ((e.target as HTMLElement).closest('button, input, .status-pill')) return;
    appWindow.startDragging().catch(() => {});
  };

  const handleBrowse = async () => {
    try {
      const picked = await invoke<string | null>('browse_install_dir');
      if (picked) setInstallDir(picked);
    } catch {
      // ignore cancelled dialog
    }
  };

  const handleInstall = async () => {
    if (!installDir.trim()) return;
    setPhase('working');
    setErrorText('');
    setPercent(5);
    setStatusLabel('Подготовка установки...');
    try {
      await invoke('run_install', {
        installDir: installDir.trim(),
        desktopShortcut: shortcuts,
        startMenuShortcut: shortcuts,
        autoStart: autostart,
        installWebview2: installWv2,
      });
      setPercent(100);
      setStatusLabel('Установка завершена');
      setPhase('done');
    } catch (err) {
      setErrorText(String(err));
      setStatusLabel(String(err));
      setPhase('error');
    }
  };

  const handleUninstall = async () => {
    setPhase('working');
    setErrorText('');
    setPercent(10);
    setStatusLabel('Подготовка удаления...');
    try {
      await invoke('run_uninstall');
      setPercent(100);
      setStatusLabel('HoneyShield удалён с компьютера');
      setPhase('done');
    } catch (err) {
      setErrorText(String(err));
      setStatusLabel(String(err));
      setPhase('error');
    }
  };

  const handleLaunch = async () => {
    try {
      setErrorText('');
      await invoke('launch_app', { installDir: installDir.trim() });
    } catch (err) {
      setErrorText(String(err));
      setStatusLabel(String(err));
      setPhase('error');
    }
  };

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    if (document.startViewTransition) {
      document.startViewTransition(() => setTheme(next));
    } else {
      setTheme(next);
    }
  };

  const pillText =
    phase === 'working'
      ? uninstallMode
        ? 'Удаление...'
        : 'Идёт установка...'
      : phase === 'done'
        ? uninstallMode
          ? 'Удалено'
          : 'Установлено'
        : phase === 'error'
          ? 'Ошибка'
          : uninstallMode
            ? 'Готов к удалению'
            : 'Готов к установке';

  const pillColor =
    phase === 'error'
      ? 'var(--accent-danger)'
      : phase === 'working'
        ? 'var(--accent-warm)'
        : 'var(--accent-ok)';

  return (
    <div className="relative h-screen w-screen overflow-hidden">
      <div className="ambient-glow" aria-hidden="true" />
      <div className="ambient-glow-right" aria-hidden="true" />

      <main className="shell">
        {/* Header Card (PC Bot Controller style) */}
        <header
          className="bento-card col-12 header-card"
          onPointerDown={handleHeaderPointerDown}
        >
          <div className="flex items-center gap-3 min-w-0">
            <img
              src={appIcon}
              alt="HoneyShield"
              width={44}
              height={44}
              className="shrink-0 object-contain"
              draggable={false}
            />
            <div className="min-w-0">
              <div className="text-[17px] font-bold tracking-tight text-[var(--fg-primary)] leading-tight truncate">
                HoneyShield
              </div>
              <div className="mono text-[11px] text-[var(--fg-muted)] tracking-wide truncate">
                WINDOWS INSTALLER · v2.5.1
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="status-pill" aria-live="polite">
              <span
                className="dot-core"
                style={{ backgroundColor: pillColor }}
                aria-hidden="true"
              />
              <span>{pillText}</span>
            </div>

            <button
              type="button"
              className="icon-btn"
              onClick={toggleTheme}
              aria-label="Переключить тему"
              title="Переключить тему"
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => appWindow.minimize().catch(() => {})}
              aria-label="Свернуть"
              title="Свернуть"
            >
              <Minus className="w-4 h-4" />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => appWindow.toggleMaximize().catch(() => {})}
              aria-label="Развернуть"
              title="Развернуть"
            >
              <Square className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              className="icon-btn"
              onClick={() => appWindow.close().catch(() => {})}
              aria-label="Закрыть"
              title="Закрыть"
              style={{ color: 'var(--accent-danger)' }}
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </header>

        {/* Main Content Bento Row */}
        {uninstallMode ? (
          <section className="bento-card col-12 flex flex-col justify-between gap-6">
            <div>
              <h1 className="text-[26px] font-bold tracking-tight text-[var(--fg-primary)]">
                Удаление HoneyShield
              </h1>
              <p className="text-[13px] text-[var(--fg-secondary)] mt-2 max-w-[62ch] leading-relaxed">
                Будут остановлены фоновые процессы защиты, удалены ярлыки Windows, запись автозапуска и файлы программы из каталога установки.
              </p>
              <div className="mono text-xs text-[var(--fg-muted)] mt-3 px-3 py-2 rounded-xl bg-[var(--bg-recessed)] border border-[var(--hairline)] truncate">
                {installDir}
              </div>
            </div>

            <div>
              <div className="progress-well" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}>
                <div className="progress-bar" style={{ width: `${percent}%` }} />
              </div>
              <div className="flex justify-between text-xs text-[var(--fg-secondary)] mt-2">
                <span className="truncate pr-2">{statusLabel}</span>
                <span className="mono shrink-0">{percent}%</span>
              </div>
            </div>
          </section>
        ) : (
          <>
            {/* Col 7: Hero + Install Path + Progress */}
            <section className="bento-card col-7 flex flex-col justify-between gap-5">
              <div>
                <div className="flex items-baseline justify-between gap-3 flex-wrap mb-2">
                  <h1 className="text-[25px] font-bold tracking-tight text-[var(--fg-primary)] leading-tight">
                    Установка защиты
                  </h1>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="hand-note">быстрая настройка за минуту</span>
                    <svg width="28" height="12" viewBox="0 0 32 14" fill="none" aria-hidden="true">
                      <path
                        className="draw-arrow"
                        d="M2 11 C 11 3, 21 3, 29 9 M24 5 L30 9.5 L23.5 12"
                        stroke="#f59e0b"
                        strokeWidth="1.6"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                  </span>
                </div>

                <p className="text-[13px] text-[var(--fg-secondary)] leading-relaxed">
                  Установит HoneyShield, ETW-монитор приманок, блокировку сети WFP, защиту буфера от клипперов, защиту VSS и сканер YARA-X.
                </p>
              </div>

              <div className="space-y-4">
                <div>
                  <label htmlFor="install-path" className="block text-[12px] font-medium text-[var(--fg-muted)] mb-2">
                    Папка установки
                  </label>
                  <div className="flex items-center gap-2.5">
                    <input
                      id="install-path"
                      type="text"
                      className="recessed-input mono"
                      value={installDir}
                      disabled={phase === 'working'}
                      onChange={(e) => setInstallDir(e.target.value)}
                    />
                    <button
                      type="button"
                      className="keycap-btn shrink-0"
                      disabled={phase === 'working'}
                      onClick={handleBrowse}
                    >
                      <FolderOpen className="w-4 h-4 text-[var(--accent)]" />
                      <span>Обзор...</span>
                    </button>
                  </div>
                </div>

                <div>
                  <div className="progress-well" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent}>
                    <div className="progress-bar" style={{ width: `${percent}%` }} />
                  </div>
                  <div className="flex justify-between text-[12px] text-[var(--fg-secondary)] mt-2 gap-2">
                    <span className="truncate" style={phase === 'error' ? { color: 'var(--accent-danger)' } : undefined}>
                      {errorText || statusLabel}
                    </span>
                    <span className="mono shrink-0">{percent}%</span>
                  </div>
                </div>
              </div>
            </section>

            {/* Col 5: Tactile Switches Card */}
            <section className="bento-card col-5 flex flex-col gap-3">
              <h2 className="text-[13px] font-semibold text-[var(--fg-primary)] mb-0.5">
                Параметры установки
              </h2>

              <div className="flex flex-col gap-3 flex-1 justify-center">
                <div className="switch-row">
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-[var(--fg-primary)] truncate">
                      Ярлыки Windows
                    </div>
                    <div className="text-[11px] text-[var(--fg-muted)] truncate">
                      Рабочий стол и Меню Пуск
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={shortcuts}
                    aria-label="Создать ярлыки"
                    className="tactile-switch"
                    disabled={phase === 'working'}
                    onClick={() => setShortcuts((v) => !v)}
                  >
                    <span className="switch-thumb">
                      <span className="switch-led" />
                    </span>
                  </button>
                </div>

                <div className="switch-row">
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-[var(--fg-primary)] truncate">
                      Автозапуск защиты
                    </div>
                    <div className="text-[11px] text-[var(--fg-muted)] truncate">
                      Запуск при входе в систему
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={autostart}
                    aria-label="Добавить в автозапуск"
                    className="tactile-switch"
                    disabled={phase === 'working'}
                    onClick={() => setAutostart((v) => !v)}
                  >
                    <span className="switch-thumb">
                      <span className="switch-led" />
                    </span>
                  </button>
                </div>

                <div className="switch-row">
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-[var(--fg-primary)] truncate">
                      WebView2 Runtime
                    </div>
                    <div className="text-[11px] text-[var(--fg-muted)] truncate">
                      {wv2Present ? 'Уже установлен в системе' : 'Установить автоматически'}
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={installWv2}
                    aria-label="Установить WebView2"
                    className="tactile-switch"
                    disabled={phase === 'working'}
                    onClick={() => setInstallWv2((v) => !v)}
                  >
                    <span className="switch-thumb">
                      <span className="switch-led" />
                    </span>
                  </button>
                </div>
              </div>
            </section>
          </>
        )}

        {/* Footer Actions Card */}
        <footer className="bento-card col-12 flex items-center justify-between gap-4 py-3.5 px-5">
          <span className="mono text-[11.5px] text-[var(--fg-muted)] truncate">
            {phase === 'done' && !uninstallMode
              ? `Готово: ${installDir}`
              : 'WebView2 встроен · Windows 10/11 x64'}
          </span>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              className="keycap-btn"
              onClick={() => appWindow.close().catch(() => {})}
            >
              {phase === 'done' ? 'Закрыть' : 'Отмена'}
            </button>

            {uninstallMode ? (
              phase !== 'done' && (
                <button
                  type="button"
                  className="keycap-btn primary-cta danger-cta"
                  disabled={phase === 'working'}
                  onClick={handleUninstall}
                >
                  <Trash2 className="w-4 h-4" />
                  <span>{phase === 'working' ? 'Удаление...' : 'Удалить'}</span>
                </button>
              )
            ) : phase === 'done' ? (
              <button
                type="button"
                className="keycap-btn primary-cta"
                onClick={handleLaunch}
              >
                <Rocket className="w-4 h-4" />
                <span>Запустить HoneyShield</span>
              </button>
            ) : (
              <button
                type="button"
                className="keycap-btn primary-cta"
                disabled={phase === 'working' || !installDir.trim()}
                onClick={handleInstall}
              >
                <span>{phase === 'working' ? 'Установка...' : 'Установить'}</span>
              </button>
            )}
          </div>
        </footer>
      </main>
    </div>
  );
}
export default App;
