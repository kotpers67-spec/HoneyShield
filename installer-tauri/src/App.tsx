import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { getCurrentWindow } from '@tauri-apps/api/window';
import {
  ShieldCheck,
  Minus,
  X,
  Folder,
  FolderOpen,
  Download,
  Play,
  Sun,
  Moon,
  ArrowRight,
  ArrowLeft,
  Bug,
  WifiOff,
  Lock,
  Search,
  Trash2,
  Check,
  Terminal,
} from 'lucide-react';

interface InstallProgress {
  percent: number;
  message: string;
  log_line: string;
}

function TactileSwitch({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={() => onChange(!checked)}
      className="relative inline-flex items-center w-11 h-6 rounded-full cs-well p-0.5 cursor-pointer shrink-0"
    >
      <span
        className="w-5 h-5 rounded-full flex items-center justify-center transition-transform duration-200"
        style={{
          transform: checked ? 'translateX(20px)' : 'translateX(0px)',
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-medium)',
        }}
      >
        <span
          className="w-1.5 h-1.5 rounded-full"
          style={{
            backgroundColor: checked ? 'var(--accent)' : 'var(--fg-muted)',
            boxShadow: checked ? '0 0 6px var(--accent)' : 'none',
          }}
        />
      </span>
    </button>
  );
}

const STEPS = [
  { id: 'welcome', num: '01', title: 'Обзор защиты' },
  { id: 'options', num: '02', title: 'Путь и опции' },
  { id: 'installing', num: '03', title: 'Установка' },
  { id: 'done', num: '04', title: 'Готово' },
] as const;

export function App() {
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [uninstallMode, setUninstallMode] = useState(false);
  const [step, setStep] = useState<'welcome' | 'options' | 'installing' | 'done'>('welcome');
  const [installDir, setInstallDir] = useState('');
  const [desktopShortcut, setDesktopShortcut] = useState(true);
  const [startMenuShortcut, setStartMenuShortcut] = useState(true);
  const [autoStart, setAutoStart] = useState(true);
  const [installWebview2, setInstallWebview2] = useState(true);
  const [wv2Installed, setWv2Installed] = useState(true);
  const [progress, setProgress] = useState<InstallProgress>({
    percent: 0,
    message: 'Подготовка...',
    log_line: '[init] HoneyShield Setup v1.2.0',
  });
  const [logs, setLogs] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  const appWindow = getCurrentWindow();

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    invoke<string>('get_default_install_dir').then(setInstallDir).catch(() => {});
    invoke<boolean>('check_webview2_installed').then(setWv2Installed).catch(() => {});
    invoke<boolean>('is_uninstall_mode').then(setUninstallMode).catch(() => {});

    const unlisten = listen<InstallProgress>('install-progress', (e) => {
      setProgress(e.payload);
      setLogs((prev) => [...prev, e.payload.log_line]);
    });
    return () => {
      unlisten.then((u) => u()).catch(() => {});
    };
  }, []);

  const handleDrag = (e: React.PointerEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement;
    if (target.closest('button, input, [data-no-drag]')) return;
    appWindow.startDragging().catch(() => {});
  };

  const handleBrowseDir = async () => {
    try {
      const selected = await invoke<string | null>('browse_install_dir');
      if (selected) {
        setInstallDir(selected);
      }
    } catch {
      // ignore dialog cancel/error
    }
  };

  const startInstall = async () => {
    setError(null);
    setLogs([]);
    setStep('installing');
    try {
      await invoke('run_install', {
        installDir,
        desktopShortcut,
        startMenuShortcut,
        autoStart,
        installWebview2,
      });
      setStep('done');
    } catch (e) {
      setError(String(e));
      setStep('options');
    }
  };

  const startUninstall = async () => {
    setError(null);
    setStep('installing');
    try {
      await invoke('run_uninstall');
      setStep('done');
    } catch (e) {
      setError(String(e));
      setStep('welcome');
    }
  };

  const activeIdx = STEPS.findIndex((s) => s.id === step);

  return (
    <div className="flex flex-col h-screen w-screen overflow-hidden bg-[var(--bg-win)] border border-[var(--border-medium)]">
      {/* CraftSphere-style Frameless Titlebar */}
      <header
        onPointerDown={handleDrag}
        className="h-11 px-4 flex items-center justify-between select-none bg-[var(--bg-sidebar)] border-b border-[var(--border-subtle)]"
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 rounded-lg cs-well flex items-center justify-center">
            <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />
          </div>
          <span className="text-sm font-semibold text-[var(--fg-primary)]">
            {uninstallMode ? 'HoneyShield — Удаление' : 'HoneyShield 1.2.0 — Установщик'}
          </span>
        </div>

        <div className="flex items-center gap-1.5" data-no-drag>
          <button
            type="button"
            aria-label="Сменить тему"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-surface)] cursor-pointer"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
          <button
            type="button"
            aria-label="Свернуть"
            onClick={() => appWindow.minimize().catch(() => {})}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-surface)] cursor-pointer"
          >
            <Minus className="w-4 h-4" />
          </button>
          <button
            type="button"
            aria-label="Закрыть"
            onClick={() => appWindow.close().catch(() => {})}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--accent-danger)] hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </header>

      {/* Main Split: Left Sidebar (220px) + Right Content */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        {/* Left Stepper Sidebar */}
        <aside className="w-[220px] shrink-0 bg-[var(--bg-sidebar)] border-r border-[var(--border-subtle)] p-4 flex flex-col justify-between">
          <div className="space-y-1.5">
            <div className="px-2 pb-2 text-[10px] font-mono-num uppercase tracking-wider text-[var(--fg-muted)]">
              Этапы установки
            </div>
            {STEPS.map((s, idx) => {
              const isActive = idx === activeIdx;
              const isDone = idx < activeIdx;
              return (
                <div
                  key={s.id}
                  style={{
                    backgroundColor: isActive ? 'var(--accent-dim)' : 'transparent',
                    borderColor: isActive ? 'var(--accent-border)' : 'transparent',
                  }}
                  className="flex items-center gap-3 px-3 py-2.5 rounded-xl border transition-colors"
                >
                  <span
                    className="w-6 h-6 rounded-lg flex items-center justify-center text-[11px] font-mono-num font-bold shrink-0"
                    style={{
                      backgroundColor: isDone || isActive ? 'var(--accent)' : 'var(--bg-surface-2)',
                      color: isDone || isActive ? '#0a0f0d' : 'var(--fg-muted)',
                    }}
                  >
                    {isDone ? <Check className="w-3.5 h-3.5" /> : s.num}
                  </span>
                  <span
                    className="text-xs font-medium truncate"
                    style={{ color: isActive ? 'var(--fg-primary)' : 'var(--fg-secondary)' }}
                  >
                    {s.title}
                  </span>
                </div>
              );
            })}
          </div>

          <div className="cs-well p-3 space-y-1.5 text-[11px]">
            <div className="flex items-center justify-between">
              <span className="text-[var(--fg-muted)]">Движок</span>
              <span className="font-mono-num text-[var(--fg-primary)]">Rust + WebView2</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-[var(--fg-muted)]">WebView2</span>
              <span className="font-mono-num text-[var(--accent)]">
                {wv2Installed ? 'Готов' : 'Вшит в setup'}
              </span>
            </div>
          </div>
        </aside>

        {/* Right Screen */}
        <main className="flex-1 p-6 flex flex-col justify-between gap-4 min-w-0 min-h-0 overflow-y-auto">
          {error && (
            <div className="p-3 rounded-xl cs-card border-[var(--accent-danger)]/50 text-xs text-[var(--accent-danger)]">
              {error}
            </div>
          )}

          {uninstallMode && step === 'welcome' && (
            <>
              <div className="cs-card p-6 space-y-3">
                <h1 className="text-2xl font-bold text-[var(--fg-primary)]">Удалить HoneyShield?</h1>
                <p className="text-sm text-[var(--fg-secondary)]">
                  Будут удалены исполняемый файл, ярлыки, автозапуск и запись в системе Windows.
                </p>
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={startUninstall}
                  className="cs-btn px-5 py-2.5 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-bold flex items-center gap-2 cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" />
                  Удалить полностью
                </button>
              </div>
            </>
          )}

          {!uninstallMode && step === 'welcome' && (
            <>
              <div className="space-y-4">
                <div>
                  <span className="text-[11px] font-mono-num uppercase tracking-wider text-[var(--accent)]">
                    Endpoint Deception & Antivirus
                  </span>
                  <h1 className="text-2xl font-bold text-[var(--fg-primary)] mt-1">
                    Добро пожаловать в HoneyShield
                  </h1>
                  <p className="text-sm text-[var(--fg-secondary)] mt-1">
                    Быстрый антивирус-ловушка на Rust: перехватывает стиллеры за миллисекунды, отрезает интернет в ядре WFP и защищает буфер обмена.
                  </p>
                </div>

                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="cs-card p-4 flex items-start gap-3">
                    <Bug className="w-5 h-5 text-[var(--accent)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-[var(--fg-primary)]">Приманки ETW</div>
                      <div className="text-[11px] text-[var(--fg-secondary)] mt-0.5">
                        Перехват PID процесса на уровне ядра за &lt;10 мс
                      </div>
                    </div>
                  </div>
                  <div className="cs-card p-4 flex items-start gap-3">
                    <WifiOff className="w-5 h-5 text-[var(--accent-info)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-[var(--fg-primary)]">WFP Фаервол</div>
                      <div className="text-[11px] text-[var(--fg-secondary)] mt-0.5">
                        Мгновенная блокировка сети и Live-монитор TCP
                      </div>
                    </div>
                  </div>
                  <div className="cs-card p-4 flex items-start gap-3">
                    <Lock className="w-5 h-5 text-[#f59e0b] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-[var(--fg-primary)]">Карантин и VSS Guard</div>
                      <div className="text-[11px] text-[var(--fg-secondary)] mt-0.5">
                        Изоляция AES/XOR + защита теневых копий
                      </div>
                    </div>
                  </div>
                  <div className="cs-card p-4 flex items-start gap-3">
                    <Search className="w-5 h-5 text-[var(--accent)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-[var(--fg-primary)]">Сканер YARA-X</div>
                      <div className="text-[11px] text-[var(--fg-secondary)] mt-0.5">
                        Быстрый движок VirusTotal + Crypto-Clipper Guard
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              <div className="flex justify-end pt-2">
                <button
                  type="button"
                  onClick={() => setStep('options')}
                  className="cs-btn px-5 py-2.5 rounded-xl bg-[var(--accent)] text-[#0a0f0d] text-xs font-bold flex items-center gap-2 cursor-pointer"
                >
                  Далее: Параметры
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </>
          )}

          {step === 'options' && (
            <>
              <div className="space-y-4">
                <div>
                  <h1 className="text-xl font-bold text-[var(--fg-primary)]">Путь и компоненты</h1>
                  <p className="text-xs text-[var(--fg-secondary)] mt-0.5">
                    Выберите каталог установки и системную интеграцию
                  </p>
                </div>

                <div className="cs-card p-4 space-y-2">
                  <label className="text-xs text-[var(--fg-secondary)] flex items-center gap-1.5">
                    <Folder className="w-3.5 h-3.5 text-[var(--accent)]" />
                    Папка установки
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={installDir}
                      onChange={(e) => setInstallDir(e.target.value)}
                      className="flex-1 min-w-0 px-3 py-2 cs-well text-xs font-mono-num text-[var(--fg-primary)]"
                    />
                    <button
                      type="button"
                      onClick={handleBrowseDir}
                      className="cs-btn px-3.5 py-2 rounded-xl bg-[var(--bg-surface)] border border-[var(--border-medium)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 shrink-0 cursor-pointer hover:border-[var(--accent-border)]"
                    >
                      <FolderOpen className="w-3.5 h-3.5 text-[var(--accent)]" />
                      Обзор...
                    </button>
                  </div>
                </div>

                <div className="cs-card p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span>Ярлык на Рабочем столе</span>
                    <TactileSwitch checked={desktopShortcut} onChange={setDesktopShortcut} />
                  </div>
                  <div className="flex items-center justify-between">
                    <span>Ярлык в меню Пуск</span>
                    <TactileSwitch checked={startMenuShortcut} onChange={setStartMenuShortcut} />
                  </div>
                  <div className="flex items-center justify-between">
                    <span>Автозапуск при старте Windows</span>
                    <TactileSwitch checked={autoStart} onChange={setAutoStart} />
                  </div>
                  <div className="flex items-center justify-between">
                    <span>Вшитый WebView2 Runtime ({wv2Installed ? 'Обнаружен' : 'Установить оффлайн'})</span>
                    <TactileSwitch checked={installWebview2} onChange={setInstallWebview2} />
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between pt-2">
                <button
                  type="button"
                  onClick={() => setStep('welcome')}
                  className="cs-btn px-4 py-2.5 rounded-xl bg-[var(--bg-surface)] text-xs font-medium text-[var(--fg-secondary)] flex items-center gap-1.5 cursor-pointer"
                >
                  <ArrowLeft className="w-4 h-4" />
                  Назад
                </button>
                <button
                  type="button"
                  onClick={startInstall}
                  className="cs-btn px-5 py-2.5 rounded-xl bg-[var(--accent)] text-[#0a0f0d] text-xs font-bold flex items-center gap-2 cursor-pointer"
                >
                  <Download className="w-4 h-4" />
                  Установить сейчас
                </button>
              </div>
            </>
          )}

          {step === 'installing' && (
            <div className="flex-1 flex flex-col justify-center gap-4 min-h-0">
              <div className="cs-card p-5 space-y-3">
                <div className="flex justify-between text-xs">
                  <span className="text-[var(--fg-primary)] font-medium">{progress.message}</span>
                  <span className="font-mono-num min-w-[4ch] text-right text-[var(--accent)] font-bold">
                    {progress.percent}%
                  </span>
                </div>
                <div className="w-full h-3 rounded-full cs-well overflow-hidden p-0.5">
                  <div
                    className="h-full rounded-full bg-[var(--accent)] transition-all duration-300"
                    style={{ width: `${progress.percent}%` }}
                  />
                </div>
              </div>

              <div className="flex-1 cs-card p-4 flex flex-col gap-2 min-h-0">
                <div className="text-[11px] font-mono-num text-[var(--fg-muted)] flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" />
                  Журнал установки
                </div>
                <div className="flex-1 cs-well p-3 overflow-y-auto space-y-1 font-mono-num text-[11px] text-[var(--fg-secondary)]">
                  {logs.map((line, i) => (
                    <div key={i}>{line}</div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {step === 'done' && (
            <div className="flex-1 flex flex-col justify-center items-center cs-card p-8 space-y-5 text-center">
              <div className="relative w-16 h-16 flex items-center justify-center">
                <div className="absolute inset-0 rounded-full border-2 border-[var(--accent)] pulse-ring" />
                <div className="w-16 h-16 rounded-full cs-well flex items-center justify-center border border-[var(--accent)]/40">
                  <svg className="w-8 h-8 text-[var(--accent)]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                    <path className="check-draw" d="M5 13l4 4L19 7" />
                  </svg>
                </div>
              </div>
              <div>
                <h2 className="text-xl font-bold text-[var(--fg-primary)]">
                  {uninstallMode ? 'Удаление завершено' : 'HoneyShield установлен!'}
                </h2>
                <p className="text-xs text-[var(--fg-secondary)] mt-1 break-all">
                  {uninstallMode ? 'Приложение удалено с компьютера.' : `Установлено в ${installDir}`}
                </p>
              </div>
              {!uninstallMode && (
                <button
                  type="button"
                  onClick={() => invoke('launch_app', { installDir })}
                  className="cs-btn px-6 py-3 rounded-xl bg-[var(--accent)] text-[#0a0f0d] text-xs font-bold flex items-center gap-2 cursor-pointer"
                >
                  <Play className="w-4 h-4" />
                  Запустить HoneyShield
                </button>
              )}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
