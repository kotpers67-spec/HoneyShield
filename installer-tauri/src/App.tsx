import { useEffect, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { getCurrentWindow } from '@tauri-apps/api/window';
import {
  ShieldCheck,
  Minus,
  X,
  Folder,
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
      className="relative inline-flex items-center w-11 h-6 rounded-full tactile-well p-0.5 cursor-pointer shrink-0"
    >
      <span
        className="w-5 h-5 rounded-full flex items-center justify-center transition-transform duration-200"
        style={{
          transform: checked ? 'translateX(20px)' : 'translateX(0px)',
          background: 'var(--bg-raised)',
          border: '1px solid var(--hairline)',
          boxShadow: '2px 2px 5px var(--shadow-dark), inset 0 1px 0 var(--rim-top)',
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
    log_line: '[init] HoneyShield Setup v1.0.0',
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

  const stepIndex = step === 'welcome' ? 1 : step === 'options' ? 2 : step === 'installing' ? 3 : 4;

  return (
    <div className="relative flex flex-col h-screen w-screen overflow-hidden bg-[var(--bg-base)]">
      <div className="ambient-bg" />

      {/* Custom Frameless Titlebar */}
      <header
        onPointerDown={handleDrag}
        className="relative z-10 h-11 px-3 flex items-center justify-between select-none border-b border-[var(--hairline)]"
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-7 h-7 rounded-lg tactile-well flex items-center justify-center">
            <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />
          </div>
          <span className="text-sm font-semibold text-[var(--fg-primary)]">
            {uninstallMode ? 'Удаление HoneyShield' : 'HoneyShield Setup v1.0.0'}
          </span>
          <span className="text-[11px] font-mono-num px-2 py-0.5 rounded-full tactile-well text-[var(--accent)]">
            Шаг {stepIndex} из 4
          </span>
        </div>

        <div className="flex items-center gap-1.5" data-no-drag>
          <button
            type="button"
            aria-label="Сменить тему"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-raised)] cursor-pointer"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
          <button
            type="button"
            aria-label="Свернуть"
            onClick={() => appWindow.minimize().catch(() => {})}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-[var(--fg-secondary)] hover:bg-[var(--bg-raised)] cursor-pointer"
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

      <main className="relative z-10 flex-1 p-5 flex flex-col justify-between gap-4 min-h-0">
        {error && (
          <div className="p-3 rounded-xl tactile-card border border-[var(--accent-danger)]/50 text-xs text-[var(--accent-danger)]">
            {error}
          </div>
        )}

        {uninstallMode && step === 'welcome' && (
          <>
            <div className="tactile-card rounded-2xl p-6 space-y-3">
              <h1 className="text-xl font-bold text-[var(--fg-primary)]">Удалить HoneyShield?</h1>
              <p className="text-xs text-[var(--fg-secondary)]">
                Будут удалены исполняемый файл, ярлыки, автозапуск и запись в системе Windows.
              </p>
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={startUninstall}
                className="keycap-btn px-5 py-2.5 rounded-xl bg-[var(--accent-danger)] text-white text-xs font-bold flex items-center gap-2 cursor-pointer"
              >
                <Trash2 className="w-4 h-4" />
                Удалить полностью
              </button>
            </div>
          </>
        )}

        {!uninstallMode && step === 'welcome' && (
          <>
            <div className="tactile-card rounded-2xl p-5 space-y-4">
              <div>
                <h1 className="text-xl font-bold text-[var(--fg-primary)]">
                  Антивирус-ловушка HoneyShield
                </h1>
                <p className="text-xs text-[var(--fg-secondary)] mt-1">
                  Лёгкая защита Windows на Rust + WebView2: ловит стиллеры за миллисекунды, отрезает им интернет и изолирует в карантин.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="p-3 rounded-xl tactile-well flex items-start gap-2.5">
                  <Bug className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-[var(--fg-primary)]">Приманки ETW</div>
                    <div className="text-[11px] text-[var(--fg-muted)]">Мгновенный перехват PID</div>
                  </div>
                </div>
                <div className="p-3 rounded-xl tactile-well flex items-start gap-2.5">
                  <WifiOff className="w-4 h-4 text-[var(--accent-info)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-[var(--fg-primary)]">WFP Фаервол</div>
                    <div className="text-[11px] text-[var(--fg-muted)]">Блок сети на уровне ядра</div>
                  </div>
                </div>
                <div className="p-3 rounded-xl tactile-well flex items-start gap-2.5">
                  <Lock className="w-4 h-4 text-[#f59e0b] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-[var(--fg-primary)]">Карантин AES/XOR</div>
                    <div className="text-[11px] text-[var(--fg-muted)]">Заморозка и изоляция</div>
                  </div>
                </div>
                <div className="p-3 rounded-xl tactile-well flex items-start gap-2.5">
                  <Search className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-[var(--fg-primary)]">Сканер YARA-X</div>
                    <div className="text-[11px] text-[var(--fg-muted)]">Движок VirusTotal на Rust</div>
                  </div>
                </div>
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setStep('options')}
                className="keycap-btn px-5 py-2.5 rounded-xl bg-[var(--accent)] text-[#0a0f0d] text-xs font-bold flex items-center gap-2 cursor-pointer"
              >
                Настроить установку
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </>
        )}

        {step === 'options' && (
          <>
            <div className="tactile-card rounded-2xl p-5 space-y-3">
              <div className="space-y-1.5">
                <label className="text-xs text-[var(--fg-muted)] flex items-center gap-1.5">
                  <Folder className="w-3.5 h-3.5 text-[var(--accent)]" />
                  Папка установки
                </label>
                <input
                  type="text"
                  value={installDir}
                  onChange={(e) => setInstallDir(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl tactile-well text-xs font-mono-num text-[var(--fg-primary)]"
                />
              </div>

              <div className="grid grid-cols-1 gap-2 text-xs">
                <div className="flex items-center justify-between p-2.5 rounded-xl tactile-well">
                  <span>Ярлык на Рабочем столе</span>
                  <TactileSwitch checked={desktopShortcut} onChange={setDesktopShortcut} />
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-xl tactile-well">
                  <span>Ярлык в меню Пуск</span>
                  <TactileSwitch checked={startMenuShortcut} onChange={setStartMenuShortcut} />
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-xl tactile-well">
                  <span>Запускать вместе с Windows</span>
                  <TactileSwitch checked={autoStart} onChange={setAutoStart} />
                </div>
                <div className="flex items-center justify-between p-2.5 rounded-xl tactile-well">
                  <span>
                    Вшитый WebView2 ({wv2Installed ? 'Установлен' : 'Установить оффлайн'})
                  </span>
                  <TactileSwitch checked={installWebview2} onChange={setInstallWebview2} />
                </div>
              </div>
            </div>

            <div className="flex items-center justify-between">
              <button
                type="button"
                onClick={() => setStep('welcome')}
                className="keycap-btn px-4 py-2.5 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-secondary)] flex items-center gap-1.5 cursor-pointer"
              >
                <ArrowLeft className="w-4 h-4" />
                Назад
              </button>
              <button
                type="button"
                onClick={startInstall}
                className="keycap-btn px-5 py-2.5 rounded-xl bg-[var(--accent)] text-[#0a0f0d] text-xs font-bold flex items-center gap-2 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                Установить сейчас
              </button>
            </div>
          </>
        )}

        {step === 'installing' && (
          <div className="flex-1 flex flex-col justify-center tactile-card rounded-2xl p-6 space-y-4 min-h-0">
            <div className="space-y-2">
              <div className="flex justify-between text-xs">
                <span className="text-[var(--fg-primary)] font-medium">{progress.message}</span>
                <span className="font-mono-num min-w-[4ch] text-right text-[var(--accent)]">
                  {progress.percent}%
                </span>
              </div>
              <div className="w-full h-3 rounded-full tactile-well overflow-hidden p-0.5">
                <div
                  className="h-full rounded-full bg-[var(--accent)] transition-all duration-300"
                  style={{ width: `${progress.percent}%` }}
                />
              </div>
            </div>

            <div className="flex-1 rounded-xl tactile-well p-3 overflow-y-auto space-y-1 font-mono-num text-[11px] text-[var(--fg-secondary)]">
              {logs.map((line, i) => (
                <div key={i}>{line}</div>
              ))}
            </div>
          </div>
        )}

        {step === 'done' && (
          <div className="flex-1 flex flex-col justify-center items-center tactile-card rounded-2xl p-6 space-y-5 text-center">
            <div className="relative w-16 h-16 flex items-center justify-center">
              <div className="absolute inset-0 rounded-full border-2 border-[var(--accent)] pulse-ring" />
              <div className="w-16 h-16 rounded-full tactile-well flex items-center justify-center border border-[var(--accent)]/40">
                <svg className="w-8 h-8 text-[var(--accent)]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <path className="check-draw" d="M5 13l4 4L19 7" />
                </svg>
              </div>
            </div>
            <div>
              <h2 className="text-lg font-bold text-[var(--fg-primary)]">
                {uninstallMode ? 'Удаление завершено' : 'Установка завершена!'}
              </h2>
              <p className="text-xs text-[var(--fg-secondary)] mt-1">
                {uninstallMode ? 'HoneyShield удалён с устройства.' : `Готово к работе: ${installDir}`}
              </p>
            </div>
            {!uninstallMode && (
              <button
                type="button"
                onClick={() => invoke('launch_app', { installDir })}
                className="keycap-btn px-6 py-3 rounded-xl bg-[var(--accent)] text-[#0a0f0d] text-xs font-bold flex items-center gap-2 cursor-pointer"
              >
                <Play className="w-4 h-4" />
                Запустить HoneyShield
              </button>
            )}
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
