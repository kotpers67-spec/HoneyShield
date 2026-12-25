import { TelemetrySettings } from '../TelemetrySettings';
import { useEffect, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Download,
  FolderX,
  Plus,
  RefreshCw,
  Shield,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { honeyshieldApi } from '../api/honeyshield';
import { StylePickerGrid } from '../components/StylePickerGrid';
import { TactileToggle } from '../components/TactileToggle';
import type {
  AnimDensity,
  NavMode,
  NavPos,
  ProtectionSettings,
  ProtectionSettingsPatch,
  ProtectionStatus,
  ThemeMode,
  ToastType,
  UiPreferences,
  UiStyle,
  UpdateInfo,
  WidgetId,
} from '../types';

interface Props {
  status: ProtectionStatus | null;
  settings: ProtectionSettings | null;
  allowlist: string[];
  prefs: UiPreferences;
  accentText: string;
  updateInfo: UpdateInfo | null;
  checkingUpdate: boolean;
  installingUpdate: boolean;
  onUpdatePrefs: (patch: Partial<UiPreferences>) => void;
  onMoveWidget: (id: WidgetId, dir: -1 | 1) => void;
  onToggleWidgetVisibility: (id: WidgetId) => void;
  onCheckUpdates: () => Promise<void>;
  onInstallUpdate: () => Promise<void>;
  onRefresh: () => Promise<void>;
  addToast: (message: string, type?: ToastType) => void;
}

const ACCENT_PRESETS = [
  { name: 'Изумруд', value: '#10b981' },
  { name: 'Индиго', value: '#4f46e5' },
  { name: 'Кобальт', value: '#3b82f6' },
  { name: 'Янтарь', value: '#f59e0b' },
  { name: 'Рубин', value: '#ef4444' },
  { name: 'Бирюза', value: '#06b6d4' },
  { name: 'Фиалка', value: '#8b5cf6' },
];

const WIDGET_LABELS: Record<WidgetId, string> = {
  status_cards: 'Телеметрия защиты',
  quick_actions: 'Быстрые действия',
  activity_log: 'Журнал перехватов',
};

export function SettingsTab({
  status,
  settings,
  allowlist,
  prefs,
  accentText,
  updateInfo,
  checkingUpdate,
  installingUpdate,
  onUpdatePrefs,
  onMoveWidget,
  onToggleWidgetVisibility,
  onCheckUpdates,
  onInstallUpdate,
  onRefresh,
  addToast,
}: Props) {
  const [newAllowlistPath, setNewAllowlistPath] = useState('');
  const [newExclusionPath, setNewExclusionPath] = useState('');
  const riskThreshold = settings?.process_risk_threshold ?? 50;
  const [thresholdInput, setThresholdInput] = useState<string>(String(riskThreshold));

  useEffect(() => {
    setThresholdInput(String(riskThreshold));
  }, [riskThreshold]);

  const commitThresholdInput = () => {
    const parsed = Number.parseInt(thresholdInput.trim(), 10);
    const clamped = Number.isNaN(parsed)
      ? riskThreshold
      : Math.max(10, Math.min(100, parsed));
    setThresholdInput(String(clamped));
    if (clamped !== riskThreshold) {
      patchSettings({ process_risk_threshold: clamped });
    }
  };

  const patchSettings = async (patch: ProtectionSettingsPatch, toastMsg?: string) => {
    try {
      await honeyshieldApi.updateSettings(patch);
      await onRefresh();
      if (toastMsg) addToast(toastMsg, 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleAutoUpdate = async (enable: boolean) => {
    try {
      await honeyshieldApi.setAutoUpdate(enable);
      await onRefresh();
      addToast(enable ? 'Автообновление включено' : 'Автообновление выключено', 'info');
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newAllowlistPath.trim();
    if (!trimmed) return;
    try {
      await honeyshieldApi.addAllowlistEntry(trimmed);
      setNewAllowlistPath('');
      await onRefresh();
      addToast('Путь добавлен в белый список', 'success');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleRemoveAllowlist = async (path: string) => {
    try {
      await honeyshieldApi.removeAllowlistEntry(path);
      await onRefresh();
      addToast('Удалено из белого списка', 'info');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleAddExclusion = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newExclusionPath.trim();
    if (!trimmed) return;
    try {
      await honeyshieldApi.addScanExclusion(trimmed);
      setNewExclusionPath('');
      await onRefresh();
      addToast('Путь добавлен в исключения сканера', 'success');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleRemoveExclusion = async (path: string) => {
    try {
      await honeyshieldApi.removeScanExclusion(path);
      await onRefresh();
      addToast('Путь удалён из исключений сканера', 'info');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const exclusions = settings?.scan_exclusions ?? [];

  return (
    <div className="space-y-6">
      <TelemetrySettings />
      <div>
        <h1 className="text-2xl font-bold text-[var(--fg-primary)]">Стили, Акценты и Защита</h1>
        <p className="text-sm text-[var(--fg-secondary)]">
          6 визуальных стилей интерфейса, настройка панели, политика реагирования и исключения
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Visual Style & Theme */}
        <section className="rounded-2xl tactile-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
            Визуальный стиль интерфейса
          </h2>
          <StylePickerGrid
            value={prefs.uiStyle}
            onChange={(uiStyle: UiStyle) => onUpdatePrefs({ uiStyle })}
          />

          <div className="space-y-2 pt-2">
            <span className="text-xs text-[var(--fg-muted)]">Тема оформления</span>
            <div className="flex flex-wrap gap-2">
              {(
                [
                  { id: 'dark', label: 'Обсидиан' },
                  { id: 'light', label: 'Снежная' },
                  { id: 'classic', label: 'Сланец' },
                  { id: 'oled', label: 'OLED' },
                  { id: 'system', label: 'Система' },
                ] as { id: ThemeMode; label: string }[]
              ).map((mode) => (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => onUpdatePrefs({ theme: mode.id })}
                  style={prefs.theme === mode.id ? { color: accentText } : undefined}
                  className={`keycap-btn px-3.5 py-2 rounded-xl text-xs font-medium cursor-pointer ${
                    prefs.theme === mode.id
                      ? 'bg-[var(--accent)] font-bold'
                      : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                  }`}
                >
                  {mode.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <span className="text-xs text-[var(--fg-muted)]">Цветовой акцент</span>
            <div className="flex flex-wrap items-center gap-2.5">
              {ACCENT_PRESETS.map((a) => (
                <button
                  key={a.value}
                  type="button"
                  title={a.name}
                  onClick={() => onUpdatePrefs({ accent: a.value })}
                  className="w-7 h-7 rounded-full border-2 cursor-pointer transition-transform hover:scale-110"
                  style={{
                    backgroundColor: a.value,
                    borderColor: prefs.accent === a.value ? 'var(--fg-primary)' : 'transparent',
                  }}
                />
              ))}
              <input
                type="color"
                aria-label="Свой цвет акцента"
                value={prefs.accent}
                onChange={(e) => onUpdatePrefs({ accent: e.target.value })}
                className="w-8 h-7 rounded cursor-pointer bg-transparent border-0"
              />
            </div>
          </div>

          {prefs.uiStyle === 'liquid_glass' && (
            <div className="space-y-1.5 pt-1">
              <div className="flex justify-between text-xs">
                <span className="text-[var(--fg-secondary)]">Интенсивность размытия</span>
                <span className="font-mono-num min-w-[4ch] text-right">{prefs.blurPx}px</span>
              </div>
              <input
                type="range"
                min={0}
                max={28}
                value={prefs.blurPx}
                onChange={(e) => onUpdatePrefs({ blurPx: Number(e.target.value) })}
                className="w-full accent-[var(--accent)]"
              />
            </div>
          )}
        </section>

        {/* Layout & Widgets */}
        <section className="rounded-2xl tactile-card p-5 space-y-4">
          <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
            Расположение меню и Виджеты
          </h2>

          <div className="space-y-2">
            <span className="text-xs text-[var(--fg-muted)]">Сторона панели навигации</span>
            <div className="flex flex-wrap gap-2">
              {(['left', 'right', 'top', 'bottom'] as NavPos[]).map((pos) => (
                <button
                  key={pos}
                  type="button"
                  onClick={() => onUpdatePrefs({ navPos: pos })}
                  style={prefs.navPos === pos ? { color: accentText } : undefined}
                  className={`keycap-btn px-3 py-1.5 rounded-xl text-xs cursor-pointer ${
                    prefs.navPos === pos
                      ? 'bg-[var(--accent)] font-bold'
                      : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                  }`}
                >
                  {pos === 'left'
                    ? 'Слева'
                    : pos === 'right'
                    ? 'Справа'
                    : pos === 'top'
                    ? 'Сверху'
                    : 'Снизу'}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <span className="text-xs text-[var(--fg-muted)]">Стиль панели (Макет)</span>
            <div className="flex flex-wrap gap-2">
              {(['docked', 'bento', 'floating'] as NavMode[]).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => onUpdatePrefs({ navMode: m })}
                  style={prefs.navMode === m ? { color: accentText } : undefined}
                  className={`keycap-btn px-3 py-1.5 rounded-xl text-xs cursor-pointer ${
                    prefs.navMode === m
                      ? 'bg-[var(--accent)] font-bold'
                      : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                  }`}
                >
                  {m === 'docked'
                    ? 'Боковая панель (224px)'
                    : m === 'bento'
                    ? 'Компактная (64px)'
                    : 'Плавающая'}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <span className="text-xs text-[var(--fg-muted)]">Плотность анимаций</span>
            <div className="flex flex-wrap gap-2">
              {(['off', 'minimal', 'full'] as AnimDensity[]).map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => onUpdatePrefs({ animDensity: d })}
                  style={prefs.animDensity === d ? { color: accentText } : undefined}
                  className={`keycap-btn px-3 py-1.5 rounded-xl text-xs cursor-pointer ${
                    prefs.animDensity === d
                      ? 'bg-[var(--accent)] font-bold'
                      : 'bg-[var(--bg-raised)] text-[var(--fg-secondary)]'
                  }`}
                >
                  {d === 'off' ? 'Выкл' : d === 'minimal' ? 'Минимум' : 'Полные'}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2 pt-1">
            <span className="text-xs text-[var(--fg-muted)]">Порядок и видимость виджетов</span>
            <div className="space-y-2">
              {prefs.widgetOrder.map((wId, idx) => (
                <div
                  key={wId}
                  className="flex items-center justify-between gap-2 p-2.5 rounded-xl tactile-well"
                >
                  <span className="text-xs text-[var(--fg-primary)]">
                    {WIDGET_LABELS[wId]}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={idx === 0}
                      onClick={() => onMoveWidget(wId, -1)}
                      className="p-1.5 rounded-lg bg-[var(--bg-raised)] disabled:opacity-30 cursor-pointer"
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      disabled={idx === prefs.widgetOrder.length - 1}
                      onClick={() => onMoveWidget(wId, 1)}
                      className="p-1.5 rounded-lg bg-[var(--bg-raised)] disabled:opacity-30 cursor-pointer"
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                    <TactileToggle
                      checked={!prefs.hiddenWidgets.includes(wId)}
                      onChange={() => onToggleWidgetVisibility(wId)}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Updates */}
          <div className="pt-2.5 border-t border-[var(--hairline)] space-y-2.5">
            <div className="flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-xs font-medium text-[var(--fg-secondary)]">
                  Автообновление приложения
                </div>
                <div className="text-[11px] text-[var(--fg-muted)] font-mono-num">
                  Текущая версия: v{updateInfo?.current_version ?? '2.5.1'}
                </div>
              </div>
              <TactileToggle
                checked={status?.auto_update !== false}
                onChange={handleToggleAutoUpdate}
                label="Переключить автообновление"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={checkingUpdate}
                onClick={onCheckUpdates}
                className="keycap-btn px-3 py-1.5 rounded-xl text-xs font-medium bg-[var(--bg-recessed)] border border-[var(--hairline)] text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${checkingUpdate ? 'animate-spin' : ''}`} />
                <span>{checkingUpdate ? 'Проверка...' : 'Проверить обновления'}</span>
              </button>

              {updateInfo?.update_available && updateInfo.installer_url && (
                <button
                  type="button"
                  disabled={installingUpdate}
                  onClick={onInstallUpdate}
                  className="keycap-btn px-3 py-1.5 rounded-xl text-xs font-semibold bg-[var(--accent)] text-white flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>
                    {installingUpdate
                      ? 'Загрузка...'
                      : `Обновить до v${updateInfo.latest_version}`}
                  </span>
                </button>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* Backend-persisted Protection Policy */}
      <section className="rounded-2xl tactile-card p-5 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-[var(--fg-primary)] flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[var(--accent)]" />
              Политика защиты и Автореагирования (config.json)
            </h2>
            <p className="text-xs text-[var(--fg-muted)]">
              Параметры сохраняются в конфигурации HoneyShield и применяются ко всем модулям перехвата
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Автозапуск ETW-монитора при старте (Админ)
              </span>
              <TactileToggle
                checked={settings?.etw_enabled_on_start ?? true}
                onChange={(v) => patchSettings({ etw_enabled_on_start: v })}
                label="Автозапуск ETW при старте"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Обязательное автореагирование на срабатывание приманок
              </span>
              <TactileToggle
                checked={settings?.auto_response_enabled ?? true}
                onChange={(v) => patchSettings({ auto_response_enabled: v })}
                label="Автореагирование на приманки"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Автоматический карантин угроз (.hsquar)
              </span>
              <TactileToggle
                checked={settings?.auto_quarantine ?? true}
                onChange={(v) => patchSettings({ auto_quarantine: v })}
                label="Автоматический карантин"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Автоблокировка сети через WFP при тревоге
              </span>
              <TactileToggle
                checked={settings?.wfp_auto_block ?? true}
                onChange={(v) => patchSettings({ wfp_auto_block: v })}
                label="WFP автоблокировка"
              />
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Crypto-Clipper Guard (защита буфера обмена)
              </span>
              <TactileToggle
                checked={settings?.clipper_guard_enabled ?? true}
                onChange={(v) => patchSettings({ clipper_guard_enabled: v })}
                label="Crypto-Clipper Guard"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                VSS Guard (защита теневых копий Windows)
              </span>
              <TactileToggle
                checked={settings?.vss_guard_enabled ?? true}
                onChange={(v) => patchSettings({ vss_guard_enabled: v })}
                label="VSS Guard"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Фоновый монитор процессов (оценка риска)
              </span>
              <TactileToggle
                checked={settings?.process_monitor_enabled ?? true}
                onChange={(v) => patchSettings({ process_monitor_enabled: v })}
                label="Фоновый монитор процессов"
              />
            </div>

            <div className="flex items-center justify-between gap-3 p-3 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Доверять подписанным системным файлам (кроме LOLBins)
              </span>
              <TactileToggle
                checked={settings?.trust_signed_microsoft ?? true}
                onChange={(v) => patchSettings({ trust_signed_microsoft: v })}
                label="Доверять подписанным системным файлам"
              />
            </div>
          </div>
        </div>

        {/* Process Risk Threshold */}
        <div className="p-3.5 rounded-xl tactile-well space-y-2">
          <div className="flex items-center justify-between gap-3 text-xs">
            <span className="text-[var(--fg-secondary)] font-medium">
              Порог риска монитора процессов и автозагрузки (10–100)
            </span>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={10}
                max={100}
                value={thresholdInput}
                onChange={(e) => setThresholdInput(e.target.value)}
                onBlur={commitThresholdInput}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    commitThresholdInput();
                  }
                }}
                className="w-16 px-2 py-1 rounded-lg bg-[var(--bg-raised)] border border-[var(--hairline)] text-xs font-mono-num text-center text-[var(--fg-primary)]"
              />
            </div>
          </div>
          <input
            type="range"
            min={10}
            max={100}
            step={5}
            value={riskThreshold}
            onChange={(e) => {
              const val = Number(e.target.value);
              setThresholdInput(String(val));
              patchSettings({ process_risk_threshold: val });
            }}
            className="w-full accent-[var(--accent)]"
          />
        </div>
      </section>

      {/* Scanner Exclusions & Allowlist */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-2xl tactile-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--fg-primary)] flex items-center gap-2">
                <FolderX className="w-4 h-4 text-[var(--accent-warm)]" />
                Исключения сканера YARA-X
              </h2>
              <p className="text-xs text-[var(--fg-muted)]">
                Папки и файлы, пропускаемые при проверке YARA-X и эвристике
              </p>
            </div>
            <span className="text-xs font-mono-num px-2.5 py-1 rounded-full tactile-well text-[var(--fg-secondary)]">
              {exclusions.length}
            </span>
          </div>

          <form onSubmit={handleAddExclusion} className="flex flex-wrap gap-2.5">
            <input
              type="text"
              value={newExclusionPath}
              onChange={(e) => setNewExclusionPath(e.target.value)}
              placeholder="Например: C:\Builds\ или G:\Projects\Safe\"
              className="flex-1 min-w-[200px] px-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
            />
            <button
              type="submit"
              style={{ color: accentText }}
              className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              Добавить
            </button>
          </form>

          {exclusions.length === 0 ? (
            <div className="rounded-xl tactile-well p-4 text-xs text-[var(--fg-muted)] text-center">
              Исключения сканера не заданы.
            </div>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {exclusions.map((entry) => (
                <div
                  key={entry}
                  className="rounded-xl tactile-well px-3.5 py-2.5 flex items-center justify-between gap-3"
                >
                  <span className="text-xs font-mono-num text-[var(--fg-primary)] truncate">
                    {entry}
                  </span>
                  <button
                    type="button"
                    aria-label={`Удалить исключение ${entry}`}
                    onClick={() => handleRemoveExclusion(entry)}
                    className="p-1.5 rounded-lg bg-[var(--bg-raised)] text-[var(--fg-muted)] hover:text-[var(--accent-danger)] cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-2xl tactile-card p-5 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--fg-primary)] flex items-center gap-2">
                <Shield className="w-4 h-4 text-[var(--accent)]" />
                Белый список процессов (Allowlist)
              </h2>
              <p className="text-xs text-[var(--fg-muted)]">
                Процессы и пути, которым разрешён доступ без срабатывания ловушек
              </p>
            </div>
            <span className="text-xs font-mono-num px-2.5 py-1 rounded-full tactile-well text-[var(--fg-secondary)]">
              {allowlist.length}
            </span>
          </div>

          <form onSubmit={handleAddAllowlist} className="flex flex-wrap gap-2.5">
            <input
              type="text"
              value={newAllowlistPath}
              onChange={(e) => setNewAllowlistPath(e.target.value)}
              placeholder="Путь к .exe, например C:\Program Files\MyApp\app.exe"
              className="flex-1 min-w-[200px] px-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
            />
            <button
              type="submit"
              style={{ color: accentText }}
              className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              Добавить
            </button>
          </form>

          {allowlist.length === 0 ? (
            <div className="rounded-xl tactile-well p-4 text-xs text-[var(--fg-muted)] text-center">
              Белый список пуст.
            </div>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {allowlist.map((entry) => (
                <div
                  key={entry}
                  className="rounded-xl tactile-well px-3.5 py-2.5 flex items-center justify-between gap-3"
                >
                  <span className="text-xs font-mono-num text-[var(--fg-primary)] truncate">
                    {entry}
                  </span>
                  <button
                    type="button"
                    aria-label={`Удалить ${entry}`}
                    onClick={() => handleRemoveAllowlist(entry)}
                    className="p-1.5 rounded-lg bg-[var(--bg-raised)] text-[var(--fg-muted)] hover:text-[var(--accent-danger)] cursor-pointer shrink-0"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
