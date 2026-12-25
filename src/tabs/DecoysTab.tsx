import { useMemo, useState } from 'react';
import {
  Bug,
  CheckCircle2,
  FileWarning,
  KeyRound,
  Layers,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { honeyshieldApi } from '../api/honeyshield';
import { TactileToggle } from '../components/TactileToggle';
import type {
  DecoyCategory,
  DecoyEntry,
  DecoyKind,
  DecoyStatus,
  ThreatAlertEvent,
  ToastType,
} from '../types';

interface Props {
  decoys: DecoyEntry[];
  accentText: string;
  onRefresh: () => Promise<void>;
  onAlert: (alert: ThreatAlertEvent) => void;
  addToast: (message: string, type?: ToastType) => void;
}

type CategoryFilter = 'All' | DecoyCategory;

const CATEGORY_OPTIONS: { id: CategoryFilter; label: string }[] = [
  { id: 'All', label: 'Все' },
  { id: 'Browser', label: 'Браузеры' },
  { id: 'CryptoWallet', label: 'Криптокошельки' },
  { id: 'DevSecrets', label: 'Секреты/Dev' },
  { id: 'RemoteAccess', label: 'Удалённый доступ' },
  { id: 'PasswordManager', label: 'Менеджеры паролей' },
  { id: 'CanaryDocs', label: 'Канареечные файлы' },
  { id: 'CredentialManager', label: 'Диспетчер учётных данных' },
  { id: 'SystemTrap', label: 'Системные ловушки' },
  { id: 'Custom', label: 'Пользовательские' },
];

function categoryLabel(cat: DecoyCategory): string {
  return CATEGORY_OPTIONS.find((c) => c.id === cat)?.label ?? cat;
}

function kindLabel(kind: DecoyKind): string {
  switch (kind) {
    case 'File':
      return 'Файл';
    case 'CredentialManager':
      return 'Учётные данные';
    case 'RegistryTrap':
      return 'Реестр';
    case 'NamedPipe':
      return 'Именованный канал';
  }
}

function statusStyle(status: DecoyStatus): { label: string; color: string; bg: string } {
  switch (status) {
    case 'Triggered':
      return {
        label: 'Сработала',
        color: 'var(--accent-danger)',
        bg: 'rgba(239, 68, 68, 0.14)',
      };
    case 'Missing':
      return {
        label: 'Отсутствует',
        color: 'var(--accent-warm)',
        bg: 'rgba(245, 158, 11, 0.14)',
      };
    default:
      return {
        label: 'Активна',
        color: '#10b981',
        bg: 'rgba(16, 185, 129, 0.14)',
      };
  }
}

export function DecoysTab({ decoys, accentText, onRefresh, onAlert, addToast }: Props) {
  const [category, setCategory] = useState<CategoryFilter>('All');
  const [search, setSearch] = useState('');
  const [customPath, setCustomPath] = useState('');
  const [customName, setCustomName] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const countsByCategory = useMemo(() => {
    const map: Record<string, number> = { All: decoys.length };
    for (const d of decoys) {
      map[d.category] = (map[d.category] ?? 0) + 1;
    }
    return map;
  }, [decoys]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return decoys.filter((d) => {
      if (category !== 'All' && d.category !== category) return false;
      if (!q) return true;
      return (
        d.name.toLowerCase().includes(q) ||
        d.path.toLowerCase().includes(q) ||
        d.description.toLowerCase().includes(q)
      );
    });
  }, [decoys, category, search]);

  const selectedCatItems = useMemo(
    () => (category === 'All' ? [] : decoys.filter((d) => d.category === category)),
    [decoys, category],
  );
  const selectedCatEnabled =
    selectedCatItems.length > 0 && selectedCatItems.every((d) => d.enabled);

  const handleVerify = async () => {
    setBusyAction('verify');
    try {
      const updated = await honeyshieldApi.verifyDecoys();
      const missing = updated.filter((d) => d.status === 'Missing').length;
      await onRefresh();
      addToast(
        missing > 0
          ? `Проверка завершена: отсутствует ${missing} приманок`
          : `Целостность подтверждена (${updated.length} приманок)`,
        missing > 0 ? 'warning' : 'success',
      );
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRedeploy = async () => {
    setBusyAction('redeploy');
    try {
      await honeyshieldApi.redeployDecoys();
      await onRefresh();
      addToast('Базовые приманки пересозданы и синхронизированы', 'success');
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSimulate = async (decoyId?: string) => {
    setBusyAction(decoyId ?? 'simulate');
    try {
      const alert = await honeyshieldApi.simulateDecoyTrigger(decoyId ?? null);
      onAlert(alert);
      await onRefresh();
      addToast(`Симуляция выполнена за ${alert.reaction_ms} мс`, 'warning');
    } catch (e) {
      addToast(String(e), 'error');
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleDecoy = async (id: string, enabled: boolean) => {
    try {
      await honeyshieldApi.setDecoyEnabled(id, enabled);
      await onRefresh();
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleToggleCategory = async (cat: DecoyCategory, enabled: boolean) => {
    try {
      await honeyshieldApi.setDecoyCategoryEnabled(cat, enabled);
      await onRefresh();
      addToast(
        `${categoryLabel(cat)}: ${enabled ? 'включены' : 'отключены'}`,
        'info',
      );
    } catch (e) {
      addToast(String(e), 'error');
    }
  };

  const handleAddDecoy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customPath.trim()) return;
    try {
      await honeyshieldApi.addCustomDecoy(customPath.trim(), customName.trim() || null);
      setCustomPath('');
      setCustomName('');
      await onRefresh();
      addToast('Пользовательская приманка создана', 'success');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const handleRemoveDecoy = async (id: string) => {
    try {
      await honeyshieldApi.removeDecoy(id);
      await onRefresh();
      addToast('Приманка удалена', 'info');
    } catch (err) {
      addToast(String(err), 'error');
    }
  };

  const activeCount = decoys.filter((d) => d.enabled && d.status === 'Active').length;
  const triggeredCount = decoys.filter((d) => d.status === 'Triggered').length;
  const missingCount = decoys.filter((d) => d.status === 'Missing').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-bold text-[var(--fg-primary)] truncate">
            Приманки для стиллеров
          </h1>
          <p className="text-sm text-[var(--fg-secondary)]">
            Файловые и системные ловушки: любое обращение неизвестного процесса вызывает мгновенный перехват
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={handleVerify}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
          >
            <ShieldCheck className="w-3.5 h-3.5 text-[#10b981]" />
            <span>Проверить целостность</span>
          </button>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={handleRedeploy}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--bg-raised)] text-xs font-medium text-[var(--fg-primary)] flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-[var(--accent)] ${
                busyAction === 'redeploy' ? 'animate-spin' : ''
              }`}
            />
            <span>Пересоздать</span>
          </button>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => handleSimulate()}
            style={{ color: accentText }}
            className="keycap-btn px-3.5 py-2 rounded-xl bg-[var(--accent)] text-xs font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-60"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Симулировать срабатывание</span>
          </button>
        </div>
      </div>

      {/* Summary Bar */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="rounded-2xl tactile-card p-3.5 flex items-center gap-3 min-w-0">
          <Layers className="w-4 h-4 text-[var(--accent)] shrink-0" />
          <div className="min-w-0">
            <div className="text-[11px] text-[var(--fg-muted)] truncate">Всего ловушек</div>
            <div className="text-lg font-bold font-mono-num text-[var(--fg-primary)]">
              {decoys.length}
            </div>
          </div>
        </div>
        <div className="rounded-2xl tactile-card p-3.5 flex items-center gap-3 min-w-0">
          <CheckCircle2 className="w-4 h-4 text-[#10b981] shrink-0" />
          <div className="min-w-0">
            <div className="text-[11px] text-[var(--fg-muted)] truncate">Активны</div>
            <div className="text-lg font-bold font-mono-num text-[#10b981]">{activeCount}</div>
          </div>
        </div>
        <div className="rounded-2xl tactile-card p-3.5 flex items-center gap-3 min-w-0">
          <Bug className="w-4 h-4 text-[var(--accent-danger)] shrink-0" />
          <div className="min-w-0">
            <div className="text-[11px] text-[var(--fg-muted)] truncate">Сработали</div>
            <div className="text-lg font-bold font-mono-num text-[var(--accent-danger)]">
              {triggeredCount}
            </div>
          </div>
        </div>
        <div className="rounded-2xl tactile-card p-3.5 flex items-center gap-3 min-w-0">
          <FileWarning className="w-4 h-4 text-[var(--accent-warm)] shrink-0" />
          <div className="min-w-0">
            <div className="text-[11px] text-[var(--fg-muted)] truncate">Отсутствуют</div>
            <div className="text-lg font-bold font-mono-num text-[var(--accent-warm)]">
              {missingCount}
            </div>
          </div>
        </div>
      </div>

      {/* Category Pills & Search */}
      <div className="rounded-2xl tactile-card p-4 space-y-3">
        <div className="flex flex-wrap gap-1.5">
          {CATEGORY_OPTIONS.map((opt) => {
            const count = countsByCategory[opt.id] ?? 0;
            const active = category === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setCategory(opt.id)}
                style={active ? { color: accentText } : undefined}
                className={`px-3 py-1.5 rounded-xl text-xs font-medium flex items-center gap-1.5 cursor-pointer transition-colors ${
                  active
                    ? 'bg-[var(--accent)] font-semibold'
                    : 'tactile-well text-[var(--fg-secondary)] hover:text-[var(--fg-primary)]'
                }`}
              >
                <span>{opt.label}</span>
                <span className="font-mono-num text-[10px] opacity-80">{count}</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-3.5 h-3.5 text-[var(--fg-muted)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск по названию, пути или описанию приманки..."
              className="w-full pl-9 pr-3.5 py-2 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
            />
          </div>

          {category !== 'All' && selectedCatItems.length > 0 && (
            <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-xl tactile-well">
              <span className="text-xs text-[var(--fg-secondary)]">
                Категория «{categoryLabel(category)}»
              </span>
              <TactileToggle
                checked={selectedCatEnabled}
                onChange={(next) => handleToggleCategory(category, next)}
                label={`Переключить категорию ${categoryLabel(category)}`}
              />
            </div>
          )}
        </div>
      </div>

      {/* Custom Decoy Form */}
      <form onSubmit={handleAddDecoy} className="rounded-2xl tactile-card p-5 space-y-3">
        <h2 className="text-sm font-semibold text-[var(--fg-primary)]">
          Добавить пользовательскую приманку
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            value={customPath}
            onChange={(e) => setCustomPath(e.target.value)}
            placeholder="Путь, например C:\Users\User\Desktop\passwords.txt"
            className="md:col-span-2 px-3.5 py-2.5 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
          />
          <input
            type="text"
            value={customName}
            onChange={(e) => setCustomName(e.target.value)}
            placeholder="Название (необязательно)"
            className="px-3.5 py-2.5 rounded-xl tactile-well text-xs text-[var(--fg-primary)] placeholder:text-[var(--fg-muted)]"
          />
        </div>
        <button
          type="submit"
          style={{ color: accentText }}
          className="keycap-btn px-4 py-2 rounded-xl bg-[var(--accent)] text-xs font-bold inline-flex items-center gap-2 cursor-pointer"
        >
          <Plus className="w-4 h-4" />
          Создать приманку
        </button>
      </form>

      {/* Decoy List */}
      <div className="grid grid-cols-1 gap-3">
        {filtered.length === 0 ? (
          <div className="rounded-2xl tactile-card p-6 text-center text-xs text-[var(--fg-muted)]">
            Нет приманок по выбранному фильтру.
          </div>
        ) : (
          filtered.map((d) => {
            const st = statusStyle(d.status);
            return (
              <div
                key={d.id}
                className="rounded-2xl tactile-card p-4 flex flex-wrap items-center justify-between gap-4"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex items-center gap-2 flex-wrap">
                    {d.kind === 'CredentialManager' ? (
                      <KeyRound className="w-4 h-4 text-[var(--accent-warm)] shrink-0" />
                    ) : d.kind === 'NamedPipe' || d.kind === 'RegistryTrap' ? (
                      <Terminal className="w-4 h-4 text-[var(--accent-info)] shrink-0" />
                    ) : (
                      <Bug className="w-4 h-4 text-[var(--accent)] shrink-0" />
                    )}
                    <span className="text-sm font-semibold text-[var(--fg-primary)] truncate">
                      {d.name}
                    </span>
                    <span className="text-[11px] px-2 py-0.5 rounded-md tactile-well text-[var(--accent)]">
                      {categoryLabel(d.category)}
                    </span>
                    <span className="text-[10px] font-mono-num px-2 py-0.5 rounded-md bg-[var(--bg-recessed)] border border-[var(--hairline)] text-[var(--fg-secondary)]">
                      {kindLabel(d.kind)}
                    </span>
                    <span
                      className="text-[11px] font-mono-num px-2 py-0.5 rounded-full"
                      style={{ color: st.color, backgroundColor: st.bg }}
                    >
                      {st.label}
                    </span>
                    {d.trigger_count > 0 && (
                      <span className="text-[11px] font-mono-num px-2 py-0.5 rounded-md bg-[var(--accent-danger)]/15 text-[var(--accent-danger)]">
                        Срабатываний: {d.trigger_count}
                      </span>
                    )}
                  </div>

                  {d.description && (
                    <p className="text-xs text-[var(--fg-secondary)] truncate">{d.description}</p>
                  )}

                  <div className="flex items-center gap-3 flex-wrap">
                    <p className="text-xs font-mono-num text-[var(--fg-muted)] truncate min-w-0">
                      {d.path}
                    </p>
                    {d.last_triggered_at && (
                      <span className="text-[10px] font-mono-num text-[var(--fg-muted)] shrink-0">
                        Последнее: {new Date(d.last_triggered_at).toLocaleString()}
                      </span>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <TactileToggle
                    checked={d.enabled}
                    onChange={(next) => handleToggleDecoy(d.id, next)}
                    label={`Переключить приманку ${d.name}`}
                  />
                  <button
                    type="button"
                    title="Симулировать срабатывание этой приманки"
                    onClick={() => handleSimulate(d.id)}
                    className="keycap-btn p-2 rounded-xl bg-[var(--bg-raised)] text-[var(--accent-warm)] cursor-pointer"
                  >
                    <Zap className="w-4 h-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRemoveDecoy(d.id)}
                    aria-label={`Удалить приманку ${d.name}`}
                    className="keycap-btn p-2 rounded-xl bg-[var(--bg-raised)] text-[var(--fg-muted)] hover:text-[var(--accent-danger)] cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
