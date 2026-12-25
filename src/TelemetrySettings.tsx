import { useSyncExternalStore } from 'react';
import { telemetry } from './telemetryRuntime';
import { ShieldCheck, MessageSquarePlus, Trash2, Link2 } from 'lucide-react';
import { TactileToggle } from './components/TactileToggle';

interface SettingsProps {
  enabled: boolean;
  crossProjectEnabled: boolean;
  configured: boolean;
  saved: boolean;
  destination: string;
  feedbackUrl: string;
  onChoice: (allow: boolean) => void;
  onCrossProjectChoice: (allow: boolean) => void;
  onDeleteIds: () => void;
}

export function TelemetrySettingsView({
  enabled,
  crossProjectEnabled,
  configured,
  saved,
  destination,
  feedbackUrl,
  onChoice,
  onCrossProjectChoice,
  onDeleteIds,
}: SettingsProps) {
  return (
    <section className="tactile-card rounded-2xl p-5 space-y-4" aria-labelledby="diagnostics-title">
      <div className="flex flex-wrap items-center gap-3">
        <div className="tactile-well w-10 h-10 rounded-xl flex items-center justify-center text-[var(--accent)] shrink-0">
          <ShieldCheck className="w-5 h-5" aria-hidden="true" />
        </div>
        <div className="flex-1 min-w-0">
          <h2 id="diagnostics-title" className="text-sm font-semibold text-[var(--fg-primary)]">
            Диагностика и обратная связь
          </h2>
          <p className="text-xs text-[var(--fg-secondary)]">
            Отдельно от локального журнала защиты HoneyShield
          </p>
        </div>
        <span className="tactile-well rounded-full px-3 py-1 text-[11px] font-medium text-[var(--fg-secondary)]">
          {enabled ? 'Включена' : 'Выключена'}
        </span>
      </div>

      <div className="tactile-well p-3 rounded-xl space-y-2">
        <p className="text-xs text-[var(--fg-secondary)] leading-relaxed">
          Версия, Windows, случайный ID установки, запуск, активность, обезличенный список разделов (1 раз в 7 дней) и фиксированный код сбоя — без стектрейсов. Антивирусный журнал, файлы, пароли, IP и аккаунты не передаются.
        </p>
        {configured && (
          <p className="text-[11px] text-[var(--fg-secondary)] break-all">
            <span className="font-semibold">Получатель: </span>
            <span className="font-mono-num">{destination}</span>
          </p>
        )}
      </div>

      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="text-sm font-medium text-[var(--fg-primary)]">Добровольная отправка</p>
          <p className="text-xs text-[var(--fg-secondary)]">
            По умолчанию выключена. Отключение останавливает отправку и удаляет локальные ID.
          </p>
        </div>
        <TactileToggle
          checked={enabled}
          disabled={!configured}
          label="Добровольная диагностика"
          onChange={onChoice}
        />
      </div>

      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0 flex items-start gap-2">
          <Link2 className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0">
            <p className="text-sm font-medium text-[var(--fg-primary)]">Межпроектная связка (profile_id)</p>
            <p className="text-xs text-[var(--fg-secondary)]">
              Отдельное согласие: случайный UUIDv4 для обезличенной статистики между приложениями HDB.
            </p>
          </div>
        </div>
        <TactileToggle
          checked={crossProjectEnabled}
          disabled={!configured || !enabled}
          label="Межпроектная связка"
          onChange={onCrossProjectChoice}
        />
      </div>

      <div className="flex flex-wrap items-center gap-3 pt-1">
        <a
          href={feedbackUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="keycap-btn inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold text-[var(--fg-primary)] bg-[var(--bg-raised)]"
        >
          <MessageSquarePlus className="w-4 h-4 text-[var(--accent)]" aria-hidden="true" />
          Предложить улучшение
        </a>

        <button
          type="button"
          onClick={onDeleteIds}
          className="keycap-btn inline-flex items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold text-[var(--fg-secondary)] bg-[var(--bg-raised)] cursor-pointer"
        >
          <Trash2 className="w-4 h-4" aria-hidden="true" />
          Удалить локальные ID
        </button>
      </div>

      {!saved && (
        <p role="alert" className="text-xs text-[var(--fg-primary)]">
          Выбор не сохранён. Отправка отключена до перезапуска; устраните проблему сохранения настроек.
        </p>
      )}
      {!configured && (
        <p role="status" className="text-xs text-[var(--fg-secondary)]">
          Сервер не настроен. Отправка отключена.
        </p>
      )}
    </section>
  );
}

export function TelemetrySettings() {
  const enabled = useSyncExternalStore(telemetry.subscribe, telemetry.enabled);
  const crossProjectEnabled = useSyncExternalStore(telemetry.subscribe, telemetry.crossProjectEnabled);
  const configured = useSyncExternalStore(telemetry.subscribe, telemetry.configured);
  const saved = useSyncExternalStore(telemetry.subscribe, telemetry.preferenceSaved);
  return (
    <TelemetrySettingsView
      enabled={enabled}
      crossProjectEnabled={crossProjectEnabled}
      configured={configured}
      saved={saved}
      destination={telemetry.destination()}
      feedbackUrl={telemetry.feedbackUrl()}
      onChoice={telemetry.setEnabled}
      onCrossProjectChoice={telemetry.setCrossProjectEnabled}
      onDeleteIds={telemetry.deleteLocalIds}
    />
  );
}
