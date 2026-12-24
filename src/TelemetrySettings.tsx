import { useSyncExternalStore } from 'react';
import { telemetry } from './telemetryRuntime';
import { ShieldCheck } from 'lucide-react';
import { TactileToggle } from './components/TactileToggle';
interface SettingsProps { enabled:boolean; configured:boolean; saved:boolean; destination:string; onChoice:(allow:boolean)=>void; }

export function TelemetrySettingsView({enabled,configured,saved,destination,onChoice}:SettingsProps) {
 return <section className="tactile-card rounded-2xl p-5 space-y-4" aria-labelledby="diagnostics-title">
   <div className="flex flex-wrap items-center gap-3"><div className="tactile-well w-10 h-10 rounded-xl flex items-center justify-center text-[var(--accent)] shrink-0"><ShieldCheck className="w-5 h-5" aria-hidden="true"/></div><div className="flex-1 min-w-0"><h2 id="diagnostics-title" className="text-sm font-semibold text-[var(--fg-primary)]">Диагностика HoneyShield</h2><p className="text-xs text-[var(--fg-secondary)]">Отдельно от локального журнала защиты</p></div><span className="tactile-well rounded-full px-3 py-1 text-[11px] font-medium text-[var(--fg-secondary)]">{enabled?'Включена':'Выключена'}</span></div>
   <div className="tactile-well p-3 rounded-xl space-y-2"><p className="text-xs text-[var(--fg-secondary)] leading-relaxed">Версия, Windows, случайный ID установки, запуск, активность и код сбоя. IP — только для защиты сервера. Антивирусный журнал, файлы и аккаунты не передаются.</p>{configured&&<p className="text-[11px] text-[var(--fg-secondary)] break-all"><span className="font-semibold">Получатель: </span><span className="font-mono-num">{destination}</span></p>}</div>
   <div className="flex items-center justify-between gap-3"><div className="min-w-0"><p className="text-sm font-medium text-[var(--fg-primary)]">Добровольная отправка</p><p className="text-xs text-[var(--fg-secondary)]">Отключение удаляет случайный ID и останавливает отправку.</p></div><TactileToggle checked={enabled} disabled={!configured} label="Добровольная диагностика" onChange={onChoice}/></div>
   {!saved&&<p role="alert" className="text-xs text-[var(--fg-primary)]">Выбор не сохранён. Отправка отключена до перезапуска; устраните проблему сохранения настроек.</p>}
   {!configured&&<p role="status" className="text-xs text-[var(--fg-secondary)]">Сервер не настроен. Отправка отключена.</p>}
 </section>;
}
export function TelemetrySettings() {
  const enabled=useSyncExternalStore(telemetry.subscribe,telemetry.enabled);
  const configured=useSyncExternalStore(telemetry.subscribe,telemetry.configured);
  const saved=useSyncExternalStore(telemetry.subscribe,telemetry.preferenceSaved);
  return <TelemetrySettingsView enabled={enabled} configured={configured} saved={saved} destination={telemetry.destination()} onChoice={telemetry.setEnabled}/>;
}
