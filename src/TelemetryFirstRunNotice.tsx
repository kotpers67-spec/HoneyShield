import { useSyncExternalStore } from 'react';
import { telemetry } from './telemetryRuntime';
import { ShieldCheck, Activity } from 'lucide-react';
import type { TelemetryDecision } from './telemetry';
interface NoticeProps { decision:TelemetryDecision; configured:boolean; saved:boolean; destination:string; onChoice:(allow:boolean)=>void; }

export function TelemetryFirstRunView({decision,configured,saved,destination,onChoice}:NoticeProps) {
 if(!configured||decision!=='unknown') return null;
 const action="keycap-btn rounded-xl min-w-0 min-h-11 px-2 py-2 text-xs font-semibold whitespace-normal break-words bg-[var(--bg-raised)] text-[var(--fg-primary)] cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]";
 return <section role="region" aria-labelledby="diagnostic-first-run-title" data-diagnostic-first-run className="tactile-card space-y-3 p-4 text-[var(--fg-primary)]" style={{position:'fixed',top:64,right:16,zIndex:110,width:'min(440px, calc(100vw - 32px))',maxHeight:'calc(100vh - 84px)',overflowY:'auto',overflowWrap:'anywhere'}}>
   <div className="flex items-start gap-3"><div className="tactile-well w-10 h-10 rounded-xl flex items-center justify-center shrink-0 text-[var(--accent)]"><ShieldCheck className="w-5 h-5" aria-hidden="true"/></div><div className="min-w-0 flex-1"><div className="text-[11px] text-[var(--fg-secondary)] font-medium">КОНФИДЕНЦИАЛЬНОСТЬ • HONEYSHIELD</div><h2 id="diagnostic-first-run-title" className="text-base leading-snug font-semibold">Помочь улучшить HoneyShield?</h2></div></div>
   <div className="tactile-well rounded-xl p-3 space-y-2"><p className="text-xs leading-relaxed text-[var(--fg-secondary)] flex gap-2"><Activity className="w-4 h-4 shrink-0 text-[var(--accent)]" aria-hidden="true"/><span>Версия HoneyShield, Windows, случайный ID установки, запуск, активность и код сбоя — без текста ошибки. IP используется только для защиты сервера. Антивирусный журнал, файлы и аккаунты не передаются.</span></p><p className="text-[11px] text-[var(--fg-secondary)] break-all"><span className="font-semibold">Получатель: </span><span className="font-mono-num">{destination}</span></p></div>
   <p className="text-xs text-[var(--fg-secondary)]">Добровольно. Изменить выбор можно в настройках диагностики.</p>
   {!saved&&<p role="alert" className="text-xs">Не удалось сохранить выбор. Отправка не началась.</p>}
   <div className="grid grid-cols-2 gap-3"><button type="button" className={action} onClick={()=>onChoice(true)}>Разрешить диагностику</button><button type="button" className={action} onClick={()=>onChoice(false)}>Нет</button></div>
 </section>;
}
export function TelemetryFirstRunNotice() {
  const decision=useSyncExternalStore(telemetry.subscribe,telemetry.decision);
  const configured=useSyncExternalStore(telemetry.subscribe,telemetry.configured);
  const saved=useSyncExternalStore(telemetry.subscribe,telemetry.preferenceSaved);
  return <TelemetryFirstRunView decision={decision} configured={configured} saved={saved} destination={telemetry.destination()} onChoice={telemetry.setEnabled}/>;
}
