// Opt-in diagnostics only: never pass application data or exception objects to this module.
type EventKind = 'startup' | 'heartbeat' | 'error';
type Consent = { endpoint: string; decision: 'accepted'; install_id: string };
export type TelemetryDecision = 'unknown' | 'accepted' | 'declined';
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const VERSION = /^(?:v)?[0-9]+(?:\.[0-9]+){0,3}(?:[-+][A-Za-z0-9.-]+)?$/;
const errorCodes = ['UNHANDLED_EXCEPTION','STARTUP_FAILED','NETWORK_TIMEOUT','NETWORK_ERROR','UPDATE_FAILED','AUTH_FAILED','DATABASE_ERROR','IO_ERROR','CONFIG_ERROR','CRASH','VALIDATION_ERROR','UNKNOWN','OTHER'] as const;
type ErrorCode = typeof errorCodes[number];

export function validateEndpoint(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 300) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
        url.pathname !== '/v1/events') return null;
    return url.href;
  } catch { return null; }
}

export function createTelemetry(project: string, version: string, endpoint: string | null,
  storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>,
  uuid: () => string, send: typeof fetch, now: () => number = Date.now) {
  const key = 'hdb.telemetry.consent.v1.' + project;
  let consent: Consent | null = null;
  let decision: TelemetryDecision = 'unknown';
  let active: AbortController | null = null;
  let lastError = -Infinity;
  let started = false;
  let preferenceSaved = true;
  const subscribers = new Set<() => void>();
  const validEndpoint = validateEndpoint(endpoint);
  if (validEndpoint && VERSION.test(version) && version.length <= 40) {
    try {
      const stored: unknown = JSON.parse(storage.getItem(key) ?? 'null');
      if (stored && typeof stored === 'object' && 'endpoint' in stored && stored.endpoint === validEndpoint) {
        if ('decision' in stored && stored.decision === 'declined') {
          decision = 'declined';
          // Persist only the destination and the explicit refusal; no installation ID.
          storage.setItem(key, JSON.stringify({ endpoint: validEndpoint, decision }));
        } else if ((!('decision' in stored) || stored.decision === 'accepted') && 'install_id' in stored &&
            typeof stored.install_id === 'string' && UUID4.test(stored.install_id)) {
          // A legacy record was only created after explicit opt-in.
          const candidate: Consent = { endpoint: validEndpoint, decision: 'accepted', install_id: stored.install_id };
          storage.setItem(key, JSON.stringify(candidate));
          consent = candidate; decision = 'accepted';
        }
      }
    } catch { consent = null; preferenceSaved = false; /* unreadable consent remains off */ }
  }
  const configured = !!validEndpoint && VERSION.test(version) && version.length <= 40;
  const notify = () => subscribers.forEach(fn => fn());
  function emit(event: EventKind, errorCode?: ErrorCode) {
    // Drop rather than queue; at most one network request, no retry or blocking.
    const c = consent;
    if (!configured || !c || active) return;
    if (event === 'error') {
      if (!errorCode || !errorCodes.includes(errorCode) || now() - lastError < 60_000) return;
      lastError = now();
    } else if (errorCode) return;
    const controller = new AbortController();
    active = controller;
    const timeout = setTimeout(() => controller.abort(), 5_000);
    const body = { project, version, install_id: c.install_id, event, consent: true, os: 'windows',
      ...(event === 'error' ? { error_code: errorCode } : {}) };
    void Promise.resolve().then(() => {
      // Opt-out may happen before this microtask; do not begin sends after it.
      if (consent !== c || controller.signal.aborted) return;
      return send(c.endpoint, {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify(body), signal: controller.signal, credentials:'omit',
        redirect:'error', referrerPolicy:'no-referrer', cache:'no-store'});
    }).catch(() => undefined).finally(() => {
      clearTimeout(timeout);
      if (active === controller) active = null;
    });
  }
  function setEnabled(value: boolean): boolean {
    if (!value) {
      consent = null; started = false; decision = 'declined';
      active?.abort(); active = null;
      preferenceSaved = false;
      if (validEndpoint) {
        try { storage.setItem(key, JSON.stringify({ endpoint: validEndpoint, decision })); preferenceSaved = true; }
        catch { try { storage.removeItem(key); } catch { /* still warn that decision could not be saved */ } }
      }
      notify(); return false;
    }
    if (!configured || !validEndpoint) return false;
    if (consent) return true;
    try {
      const id = uuid();
      if (!UUID4.test(id)) return false;
      const next: Consent = { endpoint: validEndpoint, decision: 'accepted', install_id:id };
      storage.setItem(key,JSON.stringify(next));
      consent = next; decision = 'accepted'; preferenceSaved = true;
    } catch { consent = null; preferenceSaved = false; notify(); return false; }
    started = true; emit('startup'); notify(); return true;
  }
  return {
    configured, enabled: () => !!consent, decision: () => decision, preferenceSaved: () => preferenceSaved, setEnabled,
    subscribe(fn: () => void) { subscribers.add(fn); return () => { subscribers.delete(fn); }; },
    start() { if (!started && consent) { started = true; emit('startup'); } },
    heartbeat() { emit('heartbeat'); },
    error(code: ErrorCode = 'UNHANDLED_EXCEPTION') { emit('error',code); },
    stop() { active?.abort(); active = null; },
  };
}
