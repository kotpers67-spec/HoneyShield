// Opt-in diagnostics only: never pass application data or exception objects to this module.
type EventKind = 'startup' | 'heartbeat' | 'error';
type Consent = {
  endpoint: string;
  decision: 'accepted';
  install_id: string;
  profile_id?: string;
  cross_project?: boolean;
};
type FeatureQueueState = {
  features: string[];
  next_features_send_at: number;
};
export type TelemetryDecision = 'unknown' | 'accepted' | 'declined';

const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const VERSION = /^(?:v)?[0-9]+(?:\.[0-9]+){0,3}(?:[-+][A-Za-z0-9.-]+)?$/;
const FEATURE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,40}$/;
const FORBIDDEN_FEATURE_RE = /(salary|schedule|payroll|worktime|phone|email|passw|token|secret|cookie|ssn|iban|card|addr|birth|gps|coord)/i;
const MAX_FEATURES = 32;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
const ONE_DAY_MS = 24 * 60 * 60 * 1000;

const errorCodes = [
  'UNHANDLED_EXCEPTION','STARTUP_FAILED','NETWORK_TIMEOUT','NETWORK_ERROR',
  'UPDATE_FAILED','AUTH_FAILED','DATABASE_ERROR','IO_ERROR','CONFIG_ERROR',
  'CRASH','VALIDATION_ERROR','UNKNOWN','OTHER',
] as const;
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

export function buildFeedbackUrl(project: string, version: string): string {
  const safeVersion = VERSION.test(version) && version.length <= 40 ? version : '0.0.0';
  return `https://hdb-telemetry.kotpers67.workers.dev/feedback?project=${encodeURIComponent(project)}&version=${encodeURIComponent(safeVersion)}`;
}

function isValidFeatureSlug(slug: unknown): slug is string {
  if (typeof slug !== 'string' || !FEATURE_SLUG_RE.test(slug)) return false;
  if (FORBIDDEN_FEATURE_RE.test(slug)) return false;
  if (slug === 'ip' || slug.startsWith('ip_') || slug.endsWith('_ip') || slug.includes('_ip_')) return false;
  return true;
}

export function createTelemetry(
  project: string,
  version: string,
  endpoint: string | null,
  storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>,
  uuid: () => string,
  send: typeof fetch,
  now: () => number = Date.now,
) {
  const key = 'hdb.telemetry.consent.v1.' + project;
  const featuresKey = 'hdb.telemetry.features.v1.' + project;
  let consent: Consent | null = null;
  let decision: TelemetryDecision = 'unknown';
  let active: AbortController | null = null;
  let lastError = -Infinity;
  let started = false;
  let preferenceSaved = true;
  let featureState: FeatureQueueState = { features: [], next_features_send_at: now() + SEVEN_DAYS_MS };
  const subscribers = new Set<() => void>();
  const validEndpoint = validateEndpoint(endpoint);
  const configured = !!validEndpoint && VERSION.test(version) && version.length <= 40;

  if (configured && validEndpoint) {
    try {
      const stored: unknown = JSON.parse(storage.getItem(key) ?? 'null');
      if (stored && typeof stored === 'object' && 'endpoint' in stored && stored.endpoint === validEndpoint) {
        if ('decision' in stored && stored.decision === 'declined') {
          decision = 'declined';
          storage.setItem(key, JSON.stringify({ endpoint: validEndpoint, decision }));
        } else if (
          (!('decision' in stored) || stored.decision === 'accepted') &&
          'install_id' in stored &&
          typeof stored.install_id === 'string' &&
          UUID4.test(stored.install_id)
        ) {
          const cross = 'cross_project' in stored && stored.cross_project === true;
          const profileId =
            cross && 'profile_id' in stored && typeof stored.profile_id === 'string' && UUID4.test(stored.profile_id)
              ? stored.profile_id
              : undefined;
          const candidate: Consent = {
            endpoint: validEndpoint,
            decision: 'accepted',
            install_id: stored.install_id,
            ...(profileId ? { cross_project: true, profile_id: profileId } : {}),
          };
          storage.setItem(key, JSON.stringify(candidate));
          consent = candidate;
          decision = 'accepted';
        }
      }
    } catch {
      consent = null;
      preferenceSaved = false;
    }

    try {
      const rawFeatures: unknown = JSON.parse(storage.getItem(featuresKey) ?? 'null');
      if (rawFeatures && typeof rawFeatures === 'object') {
        const list = 'features' in rawFeatures && Array.isArray(rawFeatures.features)
          ? Array.from(new Set(rawFeatures.features.filter(isValidFeatureSlug))).slice(0, MAX_FEATURES)
          : [];
        const nextAt =
          'next_features_send_at' in rawFeatures &&
          typeof rawFeatures.next_features_send_at === 'number' &&
          Number.isFinite(rawFeatures.next_features_send_at)
            ? rawFeatures.next_features_send_at
            : now() + SEVEN_DAYS_MS;
        featureState = { features: list, next_features_send_at: nextAt };
      }
    } catch {
      featureState = { features: [], next_features_send_at: now() + SEVEN_DAYS_MS };
    }
  }

  const notify = () => subscribers.forEach(fn => fn());

  function saveConsent(next: Consent | null): boolean {
    if (!validEndpoint) return false;
    try {
      if (next) {
        storage.setItem(key, JSON.stringify(next));
      } else {
        storage.setItem(key, JSON.stringify({ endpoint: validEndpoint, decision: 'declined' }));
      }
      preferenceSaved = true;
      return true;
    } catch {
      try { storage.removeItem(key); } catch { /* ignore */ }
      preferenceSaved = false;
      return false;
    }
  }

  function saveFeatureState() {
    try {
      storage.setItem(featuresKey, JSON.stringify(featureState));
    } catch { /* ignore */ }
  }

  function clearFeatureState() {
    featureState = { features: [], next_features_send_at: now() + SEVEN_DAYS_MS };
    try { storage.removeItem(featuresKey); } catch { /* ignore */ }
  }

  function emit(event: EventKind, errorCode?: ErrorCode) {
    // At most one in-flight request, <= 5s timeout, silent drop on failure.
    const c = consent;
    if (!configured || !c || active) return;
    if (event === 'error') {
      if (!errorCode || !errorCodes.includes(errorCode) || now() - lastError < 60_000) return;
      lastError = now();
    } else if (errorCode) return;

    const sendingFeatures =
      event === 'heartbeat' &&
      featureState.features.length > 0 &&
      now() >= featureState.next_features_send_at
        ? [...featureState.features]
        : null;

    const controller = new AbortController();
    active = controller;
    const timeout = setTimeout(() => controller.abort(), 5_000);
    const body: Record<string, unknown> = {
      project,
      version,
      install_id: c.install_id,
      event,
      consent: true,
      os: 'windows',
      ...(c.profile_id ? { profile_id: c.profile_id } : {}),
      ...(event === 'error' ? { error_code: errorCode } : {}),
      ...(sendingFeatures ? { features: sendingFeatures } : {}),
    };

    void Promise.resolve().then(() => {
      if (consent !== c || controller.signal.aborted) return;
      return send(c.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
        credentials: 'omit',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
        cache: 'no-store',
      });
    }).then((res) => {
      if (!sendingFeatures) return;
      if (res && res.status === 202) {
        const sentSet = new Set(sendingFeatures);
        featureState = {
          features: featureState.features.filter(f => !sentSet.has(f)),
          next_features_send_at: now() + SEVEN_DAYS_MS,
        };
      } else {
        // Keep queue and retry next day (+24h)
        featureState = {
          features: featureState.features,
          next_features_send_at: now() + ONE_DAY_MS,
        };
      }
      saveFeatureState();
    }).catch(() => {
      if (sendingFeatures) {
        // Network failure / timeout: keep queue and retry next day (+24h)
        featureState = {
          features: featureState.features,
          next_features_send_at: now() + ONE_DAY_MS,
        };
        saveFeatureState();
      }
    }).finally(() => {
      clearTimeout(timeout);
      if (active === controller) active = null;
    });
  }

  function setEnabled(value: boolean): boolean {
    if (!value) {
      consent = null;
      started = false;
      decision = 'declined';
      active?.abort();
      active = null;
      clearFeatureState();
      saveConsent(null);
      notify();
      return false;
    }
    if (!configured || !validEndpoint) return false;
    if (consent) return true;
    try {
      const id = uuid();
      if (!UUID4.test(id)) return false;
      const next: Consent = { endpoint: validEndpoint, decision: 'accepted', install_id: id };
      if (!saveConsent(next)) {
        consent = null;
        notify();
        return false;
      }
      consent = next;
      decision = 'accepted';
    } catch {
      consent = null;
      preferenceSaved = false;
      notify();
      return false;
    }
    started = true;
    emit('startup');
    notify();
    return true;
  }

  function setCrossProjectEnabled(value: boolean): boolean {
    const c = consent;
    if (!configured || !validEndpoint || !c) return false;
    if (!value) {
      const next: Consent = {
        endpoint: c.endpoint,
        decision: 'accepted',
        install_id: c.install_id,
      };
      if (!saveConsent(next)) { notify(); return false; }
      consent = next;
      notify();
      return false;
    }
    if (c.profile_id) return true;
    try {
      const pid = uuid();
      if (!UUID4.test(pid)) return false;
      const next: Consent = {
        endpoint: c.endpoint,
        decision: 'accepted',
        install_id: c.install_id,
        cross_project: true,
        profile_id: pid,
      };
      if (!saveConsent(next)) { notify(); return false; }
      consent = next;
      notify();
      return true;
    } catch {
      preferenceSaved = false;
      notify();
      return false;
    }
  }

  function deleteLocalIds(): void {
    consent = null;
    started = false;
    decision = 'declined';
    active?.abort();
    active = null;
    clearFeatureState();
    saveConsent(null);
    notify();
  }

  function trackFeature(slug: string): void {
    if (!consent || !isValidFeatureSlug(slug)) return;
    if (featureState.features.includes(slug)) return;
    if (featureState.features.length >= MAX_FEATURES) return;
    featureState = {
      features: [...featureState.features, slug],
      next_features_send_at: featureState.next_features_send_at,
    };
    saveFeatureState();
  }

  return {
    configured,
    version,
    feedbackUrl: buildFeedbackUrl(project, version),
    enabled: () => !!consent,
    crossProjectEnabled: () => !!consent?.profile_id,
    decision: () => decision,
    preferenceSaved: () => preferenceSaved,
    queuedFeatures: () => [...featureState.features],
    setEnabled,
    setCrossProjectEnabled,
    deleteLocalIds,
    trackFeature,
    subscribe(fn: () => void) { subscribers.add(fn); return () => { subscribers.delete(fn); }; },
    start() { if (!started && consent) { started = true; emit('startup'); } },
    heartbeat() { emit('heartbeat'); },
    error(code: ErrorCode = 'UNHANDLED_EXCEPTION') { emit('error', code); },
    stop() { active?.abort(); active = null; },
  };
}
