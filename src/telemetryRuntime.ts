import { getVersion } from '@tauri-apps/api/app';
import { buildFeedbackUrl, createTelemetry, validateEndpoint } from './telemetry';

const project = 'honeyshield';
const endpoint = validateEndpoint(
  (import.meta as unknown as { env?: Record<string, unknown> }).env?.VITE_HDB_TELEMETRY_ENDPOINT ??
  'https://hdb-telemetry.kotpers67.workers.dev/v1/events',
);
const fallbackVersion = '2.5.1';
let client: ReturnType<typeof createTelemetry> | null = null;
let initialized = false;
let currentVersion = fallbackVersion;
const listeners = new Set<() => void>();
const notify = () => listeners.forEach(fn => fn());

export const telemetry = {
  destination: () => endpoint ?? '',
  version: () => currentVersion,
  feedbackUrl: () => buildFeedbackUrl(project, currentVersion),
  configured: () => !!client?.configured,
  enabled: () => !!client?.enabled(),
  crossProjectEnabled: () => !!client?.crossProjectEnabled(),
  decision: () => client?.decision() ?? 'unknown',
  preferenceSaved: () => client?.preferenceSaved() ?? true,
  subscribe(fn: () => void) { listeners.add(fn); return () => { listeners.delete(fn); }; },
  setEnabled(value: boolean) { return client?.setEnabled(value) ?? false; },
  setCrossProjectEnabled(value: boolean) { return client?.setCrossProjectEnabled(value) ?? false; },
  deleteLocalIds() { client?.deleteLocalIds(); },
  trackFeature(slug: string) { client?.trackFeature(slug); },
};

export async function initializeTelemetry() {
  if (initialized) return;
  initialized = true;
  if (!endpoint) { notify(); return; }
  let version = fallbackVersion;
  try { version = await getVersion(); } catch { /* packaged version fallback */ }
  currentVersion = version;
  try {
    client = createTelemetry(
      project,
      version,
      endpoint,
      window.localStorage,
      () => crypto.randomUUID(),
      (...args) => fetch(...args),
    );
  } catch { return; }
  client.subscribe(notify);
  notify();
  client.start();
  window.setInterval(() => client?.heartbeat(), 6 * 60 * 60 * 1000);
  window.addEventListener('error', () => client?.error());
  window.addEventListener('unhandledrejection', () => client?.error());
  window.addEventListener('pagehide', () => client?.stop());
}
