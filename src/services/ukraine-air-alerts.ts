import { startSmartPollLoop, toApiUrl, type SmartPollLoopHandle } from '@/services/runtime';

export interface UkraineAirAlert {
  id: string;
  type: string;
  typeLabel: string;
  locationTitle: string;
  locationType: string;
  locationUid: string;
  oblast: string;
  oblastUid: string;
  raion: string;
  startedAt: string;
  updatedAt: string;
  notes: string;
  calculated: boolean;
}

export interface UkraineAirAlertsResponse {
  configured: boolean;
  source: 'alerts.in.ua';
  alerts: UkraineAirAlert[];
  activeCount: number;
  oblastCount: number;
  timestamp: string;
  error?: string;
}

let cachedResponse: UkraineAirAlertsResponse | null = null;
let lastFetchAt = 0;
const CACHE_TTL = 30_000;
let pollingLoop: SmartPollLoopHandle | null = null;
let updateCallbacks: Array<(data: UkraineAirAlertsResponse) => void> = [];

function emptyResponse(error?: string): UkraineAirAlertsResponse {
  return {
    configured: false,
    source: 'alerts.in.ua',
    alerts: [],
    activeCount: 0,
    oblastCount: 0,
    timestamp: new Date().toISOString(),
    ...(error ? { error } : {}),
  };
}

export async function fetchUkraineAirAlerts(options: { signal?: AbortSignal } = {}): Promise<UkraineAirAlertsResponse> {
  const now = Date.now();
  if (cachedResponse && now - lastFetchAt < CACHE_TTL) {
    return cachedResponse;
  }

  try {
    const res = await fetch(toApiUrl('/api/ukraine-air-alerts'), {
      headers: { Accept: 'application/json' },
      signal: options.signal,
    });

    if (!res.ok) {
      return emptyResponse(`HTTP ${res.status}`);
    }

    const data = await res.json() as UkraineAirAlertsResponse;
    cachedResponse = {
      ...data,
      alerts: Array.isArray(data.alerts) ? data.alerts : [],
      activeCount: Number.isFinite(data.activeCount) ? data.activeCount : (Array.isArray(data.alerts) ? data.alerts.length : 0),
      oblastCount: Number.isFinite(data.oblastCount) ? data.oblastCount : 0,
    };
    lastFetchAt = now;
    return cachedResponse;
  } catch (err) {
    if ((err as { name?: string })?.name === 'AbortError') {
      throw err;
    }
    return emptyResponse(String(err));
  }
}

export function onUkraineAirAlertsUpdate(cb: (data: UkraineAirAlertsResponse) => void): void {
  updateCallbacks.push(cb);
}

export function startUkraineAirAlertsPolling(): void {
  if (pollingLoop?.isActive()) return;
  pollingLoop = startSmartPollLoop(async ({ signal }) => {
    const data = await fetchUkraineAirAlerts({ signal });
    for (const cb of updateCallbacks) cb(data);
  }, {
    intervalMs: 120_000,
    pauseWhenHidden: true,
    refreshOnVisible: true,
    runImmediately: false,
  });
}

export function stopUkraineAirAlertsPolling(): void {
  pollingLoop?.stop();
  pollingLoop = null;
  updateCallbacks = [];
}
