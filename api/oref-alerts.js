import { createRelayHandler, fetchWithTimeout } from './_relay.js';
import { jsonResponse } from './_json-response.js';

export const config = { runtime: 'edge' };

const TZOFAR_BASE_URL = 'https://api.tzevaadom.co.il';
const TZOFAR_HEADERS = {
  Accept: 'application/json',
  'User-Agent': 'WorldMonitor/2.10 (+https://worldmonitor.app)',
};

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function toIsoTimestamp(value) {
  const seconds = Number(value);
  if (!Number.isFinite(seconds) || seconds <= 0) return new Date().toISOString();
  return new Date(seconds * 1000).toISOString();
}

function threatLabel(threat) {
  switch (Number(threat)) {
    case 0: return 'Rocket and missile fire';
    case 1: return 'Hostile aircraft intrusion';
    case 2: return 'Terrorist infiltration';
    case 3: return 'Earthquake';
    case 4: return 'Radiological event';
    case 5: return 'Hostile aircraft';
    case 6: return 'Hazardous materials';
    case 7: return 'Early warning';
    case 9: return 'Drill';
    default: return 'Emergency alert';
  }
}

function normalizeTzofarAlert(alert, sourceId = 'live') {
  const cities = asArray(alert?.cities).map(String).filter(Boolean);
  const threat = Number.isFinite(Number(alert?.threat)) ? Number(alert.threat) : 8;
  const alertDate = toIsoTimestamp(alert?.time ?? alert?.timestamp);
  const label = alert?.isDrill ? 'Drill' : threatLabel(threat);

  return {
    id: [sourceId, alert?.time ?? Date.now(), threat, cities.join('|')].join(':'),
    cat: label,
    title: label,
    data: cities,
    desc: alert?.isDrill ? 'Tzofar drill alert' : label,
    alertDate,
  };
}

async function fetchTzofarJson(path, timeoutMs = 12000) {
  const response = await fetchWithTimeout(`${TZOFAR_BASE_URL}${path}`, {
    headers: TZOFAR_HEADERS,
  }, timeoutMs);

  if (!response.ok) {
    throw new Error(`Tzofar ${path} returned ${response.status}`);
  }

  return response.json();
}

function normalizeHistory(history) {
  return asArray(history).map((incident) => {
    const alerts = asArray(incident?.alerts)
      .map((alert) => normalizeTzofarAlert(alert, incident?.id ?? 'history'))
      .filter((alert) => alert.data.length > 0);

    return {
      alerts,
      timestamp: alerts[0]?.alertDate ?? new Date().toISOString(),
    };
  }).filter((entry) => entry.alerts.length > 0);
}

function countAlertsSince(history, cutoffMs) {
  return history.reduce((sum, entry) => (
    sum + entry.alerts.filter((alert) => Date.parse(alert.alertDate) >= cutoffMs).length
  ), 0);
}

async function fetchTzofarFallback(req, corsHeaders) {
  const requestUrl = new URL(req.url);
  const isHistory = requestUrl.searchParams.get('endpoint') === 'history';
  const now = new Date().toISOString();

  try {
    if (isHistory) {
      const history = normalizeHistory(await fetchTzofarJson('/alerts-history'));
      const cutoffMs = Date.now() - 24 * 60 * 60 * 1000;
      const totalHistoryCount = history.reduce((sum, entry) => sum + entry.alerts.length, 0);

      return jsonResponse({
        configured: true,
        source: 'tzevaadom',
        history,
        historyCount24h: countAlertsSince(history, cutoffMs),
        totalHistoryCount,
        timestamp: now,
      }, 200, {
        ...corsHeaders,
        'Cache-Control': 'public, max-age=30, s-maxage=30, stale-while-revalidate=10',
      });
    }

    const live = await fetchTzofarJson('/notifications');
    const alerts = asArray(live).flatMap((item) => {
      if (Array.isArray(item?.alerts)) {
        return item.alerts.map((alert) => normalizeTzofarAlert(alert, item?.id ?? 'live'));
      }
      return [normalizeTzofarAlert(item, item?.id ?? 'live')];
    }).filter((alert) => alert.data.length > 0);

    let historyCount24h = 0;
    let totalHistoryCount = 0;
    try {
      const history = normalizeHistory(await fetchTzofarJson('/alerts-history', 8000));
      const cutoffMs = Date.now() - 24 * 60 * 60 * 1000;
      historyCount24h = countAlertsSince(history, cutoffMs);
      totalHistoryCount = history.reduce((sum, entry) => sum + entry.alerts.length, 0);
    } catch {
      // Current sirens are the critical path; history counters are best-effort.
    }

    return jsonResponse({
      configured: true,
      source: 'tzevaadom',
      alerts,
      historyCount24h,
      totalHistoryCount,
      timestamp: now,
    }, 200, {
      ...corsHeaders,
      'Cache-Control': 'public, max-age=5, s-maxage=5, stale-while-revalidate=3',
    });
  } catch (error) {
    return jsonResponse({
      configured: true,
      source: 'tzevaadom',
      alerts: [],
      historyCount24h: 0,
      totalHistoryCount: 0,
      timestamp: now,
      error: error?.message || 'Tzofar fetch failed',
    }, 502, corsHeaders);
  }
}

export default createRelayHandler({
  buildRelayPath: (_req, url) => {
    const endpoint = url.searchParams.get('endpoint');
    return endpoint === 'history' ? '/oref/history' : '/oref/alerts';
  },
  forwardSearch: false,
  timeout: 12000,
  onlyOk: true,
  cacheHeaders: () => ({
    'Cache-Control': 'public, max-age=60, s-maxage=300, stale-while-revalidate=120, stale-if-error=900',
  }),
  fallback: fetchTzofarFallback,
});
